//! One DNS question read, and its answer written (RFC 1035, and RFC 6891's OPT record). Nothing here touches a socket or a file.

use std::collections::HashSet;

const HEADER: usize = 12;
/// A name as it is sent: its labels, each with its length, and the root's empty one
const NAME: usize = 255;
const LABEL: usize = 63;
const OPT: u16 = 41;
/// What the answer to an EDNS question says this end takes: the size that is not fragmented (dnsflagday.net/2020)
const UDP_SIZE: u16 = 1232;

const QR: u8 = 0x80;
const OPCODE: u8 = 0x78;
const RD: u8 = 0x01;
const RA: u8 = 0x80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    FormErr = 1,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
}

/// The blocked suffixes: a name is blocked when it is one of them, or under one
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Blocklist(HashSet<Vec<u8>>);

impl Blocklist {
    /// One name a line. A line that is empty, a comment or no name is passed over: one bad line must not unblock the rest
    pub fn parse(text: &str) -> Self {
        Self(
            text.lines()
                .filter_map(|line| suffix(line.trim()))
                .collect(),
        )
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// NAME is lower case, without the root's dot
    fn blocks(&self, name: &[u8]) -> bool {
        let mut rest = name;
        loop {
            if self.0.contains(rest) {
                return true;
            }
            match rest.iter().position(|byte| *byte == b'.') {
                Some(dot) => rest = &rest[dot + 1..],
                None => return false,
            }
        }
    }
}

fn suffix(line: &str) -> Option<Vec<u8>> {
    let name = line.strip_suffix('.').unwrap_or(line);
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
    // Two labels at least: a whole top-level domain is never what somebody meant
    let good = name.len() < NAME - 1
        && name.contains('.')
        && name
            .split('.')
            .all(|label| (1..=LABEL).contains(&label.len()) && label.bytes().all(plain));
    good.then(|| name.to_ascii_lowercase().into_bytes())
}

/// The question's name in lower case, and where the message goes on after its type and class. A label that holds a dot is no
/// host's, and would read as two: the question is malformed as far as this program goes, as is one with a pointer, which has
/// nothing before it to point at
fn question(message: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut at = HEADER;
    loop {
        let length = usize::from(*message.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        let label = message.get(at..at + length).filter(|_| length <= LABEL)?;
        at += length;
        if at - HEADER >= NAME || label.contains(&b'.') {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        name.extend(label.iter().map(u8::to_ascii_lowercase));
    }
    let end = at + 4;
    (end <= message.len()).then_some((name, end))
}

/// Past the name of a record, which may end in a pointer: it is stepped over and never followed, so none can loop
fn skip_name(message: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let length = *message.get(at)?;
        match length {
            0 => return Some(at + 1),
            0xc0.. => return message.get(at + 1).map(|_| at + 2),
            1..=63 => at += 1 + usize::from(length),
            _ => return None,
        }
    }
}

/// Whether the records after the question hold an OPT; None when they do not add up to what the header counts
fn edns(message: &[u8], mut at: usize) -> Option<bool> {
    let records: usize = [6, 8, 10]
        .iter()
        .map(|field| usize::from(word(message, *field)))
        .sum();
    let mut found = false;
    // Each record takes eleven bytes at least, so a count that lies ends with the message
    for _ in 0..records {
        at = skip_name(message, at)?;
        let fixed = message.get(at..at + 10)?;
        found |= word(fixed, 0) == OPT;
        at += 10 + usize::from(word(fixed, 8));
        if at > message.len() {
            return None;
        }
    }
    Some(found)
}

fn word(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

/// The answer to a message, or None when it gets none: too short to be one, or an answer itself, which answered could go
/// back and forth for ever
pub fn answer(message: &[u8], blocked: &Blocklist) -> Option<Vec<u8>> {
    if message.len() < HEADER || message[2] & QR != 0 {
        return None;
    }
    if message[2] & OPCODE != 0 {
        return Some(reply(message, Code::NotImp, None, false));
    }
    if word(message, 4) != 1 {
        return Some(reply(message, Code::FormErr, None, false));
    }
    let Some((name, end)) = question(message) else {
        return Some(reply(message, Code::FormErr, None, false));
    };
    let Some(opt) = edns(message, end) else {
        return Some(reply(message, Code::FormErr, Some(end), false));
    };
    let code = if blocked.blocks(&name) {
        Code::NxDomain
    } else {
        Code::Refused
    };
    Some(reply(message, code, Some(end), opt))
}

/// The question's own header and question sent back, with the code and no record. With no SOA in it systemd-resolved keeps the
/// answer in no cache, so that a name taken off the list is found again at once
fn reply(message: &[u8], code: Code, question_end: Option<usize>, opt: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(question_end.unwrap_or(HEADER) + 11);
    out.extend_from_slice(&message[..2]);
    out.push(QR | (message[2] & (OPCODE | RD)));
    out.push(RA | code as u8);
    out.extend_from_slice(&[
        0,
        u8::from(question_end.is_some()),
        0,
        0,
        0,
        0,
        0,
        u8::from(opt),
    ]);
    if let Some(end) = question_end {
        out.extend_from_slice(&message[HEADER..end]);
    }
    if opt {
        out.push(0);
        out.extend_from_slice(&OPT.to_be_bytes());
        out.extend_from_slice(&UDP_SIZE.to_be_bytes());
        out.extend_from_slice(&[0; 6]);
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const A: u16 = 1;
    const AAAA: u16 = 28;

    pub fn ask(name: &str, kind: u16) -> Vec<u8> {
        let mut message = vec![0xab, 0xcd, RD, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.').filter(|label| !label.is_empty()) {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&kind.to_be_bytes());
        message.extend_from_slice(&[0, 1]);
        message
    }

    pub fn code(answer: &[u8]) -> u8 {
        answer[3] & 0x0f
    }

    fn list() -> Blocklist {
        Blocklist::parse("# whose\nsentry.io\n\nbrowser-intake-datadoghq.com\n")
    }

    fn told(name: &str) -> u8 {
        code(&answer(&ask(name, A), &list()).unwrap())
    }

    #[test]
    fn a_blocked_name_does_not_exist() {
        for name in [
            "sentry.io",
            "o1.ingest.sentry.io",
            "browser-intake-datadoghq.com",
        ] {
            for kind in [A, AAAA, 65] {
                let message = ask(name, kind);
                let reply = answer(&message, &list()).unwrap();
                assert_eq!(code(&reply), Code::NxDomain as u8, "{name}");
                assert_eq!(&reply[..2], &message[..2], "the same ID");
                assert_eq!(reply[2], QR | RD);
                assert_eq!(reply[3] & RA, RA);
                assert_eq!(
                    &reply[4..12],
                    &[0, 1, 0, 0, 0, 0, 0, 0],
                    "one question and no record"
                );
                assert_eq!(&reply[12..], &message[12..], "the same question");
            }
        }
    }

    #[test]
    fn only_whole_labels_match_in_any_case() {
        assert_eq!(told("notsentry.io"), Code::Refused as u8);
        assert_eq!(told("sentry.io.example.org"), Code::Refused as u8);
        assert_eq!(told("io"), Code::Refused as u8);
        assert_eq!(told(""), Code::Refused as u8);
        assert_eq!(told("O1.Ingest.SENTRY.io"), Code::NxDomain as u8);
        assert_eq!(told("sentry.io."), Code::NxDomain as u8);
        // The case it was asked in comes back, which a resolver may check (0x20)
        let message = ask("SeNtRy.Io", A);
        assert_eq!(&answer(&message, &list()).unwrap()[12..], &message[12..]);
    }

    #[test]
    fn a_name_that_is_not_blocked_is_refused() {
        assert_eq!(told("example.org"), Code::Refused as u8);
        assert_eq!(
            code(&answer(&ask("sentry.io", A), &Blocklist::default()).unwrap()),
            Code::Refused as u8
        );
    }

    #[test]
    fn a_dot_inside_a_label_is_not_two_labels() {
        let mut message = vec![0, 1, RD, 0, 0, 1, 0, 0, 0, 0, 0, 0, 9];
        message.extend_from_slice(b"sentry.io\0\0\x01\0\x01");
        assert_eq!(
            code(&answer(&message, &list()).unwrap()),
            Code::FormErr as u8
        );
    }

    #[test]
    fn what_is_malformed_never_panics() {
        assert_eq!(answer(&[], &list()), None);
        assert_eq!(answer(&[0; 11], &list()), None);
        // A label past the end, and a name that never ends
        let formerr = |message: &[u8]| {
            assert_eq!(
                code(&answer(message, &list()).unwrap()),
                Code::FormErr as u8,
                "{message:?}"
            )
        };
        let head = [0, 1, RD, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        formerr(&[&head[..], &[63, b'a']].concat());
        formerr(&[&head[..], &[1, b'a']].concat());
        // A pointer, to itself among them, and the two lengths that are none
        formerr(&[&head[..], &[0xc0, 12, 0, 1, 0, 1]].concat());
        formerr(&[&head[..], &[0x40, 0, 0, 1, 0, 1]].concat());
        // Too long a name
        formerr(&[&head[..], &[&[1, b'a'][..]; 128].concat(), &[0, 0, 1, 0, 1]].concat());
        // Two questions, and none
        let mut two = ask("sentry.io", A);
        two[5] = 2;
        two.extend_from_slice(&ask("example.org", A)[12..]);
        formerr(&two);
        formerr(&[0, 1, RD, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // Records the header counts and the message has not, or whose length lies
        let mut short = ask("sentry.io", A);
        short[11] = 1;
        formerr(&short);
        short.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 200]);
        formerr(&short);
        let mut many = ask("sentry.io", A);
        many[6..12].fill(0xff);
        formerr(&many);
        // An answer gets none, and what is no question is not done here
        let mut response = ask("sentry.io", A);
        response[2] |= QR;
        assert_eq!(answer(&response, &list()), None);
        let mut update = ask("sentry.io", A);
        update[2] |= 5 << 3;
        assert_eq!(code(&answer(&update, &list()).unwrap()), Code::NotImp as u8);
    }

    /// Every cut and every single byte changed of a real question, and noise: an answer or none, and never a panic
    #[test]
    fn no_bytes_panic() {
        let mut whole = ask("o1.ingest.sentry.io", A);
        whole[11] = 1;
        whole.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
        for cut in 0..=whole.len() {
            answer(&whole[..cut], &list());
        }
        for at in 0..whole.len() {
            for value in 0..=255 {
                let mut changed = whole.clone();
                changed[at] = value;
                if let Some(reply) = answer(&changed, &list()) {
                    assert!(
                        reply.len() <= changed.len() + 11,
                        "an answer is never much longer than its question"
                    );
                }
            }
        }
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for length in 0..2000 {
            let noise: Vec<u8> = (0..length % 600)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            answer(&noise, &list());
        }
    }

    #[test]
    fn an_edns_question_gets_an_edns_answer() {
        let mut message = ask("o1.ingest.sentry.io", AAAA);
        let plain = message.len();
        message[11] = 1;
        message.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
        let reply = answer(&message, &list()).unwrap();
        assert_eq!(code(&reply), Code::NxDomain as u8);
        assert_eq!(reply[11], 1);
        assert_eq!(&reply[plain..], &[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn a_bad_line_does_not_unblock_the_rest() {
        let list =
            Blocklist::parse("com\n*.x.org\n-- \na..b\nTracker.Example.\n  spaced.example  \n");
        assert_eq!(list, Blocklist::parse("tracker.example\nspaced.example"));
        assert_eq!(list.len(), 2);
    }
}
