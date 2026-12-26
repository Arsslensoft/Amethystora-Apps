//! The name inside a connection. A list allows a host by the name in `CONNECT`, but the site that answers goes by the one in the
//! first words of the connection (TLS's ClientHello): behind an address that many sites share, a program could name an allowed host
//! to the proxy and another to the front, and reach a site that is not on the list (audit 2026-12-26, A-2). So what a program sends
//! is taken record by record, and nothing is passed on before its ClientHello names the host that was let through.
//!
//! What stays out of sight is what TLS seals: the name in the request itself (`Host`), which a front may follow instead, and the
//! inner name of an Encrypted Client Hello. The outer name is held to the host like any, but a browser sends that extension with
//! nothing in it to every site, made so that nobody can tell the two apart, so its being there is no reason to refuse.

use std::io::{Error, ErrorKind, Read, Result};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// How long a program may take to say its whole first word
const PATIENCE: Duration = Duration::from_secs(30);
/// The longest ClientHello that is read: one with post-quantum keys is under 2 KiB, one that resumes a session a few more
const MAX_HELLO: usize = 64 << 10;
/// What a record may hold: 16 KiB, and what TLS 1.2 lets its cipher add
const MAX_RECORD: usize = (16 << 10) + 2048;

const CHANGE_CIPHER: u8 = 20;
const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;
const CLIENT_HELLO: u8 = 1;

/// What is said to a program whose connection is refused: a fatal alert, "unrecognized name"
pub const ALERT: &[u8] = &[21, 3, 3, 0, 2, 2, 112];

/// Why nothing more is passed on
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// The program is done, or gone
    Ended,
    Refused(String),
}

/// Reads with one limit for all of it, however slowly the bytes come
struct Until<'a>(&'a UnixStream, Instant);

impl Read for Until<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize> {
        let left = self.1.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::from(ErrorKind::TimedOut));
        }
        self.0.set_read_timeout(Some(left))?;
        self.0.read(buffer)
    }
}

/// What a program sends to HOST
pub struct Greeting<'a> {
    host: &'a str,
    greeted: bool,
    /// A ClientHello can still follow in the clear: a server that asks for another key gets a second one, whose name some follow
    clear: bool,
}

impl<'a> Greeting<'a> {
    pub fn new(host: &'a str) -> Greeting<'a> {
        Greeting { host, greeted: false, clear: true }
    }

    /// The next bytes to pass on: a whole record, or every record of a ClientHello that names the host
    pub fn next(&mut self, from: &mut UnixStream) -> std::result::Result<Vec<u8>, Stop> {
        if self.greeted {
            return self.after(from);
        }
        let mut slow = Until(from, Instant::now() + PATIENCE);
        let first = self.record(&mut slow)?;
        if first[0] != HANDSHAKE || first.get(5) != Some(&CLIENT_HELLO) {
            return Err(self.refuse("what was sent is not TLS"));
        }
        let hello = self.hello(first, &mut slow)?;
        from.set_read_timeout(None).map_err(|_| Stop::Ended)?;
        self.greeted = true;
        Ok(hello)
    }

    fn after(&mut self, from: &mut UnixStream) -> std::result::Result<Vec<u8>, Stop> {
        let next = self.record(from)?;
        if !self.clear || next[0] != HANDSHAKE {
            return Ok(next);
        }
        // No other handshake record is this short, and a second ClientHello could be hidden in pieces of a byte
        if next.len() < 5 + 6 {
            return Err(self.refuse("a handshake cut into pieces"));
        }
        // Whatever version it says: sites take one they do not know. The longest they take has at most 2 here, which a sealed record
        // that only begins with the same byte rarely has: one in twenty thousand sessions TLS 1.2 resumes is cut, and tried again
        if next[5] == CLIENT_HELLO && next[6] <= 2 {
            return self.hello(next, from);
        }
        // TLS 1.2 has gone on to its keys: what follows is sealed, or refused by the site
        self.clear = false;
        Ok(next)
    }

    /// The records of a ClientHello that begins in FIRST, if it is one alone and names the host
    fn hello(&self, first: Vec<u8>, from: &mut impl Read) -> std::result::Result<Vec<u8>, Stop> {
        let mut message = first[5..].to_vec();
        let mut records = first;
        loop {
            if let Some(length) = message.get(1..4) {
                let whole = 4 + length.iter().fold(0usize, |sum, byte| sum << 8 | usize::from(*byte));
                if whole > MAX_HELLO || message.len() > whole {
                    return Err(self.refuse("its first word cannot be read"));
                }
                if message.len() == whole {
                    break;
                }
            }
            let next = self.record(from)?;
            if next[0] != HANDSHAKE || next.len() == 5 {
                return Err(self.refuse("its first word cannot be read"));
            }
            message.extend_from_slice(&next[5..]);
            records.extend_from_slice(&next);
        }
        match server_name(&message[4..]) {
            Some(name) if name == self.host => Ok(records),
            // The name is the program's to choose, and this is written to a log
            Some(name) if crate::valid_host(&name) => Err(self.refuse(&format!("the connection names {name} instead"))),
            _ => Err(self.refuse("the connection does not say which site it is for")),
        }
    }

    /// One record with its header. Bytes that are none end the connection
    fn record(&self, from: &mut impl Read) -> std::result::Result<Vec<u8>, Stop> {
        let mut bytes = vec![0u8; 5];
        from.read_exact(&mut bytes).map_err(|_| Stop::Ended)?;
        let length = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
        if !(CHANGE_CIPHER..=DATA + 1).contains(&bytes[0]) || bytes[1] != 3 || length > MAX_RECORD {
            return Err(self.refuse("what was sent is not TLS"));
        }
        bytes.resize(5 + length, 0);
        from.read_exact(&mut bytes[5..]).map_err(|_| Stop::Ended)?;
        Ok(bytes)
    }

    fn refuse(&self, why: &str) -> Stop {
        Stop::Refused(format!("{}: {why}", self.host))
    }
}

fn take<'a>(from: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (taken, rest) = from.split_at_checked(count)?;
    *from = rest;
    Some(taken)
}

/// A part that says its own length first, in SIZE bytes
fn part<'a>(from: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let length = take(from, size)?.iter().fold(0usize, |sum, byte| sum << 8 | usize::from(*byte));
    take(from, length)
}

/// The one server name of a ClientHello. None where there is none, where there are two, or where it cannot be read one way only
fn server_name(mut hello: &[u8]) -> Option<String> {
    // Its version and its random bytes, then the session, the ciphers and the compressions
    take(&mut hello, 2 + 32)?;
    for size in [1, 2, 1] {
        part(&mut hello, size)?;
    }
    let mut extensions = part(&mut hello, 2)?;
    if !hello.is_empty() {
        return None;
    }
    let mut found = None;
    while !extensions.is_empty() {
        let kind = take(&mut extensions, 2)?;
        let mut body = part(&mut extensions, 2)?;
        if kind != [0, 0] {
            continue;
        }
        let mut names = part(&mut body, 2)?;
        if take(&mut names, 1)? != [0] {
            return None;
        }
        let name = part(&mut names, 2)?;
        if found.is_some() || !body.is_empty() || !names.is_empty() {
            return None;
        }
        found = Some(std::str::from_utf8(name).ok()?.trim_end_matches('.').to_ascii_lowercase());
    }
    found
}

/// A ClientHello's message for the tests, with these server names
#[cfg(test)]
pub fn hello_message(names: &[&str]) -> Vec<u8> {
    let sized = |bytes: &[u8]| [&(bytes.len() as u16).to_be_bytes()[..], bytes].concat();
    let mut extensions = vec![0, 43, 0, 3, 2, 3, 4];
    for name in names {
        extensions.extend([0, 0]);
        extensions.extend(sized(&sized(&[&[0u8][..], &sized(name.as_bytes())].concat())));
    }
    let body = [&[3u8, 3][..], &[7; 32], &[0], &sized(&[0x13, 1]), &[1, 0], &sized(&extensions)].concat();
    [&[CLIENT_HELLO, 0][..], &sized(&body)].concat()
}

#[cfg(test)]
pub fn in_record(kind: u8, bytes: &[u8]) -> Vec<u8> {
    [&[kind, 3, 3][..], &(bytes.len() as u16).to_be_bytes(), bytes].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const HOST: &str = "a.example.com";

    fn hello(name: &str) -> Vec<u8> {
        in_record(HANDSHAKE, &hello_message(&[name]))
    }

    /// Everything that is passed on of PARTS, and why it stopped
    fn passed(parts: &[&[u8]]) -> (Vec<u8>, Stop) {
        let (mut mine, mut theirs) = UnixStream::pair().unwrap();
        let sent = parts.concat();
        std::thread::spawn(move || {
            let _ = mine.write_all(&sent);
        });
        let (mut greeting, mut out) = (Greeting::new(HOST), Vec::new());
        loop {
            match greeting.next(&mut theirs) {
                Ok(bytes) => out.extend(bytes),
                Err(stop) => return (out, stop),
            }
        }
    }

    fn whole(parts: &[&[u8]]) {
        assert_eq!(passed(parts), (parts.concat(), Stop::Ended));
    }

    #[test]
    fn only_the_name_that_was_let_through_is_passed_on() {
        whole(&[&hello(HOST), &in_record(DATA, b"sealed")]);
        whole(&[&hello("A.Example.COM.")]);
        for (bad, why) in [
            (hello("b.example.com"), "names b.example.com instead"),
            (hello("x.a.example.com"), "names x.a.example.com instead"),
            (hello("a.example.com\0.b.example.com"), "does not say"),
            (hello("1.2.3.4"), "does not say"),
            (hello(""), "does not say"),
            (hello("\x1b]0;x\x07"), "does not say"),
            (in_record(HANDSHAKE, &hello_message(&[])), "does not say"),
            (in_record(HANDSHAKE, &hello_message(&[HOST, "b.example.com"])), "does not say"),
            (in_record(HANDSHAKE, &[hello_message(&[HOST]), hello_message(&["b.example.com"])].concat()), "cannot be read"),
            (in_record(HANDSHAKE, &[1, 255, 255, 255, 3, 3]), "cannot be read"),
            (in_record(HANDSHAKE, &[2, 0, 0, 1, 0]), "not TLS"),
            (in_record(DATA, b"data first"), "not TLS"),
            (b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n".to_vec(), "not TLS"),
            (b"SSH-2.0-OpenSSH_10.0\r\n".to_vec(), "not TLS"),
        ] {
            let (out, stop) = passed(&[&bad]);
            assert!(out.is_empty() && matches!(&stop, Stop::Refused(said) if said.contains(why)), "{why}: {stop:?}");
        }
        // Every length in it cut or changed is refused and never read past
        let good = hello_message(&[HOST]);
        for at in 0..good.len() {
            let _ = server_name(&good[at..]);
            assert!(at < 5 || server_name(&good[4..at]).is_none(), "cut at {at}");
        }
    }

    #[test]
    fn a_greeting_in_pieces_is_put_together() {
        let message = hello_message(&[HOST]);
        for size in [1, 3, 40] {
            let pieces: Vec<Vec<u8>> = message.chunks(size).map(|piece| in_record(HANDSHAKE, piece)).collect();
            whole(&pieces.iter().map(Vec::as_slice).collect::<Vec<_>>());
        }
        // The other name in pieces, and one with something between them
        let other: Vec<u8> = hello_message(&["b.example.com"]).chunks(9).flat_map(|piece| in_record(HANDSHAKE, piece)).collect();
        assert!(passed(&[&other]).0.is_empty());
        let between = [in_record(HANDSHAKE, &message[..20]), in_record(DATA, b"x"), in_record(HANDSHAKE, &message[20..])].concat();
        assert!(matches!(passed(&[&between]), (out, Stop::Refused(_)) if out.is_empty()));
        // More of them than one can be
        let long = [vec![CLIENT_HELLO, 1, 0, 1], vec![0; 16000]].concat();
        assert!(matches!(passed(&[&in_record(HANDSHAKE, &long)]), (_, Stop::Refused(_))));
    }

    #[test]
    fn a_second_greeting_is_held_to_the_name_too() {
        let change = in_record(CHANGE_CIPHER, &[1]);
        let first = hello(HOST);
        whole(&[&first, &change, &first, &in_record(DATA, b"sealed")]);
        let other = hello_message(&["b.example.com"]);
        for between in [&[][..], &change, &[change.clone(), in_record(DATA, b"early")].concat()] {
            let (out, stop) = passed(&[&first, between, &in_record(HANDSHAKE, &other)]);
            assert!(out == [&first, between].concat() && matches!(stop, Stop::Refused(_)), "{stop:?}");
        }
        // A version no program says, which sites pass over
        for version in [[3, 5], [3, 255], [4, 4]] {
            let mut odd = other.clone();
            odd[4..6].copy_from_slice(&version);
            assert!(matches!(passed(&[&first, &change, &in_record(HANDSHAKE, &odd)]), (_, Stop::Refused(_))), "{version:?}");
        }
        let pieces: Vec<u8> = other.chunks(4).flat_map(|piece| in_record(HANDSHAKE, piece)).collect();
        assert!(matches!(passed(&[&first, &pieces]), (out, Stop::Refused(_)) if out == first));
        // TLS 1.2 goes on with handshake records that are none, and the sealed ones after may begin with any byte
        whole(&[&first, &in_record(HANDSHAKE, &[16, 0, 0, 33, 32, 9, 9, 9]), &change, &in_record(HANDSHAKE, &[1, 0, 0, 40, 3, 3, 0, 0, 0])]);
        whole(&[&first, &change, &in_record(HANDSHAKE, &[1, 77, 140, 9, 212, 5, 0, 0, 0]), &in_record(DATA, b"")]);
    }

    #[test]
    fn a_program_that_says_nothing_is_not_waited_for_for_ever() {
        let (_mine, theirs) = UnixStream::pair().unwrap();
        let mut slow = Until(&theirs, Instant::now() + Duration::from_millis(50));
        assert_eq!(Greeting::new(HOST).record(&mut slow), Err(Stop::Ended));
        assert_eq!(slow.read(&mut [0]).unwrap_err().kind(), ErrorKind::TimedOut);
    }
}
