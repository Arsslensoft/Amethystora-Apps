//! A site that is opened: the launch's proxy answers the container in the site's place, reads each request, and makes it itself.
//!
//! Only the sites a folder's rule only reads, or gives a token, are opened (guard.rs). Every other one stays sealed from the
//! container to the site, and is seen by its name alone. The container trusts an authority made for this launch, whose key never
//! leaves this process and goes with it; the site is held to the machine's own authorities, as any program of its is.
//!
//! - **Read strictly, sent anew.** A request is taken apart and written again, never passed on as it came: one that two readers
//!   could take in two ways (two lengths, a length and chunks, a folded line, a bare line break, another site's name in Host)
//!   is refused, since what is checked must be what the site gets
//! - **Only reads** is a short list of what is let through, not a list of what is refused: GET, HEAD and OPTIONS with nothing in
//!   them, and git's own fetch. GraphQL asks and changes by the same POST, so it is refused whole
//! - **A token takes its placeholder's place in a header that signs in** (`SIGNS_IN`, a list of names and never a pattern), and only
//!   where it is the whole value: never in an address, a body or another header, where a site could be made to keep it or
//!   show it. An answer that holds the token all the same is cut before it is passed on
//!
//! HTTP/1.1 alone, one request at a time, which every client falls back to. A connection that turns into another (a
//! WebSocket) is refused, as nothing in it would be read.

use std::collections::HashMap;
use std::io::{Error, ErrorKind, Read, Result, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{AlpnError, HandshakeError, SslAcceptor, SslConnector, SslMethod, SslStream};
use openssl::x509::extension::{AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName, SubjectKeyIdentifier};
use openssl::x509::{X509, X509NameBuilder};

const MAX_HEAD: usize = 256 * 1024;
const MAX_LINE: usize = 4096;
/// A site's certificate is made again when it is this old: a launch may run for weeks
const LEAF_KEPT: Duration = Duration::from_secs(24 * 3600);
/// The longest silence of a site's in the middle of an answer. A model that thinks says nothing for minutes
const SILENCE: Duration = Duration::from_secs(900);
const HTTP: &[u8] = b"\x08http/1.1";

/// The headers a token is put in: `Authorization`, and those by which a service that people have a token for takes one. By their
/// whole names: `Idempotency-Key` ends like a key's and is a value the site keeps and shows (audit 2026-12-26, A-1). A service that
/// needs another is added here, once it is known to read it as a login and nothing else
const SIGNS_IN: &[&str] = &[
    "authorization",
    // Used by many
    "x-api-key", "api-key", "x-api-token", "x-auth-token", "x-access-token",
    // GitLab
    "private-token", "job-token", "deploy-token",
    // Google, Figma, Azure, RapidAPI
    "x-goog-api-key", "x-figma-token", "ocp-apim-subscription-key", "x-rapidapi-key",
    // Cloudflare, Fastly, Vault, CircleCI
    "x-auth-key", "fastly-key", "x-vault-token", "circle-token",
    // Datadog, Algolia, Typesense, Shopify, Postmark
    "dd-api-key", "dd-application-key", "x-algolia-api-key", "x-typesense-api-key", "x-shopify-access-token", "x-postmark-server-token", "x-postmark-account-token",
];

// --- The launch's own authority ---------------------------------------------------------------------------------------------

pub struct Authority {
    key: PKey<Private>,
    cert: X509,
    /// The sites' own key: one for the launch
    leaf: PKey<Private>,
    made: Mutex<HashMap<String, (Instant, SslAcceptor)>>,
    out: SslConnector,
}

fn new_key() -> std::result::Result<PKey<Private>, ErrorStack> {
    PKey::from_ec_key(EcKey::generate(&*EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?)?)
}

/// A certificate for HOST signed by BY, or with neither the authority's own
fn certificate(key: &PKey<Private>, by: Option<(&X509, &PKey<Private>)>, host: Option<&str>, days: u32) -> std::result::Result<X509, ErrorStack> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("O", "Amethystora")?;
    name.append_entry_by_text("CN", if host.is_some() { "A site this sandbox opens" } else { "Amethystora agent sandbox (this launch alone)" })?;
    let name = name.build();
    let mut serial = BigNum::new()?;
    serial.rand(127, MsbOption::MAYBE_ZERO, false)?;
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    let serial = Asn1Integer::from_bn(&serial)?;
    cert.set_serial_number(&serial)?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(by.map(|(cert, _)| cert.subject_name()).unwrap_or(&name))?;
    cert.set_pubkey(key)?;
    // A clock that was put right since the start is no reason to refuse it
    let yesterday = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|now| now.as_secs() as i64 - 86_400).unwrap_or(0);
    let (from, until) = (Asn1Time::from_unix(yesterday)?, Asn1Time::days_from_now(days)?);
    cert.set_not_before(&from)?;
    cert.set_not_after(&until)?;
    if let Some(host) = host {
        cert.append_extension(BasicConstraints::new().critical().build()?)?;
        cert.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
        cert.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
        let names = SubjectAlternativeName::new().dns(host).build(&cert.x509v3_context(by.map(|(cert, _)| &**cert), None))?;
        cert.append_extension(names)?;
    } else {
        cert.append_extension(BasicConstraints::new().critical().ca().pathlen(0).build()?)?;
        cert.append_extension(KeyUsage::new().critical().key_cert_sign().build()?)?;
    }
    let own = SubjectKeyIdentifier::new().build(&cert.x509v3_context(by.map(|(cert, _)| &**cert), None))?;
    cert.append_extension(own)?;
    if let Some((issuer, _)) = by {
        let theirs = AuthorityKeyIdentifier::new().keyid(true).build(&cert.x509v3_context(Some(issuer), None))?;
        cert.append_extension(theirs)?;
    }
    cert.sign(by.map(|(_, key)| key).unwrap_or(key), MessageDigest::sha256())?;
    Ok(cert.build())
}

impl Authority {
    pub fn new() -> std::result::Result<Authority, ErrorStack> {
        let mut out = SslConnector::builder(SslMethod::tls_client())?;
        out.set_alpn_protos(HTTP)?;
        Authority::reaching(out.build())
    }

    fn reaching(out: SslConnector) -> std::result::Result<Authority, ErrorStack> {
        let key = new_key()?;
        let cert = certificate(&key, None, None, 365)?;
        Ok(Authority { cert, key, leaf: new_key()?, made: Mutex::new(HashMap::new()), out })
    }

    /// The certificate the container is told to trust. The key is given to nobody
    pub fn pem(&self) -> std::result::Result<Vec<u8>, ErrorStack> {
        self.cert.to_pem()
    }

    fn acceptor(&self, host: &str) -> std::result::Result<SslAcceptor, ErrorStack> {
        let mut made = self.made.lock().unwrap();
        if let Some((_, acceptor)) = made.get(host).filter(|(at, _)| at.elapsed() < LEAF_KEPT) {
            return Ok(acceptor.clone());
        }
        let cert = certificate(&self.leaf, Some((&self.cert, &self.key)), Some(host), 30)?;
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
        acceptor.set_private_key(&self.leaf)?;
        acceptor.set_certificate(&cert)?;
        acceptor.check_private_key()?;
        // A client that offers other protocols alone (HTTP/2) is told that there is none it can speak
        acceptor.set_alpn_select_callback(|_, offered| openssl::ssl::select_next_proto(HTTP, offered).ok_or(AlpnError::ALERT_FATAL));
        let acceptor = acceptor.build();
        made.insert(host.to_string(), (Instant::now(), acceptor.clone()));
        Ok(acceptor)
    }
}

// --- What is read --------------------------------------------------------------------------------------------------------------

/// A stream read through a buffer of its own
struct Wire<S> {
    stream: S,
    held: Vec<u8>,
    at: usize,
}

impl<S: Read> Wire<S> {
    fn new(stream: S) -> Wire<S> {
        Wire { stream, held: Vec::new(), at: 0 }
    }

    fn fill(&mut self) -> Result<usize> {
        if self.at == self.held.len() {
            self.held.clear();
            self.at = 0;
        }
        let mut more = [0u8; 16384];
        loop {
            match self.stream.read(&mut more) {
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
                Ok(count) => {
                    self.held.extend_from_slice(&more[..count]);
                    return Ok(count);
                }
            }
        }
    }

    /// Everything up to END and with it, or None where the stream ends before anything of it came
    fn until(&mut self, end: &[u8], limit: usize) -> Result<Option<Vec<u8>>> {
        let mut looked = self.at;
        loop {
            if let Some(found) = self.held[looked..].windows(end.len()).position(|window| window == end) {
                let stop = looked + found + end.len();
                let whole = self.held[self.at..stop].to_vec();
                self.at = stop;
                return Ok(Some(whole));
            }
            if self.held.len() - self.at > limit {
                return Err(Error::new(ErrorKind::InvalidData, "too long"));
            }
            // What may be the beginning of the end is looked at again with what follows
            let back = self.held.len().saturating_sub(end.len() - 1).max(self.at) - self.at;
            let empty = self.held.len() == self.at;
            if self.fill()? == 0 {
                return if empty { Ok(None) } else { Err(ErrorKind::UnexpectedEof.into()) };
            }
            looked = self.at + back;
        }
    }

    /// Up to MOST bytes of what follows; none at the stream's end
    fn some(&mut self, most: u64) -> Result<Vec<u8>> {
        if self.at == self.held.len() && self.fill()? == 0 {
            return Ok(Vec::new());
        }
        let count = ((self.held.len() - self.at) as u64).min(most) as usize;
        let bytes = self.held[self.at..self.at + count].to_vec();
        self.at += count;
        Ok(bytes)
    }
}

type Fields = Vec<(String, Vec<u8>)>;

/// How a body ends
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Body {
    None,
    Length(u64),
    Chunks,
    /// At the end of the connection: an answer's alone
    Rest,
}

fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// The first line and the fields of a head that ends in its blank line
fn head_of(bytes: &[u8]) -> std::result::Result<(String, Fields), &'static str> {
    let text = bytes.strip_suffix(b"\r\n\r\n").ok_or("a head with no end")?;
    let mut lines = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.windows(2).position(|pair| pair == b"\r\n") {
        lines.push(&rest[..at]);
        rest = &rest[at + 2..];
    }
    lines.push(rest);
    if lines.iter().any(|line| line.iter().any(|byte| matches!(byte, b'\r' | b'\n' | 0))) {
        return Err("a line break or a zero inside a line");
    }
    let first = String::from_utf8(lines[0].to_vec()).map_err(|_| "a first line that is not text")?;
    let mut fields = Vec::new();
    for line in &lines[1..] {
        let at = line.iter().position(|byte| *byte == b':').ok_or("a field with no name")?;
        let (name, value) = (&line[..at], &line[at + 1..]);
        if name.is_empty() || !name.iter().all(|byte| token_byte(*byte)) {
            return Err("a field whose name is not one, or a folded line");
        }
        let value = value.trim_ascii();
        if value.iter().any(|byte| byte.is_ascii_control() && *byte != b'\t') {
            return Err("a control character in a field");
        }
        fields.push((String::from_utf8_lossy(name).into_owned(), value.to_vec()));
    }
    Ok((first, fields))
}

fn all<'a>(fields: &'a Fields, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    fields.iter().filter(move |(own, _)| own.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_slice())
}

fn has_word(fields: &Fields, name: &str, word: &str) -> bool {
    all(fields, name).any(|value| value.split(|byte| *byte == b',').any(|part| part.trim_ascii().eq_ignore_ascii_case(word.as_bytes())))
}

/// The one length a head gives, if it gives any
fn length(fields: &Fields) -> std::result::Result<Option<u64>, &'static str> {
    let mut lengths = all(fields, "content-length");
    let Some(first) = lengths.next() else { return Ok(None) };
    if lengths.next().is_some() || first.is_empty() || first.len() > 18 || !first.iter().all(u8::is_ascii_digit) {
        return Err("a length that is not one number");
    }
    Ok(std::str::from_utf8(first).ok().and_then(|text| text.parse().ok()))
}

fn head_bytes(first: &str, fields: &Fields) -> Vec<u8> {
    let mut out = format!("{first}\r\n").into_bytes();
    for (name, value) in fields {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// A token of the person's, and what stands for it in the container
#[derive(Clone)]
pub struct Stand {
    pub placeholder: String,
    pub real: String,
}

#[derive(Debug)]
struct Request {
    method: String,
    target: String,
    fields: Fields,
    body: Body,
}

impl Request {
    fn parse(bytes: &[u8], host: &str) -> std::result::Result<Request, &'static str> {
        let (first, fields) = head_of(bytes)?;
        let words: Vec<&str> = first.split(' ').collect();
        let [method, target, "HTTP/1.1"] = words.as_slice() else { return Err("not an HTTP/1.1 request") };
        if method.is_empty() || !method.bytes().all(|byte| byte.is_ascii_uppercase() || b"-_".contains(&byte)) {
            return Err("a method that is not one");
        }
        // TRACE has the site send back the very request, its token with it
        if ["TRACE", "TRACK", "CONNECT"].contains(method) {
            return Err("a method a sandbox does not have");
        }
        if !(target.starts_with('/') || (*target == "*" && *method == "OPTIONS")) || target.bytes().any(|byte| byte.is_ascii_control() || byte == b'#') {
            return Err("an address that is not a path");
        }
        // The site asked for is the one that was connected to: another's name here would reach it behind this one's
        let hosts: Vec<&[u8]> = all(&fields, "host").collect();
        let named = *hosts.first().ok_or("no Host")?;
        if hosts.len() > 1 || !(named.eq_ignore_ascii_case(host.as_bytes()) || named.eq_ignore_ascii_case(format!("{host}:443").as_bytes())) {
            return Err("a Host that is not the site connected to");
        }
        let coded: Vec<&[u8]> = all(&fields, "transfer-encoding").collect();
        let body = match (coded.as_slice(), length(&fields)?) {
            ([], None | Some(0)) => Body::None,
            ([], Some(length)) => Body::Length(length),
            ([one], None) if one.eq_ignore_ascii_case(b"chunked") => Body::Chunks,
            _ => return Err("a body whose end can be read in two ways"),
        };
        if all(&fields, "upgrade").next().is_some() || has_word(&fields, "connection", "upgrade") {
            return Err("a connection that turns into another (a WebSocket)");
        }
        Ok(Request { method: method.to_string(), target: target.to_string(), fields, body })
    }

    /// Whether it only asks for something: nothing in it that a site keeps, by what it says of itself
    fn reads(&self) -> bool {
        let (path, query) = self.target.split_once('?').unwrap_or((&self.target, ""));
        let query = decoded(query);
        // A method said in another place than the first line, which some sites follow
        let said_again = self.fields.iter().any(|(name, _)| {
            let name = name.to_ascii_lowercase().replace('_', "-");
            name.contains("method-override") || name == "x-http-method" || name == "x-method"
        }) || ["_method=", "method-override", "method_override", "$httpmethod"].iter().any(|word| query.contains(word));
        if said_again || query.split('&').any(|part| part == "service=git-receive-pack") {
            return false;
        }
        if ["GET", "HEAD", "OPTIONS"].contains(&self.method.as_str()) {
            return self.body == Body::None;
        }
        // git's fetch asks by a POST. Its path is plain, so that no site takes it for another one
        let plain = path.split('/').skip(1).all(|part| !part.is_empty() && part != "." && part != ".." && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)));
        let kinds: Vec<&[u8]> = all(&self.fields, "content-type").collect();
        self.method == "POST" && query.is_empty() && plain && path.ends_with("/git-upload-pack") && kinds == [b"application/x-git-upload-pack-request"]
    }

    /// Puts the tokens where their placeholders are. What the site must not send back is the answer
    fn give(&mut self, stands: &[Stand]) -> Vec<Vec<u8>> {
        let mut given = Vec::new();
        for (name, value) in &mut self.fields {
            for stand in stands {
                if let Some(now) = put(name, value, stand) {
                    // As it was sent, which for git is packed with a name, and as it is
                    given.extend([now.rsplit(|byte| *byte == b' ').next().unwrap_or_default().to_vec(), stand.real.as_bytes().to_vec()]);
                    *value = now;
                }
            }
        }
        given.sort();
        given.dedup();
        if !given.is_empty() {
            // Not packed, or the token could come back in a form that is not seen
            self.fields.retain(|(name, _)| !name.eq_ignore_ascii_case("accept-encoding"));
            self.fields.push(("Accept-Encoding".into(), b"identity".to_vec()));
        }
        given
    }
}

/// An address's query in small letters, with what is written as %XX read
fn decoded(query: &str) -> String {
    let bytes = query.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let coded = (bytes[at] == b'%').then(|| query.get(at + 1..at + 3)).flatten().and_then(|digits| u8::from_str_radix(digits, 16).ok());
        out.push(coded.unwrap_or(bytes[at]));
        at += if coded.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

/// A field's value with the token in its placeholder's place, where the field is one that signs in and the placeholder is
/// all there is of it
fn put(name: &str, value: &[u8], stand: &Stand) -> Option<Vec<u8>> {
    let (placeholder, real) = (stand.placeholder.as_bytes(), stand.real.as_bytes());
    let name = name.to_ascii_lowercase();
    if !SIGNS_IN.contains(&name.as_str()) {
        return None;
    }
    if value == placeholder {
        return Some(real.to_vec());
    }
    let at = value.iter().position(|byte| *byte == b' ').filter(|_| name == "authorization")?;
    let (scheme, rest) = (&value[..at], value[at..].trim_ascii());
    let after = if rest == placeholder {
        real.to_vec()
    } else if scheme.eq_ignore_ascii_case(b"basic") {
        // A name and a password: git's, with the token as the password, or a service that takes it as the name
        let pair = openssl::base64::decode_block(std::str::from_utf8(rest).ok()?).ok()?;
        let at = pair.iter().position(|byte| *byte == b':')?;
        let (user, password) = (&pair[..at], &pair[at + 1..]);
        if user != placeholder && password != placeholder {
            return None;
        }
        let one = |word: &[u8]| if word == placeholder { real.to_vec() } else { word.to_vec() };
        openssl::base64::encode_block(&[one(user), b":".to_vec(), one(password)].concat()).into_bytes()
    } else {
        return None;
    };
    Some([scheme, b" ", &after].concat())
}

#[derive(Debug)]
struct Answer {
    first: String,
    code: u16,
    fields: Fields,
    body: Body,
    /// Whether another request can follow on the same connection
    stays: bool,
}

impl Answer {
    fn parse(bytes: &[u8], method: &str) -> std::result::Result<Answer, &'static str> {
        let (first, mut fields) = head_of(bytes)?;
        let mut words = first.splitn(3, ' ');
        let new = match words.next() {
            Some("HTTP/1.1") => true,
            Some("HTTP/1.0") => false,
            _ => return Err("not an HTTP/1 answer"),
        };
        let code: u16 = words.next().filter(|code| code.len() == 3).and_then(|code| code.parse().ok()).ok_or("an answer with no number")?;
        let coded = all(&fields, "transfer-encoding").last().map(|value| value.rsplit(|byte| *byte == b',').next().unwrap_or_default().trim_ascii().eq_ignore_ascii_case(b"chunked"));
        let body = match coded {
            _ if method == "HEAD" || code < 200 || code == 204 || code == 304 => Body::None,
            Some(true) => Body::Chunks,
            Some(false) => Body::Rest,
            None => length(&fields)?.map(Body::Length).unwrap_or(Body::Rest),
        };
        if coded.is_some() {
            fields.retain(|(name, _)| !name.eq_ignore_ascii_case("content-length"));
        }
        // It names other ways to the site, which a container does not have
        fields.retain(|(name, _)| !name.eq_ignore_ascii_case("alt-svc"));
        let stays = new && body != Body::Rest && !has_word(&fields, "connection", "close");
        Ok(Answer { first, code, fields, body, stays })
    }
}

/// Holds an answer back where it has a token in it. What could be the beginning of one waits for what follows
#[derive(Default)]
struct Sieve {
    needles: Vec<Vec<u8>>,
    waiting: Vec<u8>,
}

impl Sieve {
    fn pass(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let mut whole = std::mem::take(&mut self.waiting);
        whole.extend_from_slice(bytes);
        if self.needles.iter().any(|needle| whole.windows(needle.len()).any(|window| window == needle)) {
            return None;
        }
        let begun = self.needles.iter().map(|needle| (1..needle.len().min(whole.len() + 1)).rev().find(|count| whole.ends_with(&needle[..*count])).unwrap_or(0)).max().unwrap_or(0);
        self.waiting = whole.split_off(whole.len() - begun);
        Some(whole)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Broken {
    /// The side that sends
    From,
    /// The side that is sent to
    To,
    /// A token was in it
    Token,
}

/// Carries a body over, written anew
fn carry(from: &mut Wire<impl Read>, to: &mut impl Write, body: Body, sieve: &mut Sieve) -> std::result::Result<(), Broken> {
    let mut left = match body {
        Body::None => return Ok(()),
        Body::Length(length) => length,
        Body::Rest => u64::MAX,
        Body::Chunks => 0,
    };
    let chunks = body == Body::Chunks;
    let mut send = |bytes: &[u8]| -> std::result::Result<(), Broken> {
        if bytes.is_empty() {
            return Ok(());
        }
        let framed = if chunks { [format!("{:x}\r\n", bytes.len()).as_bytes(), bytes, b"\r\n"].concat() } else { bytes.to_vec() };
        to.write_all(&framed).and_then(|_| to.flush()).map_err(|_| Broken::To)
    };
    loop {
        if chunks && left == 0 {
            let line = from.until(b"\r\n", MAX_LINE).ok().flatten().ok_or(Broken::From)?;
            let size = line[..line.len() - 2].split(|byte| *byte == b';').next().unwrap_or_default().trim_ascii_end();
            if size.is_empty() || size.len() > 15 || !size.iter().all(u8::is_ascii_hexdigit) {
                return Err(Broken::From);
            }
            left = std::str::from_utf8(size).ok().and_then(|text| u64::from_str_radix(text, 16).ok()).ok_or(Broken::From)?;
            if left == 0 {
                // What follows the last chunk is read and left out
                while from.until(b"\r\n", MAX_LINE).ok().flatten().ok_or(Broken::From)? != b"\r\n" {}
                break;
            }
        }
        if left == 0 {
            break;
        }
        let bytes = from.some(left).map_err(|_| Broken::From)?;
        if bytes.is_empty() {
            if body == Body::Rest {
                break;
            }
            return Err(Broken::From);
        }
        if body != Body::Rest {
            left -= bytes.len() as u64;
        }
        send(&sieve.pass(&bytes).ok_or(Broken::Token)?)?;
        if chunks && left == 0 && from.until(b"\r\n", 2).ok().flatten().as_deref() != Some(b"\r\n") {
            return Err(Broken::From);
        }
    }
    let waiting = std::mem::take(&mut sieve.waiting);
    send(&waiting)?;
    if chunks { to.write_all(b"0\r\n\r\n").and_then(|_| to.flush()).map_err(|_| Broken::To) } else { Ok(()) }
}

// --- A site, opened --------------------------------------------------------------------------------------------------------------

/// What is worth telling the person of an opened site
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A request that would change something, at a site that is only read
    Change,
    /// The program does not trust the launch's authority, so it cannot use an opened site
    Distrust,
    /// The site's answer had the token in it, and was cut
    Shown,
}

pub struct Opened<'a> {
    pub authority: &'a Authority,
    pub host: &'a str,
    /// Whether the site may only be read, asked at each request: the person can change it while the connection is open
    pub read: &'a dyn Fn() -> bool,
    pub stands: &'a [Stand],
    pub told: &'a dyn Fn(Event),
}

fn say(client: &mut impl Write, status: &str, text: &str) {
    let text = format!("{text}\n");
    let _ = client.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\nX-Amethystora-Sandbox: refused\r\n\r\n{text}", text.len()).as_bytes());
    let _ = client.flush();
}

impl Opened<'_> {
    /// Answers the container in the site's place until either side is done
    pub fn relay(&self, client: UnixStream, first: TcpStream, dial: &dyn Fn() -> Result<TcpStream>) {
        let Ok(plain) = client.try_clone() else { return };
        let _ = plain.set_read_timeout(Some(Duration::from_secs(30)));
        let Ok(acceptor) = self.authority.acceptor(self.host) else { return };
        let mut client = match acceptor.accept(client) {
            Ok(client) => Wire::new(client),
            Err(error) => {
                if matches!(error, HandshakeError::Failure(_)) {
                    (self.told)(Event::Distrust);
                }
                return;
            }
        };
        let _ = plain.set_read_timeout(None);
        let mut first = Some(first);
        let mut site: Option<Wire<SslStream<TcpStream>>> = None;
        while self.one(&mut client, &mut site, &mut first, dial) {}
        // What the container still sends is read and dropped for a moment, or it could lose the answer that says why
        let _ = client.stream.shutdown();
        let _ = plain.shutdown(Shutdown::Write);
        let _ = plain.set_read_timeout(Some(Duration::from_secs(2)));
        let (mut plain, mut rest, mut dropped) = (plain, [0u8; 16384], 0);
        while dropped < 4 << 20 {
            match plain.read(&mut rest) {
                Ok(count) if count > 0 => dropped += count,
                _ => break,
            }
        }
    }

    fn connect(&self, tcp: TcpStream) -> std::result::Result<Wire<SslStream<TcpStream>>, String> {
        let _ = tcp.set_read_timeout(Some(SILENCE));
        self.authority.out.connect(self.host, tcp).map(Wire::new).map_err(|error| error.to_string())
    }

    /// One request and its answer. Whether another can follow
    fn one(&self, client: &mut Wire<impl Read + Write>, site: &mut Option<Wire<SslStream<TcpStream>>>, first: &mut Option<TcpStream>, dial: &dyn Fn() -> Result<TcpStream>) -> bool {
        let head = match client.until(b"\r\n\r\n", MAX_HEAD) {
            Ok(Some(head)) => head,
            Ok(None) => return false,
            Err(error) => {
                if error.kind() == ErrorKind::InvalidData {
                    say(&mut client.stream, "431 Request Header Fields Too Large", "Amethystora: this request's head is too long.");
                }
                return false;
            }
        };
        let mut request = match Request::parse(&head, self.host) {
            Ok(request) => request,
            Err(why) => {
                say(&mut client.stream, "400 Bad Request", &format!("Amethystora: this sandbox does not send that to {}: {why}.", self.host));
                return false;
            }
        };
        if (self.read)() && !request.reads() {
            (self.told)(Event::Change);
            say(&mut client.stream, "403 Forbidden", &format!(
                "Amethystora: this project may read {}, not change it. The person who started this agent decides that: say what you wanted to change, and do not look for another way.", self.host
            ));
            return false;
        }
        let given = request.give(self.stands);
        let mut needles: Vec<Vec<u8>> = self.stands.iter().map(|stand| stand.real.as_bytes().to_vec()).chain(given).filter(|needle| needle.len() >= 8).collect();
        needles.dedup();
        // The connection of the request before, where the site still holds its end
        if site.as_ref().is_some_and(|site| site.at != site.held.len() || site.stream.ssl().pending() > 0 || !still(site.stream.get_ref())) {
            *site = None;
        }
        if site.is_none() {
            let tcp = match first.take().filter(still) {
                Some(tcp) => Ok(tcp),
                None => dial(),
            };
            match tcp.map_err(|error| error.to_string()).and_then(|tcp| self.connect(tcp)) {
                Ok(open) => *site = Some(open),
                Err(why) => {
                    say(&mut client.stream, "502 Bad Gateway", &format!("Amethystora: {} could not be reached safely ({why}).", self.host));
                    return false;
                }
            }
        }
        let Some(open) = site.as_mut() else { return false };
        if all(&request.fields, "expect").next().is_some() && (client.stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() || client.stream.flush().is_err()) {
            return false;
        }
        let last = has_word(&request.fields, "connection", "close");
        request.fields.retain(|(name, _)| !["expect", "proxy-authorization", "proxy-connection"].contains(&name.to_ascii_lowercase().as_str()));
        let sent = open.stream.write_all(&head_bytes(&format!("{} {} HTTP/1.1", request.method, request.target), &request.fields)).and_then(|_| open.stream.flush());
        // A site may answer before it has read everything, and stop reading: its answer is still wanted
        let stopped = sent.is_err() || match carry(client, &mut open.stream, request.body, &mut Sieve::default()) {
            Ok(()) => false,
            Err(Broken::To) => true,
            Err(_) => return false,
        };
        let answered = self.answer(client, open, &request.method, needles);
        if !answered || last || stopped {
            *site = None;
        }
        answered && !last && !stopped
    }

    /// The site's answer, passed on. Whether the connection can go on
    fn answer(&self, client: &mut Wire<impl Read + Write>, site: &mut Wire<impl Read>, method: &str, needles: Vec<Vec<u8>>) -> bool {
        let shown = |bytes: &[u8]| needles.iter().any(|needle| bytes.windows(needle.len()).any(|window| window == needle));
        loop {
            let answer = site.until(b"\r\n\r\n", MAX_HEAD).ok().flatten().ok_or("it closed the connection").and_then(|head| Answer::parse(&head, method));
            let answer = match answer {
                Ok(answer) if answer.code != 101 => answer,
                _ => {
                    say(&mut client.stream, "502 Bad Gateway", &format!("Amethystora: {} gave no answer that can be passed on.", self.host));
                    return false;
                }
            };
            let head = head_bytes(&answer.first, &answer.fields);
            if shown(&head) {
                (self.told)(Event::Shown);
                say(&mut client.stream, "502 Bad Gateway", &format!("Amethystora: {}'s answer had the token itself in it, so it was not passed on.", self.host));
                return false;
            }
            if client.stream.write_all(&head).and_then(|_| client.stream.flush()).is_err() {
                return false;
            }
            // 100 and 103 come before the answer itself
            if answer.code < 200 {
                continue;
            }
            return match carry(site, &mut client.stream, answer.body, &mut Sieve { needles, waiting: Vec::new() }) {
                Ok(()) => answer.stays,
                Err(broken) => {
                    if broken == Broken::Token {
                        (self.told)(Event::Shown);
                    }
                    false
                }
            };
        }
    }
}

/// Whether the other side still holds a connection on which nothing is due
fn still(tcp: &TcpStream) -> bool {
    if tcp.set_nonblocking(true).is_err() {
        return false;
    }
    let quiet = matches!(tcp.peek(&mut [0u8; 1]), Err(error) if error.kind() == ErrorKind::WouldBlock);
    tcp.set_nonblocking(false).is_ok() && quiet
}

#[cfg(test)]
#[path = "opened_tests.rs"]
mod tests;
