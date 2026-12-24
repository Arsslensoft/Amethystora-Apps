//! The page this computer serves for a few minutes, on the network it just joined, to a phone that scanned its second code: the phone's
//! language and time zone, read by the phone's own browser, sent back with one press.
//!
//! It is as small as a server can be and still be safe to leave open on a home network for those minutes:
//! - one thread, one connection at a time, each with one deadline of two seconds for the whole request (not for each read, which a trickle
//!   would stretch), and a size (eight kilobytes of request, a body of at most a kilobyte), so that nothing a stranger sends costs more than
//!   a moment; dropping the server shuts the connection it is in and frees the port;
//! - the address holds a random token (128 bits), checked in constant time; any other path is the same plain 404. The token travels in clear
//!   text on the network, so the answer is taken only from the address that loaded the page, once, and twenty wrong guesses at the token (a
//!   path shaped like one that is not it) end the server: a browser's favicon request or an idle connection counts for nothing;
//! - what comes back is checked against what this computer has (its installed locales, its time zones) and nothing else is kept: it is
//!   never written to a file, and nothing is echoed into a page;
//! - the page has a content-security-policy that allows only its own script (by a nonce made for each answer) and sends the form to
//!   itself, and is never cached.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const MAX_REQUEST: usize = 8192;
const MAX_BODY: usize = 1024;
const MOST_BAD: u32 = 20;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
/// A connection that has sent nothing in this long is let go: browsers open sockets they do not use
const FIRST_BYTE: Duration = Duration::from_millis(1500);
/// Connections read at once: an idle one costs a quarter of the page's time, not all of it
const WORKERS: usize = 4;

/// What the phone chose, each only when this computer has it
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chosen {
    pub locale: Option<String>,
    pub zone: Option<String>,
    /// The address that loaded the page and sent the answer, for the window to say
    pub from: IpAddr,
}

/// What this computer has: its locales (`fr_FR.UTF-8`) and its time zones (`Europe/Paris`)
#[derive(Clone, Default)]
pub struct Lists {
    pub locales: HashSet<String>,
    pub zones: HashSet<String>,
}

/// 128 random bits as hexadecimal, or none if the system has no randomness (then there is no page)
pub fn token() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A phone's language tag (`fr-FR`, `pt-BR`, `zh-Hans-CN`, `en`) as one of this computer's locales: the tag's own region when it has it,
/// else the first it has of that language
pub fn locale_for(tag: &str, locales: &HashSet<String>) -> Option<String> {
    if tag.len() > 35 || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return None;
    }
    let mut parts = tag.split(['-', '_']);
    let language = parts.next()?.to_ascii_lowercase();
    if !(2..=3).contains(&language.len()) || !language.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    let region = parts.find(|p| (p.len() == 2 && p.bytes().all(|b| b.is_ascii_alphabetic())) || (p.len() == 3 && p.bytes().all(|b| b.is_ascii_digit())));
    if let Some(region) = region {
        let own = format!("{language}_{}.UTF-8", region.to_ascii_uppercase());
        if locales.contains(&own) {
            return Some(own);
        }
    }
    let prefix = format!("{language}_");
    locales.iter().filter(|l| l.starts_with(&prefix) && l.ends_with(".UTF-8")).min().cloned()
}

pub fn zone_ok(zone: &str, zones: &HashSet<String>) -> bool {
    zone.len() <= 64 && zone.bytes().all(|b| b.is_ascii_alphanumeric() || b"_+-/".contains(&b)) && zones.contains(zone)
}

fn hex(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|d| d as u8)
}

/// One field of a url-encoded form, decoded; `None` for a missing one or one that is not text
fn field(body: &str, name: &str) -> Option<String> {
    for pair in body.split('&') {
        let (key, value) = pair.split_once('=')?;
        if key != name {
            continue;
        }
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            match bytes[at] {
                b'+' => out.push(b' '),
                b'%' => {
                    out.push(hex(*bytes.get(at + 1)?)? * 16 + hex(*bytes.get(at + 2)?)?);
                    at += 2;
                }
                b => out.push(b),
            }
            at += 1;
        }
        return String::from_utf8(out).ok();
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
struct Request {
    method: String,
    path: String,
    form: bool,
    body: String,
}

/// The request line, whether the body is a url-encoded form, and the body. `None` for what is not a request this serves.
fn parse(head: &str, body: &[u8]) -> Option<Request> {
    let mut lines = head.split("\r\n");
    let mut line = lines.next()?.split(' ');
    let (method, path, version) = (line.next()?, line.next()?, line.next()?);
    if !version.starts_with("HTTP/1.") || line.next().is_some() || path.len() > 200 || !path.starts_with('/') {
        return None;
    }
    let form = lines.any(|l| l.to_ascii_lowercase().replace(' ', "").starts_with("content-type:application/x-www-form-urlencoded"));
    Some(Request { method: method.to_string(), path: path.to_string(), form, body: String::from_utf8_lossy(body).into_owned() })
}

fn page(nonce: &str, token: &str) -> String {
    format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>Language and time</title>\
<style>body{{font:17px system-ui,sans-serif;margin:1.2em;max-width:30em}}button{{font:inherit;padding:.7em 1.2em;margin-top:1em}}dt{{color:#666;margin-top:.8em}}dd{{margin:0;font-weight:600}}</style>\
<h1>Language and time</h1><p>This sends your phone's language and time zone to the computer you are setting up. Nothing else leaves the phone.</p>\
<dl><dt>Language</dt><dd id=l>…</dd><dt>Time zone</dt><dd id=z>…</dd></dl>\
<form method=post action=\"/{token}/send\"><input type=hidden name=lang id=lang><input type=hidden name=tz id=tz><button>Send to the computer</button></form>\
<noscript><p>This page needs JavaScript to read the phone's settings.</p></noscript>\
<script nonce=\"{nonce}\">var l=navigator.language||'',z='';try{{z=Intl.DateTimeFormat().resolvedOptions().timeZone||''}}catch(e){{}}\
document.getElementById('l').textContent=l;document.getElementById('z').textContent=z;document.getElementById('lang').value=l;document.getElementById('tz').value=z;</script>"
    )
}

const DONE: &str = "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>Done</title>\
<body style=\"font:17px system-ui,sans-serif;margin:1.2em\"><h1>Sent</h1><p>The computer has your language and time zone. You can close this page.</p>";

fn reply(status: &str, body: &str, nonce: Option<&str>) -> Vec<u8> {
    let script = nonce.map(|n| format!("script-src 'nonce-{n}'")).unwrap_or_else(|| "script-src 'none'".into());
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; {script}; form-action 'self'; base-uri 'none'\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// What the server has to remember between requests
pub struct State {
    token: String,
    lists: Lists,
    /// The address that loaded the page: the only one whose answer is taken
    first: Option<IpAddr>,
    taken: bool,
    bad: u32,
}

impl State {
    pub fn new(token: String, lists: Lists) -> State {
        State { token, lists, first: None, taken: false, bad: 0 }
    }

    /// Whether the server has had enough: the answer is taken, or too many wrong requests came
    pub fn finished(&self) -> bool {
        self.taken || self.bad >= MOST_BAD
    }

    /// The same plain answer to everything that is not for this page. `guess`: the path had the shape of the token and was not it.
    fn not_found(&mut self, guess: bool) -> (Vec<u8>, Option<Chosen>) {
        if guess {
            self.bad += 1;
        }
        (reply("404 Not Found", "<!doctype html><title>Not found</title><p>Not found.", None), None)
    }

    fn answer(&mut self, request: &Request, from: IpAddr) -> (Vec<u8>, Option<Chosen>) {
        let ours = request.path.strip_prefix('/').and_then(|rest| rest.split_once('/'));
        let Some((given, rest)) = ours else { return self.not_found(false) };
        if !same(given, &self.token) {
            return self.not_found(given.len() == self.token.len() && given.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        if self.taken {
            return self.not_found(false);
        }
        match (request.method.as_str(), rest) {
            // The page is served again to the phone that asks again, and to no other address
            ("GET", "") if self.first.is_none_or(|first| first == from) => {
                self.first = Some(from);
                let Some(nonce) = token() else { return self.not_found(false) };
                (reply("200 OK", &page(&nonce, &self.token), Some(&nonce)), None)
            }
            ("POST", "send") if self.first == Some(from) && request.form && request.body.len() <= MAX_BODY => {
                let locale = field(&request.body, "lang").and_then(|tag| locale_for(&tag, &self.lists.locales));
                let zone = field(&request.body, "tz").filter(|zone| zone_ok(zone, &self.lists.zones));
                if locale.is_none() && zone.is_none() {
                    return (reply("400 Bad Request", "<!doctype html><title>Not here</title><p>This computer has neither that language nor that time zone.", None), None);
                }
                self.taken = true;
                (reply("200 OK", DONE, None), Some(Chosen { locale, zone, from }))
            }
            _ => self.not_found(false),
        }
    }
}

/// One read, within what is left of the connection's time
fn read_within(stream: &mut TcpStream, end: Instant, first: bool, chunk: &mut [u8]) -> Option<usize> {
    let left = end.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())?;
    let left = if first { left.min(FIRST_BYTE) } else { left };
    stream.set_read_timeout(Some(left)).ok()?;
    match stream.read(chunk).ok()? {
        0 => None,
        count => Some(count),
    }
}

/// Reads one request: the head up to its blank line (at most 8 KiB), then the body it announces (at most 1 KiB), all of it within `IO_TIMEOUT`
fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let end = Instant::now() + IO_TIMEOUT;
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let found = loop {
        if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        if buffer.len() >= MAX_REQUEST {
            return None;
        }
        let count = read_within(stream, end, buffer.is_empty(), &mut chunk)?;
        buffer.extend_from_slice(&chunk[..count]);
    };
    let head = std::str::from_utf8(&buffer[..found]).ok()?;
    let length = head
        .split("\r\n")
        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().ok()))
        .unwrap_or(Some(0))?;
    if length > MAX_BODY {
        return None;
    }
    let mut body = buffer[found + 4..].to_vec();
    while body.len() < length {
        let count = read_within(stream, end, false, &mut chunk)?;
        body.extend_from_slice(&chunk[..count]);
        if body.len() > MAX_BODY {
            return None;
        }
    }
    body.truncate(length);
    parse(head, &body)
}

/// A running server, stopped when this is dropped
pub struct Server {
    stop: Arc<AtomicBool>,
    at: SocketAddr,
    /// The connections being read, so that dropping the server can cut them short
    current: Vec<Arc<Mutex<Option<TcpStream>>>>,
}

/// One connection to the server's own address for each worker waiting in `accept`: each sees the stop flag
fn wake(at: SocketAddr) {
    for _ in 0..WORKERS {
        let _ = TcpStream::connect_timeout(&at, Duration::from_millis(200));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for current in &self.current {
            if let Ok(current) = current.lock() {
                if let Some(stream) = current.as_ref() {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
            }
        }
        wake(self.at);
    }
}

type Callback<T> = Arc<Mutex<Option<Box<dyn FnOnce(T) + Send>>>>;

/// Serves on `listener` until the answer is taken, too many wrong guesses come, or the server is dropped (which frees the port). Four
/// workers read connections at once, and the one state behind a lock answers them. `on_chosen` runs once, on a worker's thread; `on_end`
/// runs when the last worker has ended, whichever way.
pub fn serve(listener: TcpListener, state: State, on_chosen: impl FnOnce(Chosen) + Send + 'static, on_end: impl FnOnce() + Send + 'static) -> Option<Server> {
    let at = listener.local_addr().ok()?;
    let stop = Arc::new(AtomicBool::new(false));
    let state = Arc::new(Mutex::new(state));
    let chosen_to: Callback<Chosen> = Arc::new(Mutex::new(Some(Box::new(on_chosen))));
    let ended_to: Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>> = Arc::new(Mutex::new(Some(Box::new(on_end))));
    let alive = Arc::new(AtomicUsize::new(WORKERS));
    let mut current = Vec::new();
    for _ in 0..WORKERS {
        let held: Arc<Mutex<Option<TcpStream>>> = Arc::default();
        current.push(held.clone());
        let (listener, flag, state, chosen_to, ended_to, alive) = (listener.try_clone().ok()?, stop.clone(), state.clone(), chosen_to.clone(), ended_to.clone(), alive.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let Ok(from) = stream.peer_addr().map(|peer| peer.ip()) else { continue };
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                if let Ok(mut current) = held.lock() {
                    *current = stream.try_clone().ok();
                }
                // Dropped between accepting and being kept: nothing to wait for
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                let (out, chosen, finished) = match read_request(&mut stream) {
                    Some(request) => match state.lock() {
                        Ok(mut state) => {
                            let (out, chosen) = state.answer(&request, from);
                            (out, chosen, state.finished())
                        }
                        Err(_) => break,
                    },
                    None => (reply("400 Bad Request", "<!doctype html><title>Bad request</title>", None), None, false),
                };
                let _ = stream.write_all(&out);
                let _ = stream.shutdown(std::net::Shutdown::Both);
                if let Ok(mut current) = held.lock() {
                    *current = None;
                }
                if let Some(chosen) = chosen {
                    let callback = chosen_to.lock().ok().and_then(|mut c| c.take());
                    if let Some(callback) = callback {
                        callback(chosen);
                    }
                }
                if finished {
                    // The others are waiting in accept: let them see that it is over
                    flag.store(true, Ordering::SeqCst);
                    if let Ok(at) = listener.local_addr() {
                        wake(at);
                    }
                    break;
                }
            }
            if alive.fetch_sub(1, Ordering::SeqCst) == 1 {
                let callback = ended_to.lock().ok().and_then(|mut c| c.take());
                if let Some(callback) = callback {
                    callback();
                }
            }
        });
    }
    Some(Server { stop, at, current })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn lists() -> Lists {
        Lists {
            locales: ["en_US.UTF-8", "fr_FR.UTF-8", "fr_CA.UTF-8", "pt_BR.UTF-8", "pt_PT.UTF-8", "ar_EG.UTF-8"].iter().map(|s| s.to_string()).collect(),
            zones: ["Europe/Paris", "America/Argentina/Buenos_Aires", "UTC", "Etc/GMT+5"].iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn a_phones_language_is_a_locale_here() {
        let l = lists().locales;
        assert_eq!(locale_for("fr-FR", &l).as_deref(), Some("fr_FR.UTF-8"));
        assert_eq!(locale_for("fr-CA", &l).as_deref(), Some("fr_CA.UTF-8"));
        assert_eq!(locale_for("pt-BR", &l).as_deref(), Some("pt_BR.UTF-8"));
        // No Swiss French here: the first French there is
        assert_eq!(locale_for("fr-CH", &l).as_deref(), Some("fr_CA.UTF-8"));
        assert_eq!(locale_for("ar", &l).as_deref(), Some("ar_EG.UTF-8"));
        assert_eq!(locale_for("en", &l).as_deref(), Some("en_US.UTF-8"));
        assert_eq!(locale_for("zh-Hans-CN", &l), None);
        for bad in ["", "f", "frfr", "fr-FR; rm -rf", "../etc", &"a".repeat(40), "fr_FR.UTF-8\n"] {
            assert_eq!(locale_for(bad, &l), None, "{bad:?}");
        }
    }

    #[test]
    fn zones_are_the_ones_here() {
        let z = lists().zones;
        assert!(zone_ok("Europe/Paris", &z) && zone_ok("Etc/GMT+5", &z) && zone_ok("UTC", &z));
        for bad in ["", "Europe/Atlantis", "../etc/passwd", "Europe/Paris\0", "Europe/Paris ", &"A/".repeat(40)] {
            assert!(!zone_ok(bad, &z), "{bad:?}");
        }
    }

    #[test]
    fn forms_decode_and_refuse() {
        assert_eq!(field("lang=fr-FR&tz=Europe%2FParis", "tz").as_deref(), Some("Europe/Paris"));
        assert_eq!(field("lang=a+b", "lang").as_deref(), Some("a b"));
        assert_eq!(field("lang=%zz", "lang"), None);
        assert_eq!(field("lang=%4", "lang"), None);
        assert_eq!(field("lang=%ff%fe", "lang"), None);
        assert_eq!(field("tz=x", "lang"), None);
    }

    #[test]
    fn tokens_are_long_and_different() {
        let (a, b) = (token().unwrap(), token().unwrap());
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert!(same(&a, &a) && !same(&a, &b) && !same(&a, "short"));
    }

    fn ask(at: SocketAddr, raw: &str) -> String {
        let mut stream = TcpStream::connect(at).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = stream.read_to_string(&mut out);
        out
    }

    fn post(token: &str, body: &str) -> String {
        format!("POST /{token}/send HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    }

    #[test]
    fn served_once_and_taken_once() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let token = token().unwrap();
        let (chosen_tx, chosen) = mpsc::channel();
        let (end_tx, ended) = mpsc::channel();
        let _server = serve(listener, State::new(token.clone(), lists()), move |c| chosen_tx.send(c).unwrap(), move || end_tx.send(()).unwrap()).unwrap();

        // A stranger who does not know the token learns nothing, and the page has its policy
        assert!(ask(at, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").starts_with("HTTP/1.1 404"));
        assert!(ask(at, &format!("GET /{}/ HTTP/1.1\r\n\r\n", "0".repeat(32))).starts_with("HTTP/1.1 404"));
        let got = ask(at, &format!("GET /{token}/ HTTP/1.1\r\nHost: x\r\nAccept-Language: fr\r\n\r\n"));
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        assert!(got.contains("Content-Security-Policy:") && got.contains("script-src 'nonce-") && got.contains("Cache-Control: no-store"));
        assert!(got.contains(&format!("action=\"/{token}/send\"")));
        // The nonce differs each time
        let again = ask(at, &format!("GET /{token}/ HTTP/1.1\r\n\r\n"));
        let nonce = |s: &str| s.split("nonce-").nth(1).unwrap().split('\'').next().unwrap().to_string();
        assert_ne!(nonce(&got), nonce(&again));
        // An answer this computer has nothing for is refused and not taken
        assert!(ask(at, &post(&token, "lang=tlh&tz=Mars%2FOlympus")).starts_with("HTTP/1.1 400"));
        assert!(chosen.try_recv().is_err());
        // A form that is not a form, or too large, is not taken
        assert!(!ask(at, &format!("POST /{token}/send HTTP/1.1\r\nContent-Length: 5\r\n\r\nlang=")).starts_with("HTTP/1.1 200"));
        assert!(!ask(at, &format!("POST /{token}/send HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 99999\r\n\r\n")).starts_with("HTTP/1.1 200"));
        // The real answer
        assert!(ask(at, &post(&token, "lang=fr-FR&tz=Europe%2FParis")).starts_with("HTTP/1.1 200"));
        assert_eq!(chosen.recv_timeout(Duration::from_secs(5)).unwrap(), Chosen { locale: Some("fr_FR.UTF-8".into()), zone: Some("Europe/Paris".into()), from: "127.0.0.1".parse().unwrap() });
        ended.recv_timeout(Duration::from_secs(5)).unwrap();
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 168, 1, last])
    }

    fn get(token: &str) -> Request {
        Request { method: "GET".into(), path: format!("/{token}/"), form: false, body: String::new() }
    }

    fn send(token: &str) -> Request {
        Request { method: "POST".into(), path: format!("/{token}/send"), form: true, body: "lang=fr-FR&tz=UTC".into() }
    }

    #[test]
    fn a_post_before_the_page_is_not_taken() {
        let token = "t".repeat(32);
        let mut state = State::new(token.clone(), lists());
        assert!(state.answer(&send(&token), ip(5)).1.is_none());
        assert!(!state.finished());
    }

    #[test]
    fn only_the_address_that_loaded_the_page_answers() {
        let token = "a".repeat(32);
        let mut state = State::new(token.clone(), lists());
        assert!(state.answer(&get(&token), ip(5)).0.starts_with(b"HTTP/1.1 200"));
        // Someone who saw the token in the air: not served, not answered, and not counted against the page
        assert!(state.answer(&get(&token), ip(9)).0.starts_with(b"HTTP/1.1 404"));
        assert!(state.answer(&send(&token), ip(9)).1.is_none());
        assert_eq!(state.bad, 0);
        // The phone may load it again, and answers
        assert!(state.answer(&get(&token), ip(5)).0.starts_with(b"HTTP/1.1 200"));
        let (_, chosen) = state.answer(&send(&token), ip(5));
        assert_eq!(chosen.unwrap().from, ip(5));
        assert!(state.finished());
    }

    #[test]
    fn only_guesses_at_the_token_count() {
        let mut state = State::new("a".repeat(32), lists());
        // What a browser and a stray connection ask for
        for path in ["/", "/favicon.ico", "/apple-touch-icon.png", "/nope/", "/robots.txt/", &format!("/{}/", "z".repeat(32)), &format!("/{}/", "b".repeat(31))] {
            for _ in 0..30 {
                state.answer(&Request { method: "GET".into(), path: path.to_string(), form: false, body: String::new() }, ip(7));
            }
        }
        assert!(!state.finished());
        for _ in 0..MOST_BAD {
            assert!(!state.finished());
            state.answer(&get(&"b".repeat(32)), ip(7));
        }
        assert!(state.finished());
    }

    #[test]
    fn requests_are_read_strictly() {
        assert!(parse("GET /x HTTP/1.1\r\nHost: a", b"").is_some());
        assert!(parse("GET /x", b"").is_none());
        assert!(parse("GET x HTTP/1.1", b"").is_none());
        assert!(parse("GET /x HTTP/2", b"").is_none());
        assert!(parse("GET /x HTTP/1.1 extra", b"").is_none());
        assert!(parse(&format!("GET /{} HTTP/1.1", "a".repeat(300)), b"").is_none());
    }

    #[test]
    fn dropping_the_server_ends_it() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (end_tx, ended) = mpsc::channel();
        let server = serve(listener, State::new("t".repeat(32), lists()), |_| {}, move || end_tx.send(()).unwrap()).unwrap();
        drop(server);
        ended.recv_timeout(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn a_trickle_is_cut_off_at_the_deadline_and_cannot_hold_the_page() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let token = token().unwrap();
        let (end_tx, ended) = mpsc::channel();
        let server = serve(listener, State::new(token.clone(), lists()), |_| {}, move || end_tx.send(()).unwrap()).unwrap();
        // A byte every 400 ms never finishes a request: the server refuses it two seconds after it began, whatever the pace
        let mut slow = TcpStream::connect(at).unwrap();
        let began = Instant::now();
        let mut cut = None;
        for _ in 0..12 {
            if slow.write_all(b"G").is_err() {
                cut = Some(began.elapsed());
                break;
            }
            std::thread::sleep(Duration::from_millis(400));
            slow.set_read_timeout(Some(Duration::from_millis(1))).unwrap();
            let mut byte = [0u8; 1];
            if matches!(slow.read(&mut byte), Ok(_)) {
                cut = Some(began.elapsed());
                break;
            }
        }
        assert!(cut.unwrap() < Duration::from_millis(3500), "{cut:?}");
        // And the phone, meanwhile or after, is served
        assert!(ask(at, &format!("GET /{token}/ HTTP/1.1\r\n\r\n")).starts_with("HTTP/1.1 200"));
        // Dropping the server while a slow client holds the thread ends the thread and frees the port
        let mut holding = TcpStream::connect(at).unwrap();
        holding.write_all(b"G").unwrap();
        std::thread::sleep(Duration::from_millis(200));
        drop(server);
        ended.recv_timeout(Duration::from_secs(2)).unwrap();
        // The thread has ended; its accepted socket closes as it unwinds, so the port is free within moments, not at once
        let freed = Instant::now();
        while let Err(error) = TcpListener::bind(at) {
            assert!(freed.elapsed() < Duration::from_secs(2), "the port stays taken: {error}");
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = holding.write_all(b"E");
    }

    #[test]
    fn idle_connections_do_not_queue_the_phone() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let token = token().unwrap();
        let _server = serve(listener, State::new(token.clone(), lists()), |_| {}, || {}).unwrap();
        // Eight sockets a browser opened and did not use (two turns of the four workers at 1.5 s), then the phone
        let idle: Vec<TcpStream> = (0..8).map(|_| TcpStream::connect(at).unwrap()).collect();
        let began = Instant::now();
        assert!(ask(at, &format!("GET /{token}/ HTTP/1.1\r\n\r\n")).starts_with("HTTP/1.1 200"));
        assert!(began.elapsed() < Duration::from_millis(4500), "{:?}", began.elapsed());
        drop(idle);
    }

    #[test]
    fn idle_connections_and_icons_do_not_end_the_page() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let token = token().unwrap();
        let _server = serve(listener, State::new(token.clone(), lists()), |_| {}, || {}).unwrap();
        for _ in 0..25 {
            let mut s = TcpStream::connect(at).unwrap();
            let _ = s.write_all(b"x\r\n\r\n");
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out);
        }
        for _ in 0..25 {
            assert!(ask(at, "GET /favicon.ico HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
        }
        assert!(ask(at, &format!("GET /{token}/ HTTP/1.1\r\n\r\n")).starts_with("HTTP/1.1 200"));
    }
}
