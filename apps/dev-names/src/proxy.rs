//! `serve`: https://NAME.localhost, ended here and passed to the account's own program on 127.0.0.1:PORT. It listens on a unix
//! socket of the account's (systemd holds port 443 on the loopback addresses and forwards to it), takes HTTP/1.1 and WebSockets,
//! and asks the Vault for the certificate's key on the first connection of the session. Bounded: connections, the size of a
//! request's head, the time to send it and to handshake, and the time a connection may stay quiet.

use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use amethystora_vault_client::Refusal;
use openssl::error::ErrorStack;
use openssl::pkey::PKey;
use openssl::ssl::{
    AlpnError, HandshakeError, NameType, SniError, SslAcceptor, SslAcceptorBuilder, SslContext,
    SslMethod, SslMode, SslStream, select_next_proto,
};
use openssl::x509::X509;

use crate::names;
use crate::relay::{self, Side, Step, upstream};
use crate::text::tr;
use crate::vault;

const MOST_CONNECTIONS: usize = 128;
/// How long a browser may take to read why it is refused
const REFUSAL: Duration = Duration::from_secs(3);
/// A request's line and headers together
const MOST_HEAD: usize = 32 * 1024;
const HANDSHAKE: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(5 * 60);
/// A WebSocket may be quiet a long while
const IDLE_UPGRADED: Duration = Duration::from_secs(60 * 60);

pub struct Server {
    folder: PathBuf,
    /// None until the Vault gave the key; a refusal is remembered so that a page cannot make the prompt come back
    keys: Mutex<Keys>,
    open: AtomicUsize,
    told: AtomicBool,
}

enum Keys {
    Not,
    Refused,
    Ready(SslContext),
}

impl Server {
    pub fn new(folder: PathBuf) -> Server {
        Server {
            folder,
            keys: Mutex::new(Keys::Not),
            open: AtomicUsize::new(0),
            told: AtomicBool::new(false),
        }
    }

    /// Said once a session, to a person, not to a log
    fn tell(&self, text: &str) {
        eprintln!("amethystora-dev-names: {text}");
        if !self.told.swap(true, Ordering::Relaxed) {
            let _ = std::process::Command::new("/usr/bin/notify-send")
                .args(["--app-name=Amethystora", "--", &tr("Local names"), text])
                .spawn()
                .map(|mut child| child.wait());
        }
    }

    fn context(&self) -> Option<SslContext> {
        let mut keys = self
            .keys
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match &*keys {
            Keys::Ready(context) => return Some(context.clone()),
            Keys::Refused => return None,
            Keys::Not => {}
        }
        let Some(cert) = names::load_cert(&self.folder) else {
            self.tell(&tr(
                "There is no certificate yet. Make one with: ame dev name NAME PORT",
            ));
            return None;
        };
        let (key, chain) = match vault::key(Path::new(amethystora_vault_client::SOCKET), &cert.id) {
            Ok(got) => got,
            Err(why) => {
                if why == Refusal::Refused {
                    *keys = Keys::Refused;
                }
                self.tell(&vault::said(why));
                return None;
            }
        };
        match context_of(&key, chain.as_bytes()) {
            Ok(context) => {
                *keys = Keys::Ready(context.clone());
                Some(context)
            }
            Err(error) => {
                eprintln!("amethystora-dev-names: the certificate could not be used: {error}");
                None
            }
        }
    }
}

/// What every handshake starts on. It holds no certificate: only for a registered name is the Vault asked for the key and the
/// handshake moved to the ready context, so that a request for any other name never makes the Vault ask anything.
pub fn gate(server: Arc<Server>) -> Result<SslContext, ErrorStack> {
    let mut builder = acceptor()?;
    builder.set_servername_callback(move |ssl, _| {
        let asked = ssl.servername(NameType::HOST_NAME).and_then(names::short);
        if !asked.is_some_and(|short| {
            names::load(&server.folder)
                .iter()
                .any(|(name, _)| *name == short)
        }) {
            return Err(SniError::ALERT_FATAL);
        }
        let context = server.context().ok_or(SniError::ALERT_FATAL)?;
        ssl.set_ssl_context(&context)
            .map_err(|_| SniError::ALERT_FATAL)
    });
    Ok(builder.build().into_context())
}

/// TLS as this proxy speaks it, and HTTP/1.1 only
fn acceptor() -> Result<SslAcceptorBuilder, ErrorStack> {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
    builder.set_mode(SslMode::ENABLE_PARTIAL_WRITE | SslMode::ACCEPT_MOVING_WRITE_BUFFER);
    builder.set_alpn_select_callback(|_, offered| {
        select_next_proto(b"\x08http/1.1", offered).ok_or(AlpnError::NOACK)
    });
    Ok(builder)
}

/// The context with the leaf and chain in `chain` and its key
pub fn context_of(key: &[u8], chain: &[u8]) -> Result<SslContext, ErrorStack> {
    let mut builder = acceptor()?;
    let key = PKey::private_key_from_pem(key)?;
    let mut certs = X509::stack_from_pem(chain)?.into_iter();
    let leaf = certs.next().ok_or_else(ErrorStack::get)?;
    builder.set_certificate(&leaf)?;
    for cert in certs {
        builder.add_extra_chain_cert(cert)?;
    }
    builder.set_private_key(&key)?;
    builder.check_private_key()?;
    Ok(builder.build().into_context())
}

#[derive(Debug, PartialEq)]
pub struct Head {
    pub host: String,
    pub upgrade: bool,
}

/// The request's line and headers, ending in the empty line: one Host and nothing ambiguous, or nothing
pub fn head(bytes: &[u8]) -> Option<Head> {
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix("\r\n\r\n")?;
    let mut lines = text.split("\r\n");
    let request = lines.next()?;
    let mut words = request.split(' ');
    let (method, target, version) = (words.next()?, words.next()?, words.next()?);
    if words.next().is_some()
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
        || !(target.starts_with('/') || target == "*")
        || target.bytes().any(|b| !b.is_ascii_graphic() && b < 0x80)
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return None;
    }
    let (mut host, mut upgrade) = (None, false);
    for line in lines {
        let (name, value) = line.split_once(':')?;
        // A line that starts with a space folds into the one before, which proxies disagree about
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return None;
        }
        if name.eq_ignore_ascii_case("host") {
            if host.replace(value).is_some() {
                return None;
            }
        } else if name.eq_ignore_ascii_case("upgrade") {
            upgrade = true;
        }
    }
    let host = host?;
    let name = match host.rsplit_once(':') {
        Some((name, "443")) => name,
        Some(_) => return None,
        None => host,
    };
    Some(Head {
        host: name.to_ascii_lowercase(),
        upgrade,
    })
}

fn handshake(context: &SslContext, stream: UnixStream) -> Option<SslStream<UnixStream>> {
    stream.set_nonblocking(true).ok()?;
    let fd = stream.as_raw_fd();
    let end = Instant::now() + HANDSHAKE;
    let ssl = openssl::ssl::Ssl::new(context).ok()?;
    let mut attempt = ssl.accept(stream);
    loop {
        match attempt {
            Ok(done) => return Some(done),
            Err(HandshakeError::WouldBlock(mid)) => {
                let events = match mid.error().code() {
                    openssl::ssl::ErrorCode::WANT_WRITE => libc::POLLOUT,
                    _ => libc::POLLIN,
                };
                let left = end.checked_duration_since(Instant::now())?;
                if !relay::wait(&[(fd, events)], Some(left)).ok()? {
                    return None;
                }
                attempt = mid.handshake();
            }
            Err(_) => return None,
        }
    }
}

/// Everything up to the empty line, and whatever came after it in the same read
fn read_head(stream: &mut SslStream<UnixStream>) -> Option<(Vec<u8>, usize)> {
    let end = Instant::now() + HANDSHAKE;
    let mut got = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    loop {
        match stream.recv(&mut chunk).ok()? {
            Step::Done(count) => {
                let from = got.len().saturating_sub(3);
                got.extend_from_slice(&chunk[..count]);
                if let Some(at) = got[from..].windows(4).position(|w| w == b"\r\n\r\n") {
                    let length = from + at + 4;
                    return (length <= MOST_HEAD).then_some((got, length));
                }
                if got.len() >= MOST_HEAD {
                    return None;
                }
            }
            Step::Wait(events) => {
                let left = end.checked_duration_since(Instant::now())?;
                if !relay::wait(&[(Side::fd(stream), events)], Some(left)).ok()? {
                    return None;
                }
            }
            Step::End => return None,
        }
    }
}

fn answer(stream: &mut SslStream<UnixStream>, status: &str, text: &str) {
    let body = format!("{text}\n");
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.get_ref().set_nonblocking(false);
    let _ = stream.get_ref().set_write_timeout(Some(REFUSAL));
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.shutdown();
}

pub fn handle(server: &Server, context: &SslContext, stream: UnixStream) {
    let Some(mut client) = handshake(context, stream) else {
        return;
    };
    let Some(sni) = client
        .ssl()
        .servername(NameType::HOST_NAME)
        .and_then(names::short)
    else {
        return;
    };
    let Some((bytes, length)) = read_head(&mut client) else {
        return;
    };
    let Some(head) = head(&bytes[..length]) else {
        return answer(
            &mut client,
            "400 Bad Request",
            "This is not a request this proxy passes on.",
        );
    };
    // The name of the request is the name of the connection, so that one certificate cannot be used to reach another name's program
    let asked =
        names::short(&head.host).filter(|host| head.host.ends_with(names::SUFFIX) && *host == sni);
    let Some(port) = asked
        .and_then(|host| {
            names::load(&server.folder)
                .into_iter()
                .find(|(name, _)| *name == host)
        })
        .map(|(_, port)| port)
    else {
        return answer(
            &mut client,
            "421 Misdirected Request",
            "No such name is registered. See: ame dev names list",
        );
    };
    let Ok(mut up) = upstream(port) else {
        return answer(
            &mut client,
            "502 Bad Gateway",
            &format!("Nothing listens on port {port} of this computer."),
        );
    };
    if up.set_nonblocking(true).is_err() {
        return;
    }
    let idle = if head.upgrade { IDLE_UPGRADED } else { IDLE };
    let _ = relay::relay(&mut client, &mut up, &bytes, idle);
}

/// Accepts until the process is stopped. Only the account itself (and systemd's forwarder, which runs as it) is let in.
pub fn accept(server: Arc<Server>, listener: UnixListener) -> io::Result<()> {
    // SAFETY: getuid only reads
    let own = unsafe { libc::getuid() };
    let gate = gate(server.clone()).map_err(io::Error::other)?;
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("amethystora-dev-names: {error}");
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        if peer(&stream) != Some(own) || server.open.load(Ordering::Relaxed) >= MOST_CONNECTIONS {
            continue;
        }
        server.open.fetch_add(1, Ordering::Relaxed);
        let (theirs, context) = (server.clone(), gate.clone());
        let spawned = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                handle(&theirs, &context, stream);
                theirs.open.fetch_sub(1, Ordering::Relaxed);
            });
        if spawned.is_err() {
            server.open.fetch_sub(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

fn peer(stream: &UnixStream) -> Option<u32> {
    // SAFETY: a zeroed ucred is a valid one, and the length says how large it is
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the pointer and the length are of the same local
    let got = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast(),
            &raw mut length,
        )
    };
    (got == 0).then_some(credentials.uid)
}

/// The socket systemd hands over (amethystora-dev-names-proxy.socket)
fn inherited() -> Option<UnixListener> {
    let ours = std::env::var("LISTEN_PID").ok()?.parse::<u32>().ok()? == std::process::id();
    if !ours || std::env::var("LISTEN_FDS").ok()?.parse::<i32>().ok()? < 1 {
        return None;
    }
    // SAFETY: systemd's protocol puts the first socket at descriptor 3, and it is this process's alone
    Some(unsafe { UnixListener::from_raw_fd(3) })
}

pub fn serve() -> Result<(), String> {
    // The key is in this process's memory: no core file, and no other program of the account may read it
    // SAFETY: both only change this process
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::setrlimit(
            libc::RLIMIT_CORE,
            &libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            },
        );
    }
    let listener = inherited()
        .ok_or("serve is started by amethystora-dev-names-proxy.socket (ame dev names on)")?;
    accept(Arc::new(Server::new(names::folder())), listener).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests;
