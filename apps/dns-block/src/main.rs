//! amethystora-dns-block: answers NXDOMAIN for the names under the suffixes of a list, over UDP and TCP, and refuses every
//! other (amethystora-dns-block.service, for `ame security anti-fingerprint`).
//!
//!   amethystora-dns-block --listen ADDRESS:PORT --domains FILE
//!
//! It opens no socket but the two it listens on and the one it tells systemd on that it is ready, and it writes down no name
//! it is asked. The list is read at the start, and again before an answer once the file is another one: its writer replaces it
//! by a rename, so the next question after that is answered from the new list, with no signal to wait for.

mod dns;

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixDatagram};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use dns::Blocklist;

/// More than any list a person keeps: what is past it is not read into memory
const LIST_BYTES: u64 = 1 << 20;
/// TCP clients at once. systemd-resolved asks over TCP only when UDP failed, so more than this is somebody holding them open
const CLIENTS: usize = 16;
/// How long a TCP client has for each question, from its first byte to its answer
const PATIENCE: Duration = Duration::from_secs(5);
/// A question is a name of 255 bytes and an OPT record; a longer message is cut, and so malformed
const MESSAGE: usize = 4096;

/// Which file was read: a rename puts another inode there, and a write changes its size or its times
type Stamp = (u64, u64, u64, i64, i64);

struct List {
    path: PathBuf,
    read: Mutex<(Option<Stamp>, Arc<Blocklist>)>,
}

impl List {
    fn open(path: PathBuf) -> io::Result<Self> {
        let (stamp, blocked) = Self::load(&path)?;
        Ok(Self {
            path,
            read: Mutex::new((Some(stamp), Arc::new(blocked))),
        })
    }

    fn stamp(file: &std::fs::Metadata) -> Stamp {
        (
            file.dev(),
            file.ino(),
            file.size(),
            file.ctime(),
            file.ctime_nsec(),
        )
    }

    fn load(path: &PathBuf) -> io::Result<(Stamp, Blocklist)> {
        let file = File::open(path)?;
        let stamp = Self::stamp(&file.metadata()?);
        if stamp.2 > LIST_BYTES {
            return Err(io::Error::other("the list is too long"));
        }
        let mut text = String::new();
        file.take(LIST_BYTES).read_to_string(&mut text)?;
        Ok((stamp, Blocklist::parse(&text)))
    }

    /// The list as it is now. One that is gone, or cannot be read, leaves the last one in use, and is looked for again
    fn current(&self) -> Arc<Blocklist> {
        let mut read = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        let now = std::fs::metadata(&self.path)
            .ok()
            .map(|file| Self::stamp(&file));
        if now.is_some()
            && now != read.0
            && let Ok((stamp, blocked)) = Self::load(&self.path)
        {
            *read = (Some(stamp), Arc::new(blocked));
        }
        Arc::clone(&read.1)
    }
}

fn serve_udp(socket: &UdpSocket, list: &List) -> io::Error {
    let mut buffer = [0; MESSAGE];
    let mut failed = 0;
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((length, from)) => {
                failed = 0;
                if let Some(answer) = dns::answer(&buffer[..length], &list.current()) {
                    // One that is gone before its answer is nobody's loss
                    let _ = socket.send_to(&answer, from);
                }
            }
            // An answer that found nobody comes back as an error of the next read: only a socket that is broken for good, which
            // systemd starts this again for, goes on failing
            Err(error) => {
                failed += 1;
                if failed > 100 {
                    return error;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// Reads until the buffer is full, within the deadline however few bytes come at a time
fn fill(stream: &mut TcpStream, buffer: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut have = 0;
    while have < buffer.len() {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut buffer[have..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(length) => have += length,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// The questions of one TCP client, each with its length before it, until it closes, says nothing or says something else
fn serve_client(mut stream: TcpStream, list: &List, patience: Duration) -> io::Result<()> {
    stream.set_write_timeout(Some(patience))?;
    loop {
        let deadline = Instant::now() + patience;
        let mut length = [0; 2];
        fill(&mut stream, &mut length, deadline)?;
        let mut message = vec![0; usize::from(u16::from_be_bytes(length))];
        if message.len() > MESSAGE {
            return Ok(());
        }
        fill(&mut stream, &mut message, deadline)?;
        let Some(answer) = dns::answer(&message, &list.current()) else {
            return Ok(());
        };
        // In one write, so that no reader sees a length with nothing after it
        let mut framed = (answer.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&answer);
        stream.write_all(&framed)?;
    }
}

/// Gives its place back however the client's thread ends
struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn serve_tcp(listener: &TcpListener, list: &Arc<List>, patience: Duration) {
    let clients = Arc::new(AtomicUsize::new(0));
    loop {
        let Ok((stream, _)) = listener.accept() else {
            // Out of files, or a client that left first: neither is helped by asking again at once
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        let place = Place(Arc::clone(&clients));
        if clients.fetch_add(1, Ordering::AcqRel) >= CLIENTS {
            continue;
        }
        let list = Arc::clone(list);
        // One that cannot be started drops the client, and its place with it
        let _ = thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let _place = place;
                let _ = serve_client(stream, &list, patience);
            });
    }
}

/// Tells systemd the sockets are there (sd_notify's READY=1), which is what ExecStartPost= waits for. Nobody to tell is not a fault
fn ready(socket: Option<&str>) -> io::Result<()> {
    let Some(path) = socket.filter(|path| !path.is_empty()) else {
        return Ok(());
    };
    let to = match path.strip_prefix('@') {
        Some(name) => UnixAddr::from_abstract_name(name)?,
        None => UnixAddr::from_pathname(path)?,
    };
    UnixDatagram::unbound()?
        .send_to_addr(b"READY=1", &to)
        .map(|_| ())
}

fn arguments(mut words: impl Iterator<Item = String>) -> Option<(SocketAddr, PathBuf)> {
    let (mut listen, mut domains) = (None, None);
    while let Some(word) = words.next() {
        match word.as_str() {
            "--listen" => listen = Some(words.next()?.parse().ok()?),
            "--domains" => domains = Some(PathBuf::from(words.next()?)),
            _ => return None,
        }
    }
    Some((listen?, domains?))
}

fn run(listen: SocketAddr, domains: PathBuf) -> io::Result<()> {
    let list = Arc::new(List::open(domains)?);
    let udp = UdpSocket::bind(listen)?;
    let tcp = TcpListener::bind(listen)?;
    println!("{} names blocked", list.current().len());
    let shared = Arc::clone(&list);
    thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || serve_tcp(&tcp, &shared, PATIENCE))?;
    ready(std::env::var("NOTIFY_SOCKET").ok().as_deref())?;
    Err(serve_udp(&udp, &list))
}

fn main() -> ExitCode {
    let Some((listen, domains)) = arguments(std::env::args().skip(1)) else {
        eprintln!("usage: amethystora-dns-block --listen ADDRESS:PORT --domains FILE");
        return ExitCode::from(64);
    };
    match run(listen, domains) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("amethystora-dns-block: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns::tests::{ask, code};

    const NXDOMAIN: u8 = 3;
    const REFUSED: u8 = 5;

    /// A folder of the test's own, gone with it
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "amethystora-dns-block-{}-{name}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        /// As the link's helper writes it: beside the list, then renamed over it
        fn write(&self, text: &str) -> PathBuf {
            let list = self.0.join("domains");
            std::fs::write(self.0.join("new"), text).unwrap();
            std::fs::rename(self.0.join("new"), &list).unwrap();
            list
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Both servers on loopback ports of their own
    fn start(list: PathBuf, patience: Duration) -> (SocketAddr, SocketAddr) {
        let list = Arc::new(List::open(list).unwrap());
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
        let shared = Arc::clone(&list);
        thread::spawn(move || serve_tcp(&tcp, &shared, patience));
        thread::spawn(move || serve_udp(&udp, &list));
        at
    }

    fn over_udp(at: SocketAddr, name: &str) -> u8 {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket.send_to(&ask(name, 1), at).unwrap();
        let mut buffer = [0; 512];
        let length = socket.recv(&mut buffer).unwrap();
        code(&buffer[..length])
    }

    fn client(at: SocketAddr) -> TcpStream {
        let stream = TcpStream::connect(at).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
    }

    fn over_tcp(stream: &mut TcpStream, name: &str) -> io::Result<u8> {
        let message = ask(name, 28);
        stream.write_all(&[&(message.len() as u16).to_be_bytes()[..], &message].concat())?;
        let mut length = [0; 2];
        stream.read_exact(&mut length)?;
        let mut answer = vec![0; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut answer)?;
        Ok(code(&answer))
    }

    #[test]
    fn answers_over_udp_and_tcp() {
        let folder = Folder::new("both");
        let (udp, tcp) = start(folder.write("ingest.sentry.io\n"), PATIENCE);
        assert_eq!(over_udp(udp, "o1.ingest.sentry.io"), NXDOMAIN);
        assert_eq!(over_udp(udp, "sentry.io"), REFUSED);
        // Two questions down one connection
        let mut stream = client(tcp);
        assert_eq!(
            over_tcp(&mut stream, "o1.ingest.sentry.io").unwrap(),
            NXDOMAIN
        );
        assert_eq!(over_tcp(&mut stream, "sentry.io").unwrap(), REFUSED);
        // What is no question is passed over, and the next one answered
        let noise = UdpSocket::bind("127.0.0.1:0").unwrap();
        noise.send_to(&[1, 2, 3], udp).unwrap();
        noise.send_to(&[0xff; 700], udp).unwrap();
        drop(noise);
        assert_eq!(over_udp(udp, "o1.ingest.sentry.io"), NXDOMAIN);
    }

    #[test]
    fn a_client_that_stalls_holds_nobody_up() {
        let folder = Folder::new("stall");
        let (_, tcp) = start(
            folder.write("ingest.sentry.io\n"),
            Duration::from_millis(400),
        );
        // One says nothing, one half a length, one a byte at a time that never makes a question in time
        let silent = client(tcp);
        let mut half = client(tcp);
        half.write_all(&[0]).unwrap();
        assert_eq!(
            over_tcp(&mut client(tcp), "x.ingest.sentry.io").unwrap(),
            NXDOMAIN
        );
        let mut slow = client(tcp);
        let started = Instant::now();
        slow.write_all(&[1, 0]).unwrap();
        while slow.write_all(&[0]).is_ok() && started.elapsed() < Duration::from_secs(4) {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "a byte at a time kept its place"
        );
        for mut stream in [silent, half] {
            assert_eq!(
                stream.read(&mut [0; 8]).unwrap_or(0),
                0,
                "one that stalled is let go"
            );
        }
    }

    #[test]
    fn a_crowd_is_bounded_and_its_places_come_back() {
        let folder = Folder::new("crowd");
        let (udp, tcp) = start(
            folder.write("ingest.sentry.io\n"),
            Duration::from_millis(500),
        );
        let crowd: Vec<TcpStream> = (0..CLIENTS + 8).map(|_| client(tcp)).collect();
        assert_eq!(
            over_udp(udp, "ingest.sentry.io"),
            NXDOMAIN,
            "UDP is not held up"
        );
        drop(crowd);
        let deadline = Instant::now() + Duration::from_secs(10);
        while over_tcp(&mut client(tcp), "ingest.sentry.io").ok() != Some(NXDOMAIN) {
            assert!(Instant::now() < deadline, "no place came back");
            thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn a_new_list_is_used_from_the_next_question() {
        let folder = Folder::new("renamed");
        let list = folder.write("one.example\n");
        let (udp, tcp) = start(list.clone(), PATIENCE);
        let mut stream = client(tcp);
        for round in 0..20 {
            let (on, off) = if round % 2 == 0 {
                ("two.example", "one.example")
            } else {
                ("one.example", "two.example")
            };
            folder.write(&format!("{on}\n"));
            assert_eq!(
                (over_udp(udp, on), over_udp(udp, off)),
                (NXDOMAIN, REFUSED),
                "UDP, round {round}"
            );
            assert_eq!(
                over_tcp(&mut stream, on).unwrap(),
                NXDOMAIN,
                "TCP, round {round}"
            );
        }
        // Gone, unreadable (a folder) or not text: the last one stays in use, and a good one is taken again
        folder.write("one.example\n");
        assert_eq!(over_udp(udp, "one.example"), NXDOMAIN);
        std::fs::remove_file(&list).unwrap();
        assert_eq!(over_udp(udp, "one.example"), NXDOMAIN);
        std::fs::create_dir(&list).unwrap();
        assert_eq!(over_udp(udp, "one.example"), NXDOMAIN);
        std::fs::remove_dir(&list).unwrap();
        std::fs::write(&list, [0xff, 0xfe]).unwrap();
        assert_eq!(over_udp(udp, "one.example"), NXDOMAIN);
        folder.write("three.example\n");
        assert_eq!(
            (over_udp(udp, "three.example"), over_udp(udp, "one.example")),
            (NXDOMAIN, REFUSED)
        );
    }

    #[test]
    fn says_it_is_ready_to_systemd() {
        let folder = Folder::new("ready");
        let path = folder.0.join("notify");
        let systemd = UnixDatagram::bind(&path).unwrap();
        systemd
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        ready(path.to_str()).unwrap();
        let mut said = [0; 32];
        let length = systemd.recv(&mut said).unwrap();
        assert_eq!(&said[..length], b"READY=1");
        // Its name in the abstract namespace, as a container's may be, and nobody to tell
        let name = format!("amethystora-dns-block-{}", std::process::id());
        let systemd =
            UnixDatagram::bind_addr(&UnixAddr::from_abstract_name(&name).unwrap()).unwrap();
        ready(Some(&format!("@{name}"))).unwrap();
        assert_eq!(systemd.recv(&mut said).unwrap(), 7);
        ready(None).unwrap();
        ready(Some("")).unwrap();
        assert!(ready(Some("/nonexistent/notify")).is_err());
    }

    #[test]
    fn reads_its_arguments_strictly() {
        let read = |words: &str| arguments(words.split_whitespace().map(String::from));
        let (listen, domains) = read("--listen 169.254.254.55:53 --domains /run/x").unwrap();
        assert_eq!(
            (listen.to_string().as_str(), domains.to_str()),
            ("169.254.254.55:53", Some("/run/x"))
        );
        for wrong in [
            "",
            "--listen 169.254.254.55:53",
            "--domains /run/x",
            "--listen x --domains y",
            "--listen",
            "--listen 127.0.0.1:53 --domains x --more",
        ] {
            assert!(read(wrong).is_none(), "{wrong}");
        }
        assert!(
            List::open(PathBuf::from("/nonexistent/domains")).is_err(),
            "no list at the start is a failure"
        );
    }
}
