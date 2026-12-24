//! The loop: the queue, the socket the shell and the commands talk to, and the clock, all in one thread. It sleeps
//! until one of them has something: there is a timeout only while a connection waits or a change is to be written.
//!
//! The socket takes lines of JSON. Who is on the other end is the kernel's word (SO_PEERCRED): questions are answered
//! only by the account's own GNOME Shell (its process's program), rules are read by their account or root and taken
//! away by root alone. A program of the account that can trace the shell could still answer for it: this is a question
//! to the person, not a wall against code already running as them.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::json;

use crate::desktop::Desktops;
use crate::diag::Diag;
use crate::engine::{Action, Answer, Engine, Mode};
use crate::names::Names;
use crate::nfq::{Packet, Queue};
use crate::watchdog::Watchdog;
use crate::who::{self, Machine};

pub const SOCKET: &str = "/run/amethystora-outbound/socket";
pub const STATE: &str = "/var/lib/amethystora/outbound";
pub const SHELL: &str = "/usr/bin/gnome-shell";

const MOST_CLIENTS: usize = 32;
const MOST_EACH: usize = 4;
const LONGEST_LINE: usize = 4096;
const MOST_UNSENT: usize = 2 << 20;
/// How long a change waits to be written, so that a burst of new records is one write
const SAVE_AFTER: Duration = Duration::from_secs(10);

/// Who is on the other end of a connection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    /// Its program is GNOME Shell
    pub shell: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    Shell,
    Answer { id: u64, verdict: Verdict },
    List { uid: Option<u32> },
    Forget { uid: u32, key: Option<String> },
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Once,
    Always,
    Block,
}

pub struct Client {
    stream: UnixStream,
    peer: Peer,
    input: Vec<u8>,
    output: Vec<u8>,
    listening: bool,
}

/// What one request asks of the engine, and what is said back to the one who asked. A request from someone who may not
/// make it does nothing.
pub fn handle(engine: &mut Engine, peer: Peer, request: Request, wall: u64) -> (Vec<Action>, Option<serde_json::Value>) {
    match request {
        Request::Shell if peer.shell && peer.uid != 0 => (engine.listener(peer.uid, true), None),
        Request::Answer { id, verdict } if peer.shell => {
            let answer = match verdict {
                Verdict::Once => Answer::Once,
                Verdict::Always => Answer::Always,
                Verdict::Block => Answer::Block,
            };
            (engine.answer(wall, peer.uid, id, answer), None)
        }
        Request::List { uid } => {
            let wanted = uid.unwrap_or(peer.uid);
            if wanted != peer.uid && peer.uid != 0 {
                return (Vec::new(), Some(json!({"error": "not yours"})));
            }
            let mode = if engine.mode == Mode::Ask { "ask" } else { "watch" };
            engine.store.reload(wanted);
            let account = engine.store.account(wanted, wall);
            account.expire(wall);
            (Vec::new(), Some(json!({"mode": mode, "rules": account.rules, "records": account.records})))
        }
        Request::Forget { uid, key } if peer.uid == 0 => {
            engine.forget(wall, uid, key.as_deref());
            (Vec::new(), Some(json!({"ok": true})))
        }
        _ => (Vec::new(), Some(json!({"error": "refused"}))),
    }
}

pub fn wall() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn option<T>(fd: RawFd, name: i32, value: &mut T) -> bool {
    let mut size = size_of::<T>() as libc::socklen_t;
    // SAFETY: the pointer and size are of the value
    unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, name, std::ptr::from_mut(value).cast(), &mut size) == 0 }
}

fn readable(fd: RawFd) -> bool {
    let mut poll = [libc::pollfd { fd, events: libc::POLLIN, revents: 0 }];
    // SAFETY: one entry, no wait
    unsafe { libc::poll(poll.as_mut_ptr(), 1, 0) > 0 }
}

/// Where a new connection goes
#[derive(Debug, PartialEq, Eq)]
pub enum Place {
    Free,
    /// In the stead of the one at this index
    Of(usize),
    None,
}

/// Each account has `MOST_EACH` places. The shell and root's commands are never kept out by anybody else: the
/// `MOST_CLIENTS` of the rest do not count them. An account can act under many numbers (its subordinate ids), so a
/// limit for each alone would not keep the places free.
pub fn place(clients: &[Peer], new: Peer) -> Place {
    let kept = |peer: &Peer| peer.shell || peer.uid == 0;
    if clients.iter().filter(|c| c.uid == new.uid).count() >= MOST_EACH {
        // Its own other connections give way to the shell
        return match clients.iter().position(|c| c.uid == new.uid && !c.shell) {
            Some(at) if new.shell => Place::Of(at),
            _ => Place::None,
        };
    }
    if !kept(&new) && clients.iter().filter(|c| !kept(c)).count() >= MOST_CLIENTS {
        return Place::None;
    }
    Place::Free
}

/// Who connected: its account, and whether its program is `shell`. The process is held by a descriptor while its
/// program is read, so that its number cannot have gone to another one meanwhile.
pub fn peer(stream: &UnixStream, shell: &Path) -> Option<Peer> {
    // SAFETY: plain data
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    if !option(stream.as_raw_fd(), libc::SO_PEERCRED, &mut cred) {
        return None;
    }
    // SO_PEERPIDFD (Linux 6.5)
    let mut pidfd: i32 = -1;
    let mut is_shell = false;
    if option(stream.as_raw_fd(), 77, &mut pidfd) && pidfd >= 0 {
        // SAFETY: the kernel just gave this descriptor to us
        let held = unsafe { OwnedFd::from_raw_fd(pidfd) };
        is_shell = std::fs::read_link(format!("/proc/{}/exe", cred.pid)).is_ok_and(|exe| exe == shell) && !readable(held.as_raw_fd());
    }
    Some(Peer { uid: cred.uid, shell: is_shell })
}

pub struct Server {
    queue: Queue,
    listener: UnixListener,
    signals: OwnedFd,
    engine: Engine,
    diag: Diag,
    machine: Machine,
    desktops: Desktops,
    names: Names,
    clients: Vec<Client>,
    watchdog: Watchdog,
    shell: PathBuf,
    dirty_since: Option<Instant>,
}

/// SIGTERM and SIGINT as a descriptor to poll
fn signals() -> io::Result<OwnedFd> {
    // SAFETY: a set initialised by sigemptyset, and plain calls on it
    let fd = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        libc::signalfd(-1, &set, libc::SFD_CLOEXEC)
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl Server {
    pub fn new(mode: Mode) -> io::Result<Server> {
        let signals = signals()?;
        let queue = Queue::bind()?;
        // Made under another name and moved into place once it can be connected to, which is what the shell watches for
        let new = format!("{SOCKET}.new");
        let _ = std::fs::remove_file(&new);
        let listener = UnixListener::bind(&new)?;
        // Anyone may connect: what each may ask is decided by who the kernel says they are
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o666))?;
        listener.set_nonblocking(true)?;
        std::fs::rename(&new, SOCKET)?;
        let mut names = Names::default();
        names.connect();
        let watchdog = Watchdog::from_environment();
        watchdog.ready();
        Ok(Server {
            queue,
            listener,
            signals,
            engine: Engine::new(mode, crate::state::Store::new(STATE.into())),
            diag: Diag::new(),
            machine: Machine::real(),
            desktops: Desktops::system(),
            names,
            clients: Vec::new(),
            watchdog,
            shell: SHELL.into(),
            dirty_since: None,
        })
    }

    fn timeout(&self) -> i32 {
        let watchdog = self.watchdog.tick().map(|tick| Instant::now() + tick);
        let next = [self.engine.deadline(), self.dirty_since.map(|since| since + SAVE_AFTER), watchdog].into_iter().flatten().min();
        // A millisecond more, so that the moment has passed when it wakes
        next.map_or(-1, |at| i32::try_from(at.saturating_duration_since(Instant::now()).as_millis() + 1).unwrap_or(i32::MAX))
    }

    /// Runs until told to stop, then lets every waiting connection go
    pub fn run(mut self) -> io::Result<()> {
        loop {
            self.watchdog.alive(Instant::now());
            let entry = |fd, events| libc::pollfd { fd, events, revents: 0 };
            let mut fds = vec![
                entry(self.signals.as_raw_fd(), libc::POLLIN),
                entry(self.queue.as_raw_fd(), libc::POLLIN),
                entry(self.listener.as_raw_fd(), libc::POLLIN),
                entry(self.names.fd().unwrap_or(-1), libc::POLLIN),
            ];
            let first_client = fds.len();
            fds.extend(self.clients.iter().map(|c| entry(c.stream.as_raw_fd(), libc::POLLIN | if c.output.is_empty() { 0 } else { libc::POLLOUT })));
            // SAFETY: the pointer and length are of the vector
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, self.timeout()) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if fds[0].revents != 0 {
                let actions = self.engine.let_all_go();
                self.apply(actions);
                self.engine.store.save();
                self.engine.store.flush();
                // Nothing is listening any more, and the shell is not left to try
                let _ = std::fs::remove_file(SOCKET);
                return Ok(());
            }
            // Names first: the answer to a lookup arrives before the connection that uses it
            self.names.read(self.machine.sole_person());
            if fds[1].revents != 0 {
                let packets = self.queue.read()?;
                // The answer to a lookup that came while the packets were read is theirs too
                self.names.connect();
                self.names.read(self.machine.sole_person());
                self.machine.batch();
                self.diag.batch();
                for packet in packets {
                    self.packet(packet);
                }
            }
            // Clients by their descriptor: one that goes while others are served moves none of the rest
            let ready: Vec<(RawFd, i16)> = fds[first_client..].iter().filter(|f| f.revents != 0).map(|f| (f.fd, f.revents)).collect();
            for (fd, events) in ready {
                if events & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                    self.serve(fd);
                }
                if events & libc::POLLOUT != 0 {
                    self.flush(fd);
                }
            }
            if fds[2].revents != 0 {
                self.accept();
            }
            let actions = self.engine.tick(Instant::now());
            self.apply(actions);
            if self.engine.store.is_dirty() {
                let since = *self.dirty_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= SAVE_AFTER {
                    self.engine.store.save();
                    self.dirty_since = None;
                }
            }
        }
    }

    fn packet(&mut self, packet: Packet) {
        let (Some(flow), Some(uid)) = (packet.flow, packet.uid) else {
            self.queue.verdict(packet.id, true, None);
            return;
        };
        let who = self
            .diag
            .find(&flow, uid)
            .and_then(|found| self.machine.holder(found.inode, uid, found.cgroup))
            .map_or_else(who::gone, |facts| who::identify(&facts, &self.desktops));
        let destination = flow.dst.to_canonical();
        let host = self.names.get(uid, &destination).map(str::to_string).unwrap_or_else(|| destination.to_string());
        let actions = self.engine.packet(Instant::now(), wall(), uid, packet.id, packet.mark, flow, &who, &host);
        self.apply(actions);
    }

    fn apply(&mut self, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Accept { id, mark } => self.queue.verdict(id, true, mark),
                Action::Drop { id } => self.queue.verdict(id, false, None),
                Action::Ask { uid, card } => self.tell(uid, &json!({"event": "ask", "card": card})),
                Action::Gone { uid, question } => self.tell(uid, &json!({"event": "gone", "id": question})),
            }
        }
    }

    /// To the account's listening shells
    fn tell(&mut self, uid: u32, message: &serde_json::Value) {
        let mut line = message.to_string().into_bytes();
        line.push(b'\n');
        let fds: Vec<RawFd> = self.clients.iter_mut().filter(|c| c.listening && c.peer.uid == uid).map(|c| {
            c.output.extend_from_slice(&line);
            c.stream.as_raw_fd()
        }).collect();
        for fd in fds {
            self.flush(fd);
        }
    }

    fn client(&mut self, fd: RawFd) -> Option<&mut Client> {
        self.clients.iter_mut().find(|c| c.stream.as_raw_fd() == fd)
    }

    fn flush(&mut self, fd: RawFd) {
        let Some(client) = self.client(fd) else { return };
        match client.stream.write(&client.output) {
            Ok(written) => {
                client.output.drain(..written);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return self.close(fd),
        }
        // One that asks and does not read what it is told is let go of, so that nothing piles up
        if self.client(fd).is_some_and(|client| client.output.len() > MOST_UNSENT) {
            self.close(fd);
        }
    }

    fn accept(&mut self) {
        let Ok((stream, _)) = self.listener.accept() else { return };
        let Some(peer) = peer(&stream, &self.shell) else { return };
        let others: Vec<Peer> = self.clients.iter().map(|c| c.peer).collect();
        match place(&others, peer) {
            Place::Free => {}
            Place::Of(at) => self.close(self.clients[at].stream.as_raw_fd()),
            Place::None => return,
        }
        if stream.set_nonblocking(true).is_err() {
            return;
        }
        self.clients.push(Client { stream, peer, input: Vec::new(), output: Vec::new(), listening: false });
    }

    fn close(&mut self, fd: RawFd) {
        let Some(at) = self.clients.iter().position(|c| c.stream.as_raw_fd() == fd) else { return };
        let client = self.clients.remove(at);
        let uid = client.peer.uid;
        // The screen locked, or the shell went: nobody is left to ask
        if client.listening && !self.clients.iter().any(|c| c.listening && c.peer.uid == uid) {
            let actions = self.engine.listener(uid, false);
            self.apply(actions);
        }
    }

    fn serve(&mut self, fd: RawFd) {
        let mut chunk = [0u8; LONGEST_LINE];
        let Some(client) = self.client(fd) else { return };
        match client.stream.read(&mut chunk) {
            Ok(0) => return self.close(fd),
            Ok(read) => client.input.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
            Err(_) => return self.close(fd),
        }
        loop {
            let Some(client) = self.client(fd) else { return };
            let Some(end) = client.input.iter().position(|b| *b == b'\n') else {
                if client.input.len() > LONGEST_LINE {
                    self.close(fd);
                }
                return;
            };
            let line: Vec<u8> = client.input.drain(..=end).collect();
            let peer = client.peer;
            let Ok(request) = serde_json::from_slice::<Request>(&line) else { return self.close(fd) };
            if request == Request::Shell && peer.shell {
                client.listening = true;
                // A session began or was unlocked: what is kept is checked to be this account's still
                self.engine.store.reload(peer.uid);
            }
            let forgets = matches!(request, Request::Forget { .. });
            let (actions, reply) = handle(&mut self.engine, peer, request, wall());
            if let Some(reply) = reply {
                if let Some(client) = self.client(fd) {
                    client.output.extend_from_slice(reply.to_string().as_bytes());
                    client.output.push(b'\n');
                }
                // A change asked for is on the disk before it is said done
                if forgets {
                    self.engine.store.save();
                    self.engine.store.flush();
                }
                self.flush(fd);
            }
            self.apply(actions);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Store;

    fn engine() -> Engine {
        let folder = std::env::temp_dir().join(format!("outbound-server-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&folder);
        let mut store = Store::new(folder);
        store.whose = |_| crate::state::Whose::Named("ana".into());
        Engine::new(Mode::Ask, store)
    }

    fn parse(line: &str) -> Option<Request> {
        serde_json::from_str(line).ok()
    }

    #[test]
    fn nobody_keeps_an_accounts_shell_out() {
        let program = |uid| Peer { uid, shell: false };
        let shell = |uid| Peer { uid, shell: true };
        let mut full: Vec<Peer> = Vec::new();
        // One person under many numbers, four idle connections each
        for uid in 100_000..100_008 {
            for _ in 0..MOST_EACH {
                assert_eq!(place(&full, program(uid)), Place::Free);
                full.push(program(uid));
            }
            assert_eq!(place(&full, program(uid)), Place::None, "no more than its share");
        }
        assert_eq!(place(&full, program(100_009)), Place::None);
        assert_eq!(place(&full, shell(1000)), Place::Free);
        assert_eq!(place(&full, program(0)), Place::Free);
        // And the account's own other programs give way to its shell
        let own = vec![program(1000); MOST_EACH];
        assert_eq!(place(&own, shell(1000)), Place::Of(0));
        assert_eq!(place(&own, program(1000)), Place::None);
        assert_eq!(place(&[shell(1000); MOST_EACH], shell(1000)), Place::None);
    }

    #[test]
    fn only_the_lines_of_the_protocol_are_requests() {
        assert_eq!(parse("{\"op\":\"shell\"}"), Some(Request::Shell));
        assert_eq!(parse("{\"op\":\"answer\",\"id\":3,\"verdict\":\"block\"}"), Some(Request::Answer { id: 3, verdict: Verdict::Block }));
        for bad in ["", "{}", "[1]", "{\"op\":\"answer\",\"id\":-1,\"verdict\":\"once\"}", "{\"op\":\"answer\",\"id\":1,\"verdict\":\"yes\"}", "{\"op\":\"forget\",\"uid\":1,\"extra\":2}", "{\"op\":\"stop\"}"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_the_shell_answers_only_root_forgets_and_an_account_reads_its_own() {
        let mut e = engine();
        let shell = Peer { uid: 1000, shell: true };
        let program = Peer { uid: 1000, shell: false };
        let other = Peer { uid: 1001, shell: false };
        let refused = |reply: Option<serde_json::Value>| reply.is_some_and(|r| r.get("error").is_some());

        assert!(refused(handle(&mut e, program, Request::Shell, 0).1), "a program of the account cannot listen");
        assert!(refused(handle(&mut e, program, Request::Answer { id: 1, verdict: Verdict::Always }, 0).1), "or answer");
        assert!(refused(handle(&mut e, shell, Request::Forget { uid: 1000, key: None }, 0).1), "only root forgets");
        assert!(refused(handle(&mut e, program, Request::Forget { uid: 1000, key: None }, 0).1));
        assert!(refused(handle(&mut e, other, Request::List { uid: Some(1000) }, 0).1), "another account's");
        assert_eq!(handle(&mut e, program, Request::List { uid: None }, 0).1.unwrap()["mode"], "ask");

        e.store.account(1000, 0).set_rule("k", "K", false);
        let root = Peer { uid: 0, shell: false };
        assert_eq!(handle(&mut e, root, Request::List { uid: Some(1000) }, 0).1.unwrap()["rules"][0]["key"], "k");
        handle(&mut e, root, Request::Forget { uid: 1000, key: Some("k".into()) }, 0);
        assert!(e.store.account(1000, 0).rules.is_empty());
    }

    #[test]
    fn the_peer_is_who_the_kernel_says_and_the_shell_is_a_program() {
        let (one, _two) = UnixStream::pair().unwrap();
        let exe = std::env::current_exe().unwrap();
        // SAFETY: no arguments
        let uid = unsafe { libc::getuid() };
        assert_eq!(peer(&one, &exe), Some(Peer { uid, shell: true }));
        assert_eq!(peer(&one, Path::new("/usr/bin/gnome-shell")), Some(Peer { uid, shell: false }));
    }
}
