//! amethystora-safe-room-service: opens a safe room for the person at the screen, holds it there, watches it and ends it.
//!
//!   amethystora-safe-room-service            run (amethystora-safe-room-service.service, started by its socket)
//!   amethystora-safe-room-service release    put the screen back: the room's unit runs it however the room ends
//!   amethystora-safe-room-service copy       as the person: a file they bring in, from standard input to standard output
//!   amethystora-safe-room-service write      as the person: an encrypted archive on standard input, into their Downloads
//!
//! It is gone again half a minute after nothing needs it. A connection has a thread of its own, and the person's programs and the room
//! each have a number of them that the other cannot take.

use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::ExitCode;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use amethystora_safe_room_service::room::{self, Rooms};
use amethystora_safe_room_service::{bring, save, seat, wire};

/// Connections at once: of the room, of everybody else, and of one account among them
const MOST_ROOM: usize = 8;
const MOST: usize = 16;
const MOST_EACH: usize = 4;
const PATIENCE: Duration = Duration::from_secs(5);
const LEAVES_AFTER: Duration = Duration::from_secs(30);
/// systemd's first handed descriptor
const HANDED: i32 = 3;

/// The accounts with a connection open, each as often as it has one
static CONNECTED: Mutex<Vec<u32>> = Mutex::new(Vec::new());

fn connected() -> MutexGuard<'static, Vec<u32>> {
    CONNECTED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A place for one more connection of this account, if it may have one. `here`: somebody is logged in to it. The accounts of a person's
/// containers have numbers of their own, and would each count as one more person.
fn enter(connected: &mut Vec<u32>, uid: u32, room: u32, here: bool) -> bool {
    let own = connected.iter().filter(|other| **other == uid).count();
    let others = connected.iter().filter(|other| **other != room).count();
    // The room, or an account a person logs in to
    let may = if uid == room { own < MOST_ROOM } else { uid >= 1000 && here && own < MOST_EACH && others < MOST };
    if may {
        connected.push(uid);
    }
    may
}

fn leave(uid: u32) {
    let mut connected = connected();
    if let Some(at) = connected.iter().position(|other| *other == uid) {
        connected.swap_remove(at);
    }
}

/// Asked of the name service in this process: `release` depends on no other program for it
fn room_uid() -> Option<u32> {
    let name = std::ffi::CString::new(wire::ACCOUNT).ok()?;
    // SAFETY: a NUL-terminated name, and one field read at once, before any other thread exists
    let uid = unsafe {
        let entry = libc::getpwnam(name.as_ptr());
        if entry.is_null() { None } else { Some((*entry).pw_uid) }
    };
    uid.filter(|uid| *uid != 0)
}

fn serve(rooms: &'static Rooms, mut stream: UnixStream, uid: u32, room: u64) -> std::io::Result<()> {
    stream.set_write_timeout(Some(PATIENCE))?;
    let (line, file) = wire::read_line(&stream, PATIENCE)?;
    let bad = r#"{"ok":false,"why":"bad-request"}"#;
    if uid == rooms.uid {
        return match serde_json::from_slice(&line) {
            Ok(request) => rooms.room_asks(&mut stream, room, request),
            Err(_) => wire::send_line(&stream, bad, None),
        };
    }
    let answer = serde_json::from_slice(&line).map_or_else(|_| bad.to_string(), |request| rooms.person_asks(uid, request, file).to_string());
    wire::send_line(&stream, &answer, None)
}

fn listen() -> Result<(), String> {
    let handed = std::env::var("LISTEN_PID").is_ok_and(|pid| pid == std::process::id().to_string()) && std::env::var("LISTEN_FDS").is_ok_and(|count| count == "1");
    if !handed {
        return Err("start amethystora-safe-room-service.socket, which starts this".into());
    }
    // SAFETY: the socket systemd handed over, which nothing else here owns
    let listener = unsafe { UnixListener::from_raw_fd(HANDED) };
    // SAFETY: a flag of that socket: no program started here inherits it
    unsafe { libc::fcntl(HANDED, libc::F_SETFD, libc::FD_CLOEXEC) };
    let uid = room_uid().ok_or("there is no account amethystora-safe-room")?;
    let rooms: &'static Rooms = Box::leak(Box::new(Rooms::new(uid)));
    rooms.begin();
    let mut last = Instant::now();
    loop {
        let mut wait = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one pollfd that outlives the call
        let ready = unsafe { libc::poll(&raw mut wait, 1, LEAVES_AFTER.as_millis() as i32) };
        if ready <= 0 {
            if last.elapsed() >= LEAVES_AFTER && connected().is_empty() && rooms.quiet() {
                return Ok(());
            }
            continue;
        }
        let Ok((stream, _)) = listener.accept() else {
            // Out of descriptors, most likely: not a loop that spins
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        last = Instant::now();
        let Some(peer) = wire::peer_uid(&stream) else { continue };
        if !enter(&mut connected(), peer, uid, peer == uid || seat::logged_in(peer)) {
            continue;
        }
        let room = rooms.now();
        let started = std::thread::Builder::new().stack_size(512 * 1024).spawn(move || {
            let _ = serve(rooms, stream, peer, room);
            leave(peer);
        });
        if started.is_err() {
            leave(peer);
        }
    }
}

fn main() -> ExitCode {
    let result = match std::env::args().nth(1).as_deref() {
        None => listen(),
        Some("release") => room_uid().map(room::release).ok_or_else(|| "there is no account amethystora-safe-room".into()),
        Some("copy") => bring::copy().map_err(|error| error.to_string()),
        Some("write") => save::write().map_err(|error| error.to_string()),
        Some(_) => Err("usage: amethystora-safe-room-service [release | copy | write]".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("safe-room: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_account_leaves_places_for_the_others() {
        let mut connected = Vec::new();
        assert_eq!((0..10).filter(|_| enter(&mut connected, 1000, 848, true)).count(), MOST_EACH);
        assert!(enter(&mut connected, 1001, 848, true));
        assert!(!enter(&mut connected, 0, 848, true) && !enter(&mut connected, 33, 848, true));
        // A container's
        assert!(!enter(&mut connected, 524_288, 848, false));
        for uid in 1002..1100 {
            enter(&mut connected, uid, 848, true);
        }
        assert_eq!(connected.len(), MOST);
        // And all of them leave the room its own
        assert_eq!((0..20).filter(|_| enter(&mut connected, 848, 848, false)).count(), MOST_ROOM);
    }
}
