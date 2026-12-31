//! The screen: who is at it, a free terminal for the room, and the kernel's lock that keeps it there. logind is asked through
//! `loginctl` with a fixed argument vector, and the terminals through the console's own calls.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Command, Stdio};
use std::time::Duration;

const VT_GETSTATE: libc::Ioctl = 0x5603;
const VT_ACTIVATE: libc::Ioctl = 0x5606;
const VT_LOCKSWITCH: libc::Ioctl = 0x560B;
const VT_UNLOCKSWITCH: libc::Ioctl = 0x560C;
/// logind keeps the first six for text logins
const TERMINALS: std::ops::RangeInclusive<u32> = 7..=12;

/// Runs a program to its end and gives what it printed, or nothing if it failed or took longer than ten seconds
pub fn run(program: &str, args: &[&str]) -> Option<String> {
    let seconds = "10";
    let output = Command::new("/usr/bin/timeout").args([seconds, program]).args(args).env_clear().env("PATH", "/usr/bin").env("LC_ALL", "C").stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub uid: u32,
    pub terminal: u32,
}

fn read_session(id: &str, properties: &str) -> Option<Session> {
    let fields: HashMap<&str, &str> = properties.lines().filter_map(|line| line.split_once('=')).collect();
    let is = |name: &str, value: &str| fields.get(name) == Some(&value);
    if !(is("Class", "user") && is("Remote", "no") && is("Active", "yes") && is("Seat", "seat0") && is("LockedHint", "no")) || !matches!(fields.get("Type"), Some(&"wayland" | &"x11")) {
        return None;
    }
    Some(Session { id: id.to_string(), uid: fields.get("User")?.parse().ok()?, terminal: fields.get("VTNr")?.parse().ok()? })
}

pub fn valid_session(id: &str) -> bool {
    (1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Whether logind has a session of this account's, by the file it keeps for each: asked for every connection, so no program is run
pub fn logged_in(uid: u32) -> bool {
    fs::read_to_string(format!("/run/systemd/users/{uid}")).is_ok_and(|state| has_session(&state))
}

fn has_session(state: &str) -> bool {
    state.lines().any(|line| line.strip_prefix("SESSIONS=").is_some_and(|sessions| !sessions.trim().is_empty()))
}

/// The desktop session on the screen now, if a person's is and it is not locked: nobody asks for a room from behind a lock
pub fn at_the_screen() -> Option<Session> {
    let id = run("/usr/bin/loginctl", &["show-seat", "seat0", "-p", "ActiveSession", "--value"])?;
    let id = id.trim();
    if !valid_session(id) {
        return None;
    }
    read_session(id, &run("/usr/bin/loginctl", &["show-session", id, "-p", "User", "-p", "Class", "-p", "Type", "-p", "Remote", "-p", "Active", "-p", "Seat", "-p", "VTNr", "-p", "LockedHint"])?)
}

fn console() -> io::Result<fs::File> {
    OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC).open("/dev/tty0")
}

fn ask(request: libc::Ioctl, value: libc::c_ulong) -> io::Result<()> {
    let console = console()?;
    // SAFETY: these take a number, not an address
    if unsafe { libc::ioctl(console.as_raw_fd(), request, value) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// What `VT_GETSTATE` writes: the terminal on the screen, one nobody uses, and a bit for each of the first fifteen that is open
#[repr(C)]
#[derive(Default)]
struct Terminals {
    active: libc::c_ushort,
    signal: libc::c_ushort,
    open: libc::c_ushort,
}

/// The first of ours that nothing has open. One that exists is no sign of use: a terminal stays after the room that was on it.
fn first_free(open: u16) -> Option<u32> {
    TERMINALS.into_iter().find(|number| open & (1 << number) == 0)
}

pub fn free_terminal() -> Option<u32> {
    let console = console().ok()?;
    let mut now = Terminals::default();
    // SAFETY: VT_GETSTATE writes the three numbers of the structure
    let asked = unsafe { libc::ioctl(console.as_raw_fd(), VT_GETSTATE, &raw mut now) };
    if asked == 0 { first_free(now.open) } else { None }
}

/// The terminal on the screen
pub fn on_screen() -> Option<u32> {
    fs::read_to_string("/sys/class/tty/tty0/active").ok()?.trim().strip_prefix("tty")?.parse().ok()
}

/// Nothing switches terminals until `let_go`
pub fn hold() -> io::Result<()> {
    ask(VT_LOCKSWITCH, 0)
}

pub fn let_go() -> io::Result<()> {
    ask(VT_UNLOCKSWITCH, 0)
}

/// Puts the room's session on the screen, if it is there yet. Once and no more: logind takes the keyboard from a session that is
/// activated again while its compositor starts, and does not give it back.
pub fn show(uid: u32, terminal: u32) -> bool {
    let sessions = run("/usr/bin/loginctl", &["show-user", &uid.to_string(), "-p", "Sessions", "--value"]).unwrap_or_default();
    let here = sessions.split_ascii_whitespace().filter(|id| valid_session(id)).find(|id| run("/usr/bin/loginctl", &["show-session", id, "-p", "VTNr", "--value"]).is_some_and(|number| number.trim() == terminal.to_string()));
    here.is_some_and(|id| run("/usr/bin/loginctl", &["activate", id]).is_some())
}

/// The person's desktop behind its lock, for a room that ends with nobody there to see to it
pub fn lock(session: &str) {
    if valid_session(session) {
        run("/usr/bin/loginctl", &["lock-session", session]);
    }
}

/// Back to a session, and to its terminal if logind does not do it
pub fn go_back(session: &str, terminal: u32) {
    if valid_session(session) {
        run("/usr/bin/loginctl", &["activate", session]);
    }
    for _ in 0..10 {
        if on_screen() == Some(terminal) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = ask(VT_ACTIVATE, terminal.into());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_persons_own_desktop_at_the_seat_counts() {
        let good = "User=1000\nVTNr=2\nSeat=seat0\nRemote=no\nType=wayland\nClass=user\nActive=yes\nLockedHint=no\n";
        assert_eq!(read_session("2", good), Some(Session { id: "2".into(), uid: 1000, terminal: 2 }));
        for (from, to) in [("Class=user", "Class=greeter"), ("Remote=no", "Remote=yes"), ("Active=yes", "Active=no"), ("Type=wayland", "Type=tty"), ("seat0", "seat1"), ("Class=user", "Class=user-light"), ("VTNr=2", "VTNr=x"), ("LockedHint=no", "LockedHint=yes")] {
            assert_eq!(read_session("2", &good.replace(from, to)), None, "{to}");
        }
    }

    #[test]
    fn a_terminal_is_free_when_nothing_has_it_open() {
        assert_eq!(first_free(0b0000_0000_0000_0111), Some(7));
        assert_eq!(first_free(0b0000_0001_1000_0111), Some(9));
        assert_eq!(first_free(0b0001_1111_1000_0001), None);
    }

    #[test]
    fn an_account_with_no_session_is_not_here() {
        assert!(has_session("NAME=a\nSTATE=active\nSESSIONS=2 c1\n"));
        assert!(!has_session("NAME=a\nSTATE=lingering\nSESSIONS=\n") && !has_session("") && !logged_in(u32::MAX));
    }

    #[test]
    fn a_session_is_named_by_letters_and_digits() {
        assert!(valid_session("c1") && !valid_session("") && !valid_session("-1") && !valid_session("a b"));
    }
}
