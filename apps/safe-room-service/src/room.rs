//! The room: opened for the person at the screen, one at a time and not over and over; held on the screen; watched; and ended.
//!
//! Everything that puts the computer back is in `release`, which the room's unit runs however it ends (`ExecStopPost=`), this service
//! killed included, since the room is bound to it. So there is one way out, and none that leaves the screen held.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::bring::{self, Handed};
use crate::keyboards::{self, Account, Channel};
use crate::seat::{self, run, Session};
use crate::wire::{self, FromPerson, FromRoom, Look, Mark};

const FOLDER: &str = "/run/amethystora-safe-room";
const MARKS: &str = "/var/lib/amethystora/safe-room";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const CLEAR: &str = "amethystora-safe-room-clear.service";
/// The first sign of life may wait for a slow disk; after it, one is due every second
const FIRST_SIGN: Duration = Duration::from_secs(45);
const SIGN: Duration = Duration::from_secs(8);
/// Nobody there: the room has no lock, and what is in it is on the screen
pub const AWAY: Duration = Duration::from_secs(5 * 60);
/// No program opens room after room: this many in this long
const OPENINGS: usize = 3;
const OPENINGS_IN: Duration = Duration::from_secs(10 * 60);
const SAVES: u32 = 5;
const MIB: u64 = 1024 * 1024;
/// How often a room that is open is looked at for a keyboard that a program makes
const LOOKS: Duration = Duration::from_millis(50);
/// Looks between two at the real keyboards, one of which may be connected meanwhile
const LOOKS_AT_REAL: u32 = 20;
/// How long the panel's first word may wait for the keyboards to be connected again, which follows the switch of the screen
const READY: Duration = Duration::from_secs(30);
/// Longer than the unit gives its last step (`TimeoutStopSec=`)
const ENDS_WITHIN: Duration = Duration::from_secs(45);
const NEEDS: u64 = 1536 * MIB;
const MOST: u64 = 3072 * MIB;

fn unit(terminal: u32) -> String {
    format!("{}@{terminal}.service", wire::ACCOUNT)
}

/// What could reach the keyboards as the room was asked for
struct Before {
    channels: Vec<Channel>,
    /// A keyboard's USB node could be opened, which nothing here takes back
    usb: bool,
    real: BTreeSet<PathBuf>,
}

struct Open {
    person: Account,
    /// The desktop it was opened from
    session: String,
    unit: String,
    manager: String,
    warnings: Vec<&'static str>,
    file: Option<OwnedFd>,
    /// The screen is held, and what could be connected again has been: the panel is answered from here on, and starts the browser then
    ready: bool,
    /// The mark has been given, which happens once: the panel asks before there is a browser
    greeted: bool,
    began: Instant,
    sign: Option<Instant>,
    saves: u32,
    result: Outcome,
    /// Why it is being ended, once it is
    ending: Option<&'static str>,
}

/// What the person's own window says once the room has gone
#[derive(Clone, Default)]
struct Outcome {
    uid: u32,
    number: u64,
    why: &'static str,
    saved: Vec<String>,
    offered: u32,
}

#[derive(Default)]
struct State {
    /// Taken from the first check of a request until the computer is put back
    taken: bool,
    open: Option<Open>,
    openings: VecDeque<Instant>,
    last: Option<Outcome>,
    count: u64,
}

pub struct Rooms {
    state: Mutex<State>,
    /// The room's own account
    pub uid: u32,
}

fn refuse(why: &str) -> Value {
    json!({"ok": false, "why": why})
}

fn memory(name: &str) -> u64 {
    let read = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    read.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(':')?.trim().strip_suffix(" kB")?.parse::<u64>().ok()).unwrap_or(0) * 1024
}

/// Not a number a page saw from an earlier run of this service
fn next_number(last: u64) -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
    now.max(last + 1)
}

fn slice(uid: u32) -> PathBuf {
    PathBuf::from(format!("/sys/fs/cgroup/user.slice/user-{uid}.slice"))
}

/// Everything of the room's account, killed by the kernel in one step that nothing can slow down or refuse
fn kill_all(uid: u32) {
    let _ = fs::write(slice(uid).join("cgroup.kill"), "1");
}

/// Whether anything of the room's account still runs
fn lives(uid: u32) -> bool {
    fs::read_to_string(slice(uid).join("cgroup.events")).is_ok_and(|events| events.lines().any(|line| line == "populated 1"))
}

fn put(name: &str, mode: u32, text: &str) -> io::Result<()> {
    let path = Path::new(FOLDER).join(name);
    let _ = fs::remove_file(&path);
    fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path)?.write_all(text.as_bytes())
}

/// The computer's own addresses that names are asked of, from a `resolv.conf`: the only ones of its own the room may reach
fn own_resolvers(text: &str) -> Vec<IpAddr> {
    text.lines().filter_map(|line| line.trim().strip_prefix("nameserver")?.trim().parse().ok()).filter(IpAddr::is_loopback).collect()
}

/// Gives back what was silenced for a room
fn give_back() {
    let silenced = Path::new(FOLDER).join("silenced");
    for name in fs::read_to_string(&silenced).unwrap_or_default().lines() {
        keyboards::give_back(name);
    }
    let _ = fs::remove_file(silenced);
}

/// Whether one more may be opened now, by when the others were
fn not_too_often(openings: &mut VecDeque<Instant>, now: Instant) -> bool {
    openings.retain(|when| now.duration_since(*when) < OPENINGS_IN);
    openings.len() < OPENINGS
}

/// Why a room that is open should end, if it should
fn overdue(began: Instant, sign: Option<Instant>, now: Instant) -> bool {
    match sign {
        Some(sign) => now.duration_since(sign) > SIGN,
        None => now.duration_since(began) > FIRST_SIGN,
    }
}

fn mark_file(uid: u32) -> PathBuf {
    Path::new(MARKS).join(format!("{uid}.json"))
}

fn mark_of(uid: u32) -> Option<Mark> {
    serde_json::from_slice(&fs::read(mark_file(uid)).ok()?).ok().filter(Mark::fits)
}

fn keep_mark(uid: u32, mark: &Mark) -> io::Result<()> {
    let new = Path::new(MARKS).join(format!("{uid}.new"));
    let _ = fs::remove_file(&new);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    file.write_all(&serde_json::to_vec(mark)?)?;
    file.sync_all()?;
    fs::rename(new, mark_file(uid))
}

impl Rooms {
    pub fn new(uid: u32) -> Rooms {
        Rooms { state: Mutex::default(), uid }
    }

    /// As the service starts. No room outlives the service that watches it, so whatever an earlier one left held, killed between two
    /// steps, is let go here.
    pub fn begin(&self) {
        kill_all(self.uid);
        let _ = seat::let_go();
        give_back();
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // A thread that panicked aborts the process (`panic = "abort"`), so this is only a test's
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Nothing open, and no opening left to count
    pub fn quiet(&self) -> bool {
        let mut state = self.state();
        state.openings.retain(|when| when.elapsed() < OPENINGS_IN);
        !state.taken && state.openings.is_empty()
    }

    // --- What the person's programs ask ------------------------------------------------------------------------------------

    pub fn person_asks(&'static self, uid: u32, request: FromPerson, file: Option<OwnedFd>) -> Value {
        match request {
            FromPerson::Status {} => {
                // Asked again and again while a room is open: nothing is looked up for it then
                if self.state().taken {
                    return json!({"ok": true, "busy": true});
                }
                let Some(account) = Account::find(uid) else { return refuse("refused") };
                let warnings = keyboards::warnings(&account, &keyboards::virtual_inputs());
                let state = self.state();
                let last = state.last.as_ref().filter(|last| last.uid == uid);
                json!({"ok": true, "busy": state.taken, "warnings": warnings,
                    "last": last.map(|last| json!({"number": last.number, "why": last.why, "saved": last.saved, "offered": last.offered}))})
            }
            FromPerson::Open { manager, look, anyway } => {
                let may = wire::valid_manager(&manager) && file.as_ref().is_none_or(wire::may_enter);
                let file = file.map(Handed::new);
                if !may {
                    return refuse("bad-request");
                }
                // Before anything is taken, so that an account that is not at the screen keeps nobody from a room
                let Some(session) = seat::at_the_screen().filter(|session| session.uid == uid) else { return refuse("not-at-the-screen") };
                {
                    let mut state = self.state();
                    if state.taken {
                        return refuse("busy");
                    }
                    if !not_too_often(&mut state.openings, Instant::now()) {
                        return refuse("too-often");
                    }
                    state.taken = true;
                }
                match self.open(session, manager, look.checked(), anyway, file) {
                    Ok(answer) => answer,
                    Err(why) => {
                        let mut state = self.state();
                        state.open = None;
                        state.taken = false;
                        drop(state);
                        refuse(why)
                    }
                }
            }
        }
    }

    fn open(&'static self, session: Session, manager: String, look: Look, anyway: bool, file: Option<Handed>) -> Result<Value, &'static str> {
        let uid = session.uid;
        let person = Account::find(uid).ok_or("refused")?;
        // It may still hold what is free, to clear it. This room's own end does that again, for all of it.
        run(SYSTEMCTL, &["stop", CLEAR]);
        if memory("MemAvailable") < NEEDS {
            return Err("memory");
        }
        // Listed once: what is told of here is all that goes on typing in the room, and `watch` silences every other device, one that
        // comes after this line among them
        let virtuals = keyboards::virtual_inputs();
        let warnings = keyboards::warnings(&person, &virtuals);
        if !warnings.is_empty() && !anyway {
            return Ok(json!({"ok": false, "why": "warnings", "warnings": warnings})).inspect(|_| self.state().taken = false);
        }
        let known: BTreeSet<String> = virtuals.into_iter().filter(|name| keyboards::types(name)).collect();
        let file = match file {
            Some(file) => Some(bring::copied(&person, file).ok_or("file")?),
            None => None,
        };
        let terminal = seat::free_terminal().ok_or("failed")?;
        // Asked now, since the switch takes the rights away and leaves the handles
        let before = Before { channels: keyboards::open_to(&person), usb: keyboards::usb_keyboard_open_to(&person), real: keyboards::real_keyboards() };
        self.prepare(&session, &look).ok_or("failed")?;
        let unit = unit(terminal);
        {
            let mut state = self.state();
            state.count = next_number(state.count);
            state.openings.push_back(Instant::now());
            let result = Outcome { uid, number: state.count, why: "failed", ..Outcome::default() };
            state.open = Some(Open { person, session: session.id.clone(), unit: unit.clone(), manager, warnings, file, ready: false, greeted: false, began: Instant::now(), sign: None, saves: 0, result, ending: None });
        }
        // Reset, or a room that failed before would count against systemd's own limit
        run(SYSTEMCTL, &["reset-failed", &unit]);
        if run(SYSTEMCTL, &["start", &unit]).is_none() {
            run(SYSTEMCTL, &["stop", &unit]);
            let _ = seat::let_go();
            return Err("failed");
        }
        thread::spawn(move || self.watch(terminal, &before, known));
        Ok(json!({"ok": true}))
    }

    /// What the unit and its end read, and the limits of the room's slice, where PAM puts everything in it
    fn prepare(&self, session: &Session, look: &Look) -> Option<()> {
        put("person", 0o644, &format!("{}\n", session.uid)).ok()?;
        put("back", 0o600, &format!("{} {}\n", session.id, session.terminal)).ok()?;
        put("room.env", 0o600, &look.environment()).ok()?;
        let most = MOST.min(memory("MemTotal") / 2);
        // The person's own services listen on this computer's addresses, often with no password. Names are still asked of it: of
        // systemd-resolved, and of whatever else /etc/resolv.conf names.
        let mut allowed = String::from("IPAddressAllow=127.0.0.53 127.0.0.54");
        for address in own_resolvers(&fs::read_to_string("/etc/resolv.conf").unwrap_or_default()) {
            allowed.push_str(&format!(" {address}"));
        }
        let (slice, most) = (format!("user-{}.slice", self.uid), format!("MemoryMax={most}"));
        run(SYSTEMCTL, &["set-property", "--runtime", &slice, "MemorySwapMax=0", "MemoryZSwapMax=0", &most, "TasksMax=1024", "IPAddressDeny=127.0.0.0/8 ::1/128", &allowed]).map(|_| ())
    }

    /// The room's session on this terminal, with nothing of it able to be swapped
    fn is_up(&self, terminal: u32) -> bool {
        let active = run("/usr/bin/loginctl", &["show-seat", "seat0", "-p", "ActiveSession", "--value"]).unwrap_or_default();
        let active = active.trim();
        seat::on_screen() == Some(terminal)
            && seat::valid_session(active)
            && run("/usr/bin/loginctl", &["show-session", active, "-p", "User", "--value"]).is_some_and(|uid| uid.trim() == self.uid.to_string())
            && fs::read_to_string(format!("/sys/fs/cgroup/user.slice/user-{}.slice/memory.swap.max", self.uid)).is_ok_and(|most| most.trim() == "0")
    }

    /// From the start to the end of one room. `release` has put the computer back by the time the unit is no longer active.
    fn watch(&self, terminal: u32, before: &Before, mut known: BTreeSet<String>) {
        let unit = unit(terminal);
        let active = || run(SYSTEMCTL, &["show", "-p", "ActiveState", "--value", &unit]).is_some_and(|state| matches!(state.trim(), "active" | "activating" | "reloading"));
        let began = Instant::now();
        let mut shown = false;
        // Before the room is on the screen, and again and again until it is
        self.silence_new(&mut known);
        while !self.is_up(terminal) && began.elapsed() < Duration::from_secs(20) && active() {
            self.silence_new(&mut known);
            shown = shown || seat::show(self.uid, terminal);
            thread::sleep(Duration::from_millis(100));
        }
        // Held, and then looked at again: a program may have switched away just before, and the room may have ended
        let held = seat::hold().is_ok() && self.is_up(terminal);
        if !active() {
            let _ = seat::let_go();
        } else if !held {
            self.end("failed");
        } else {
            let failed: Vec<&Channel> = before.channels.iter().filter(|channel| channel.device.exists() && keyboards::connect_again(&channel.device).is_err()).collect();
            if let Some(open) = &mut self.state().open {
                if before.usb || failed.iter().any(|channel| !channel.security_key) {
                    open.warnings.push("keyboard-channel");
                }
                if failed.iter().any(|channel| channel.security_key) {
                    open.warnings.push("security-key");
                }
                open.began = Instant::now();
                open.ready = true;
            }
            let mut looks = 0;
            // The room's processes are what the kernel says of them; systemd is asked only once they are gone
            while lives(self.uid) || active() {
                self.silence_new(&mut known);
                looks = (looks + 1) % LOOKS_AT_REAL;
                if looks == 0 && !keyboards::real_keyboards().is_subset(&before.real) {
                    // It may well be the person's own, so it is told of and goes on typing
                    if let Some(open) = &mut self.state().open
                        && !open.warnings.contains(&"new-keyboard")
                    {
                        open.warnings.push("new-keyboard");
                    }
                }
                let late = self.state().open.as_ref().is_some_and(|open| open.ending.is_none() && overdue(open.began, open.sign, Instant::now()));
                if late {
                    self.end("stuck");
                }
                thread::sleep(LOOKS);
            }
        }
        // Waits for a stop that is under way, the unit's last step included, which takes the files of this room away by their names: the
        // next room has files of the same names, and does not open before that
        let ending = Instant::now();
        run(SYSTEMCTL, &["stop", &unit]);
        while ending.elapsed() < ENDS_WITHIN && !run(SYSTEMCTL, &["show", "-p", "ActiveState", "--value", &unit]).is_some_and(|state| matches!(state.trim(), "inactive" | "failed")) {
            thread::sleep(Duration::from_millis(200));
        }
        // Done by the unit's last step too, and once more here in case that was cut short: a screen that stays held is a lost computer
        let _ = seat::let_go();
        give_back();
        let Some(open) = self.state().open.take() else { return };
        let Open { mut result, ending, .. } = open;
        result.why = ending.unwrap_or("ended");
        let mut state = self.state();
        state.last = Some(result);
        state.taken = false;
    }

    /// Silences every device a program made that is not `known`, and ends the room if one of them can type, or could not be silenced
    fn silence_new(&self, known: &mut BTreeSet<String>) {
        let new: Vec<String> = keyboards::virtual_inputs().difference(known).cloned().collect();
        let mut types = false;
        for name in new {
            let silenced = keyboards::silence(&name);
            if silenced {
                // Kept for `release`, which gives them back however the room ends
                let _ = fs::OpenOptions::new().append(true).create(true).mode(0o600).open(Path::new(FOLDER).join("silenced")).and_then(|mut file| writeln!(file, "{name}"));
            }
            types |= keyboards::types(&name) || !(silenced || keyboards::is_silent(&name));
            known.insert(name);
        }
        if types {
            self.end("typed");
        }
    }

    fn end(&self, why: &'static str) {
        let (unit, session) = match &mut self.state().open {
            Some(open) if open.ending.is_none() => {
                open.ending = Some(why);
                (open.unit.clone(), open.session.clone())
            }
            _ => return,
        };
        // Nobody may be there: locked before the desktop is on the screen again, not after
        if matches!(why, "away" | "stuck") {
            seat::lock(&session);
        }
        run(SYSTEMCTL, &["stop", "--no-block", &unit]);
        // It has nothing to save and nothing to say
        kill_all(self.uid);
    }

    /// The room that asks, as long as it is the one that is open: one that has ended says nothing about the next
    fn of<T>(&self, room: u64, then: impl FnOnce(&mut Open) -> T) -> Option<T> {
        self.state().open.as_mut().filter(|open| open.result.number == room).map(then)
    }

    /// The number of the room that is open, for a connection to keep
    pub fn now(&self) -> u64 {
        self.state().open.as_ref().map_or(0, |open| open.result.number)
    }

    // --- What the room asks --------------------------------------------------------------------------------------------------

    /// Answers on the stream itself, since a file may go with the answer or come after the request
    pub fn room_asks(&self, stream: &mut UnixStream, room: u64, request: FromRoom) -> io::Result<()> {
        let mut with = None;
        let answer = match request {
            FromRoom::Hello {} => {
                // Nothing is typed in the room, and no sign-in begins, before a program's hold on the keyboards and keys has ended
                let asked = Instant::now();
                while asked.elapsed() < READY && self.of(room, |open| !open.ready && open.ending.is_none()) == Some(true) {
                    thread::sleep(LOOKS);
                }
                let answer = self.of(room, |open| {
                    open.ready.then(|| {
                        let mark = if std::mem::replace(&mut open.greeted, true) { None } else { mark_of(open.person.uid) };
                        json!({"ok": true, "manager": open.manager, "mark": mark, "warnings": open.warnings, "file": open.file.is_some()})
                    })
                });
                answer.flatten().unwrap_or_else(|| refuse("closed"))
            }
            FromRoom::Alive { idle } => {
                let warnings = self.of(room, |open| {
                    open.sign = Some(Instant::now());
                    open.warnings.clone()
                });
                if warnings.is_some() && Duration::from_millis(idle) >= AWAY {
                    self.end("away");
                }
                json!({"ok": true, "warnings": warnings.unwrap_or_default()})
            }
            FromRoom::Mark { picture, word } => {
                let mark = Mark { picture, word };
                // Chosen once: a page that got hold of the browser does not replace it
                match self.of(room, |open| open.person.uid) {
                    Some(uid) if mark.fits() && mark_of(uid).is_none() && keep_mark(uid, &mark).is_ok() => json!({"ok": true}),
                    _ => refuse("failed"),
                }
            }
            FromRoom::File {} => {
                with = self.of(room, |open| open.file.take()).flatten();
                if with.is_some() { json!({"ok": true}) } else { refuse("none") }
            }
            FromRoom::Save { size } => {
                let account = self.of(room, |open| {
                    (open.saves < SAVES).then(|| {
                        open.saves += 1;
                        open.person.clone()
                    })
                });
                match account.flatten() {
                    Some(account) => {
                        let bytes = wire::read_exactly(stream, size)?;
                        match crate::save::as_person(&account, bytes) {
                            Some(name) => {
                                self.of(room, |open| open.result.saved.push(name.clone()));
                                json!({"ok": true, "name": name})
                            }
                            None => refuse("failed"),
                        }
                    }
                    None => refuse("too-often"),
                }
            }
            FromRoom::Offered { count } => {
                self.of(room, |open| open.result.offered = count);
                json!({"ok": true})
            }
            FromRoom::Close {} => {
                if self.of(room, |_| ()).is_some() {
                    self.end("closed");
                }
                json!({"ok": true})
            }
        };
        wire::send_line(stream, &answer.to_string(), with.as_ref().map(AsRawFd::as_raw_fd))
    }
}

/// The unit's last step, as root: nothing of the room runs any more, the person has the screen and the keys that switch it, and the
/// memory the room used is cleared after that. Done again, it does nothing more.
pub fn release(uid: u32) {
    // These two run no program and wait for nothing, so that however little time this is given, the screen is free
    kill_all(uid);
    let _ = seat::let_go();
    give_back();
    let back = fs::read_to_string(Path::new(FOLDER).join("back")).unwrap_or_default();
    let mut words = back.split_ascii_whitespace();
    if let (Some(session), Some(terminal)) = (words.next(), words.next().and_then(|number| number.parse().ok())) {
        seat::go_back(session, terminal);
    }
    run(SYSTEMCTL, &["stop", &format!("user-{uid}.slice")]);
    // Again from the start, if it is still at an earlier room's
    run(SYSTEMCTL, &["restart", "--no-block", CLEAR]);
    for name in ["back", "person", "room.env"] {
        let _ = fs::remove_file(Path::new(FOLDER).join(name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_in_ten_minutes_and_no_more() {
        let start = Instant::now();
        let mut openings = VecDeque::new();
        for minute in 0..3 {
            let now = start + Duration::from_secs(60 * minute);
            assert!(not_too_often(&mut openings, now));
            openings.push_back(now);
        }
        assert!(!not_too_often(&mut openings, start + Duration::from_secs(9 * 60)));
        assert!(not_too_often(&mut openings, start + Duration::from_secs(10 * 60)));
        assert_eq!(openings.len(), 2);
    }

    #[test]
    fn a_room_that_says_nothing_is_overdue() {
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        assert!(!overdue(start, None, after(44)) && overdue(start, None, after(46)));
        assert!(!overdue(start, Some(after(50)), after(58)) && overdue(start, Some(after(50)), after(59)));
    }

    #[test]
    fn only_the_computers_own_resolvers_are_let_through() {
        let text = "# made by hand\nnameserver 127.0.0.1\n nameserver ::1\nnameserver 192.0.2.1\nnameserver 127.0.0.1 x\nsearch 127.0.0.2\n";
        assert_eq!(own_resolvers(text), ["127.0.0.1".parse::<IpAddr>().unwrap(), "::1".parse().unwrap()]);
    }

    #[test]
    fn no_two_rooms_have_one_number() {
        let first = next_number(0);
        assert!(first > 1_700_000_000 && next_number(first) > first && next_number(u64::MAX - 1) == u64::MAX);
    }

    #[test]
    fn the_room_is_refused_what_it_may_not_ask() {
        let rooms = Rooms::new(1);
        assert!(rooms.quiet());
        let ask = |request| {
            let (mut a, b) = UnixStream::pair().unwrap();
            rooms.room_asks(&mut a, rooms.now(), request).unwrap();
            let (line, with) = wire::read_line(&b, Duration::from_secs(5)).unwrap();
            assert!(with.is_none());
            serde_json::from_slice::<Value>(&line).unwrap()
        };
        // With no room open there is nobody to keep, save or say anything for
        for request in [FromRoom::Hello {}, FromRoom::File {}, FromRoom::Save { size: 1 }, FromRoom::Mark { picture: "🦊".into(), word: "olive".into() }] {
            assert_eq!(ask(request)["ok"], json!(false));
        }
    }
}
