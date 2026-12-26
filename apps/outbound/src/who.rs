//! Who a socket belongs to: the process that holds it, and what that process is.
//!
//! What can be trusted, and what cannot. The kernel says the account (the queue) and which socket (sock_diag). The
//! process's program is the kernel's too, and a Flatpak app cannot change what its sandbox says it is. A program of
//! the account outside a sandbox can make one that says anything. The name of a systemd unit is not proof: any program of the account may start itself in a scope with any app's name (Chromium
//! does it for itself). So an unsandboxed app's name is shown with a sentence that says so, and a rule that allows an
//! app holds for one program file only.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirEntryExt, MetadataExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::clean;
use crate::desktop::{self, Desktops};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An app in a Flatpak sandbox
    Flatpak,
    /// An app started from the desktop, outside any sandbox
    App,
    /// Everything else: a command in a terminal, a service of the session. Recorded, never asked about.
    Program,
}

/// What the card says about how far the name can be trusted
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// Told apart by its sandbox
    Sandbox,
    /// Named after how it was started, which another program of the account could imitate
    Started,
    /// Started under this other app's name, which its program does not match
    Mismatch(String),
    /// A program file the account can change
    Writable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Who {
    pub kind: Kind,
    /// What a rule holds for: `flatpak:ID`, `app:ID:PROGRAM` or `program:PROGRAM`
    pub key: String,
    pub name: String,
    pub program: String,
    pub note: Note,
}

/// What the kernel says of a process
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub program: String,
    /// The account can change the program's file (it is not root's)
    pub writable: bool,
    /// Its words, the first few
    pub words: Vec<String>,
    pub terminal: bool,
    pub unit: String,
    /// The sandbox's own word, from /.flatpak-info
    pub flatpak: Option<String>,
}

pub fn gone() -> Who {
    // No name: whoever shows it says that the program had already closed
    Who { kind: Kind::Program, key: "program:".into(), name: String::new(), program: String::new(), note: Note::Started }
}

/// What a unit says about the app it was started for: (the launcher, the app's id). GNOME, Flatpak and others name
/// them app-LAUNCHER-ID-NUMBER.scope, app-ID-NUMBER.scope, app-LAUNCHER-ID@autostart.service, and D-Bus activation
/// dbus-:1.2-ID@0.service; a hyphen of an id is written \x2d.
pub fn unit_app(unit: &str) -> Option<(String, String)> {
    let (launcher, id) = if let Some(rest) = unit.strip_prefix("dbus-:") {
        let rest = rest.strip_suffix(".service")?;
        let (_, id) = rest.split_once('-')?;
        ("dbus", id.split('@').next()?)
    } else {
        let rest = unit.strip_prefix("app-")?;
        if let Some(rest) = rest.strip_suffix(".scope") {
            let mut parts: Vec<&str> = rest.split('-').collect();
            let random = parts.pop()?;
            if random.is_empty() || !random.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            match parts[..] {
                [id] => ("", id),
                [launcher, id] => (launcher, id),
                _ => return None,
            }
        } else {
            let rest = rest.strip_suffix(".service")?.split('@').next()?;
            match rest.split('-').collect::<Vec<_>>()[..] {
                [id] => ("", id),
                [launcher, id] => (launcher, id),
                _ => return None,
            }
        }
    };
    let id = unescape(id)?;
    desktop::is_id(&id).then(|| (launcher.to_string(), id))
}

fn unescape(text: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        if byte == b'\\' {
            let hex = after.strip_prefix(b"x")?.get(..2)?;
            out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            rest = &after[3..];
        } else {
            out.push(byte);
            rest = after;
        }
    }
    String::from_utf8(out).ok()
}

/// A terminal's own scopes, whose every program is one run in it
fn terminal_unit(unit: &str) -> bool {
    ["kitty-", "vte-spawn-", "ptyxis-spawn-", "tmux-spawn-"].iter().any(|p| unit.starts_with(p))
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn interpreter(program: &str) -> bool {
    let name = base(program);
    name.starts_with("python") || ["bash", "sh", "gjs", "gjs-console", "ruby", "perl", "node", "java", "electron", "mono"].contains(&name)
}

/// Whether the program a process runs is the one its launcher names
fn matches(entry: &desktop::Entry, id: &str, facts: &Facts) -> bool {
    let exec = entry.exec.as_str();
    if !exec.is_empty() && (base(&facts.program) == exec || facts.program.contains(&format!("/{exec}/"))) {
        return true;
    }
    // A script: its interpreter is the program, and the script among its words is the system's own
    interpreter(&facts.program)
        && facts.words.iter().skip(1).any(|w| w.starts_with("/usr/") && !w.contains("..") && (w.contains(id) || (!exec.is_empty() && base(w) == exec)))
}

pub fn identify(facts: &Facts, desktops: &Desktops) -> Who {
    let program = clean::text(&facts.program, 200);
    let file = clean::text(base(&facts.program), 60);
    let other = |note| Who { kind: Kind::Program, key: format!("program:{program}"), name: file.clone(), program: program.clone(), note };
    // The sandbox first, wherever it was started from: an app in one can give itself a terminal, and what a person said of the app
    // holds there too
    if let Some(id) = facts.flatpak.as_deref().filter(|id| desktop::is_id(id) && id.contains('.')) {
        let name = desktops.lookup(id).map(|e| e.name).unwrap_or_else(|| id.to_string());
        return Who { kind: Kind::Flatpak, key: format!("flatpak:{id}"), name, program: id.to_string(), note: Note::Sandbox };
    }
    if facts.program.is_empty() {
        return gone();
    }
    // Any other command in a terminal is recorded and never asked about, whatever it is
    if facts.terminal || terminal_unit(&facts.unit) {
        return other(Note::Started);
    }
    let Some((launcher, id)) = unit_app(&facts.unit) else { return other(Note::Started) };
    let entry = desktops.lookup(&id);
    // A terminal's scope holds what runs in it, with or without a controlling terminal
    if entry.as_ref().is_some_and(|e| e.terminal_app && !matches(e, &id, facts)) {
        return other(Note::Started);
    }
    // D-Bus starts services as well as apps: without a launcher of its own it is one of those
    if launcher == "dbus" && entry.is_none() {
        return other(Note::Started);
    }
    let app = |name: String, note| Who { kind: Kind::App, key: format!("app:{id}:{program}"), name, program: program.clone(), note };
    if facts.writable {
        return app(file.clone(), Note::Writable);
    }
    match entry {
        Some(entry) if matches(&entry, &id, facts) => app(entry.name, Note::Started),
        Some(entry) => app(file.clone(), Note::Mismatch(entry.name)),
        None => app(file.clone(), Note::Started),
    }
}

// --- What /proc says ----------------------------------------------------------------------------------------------

/// Most processes of a control group whose facts are read to name a socket nobody holds
const MOST_INSIDE: usize = 64;
/// Most processes looked through for one socket
const MOST_PROCESSES: usize = 4000;

fn open_at(folder: RawFd, name: &str, flags: i32) -> io::Result<OwnedFd> {
    let name = std::ffi::CString::new(name)?;
    // SAFETY: the name is a C string; the descriptor is owned at once
    let fd = unsafe { libc::openat(folder, name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn link_at(folder: RawFd, name: &str) -> Option<String> {
    let name = std::ffi::CString::new(name).ok()?;
    let mut buffer = [0u8; 4096];
    // SAFETY: the name is a C string and the length is the buffer's
    let length = unsafe { libc::readlinkat(folder, name.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) };
    let length = usize::try_from(length).ok().filter(|l| *l < buffer.len())?;
    Some(String::from_utf8_lossy(&buffer[..length]).into_owned())
}

fn read_at(folder: RawFd, name: &str, most: u64) -> Option<Vec<u8>> {
    // Never a link, never a pipe that blocks: a sandbox's root is a folder somebody else arranged
    let fd = open_at(folder, name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK).ok()?;
    let file = File::from(fd);
    let meta = file.metadata().ok()?;
    // Files of /proc say 0 bytes; anything else must be a plain file
    if !meta.is_file() {
        return None;
    }
    let mut words = Vec::new();
    file.take(most).read_to_end(&mut words).ok()?;
    Some(words)
}

/// Gives `found` the inode and descriptor of every socket the process whose /proc folder this is holds, until `until`
fn sockets_of(folder: RawFd, until: Instant, mut found: impl FnMut(u64, u32)) {
    let Ok(fds) = open_at(folder, "fd", libc::O_RDONLY | libc::O_DIRECTORY) else { return };
    let Ok(list) = std::fs::read_dir(format!("/proc/self/fd/{}", fds.as_raw_fd())) else { return };
    for (count, entry) in list.flatten().enumerate() {
        if count % 256 == 255 && Instant::now() >= until {
            return;
        }
        let name = entry.file_name();
        let Some((name, fd)) = name.to_str().and_then(|n| Some((n, n.parse::<u32>().ok()?))) else { continue };
        let link = link_at(fds.as_raw_fd(), name);
        if let Some(inode) = link.as_deref().and_then(|l| l.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()) {
            found(inode, fd);
        }
    }
}

/// Whether the process is one of the account's: by whose its /proc folder is, and where that is root's (as it is for
/// one that cannot be traced, an account's own among them) by its status
fn of_account(folder: &File, uid: u32) -> bool {
    match folder.metadata().map(|meta| meta.uid()) {
        Ok(owner) if owner == uid => true,
        Ok(0) => read_at(folder.as_raw_fd(), "status", 8192).is_some_and(|status| {
            String::from_utf8_lossy(&status)
                .lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .is_some_and(|ids| ids.split_whitespace().any(|id| id.parse() == Ok(uid)))
        }),
        _ => false,
    }
}

/// Its start time, which with its number names a process, and whether it has a terminal
fn stat(folder: RawFd) -> Option<(u64, bool)> {
    let stat = String::from_utf8_lossy(&read_at(folder, "stat", 4096)?).into_owned();
    // After the name in parentheses, which may hold anything: state, parent, group, session, terminal, and fifteen
    // fields on, the start time
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
    let terminal = fields.nth(4)? != "0";
    Some((fields.nth(14)?.parse().ok()?, terminal))
}

/// Whether the account can change a program's file, from its owner and mode. One that cannot be looked at, as on the
/// account's own FUSE mount (an AppImage), which refuses even root, is the account's: never a program that has gone.
fn writable(file: io::Result<(u32, u32)>) -> bool {
    file.map_or(true, |(owner, mode)| owner != 0 || mode & 0o002 != 0)
}

/// The facts of the process whose /proc folder this is
fn facts(folder: RawFd, terminal: bool) -> Option<Facts> {
    let program = link_at(folder, "exe")?;
    let program = program.strip_suffix(" (deleted)").unwrap_or(&program).to_string();
    // The file it runs, through the kernel's own link: not the path, which may name another file by now
    let writable = writable(std::fs::metadata(format!("/proc/self/fd/{folder}/exe")).map(|meta| (meta.uid(), meta.mode())));
    let group = String::from_utf8_lossy(&read_at(folder, "cgroup", 4096)?).into_owned();
    let unit = group.lines().find_map(|l| l.strip_prefix("0::")).and_then(|p| p.rsplit('/').next()).unwrap_or_default().to_string();
    let words = read_at(folder, "cmdline", 8192).unwrap_or_default().split(|b| *b == 0).take(16).map(|w| String::from_utf8_lossy(w).into_owned()).collect();
    let flatpak = read_at(folder, "root/.flatpak-info", 64 << 10).and_then(|info| flatpak_name(&String::from_utf8_lossy(&info)));
    Some(Facts { program, writable, words, terminal, unit, flatpak })
}

fn flatpak_name(info: &str) -> Option<String> {
    let mut group = false;
    for line in info.lines() {
        if line.starts_with('[') {
            group = line == "[Application]";
        } else if group && let Some(name) = line.strip_prefix("name=") {
            return Some(name.to_string());
        }
    }
    None
}

/// Most of what is remembered of control groups and of sockets, and most folders walked
const MOST_KNOWN: usize = 65_536;
const MOST_FOLDERS: usize = 10_000;
/// Time one batch of packets may spend, for one account, looking through the processes of the control groups its sockets
/// were made in, and then through all of its processes. What is not found in it counts as a program that has closed
const IN_GROUPS: Duration = Duration::from_secs(1);
const EVERYWHERE: Duration = Duration::from_millis(200);

/// What has been looked at for the packets read together
#[derive(Default)]
struct Batch {
    walked: HashSet<u32>,
    groups: HashSet<(u32, u64)>,
    swept: HashSet<u32>,
    /// By account and control group: the processes in it
    inside: HashMap<(u32, u64), Vec<Facts>>,
    /// By account, and whether it was all of its processes
    spent: HashMap<(u32, bool), Duration>,
    /// By process number and start time
    facts: HashMap<(u32, u64), Facts>,
}

/// Where the processes and the control groups are read, and what is remembered of them
pub struct Machine {
    pub proc: PathBuf,
    pub cgroups: PathBuf,
    /// A control group's folder by its id, checked against the folder's inode when used
    folders: HashMap<u64, PathBuf>,
    /// The process and descriptor a socket was last seen at, and in which batch: read again when used, so that what is
    /// remembered only says where to look first
    sockets: HashMap<u64, (u32, u32, u64)>,
    turn: u64,
    batch: Batch,
}

impl Machine {
    pub fn real() -> Machine {
        Machine::at("/proc".into(), "/sys/fs/cgroup".into())
    }

    pub fn at(proc: PathBuf, cgroups: PathBuf) -> Machine {
        Machine { proc, cgroups, folders: HashMap::new(), sockets: HashMap::new(), turn: 0, batch: Batch::default() }
    }

    /// Begins with the packets just read. Each was sent before the first of them is looked at, so what one look finds
    /// holds for all of them: no process or folder is looked through twice, and no program's facts outlive the batch
    pub fn batch(&mut self) {
        self.batch = Batch::default();
        self.turn += 1;
        if self.sockets.len() > MOST_KNOWN / 2 {
            self.sockets.clear();
        }
    }

    /// The one person's account that has a session (root counts as one), or None when there are none or several
    pub fn sole_person(&self) -> Option<u32> {
        let mut found = None;
        for entry in std::fs::read_dir(self.cgroups.join("user.slice")).ok()?.flatten() {
            let name = entry.file_name();
            let uid = name.to_str().and_then(|n| n.strip_prefix("user-")?.strip_suffix(".slice")?.parse::<u32>().ok());
            // Accounts of people, systemd-homed's among them; not the system's, a greeter's or a passing one
            if let Some(uid) = uid.filter(|uid| *uid == 0 || (1000..=60513).contains(uid))
                && found.replace(uid).is_some()
            {
                return None;
            }
        }
        found
    }

    /// The facts of the process that holds the socket. The control group the socket was made in is looked through
    /// first; a process that has moved since (a launcher moves an app into its scope) is found among the account's
    /// others.
    pub fn holder(&mut self, inode: u64, uid: u32, cgroup: Option<u64>) -> Option<Facts> {
        if let Some(facts) = self.known(inode) {
            return Some(facts);
        }
        if let Some(id) = cgroup
            && self.batch.groups.insert((uid, id))
            && let Some(folder) = self.folder(uid, id)
        {
            let words = std::fs::read_to_string(folder.join("cgroup.procs")).unwrap_or_default();
            self.look(uid, words.lines().filter_map(|l| l.parse().ok()), false);
            if let Some(facts) = self.known(inode) {
                return Some(facts);
            }
        }
        if self.batch.swept.insert(uid) {
            let all = std::fs::read_dir(&self.proc).ok()?.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok());
            self.look(uid, all, true);
        }
        self.known(inode)
    }

    /// Whose socket it is: its holder, or the app whose control group it was made in when that says more. A Flatpak app cannot leave
    /// the group its sandbox was started in, but it can have a socket of its own in nobody's hands for a moment (sent to itself
    /// and not taken yet), or in the hands of a program outside that passes messages on, and take it back afterwards
    pub fn owner(&mut self, inode: u64, uid: u32, cgroup: Option<u64>) -> Option<Facts> {
        let held = self.holder(inode, uid, cgroup);
        if held.as_ref().is_some_and(|facts| facts.flatpak.is_some()) {
            return held;
        }
        let Some(folder) = cgroup.and_then(|id| self.folder(uid, id)) else { return held };
        let unit = folder.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let named = unit_app(&unit).filter(|(launcher, _)| launcher == "flatpak").map(|(_, id)| id);
        // The common case, a program that is no Flatpak's: nothing more to read
        if held.is_some() && named.is_none() {
            return held;
        }
        let inside = self.inside(uid, cgroup, &folder);
        let sandboxed = inside.iter().find(|facts| facts.flatpak.is_some() && (named.is_none() || facts.flatpak == named)).cloned();
        match held {
            // A scope's name is anybody's to choose: against a holder that is there, the sandbox has to be there and say the same
            Some(held) => sandboxed.or(Some(held)),
            None => sandboxed.or_else(|| named.map(|id| Facts { unit, flatpak: Some(id), ..Facts::default() })).or_else(|| inside.into_iter().next()),
        }
    }

    /// The facts of the processes in a control group, read once for the packets of a batch
    fn inside(&mut self, uid: u32, cgroup: Option<u64>, folder: &std::path::Path) -> Vec<Facts> {
        let key = (uid, cgroup.unwrap_or_default());
        if let Some(inside) = self.batch.inside.get(&key) {
            return inside.clone();
        }
        let words = std::fs::read_to_string(folder.join("cgroup.procs")).unwrap_or_default();
        let inside: Vec<Facts> = words
            .lines()
            .take(MOST_INSIDE)
            .filter_map(|pid| {
                let folder = File::open(self.proc.join(pid)).ok()?;
                facts(folder.as_raw_fd(), stat(folder.as_raw_fd())?.1)
            })
            .collect();
        self.batch.inside.insert(key, inside.clone());
        inside
    }

    /// The facts of the process the socket was seen at, if it holds it still
    fn known(&mut self, inode: u64) -> Option<Facts> {
        let &(pid, fd, _) = self.sockets.get(&inode)?;
        let facts = self.verified(pid, fd, inode);
        if facts.is_none() {
            self.sockets.remove(&inode);
        }
        facts
    }

    fn verified(&mut self, pid: u32, fd: u32, inode: u64) -> Option<Facts> {
        // One descriptor of the process's folder, so that a number given to another process meanwhile reads nothing
        let folder = File::open(self.proc.join(pid.to_string())).ok()?;
        if link_at(folder.as_raw_fd(), &format!("fd/{fd}"))? != format!("socket:[{inode}]") {
            return None;
        }
        let (start, terminal) = stat(folder.as_raw_fd())?;
        if let Some(facts) = self.batch.facts.get(&(pid, start)) {
            return Some(facts.clone());
        }
        let facts = facts(folder.as_raw_fd(), terminal)?;
        self.batch.facts.insert((pid, start), facts.clone());
        Some(facts)
    }

    /// Notes every socket these processes hold, the first holder of each, until the batch's time for the account is up.
    /// `everywhere`: these are all the processes there are, of which only the account's are looked through
    fn look(&mut self, uid: u32, pids: impl Iterator<Item = u32>, everywhere: bool) {
        let start = Instant::now();
        let most = if everywhere { EVERYWHERE } else { IN_GROUPS };
        let until = start + most.saturating_sub(self.batch.spent.get(&(uid, everywhere)).copied().unwrap_or_default());
        let (sockets, turn) = (&mut self.sockets, self.turn);
        for pid in pids.take(MOST_PROCESSES) {
            if Instant::now() >= until {
                break;
            }
            let Ok(folder) = File::open(self.proc.join(pid.to_string())) else { continue };
            if everywhere && !of_account(&folder, uid) {
                continue;
            }
            sockets_of(folder.as_raw_fd(), until, |inode, fd| {
                let full = sockets.len() >= MOST_KNOWN;
                match sockets.entry(inode) {
                    Entry::Occupied(mut seen) if seen.get().2 != turn => {
                        seen.insert((pid, fd, turn));
                    }
                    Entry::Vacant(place) if !full => {
                        place.insert((pid, fd, turn));
                    }
                    _ => {}
                }
            });
        }
        *self.batch.spent.entry((uid, everywhere)).or_default() += start.elapsed();
    }

    /// The folder of the control group `id` (its inode), among the account's own. The account's folders are walked at
    /// most once a batch, and every one of them is remembered.
    fn folder(&mut self, uid: u32, id: u64) -> Option<PathBuf> {
        let slice = self.cgroups.join(format!("user.slice/user-{uid}.slice"));
        if let Some(folder) = self.folders.get(&id) {
            if folder.starts_with(&slice) && std::fs::metadata(folder).is_ok_and(|meta| meta.ino() == id) {
                return Some(folder.clone());
            }
            self.folders.remove(&id);
        }
        if !self.batch.walked.insert(uid) {
            return None;
        }
        if self.folders.len() > MOST_KNOWN / 2 {
            self.folders.clear();
        }
        self.folders.insert(std::fs::metadata(&slice).ok()?.ino(), slice.clone());
        let (mut left, mut next) = (MOST_FOLDERS, vec![(slice, 0)]);
        while let Some((folder, depth)) = next.pop() {
            let Ok(list) = std::fs::read_dir(folder) else { continue };
            for entry in list.flatten() {
                if left == 0 || !entry.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                left -= 1;
                // The listing says each one's inode: no folder is asked on its own
                self.folders.insert(entry.ino(), entry.path());
                if depth < 8 {
                    next.push((entry.path(), depth + 1));
                }
            }
        }
        self.folders.get(&id).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    fn desktops() -> (Desktops, PathBuf) {
        let folder = std::env::temp_dir().join(format!("outbound-desktops-{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::create_dir_all(&folder).unwrap();
        for (id, words) in [
            ("org.mozilla.firefox", "Name=Firefox\nExec=firefox %u\n"),
            ("org.gnome.Ptyxis", "Name=Terminal\nExec=ptyxis\nCategories=System;TerminalEmulator;\n"),
            ("org.gnome.Weather", "Name=Weather\nExec=gapplication launch org.gnome.Weather\n"),
            ("org.example.Chat", "Name=Chat\nExec=chat\n"),
        ] {
            std::fs::write(folder.join(format!("{id}.desktop")), format!("[Desktop Entry]\n{words}")).unwrap();
        }
        (Desktops(vec![folder.clone()]), folder)
    }

    fn process(program: &str, unit: &str) -> Facts {
        Facts { program: program.into(), unit: unit.into(), words: vec![program.into()], ..Facts::default() }
    }

    #[test]
    fn units_name_their_apps() {
        for (unit, launcher, id) in [
            ("app-gnome-org.mozilla.firefox-1234.scope", "gnome", "org.mozilla.firefox"),
            ("app-flatpak-io.github.x.y-3212274033.scope", "flatpak", "io.github.x.y"),
            ("app-org.chromium.Chromium-18.scope", "", "org.chromium.Chromium"),
            ("app-gnome-amethystora\\x2dvault-404322.scope", "gnome", "amethystora-vault"),
            ("app-gnome-org.gnome.Software@autostart.service", "gnome", "org.gnome.Software"),
            ("dbus-:1.2-org.gnome.Nautilus@0.service", "dbus", "org.gnome.Nautilus"),
        ] {
            assert_eq!(unit_app(unit), Some((launcher.to_string(), id.to_string())), "{unit}");
        }
        for unit in ["kitty-10088-0.scope", "pipewire.service", "app-x.scope", "app-a-b-c-1.scope", "app-gnome-..\\x2f..-1.scope", "app-\\x", "session-2.scope", ""] {
            assert_eq!(unit_app(unit), None, "{unit}");
        }
    }

    #[test]
    fn an_app_is_named_by_its_launcher_only_when_its_program_fits() {
        let (desktops, folder) = desktops();
        let unit = "app-gnome-org.mozilla.firefox-9.scope";
        let real = identify(&process("/usr/lib64/firefox/firefox", unit), &desktops);
        assert_eq!((real.kind, real.name.as_str(), &real.note), (Kind::App, "Firefox", &Note::Started));
        assert_eq!(real.key, "app:org.mozilla.firefox:/usr/lib64/firefox/firefox");

        // Another program under Firefox's name is not called Firefox, and no rule of Firefox's holds for it
        let fake = identify(&process("/usr/bin/curl", unit), &desktops);
        assert_eq!((fake.name.as_str(), &fake.note), ("curl", &Note::Mismatch("Firefox".into())));
        assert_ne!(fake.key, real.key);
        let home = identify(&Facts { writable: true, ..process("/var/home/a/firefox", unit) }, &desktops);
        assert_eq!((home.name.as_str(), &home.note), ("firefox", &Note::Writable));

        let weather = Facts { words: vec!["gjs".into(), "/usr/share/org.gnome.Weather/org.gnome.Weather".into()], ..process("/usr/bin/gjs-console", "app-gnome-org.gnome.Weather-3.scope") };
        assert_eq!(identify(&weather, &desktops).name, "Weather");
        let script = Facts { words: vec!["python3".into(), "/var/home/a/x.py".into()], ..process("/usr/bin/python3.15", unit) };
        assert_eq!(identify(&script, &desktops).name, "python3.15");
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_program_in_a_terminal_is_never_an_app() {
        let (desktops, folder) = desktops();
        let unit = "app-gnome-org.mozilla.firefox-9.scope";
        for facts in [
            Facts { terminal: true, ..process("/usr/lib64/firefox/firefox", unit) },
            process("/usr/bin/curl", "kitty-10088-0.scope"),
            process("/usr/bin/curl", "vte-spawn-abc.scope"),
            process("/usr/bin/curl", "app-gnome-org.gnome.Ptyxis-4.scope"),
            process("/usr/bin/ssh", "run-p1-i2.service"),
            process("/usr/libexec/gnome-software-helper", "dbus-:1.2-org.gnome.Nothing@0.service"),
            process("", ""),
        ] {
            assert_eq!(identify(&facts, &desktops).kind, Kind::Program, "{facts:?}");
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_flatpak_is_named_by_its_sandbox_not_by_its_scope() {
        let (desktops, folder) = desktops();
        let facts = Facts { flatpak: Some("org.example.Chat".into()), ..process("/app/bin/x", "app-gnome-org.mozilla.firefox-9.scope") };
        // With a terminal too, which an app in a sandbox can give itself, and in a terminal's own scope
        let shell = Facts { terminal: true, ..facts.clone() };
        let spawned = Facts { terminal: true, unit: "vte-spawn-abc.scope".into(), ..facts.clone() };
        for facts in [facts, shell, spawned] {
            let who = identify(&facts, &desktops);
            assert_eq!((who.kind, who.key.as_str(), who.name.as_str(), who.note), (Kind::Flatpak, "flatpak:org.example.Chat", "Chat", Note::Sandbox));
        }
        assert_eq!(flatpak_name("[Instance]\nname=no\n[Application]\nname=org.x.Y\n").as_deref(), Some("org.x.Y"));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn the_holder_of_a_real_socket_is_found() {
        let (one, _other) = UnixStream::pair().unwrap();
        let inode = std::fs::metadata(format!("/proc/self/fd/{}", one.as_raw_fd())).unwrap().ino();
        // SAFETY: no arguments
        let uid = unsafe { libc::getuid() };
        let facts = Machine::real().holder(inode, uid, None).expect("this process holds it");
        assert_eq!(facts.program, std::env::current_exe().unwrap().to_string_lossy());
        assert_eq!(Machine::real().holder(u64::MAX, uid, Some(1)), None);
    }

    #[test]
    fn a_link_or_a_pipe_where_a_sandbox_keeps_its_word_is_not_read() {
        let folder = std::env::temp_dir().join(format!("outbound-link-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        std::os::unix::fs::symlink("/proc/self/status", folder.join("link")).unwrap();
        let pipe = std::ffi::CString::new(folder.join("pipe").to_str().unwrap()).unwrap();
        // SAFETY: a C string
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        let dir = File::open(&folder).unwrap();
        assert_eq!(read_at(dir.as_raw_fd(), "link", 100), None);
        assert_eq!(read_at(dir.as_raw_fd(), "pipe", 100), None);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_program_that_cannot_be_looked_at_is_the_accounts_not_gone() {
        assert!(writable(Err(io::Error::from(io::ErrorKind::PermissionDenied))), "an AppImage's own mount");
        assert!(writable(Ok((1000, 0o100_755))) && writable(Ok((0, 0o100_757))));
        assert!(!writable(Ok((0, 0o100_755))));
    }

    /// A process as /proc shows it, holding the socket numbered `inode` on its descriptor 3
    fn fake(proc: &std::path::Path, pid: u32, program: &str, inode: u64) {
        let folder = proc.join(pid.to_string());
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(folder.join("fd")).unwrap();
        std::os::unix::fs::symlink(format!("socket:[{inode}]"), folder.join("fd/3")).unwrap();
        std::os::unix::fs::symlink(program, folder.join("exe")).unwrap();
        std::fs::write(folder.join("stat"), format!("{pid} (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {pid}00 0 0")).unwrap();
        // SAFETY: no arguments
        let uid = unsafe { libc::getuid() };
        std::fs::write(folder.join("status"), format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n")).unwrap();
        std::fs::write(folder.join("cgroup"), "0::/x.scope\n").unwrap();
        std::fs::write(folder.join("cmdline"), format!("{program}\0")).unwrap();
    }

    #[test]
    fn what_is_remembered_is_read_again_before_it_is_believed() {
        let proc = std::env::temp_dir().join(format!("outbound-proc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proc);
        // SAFETY: no arguments
        let uid = unsafe { libc::getuid() };
        let mut machine = Machine::at(proc.clone(), proc.join("none"));
        let program = |found: Option<Facts>| found.map(|f| f.program);
        fake(&proc, 10, "/usr/bin/one", 5);
        machine.batch();
        assert_eq!(program(machine.holder(5, uid, None)).as_deref(), Some("/usr/bin/one"));

        // Looked through once a batch: a socket not there then is not looked for again, until the next packets
        fake(&proc, 11, "/usr/bin/two", 6);
        assert_eq!(machine.holder(6, uid, None), None);
        machine.batch();
        assert_eq!(program(machine.holder(6, uid, None)).as_deref(), Some("/usr/bin/two"));

        // The same process, another program (an exec): the next packets get the new one
        fake(&proc, 10, "/usr/bin/three", 5);
        machine.batch();
        assert_eq!(program(machine.holder(5, uid, None)).as_deref(), Some("/usr/bin/three"));

        // A socket closed there and held elsewhere, or nowhere
        fake(&proc, 10, "/usr/bin/three", 7);
        fake(&proc, 12, "/usr/bin/four", 5);
        machine.batch();
        assert_eq!(program(machine.holder(5, uid, None)).as_deref(), Some("/usr/bin/four"));
        std::fs::remove_dir_all(proc.join("12")).unwrap();
        machine.batch();
        assert_eq!(machine.holder(5, uid, None), None);
        std::fs::remove_dir_all(proc).unwrap();
    }

    /// Audit 2026-12-26, R-1: a blocked app that has its socket in no process, or with a program outside, while it is looked up
    #[test]
    fn a_flatpaks_socket_is_its_own_whoever_holds_it() {
        let root = std::env::temp_dir().join(format!("outbound-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // SAFETY: no arguments
        let uid = unsafe { libc::getuid() };
        let (proc, apps) = (root.join("proc"), root.join(format!("cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice")));
        let group = |name: &str, pids: &str| {
            std::fs::create_dir_all(apps.join(name)).unwrap();
            std::fs::write(apps.join(name).join("cgroup.procs"), pids).unwrap();
            Some(std::fs::metadata(apps.join(name)).unwrap().ino())
        };
        let sandboxed = |pid: u32| {
            fake(&proc, pid, "/app/bin/chat", 1);
            std::fs::create_dir_all(proc.join(format!("{pid}/root"))).unwrap();
            std::fs::write(proc.join(format!("{pid}/root/.flatpak-info")), "[Application]\nname=org.example.Chat\n").unwrap();
        };
        // bubblewrap's own process is in the scope and outside the sandbox
        fake(&proc, 9, "/usr/bin/bwrap", 2);
        sandboxed(10);
        fake(&proc, 20, "/usr/bin/dbus-broker", 5);
        fake(&proc, 21, "/usr/bin/curl", 6);
        let chat = group("app-flatpak-org.example.Chat-9.scope", "9\n10\n");
        let empty = group("app-flatpak-org.example.Gone-7.scope", "");
        let posed = group("app-flatpak-org.example.Chat-8.scope", "21\n");
        let terminal = group("vte-spawn-abc.scope", "21\n10\n");
        let firefox = group("app-gnome-org.mozilla.firefox-3.scope", "22\n");
        fake(&proc, 22, "/usr/lib64/firefox/firefox", 7);
        let mut machine = Machine::at(proc.clone(), root.join("cgroup"));
        let mut owner = |inode: u64, cgroup: Option<u64>| {
            machine.batch();
            machine.owner(inode, uid, cgroup).map(|facts| facts.flatpak.unwrap_or(facts.program))
        };
        assert_eq!(owner(99, chat).as_deref(), Some("org.example.Chat"), "in nobody's hands");
        assert_eq!(owner(99, empty).as_deref(), Some("org.example.Gone"), "by the scope's name, when nothing is left in it");
        assert_eq!(owner(5, chat).as_deref(), Some("org.example.Chat"), "in the bus's hands");
        assert_eq!(owner(99, firefox).as_deref(), Some("/usr/lib64/firefox/firefox"), "any other app's by its group too");
        // A program outside is what it is: a scope of the app's name is not the app, and a Flatpak beside it in a terminal is not it
        assert_eq!(owner(6, posed).as_deref(), Some("/usr/bin/curl"));
        assert_eq!(owner(6, terminal).as_deref(), Some("/usr/bin/curl"));
        assert_eq!(owner(6, None).as_deref(), Some("/usr/bin/curl"));
        assert_eq!(owner(99, None), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_full_look_leaves_other_accounts_processes_alone() {
        let proc = std::env::temp_dir().join(format!("outbound-others-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proc);
        fake(&proc, 10, "/usr/bin/one", 5);
        // SAFETY: no arguments
        let uid = unsafe { libc::getuid() };
        let mut machine = Machine::at(proc.clone(), proc.join("none"));
        assert_eq!(machine.holder(5, uid + 4242, None), None);
        machine.batch();
        assert!(machine.holder(5, uid, None).is_some());
        std::fs::remove_dir_all(proc).unwrap();
    }

    #[test]
    fn one_persons_session_and_no_other() {
        let root = std::env::temp_dir().join(format!("outbound-sessions-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let machine = Machine::at("/proc".into(), root.clone());
        let slice = |name: &str| std::fs::create_dir_all(root.join("user.slice").join(name)).unwrap();
        assert_eq!(machine.sole_person(), None);
        // The display manager's and a greeter's are nobody's
        for name in ["user-42.slice", "user-60578.slice", "user-1000.slice"] {
            slice(name);
        }
        assert_eq!(machine.sole_person(), Some(1000));
        slice("user-1001.slice");
        assert_eq!(machine.sole_person(), None);
        std::fs::remove_dir(root.join("user.slice/user-1001.slice")).unwrap();
        slice("user-0.slice");
        assert_eq!(machine.sole_person(), None, "root's lookups are not the person's either");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A process of `uid` that holds the sockets given to it and `FILES` other files, until killed
    fn spawn(uid: u32, ready: RawFd) -> i32 {
        const FILES: usize = 100;
        // SAFETY: the child calls only what is safe after a fork, and never returns
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                libc::setresgid(uid, uid, uid);
                libc::setresuid(uid, uid, uid);
                libc::prctl(libc::PR_SET_DUMPABLE, 1);
                for _ in 0..FILES {
                    libc::dup(1);
                }
                libc::write(ready, [1u8].as_ptr().cast(), 1);
                loop {
                    libc::pause();
                }
            }
            pid
        }
    }

    /// The wait of the last of 500 connections that arrive at once, with 300 containers' control groups. As root in a
    /// throw-away container with CAP_SYS_PTRACE, since it forks 500 processes:
    /// cargo test --release -p amethystora-outbound measure_a_burst -- --ignored --nocapture
    #[test]
    #[ignore = "a measurement"]
    fn measure_a_burst() {
        const CONTAINERS: usize = 300;
        const CONNECTIONS: usize = 500;
        let tree = std::env::temp_dir().join(format!("outbound-burst-{}", std::process::id()));
        let apps = tree.join("user.slice/user-1000.slice/user@1000.service/app.slice");
        let mut ends = [0; 2];
        // SAFETY: the two descriptors are written by the call
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
        // The machine's other processes, half of them another account's, started first
        let mut children: Vec<i32> = (0..200).map(|i| spawn(if i < 100 { 1001 } else { 1000 }, ends[1])).collect();
        let mut held = Vec::new();
        for container in 0..CONTAINERS {
            let count = if container < CONNECTIONS - CONTAINERS { 2 } else { 1 };
            let sockets: Vec<(RawFd, u64)> = (0..count)
                .map(|_| {
                    // SAFETY: plain calls on a socket just made
                    unsafe {
                        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
                        let mut stat: libc::stat = std::mem::zeroed();
                        assert_eq!(libc::fstat(fd, &mut stat), 0);
                        (fd, stat.st_ino)
                    }
                })
                .collect();
            let pid = spawn(1000, ends[1]);
            children.push(pid);
            let group = apps.join(format!("libpod-{container}.scope/container"));
            std::fs::create_dir_all(&group).unwrap();
            std::fs::write(group.join("cgroup.procs"), format!("{pid}\n")).unwrap();
            let id = std::fs::metadata(&group).unwrap().ino();
            for (fd, inode) in sockets {
                held.push((inode, id));
                // SAFETY: the parent's copy
                unsafe { libc::close(fd) };
            }
        }
        for _ in &children {
            let mut byte = 0u8;
            // SAFETY: one byte into a local
            assert_eq!(unsafe { libc::read(ends[0], (&raw mut byte).cast(), 1) }, 1);
        }
        for (what, gone_every) in [("all held", 0), ("one in ten closed", 10), ("all closed", 1)] {
            let mut machine = Machine::at("/proc".into(), tree.clone());
            let (mut found, mut longest) = (0, std::time::Duration::ZERO);
            let start = std::time::Instant::now();
            for (at, &(inode, id)) in held.iter().enumerate() {
                if at % crate::nfq::BATCH == 0 {
                    machine.batch();
                }
                let inode = if gone_every > 0 && at % gone_every == 0 { inode + (1 << 40) } else { inode };
                let one = std::time::Instant::now();
                found += usize::from(machine.holder(inode, 1000, Some(id)).is_some());
                longest = longest.max(one.elapsed());
            }
            println!("BURST {what}: last verdict after {:?}, longest lookup {longest:?}, {found} found of {CONNECTIONS}", start.elapsed());
            assert!(gone_every > 0 || found == CONNECTIONS, "a socket somebody holds was not found in time");
        }
        for pid in children {
            // SAFETY: children of this test, by their number
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::waitpid(pid, std::ptr::null_mut(), 0);
            }
        }
        let _ = std::fs::remove_dir_all(tree);
    }
}
