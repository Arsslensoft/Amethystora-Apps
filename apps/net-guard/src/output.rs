//! Where a finding goes: the allowlist, the file the watcher reads, the proof, the notice with its buttons and, as
//! NET_RESPONSE says, the disconnect. The guard changes nothing itself: it starts the unit whose helper does.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::config::{Config, Evidence, Key, Mode, Response};
use crate::event::Link;
use crate::evidence::{self, Ring};
use crate::guard::{Finding, Level};
use crate::store::write_private;

// Paced by the clock that cannot be set: a clock set back must not hold a finding or the watcher for hours
/// The same finding is delivered once in this long
const REPEAT: Duration = Duration::from_secs(600);
/// The watcher's network part at most this often, and at once for a critical finding
pub const WATCH_EVERY: Duration = Duration::from_secs(600);
/// Critical findings in a burst start it at once, then once more after this, for what came while it ran
const WATCH_URGENT: Duration = Duration::from_secs(30);
/// What is set up on the network that was joined (proxies, authorities, checks) is read at most this often
const READERS_EVERY: Duration = Duration::from_secs(3600);
/// The hand-off file never grows past this, whatever a network does
const HANDOFF_MAX: u64 = 1 << 20;

/// Different findings of one kind (switch, what it saw, network and level) delivered in this long: anybody on a network can make up
/// any number of them, and each costs a line, a file of proof and a notice
const KIND_EVERY: Duration = Duration::from_secs(3600);
const KIND_MOST: u32 = 8;
/// A notice is open no longer than its unit runs (RuntimeMaxSec)
const NOTICE_LONGEST: Duration = Duration::from_secs(12 * 3600 + 300);
/// A disconnect in hand is not asked for again
const DISCONNECT_EVERY: Duration = Duration::from_secs(30);

/// What to do about a certain finding
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Reaction {
    Nothing,
    /// A notice with Disconnect, This is expected and Open Security
    Ask,
    /// Disconnect, then the notice with Reconnect
    Disconnect,
}

/// The table of NET_RESPONSE: critical findings of the middleman detectors only, never a drill's
pub fn react(response: Response, key: Key, level: Level, home: bool, drill: bool) -> Reaction {
    let applies = matches!(
        key,
        Key::Twin | Key::Deauth | Key::Router | Key::Poison | Key::Routes
    );
    if level != Level::Critical || !applies || drill {
        return Reaction::Nothing;
    }
    match response {
        Response::Ask => Reaction::Ask,
        Response::Away if home => Reaction::Ask,
        Response::Away | Response::Always => Reaction::Disconnect,
    }
}

/// The machine's folders, under a stand-in root for the tests
#[derive(Clone)]
pub struct Paths {
    pub root: PathBuf,
}

impl Paths {
    pub fn new(root: &str) -> Paths {
        Paths {
            root: PathBuf::from(if root.is_empty() { "/" } else { root }),
        }
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    pub fn state(&self) -> PathBuf {
        self.at("/var/lib/amethystora/net-guard")
    }

    pub fn evidence(&self) -> PathBuf {
        self.state().join("evidence")
    }

    pub fn networks(&self) -> PathBuf {
        self.state().join("networks.json")
    }

    pub fn handoff(&self) -> PathBuf {
        self.at("/var/lib/amethystora/security/net-guard.jsonl")
    }

    pub fn run(&self) -> PathBuf {
        self.at("/run/amethystora-net-guard")
    }

    /// There while the watcher's network part is to read what a network can set up
    pub fn readers(&self) -> PathBuf {
        self.at("/var/lib/amethystora/security/net-guard.readers")
    }

    /// The encrypted DNS command's own files: on while the first is there and the second, a pause, is not
    pub fn dns(&self) -> [PathBuf; 2] {
        [
            self.at("/etc/systemd/resolved.conf.d/60-amethystora-dns.conf"),
            self.at("/run/systemd/resolved.conf.d/99-amethystora-dns-pause.conf"),
        ]
    }

    pub fn home_list(&self) -> PathBuf {
        self.at("/etc/amethystora/firewall-home")
    }

    /// The allowlists, the image's and the machine's
    pub fn allow(&self, key: Key) -> [PathBuf; 2] {
        [
            self.at("/usr/share/amethystora/allow.d")
                .join(key.watcher()),
            self.at("/etc/amethystora/allow.d").join(key.watcher()),
        ]
    }

    /// Whether a drill holds this interface (`ame security network drill` writes when it ends). Only a mark that is
    /// root's, in a folder that is root's, and that nobody else can write: the guard runs as root (in a test, its own).
    pub fn drill(&self, iface: &str, now: u64) -> bool {
        if iface.is_empty() || iface.contains('/') || iface.starts_with('.') {
            return false;
        }
        // SAFETY: no arguments, cannot fail
        let own = unsafe { libc::geteuid() };
        let trusted = |m: &fs::Metadata| m.uid() == own && m.mode() & 0o022 == 0;
        let folder = self.run().join("drill");
        let mark = folder.join(iface);
        fs::symlink_metadata(&folder).is_ok_and(|m| m.is_dir() && trusted(&m))
            && fs::symlink_metadata(&mark)
                .is_ok_and(|m| m.is_file() && m.len() <= 32 && trusted(&m))
            && fs::read_to_string(&mark)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .is_some_and(|until| until > now)
    }
}

/// A glob with `*` only, as an allowlist entry of a name is
pub fn glob(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for p in middle {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Whether the owner allowed `entry`: the whole entry, the profile's UUID alone (every access point and address of that
/// network), or for a name a glob of it
pub fn allowed(paths: &Paths, key: Key, entry: &str) -> bool {
    paths.allow(key).iter().any(|file| {
        fs::read_to_string(file)
            .unwrap_or_default()
            .lines()
            .take(4096)
            .any(|line| {
                let line = line.trim();
                !line.is_empty()
                    && !line.starts_with('#')
                    && (line == entry
                        || entry.split_once(' ').is_some_and(|(uuid, _)| line == uuid)
                        || key == Key::Answers && line.contains('*') && glob(line, entry))
            })
    })
}

/// Starts a unit without waiting for it
pub fn start_unit(systemctl: &str, unit: &str) -> bool {
    let done = Command::new(systemctl)
        .args(["--no-block", "start", "--", unit])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status();
    let started = done.is_ok_and(|s| s.success());
    if !started {
        eprintln!("net-guard: could not start {unit}");
    }
    started
}

/// A number that stands for a detector and a network, on every start the same
fn kind_number(key: Key, uuid: &str) -> u64 {
    let bytes = key.watcher().bytes().chain([0]).chain(uuid.bytes());
    bytes.fold(0xcbf29ce484222325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

/// One JSON line at the end of the hand-off file. The watcher renames the file before it reads it, so the lock and the
/// check that the name still is this file keep a line from going into one already read.
pub fn append(path: &Path, line: &str) -> std::io::Result<()> {
    for _ in 0..3 {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        // SAFETY: a lock on our own descriptor, released when it closes
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let opened = file.metadata()?;
        // Renamed or taken away while the lock was waited for: a new file
        if !fs::metadata(path).is_ok_and(|m| m.ino() == opened.ino()) {
            continue;
        }
        if opened.len() + line.len() as u64 > HANDOFF_MAX {
            return Err(std::io::Error::other("the hand-off file is full"));
        }
        return file.write_all(format!("{line}\n").as_bytes());
    }
    Err(std::io::Error::other("the hand-off file kept moving"))
}

pub struct Output {
    pub paths: Paths,
    pub systemctl: String,
    said: HashMap<(Key, String, Level), Instant>,
    /// How many findings of each kind were delivered, and since when
    kinds: HashMap<(Key, &'static str, Option<String>, Level), (Instant, u32)>,
    /// The mark of the last notice of each switch and network, there while the notice is
    open: HashMap<(Key, String), (PathBuf, Instant)>,
    /// When each network was last disconnected
    disconnected: HashMap<String, Instant>,
    sequence: u64,
    watched: Option<Instant>,
    read: Option<Instant>,
    /// When the watcher is to be started for findings that came too soon after its last start
    pub watch_due: Option<Instant>,
}

impl Output {
    pub fn new(paths: Paths, systemctl: &str) -> Output {
        Output {
            paths,
            systemctl: systemctl.to_string(),
            said: HashMap::new(),
            kinds: HashMap::new(),
            open: HashMap::new(),
            disconnected: HashMap::new(),
            sequence: 0,
            watched: None,
            read: None,
            watch_due: None,
        }
    }

    /// Starts the watcher's network part, now when the last start is long enough ago, else once it is
    pub fn watch(&mut self, now: Instant, urgent: bool) {
        let gap = if urgent { WATCH_URGENT } else { WATCH_EVERY };
        match self.watched.map(|t| t + gap).filter(|&due| now < due) {
            None => {
                self.watched = Some(now);
                self.watch_due = None;
                start_unit(&self.systemctl, "amethystora-security-watch-net.service");
            }
            Some(due) => {
                self.watch_due = Some(self.watch_due.map_or(due, |d| d.min(due)));
            }
        }
    }

    /// Asks the watcher's network part to read the proxies, authorities and switched-off checks too, which a network
    /// can bring with it: it reads them only when asked, so that a finding costs no more than itself
    pub fn readers(&mut self, now: Instant) {
        if self
            .read
            .is_some_and(|t| now.duration_since(t) < READERS_EVERY)
        {
            return;
        }
        self.read = Some(now);
        if let Err(e) = write_private(&self.paths.readers(), b"") {
            eprintln!("net-guard: the watcher could not be asked: {e}");
        }
        self.watch(now, false);
    }

    /// Counts one more finding of its kind, and returns how many there were lately
    fn count(&mut self, f: &Finding, now: Instant) -> u32 {
        self.kinds
            .retain(|_, &mut (t, _)| now.duration_since(t) < KIND_EVERY);
        let kind = (f.key, f.about, f.uuid.clone(), f.level);
        let (_, n) = self.kinds.entry(kind).or_insert((now, 0));
        *n = n.saturating_add(1);
        *n
    }

    /// Delivers one finding. Returns whether the network's picture may be learned from the join it came with: not for a
    /// critical finding the owner has not allowed.
    pub fn deliver(
        &mut self,
        mut f: Finding,
        link: Option<&Link>,
        config: &Config,
        ring: &Ring,
        now: u64,
        instant: Instant,
    ) -> bool {
        if config.mode(f.key) == Mode::Record {
            f.level = Level::Quiet;
        }
        let permitted = [&f.allow, &f.subject]
            .into_iter()
            .flatten()
            .any(|e| allowed(&self.paths, f.key, e));
        if permitted {
            f.level = Level::Quiet;
        }
        let learn = f.level != Level::Critical;
        let drill = link.is_some_and(|l| l.practice || self.paths.drill(&l.iface, now));
        if drill {
            f.text = format!("Drill: {}", f.text);
        } else if f.text.starts_with("Drill: ") {
            // The watcher files a drill quiet: only the mark makes one, never a name somebody else chose
            f.text.insert_str(0, "Network: ");
        }
        let seen = (
            f.key,
            f.allow.clone().unwrap_or_else(|| f.text.clone()),
            f.level,
        );
        if self
            .said
            .get(&seen)
            .is_some_and(|&t| instant.duration_since(t) < REPEAT)
        {
            return learn;
        }
        // The first of its kind is always said, and after a few in an hour, once, that there are more. The practice
        // network has nobody on it but the drill
        let count = if drill { 1 } else { self.count(&f, instant) };
        if count > KIND_MOST {
            // Whoever stays is still taken off
            if f.level == Level::Critical
                && let Some(l) = link
                && react(config.response, f.key, f.level, l.home, drill) == Reaction::Disconnect
            {
                self.disconnect(l, instant);
            }
            if count > KIND_MOST + 1 {
                return learn;
            }
            f.text = format!(
                "More of the same on {}, too many to list one by one for the next hour: something on the network may be \
                 making them up",
                link.map_or("this network", |l| &l.name)
            );
            f.allow = None;
        }
        if self.said.len() >= 1024 {
            self.said
                .retain(|_, &mut t| instant.duration_since(t) < REPEAT);
        }
        self.said.insert(seen, instant);

        self.sequence += 1;
        let id = format!("{now}-{}", self.sequence);
        let home = link.is_some_and(|l| l.home);
        let reaction = match link {
            _ if count > KIND_MOST => Reaction::Nothing,
            Some(_) => react(config.response, f.key, f.level, home, drill),
            None => Reaction::Nothing,
        };
        let noticed =
            reaction != Reaction::Nothing && self.notice(&id, &f, link, reaction, instant);

        let mut line = json!({
            "time": now, "key": f.key.watcher(), "level": f.level.name(), "tactic": f.tactic, "text": f.text,
        });
        if let Some(entry) = &f.allow {
            line["allow"] = json!(entry);
        }
        if permitted {
            line["allowed"] = json!("yes");
        }
        if noticed {
            line["noticed"] = json!("yes");
        }
        // Kept with the finding, so that forgetting the network finds it
        if let Some(l) = link {
            line["network"] = json!(l.name);
        }
        if let Err(e) = append(&self.paths.handoff(), &line.to_string()) {
            eprintln!("net-guard: a finding could not be written: {e}");
        }

        // Proof of a network finding, away from home only unless NET_EVIDENCE is on, and never of the practice network
        let keep = match config.evidence {
            Evidence::Off => false,
            Evidence::Away => !home,
            Evidence::On => true,
        };
        if keep
            && !drill
            && count <= KIND_MOST
            && f.level > Level::Quiet
            && !ring.is_empty()
            && let Some(l) = link
        {
            let dir = self.paths.evidence();
            let ok = fs::create_dir_all(&dir).and_then(|()| {
                evidence::write(
                    &dir,
                    &id,
                    kind_number(f.key, &l.uuid),
                    ring,
                    Some(l.ifindex),
                )
            });
            if let Err(e) = ok {
                eprintln!("net-guard: proof could not be written: {e}");
            }
        }
        self.watch(instant, f.level == Level::Critical);
        learn
    }

    /// Leaves the network, once while it is being left
    fn disconnect(&mut self, link: &Link, now: Instant) {
        self.disconnected
            .retain(|_, &mut t| now.duration_since(t) < DISCONNECT_EVERY);
        if link.iface.contains(':') || self.disconnected.contains_key(&link.uuid) {
            return;
        }
        self.disconnected.insert(link.uuid.clone(), now);
        start_unit(
            &self.systemctl,
            &format!(
                "amethystora-net-guard-apply@disconnect:{}.service",
                link.iface
            ),
        );
    }

    /// Writes what the notice shows, then starts it, after the disconnect when there is one. One notice of a switch and
    /// network is open at a time: `false` for another, which the watcher then says in its own.
    fn notice(
        &mut self,
        id: &str,
        f: &Finding,
        link: Option<&Link>,
        reaction: Reaction,
        now: Instant,
    ) -> bool {
        let Some(link) = link else { return false };
        if reaction == Reaction::Disconnect {
            self.disconnect(link, now);
        }
        self.open
            .retain(|_, (mark, t)| now.duration_since(*t) < NOTICE_LONGEST && mark.exists());
        let of = (f.key, link.uuid.clone());
        if self.open.contains_key(&of) {
            return false;
        }
        let folder = self.paths.run().join("notice");
        let mark = folder.join(format!("{id}.open"));
        let content = json!({
            "id": id, "key": f.key.watcher(), "allow": f.allow, "uuid": link.uuid, "iface": link.iface,
            "name": link.name, "text": f.text,
            "action": if reaction == Reaction::Disconnect { "disconnected" } else { "ask" },
        });
        let written = fs::create_dir_all(&folder).and_then(|()| {
            write_private(
                &folder.join(format!("{id}.json")),
                content.to_string().as_bytes(),
            )?;
            // The notice's unit takes it away as it ends
            write_private(&mark, b"")
        });
        if let Err(e) = written {
            eprintln!("net-guard: a notice could not be written: {e}");
            return false;
        }
        let started = start_unit(
            &self.systemctl,
            &format!("amethystora-net-guard-notice@{id}.service"),
        );
        if started {
            self.open.insert(of, (mark, now));
        } else {
            let _ = fs::remove_file(mark);
        }
        started
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::tactic;
    use crate::guard::tests::{config, wifi};

    #[test]
    fn the_reaction_table() {
        use Level::*;
        use Reaction::*;
        for key in Key::ALL.iter().copied() {
            let applies = matches!(
                key,
                Key::Twin | Key::Deauth | Key::Router | Key::Poison | Key::Routes
            );
            for response in [Response::Ask, Response::Away, Response::Always] {
                for home in [true, false] {
                    for level in [Quiet, Normal] {
                        assert_eq!(react(response, key, level, home, false), Nothing);
                    }
                    assert_eq!(react(response, key, Critical, home, true), Nothing);
                    let want = match (applies, response, home) {
                        (false, ..) => Nothing,
                        (true, Response::Ask, _) | (true, Response::Away, true) => Ask,
                        _ => Disconnect,
                    };
                    assert_eq!(
                        react(response, key, Critical, home, false),
                        want,
                        "{key:?} {response:?} {home}"
                    );
                }
            }
        }
    }

    #[test]
    fn globs() {
        assert!(glob("*.example.net", "a.b.example.net"));
        assert!(!glob("*.example.net", "example.net.evil.org"));
        assert!(glob("a*c*e", "abcde"));
        assert!(!glob("a*c", "abd"));
        assert!(glob("abc", "abc") && !glob("abc", "abcd"));
    }

    fn stand_in(name: &str) -> (PathBuf, Output) {
        let root =
            std::env::temp_dir().join(format!("net-guard-output-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = Paths::new(root.to_str().unwrap());
        for d in [
            paths.state(),
            paths.run(),
            paths.handoff().parent().unwrap().to_path_buf(),
        ] {
            fs::create_dir_all(d).unwrap();
        }
        // What systemctl is asked for is written down, one line each
        let calls = root.join("calls");
        let systemctl = root.join("systemctl");
        fs::write(
            &systemctl,
            format!("#!/bin/sh\necho \"$4\" >>{}\n", calls.display()),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&systemctl, fs::Permissions::from_mode(0o755)).unwrap();
        (root, Output::new(paths, systemctl.to_str().unwrap()))
    }

    /// The monotonic clock, `seconds` into the test
    fn at(seconds: u64) -> Instant {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *START.get_or_init(Instant::now) + Duration::from_secs(seconds)
    }

    fn finding(key: Key, level: Level) -> Finding {
        Finding {
            key,
            level,
            tactic: tactic::CREDENTIAL_ACCESS,
            text: "Something".into(),
            allow: Some("u aa".into()),
            subject: None,
            about: "",
            uuid: Some("u".into()),
        }
    }

    fn lines(o: &Output) -> Vec<serde_json::Value> {
        fs::read_to_string(o.paths.handoff())
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn calls(root: &Path) -> String {
        fs::read_to_string(root.join("calls")).unwrap_or_default()
    }

    #[test]
    fn a_critical_finding_is_written_noticed_and_disconnected_away() {
        let (root, mut o) = stand_in("critical");
        let mut c = config(&[Key::Router]);
        c.response = Response::Away;
        c.evidence = Evidence::Away;
        let mut link = wifi("u");
        link.home = false;
        let mut ring = Ring::default();
        ring.push(link.ifindex, &[0; 60]);
        assert!(!o.deliver(
            finding(Key::Router, Level::Critical),
            Some(&link),
            &c,
            &ring,
            5000,
            at(5000)
        ));
        let l = lines(&o);
        assert_eq!(
            (l[0]["key"].as_str(), l[0]["noticed"].as_str()),
            (Some("net-router"), Some("yes"))
        );
        let started = calls(&root);
        assert!(started.contains("amethystora-net-guard-apply@disconnect:wlan0.service"));
        assert!(started.contains("amethystora-net-guard-notice@5000-1.service"));
        assert!(started.contains("amethystora-security-watch-net.service"));
        assert!(o.paths.evidence().join("5000-1.pcapng").exists());
        let notice = fs::read_to_string(o.paths.run().join("notice/5000-1.json")).unwrap();
        assert!(notice.contains("\"disconnected\""));
        // Again at once: nothing
        o.deliver(
            finding(Key::Router, Level::Critical),
            Some(&link),
            &c,
            &ring,
            5001,
            at(5001),
        );
        assert_eq!(lines(&o).len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_flood_is_a_few_notices_and_no_lost_proof() {
        use crate::detect::{Detector, router::Router};
        use crate::event::Event;
        use crate::guard::Guard;
        use crate::parse::{self, tests::dhcp_answer};
        let (root, mut o) = stand_in("flood");
        let mut c = config(&[Key::Router]);
        c.evidence = Evidence::On;
        let link = wifi("u");
        let mut ring = Ring::default();
        ring.push(link.ifindex, &[0; 60]);
        let old = o.paths.evidence().join("1-1.pcapng");
        fs::create_dir_all(o.paths.evidence()).unwrap();
        fs::write(&old, "proof").unwrap();

        let mut g = Guard::seeded(c);
        g.owner = "router";
        g.links.insert("u".into(), link.clone());
        let mut d = Router::default();
        d.event(&mut g, &Event::Joined(&link));
        g.ask(link.ifindex, 7);
        for n in 0..5000u16 {
            let [a, b] = n.to_be_bytes();
            let server = [10, 1, a, b];
            // Half in the exchange this machine started, half in made-up ones
            let xid = if n % 2 == 0 { 7 } else { 8 };
            let bytes = dhcp_answer(xid, 2, server, server, server);
            let frame = parse::frame(&bytes).unwrap();
            d.event(
                &mut g,
                &Event::Frame {
                    link: &link,
                    frame: &frame,
                },
            );
            for f in std::mem::take(&mut g.found) {
                o.deliver(f, Some(&link), &c, &ring, 5000, at(5000));
            }
        }
        let started = calls(&root);
        assert_eq!(started.matches("-notice@").count(), 1, "one notice open");
        assert!(started.lines().count() <= 2, "{started}");
        let l = lines(&o);
        let of = |level: &str| l.iter().filter(|x| x["level"] == level).count() as u32;
        assert_eq!(
            (of("critical"), of("normal")),
            (KIND_MOST + 1, KIND_MOST + 1)
        );
        assert_eq!(l[0]["noticed"], "yes");
        let last = l.last().unwrap();
        assert!(last["text"].as_str().unwrap().starts_with("More of the"));
        assert!(old.exists(), "a flood took older proof away");

        // The router itself taken over in the middle of it is still said, with its proof
        let mut taken = finding(Key::Router, Level::Critical);
        taken.about = "router";
        taken.allow = Some("u taken".into());
        let id = o.sequence;
        o.deliver(taken, Some(&link), &c, &ring, 5000, at(5000));
        assert!(o.sequence > id);
        assert_eq!(lines(&o).last().unwrap()["allow"], "u taken");

        // Another network's, and another switch's, are the first of their kind
        let mut other = finding(Key::Router, Level::Critical);
        other.uuid = Some("v".into());
        other.allow = Some("v aa".into());
        o.deliver(other, Some(&wifi("v")), &c, &ring, 5001, at(5001));
        assert_eq!(lines(&o).last().unwrap()["noticed"], "yes");
        // Once the notice is answered, and the hour is over, the next has its own
        for f in fs::read_dir(o.paths.run().join("notice")).unwrap() {
            let f = f.unwrap().path();
            if f.extension().is_some_and(|x| x == "open") {
                fs::remove_file(f).unwrap();
            }
        }
        let mut next = finding(Key::Router, Level::Critical);
        next.allow = Some("u next".into());
        o.deliver(next, Some(&link), &c, &ring, 8700, at(5000 + 3601));
        assert_eq!(lines(&o).last().unwrap()["noticed"], "yes");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn past_the_few_it_still_disconnects() {
        let (root, mut o) = stand_in("leave");
        let mut c = config(&[Key::Router]);
        c.response = Response::Always;
        let link = wifi("u");
        for n in 0..100u64 {
            let mut f = finding(Key::Router, Level::Critical);
            f.allow = Some(format!("u {n}"));
            o.deliver(f, Some(&link), &c, &Ring::default(), 5000, at(5000 + n));
        }
        // 100 seconds of them: at once, and every half minute it is still there
        assert_eq!(calls(&root).matches("disconnect:wlan0").count(), 4);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn record_and_allowed_are_quiet_and_learned() {
        let (root, mut o) = stand_in("quiet");
        let mut c = config(&[Key::Router]);
        c.set(Key::Router, Mode::Record);
        let link = wifi("u");
        let ring = Ring::default();
        assert!(o.deliver(
            finding(Key::Router, Level::Critical),
            Some(&link),
            &c,
            &ring,
            5000,
            at(5000)
        ));
        assert_eq!(lines(&o)[0]["level"], "quiet");
        let allow = root.join("etc/amethystora/allow.d");
        fs::create_dir_all(&allow).unwrap();
        fs::write(allow.join("net-twin"), "# ours\nu\n").unwrap();
        let c = config(&[Key::Twin]);
        assert!(o.deliver(
            finding(Key::Twin, Level::Critical),
            Some(&link),
            &c,
            &ring,
            6000,
            at(6000)
        ));
        assert_eq!(lines(&o)[1]["allowed"], "yes");
        assert!(!calls(&root).contains("notice"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_drill_is_labelled_and_never_reacted_to_and_the_watcher_is_paced() {
        let (root, mut o) = stand_in("drill");
        let mut c = config(&[Key::Router]);
        c.response = Response::Always;
        let mut link = wifi("u");
        link.iface = "drill0".into();
        fs::create_dir_all(o.paths.run().join("drill")).unwrap();
        let mark = o.paths.run().join("drill/drill0");
        fs::write(&mark, "9000\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        mode(&o.paths.run().join("drill"), 0o755);
        // A mark somebody else could write, or a link to one, is no mark
        mode(&mark, 0o666);
        assert!(!o.paths.drill("drill0", 5000));
        mode(&mark, 0o644);
        std::os::unix::fs::symlink(&mark, o.paths.run().join("drill/link0")).unwrap();
        assert!(!o.paths.drill("link0", 5000));
        assert!(o.paths.drill("drill0", 5000) && !o.paths.drill("drill0", 9000));
        let ring = Ring::default();
        o.deliver(
            finding(Key::Router, Level::Critical),
            Some(&link),
            &c,
            &ring,
            5000,
            at(5000),
        );
        assert!(
            lines(&o)[0]["text"]
                .as_str()
                .unwrap()
                .starts_with("Drill: ")
        );
        assert!(!calls(&root).contains("notice") && !calls(&root).contains("disconnect"));
        // A normal finding soon after waits for the watcher's turn
        o.deliver(
            finding(Key::Router, Level::Normal),
            Some(&link),
            &c,
            &ring,
            5100,
            at(5100),
        );
        assert_eq!(o.watch_due, Some(at(5000) + WATCH_EVERY));
        assert_eq!(calls(&root).matches("watch-net").count(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_clock_set_back_holds_nothing() {
        let (root, mut o) = stand_in("clock");
        let c = config(&[Key::Router]);
        let link = wifi("u");
        let ring = Ring::default();
        let normal = || finding(Key::Router, Level::Normal);
        o.deliver(normal(), Some(&link), &c, &ring, 100_000, at(0));
        // Set back two hours, and eleven minutes on
        o.deliver(normal(), Some(&link), &c, &ring, 100_000 - 7200, at(660));
        assert_eq!(lines(&o).len(), 2);
        assert_eq!(calls(&root).matches("watch-net").count(), 2);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_looked_up_name_is_allowed_by_its_glob_and_written_nowhere() {
        let (root, mut o) = stand_in("subject");
        let allow = root.join("etc/amethystora/allow.d");
        fs::create_dir_all(&allow).unwrap();
        fs::write(allow.join("net-answers"), "*.example.org\n").unwrap();
        let mut f = finding(Key::Answers, Level::Normal);
        f.allow = Some("u rebinding".into());
        f.subject = Some("canary-host.example.org".into());
        let c = config(&[Key::Answers]);
        let link = wifi("u");
        o.deliver(f, Some(&link), &c, &Ring::default(), 5000, at(5000));
        let l = &lines(&o)[0];
        assert_eq!(l["allowed"], "yes");
        assert_eq!(l["network"], "Home");
        assert!(!l.to_string().contains("canary-host"));
        fs::remove_dir_all(root).unwrap();
    }
}
