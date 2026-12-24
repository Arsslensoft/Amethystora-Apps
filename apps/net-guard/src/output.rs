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
pub fn start_unit(systemctl: &str, unit: &str) {
    let done = Command::new(systemctl)
        .args(["--no-block", "start", "--", unit])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status();
    if !done.is_ok_and(|s| s.success()) {
        eprintln!("net-guard: could not start {unit}");
    }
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
        if self.said.len() >= 1024 {
            self.said
                .retain(|_, &mut t| instant.duration_since(t) < REPEAT);
        }
        self.said.insert(seen, instant);

        self.sequence += 1;
        let id = format!("{now}-{}", self.sequence);
        let home = link.is_some_and(|l| l.home);
        let reaction = match link {
            Some(_) => react(config.response, f.key, f.level, home, drill),
            None => Reaction::Nothing,
        };
        let noticed = reaction != Reaction::Nothing && self.notice(&id, &f, link, reaction);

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
            && f.level > Level::Quiet
            && !ring.is_empty()
            && let Some(l) = link
        {
            let dir = self.paths.evidence();
            let ok = fs::create_dir_all(&dir)
                .and_then(|()| evidence::write(&dir, &id, ring, Some(l.ifindex)));
            if let Err(e) = ok {
                eprintln!("net-guard: proof could not be written: {e}");
            }
        }
        self.watch(instant, f.level == Level::Critical);
        learn
    }

    /// Writes what the notice shows, then starts it, after the disconnect when there is one
    fn notice(&mut self, id: &str, f: &Finding, link: Option<&Link>, reaction: Reaction) -> bool {
        let Some(link) = link else { return false };
        let folder = self.paths.run().join("notice");
        let content = json!({
            "id": id, "key": f.key.watcher(), "allow": f.allow, "uuid": link.uuid, "iface": link.iface,
            "name": link.name, "text": f.text,
            "action": if reaction == Reaction::Disconnect { "disconnected" } else { "ask" },
        });
        let written = fs::create_dir_all(&folder).and_then(|()| {
            write_private(
                &folder.join(format!("{id}.json")),
                content.to_string().as_bytes(),
            )
        });
        if let Err(e) = written {
            eprintln!("net-guard: a notice could not be written: {e}");
            return false;
        }
        if reaction == Reaction::Disconnect && !link.iface.contains(':') {
            start_unit(
                &self.systemctl,
                &format!(
                    "amethystora-net-guard-apply@disconnect:{}.service",
                    link.iface
                ),
            );
        }
        start_unit(
            &self.systemctl,
            &format!("amethystora-net-guard-notice@{id}.service"),
        );
        true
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
