//! The account's own part of the kernel's control groups: what each program uses, how long the desktop waited, and the
//! two files that pause and end a program. All of it belongs to the account (systemd delegates it), so nothing here needs
//! root. What another account or the system runs can be read, and the kernel refuses to change it.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// How deep slices are looked into: a browser's tabs sit in slices of their own
const DEPTH: usize = 4;

pub struct Tree {
    /// The user's manager: /sys/fs/cgroup/user.slice/user-UID.slice/user@UID.service
    root: PathBuf,
    /// /sys/fs/cgroup
    mount: PathBuf,
}

/// Whose a unit is, and so what may be done about it
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Kind {
    /// A program a person started, which may be paused and ended
    #[default]
    App,
    /// The account's as well, but not to be paused: a part of the desktop, a service apps wait for, a login over SSH
    Ours,
    /// The system's or another account's
    Others,
}

/// What a program had used when it was looked at
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reading {
    /// Its place under the user's manager, app.slice/app-gnome-firefox-123.scope, or the whole path of one that is not there
    pub unit: String,
    pub kind: Kind,
    /// Paused already, by this program or by the tiling, which rests apps in the same way
    pub frozen: bool,
    /// Memory that only it can give back, in RAM or swapped out, in bytes (not the file cache, which the kernel drops by itself)
    pub memory: u64,
    /// Processor time, in microseconds
    pub cpu: u64,
    /// Bytes read and written
    pub disk: u64,
}

/// How long something in the desktop's own slice has waited since it started, in microseconds
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Waited {
    pub memory: u64,
    pub cpu: u64,
    pub disk: u64,
}

/// Whether a unit is a program a person started, so that pausing it cannot stop the desktop. The desktop's own parts are in
/// session.slice; what app.slice holds besides the apps (dconf, the portals, the keyring) the desktop waits for as well.
fn may_pause(slice: &str, unit: &str) -> bool {
    match slice {
        "app.slice" => unit.ends_with(".scope") || (unit.ends_with(".service") && (unit.starts_with("app-") || unit.starts_with("run-"))),
        // Containers and virtual machines of the account; podman's pause process holds their namespaces and uses nothing
        "user.slice" | "machine.slice" => unit.ends_with(".scope") && !unit.starts_with("podman-pause"),
        // Indexing and the like
        "background.slice" => unit.ends_with(".scope") || unit.ends_with(".service"),
        _ => false,
    }
}

fn number(path: &Path) -> u64 {
    fs::read_to_string(path).ok().and_then(|text| text.trim().parse().ok()).unwrap_or(0)
}

/// The number after a word that starts a line ("anon 4096")
fn field(text: &str, name: &str) -> u64 {
    text.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.trim().parse().ok()).unwrap_or(0)
}

/// The sum of rbytes= and wbytes= over the disks of an io.stat
fn disk_bytes(text: &str) -> u64 {
    text.split_whitespace().filter_map(|word| word.strip_prefix("rbytes=").or_else(|| word.strip_prefix("wbytes="))?.parse::<u64>().ok()).sum()
}

/// The total of the "some" line of a pressure file, in microseconds
fn waited(text: &str) -> u64 {
    text.lines().find(|line| line.starts_with("some ")).and_then(|line| line.rsplit_once("total=")?.1.trim().parse().ok()).unwrap_or(0)
}

impl Tree {
    /// The tree this process runs in, from /proc/self/cgroup
    pub fn own() -> Option<Tree> {
        Tree::of(&fs::read_to_string("/proc/self/cgroup").ok()?, Path::new("/sys/fs/cgroup"))
    }

    fn of(cgroup: &str, mount: &Path) -> Option<Tree> {
        let path = cgroup.lines().find_map(|line| line.strip_prefix("0::/"))?;
        let mut root = mount.to_path_buf();
        for part in path.split('/') {
            root.push(part);
            if part.starts_with("user@") && part.ends_with(".service") {
                return Some(Tree { root, mount: mount.to_path_buf() });
            }
        }
        None
    }

    fn file(&self, unit: &str, name: &str) -> PathBuf {
        self.root.join(unit).join(name)
    }

    pub fn session_pressure(&self) -> PathBuf {
        self.file("session.slice", "memory.pressure")
    }

    pub fn waited(&self) -> Waited {
        let read = |name| waited(&fs::read_to_string(self.file("session.slice", name)).unwrap_or_default());
        Waited { memory: read("memory.pressure"), cpu: read("cpu.pressure"), disk: read("io.pressure") }
    }

    /// Every program there is. What may not be paused is among them, the account's (Kind::Ours) and the system's: an app must
    /// not be paused for what one of those does
    pub fn programs(&self) -> Vec<Reading> {
        let mut found = Vec::new();
        for slice in ["app.slice", "user.slice", "machine.slice", "background.slice", "session.slice"] {
            self.walk(slice, slice, DEPTH, &mut found);
        }
        // The account's own logins, over SSH or on a console, are beside its manager
        let logins = self.root.parent().map(|own| (own.to_path_buf(), Kind::Ours));
        let others = ["system.slice", "machine.slice", "user.slice"].map(|slice| (self.mount.join(slice), Kind::Others));
        for (slice, kind) in others.into_iter().chain(logins) {
            for entry in fs::read_dir(slice).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) && !self.root.starts_with(entry.path()) {
                    found.extend(entry.path().to_str().map(|path| self.read(path.to_owned(), kind)));
                }
            }
        }
        found
    }

    fn walk(&self, slice: &str, at: &str, depth: usize, found: &mut Vec<Reading>) {
        let Ok(entries) = fs::read_dir(self.root.join(at)) else { return };
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else { continue };
            let unit = format!("{at}/{name}");
            if name.ends_with(".slice") {
                if depth > 1 {
                    self.walk(slice, &unit, depth - 1, found);
                }
            } else {
                found.push(self.read(unit, if may_pause(slice, &name) { Kind::App } else { Kind::Ours }));
            }
        }
    }

    pub fn read(&self, unit: String, kind: Kind) -> Reading {
        let text = |name| fs::read_to_string(self.file(&unit, name)).unwrap_or_default();
        let memory = text("memory.stat");
        Reading {
            memory: field(&memory, "anon") + field(&memory, "shmem") + number(&self.file(&unit, "memory.swap.current")),
            cpu: field(&text("cpu.stat"), "usage_usec"),
            disk: disk_bytes(&text("io.stat")),
            frozen: number(&self.file(&unit, "cgroup.freeze")) == 1,
            kind,
            unit,
        }
    }

    /// Whether anything still runs (or waits, paused) in a unit
    pub fn is_alive(&self, unit: &str) -> bool {
        field(&fs::read_to_string(self.events(unit)).unwrap_or_default(), "populated") == 1
    }

    /// The file the kernel changes when a unit's last process ends
    pub fn events(&self, unit: &str) -> PathBuf {
        self.file(unit, "cgroup.events")
    }

    fn write(&self, unit: &str, name: &str, value: &str) -> io::Result<()> {
        // Never made when it is missing: the unit is gone then
        fs::OpenOptions::new().write(true).open(self.file(unit, name))?.write_all(value.as_bytes())
    }

    pub fn pause(&self, unit: &str) -> io::Result<()> {
        self.write(unit, "cgroup.freeze", "1")
    }

    pub fn resume(&self, unit: &str) -> io::Result<()> {
        self.write(unit, "cgroup.freeze", "0")
    }

    /// Ends every process of a unit at once, paused or not
    pub fn end(&self, unit: &str) -> io::Result<()> {
        self.write(unit, "cgroup.kill", "1")
    }

    /// The process of a unit that holds the most memory, by its short name
    pub fn largest_process(&self, unit: &str) -> Option<String> {
        let mut pids = Vec::new();
        collect_pids(&self.root.join(unit), DEPTH, &mut pids);
        let pid = pids.into_iter().max_by_key(|pid| {
            let statm = fs::read_to_string(format!("/proc/{pid}/statm")).unwrap_or_default();
            statm.split_whitespace().nth(1).and_then(|pages| pages.parse::<u64>().ok()).unwrap_or(0)
        })?;
        fs::read_to_string(format!("/proc/{pid}/comm")).ok().map(|name| name.trim().to_owned()).filter(|name| !name.is_empty())
    }
}

fn collect_pids(at: &Path, depth: usize, pids: &mut Vec<u32>) {
    pids.extend(fs::read_to_string(at.join("cgroup.procs")).unwrap_or_default().lines().filter_map(|line| line.parse::<u32>().ok()));
    if depth == 0 {
        return;
    }
    for entry in fs::read_dir(at).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            collect_pids(&entry.path(), depth - 1, pids);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        dir: PathBuf,
        tree: Tree,
    }

    impl Fake {
        fn new(name: &str) -> Fake {
            let dir = std::env::temp_dir().join(format!("freeze-guard-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let tree = Tree::of("0::/user.slice/user-1000.slice/user@1000.service/session.slice/x.service\n", &dir).unwrap();
            Fake { dir, tree }
        }

        fn unit(&self, unit: &str, anon: u64, swap: u64, frozen: &str) {
            let at = self.tree.root.join(unit);
            fs::create_dir_all(&at).unwrap();
            fs::write(at.join("memory.stat"), format!("anon {anon}\nfile 999999\nshmem 1\nanon_thp 5\n")).unwrap();
            fs::write(at.join("memory.swap.current"), format!("{swap}\n")).unwrap();
            fs::write(at.join("cpu.stat"), "usage_usec 70\nuser_usec 60\n").unwrap();
            fs::write(at.join("io.stat"), "259:0 rbytes=10 wbytes=5 rios=1 wios=1\n252:0 rbytes=1 wbytes=2\n").unwrap();
            fs::write(at.join("cgroup.freeze"), frozen).unwrap();
            fs::write(at.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn the_tree_is_the_users_manager() {
        let mount = Path::new("/m");
        let tree = Tree::of("0::/user.slice/user-1000.slice/user@1000.service/session.slice/a.service\n", mount).unwrap();
        assert_eq!(tree.root, Path::new("/m/user.slice/user-1000.slice/user@1000.service"));
        assert!(Tree::of("0::/system.slice/a.service\n", mount).is_none());
        assert!(Tree::of("0::/user.slice/user-1000.slice/session-2.scope\n", mount).is_none());
    }

    #[test]
    fn only_what_a_person_started_may_be_paused() {
        let fake = Fake::new("list");
        for unit in [
            "app.slice/app-gnome-firefox-12.scope",
            "app.slice/app-heavy.slice/app-heavy-1.scope",
            "app.slice/run-p1-i2.service",
            "app.slice/kitty-1-0.scope",
            "user.slice/libpod-abc.scope",
            "background.slice/localsearch-3.service",
        ] {
            fake.unit(unit, 100, 20, "0\n");
        }
        for unit in [
            "session.slice/org.gnome.Shell@user.service",
            "app.slice/dconf.service",
            "app.slice/dbus-:1.2-org.gnome.Identity@0.service",
            "app.slice/flatpak-portal.service",
            "user.slice/podman-pause-1.scope",
            "init.scope",
        ] {
            fake.unit(unit, 100, 20, "0\n");
        }
        fake.unit("app.slice/app-gnome-resting-3.scope", 100, 20, "1\n");
        let programs = fake.tree.programs();
        assert_eq!(programs.iter().filter(|p| p.frozen).map(|p| p.unit.as_str()).collect::<Vec<_>>(), ["app.slice/app-gnome-resting-3.scope"]);
        assert_eq!(programs.iter().filter(|p| p.kind == Kind::Ours).count(), 5);
        let mut units: Vec<_> = programs.into_iter().filter(|p| p.kind == Kind::App && !p.frozen).map(|p| p.unit).collect();
        units.sort();
        assert_eq!(
            units,
            [
                "app.slice/app-gnome-firefox-12.scope",
                "app.slice/app-heavy.slice/app-heavy-1.scope",
                "app.slice/kitty-1-0.scope",
                "app.slice/run-p1-i2.service",
                "background.slice/localsearch-3.service",
                "user.slice/libpod-abc.scope",
            ]
        );
    }

    #[test]
    fn what_is_outside_the_manager_is_seen_and_never_an_app() {
        let fake = Fake::new("outside");
        fake.unit("app.slice/a.scope", 1, 0, "0\n");
        for unit in ["system.slice/docker-abc.scope", "machine.slice/qemu.scope", "user.slice/user-1001.slice", "user.slice/user-1000.slice/session-3.scope"] {
            fake.unit(fake.dir.join(unit).to_str().unwrap(), 7, 0, "0\n");
        }
        let programs = fake.tree.programs();
        let of = |kind: Kind| programs.iter().filter(|p| p.kind == kind).collect::<Vec<_>>();
        assert_eq!(of(Kind::App).len(), 1);
        assert_eq!(of(Kind::Others).len(), 3);
        assert!(of(Kind::Ours).iter().map(|p| p.unit.as_str()).eq([fake.dir.join("user.slice/user-1000.slice/session-3.scope").to_str().unwrap()]));
        assert!(programs.iter().filter(|p| p.kind != Kind::App).all(|p| p.memory == 8 && p.unit.starts_with('/')));
    }

    #[test]
    fn a_program_is_read_without_its_file_cache() {
        let fake = Fake::new("read");
        fake.unit("app.slice/a.scope", 1000, 234, "0\n");
        assert_eq!(fake.tree.programs(), [Reading { unit: "app.slice/a.scope".into(), kind: Kind::App, frozen: false, memory: 1235, cpu: 70, disk: 18 }]);
    }

    #[test]
    fn pausing_writes_the_kernels_files_and_makes_none() {
        let fake = Fake::new("write");
        fake.unit("app.slice/a.scope", 1, 0, "0\n");
        let freeze = fake.tree.root.join("app.slice/a.scope/cgroup.freeze");
        fake.tree.pause("app.slice/a.scope").unwrap();
        assert!(fs::read_to_string(&freeze).unwrap().starts_with('1'));
        assert!(fake.tree.programs()[0].frozen);
        fake.tree.resume("app.slice/a.scope").unwrap();
        assert!(fs::read_to_string(&freeze).unwrap().starts_with('0'));
        assert!(fake.tree.is_alive("app.slice/a.scope"));
        assert!(fake.tree.pause("app.slice/gone.scope").is_err());
        assert!(!fake.tree.is_alive("app.slice/gone.scope"));
        assert!(!fake.tree.root.join("app.slice/gone.scope").exists());
    }

    #[test]
    fn pressure_is_the_some_lines_total() {
        assert_eq!(waited("some avg10=0.60 avg60=0.32 avg300=0.12 total=11044501\nfull avg10=0.53 avg60=0.28 avg300=0.11 total=7\n"), 11_044_501);
        assert_eq!(waited(""), 0);
    }
}
