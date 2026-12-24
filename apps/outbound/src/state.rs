//! What is kept for each account: the rules it answered (rules/UID.json), and the first connection of each app to each
//! host (records/UID.json), in folders only root can read, written whole and moved into place. An address or a name is
//! never written anywhere else. A record is dropped after 30 days: by the service while it runs, and by
//! systemd-tmpfiles (usr/lib/tmpfiles.d/amethystora-outbound.conf) when it does not. Switched off, both go (`tidy`), and
//! so does what belongs to an account that no longer exists; each file says whose it is, so that the next holder of an
//! account number reads none of it.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use serde::{Deserialize, Serialize};

pub const MOST_RECORDS: usize = 1000;
pub const MOST_RULES: usize = 500;
pub const KEPT_SECONDS: u64 = 30 * 24 * 3600;
const LARGEST: u64 = 4 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub key: String,
    pub name: String,
    pub allow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub key: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub udp: bool,
    /// Seconds since 1970
    pub first: u64,
    pub last: u64,
    /// seen, allowed, blocked or passed
    pub outcome: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Account {
    pub rules: Vec<Rule>,
    pub records: Vec<Record>,
    /// Who held the account number when this was read
    #[serde(skip)]
    holder: Whose,
}

impl Account {
    /// The rule for this key: its own, or a block of the same app under another program
    pub fn rule(&self, key: &str) -> Option<bool> {
        let blocked = |rule: &Rule| !rule.allow && (rule.key == key || app_of(&rule.key).is_some_and(|app| app_of(key) == Some(app)));
        if self.rules.iter().any(blocked) {
            return Some(false);
        }
        self.rules.iter().find(|r| r.key == key).map(|r| r.allow)
    }

    pub fn set_rule(&mut self, key: &str, name: &str, allow: bool) {
        self.rules.retain(|r| r.key != key);
        if self.rules.len() >= MOST_RULES {
            self.rules.remove(0);
        }
        self.rules.push(Rule { key: key.into(), name: name.into(), allow });
    }

    /// Records a connection; true when it is one not seen before (or its outcome changed)
    #[allow(clippy::too_many_arguments)]
    pub fn note(&mut self, now: u64, key: &str, name: &str, host: &str, port: u16, udp: bool, outcome: &str) -> bool {
        if let Some(record) = self.records.iter_mut().find(|r| r.key == key && r.host == host && r.port == port && r.udp == udp) {
            // Written again on a new day too: the file's age is what ages it while nothing runs
            let changed = record.outcome != outcome || record.last / 86400 != now / 86400;
            record.last = now;
            record.outcome = outcome.into();
            return changed;
        }
        self.expire(now);
        if self.records.len() >= MOST_RECORDS {
            let oldest = self.records.iter().enumerate().min_by_key(|(_, r)| r.last).map(|(i, _)| i);
            if let Some(oldest) = oldest {
                self.records.swap_remove(oldest);
            }
        }
        self.records.push(Record { key: key.into(), name: name.into(), host: host.into(), port, udp, first: now, last: now, outcome: outcome.into() });
        true
    }

    pub fn expire(&mut self, now: u64) {
        self.records.retain(|r| now.saturating_sub(r.last) < KEPT_SECONDS);
    }

    /// Takes away the rules and records of one key, or everything
    pub fn forget(&mut self, key: Option<&str>) {
        match key {
            Some(key) => {
                self.rules.retain(|r| r.key != key);
                self.records.retain(|r| r.key != key);
            }
            None => *self = Account::default(),
        }
    }
}

/// The app of an `app:ID:PROGRAM` key
fn app_of(key: &str) -> Option<&str> {
    key.strip_prefix("app:")?.split(':').next()
}

/// Whose an account number is now
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Whose {
    Named(String),
    Nobody,
    /// It could not be asked: nothing is taken away for that
    #[default]
    Unknown,
}

pub fn whose(uid: u32) -> Whose {
    let mut buffer = vec![0u8; 16 << 10];
    // SAFETY: plain data
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: the entry, the buffer with its length and the result are locals
    let failed = unsafe { libc::getpwuid_r(uid, &mut entry, buffer.as_mut_ptr().cast(), buffer.len(), &mut found) };
    match failed {
        0 if found.is_null() => Whose::Nobody,
        // SAFETY: found, so the name is a C string in the buffer
        0 => Whose::Named(unsafe { std::ffi::CStr::from_ptr(entry.pw_name) }.to_string_lossy().into_owned()),
        _ => Whose::Unknown,
    }
}

const RECORDS: &str = "records";
const RULES: &str = "rules";

/// Writes one file of an account's whole, into place; None takes it away
fn put(top: &Path, kind: &str, uid: u32, kept: Option<&Kept>) -> io::Result<()> {
    let folder = top.join(kind);
    let path = folder.join(format!("{uid}.json"));
    let Some(kept) = kept else {
        return match std::fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
    };
    std::fs::create_dir_all(&folder)?;
    for private in [top, folder.as_path()] {
        std::fs::set_permissions(private, std::fs::Permissions::from_mode(0o700))?;
    }
    let temporary = folder.join(format!(".{uid}.tmp"));
    let _ = std::fs::remove_file(&temporary);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
    file.write_all(&serde_json::to_vec(kept).map_err(io::Error::other)?)?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)?;
    std::fs::File::open(&folder)?.sync_all()
}

/// One of an account's two files
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Kept {
    /// The account's name when it was written
    account: String,
    rules: Vec<Rule>,
    records: Vec<Record>,
}

/// Whether what was written for `stored` is not for who holds the number now
fn another(now: &Whose, stored: &str) -> bool {
    match now {
        Whose::Named(name) => !stored.is_empty() && stored != name,
        Whose::Nobody => true,
        Whose::Unknown => false,
    }
}

fn open(path: &Path) -> io::Result<Vec<u8>> {
    let mut words = Vec::new();
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?.take(LARGEST).read_to_end(&mut words)?;
    Ok(words)
}

/// What the thread that writes is asked
enum Job {
    /// One file of an account's to be written, or taken away
    Put { folder: PathBuf, kind: &'static str, uid: u32, kept: Option<Kept> },
    /// Answered once everything asked before is done
    Wait(mpsc::Sender<()>),
}

/// The thread that writes, so that no packet waits for a disk
struct Writer {
    jobs: mpsc::Sender<Job>,
    thread: std::thread::JoinHandle<()>,
}

/// Held by a test to keep the writing thread from writing
#[cfg(test)]
type Gate = std::sync::Arc<std::sync::Mutex<()>>;

pub struct Store {
    folder: PathBuf,
    accounts: HashMap<u32, Account>,
    dirty: HashSet<u32>,
    /// Asks who holds an account number; a test stands in for it
    pub whose: fn(u32) -> Whose,
    writer: Option<Writer>,
    #[cfg(test)]
    gate: Gate,
}

impl Drop for Store {
    /// What is still to be written is written before the store is gone
    fn drop(&mut self) {
        if let Some(Writer { jobs, thread }) = self.writer.take() {
            drop(jobs);
            let _ = thread.join();
        }
    }
}

impl Store {
    pub fn new(folder: PathBuf) -> Store {
        Store {
            folder,
            accounts: HashMap::new(),
            dirty: HashSet::new(),
            whose,
            writer: None,
            #[cfg(test)]
            gate: Gate::default(),
        }
    }

    fn path(&self, kind: &str, uid: u32) -> PathBuf {
        self.folder.join(kind).join(format!("{uid}.json"))
    }

    /// One file of the account's. A file that cannot be read whole is set aside rather than written over, so that what
    /// was blocked can be looked at; one that was another's is taken away.
    fn read(&self, kind: &str, uid: u32, now: &Whose) -> Kept {
        let path = self.path(kind, uid);
        let Ok(words) = open(&path) else { return Kept::default() };
        match serde_json::from_slice::<Kept>(&words) {
            Ok(kept) if another(now, &kept.account) => {
                let _ = std::fs::remove_file(&path);
                Kept::default()
            }
            Ok(kept) => kept,
            Err(_) => {
                eprintln!("The {kind} of account {uid} could not be read and are set aside");
                let _ = std::fs::rename(&path, path.with_extension("json.bad"));
                Kept::default()
            }
        }
    }

    /// The account's data, read from its files the first time
    pub fn account(&mut self, uid: u32, now: u64) -> &mut Account {
        if !self.accounts.contains_key(&uid) {
            let holder = (self.whose)(uid);
            let (rules, records) = (self.read(RULES, uid, &holder).rules, self.read(RECORDS, uid, &holder).records);
            let mut account = Account { rules, records, holder };
            account.expire(now);
            account.records.truncate(MOST_RECORDS);
            account.rules.truncate(MOST_RULES);
            self.accounts.insert(uid, account);
        }
        self.accounts.entry(uid).or_default()
    }

    /// Forgets what is held of an account whose number somebody else holds now: the next look reads the files and takes
    /// the other's away. What is in memory is what was last asked to be written, so nothing else needs reading again.
    pub fn reload(&mut self, uid: u32) {
        let now = (self.whose)(uid);
        if self.accounts.get(&uid).is_some_and(|account| account.holder != now && now != Whose::Unknown) {
            self.accounts.remove(&uid);
            self.dirty.remove(&uid);
        }
    }

    pub fn changed(&mut self, uid: u32) {
        self.dirty.insert(uid);
    }

    pub fn is_dirty(&self) -> bool {
        !self.dirty.is_empty()
    }

    /// Hands what changed to the thread that writes. It does not wait for the disk: `flush` does
    pub fn save(&mut self) {
        for uid in std::mem::take(&mut self.dirty) {
            let Some(account) = self.accounts.get(&uid) else { continue };
            let name = match &account.holder {
                Whose::Named(name) => name.clone(),
                _ => String::new(),
            };
            // Nothing is kept for a number nobody holds, and an empty file is no file
            let gone = account.holder == Whose::Nobody;
            let records = Kept { account: name.clone(), records: account.records.clone(), ..Kept::default() };
            let records = (!gone && !records.records.is_empty()).then_some(records);
            let rules = Kept { account: name, rules: account.rules.clone(), ..Kept::default() };
            let rules = (!gone && !rules.rules.is_empty()).then_some(rules);
            for (kind, kept) in [(RECORDS, records), (RULES, rules)] {
                let folder = self.folder.clone();
                self.send(Job::Put { folder, kind, uid, kept });
            }
        }
    }

    /// Waits until everything handed over is on the disk
    pub fn flush(&mut self) {
        if self.writer.is_some() {
            let (done, wait) = mpsc::channel();
            self.send(Job::Wait(done));
            let _ = wait.recv();
        }
    }

    fn send(&mut self, job: Job) {
        if self.writer.is_none() {
            let (jobs, asked) = mpsc::channel();
            #[cfg(test)]
            let gate = self.gate.clone();
            let thread = std::thread::spawn(move || {
                for job in asked {
                    match job {
                        Job::Put { folder, kind, uid, kept } => {
                            #[cfg(test)]
                            let _held = gate.lock();
                            if let Err(error) = put(&folder, kind, uid, kept.as_ref()) {
                                eprintln!("The {kind} of account {uid} could not be written: {error}");
                            }
                        }
                        Job::Wait(done) => {
                            let _ = done.send(());
                        }
                    }
                }
            });
            self.writer = Some(Writer { jobs, thread });
        }
        if let Some(writer) = &self.writer {
            let _ = writer.jobs.send(job);
        }
    }

    /// Takes away what is not to be kept: everything when switched off (`off`), and always what belongs to an account
    /// number nobody holds, or somebody else does now
    pub fn tidy(&self, off: bool) {
        for kind in [RECORDS, RULES] {
            let Ok(list) = std::fs::read_dir(self.folder.join(kind)) else { continue };
            for entry in list.flatten() {
                let path = entry.path();
                // UID.json, UID.json.bad or .UID.tmp
                let uid = entry.file_name().to_str().and_then(|n| n.trim_start_matches('.').split('.').next()?.parse::<u32>().ok());
                let take = off
                    || uid.is_none_or(|uid| {
                        let stored = open(&path).ok().and_then(|words| serde_json::from_slice::<Kept>(&words).ok()).map(|k| k.account);
                        another(&(self.whose)(uid), stored.as_deref().unwrap_or_default())
                    });
                if take && let Err(error) = std::fs::remove_file(&path) {
                    eprintln!("A file of {kind} could not be taken away: {error}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("outbound-state-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        folder
    }

    #[test]
    fn a_block_holds_for_the_app_and_an_allow_for_one_program() {
        let mut account = Account::default();
        account.set_rule("app:org.x:/usr/bin/x", "X", true);
        assert_eq!(account.rule("app:org.x:/usr/bin/x"), Some(true));
        assert_eq!(account.rule("app:org.x:/home/x"), None);
        account.set_rule("app:org.y:/usr/bin/y", "Y", false);
        assert_eq!(account.rule("app:org.y:/usr/bin/other"), Some(false));
        assert_eq!(account.rule("app:org.yy:/usr/bin/y"), None);
        account.set_rule("flatpak:org.z", "Z", false);
        assert_eq!(account.rule("flatpak:org.z"), Some(false));
    }

    #[test]
    fn records_are_bounded_and_grow_old() {
        let mut account = Account::default();
        for i in 0..(MOST_RECORDS + 50) {
            assert!(account.note(1000 + i as u64, "k", "K", &format!("h{i}"), 443, false, "seen"));
        }
        assert_eq!(account.records.len(), MOST_RECORDS);
        assert!(!account.note(3000, "k", "K", &format!("h{}", MOST_RECORDS), 443, false, "seen"));
        account.expire(3000 + KEPT_SECONDS);
        assert!(account.records.is_empty());
    }

    fn named(_: u32) -> Whose {
        Whose::Named("ana".into())
    }

    fn kept(folder: &Path, whose: fn(u32) -> Whose) -> Store {
        let mut store = Store::new(folder.to_path_buf());
        store.whose = whose;
        store
    }

    /// An account with one answer and one record, saved
    fn saved(folder: &Path) {
        let mut store = kept(folder, named);
        let account = store.account(1000, 0);
        account.set_rule("flatpak:org.x", "X", false);
        account.note(0, "flatpak:org.x", "X", "private.example", 443, false, "blocked");
        store.changed(1000);
        store.save();
    }

    fn there(folder: &Path) -> (bool, bool) {
        (folder.join("records/1000.json").exists(), folder.join("rules/1000.json").exists())
    }

    #[test]
    fn saving_does_not_wait_for_the_disk() {
        let folder = folder("threads");
        let mut store = kept(&folder, named);
        let gate = store.gate.clone();
        let held = gate.lock().unwrap();
        store.account(1000, 0).set_rule("k", "K", false);
        store.changed(1000);
        // With the writing held up, saving comes back and nothing is on the disk yet
        store.save();
        assert!(!store.is_dirty());
        assert_eq!(there(&folder), (false, false));
        drop(held);
        store.flush();
        assert_eq!(there(&folder), (false, true));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn switched_off_nothing_of_it_stays() {
        let folder = folder("off");
        saved(&folder);
        std::fs::write(folder.join("records/.1000.tmp"), "half").unwrap();
        kept(&folder, named).tidy(false);
        assert_eq!(there(&folder), (true, true), "on, it is kept");
        kept(&folder, named).tidy(true);
        assert_eq!(there(&folder), (false, false));
        assert_eq!(std::fs::read_dir(folder.join("records")).unwrap().count(), 0);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn the_next_holder_of_an_account_number_reads_none_of_it() {
        let folder = folder("gone");
        saved(&folder);
        kept(&folder, |_| Whose::Unknown).tidy(false);
        assert_eq!(there(&folder), (true, true), "not knowing takes nothing away");
        kept(&folder, |_| Whose::Nobody).tidy(false);
        assert_eq!(there(&folder), (false, false), "a deleted account's");

        saved(&folder);
        let mut store = kept(&folder, |_| Whose::Named("ben".into()));
        let account = store.account(1000, 0);
        assert!(account.records.is_empty() && account.rules.is_empty(), "the next account reads none of it");
        assert_eq!(there(&folder), (false, false));

        saved(&folder);
        kept(&folder, |_| Whose::Named("ben".into())).tidy(false);
        assert_eq!(there(&folder), (false, false));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_record_seen_again_on_another_day_is_written_again() {
        let mut account = Account::default();
        assert!(account.note(10, "k", "K", "h", 443, false, "seen"));
        assert!(!account.note(20, "k", "K", "h", 443, false, "seen"));
        assert!(account.note(86400 + 10, "k", "K", "h", 443, false, "seen"));
    }

    #[test]
    fn whose_an_account_number_is() {
        assert!(matches!(whose(0), Whose::Named(name) if name == "root"));
        assert_eq!(whose(3_999_999_999), Whose::Nobody);
    }

    #[test]
    fn saved_privately_and_a_broken_file_is_set_aside() {
        let folder = folder("save");
        saved(&folder);
        let mode = |p: &str| std::fs::metadata(folder.join(p)).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(""), mode("rules"), mode("rules/1000.json"), mode("records/1000.json")), (0o700, 0o700, 0o600, 0o600));
        assert_eq!(kept(&folder, named).account(1000, 0).rule("flatpak:org.x"), Some(false));

        std::fs::write(folder.join("rules/1000.json"), "{\"rules\":[{\"ke").unwrap();
        assert_eq!(kept(&folder, named).account(1000, 0).rule("flatpak:org.x"), None);
        assert!(folder.join("rules/1000.json.bad").exists());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
