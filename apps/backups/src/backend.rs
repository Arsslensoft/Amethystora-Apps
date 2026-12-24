//! What Amethystora Backups runs: what main.js did for the Electron window.
//!
//! Earlier versions of your files, from the hourly snapshots of the home folders and the daily restic
//! backup, on one timeline, and putting them back. What there is, and everything done to it, is
//! /usr/libexec/amethystora-restore's, which `ame backup snapshots` prints too: this window shows what that
//! says and works nothing out for itself.
//!
//! The page only ever sends back what this module read: a point in time that `points` gave, a folder or
//! file that `ls` listed (or the home folder, or the folder the window was opened on and those above it),
//! and one of three ways to put back. Each reaches the helper as an argument of its own, never through a
//! shell, and the helper checks it again: nothing comes back outside the home folder, and nothing is
//! removed. A path that starts with "-" is refused here as the helper refuses it, before anything runs.
//! Setting the backup up runs `ame backup setup` in a terminal. The snapshots are Amethystora Security's to
//! switch on and off, and this window only opens it; how often they are taken, whether the space they hold is
//! measured, and which folders they leave out are root's too, so the window runs `ame security ransomware
//! frequency|sizes|exclude` in a terminal, where the recipe says what each costs and sudo asks for a password,
//! with only a value of the recipe's own list, a folder of the home or one the list just read.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use amethystora_ui::glib;
use amethystora_ui::process::{self, Options, Output};
use regex::Regex;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;

pub const RESTORE: &str = "/usr/libexec/amethystora-restore";
/// The AI agent, which a failed backup can be handed to, unless the account turned it off
pub const AGENT: &str = "/usr/bin/amethystora-agent";
/// What the daily backup leaves out, the account's own list (ame backup exclude)
pub const BACKUP_EXCLUDE: &str = "/usr/libexec/amethystora-backup-exclude";
/// What the snapshots leave out, root's list, read here and changed through `ame security ransomware exclude`
pub const SNAPSHOT_EXCLUDE: &str = "/usr/libexec/amethystora-snapshot-exclude";
/// How often the snapshots are taken and the space they hold, read here and changed through `ame security ransomware`
pub const SNAPSHOT_SETTINGS: &str = "/usr/libexec/amethystora-snapshot-settings";
/// How often they can be taken, as amethystora-snapshot-settings takes it, most often first
pub const FREQUENCIES: [&str; 8] = ["15min", "30min", "hourly", "2h", "4h", "6h", "12h", "daily"];
/// The daily backup, a user unit (amethystora-backup.timer)
pub const UNIT: &str = "amethystora-backup.service";
/// The three ways to put back, as the helper takes them (--keep-both, --replace, --skip)
pub const MODES: [&str; 3] = ["keep-both", "replace", "skip"];
pub const PAGES: [&str; 2] = ["browse", "status"];
/// A point in time as `points` gives them: a snapshot's name or a backup's id
const POINT: &str = r"^([0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{4}|[0-9a-f]{8,64})$";
/// "A timeout of 0 waits as long as it takes", for a whole folder coming back: a month
const NO_LIMIT: Duration = Duration::from_secs(30 * 86400);

fn point_expression() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(POINT).expect("a valid expression"))
}

// --- What the helper says ----------------------------------------------------------------------------------

/// One point in time: a snapshot on this machine (source "local") or a backup ("backup")
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Point {
    pub source: String,
    pub id: String,
    pub time: f64,
    /// The machine a backup was made by, which may be another one backing up to the same repository
    pub host: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Snapshots {
    pub possible: bool,
    pub on: bool,
    pub covers: bool,
    pub count: f64,
    pub latest: Option<f64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct BackupState {
    pub set_up: bool,
    pub repository: Option<String>,
    pub daily: bool,
    pub running: bool,
    pub failed: bool,
    pub last_success: Option<f64>,
    pub since: Option<f64>,
    pub next: Option<f64>,
    pub stale: bool,
    pub stale_days: f64,
}

/// amethystora-restore status, and whether the agentic features are on for this account
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Status {
    pub snapshots: Snapshots,
    pub backup: BackupState,
    #[serde(skip)]
    pub agent: bool,
    /// What the backup leaves out, as amethystora-backup-exclude lists it
    #[serde(skip)]
    pub excludes: Excludes,
    /// The folders of this home the snapshots leave out
    #[serde(skip)]
    pub left_out: Vec<LeftOut>,
    /// How often the snapshots are taken and the space they hold, or nothing when the helper could not be read
    #[serde(skip)]
    pub settings: Option<SnapshotSettings>,
    /// Something an earlier version moved out of reach that `recover` could not put back yet
    #[serde(skip)]
    pub stranded: bool,
}

/// amethystora-snapshot-settings show: how often, and the space the snapshots hold
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct SnapshotSettings {
    /// One of FREQUENCIES, or "custom" when a timer drop-in other than the helper's decides
    pub frequency: String,
    pub every: f64,
    pub sizes: Sizes,
    /// How long the latest snapshot took to leave the folders out, and how many files that was
    pub pruned: Option<Pruned>,
    /// Each snapshot by its name, oldest first, with what it alone holds once btrfs has counted it
    pub snapshots: Vec<SnapshotSize>,
}

/// Whether btrfs counts what the snapshots hold (off, simple, measuring or ready; elsewhere while they are kept on another
/// drive), and what all of them hold together
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Sizes {
    pub state: String,
    pub on: bool,
    pub total: Option<f64>,
    /// Whether measuring them turned btrfs quota groups on, so that stopping turns them off again
    pub enabled_here: bool,
    /// Whether measuring them made the group of all the snapshots, so that stopping takes it away again
    pub group_here: bool,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Pruned {
    pub seconds: f64,
    pub files: f64,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct SnapshotSize {
    pub id: String,
    pub exclusive: Option<f64>,
}

pub fn snapshot_settings_of(stdout: &str) -> Option<SnapshotSettings> {
    serde_json::from_str::<SnapshotSettings>(stdout).ok().filter(|settings| settings.frequency == "custom" || FREQUENCIES.contains(&settings.frequency.as_str()))
}

/// One pattern the backup leaves out, and whether the image's own list has it
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Exclude {
    pub pattern: String,
    pub shipped: bool,
}

/// amethystora-backup-exclude list: the account's own list, or the image's while it has none
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Excludes {
    pub own: bool,
    pub entries: Vec<Exclude>,
}

/// A folder of this home the snapshots leave out, where it is: a plain folder each snapshot is emptied of, a subvolume an
/// earlier version made of it, or one not there now (`kind`)
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct LeftOut {
    pub path: String,
    pub rel: String,
    pub left_out: bool,
    pub kind: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct SnapshotExcludes {
    excluded: Vec<LeftOut>,
    stranded: bool,
}

/// Whether the list says something an earlier version moved out of reach is still waiting to be put back
pub fn stranded_of(stdout: &str) -> bool {
    serde_json::from_str::<SnapshotExcludes>(stdout).is_ok_and(|list| list.stranded)
}

/// The recipe that puts back what an earlier version left out of reach, and says why when it cannot
pub fn recover_command() -> Vec<String> {
    ["ame", "security", "ransomware", "exclude", "recover"].iter().map(|arg| arg.to_string()).collect()
}

/// The folders of this home the snapshots leave out, from amethystora-snapshot-exclude's list
pub fn left_out_of(stdout: &str) -> Vec<LeftOut> {
    serde_json::from_str::<SnapshotExcludes>(stdout)
        .map(|list| list.excluded.into_iter().filter(|e| e.left_out && !e.rel.is_empty() && !e.path.is_empty()).collect())
        .unwrap_or_default()
}

/// The recipe that leaves a folder out of the snapshots (`add`), for one the folder dialog gave inside the home, or puts one
/// back in (`remove`), for one the list just read. Nothing else is ever handed to it
pub fn snapshot_exclude_command(left_out: &[LeftOut], verb: &str, path: &str, home: &Path) -> Option<Vec<String>> {
    let home = home.to_string_lossy();
    let fits = match verb {
        "add" => {
            !path.contains('\n')
                && home != "/"
                && path.strip_prefix(&format!("{home}/")).is_some_and(|rel| !rel.is_empty() && !rel.starts_with('-'))
                && !path.split('/').any(|part| part == ".." || part == ".")
        }
        "remove" => left_out.iter().any(|e| e.path == path),
        _ => false,
    };
    fits.then(|| ["ame", "security", "ransomware", "exclude", verb, path].iter().map(|arg| arg.to_string()).collect())
}

/// The recipe that takes the snapshots this often, for a value of its own list only
pub fn frequency_command(value: &str) -> Option<Vec<String>> {
    FREQUENCIES.contains(&value).then(|| ["ame", "security", "ransomware", "frequency", value].iter().map(|arg| arg.to_string()).collect())
}

/// The recipe that has btrfs measure the snapshots, or stop
pub fn sizes_command(on: bool) -> Vec<String> {
    ["ame", "security", "ransomware", "sizes", if on { "on" } else { "off" }].iter().map(|arg| arg.to_string()).collect()
}

/// A recipe in a terminal, where it says what the change costs and sudo asks; `ended` once the command has finished
pub fn in_terminal(command: &[String], ended: impl Fn() + 'static) {
    let args: Vec<&str> = command.iter().map(String::as_str).collect();
    process::in_terminal_then(&args, ended);
}

/// Leaves a pattern out of the backup, puts one back in, or goes back to the image's list (`add`, `remove`, `reset`).
/// What is added is a folder the file dialog gave, inside the home; what is removed one the list just read
pub async fn exclude(verb: &str, pattern: &str) -> Result<(), String> {
    let mut args = vec![verb];
    if verb != "reset" {
        if pattern.is_empty() || pattern.starts_with('-') || pattern.contains('\n') {
            return Err(String::new());
        }
        args.push(pattern);
    }
    let output = run(BACKUP_EXCLUDE, &args, Duration::from_secs(15)).await;
    if output.code == 0 { Ok(()) } else { Err(tail(&output.stderr, 3)) }
}

/// amethystora-restore points: every point, newest first, whether the backup could be read, and this
/// machine's name
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Timeline {
    pub points: Vec<Point>,
    pub backup: String,
    pub detail: Option<String>,
    #[serde(skip)]
    pub hostname: String,
}

/// One entry of a folder as it was, with its state now: missing, changed, same, or present (a folder)
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Entry {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub size: Option<f64>,
    pub mtime: f64,
    pub now: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Listing {
    pub path: String,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Version {
    pub source: String,
    pub id: String,
    pub time: f64,
    pub host: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub size: Option<f64>,
    pub mtime: f64,
}

impl Version {
    pub fn point(&self) -> Point {
        Point { source: self.source.clone(), id: self.id.clone(), time: self.time, host: self.host.clone() }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Now {
    #[serde(rename = "type")]
    pub kind: String,
    pub size: Option<f64>,
    pub mtime: f64,
}

/// The points at which a file or folder differs from the one before, newest first, and it as it is now
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Versions {
    pub path: String,
    pub now: Option<Now>,
    pub versions: Vec<Version>,
    pub backup: String,
    pub detail: Option<String>,
}

/// What putting back did: added, already the same, kept beside a newer version, replaced, left as it is
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PutBack {
    pub added: f64,
    pub same: f64,
    pub kept: f64,
    pub replaced: f64,
    pub skipped: f64,
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Opened {
    pub opened: String,
}

/// What went wrong, as the helper names it ({error, detail}), which the page says in its own words
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Failure {
    pub error: String,
    pub detail: String,
}

impl Failure {
    fn new(error: &str, detail: impl Into<String>) -> Failure {
        Failure { error: error.to_string(), detail: detail.into() }
    }

    /// What this window will not ask: a point or a path it was never given
    pub fn refused() -> Failure {
        Failure::new("refused", "")
    }
}

pub type Answer<T> = Result<T, Failure>;

/// The last `count` lines of what a program said
fn tail(text: &str, count: usize) -> String {
    let lines: Vec<&str> = text.trim().split('\n').collect();
    lines[lines.len().saturating_sub(count)..].join("\n")
}

/// What the helper said, as JSON: what was asked for, or {error, detail}. A helper that said nothing it
/// could read failed, with the end of what it said on stderr.
pub fn answer<T: DeserializeOwned>(output: &Output) -> Answer<T> {
    let value: Value = match serde_json::from_str(&output.stdout) {
        Ok(value) => value,
        Err(_) => return Err(Failure::new("failed", tail(&output.stderr, 3))),
    };
    match value.get("error") {
        Some(Value::Null | Value::Bool(false)) | None => {}
        Some(error) => {
            let error = error.as_str().map(str::to_string).unwrap_or_else(|| error.to_string());
            let detail = value.get("detail").and_then(Value::as_str).unwrap_or("").to_string();
            return Err(Failure { error, detail });
        }
    }
    serde_json::from_value(value).map_err(|_| Failure::new("failed", ""))
}

async fn run(program: &str, args: &[&str], timeout: Duration) -> Output {
    process::run_with(program, args, Options { timeout, ..Default::default() }).await
}

async fn helper<T: DeserializeOwned>(args: &[&str], timeout: Duration) -> Answer<T> {
    let mut all: Vec<&str> = args.to_vec();
    all.push("--json");
    answer(&run(RESTORE, &all, timeout).await)
}

// --- The arguments ---------------------------------------------------------------------------------------

/// A path with its . and .. taken away, as path.resolve leaves it
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// The home folder, with its links followed
pub fn home() -> PathBuf {
    let home = amethystora_ui::palette::home();
    std::fs::canonicalize(&home).unwrap_or(home)
}

/// The page to open: `amethystora-backups status` opens on the status
pub fn page_argument(args: &[String]) -> Option<&'static str> {
    let page = args.iter().find(|arg| !arg.starts_with('-'))?;
    PAGES.iter().find(|known| *known == page).copied()
}

/// The folder to open on, from the command line or from Files' Open With: inside the home folder, or
/// nothing. A file opens its folder. "" is the home folder itself.
pub fn folder_argument(args: &[String], cwd: &Path, home: &Path) -> Option<String> {
    let given = args.iter().find(|arg| !arg.starts_with('-'))?;
    let given = given.strip_prefix("file://").unwrap_or(given);
    let mut resolved = std::fs::canonicalize(normalize(&cwd.join(given))).ok()?;
    if !resolved.is_dir() {
        resolved = resolved.parent()?.to_path_buf();
    }
    if resolved == home {
        return Some(String::new());
    }
    let inside = resolved.strip_prefix(home).ok()?;
    (!inside.as_os_str().is_empty() && home != Path::new("/")).then(|| inside.to_string_lossy().into_owned())
}

/// The point in time to open on, `--at=POINT`: a snapshot's name or a backup's id, in the shape `points`
/// gives them. The page opens on it only when the list it reads has it.
pub fn point_argument(args: &[String]) -> String {
    let point = args.iter().find_map(|arg| arg.strip_prefix("--at=")).unwrap_or("");
    if point_expression().is_match(point) { point.to_string() } else { String::new() }
}

/// The file whose earlier versions to open on, `--versions=FILE` (Files' Earlier versions): inside the home
/// folder, or nothing
pub fn versions_argument(args: &[String], cwd: &Path, home: &Path) -> Option<String> {
    let given = args.iter().find_map(|arg| arg.strip_prefix("--versions="))?;
    let resolved = std::fs::canonicalize(normalize(&cwd.join(given))).ok()?;
    let inside = resolved.strip_prefix(home).ok()?;
    (!inside.as_os_str().is_empty() && home != Path::new("/")).then(|| inside.to_string_lossy().into_owned())
}

// --- What has been read ----------------------------------------------------------------------------------

/// The points and paths the helper gave: the only ones sent back to it
pub struct Known {
    /// The points in time `points` last gave, by id, and those `versions` found besides
    points: HashMap<String, Point>,
    /// The folders and files the helper has listed, and the folders above them. "" is the home folder.
    paths: HashSet<String>,
}

impl Default for Known {
    fn default() -> Self {
        Known { points: HashMap::new(), paths: HashSet::from([String::new()]) }
    }
}

/// "folder/name", or "name" in the home folder
pub fn join(folder: &str, name: &str) -> String {
    if folder.is_empty() { name.to_string() } else { format!("{folder}/{name}") }
}

/// The folder a path is in, "" for the home folder
pub fn parent(path: &str) -> &str {
    path.rfind('/').map(|at| &path[..at]).unwrap_or("")
}

impl Known {
    /// A path and every folder above it, as paths the page may send back
    pub fn remember(&mut self, relative: &str) {
        let mut current = relative;
        while !current.is_empty() {
            self.paths.insert(current.to_string());
            current = parent(current);
        }
    }

    pub fn has_point(&self, id: &str) -> bool {
        self.points.contains_key(id)
    }

    pub fn point(&self, id: &str) -> Option<&Point> {
        self.points.get(id)
    }

    pub fn has_path(&self, path: &str) -> bool {
        self.paths.contains(path)
    }

    /// A path this window may hand to the helper: one it was given, and never one the helper would take
    /// for an option
    fn path(&self, path: &str) -> Answer<()> {
        if !self.has_path(path) {
            return Err(Failure::refused());
        }
        if path.starts_with('-') {
            return Err(Failure::new("outside", ""));
        }
        Ok(())
    }

    pub fn check_list(&self, id: &str, folder: &str) -> Answer<()> {
        if !self.has_point(id) {
            return Err(Failure::refused());
        }
        self.path(folder)
    }

    pub fn check_versions(&self, file: &str) -> Answer<()> {
        if file.is_empty() {
            return Err(Failure::refused());
        }
        self.path(file)
    }

    pub fn check_put_back(&self, id: &str, files: &[String], mode: &str) -> Answer<()> {
        if !self.has_point(id) || !MODES.contains(&mode) || files.is_empty() {
            return Err(Failure::refused());
        }
        files.iter().try_for_each(|file| self.path(file))
    }

    pub fn check_look(&self, id: &str, file: &str) -> Answer<()> {
        if !self.has_point(id) || file.is_empty() {
            return Err(Failure::refused());
        }
        self.path(file)
    }

    fn set_points(&mut self, points: &[Point]) {
        self.points = points.iter().map(|point| (point.id.clone(), point.clone())).collect();
    }

    fn listed(&mut self, folder: &str, listing: &Listing) {
        for entry in &listing.entries {
            self.remember(&join(folder, &entry.name));
        }
    }

    fn versions_found(&mut self, versions: &Versions) {
        for version in &versions.versions {
            self.points.entry(version.id.clone()).or_insert_with(|| version.point());
        }
    }
}

/// The helper, asked only about what it gave
#[derive(Default)]
pub struct Restore {
    pub known: RefCell<Known>,
}

impl Restore {
    pub async fn status(&self) -> Answer<Status> {
        let agent = glib::spawn_future_local(async { run(AGENT, &["status"], Duration::from_secs(15)).await });
        let excludes = glib::spawn_future_local(async { run(BACKUP_EXCLUDE, &["list", "--json"], Duration::from_secs(15)).await });
        let left_out = glib::spawn_future_local(async { run(SNAPSHOT_EXCLUDE, &["list", "--json"], Duration::from_secs(15)).await });
        let settings = glib::spawn_future_local(async { run(SNAPSHOT_SETTINGS, &["show", "--json"], Duration::from_secs(30)).await });
        let result: Answer<Status> = helper(&["status"], Duration::from_secs(60)).await;
        // The agentic features are on for this account unless `ame agent toggle` turned them off
        let on = agent.await.map(|output| output.code == 0).unwrap_or(false);
        let excludes = excludes.await.ok().and_then(|output| serde_json::from_str::<Excludes>(&output.stdout).ok()).unwrap_or_default();
        let (left_out, stranded) = left_out.await.map(|output| (left_out_of(&output.stdout), stranded_of(&output.stdout))).unwrap_or_default();
        let settings = settings.await.ok().and_then(|output| snapshot_settings_of(&output.stdout));
        result.map(|status| Status { agent: on, excludes, left_out, settings, stranded, ..status })
    }

    pub async fn points(&self) -> Answer<Timeline> {
        let result: Answer<Timeline> = helper(&["points"], Duration::from_secs(300)).await;
        let mut timeline = result?;
        self.known.borrow_mut().set_points(&timeline.points);
        timeline.hostname = glib::host_name().to_string();
        Ok(timeline)
    }

    /// One folder as it was at a point, with each entry's state now
    pub async fn ls(&self, id: &str, folder: &str) -> Answer<Listing> {
        self.known.borrow().check_list(id, folder)?;
        let listing: Listing = helper(&["ls", id, folder], Duration::from_secs(300)).await?;
        self.known.borrow_mut().listed(folder, &listing);
        Ok(listing)
    }

    /// The points at which a file or folder that was listed changed
    pub async fn versions(&self, file: &str) -> Answer<Versions> {
        self.known.borrow().check_versions(file)?;
        let versions: Versions = helper(&["versions", file], Duration::from_secs(600)).await?;
        self.known.borrow_mut().versions_found(&versions);
        Ok(versions)
    }

    /// The same, from this machine's snapshots alone, which is a moment's work; `backup` says "later" when
    /// there is a backup still to ask
    pub async fn versions_here(&self, file: &str) -> Answer<Versions> {
        self.known.borrow().check_versions(file)?;
        let versions: Versions = helper(&["versions", file, "--local"], Duration::from_secs(60)).await?;
        self.known.borrow_mut().versions_found(&versions);
        Ok(versions)
    }

    pub async fn put_back(&self, id: &str, files: &[String], mode: &str) -> Answer<PutBack> {
        self.known.borrow().check_put_back(id, files, mode)?;
        let flag = format!("--{mode}");
        let mut args: Vec<&str> = vec!["put-back", id];
        args.extend(files.iter().map(String::as_str));
        args.push(&flag);
        helper(&args, NO_LIMIT).await
    }

    /// A read-only copy, opened in whatever opens it: the snapshot itself, or a copy from the backup
    pub async fn look(&self, id: &str, file: &str) -> Answer<Opened> {
        self.known.borrow().check_look(id, file)?;
        helper(&["open", id, file], NO_LIMIT).await
    }
}

// --- Backing up now --------------------------------------------------------------------------------------

/// The service's state, as systemctl shows it: ActiveState, Result and the invocation it is on
pub fn unit_properties(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

pub async fn unit_state() -> HashMap<String, String> {
    let output = run("systemctl", &["--user", "show", "-p", "ActiveState", "-p", "Result", "-p", "InvocationID", UNIT], Duration::from_secs(15)).await;
    unit_properties(&output.stdout)
}

pub fn running(state: &HashMap<String, String>) -> bool {
    matches!(state.get("ActiveState").map(String::as_str), Some("activating" | "active"))
}

/// What the backup logged last, for when it failed
pub async fn last_lines() -> String {
    let unit = format!("--user-unit={UNIT}");
    let output = run("journalctl", &["--user", &unit, "--lines=12", "--output=cat", "--no-pager", "--quiet"], Duration::from_secs(15)).await;
    output.stdout.trim().to_string()
}

pub async fn start_backup() -> Result<(), String> {
    let output = run("systemctl", &["--user", "start", "--no-block", UNIT], Duration::from_secs(15)).await;
    if output.code == 0 { Ok(()) } else { Err(output.stderr.trim().to_string()) }
}

/// The two of the recipe's own actions this window offers: setting up, which asks, in a terminal, and the
/// daily run on or off, which does not. What the second said, its last four lines.
pub async fn daily(on: bool) -> (bool, String) {
    let output = run("ame", &["backup", if on { "on" } else { "off" }], Duration::from_secs(60)).await;
    (output.code == 0, tail(&format!("{}\n{}", output.stdout, output.stderr), 4))
}

pub fn set_up() {
    process::in_terminal(&["ame", "backup", "setup"]);
}

pub fn security() {
    process::launch("amethystora-security", &[]);
}

/// The failed backup handed to the agent, which looks into it in a terminal and changes nothing until
/// asked: only ever the one unit's name, never anything from the page
pub fn diagnose() {
    process::launch(AGENT, &["diagnose", UNIT]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_folders_the_snapshots_leave_out() {
        let listed = r#"{"version": 1, "possible": true, "excluded": [
            {"path": "/var/home/a/Games", "rel": "Games", "left_out": true, "kind": "folder"},
            {"path": "/var/home/a/Docs", "rel": "Docs", "left_out": false}]}"#;
        let games = LeftOut { path: "/var/home/a/Games".into(), rel: "Games".into(), left_out: true, kind: "folder".into() };
        assert_eq!(left_out_of(listed), vec![games.clone()]);
        assert!(left_out_of("").is_empty());
        // A folder of the home from the dialog, or one the list just read, and only through the recipe
        let home = Path::new("/var/home/a");
        let left = vec![games];
        assert_eq!(
            snapshot_exclude_command(&left, "add", "/var/home/a/VMs", home),
            Some(["ame", "security", "ransomware", "exclude", "add", "/var/home/a/VMs"].map(String::from).to_vec())
        );
        for path in ["/var/home/a", "/var/home/a/", "/var/home/b/VMs", "/var/home/a/../b", "/var/home/a/./x", "/var/home/a/-r", "/var/home/a/x\ny"] {
            assert_eq!(snapshot_exclude_command(&left, "add", path, home), None, "{path}");
        }
        assert!(snapshot_exclude_command(&left, "remove", "/var/home/a/Games", home).is_some());
        assert_eq!(snapshot_exclude_command(&left, "remove", "/var/home/a/Docs", home), None);
        assert_eq!(snapshot_exclude_command(&[], "remove", "/var/home/a/Games", home), None);
        assert_eq!(snapshot_exclude_command(&left, "delete", "/var/home/a/Games", home), None);
        assert_eq!(snapshot_exclude_command(&left, "add", "/x", Path::new("/")), None);
        // How often, from the recipe's own list, and the sizes on or off
        assert_eq!(frequency_command("6h"), Some(["ame", "security", "ransomware", "frequency", "6h"].map(String::from).to_vec()));
        for value in ["5min", "", "6h; reboot", "--help", "Hourly"] {
            assert_eq!(frequency_command(value), None, "{value}");
        }
        assert_eq!(sizes_command(false).last().map(String::as_str), Some("off"));
        // How often and the sizes as the helper says them, and nothing from a helper that said something else
        let settings = snapshot_settings_of(
            r#"{"version":1,"frequency":"6h","every":21600,"frequencies":["15min","hourly"],
               "sizes":{"state":"ready","on":true,"total":8192},"snapshots":[{"id":"2026-10-04_1400","exclusive":4096},{"id":"2026-10-04_2000","exclusive":null}]}"#,
        )
        .unwrap();
        assert_eq!((settings.frequency.as_str(), settings.every), ("6h", 21600.0));
        assert_eq!(settings.sizes, Sizes { state: "ready".into(), on: true, total: Some(8192.0), enabled_here: false, group_here: false });
        assert_eq!(settings.snapshots[0].exclusive, Some(4096.0));
        assert_eq!(settings.snapshots[1].exclusive, None);
        assert_eq!(snapshot_settings_of(r#"{"frequency":"5min"}"#), None);
        // A drop-in of someone else's decides: said as it is, never taken for one of the list
        let custom = snapshot_settings_of(r#"{"frequency":"custom","every":600,"pruned":{"seconds":75,"files":200000},"sizes":{"state":"measuring","on":true,"total":null,"enabled_here":true,"group_here":true}}"#).unwrap();
        assert_eq!((custom.frequency.as_str(), custom.every), ("custom", 600.0));
        assert_eq!(custom.pruned, Some(Pruned { seconds: 75.0, files: 200000.0 }));
        assert!(custom.sizes.enabled_here && custom.sizes.group_here);
        assert_eq!(frequency_command("custom"), None);
        // What an earlier version left out of reach, and the recipe that puts it back
        assert!(stranded_of(r#"{"version":1,"possible":true,"stranded":true,"excluded":[]}"#));
        assert!(!stranded_of(r#"{"version":1,"possible":true,"excluded":[]}"#));
        assert_eq!(recover_command().last().map(String::as_str), Some("recover"));
        assert_eq!(snapshot_settings_of("not json"), None);
        let excludes: Excludes = serde_json::from_str(r#"{"version": 1, "own": true, "entries": [{"pattern": "**/.cache", "shipped": true}]}"#).unwrap();
        assert!(excludes.own);
        assert_eq!(excludes.entries, vec![Exclude { pattern: "**/.cache".into(), shipped: true }]);
    }

    fn output(stdout: &str, stderr: &str) -> Output {
        Output { code: 1, stdout: stdout.into(), stderr: stderr.into() }
    }

    fn known_with(points: &[&str], paths: &[&str]) -> Known {
        let mut known = Known::default();
        known.set_points(&points.iter().map(|id| Point { id: id.to_string(), ..Default::default() }).collect::<Vec<_>>());
        for path in paths {
            known.remember(path);
        }
        known
    }

    #[test]
    fn reads_what_the_helper_says() {
        let status: Status = answer(&output(
            r#"{"version":1,"home":"/var/home/a","snapshots":{"possible":true,"on":true,"covers":true,"count":3,"latest":1760000000},
               "backup":{"set_up":true,"repository":"rest:https://h:8000/a/","daily":true,"running":false,"failed":false,
               "last_success":null,"since":1750000000,"next":1760100000,"stale":false,"stale_days":7}}"#,
            "",
        ))
        .unwrap();
        assert!(status.snapshots.on && status.backup.set_up && status.backup.last_success.is_none());
        assert_eq!(status.snapshots.latest, Some(1760000000.0));
        assert_eq!(status.backup.repository.as_deref(), Some("rest:https://h:8000/a/"));

        let timeline: Timeline = answer(&output(
            r#"{"version":1,"points":[{"source":"local","id":"2026-10-04_1400","time":1759586400},
               {"source":"backup","id":"4f1c9a2e","time":1759500000,"host":"other"}],"backup":"ok","detail":null}"#,
            "",
        ))
        .unwrap();
        assert_eq!(timeline.points.len(), 2);
        assert_eq!(timeline.points[1].host.as_deref(), Some("other"));
        assert_eq!(timeline.backup, "ok");

        let listing: Listing = answer(&output(
            r#"{"version":1,"point":{"source":"local","id":"x","time":1},"path":"Documents","entries":[
               {"name":"notes","type":"dir","size":null,"mtime":10,"now":"present"},
               {"name":"a.txt","type":"file","size":4,"mtime":11,"now":"changed"}]}"#,
            "",
        ))
        .unwrap();
        assert_eq!(listing.entries[0].kind, "dir");
        assert_eq!(listing.entries[0].size, None);
        assert_eq!(listing.entries[1].size, Some(4.0));

        let versions: Versions = answer(&output(
            r#"{"version":1,"path":"a.txt","now":null,"versions":[{"source":"backup","id":"4f1c9a2e","time":5,"host":"h",
               "type":"file","size":3,"mtime":4}],"backup":"unreachable","detail":"Fatal: no"}"#,
            "",
        ))
        .unwrap();
        assert!(versions.now.is_none());
        assert_eq!(versions.versions[0].point().id, "4f1c9a2e");
        assert_eq!(versions.detail.as_deref(), Some("Fatal: no"));

        let put: PutBack = answer(&output(r#"{"version":1,"added":1,"same":0,"kept":2,"replaced":0,"skipped":0,"missing":["x"]}"#, "")).unwrap();
        assert_eq!((put.added, put.kept, put.missing.len()), (1.0, 2.0, 1));
    }

    #[test]
    fn says_what_went_wrong() {
        let failed: Answer<Listing> = answer(&output(r#"{"error":"not-found","detail":"There is no folder x in the snapshot y."}"#, ""));
        assert_eq!(failed.unwrap_err(), Failure { error: "not-found".into(), detail: "There is no folder x in the snapshot y.".into() });
        // Nothing it could read: the end of what it said on stderr
        let failed: Answer<Status> = answer(&output("", "one\ntwo\nthree\nfour\n"));
        assert_eq!(failed.unwrap_err(), Failure { error: "failed".into(), detail: "two\nthree\nfour".into() });
        let failed: Answer<Status> = answer(&output("Usage: ...", ""));
        assert_eq!(failed.unwrap_err().error, "failed");
    }

    #[test]
    fn remembers_paths_and_the_folders_above_them() {
        let mut known = Known::default();
        assert!(known.has_path(""));
        known.remember("Documents/notes/a.txt");
        assert!(known.has_path("Documents") && known.has_path("Documents/notes") && known.has_path("Documents/notes/a.txt"));
        assert!(!known.has_path("Documents/notes/b.txt"));
        let listing = Listing { entries: vec![Entry { name: "b.txt".into(), ..Default::default() }], ..Default::default() };
        known.listed("Documents/notes", &listing);
        assert!(known.has_path("Documents/notes/b.txt"));
        known.listed("", &listing);
        assert!(known.has_path("b.txt"));
    }

    #[test]
    fn refuses_what_it_was_not_given() {
        let known = known_with(&["2026-10-04_1400", "4f1c9a2e"], &["Documents/report.txt", "-x", "Documents/-y"]);
        assert!(known.check_list("2026-10-04_1400", "").is_ok());
        assert!(known.check_list("2026-10-04_1400", "Documents").is_ok());
        assert_eq!(known.check_list("2026-10-04_1500", "Documents"), Err(Failure::refused()));
        assert_eq!(known.check_list("4f1c9a2e", "Pictures"), Err(Failure::refused()));
        // Outside the home, or past it, is never one it was given
        for path in ["../../etc/passwd", "/etc/passwd", "Documents/../..", "escape/passwd"] {
            assert_eq!(known.check_versions(path), Err(Failure::refused()), "{path}");
            assert_eq!(known.check_look("4f1c9a2e", path), Err(Failure::refused()), "{path}");
            assert_eq!(known.check_put_back("4f1c9a2e", &[path.to_string()], "replace"), Err(Failure::refused()), "{path}");
        }
        // A path that starts with "-", even one it listed, is one the helper would take for an option
        assert_eq!(known.check_versions("-x").unwrap_err().error, "outside");
        assert_eq!(known.check_look("4f1c9a2e", "-x").unwrap_err().error, "outside");
        assert_eq!(known.check_list("4f1c9a2e", "-x").unwrap_err().error, "outside");
        assert_eq!(known.check_put_back("4f1c9a2e", &["Documents/report.txt".into(), "-x".into()], "skip").unwrap_err().error, "outside");
        assert!(known.check_versions("Documents/-y").is_ok());
        // The versions and a look need a file; the home folder itself is put back whole
        assert_eq!(known.check_versions(""), Err(Failure::refused()));
        assert_eq!(known.check_look("4f1c9a2e", ""), Err(Failure::refused()));
        assert!(known.check_put_back("4f1c9a2e", &["".into()], "replace").is_ok());
        // Only the three ways, and something to put back
        assert!(known.check_put_back("4f1c9a2e", &["Documents/report.txt".into()], "keep-both").is_ok());
        assert_eq!(known.check_put_back("4f1c9a2e", &["Documents/report.txt".into()], "delete"), Err(Failure::refused()));
        assert_eq!(known.check_put_back("4f1c9a2e", &["Documents/report.txt".into()], "--replace"), Err(Failure::refused()));
        assert_eq!(known.check_put_back("4f1c9a2e", &[], "replace"), Err(Failure::refused()));
        assert_eq!(known.check_put_back("ffffffff", &["Documents".into()], "replace"), Err(Failure::refused()));
    }

    #[test]
    fn versions_add_their_points() {
        let mut known = known_with(&["a1b2c3d4"], &[]);
        let versions = Versions {
            versions: vec![Version { id: "a1b2c3d4".into(), ..Default::default() }, Version { id: "e5f6a7b8".into(), source: "backup".into(), time: 3.0, ..Default::default() }],
            ..Default::default()
        };
        known.versions_found(&versions);
        assert!(known.has_point("e5f6a7b8"));
        assert_eq!(known.points["e5f6a7b8"].time, 3.0);
    }

    #[test]
    fn reads_the_arguments() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(page_argument(&args(&["status"])), Some("status"));
        assert_eq!(page_argument(&args(&["--at=x", "browse"])), Some("browse"));
        assert_eq!(page_argument(&args(&["Documents"])), None);
        assert_eq!(page_argument(&args(&[])), None);
        assert_eq!(point_argument(&args(&["--at=2026-10-04_1400"])), "2026-10-04_1400");
        assert_eq!(point_argument(&args(&["x", "--at=4f1c9a2e"])), "4f1c9a2e");
        assert_eq!(point_argument(&args(&["--at=4f1c9a2"])), "");
        assert_eq!(point_argument(&args(&["--at=2026-10-04_14:00"])), "");
        assert_eq!(point_argument(&args(&["--at=../etc"])), "");
        assert_eq!(point_argument(&args(&["--at=4F1C9A2E"])), "");

        let base = std::env::temp_dir().join(format!("amethystora-backups-test-{}", std::process::id()));
        let home = base.join("home");
        std::fs::create_dir_all(home.join("Documents/notes")).unwrap();
        std::fs::create_dir_all(base.join("elsewhere")).unwrap();
        std::fs::write(home.join("Documents/report.txt"), "x").unwrap();
        let home = std::fs::canonicalize(&home).unwrap();
        let folder = |list: &[&str], cwd: &Path| folder_argument(&args(list), cwd, &home);
        assert_eq!(folder(&[home.join("Documents").to_str().unwrap()], &base), Some("Documents".into()));
        assert_eq!(folder(&["Documents/notes"], &home), Some("Documents/notes".into()));
        assert_eq!(folder(&["notes/../notes/"], &home.join("Documents")), Some("Documents/notes".into()));
        // A file opens its folder; the home folder is ""
        assert_eq!(folder(&["Documents/report.txt"], &home), Some("Documents".into()));
        assert_eq!(folder(&[&format!("file://{}", home.display())], &base), Some(String::new()));
        assert_eq!(folder(&["--at=4f1c9a2e", "."], &home), Some(String::new()));
        // Outside the home, or not there at all: nothing
        assert_eq!(folder(&["elsewhere"], &base), None);
        assert_eq!(folder(&[".."], &home), None);
        assert_eq!(folder(&["Documents/nothing"], &home), None);
        assert_eq!(folder(&[], &home), None);
        // Earlier versions: a file inside the home, never the home itself, a path out of it, or a missing file
        let file = |list: &[&str], cwd: &Path| versions_argument(&args(list), cwd, &home);
        assert_eq!(file(&["--versions=Documents/report.txt"], &home), Some("Documents/report.txt".into()));
        assert_eq!(file(&[&format!("--versions={}", home.join("Documents/report.txt").display())], &base), Some("Documents/report.txt".into()));
        assert_eq!(file(&["--versions=."], &home), None);
        assert_eq!(file(&["--versions=../elsewhere"], &home), None);
        assert_eq!(file(&["--versions=Documents/nothing"], &home), None);
        assert_eq!(file(&["Documents/report.txt"], &home), None);
        // It is an option, so it is never taken for a folder or a page
        assert_eq!(folder(&["--versions=Documents/report.txt"], &home), None);
        assert_eq!(page_argument(&args(&["--versions=status"])), None);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn reads_the_units_state() {
        let state = unit_properties("ActiveState=activating\nResult=success\nInvocationID=abc\n");
        assert!(running(&state));
        assert_eq!(state["InvocationID"], "abc");
        assert!(!running(&unit_properties("ActiveState=failed\nResult=exit-code\n")));
        assert!(!running(&unit_properties("")));
    }

    #[test]
    fn keeps_the_end_of_what_was_said() {
        assert_eq!(tail("a\nb\nc\nd\ne\n", 4), "b\nc\nd\ne");
        assert_eq!(tail("  one  ", 4), "one");
        assert_eq!(tail("", 3), "");
    }
}
