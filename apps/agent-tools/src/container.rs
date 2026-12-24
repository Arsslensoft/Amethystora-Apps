//! An agent in a container of its own: the sandbox's third mode (`ame agent sandbox use FOLDER container`), beside the two
//! that bubblewrap makes (sandbox.rs). Where those start from the whole machine and take away, this starts from nothing and
//! adds: an image's system, a home that is a volume of the folder's own, the project, and each folder the person allowed.
//!
//! Rootless podman runs it, from one list of options that `ame agent sandbox show` prints and `agent-run` runs. A permission is
//! a mount here too, and it fails closed the same way: what cannot be set up stops the launch, which never starts plain.
//!
//! - **Its home is a volume** (`amethystora-agent-NAME`), one for each folder with a rule unless the person shares one: the
//!   agent's login, history and toolchains stay in it from one launch to the next. No agent outside ever reads it, so nothing
//!   of the agent's own folder needs holding, as it does under bubblewrap and for a profile given to it
//! - **The project is at its real path**, with the repository's hooks and settings and every agent's settings in it read-only,
//!   by the same code as the other two modes (sandbox::hold_project)
//! - **The network** is podman's (the internet and the local network, never this machine's localhost), the internet alone, a list
//!   of hosts, or none. The internet alone is a firewall in the container's own network, and a list is a container with no network
//!   but its own loopback and a forwarder. Both are put there *from outside*, before the container's first process: an image needs
//!   nothing of ours in it, and nothing in it can take them away
//! - **A profile of this computer's** can be given to it, with its memory or without (container_profile.rs)
//! - **Secrets** the person allows come from the Vault at each start, and reach it through a folder in memory (with_secrets)
//! - **Held to a list, a site can be only read, or kept for one program, and a token can stay out of it** (guard.rs, opened.rs): its
//!   variable holds a placeholder, and the launch's proxy puts the token into the requests to its own sites
//! - **It has a share of the machine**: half the memory and all but two processors, unless the person says otherwise
//! - **What was mounted is looked at again before anything runs** (check). podman opens each path itself after this program looked
//!   at it, so a second agent already at work in the same project could put a link in a place's stead in between
//! - **It ends with its launch**: a watcher process holds the other end of a pipe and removes the container when the launch is
//!   gone, however it went. Podman's own monitor would keep the container running

use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::agents::{self, AgentPaths, Map, Table, DEFAULT, NO_AGENT};
use crate::container_profile::{self, Held};
use crate::sandbox::{self, Make, Permission, Project, Recipe, Request, PROJECT_VAR, SANDBOX_VAR, SHIM_PORT};

pub const PODMAN: &str = "/usr/bin/podman";
/// The image's own recipe: Fedora with what a developer's agent runs, built on this machine the first time it is needed
pub const CONTAINERFILE: &str = "/usr/share/amethystora/agent-box/Containerfile";
const OWN_IMAGE: &str = "localhost/amethystora-agent-box";
/// The SELinux type its processes run as (amethystora-agent-box.cil, which the image installs)
pub const TYPE: &str = "amethystora_agent_box_t";
/// Every container and volume of this program's starts so, and a rule can name no other volume
pub const PREFIX: &str = "amethystora-agent-";
/// podman reads the image's own settings alone: a home's containers.conf can add mounts, devices and capabilities to every
/// container, which `show` would not say
const PODMAN_CONF: (&str, &str) = ("CONTAINERS_CONF", "/usr/share/containers/containers.conf");
const BREW: &str = "/home/linuxbrew/.linuxbrew";
const SSH_INSIDE: &str = "/run/amethystora-ssh-agent.sock";
/// Where the container sees the secrets it was given, each a file named as its variable
const SECRETS_INSIDE: &str = "/run/amethystora-secrets";
/// Where the container sees what it is to trust, when its proxy opens a site
const TRUST_INSIDE: &str = "/run/amethystora-trust.pem";
/// The container's first command, when it is given secrets: each into its variable, then the agent in its place
const WITH_SECRETS: &str = r#"for f in /run/amethystora-secrets/*; do v=$(cat "$f") || exit 125; export "${f##*/}=$v"; done; exec "$@""#;
const NFT: &str = "/usr/sbin/nft";
/// What an agent reads about where it is (its Running in a sandbox page), at the place its links lead to
const SKILL: &str = "/usr/share/amethystora/agents/skills/amethystora";

/// How much of the machine a container may use: None is no limit
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Limits {
    /// Memory in MiB, with no swap beyond it: past it the kernel ends a program inside, and nothing outside slows down
    pub memory: Option<u64>,
    /// Processors in hundredths
    pub cpus: Option<u32>,
}

impl Limits {
    /// Half the memory, and all processors but two (one, on a small machine): what is left keeps a desktop answering
    pub fn of_machine(memory: u64, processors: u32) -> Limits {
        let spared = if processors > 4 { 2 } else { 1 };
        Limits { memory: (memory > 0).then(|| (memory / 2).max(1024)), cpus: (processors > 1).then(|| (processors - spared) * 100) }
    }

    fn here() -> Limits {
        let (memory, processors) = machine();
        Limits::of_machine(memory, processors)
    }

    /// One word of the person's or of a rule's: memory=8G, cpus=4, or none for either
    pub fn read(self, kind: &str, value: &str) -> Result<Limits, String> {
        let bad = || format!("{kind}={value} is not a limit: memory=8G (at least 512M), cpus=4 or cpus=1.5, or none for either");
        match (kind, value) {
            ("memory", "none") => Ok(Limits { memory: None, ..self }),
            ("cpus", "none") => Ok(Limits { cpus: None, ..self }),
            ("memory", _) => {
                let text = value.to_ascii_uppercase();
                let text = text.strip_suffix("IB").or_else(|| text.strip_suffix('B')).unwrap_or(&text);
                let (number, unit) = match (text.strip_suffix('M'), text.strip_suffix('G')) {
                    (Some(number), _) => (number, 1),
                    (_, Some(number)) => (number, 1024),
                    _ => return Err(bad()),
                };
                let memory = number.parse::<u64>().ok().and_then(|number| number.checked_mul(unit)).filter(|memory| (512..=1 << 30).contains(memory)).ok_or_else(bad)?;
                Ok(Limits { memory: Some(memory), ..self })
            }
            ("cpus", _) => {
                let cpus = value.parse::<f64>().ok().filter(|cpus| (0.1..=4096.0).contains(cpus)).ok_or_else(bad)?;
                Ok(Limits { cpus: Some((cpus * 100.0).round() as u32), ..self })
            }
            _ => Err(bad()),
        }
    }

    /// A rule's: absent is the machine's share, "none" no limit, and an object says one or both
    pub fn of_rule(rule: Option<&Value>) -> Result<Limits, String> {
        let limits = Limits::here();
        match rule {
            None => Ok(limits),
            Some(Value::String(word)) if word == "none" => Ok(Limits::default()),
            Some(Value::Object(words)) => words.iter().try_fold(limits, |limits, (kind, value)| limits.read(kind, value.as_str().unwrap_or(""))),
            Some(other) => Err(format!("{other} is not a limit")),
        }
    }

    pub fn memory_word(memory: u64) -> String {
        if memory % 1024 == 0 { format!("{}G", memory / 1024) } else { format!("{memory}M") }
    }

    pub fn cpus_word(cpus: u32) -> String {
        if cpus % 100 == 0 { format!("{}", cpus / 100) } else { format!("{}", f64::from(cpus) / 100.0) }
    }

    pub fn json(&self) -> Value {
        json!({"memory": self.memory.map(Limits::memory_word), "cpus": self.cpus.map(Limits::cpus_word)})
    }

    pub fn say(&self) -> String {
        let memory = self.memory.map(|memory| if memory < 1024 { format!("{memory} MB of memory") } else { format!("{:.1} GB of memory", memory as f64 / 1024.0).replace(".0 ", " ") });
        let cpus = self.cpus.map(|cpus| format!("{} of this computer's {} processors", Limits::cpus_word(cpus), machine().1));
        match (memory, cpus) {
            (Some(memory), Some(cpus)) => format!("It may use up to {memory} and {cpus}."),
            (Some(one), None) | (None, Some(one)) => format!("It may use up to {one}."),
            (None, None) => "It may use all of this computer's memory and processors.".into(),
        }
    }

    fn options(&self) -> Vec<String> {
        let mut options = Vec::new();
        if let Some(memory) = self.memory {
            options.extend(["--memory".into(), format!("{memory}m"), "--memory-swap".into(), format!("{memory}m")]);
        }
        // Never more than there are, which podman refuses
        if let Some(cpus) = self.cpus.filter(|cpus| *cpus < machine().1 * 100) {
            options.extend(["--cpus".into(), Limits::cpus_word(cpus)]);
        }
        options
    }
}

/// This machine's memory in MiB and its processors
fn machine() -> (u64, u32) {
    let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let memory = text.lines().find_map(|line| line.strip_prefix("MemTotal:")).and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0) / 1024;
    (memory, std::thread::available_parallelism().map(|count| count.get() as u32).unwrap_or(1))
}

/// What a folder's container is, beyond what every sandbox has: kept in the folder's rule
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Place {
    /// The image, or None for the image's own (CONTAINERFILE)
    pub image: Option<String>,
    /// Its home's volume, without PREFIX. None is a home thrown away with the container
    pub volume: Option<String>,
    /// The folder whose rule this is, which the volume's label says
    pub folder: String,
    /// The profile of this computer's that it is given, or None: its agent signs in inside
    pub profile: Option<String>,
    /// Whether the profile's memory is given with it, or it has one of its own
    pub shared_memory: bool,
    /// The internet, and nothing of the local network
    pub fenced: bool,
    pub limits: Limits,
}

/// An image's name as podman takes one, strictly: no option, no blank, nothing a shell or a terminal reads
pub fn image_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/:@".contains(&b))
}

/// A volume's name as the person gives it, or as folder_volume makes it
pub fn volume_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn short_hash(bytes: &[u8], length: usize) -> String {
    let digest: String = Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect();
    digest[..length].to_string()
}

/// The name of a folder's own volume: its last part, for a person to read, and a hash of the whole path, so that two folders
/// of one name never share a home
pub fn folder_volume(folder: &str) -> String {
    let last = Path::new(folder).file_name().map(|name| name.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let words: String = last.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).take(32).collect();
    let words = words.trim_matches('-');
    format!("{}-{}", if words.is_empty() { "folder" } else { words }, short_hash(folder.as_bytes(), 8))
}

/// The container of a folder's rule, or of the project where no rule names one (a launch with --sandbox=container)
pub fn place_of(map: &Map, dir: &Path, project: &Path) -> Result<Place, String> {
    let (folder, rule) = match map.find(dir) {
        Some((folder, rule)) => (folder.to_string(), Some(rule)),
        None => (project.to_string_lossy().into_owned(), None),
    };
    let word = |key: &str| rule.and_then(|rule| rule.get(key)).map(|value| value.as_str().unwrap_or("").to_string());
    let image = word("image");
    if let Some(image) = image.as_ref().filter(|image| !image_name(image)) {
        return Err(format!("{folder}'s rule names an image that is not one: {image:?}"));
    }
    let volume = word("volume").unwrap_or_else(|| folder_volume(&folder));
    if !volume_name(&volume) {
        return Err(format!("{folder}'s rule names a volume that is not one: {volume:?}"));
    }
    let profile = word("profile");
    if let Some(name) = profile.as_ref().filter(|name| !agents::profile_name(name)) {
        return Err(format!("{folder}'s rule names a profile that is not one: {name:?}"));
    }
    let limits = Limits::of_rule(rule.and_then(|rule| rule.get("limits"))).map_err(|why| format!("{folder}'s rule: {why}"))?;
    Ok(Place { image, volume: Some(volume), folder, profile, shared_memory: word("memory").as_deref() == Some("shared"), fenced: false, limits })
}

/// What giving a container a profile gives away, said before it is asked
pub fn profile_cost(name: &str) -> String {
    format!(
        "The agents in this folder's container use your profile {name}: its login, which they and everything they run can read, renew and send wherever the container's network reaches, \
         and its settings, instructions and skills, which they can read and not change. Its memory stays apart unless you share it. Without a profile, an agent signs in inside the container instead."
    )
}

/// The same of sharing the memory
pub fn memory_cost() -> String {
    "The agent in the container then reads your conversations and what the agent remembers of this project, and what it writes there is read as instructions by your next session outside the container. \
     Claude Code shares this project's alone; the other agents keep every project's together, and share them all."
        .into()
}

/// The volume of a launch: another profile is another account of the agent, whose login is in the home, so another volume
fn volume_of(place: &Place, profile: &str) -> Option<String> {
    let name = place.volume.as_ref()?;
    Some(if profile == DEFAULT { format!("{PREFIX}{name}") } else { format!("{PREFIX}{name}.{profile}") })
}

/// The image's own tag follows its recipe: an update of the system that changes the recipe has a new image built
fn own_image(containerfile: &[u8]) -> String {
    format!("{OWN_IMAGE}:{}", short_hash(containerfile, 12))
}

/// The recipe's file; only in a build for tests, another in its place
fn containerfile() -> PathBuf {
    let other = if cfg!(debug_assertions) { std::env::var_os("AMETHYSTORA_TEST_AGENT_BOX_FILE") } else { None };
    other.map(PathBuf::from).unwrap_or_else(|| CONTAINERFILE.into())
}

fn image_of(place: &Place) -> Result<String, String> {
    match &place.image {
        Some(image) => Ok(image.clone()),
        None => std::fs::read(containerfile()).map(|text| own_image(&text)).map_err(|error| format!("{}: {error}", containerfile().display())),
    }
}

// --- The recipe -------------------------------------------------------------------------------------------------------------

/// How a place of the container's is given
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Write,
    Read,
    /// An empty folder, or an empty file, over a secret inside a folder that was allowed
    HideFolder,
    HideFile,
    /// A place of the container's own, in its volume: a folder or a file, whose source is its path there
    OwnFolder,
    OwnFile,
    /// The secrets, whose folder in memory is given the container's label (it is this launch's alone)
    Secrets,
}

/// The mounts, one for each place: where two ask for one, the stricter holds
#[derive(Debug, Default)]
struct Mounts(BTreeMap<PathBuf, (PathBuf, Kind)>);

impl Mounts {
    fn add(&mut self, source: &Path, place: &Path, kind: Kind) {
        let held = self.0.get(place).is_some_and(|(_, there)| *there >= kind);
        if !held {
            self.0.insert(place.to_path_buf(), (source.to_path_buf(), kind));
        }
    }

    /// The mount a place lies in, if any
    fn around(&self, place: &Path) -> Option<(&PathBuf, &(PathBuf, Kind))> {
        place.ancestors().skip(1).find_map(|outer| self.0.get_key_value(outer))
    }

    /// The options, outer places before what lies in them (a BTreeMap of paths is in that order)
    fn options(&self, volume: Option<&str>) -> Result<Vec<String>, String> {
        let mut options = Vec::new();
        for (place, (source, kind)) in &self.0 {
            let (source, place) = (text(source)?, text(place)?);
            options.push("--mount".to_string());
            options.push(match kind {
                Kind::Write => fields(&["type=bind", &format!("src={source}"), &format!("dst={place}")]),
                // Not what is mounted inside it: podman's ro does not reach those, which would then be writable
                Kind::Read => fields(&["type=bind", &format!("src={source}"), &format!("dst={place}"), "ro=true", "bind-nonrecursive=true"]),
                Kind::HideFolder => fields(&["type=tmpfs", &format!("dst={place}"), "ro=true", "tmpfs-mode=0555", "notmpcopyup"]),
                Kind::HideFile => fields(&["type=bind", "src=/dev/null", &format!("dst={place}"), "ro=true"]),
                Kind::OwnFolder | Kind::OwnFile => {
                    let volume = volume.ok_or("a container with no volume has no place of its own")?;
                    fields(&["type=volume", &format!("src={volume}"), &format!("dst={place}"), &format!("subpath={source}")])
                }
                Kind::Secrets => fields(&["type=bind", &format!("src={source}"), &format!("dst={place}"), "ro=true", "relabel=shared"]),
            });
        }
        Ok(options)
    }
}

/// The machine's own time zone, where it has one: podman refuses to start with --tz=local on a machine that nobody gave a zone
/// (no /etc/localtime), which goes by UTC, as a container does by itself
fn time_zone(localtime: &Path) -> &'static [&'static str] {
    if localtime.exists() { &["--tz=local"] } else { &[] }
}

/// A path as podman's options carry one
fn text(path: &Path) -> Result<String, String> {
    match path.to_str() {
        Some(text) if !text.chars().any(char::is_control) => Ok(text.to_string()),
        _ => Err(format!("{path:?} has a character in its name that a container's options cannot carry")),
    }
}

/// podman reads --mount as one line of CSV: a field with a comma or a quote in it is quoted
fn fields(fields: &[&str]) -> String {
    let quoted: Vec<String> = fields
        .iter()
        .map(|field| if field.contains([',', '"']) { format!("\"{}\"", field.replace('"', "\"\"")) } else { field.to_string() })
        .collect();
    quoted.join(",")
}

/// What must stand at a place once the container's mounts are made
#[derive(Debug, Clone, PartialEq, Eq)]
struct Expected {
    place: PathBuf,
    /// This computer's folder or file, or None for one of the volume's, an empty one or a file in memory
    source: Option<PathBuf>,
    read_only: bool,
}

/// One launch's container: the same options `show` prints and `run` runs
#[derive(Debug, Clone, Default)]
pub struct Boxed {
    /// What the launch makes in the project first and looks at afterwards, as under bubblewrap, and what `show` lists
    pub recipe: Recipe,
    pub name: String,
    pub image: String,
    /// Whether the image is the system's own, built here
    pub own: bool,
    pub volume: Option<String>,
    pub folder: String,
    /// podman create's options, before the image
    pub options: Vec<String>,
    /// The command, as the container is given it
    pub command: Vec<String>,
    /// Whether the command is a program of this machine's, mounted in
    pub mounted_program: bool,
    /// Places in the home's volume that something is mounted on, and whether each is a folder: made first, as the account
    points: Vec<(PathBuf, bool)>,
    /// Each place that is a mount of its own, what is there of this computer's, and whether it is read-only: looked at once more in
    /// the container before its first process runs
    places: Vec<Expected>,
    /// What SELinux is asked about before anything starts: each folder or file and whether it is written
    sources: Vec<(PathBuf, bool)>,
    /// Variables podman takes from its own environment, so that no value is in a command line
    env: Vec<(String, String)>,
    /// The agent's own keys from the person's shell: given as the Vault's secrets are
    keys: Vec<(String, String)>,
    /// Whether it is given any secret at all, and its command then starts by reading them
    secret: bool,
    limits: Limits,
    /// The project alone, which is all a private copy of the agent's file of everything keeps
    project: PathBuf,
    ssh_agent: Option<String>,
}

/// The agent's own program, taken from this machine read-only, and how it is called inside: its installer's folder where the
/// table knows it, Homebrew whole, else the file alone. A program this machine does not have, or has as a part of the system,
/// is looked for in the image
fn program(table: &Table, paths: &AgentPaths, home: &Path, command: &str, search: &str, mounts: &mut Mounts) -> Option<String> {
    let found = if command.contains('/') {
        Some(PathBuf::from(command))
    } else {
        search.split(':').filter(|dir| dir.starts_with('/')).map(|dir| Path::new(dir).join(command)).find(|path| path.is_file())
    }?;
    let real = std::fs::canonicalize(found).ok()?;
    if let Some(rest) = std::fs::canonicalize(BREW).ok().and_then(|brew| real.strip_prefix(brew).ok().map(Path::to_path_buf)) {
        mounts.add(&std::fs::canonicalize(BREW).ok()?, Path::new(BREW), Kind::Read);
        return Some(Path::new(BREW).join(rest).to_string_lossy().into_owned());
    }
    if !real.starts_with(home) {
        return None;
    }
    // ~/.local/bin is a toolchain's folder to a closed sandbox, and the person's own scripts too: never given whole
    let folder = table.tools.iter().chain(&paths.programs).filter(|line| line.as_str() != ".local/bin").map(|line| home.join(line))
        .filter(|folder| real.starts_with(folder)).min_by_key(|folder| folder.components().count());
    let place = folder.unwrap_or_else(|| real.clone());
    mounts.add(&place, &place, Kind::Read);
    Some(real.to_string_lossy().into_owned())
}

/// Variables of the person's terminal, which say how to draw and nothing of who they are. A container has no other of theirs
const TERMINAL: &[&str] = &["COLORTERM", "NO_COLOR", "FORCE_COLOR", "TERM_PROGRAM", "TERM_PROGRAM_VERSION", "KITTY_WINDOW_ID",
    "OPENCODE_PERMISSION", "OPENCODE_DISABLE_CLAUDE_CODE_SKILLS"];
/// Terminals every image has a description of. Another (xterm-kitty) is only in the system's own image
const TERMS: &[&str] = &["xterm", "xterm-256color", "screen", "screen-256color", "tmux", "tmux-256color", "linux", "vt100"];

/// The container of a launch. Pure but for looking at what is there: nothing is made, no program runs, and `lookup` reads the
/// caller's environment.
pub fn boxed(table: &Table, request: &Request, command: &[String], identity: Vec<(String, String)>, lookup: &dyn Fn(&str) -> Option<String>) -> Result<Boxed, String> {
    boxed_with(table, request, command, identity, lookup, &sandbox::closed::records(&request.home))
}

/// `recorded` is where the developer image's tools keep what they recorded, traffic with its TLS keys among it: hidden as a
/// secret is, and made first where it is not there yet, or a first capture made later would appear in a folder that was allowed
fn boxed_with(
    table: &Table, request: &Request, command: &[String], identity: Vec<(String, String)>, lookup: &dyn Fn(&str) -> Option<String>, recorded: &[PathBuf],
) -> Result<Boxed, String> {
    let home = &request.home;
    let place = request.place.as_ref().ok_or("a container needs a place")?;
    let project: &Project = request.project.as_ref().ok_or("a sandbox needs a project")?;
    let paths: &AgentPaths = table.agent(&request.agent)?;
    let mut recipe = Recipe::default();
    let mut mounts = Mounts::default();
    let mut secrets = sandbox::hidden_places(table, home);
    secrets.extend(recorded.iter().cloned());
    let mut make: Vec<Make> = Vec::new();

    // The project, a worktree's repository, and what was allowed. A secret place is never written, and one inside a folder
    // that was allowed is hidden over it again
    let mut given: Vec<(PathBuf, Kind)> = vec![(project.top.clone(), Kind::Write)];
    if let Some(common) = project.common.as_ref().filter(|common| !common.starts_with(&project.top)) {
        sandbox::check_repository(table, home, project, common)?;
        given.push((common.clone(), Kind::Write));
    }
    for permission in &request.allow {
        match permission {
            Permission::Write(path) => given.push((path.clone(), Kind::Write)),
            Permission::Show(path) => given.push((path.clone(), Kind::Read)),
            _ => {}
        }
    }
    // The account's runtime folder, or one around it (/run): the person's bus, keyring and ssh agent answer there, and there the
    // launches keep their sockets, their secrets and the marks that say which of them is alive
    let runtime: Vec<PathBuf> = [Some(format!("/run/user/{}", request.uid)), lookup("XDG_RUNTIME_DIR")].into_iter().flatten().filter(|path| path.starts_with('/')).map(PathBuf::from).collect();
    for (path, kind) in &given {
        if runtime.iter().any(|runtime| path.starts_with(runtime) || runtime.starts_with(path)) {
            return Err(format!("{} is, holds or is in this account's runtime folder, where your session's programs answer: a container is never given it, so nothing starts", path.display()));
        }
        if let Some(secret) = secrets.iter().find(|secret| path.starts_with(secret)).filter(|_| *kind == Kind::Write) {
            return Err(format!("{} is in {}, a hidden place, which a sandbox never makes writable", path.display(), secret.display()));
        }
        mounts.add(path, path, *kind);
        for secret in secrets.iter().filter(|secret| secret.starts_with(path) && *secret != path) {
            // One the person showed on purpose, inside a folder they allowed, is theirs to show
            if given.iter().any(|(shown, kind)| *kind == Kind::Read && secret.starts_with(shown) && shown != path && shown.starts_with(path)) {
                continue;
            }
            let folder = match std::fs::metadata(secret) {
                Ok(meta) => meta.is_dir(),
                Err(_) if recorded.contains(secret) => {
                    make.push(Make::Dir(secret.clone()));
                    true
                }
                Err(_) => continue,
            };
            mounts.add(secret, secret, if folder { Kind::HideFolder } else { Kind::HideFile });
            recipe.hidden.push(secret.clone());
        }
    }
    recipe.writable = given.iter().filter(|(_, kind)| *kind == Kind::Write).map(|(path, _)| path.clone()).collect();

    // What a command outside would run later, read-only: the very mounts the other two modes make, turned into podman's
    let mut held = Recipe::default();
    sandbox::hold_project(table, project, &mut held)?;
    for words in held.args.chunks(3) {
        match words {
            [option, source, place] if option == "--bind" => mounts.add(Path::new(source), Path::new(place), Kind::Write),
            [option, source, place] if option == "--ro-bind" => mounts.add(Path::new(source), Path::new(place), Kind::Read),
            _ => return Err("the project's read-only places could not be worked out, so nothing starts".into()),
        }
    }
    recipe.make = make;
    recipe.make.extend(held.make);
    recipe.watched = held.watched;

    // A profile of this computer's, as container_profile.rs works it out
    if place.profile.is_some() {
        let given = container_profile::given(table, request, place.shared_memory)?;
        for (at, held) in &given.places {
            let (source, kind) = match held {
                Held::Write(source) => (source, Kind::Write),
                Held::Read(source) => (source, Kind::Read),
                Held::Own(source, true) => (source, Kind::OwnFolder),
                Held::Own(source, false) => (source, Kind::OwnFile),
            };
            mounts.0.insert(at.clone(), (source.clone(), kind));
        }
        recipe.make.extend(given.make);
        recipe.copies = given.copies;
    }
    // Where it is, for the agent to read: the skill at its own path, which a profile's links lead to, and in the folder of the
    // container's own where there is no such link
    if request.agent != NO_AGENT && Path::new(SKILL).is_dir() {
        mounts.add(Path::new(SKILL), Path::new(SKILL), Kind::Read);
        let skills = match request.agent.as_str() {
            "claude" => ".claude/skills",
            "agy" => ".gemini/antigravity-cli/skills",
            _ => ".agents/skills",
        };
        let link = home.join(skills).join("amethystora");
        if mounts.around(&link).is_none_or(|(_, (_, kind))| *kind == Kind::OwnFolder) {
            mounts.add(Path::new(SKILL), &link, Kind::Read);
        }
    }

    let mut argv = command.to_vec();
    let mut mounted_program = false;
    if request.agent != NO_AGENT {
        if let Some(first) = argv.first_mut() {
            if let Some(inside) = program(table, paths, home, first, &lookup("PATH").unwrap_or_default(), &mut mounts) {
                *first = inside;
                mounted_program = true;
            }
        }
    }

    let name = format!("{PREFIX}{}", request.run.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default());
    let gid = unsafe { libc::getgid() };
    let home_text = text(home)?;
    let mut options: Vec<String> = Vec::new();
    let mut push = |words: &[&str]| options.extend(words.iter().map(|word| word.to_string()));
    push(&["--name", &name, "--label", &format!("amethystora.agent={}", request.agent), "--label", &format!("amethystora.agent.project={}", text(&project.top)?)]);
    // Gone when it ends; a first process that takes in the others'; what it prints to the terminal never in the journal; its
    // own entrypoint, health check and systemd mode never run in place of, or beside, the command
    push(&["--rm", "--init", "--pull=never", "--log-driver=none", "--no-healthcheck", "--systemd=false", "--entrypoint="]);
    // A folder an image declares a volume is one of the container's own, gone with it, rather than a volume left at every start
    push(&["--image-volume=ignore"]);
    // The account inside is the account outside, so that the project's files are its own, with a name and without the person's.
    // No capability, nothing setuid gains anything, the kernel's calls held to podman's list, and a type of its own for SELinux
    push(&["--userns=keep-id", "--user", &format!("{}:{gid}", request.uid), "--passwd-entry", "agent:*:$UID:$GID::$HOME:/bin/sh"]);
    push(&["--cap-drop=all", "--security-opt", "no-new-privileges", "--security-opt", &format!("label=type:{TYPE}")]);
    // One plain level, not the pair of categories podman picks at random: the files it makes in the project would carry them
    push(&["--security-opt", "label=level:s0"]);
    push(&["--hostname", "agent-box", "--workdir", &text(&request.dir)?]);
    push(time_zone(Path::new("/etc/localtime")));

    // The network
    let ports: Vec<u16> = request.allow.iter().filter_map(|permission| match permission {
        Permission::Port(port) => Some(*port),
        _ => None,
    }).collect();
    if request.offline || request.hosts.is_some() {
        push(&["--network=none", "--http-proxy=false"]);
    } else {
        // --host-lo-to-ns-lo: a server inside that listens on its own localhost, as most development servers do, is reached too
        // --ipv4-only: a device at home has a public IPv6 address too, which no list of private ones holds (fence)
        let words: Vec<&str> = [("--ipv4-only", place.fenced), ("--host-lo-to-ns-lo", !ports.is_empty())].iter().filter(|(_, on)| *on).map(|(word, _)| *word).collect();
        push(&[&if words.is_empty() { "--network=pasta".to_string() } else { format!("--network=pasta:{}", words.join(",")) }]);
        for port in &ports {
            push(&["--publish", &format!("127.0.0.1:{port}:{port}")]);
        }
    }

    // Its share of the machine
    let limits = place.limits.options();
    push(&limits.iter().map(String::as_str).collect::<Vec<_>>());

    // Its home
    let volume = volume_of(place, &request.profile);
    match &volume {
        Some(volume) => push(&["--volume", &format!("{volume}:{home_text}:rw,nocopy")]),
        // By the container's own name, which the watcher removes: podman's --rm leaves a volume with no name behind (6.1.3)
        None => push(&["--volume", &format!("{name}:{home_text}:rw,nocopy")]),
    }

    // The environment: nothing of the person's but what draws in their terminal, the agent's own key on the default profile,
    // and the name their commits carry
    let own = place.image.is_none();
    let mut env: Vec<(String, String)> = vec![
        ("HOME".into(), home_text.clone()),
        ("LANG".into(), "C.UTF-8".into()),
        (SANDBOX_VAR.into(), request.mode.word().into()),
        (PROJECT_VAR.into(), text(&project.top)?),
        // Its program is this machine's, read-only
        ("DISABLE_AUTOUPDATER".into(), "1".into()),
    ];
    let term = lookup("TERM").filter(|term| own || TERMS.contains(&term.as_str())).unwrap_or_else(|| "xterm-256color".into());
    env.push(("TERM".into(), term));
    if own {
        let inside = [".local/bin", ".cargo/bin", "go/bin", ".npm-global/bin", ".bun/bin"].map(|dir| format!("{home_text}/{dir}"));
        env.push(("PATH".into(), format!("{}:/usr/local/bin:/usr/bin:/usr/local/sbin:/usr/sbin", inside.join(":"))));
    }
    if request.hosts.is_some() {
        let proxy = format!("http://127.0.0.1:{SHIM_PORT}");
        for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
            env.push((name.into(), proxy.clone()));
        }
        for name in ["NO_PROXY", "no_proxy"] {
            env.push((name.into(), "localhost,127.0.0.1,::1".into()));
        }
    }
    for (number, (key, value)) in identity.iter().enumerate() {
        env.push((format!("GIT_CONFIG_KEY_{number}"), key.clone()));
        env.push((format!("GIT_CONFIG_VALUE_{number}"), value.clone()));
    }
    if !identity.is_empty() {
        env.push(("GIT_CONFIG_COUNT".into(), identity.len().to_string()));
    }

    // A site that the launch's proxy opens is answered by it, with an authority of this launch alone
    if request.hosts.is_some() && crate::guard::needs(&request.allow).is_some() {
        mounts.add(&trust_file(request), Path::new(TRUST_INSIDE), Kind::Secrets);
        env.extend(crate::guard::TRUST_VARIABLES.iter().map(|name| (name.to_string(), TRUST_INSIDE.to_string())));
    }

    if place.profile.is_some() {
        env.extend(container_profile::environment(table, request));
    }

    let mut ssh_agent = None;
    for permission in &request.allow {
        match permission {
            Permission::SshAgent => {
                // Through a socket of the launch's own: the real one may be the Vault's, whose folder and type are not a container's
                ssh_agent = Some(lookup("SSH_AUTH_SOCK").ok_or("ssh-agent was allowed, but no ssh agent runs (SSH_AUTH_SOCK)")?);
                mounts.add(&ssh_socket(request), Path::new(SSH_INSIDE), Kind::Write);
                env.push(("SSH_AUTH_SOCK".into(), SSH_INSIDE.into()));
            }
            Permission::Gpu => {
                if Path::new("/dev/dri").exists() {
                    push(&["--device", "/dev/dri"]);
                }
                if ["/etc/cdi/nvidia.yaml", "/var/run/cdi/nvidia.yaml"].iter().any(|path| Path::new(path).exists()) {
                    push(&["--device", "nvidia.com/gpu=all"]);
                }
            }
            _ => {}
        }
    }
    for (name, value) in &env {
        if value.chars().any(char::is_control) {
            return Err(format!("{name}'s value has a character a container's options cannot carry"));
        }
        push(&["--env", &format!("{name}={value}")]);
    }
    // By name alone: podman takes the value from its own environment, so that none is in a command line
    let set = |name: &str| lookup(name).filter(|value| !value.is_empty()).map(|value| (name.to_string(), value));
    let taken: Vec<(String, String)> = TERMINAL.iter().filter_map(|name| set(name)).collect();
    for (name, _) in &taken {
        push(&["--env", name]);
    }
    // The agent's own keys, and the Vault's secrets: podman writes a variable's value into its database and the container's
    // settings, on disk, so these go in as files in memory that the first command reads. One allowed from the Vault wins
    let vaulted: Vec<&String> = request.allow.iter().filter_map(|permission| if let Permission::Secret { variable, .. } = permission { Some(variable) } else { None }).collect();
    // One that is a placeholder in there is never given from the shell either
    let stood_for = |name: &String| request.allow.iter().any(|permission| matches!(permission, Permission::Token { variable, .. } if variable == name));
    let keys: Vec<(String, String)> =
        paths.env.iter().filter(|_| request.profile == DEFAULT).filter(|name| !vaulted.contains(name) && !stood_for(name)).filter_map(|name| set(name)).collect();
    let secret = !keys.is_empty() || !vaulted.is_empty();
    if secret {
        mounts.add(&secrets_folder(request), Path::new(SECRETS_INSIDE), Kind::Secrets);
        argv.splice(0..0, ["/bin/sh", "-c", WITH_SECRETS, "sh"].map(String::from));
    }
    options.extend(mounts.options(volume.as_deref())?);

    // What is mounted inside its home needs a folder or a file to be mounted on, in the volume, where its home or a place of its
    // own is around it. One that lies in a folder of this computer's is there already, or made with the rest (recipe.make)
    let made_folder = |path: &Path| recipe.make.iter().any(|make| matches!(make, Make::Dir(made) | Make::Placeholder(made) if made.starts_with(path)));
    let mut points = Vec::new();
    for (place, (source, kind)) in &mounts.0 {
        let is_dir = match kind {
            Kind::OwnFolder | Kind::HideFolder => true,
            Kind::OwnFile | Kind::HideFile => false,
            _ => source.is_dir() || made_folder(source),
        };
        if matches!(kind, Kind::OwnFolder | Kind::OwnFile) {
            points.push((source.clone(), is_dir));
        }
        match mounts.around(place) {
            None if place.starts_with(home) && place != home => points.push((place.strip_prefix(home).unwrap_or(place).to_path_buf(), is_dir)),
            Some((outer, (own, Kind::OwnFolder))) => points.push((own.join(place.strip_prefix(outer).unwrap_or(place)), is_dir)),
            _ => {}
        }
    }
    // Not the system's own, which no agent can write and an image may keep elsewhere through a link (/usr, /run, Homebrew's /home)
    let places = mounts
        .0
        .iter()
        .filter(|(place, _)| !["/usr", "/run", BREW].iter().any(|own| place.starts_with(own)))
        .map(|(place, (source, kind))| Expected {
            place: place.clone(),
            source: matches!(kind, Kind::Write | Kind::Read).then(|| source.clone()),
            read_only: !matches!(kind, Kind::Write | Kind::OwnFolder | Kind::OwnFile),
        })
        .collect();
    let sources = mounts
        .0
        .values()
        .filter(|(source, kind)| matches!(kind, Kind::Write | Kind::Read) && *source != ssh_socket(request))
        .map(|(source, kind)| (source.clone(), *kind == Kind::Write))
        .collect();
    Ok(Boxed {
        recipe,
        name,
        image: image_of(place)?,
        own,
        volume,
        folder: place.folder.clone(),
        options,
        command: argv,
        mounted_program,
        points,
        places,
        sources,
        env: taken,
        keys,
        secret,
        limits: place.limits,
        project: project.top.clone(),
        ssh_agent,
    })
}

/// The name and address the project's commits carry, which a home of its own does not know: asked of git's settings, which runs
/// nothing of the repository's
pub fn identity(project: &Path) -> Vec<(String, String)> {
    ["user.name", "user.email"]
        .iter()
        .filter_map(|key| {
            let said = Command::new("/usr/bin/git").arg("-C").arg(project).args(["config", "--get", key]).stderr(Stdio::null()).output().ok()?;
            let value = String::from_utf8(said.stdout).ok()?.trim().to_string();
            (said.status.success() && !value.is_empty() && !value.chars().any(char::is_control)).then(|| (key.to_string(), value))
        })
        .collect()
}

/// The command lines, as a shell would need them, for `show`
pub fn command_line(boxed: &Boxed) -> String {
    let mut words = vec![PODMAN.to_string(), "create".into()];
    words.extend(boxed.options.iter().cloned());
    words.push(boxed.image.clone());
    words.extend(boxed.command.iter().cloned());
    words.iter().map(|word| crate::history::quote(word)).collect::<Vec<_>>().join(" ")
}

// --- podman -----------------------------------------------------------------------------------------------------------------

fn podman() -> Command {
    let mut podman = Command::new(PODMAN);
    podman.env(PODMAN_CONF.0, PODMAN_CONF.1).env_remove("CONTAINER_HOST").env_remove("CONTAINERS_CONF_OVERRIDE");
    podman
}

/// What podman printed, or what it said when it failed
fn asked(args: &[&str]) -> Result<String, String> {
    let said = podman().args(args).stdin(Stdio::null()).output().map_err(|error| format!("{PODMAN}: {error}"))?;
    if said.status.success() {
        Ok(String::from_utf8_lossy(&said.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&said.stderr).trim().to_string())
    }
}

fn image_there(image: &str) -> bool {
    podman().args(["image", "exists", image]).stdin(Stdio::null()).status().is_ok_and(|status| status.success())
}

/// The system's own image, built here from its recipe, and the ones built from an older recipe taken away
pub fn build_own() -> Result<String, String> {
    let image = image_of(&Place::default())?;
    let file = containerfile();
    let folder = file.parent().unwrap_or(Path::new("/"));
    let built = podman().args(["build", "--pull=missing", "--tag", &image, "--file"]).arg(&file).arg(folder).status().map_err(|error| format!("{PODMAN}: {error}"))?;
    if !built.success() {
        return Err("the container's image could not be built, so nothing starts".into());
    }
    for old in asked(&["images", "--filter", &format!("reference={OWN_IMAGE}"), "--format", "{{.Repository}}:{{.Tag}}"]).unwrap_or_default().lines() {
        if old != image && old.starts_with(OWN_IMAGE) {
            let _ = asked(&["rmi", old]);
        }
    }
    Ok(image)
}

/// An image of the person's choice, fetched
pub fn pull(image: &str) -> Result<(), String> {
    match podman().args(["pull", image]).status() {
        Ok(status) if status.success() => Ok(()),
        Ok(_) => Err(format!("{image} could not be fetched")),
        Err(error) => Err(format!("{PODMAN}: {error}")),
    }
}

/// The image there, or made there with the person's yes: never fetched without one
fn ready_image(boxed: &Boxed) -> Result<(), String> {
    if image_there(&boxed.image) {
        return Ok(());
    }
    let (what, command) = if boxed.own {
        (
            "The agent's container needs its image, which is not on this computer yet: Fedora with git, compilers, Python and Node. It is built here once, from registry.fedoraproject.org and Fedora's mirrors, about 250 MB to download.".to_string(),
            "ame agent sandbox image build".to_string(),
        )
    } else {
        (format!("The agent's container needs the image {}, which is not on this computer.", boxed.image), format!("podman pull {}", boxed.image))
    };
    if unsafe { libc::isatty(0) != 1 || libc::isatty(2) != 1 } {
        return Err(format!("{what} Get it first: {command}"));
    }
    eprint!("{what}\n{} [Y/n] ", if boxed.own { "Build it now?" } else { "Fetch it now?" });
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer).map_err(|error| error.to_string())?;
    if answer.trim().to_ascii_lowercase().starts_with('n') || answer.is_empty() {
        return Err(format!("Nothing starts without its image. Get it with: {command}"));
    }
    if boxed.own { build_own().map(|_| ()) } else { pull(&boxed.image) }
}

/// Makes the volume where it is not there, and the folders and files in it that something is mounted on, as the account: podman
/// makes a missing one itself, as another user, and the agent could then write nothing beside it (~/.config, for ~/.config/tool)
fn ready_volume(volume: &str, folder: &str, points: &[(PathBuf, bool)]) -> Result<(), String> {
    let failed = |why: String| format!("the container's volume {volume} could not be made ready ({why}), so nothing starts");
    // Asked for before it is made: it is there at every launch but the first, and each podman started is time before the agent
    let place = || asked(&["volume", "inspect", "--format", "{{.Mountpoint}}", volume]);
    let root = match place() {
        Ok(root) => root,
        Err(_) => {
            asked(&["volume", "create", "--ignore", "--label", "amethystora.agent=home", "--label", &format!("amethystora.agent.folder={folder}"), volume]).map_err(failed)?;
            place().map_err(failed)?
        }
    };
    for (point, is_dir) in points {
        make_point(Path::new(&root), point, *is_dir)?;
    }
    Ok(())
}

/// One place in the volume, made without ever following a link: what is in the volume is the agent's to write, and a link it
/// left there would have this program, which is outside, make a folder wherever it leads
fn make_point(root: &Path, point: &Path, is_dir: bool) -> Result<(), String> {
    let name = |path: &std::ffi::OsStr| std::ffi::CString::new(path.as_bytes()).map_err(|error| error.to_string());
    let last = || std::io::Error::last_os_error();
    let opened = unsafe { libc::open(name(root.as_os_str())?.as_ptr(), libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_PATH) };
    if opened < 0 {
        return Err(format!("{}: {}", root.display(), last()));
    }
    let mut at = unsafe { OwnedFd::from_raw_fd(opened) };
    let parts: Vec<_> = point.components().collect();
    let refused = |error: std::io::Error| {
        format!("{} in the container's home cannot be mounted on ({error}): an agent may have left a link or a file there. Look with ame agent sandbox shell, or start over with ame agent sandbox volume remove", point.display())
    };
    for (number, part) in parts.iter().enumerate() {
        let part = name(part.as_os_str())?;
        let folder = is_dir || number + 1 < parts.len();
        let made = unsafe {
            if folder {
                libc::mkdirat(at.as_raw_fd(), part.as_ptr(), 0o755)
            } else {
                match libc::openat(at.as_raw_fd(), part.as_ptr(), libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600) {
                    fd if fd >= 0 => libc::close(fd),
                    _ => -1,
                }
            }
        };
        if made < 0 && last().kind() != std::io::ErrorKind::AlreadyExists {
            return Err(refused(last()));
        }
        // O_PATH opens a link itself where O_NOFOLLOW is given, so what was opened is looked at too
        let next = unsafe { libc::openat(at.as_raw_fd(), part.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if next < 0 {
            return Err(refused(last()));
        }
        let next = unsafe { OwnedFd::from_raw_fd(next) };
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(next.as_raw_fd(), &mut stat) } < 0 {
            return Err(refused(last()));
        }
        let kind = stat.st_mode & libc::S_IFMT;
        if kind != if folder { libc::S_IFDIR } else { libc::S_IFREG } {
            return Err(refused(std::io::Error::from(if folder { std::io::ErrorKind::NotADirectory } else { std::io::ErrorKind::IsADirectory })));
        }
        at = next;
    }
    Ok(())
}

// --- SELinux ----------------------------------------------------------------------------------------------------------------

const SELINUX: &str = "/sys/fs/selinux";

fn context() -> String {
    format!("system_u:system_r:{TYPE}:s0")
}

/// One write to a file of selinuxfs and what it answers
fn ask_selinux(file: &str, question: &str) -> std::io::Result<String> {
    let mut file = std::fs::OpenOptions::new().read(true).write(true).open(Path::new(SELINUX).join(file))?;
    file.write_all(question.as_bytes())?;
    let mut answer = [0u8; 256];
    let length = file.read(&mut answer)?;
    Ok(String::from_utf8_lossy(&answer[..length]).trim_matches('\0').trim().to_string())
}

fn label_of(path: &Path) -> Option<String> {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut label = [0u8; 512];
    let length = unsafe { libc::lgetxattr(path.as_ptr(), c"security.selinux".as_ptr(), label.as_mut_ptr().cast(), label.len()) };
    (length > 0).then(|| String::from_utf8_lossy(&label[..length as usize]).trim_matches('\0').to_string())
}

/// Whether the policy lets the container's type read, or write, a folder or file of this label
fn allowed(label: &str, is_dir: bool, write: bool) -> std::io::Result<bool> {
    let class = if is_dir { "dir" } else { "file" };
    let number = |file: String| -> std::io::Result<u32> {
        std::fs::read_to_string(Path::new(SELINUX).join("class").join(class).join(file))?.trim().parse().map_err(std::io::Error::other)
    };
    let mut wanted = 0u32;
    for permission in ["read", "open"].iter().chain(if !write { &[][..] } else if is_dir { &["add_name", "remove_name"][..] } else { &["write"][..] }) {
        wanted |= 1 << (number(format!("perms/{permission}"))? - 1);
    }
    let answer = ask_selinux("access", &format!("{} {label} {} {wanted:x}", context(), number("index".into())?))?;
    let given = answer.split_whitespace().next().and_then(|word| u32::from_str_radix(word, 16).ok()).unwrap_or(0);
    Ok(given & wanted == wanted)
}

/// With SELinux on, its policy must know the container's type and let it reach each folder it is given. Asked before anything
/// starts: a container on a type the policy does not have fails with an error nobody can read, and a folder it is kept from
/// looks inside like one with the wrong permissions
fn check_labels(sources: &[(PathBuf, bool)]) -> Result<(), String> {
    if !Path::new(SELINUX).join("enforce").exists() || label_option().is_some() {
        return Ok(());
    }
    if ask_selinux("context", &context()).is_err() {
        return Err(format!(
            "this machine's SELinux policy does not have the container's rules ({TYPE}), so nothing starts. Local changes to the policy keep an update from adding them; an administrator adds them with: sudo semodule -i /usr/share/selinux/packages/amethystora-agent-box.cil"
        ));
    }
    for (path, write) in sources {
        let Some(label) = label_of(path) else { continue };
        if !allowed(&label, path.is_dir(), *write).unwrap_or(false) {
            return Err(format!(
                "SELinux keeps {} (labelled {label}) from an agent's container, so nothing starts: a container is given your own files, never your keys' folders or the system's",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Only in a build for tests, on a machine whose policy lacks the type: another label option in its place
fn label_option() -> Option<String> {
    if cfg!(debug_assertions) { std::env::var("AMETHYSTORA_TEST_AGENT_BOX_LABEL").ok() } else { None }
}

// --- The launch -------------------------------------------------------------------------------------------------------------

/// The pipe's end that the watcher waits on: closed by a signal, or by the kernel when this process is gone
static LIFE: AtomicI32 = AtomicI32::new(-1);

// Only what a signal handler may do. The person's Stop (SIGTERM) and a closed terminal (SIGHUP) have the watcher end the container
extern "C" fn let_go(_: libc::c_int) {
    let fd = LIFE.swap(-1, Ordering::SeqCst);
    if fd >= 0 {
        unsafe { libc::close(fd) };
    }
}

/// This program itself, for the two helpers it starts
fn myself() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|error| error.to_string())
}

/// `amethystora-agent-tools container-watch NAME SECRETS MARK`: waits for its launch to go, then ends and removes the container and
/// the secrets it was given, which a launch that was killed leaves. MARK is the launch's own mark (sandbox::begin), held here too:
/// a launcher that was killed counts as alive until its container is gone, so that no other launch takes away what that stands on
pub fn watch(args: &[String]) -> i32 {
    let [name, secrets, mark] = args else { return 64 };
    // For this process alone, not for the podman it starts
    if !mark.parse::<i32>().is_ok_and(|mark| mark > 2 && unsafe { libc::fcntl(mark, libc::F_SETFD, libc::FD_CLOEXEC) } == 0) {
        return 64;
    }
    let secrets = Path::new(secrets);
    if !name.starts_with(PREFIX) || secrets.extension().is_none_or(|kind| kind != "secrets") || secrets.parent() != Some(&runtime_folder()) {
        return 64;
    }
    let _ = std::io::stdin().read_to_end(&mut Vec::new());
    end(name, secrets);
    0
}

/// The container ended and removed with what was its own. When this returns, nothing of it runs
fn end(name: &str, secrets: &Path) {
    let _ = std::fs::remove_dir_all(secrets);
    let _ = std::fs::remove_file(secrets.with_extension("trust"));
    let _ = asked(&["rm", "--force", "--ignore", "--time", "10", name]);
    // The home of a command nobody has read, which has the container's name; there is none for the others
    let _ = asked(&["volume", "rm", name]);
}

/// The launch is over, however it went: the watcher ends the container, and this waits until it has. What run() cleans up after it
/// is what the container's mounts stood on, and a podman that went away, or a launch refused once it was set up, leaves it there
fn over(watcher: &mut Child, boxed: &Boxed, request: &Request) {
    let_go(0);
    if !watcher.wait().is_ok_and(|status| status.success()) {
        end(&boxed.name, &secrets_folder(request));
    }
}

/// The account's runtime folder's part for the launches' sockets and secrets, which is in memory and no sandbox sees
fn runtime_folder() -> PathBuf {
    crate::history::sessions_dir().with_file_name("agent-proxy")
}

fn secrets_folder(request: &Request) -> PathBuf {
    sandbox::proxy_socket(request).with_extension("secrets")
}

/// What the container is to trust: the machine's authorities and the launch's own
fn trust_file(request: &Request) -> PathBuf {
    sandbox::proxy_socket(request).with_extension("trust")
}

/// What holds this launch's network closer than its list. The Vault is asked for the tokens here, which stay in this process: the
/// container is given what stands for them
fn guarded(boxed: &mut Boxed, request: &Request) -> Result<std::sync::Arc<crate::guard::Keeper>, String> {
    let given = crate::guard::fetch_tokens(&request.allow)?;
    for one in &given {
        boxed.options.extend(["--env".to_string(), format!("{}={}", one.variable, one.stand.placeholder)]);
    }
    let authority = match crate::guard::needs(&request.allow) {
        None => None,
        Some(_) => {
            let failed = |why: String| format!("the container's sites could not be opened for it ({why}), so nothing starts");
            let authority = crate::opened::Authority::new().map_err(|error| failed(error.to_string()))?;
            let path = trust_file(request);
            // The first launch since the login makes the folder
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(runtime_folder()).map_err(|error| failed(error.to_string()))?;
            let _ = std::fs::remove_file(&path);
            let mut file = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o400).open(&path).map_err(|error| failed(error.to_string()))?;
            file.write_all(&crate::guard::trust(&authority)?).map_err(|error| failed(error.to_string()))?;
            Some(authority)
        }
    };
    let keeper = sandbox::keeper(request, true, given, authority);
    sandbox::start_proxy(request, &keeper)?;
    Ok(keeper)
}

/// Each secret a file of the launch's own folder in memory, named as its variable, which only this account reads
fn with_secrets(request: &Request, secrets: &[(String, String)]) -> Result<(), String> {
    let folder = secrets_folder(request);
    let failed = |error: std::io::Error| format!("the container's secrets could not be put where it reads them ({error}), so nothing starts");
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&folder).map_err(failed)?;
    for (name, value) in secrets {
        let mut file = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o400).open(folder.join(name)).map_err(failed)?;
        file.write_all(value.as_bytes()).map_err(failed)?;
    }
    Ok(())
}

/// `amethystora-agent-tools net-forward SOCKET`: started in the container's network from outside, it takes the container's
/// loopback port to the launch's proxy, says so, and ends when its launch does
pub fn net_forward(args: &[String]) -> i32 {
    let [socket] = args else { return 64 };
    // Out of the container's reach, so what it says of who asks is believed
    if let Err(error) = amethystora_net_proxy::shim::listen_named(socket, SHIM_PORT, crate::caller::of) {
        eprintln!("the container's way to its list of hosts could not be set up: {error}");
        return 2;
    }
    println!("ready");
    let _ = std::io::stdout().flush();
    let _ = std::io::stdin().read_to_end(&mut Vec::new());
    0
}

/// The ssh agent's socket as the container sees it: the launch's own, beside its proxy's
fn ssh_socket(request: &Request) -> PathBuf {
    sandbox::proxy_socket(request).with_extension("ssh")
}

/// Each connection to the launch's own socket taken to the person's ssh agent
fn relay_ssh(request: &Request, agent: String) -> Result<(), String> {
    let path = ssh_socket(request);
    let failed = |error: std::io::Error| format!("the way to your ssh agent could not be set up ({error}), so nothing starts");
    if let Some(folder) = path.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(folder).map_err(failed)?;
    }
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).map_err(failed)?;
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let agent = agent.clone();
            std::thread::spawn(move || {
                let Ok(upstream) = std::os::unix::net::UnixStream::connect(agent) else { return };
                let (Ok(mut from), Ok(mut to)) = (client.try_clone(), upstream.try_clone()) else { return };
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut &upstream, &mut &client);
                let _ = client.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    Ok(())
}

/// A port another program has already is left out, and said: a second terminal on the same project still starts
fn free_ports(boxed: &mut Boxed) {
    let mut kept = Vec::new();
    let mut options = std::mem::take(&mut boxed.options).into_iter();
    while let Some(option) = options.next() {
        if option != "--publish" {
            kept.push(option);
            continue;
        }
        let Some(port) = options.next() else { break };
        let address = port.rsplit_once(':').map(|(address, _)| address.to_string()).unwrap_or_default();
        if std::net::TcpListener::bind(&address).is_ok() {
            kept.extend([option, port]);
        } else {
            eprintln!("{address} is in use on this computer already, so it does not lead to this container.");
        }
    }
    boxed.options = kept;
}

/// Runs the container and waits for it. Its exit is the command's.
pub fn run(mut boxed: Boxed, request: &Request) -> Result<i32, String> {
    if !Path::new(PODMAN).exists() {
        return Err("podman is not there, so the agent cannot be given a container".into());
    }
    check_labels(&boxed.sources)?;
    if let Some(label) = label_option() {
        let own = format!("label=type:{TYPE}");
        boxed.options.iter_mut().filter(|option| **option == own || *option == "label=level:s0").for_each(|option| *option = format!("label={label}"));
    }
    ready_image(&boxed)?;
    if let Some(volume) = &boxed.volume {
        ready_volume(volume, &boxed.folder, &boxed.points)?;
    }
    let clean = || {
        sandbox::take_back(&request.run);
        sandbox::remove_run(&request.run);
        let _ = std::fs::remove_file(sandbox::proxy_socket(request));
        let _ = std::fs::remove_file(ssh_socket(request));
        let _ = std::fs::remove_file(trust_file(request));
        let _ = std::fs::remove_dir_all(secrets_folder(request));
    };
    let ended = sandbox::prepare(&boxed.recipe, &request.run).and_then(|_| {
        for (_, copy) in &boxed.recipe.copies {
            container_profile::trim(copy, &boxed.project);
        }
        held(&mut boxed, request)
    });
    clean();
    ended
}

/// The launch once its folders are there: whatever ends it, run() then cleans up after it
fn held(boxed: &mut Boxed, request: &Request) -> Result<i32, String> {
    if let Some(agent) = boxed.ssh_agent.clone() {
        relay_ssh(request, agent)?;
    }
    free_ports(boxed);

    // The watcher first, then the container: from here on, this process gone is the container gone
    let mark = sandbox::mark_fd(&request.run).ok_or("this launch has no mark, so it cannot be told from another and nothing starts")?;
    let mut watcher = Command::new(myself()?);
    watcher.args(["container-watch", &boxed.name]).arg(secrets_folder(request)).arg(mark.to_string()).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    // Out of the terminal's reach, whose closing would end it before its work
    unsafe {
        watcher.pre_exec(move || if libc::setsid() < 0 || libc::fcntl(mark, libc::F_SETFD, 0) < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
    }
    let mut watcher = watcher.spawn().map_err(|error| format!("the container's watcher did not start ({error}), so nothing starts"))?;
    LIFE.store(watcher.stdin.take().map(|end| OwnedFd::from(end).into_raw_fd()).unwrap_or(-1), Ordering::SeqCst);
    for signal in [libc::SIGTERM, libc::SIGHUP] {
        unsafe { libc::signal(signal, let_go as extern "C" fn(libc::c_int) as libc::sighandler_t) };
    }
    // The Vault asks now, once nothing else is left that can stop the launch, and after the watcher is there to take them away
    if boxed.secret {
        let mut secrets = std::mem::take(&mut boxed.keys);
        secrets.extend(crate::secrets::fetch(&request.allow).inspect_err(|_| over(&mut watcher, boxed, request))?);
        with_secrets(request, &secrets).inspect_err(|_| over(&mut watcher, boxed, request))?;
    }
    let keeper = match &request.hosts {
        Some(_) => Some(guarded(boxed, request).inspect_err(|_| over(&mut watcher, boxed, request))?),
        None => None,
    };
    // Stopped while the Vault asked: the watcher is gone, and nothing would end what started now
    if LIFE.load(Ordering::SeqCst) < 0 {
        over(&mut watcher, boxed, request);
        return Err("stopped before the container started".into());
    }
    let session = sandbox::session_of(request);
    let watched: Vec<PathBuf> = boxed.recipe.watched.iter().filter(|path| std::fs::symlink_metadata(path).is_err()).cloned().collect();
    let git_before = crate::gitguard::snapshot(request);
    let ended = started(boxed, request);
    over(&mut watcher, boxed, request);
    if let Some(path) = session {
        let _ = std::fs::remove_file(path);
    }
    sandbox::warn(&watched, git_before, request);
    for line in keeper.map(|keeper| keeper.end()).unwrap_or_default() {
        eprintln!("{line}");
    }
    ended
}

fn started(boxed: &Boxed, request: &Request) -> Result<i32, String> {
    let mut create = podman();
    create.arg("create").arg("--interactive").args(&boxed.options);
    if unsafe { libc::isatty(0) == 1 && libc::isatty(1) == 1 } {
        create.arg("--tty");
    }
    create.arg(&boxed.image).args(&boxed.command).envs(boxed.env.iter().map(|(name, value)| (name, value)));
    let made = create.stdin(Stdio::null()).stdout(Stdio::null()).status().map_err(|error| format!("{PODMAN}: {error}"))?;
    if !made.success() {
        return Err("the container could not be made, so nothing starts".into());
    }
    // Its mounts and its network first, with none of its processes yet
    let fenced = request.place.as_ref().is_some_and(|place| place.fenced);
    if !podman().args(["init", &boxed.name]).stdin(Stdio::null()).stdout(Stdio::null()).status().is_ok_and(|status| status.success()) {
        return Err("the container could not be set up, so nothing starts".into());
    }
    let pid = first_process(&boxed.name).map_err(|why| format!("the container could not be set up ({why}), so nothing starts"))?;
    look_again(boxed, &pid)?;
    if fenced {
        fence(&pid)?;
    }
    // The way out of a network held to a list, there before anything in the container runs
    let mut forwarder = if request.hosts.is_some() { Some(forward(&pid, &sandbox::proxy_socket(request))?) } else { None };
    // --detach-keys= : Ctrl+P is an agent's key, and leaving a container running is not offered
    let spawned = podman().args(["start", "--attach", "--interactive", "--detach-keys=", &boxed.name]).spawn();
    // Ctrl+C is the agent's to answer. Ignored only once podman is started, which would otherwise inherit the ignoring
    for signal in [libc::SIGINT, libc::SIGQUIT] {
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
    let status = spawned.and_then(|mut process| process.wait()).map_err(|error| format!("{PODMAN}: {error}"));
    if let Some(forwarder) = &mut forwarder {
        drop(forwarder.stdin.take());
        let _ = forwarder.wait();
    }
    let code = status?.code().unwrap_or(1);
    if let (137, Some(memory)) = (code, boxed.limits.memory) {
        eprintln!(
            "It was ended from outside, most likely for using more than the {} of memory its container may: ame agent sandbox limit {} memory=SIZE gives it more.",
            Limits::memory_word(memory),
            crate::history::quote(&boxed.folder)
        );
    }
    if boxed.mounted_program && [126, 127].contains(&code) {
        eprintln!(
            "{} is this computer's program, and the image {} may not be able to run it: it needs a system with glibc (Fedora, Debian, Ubuntu; not Alpine), and Node where the agent is written for it.",
            boxed.command.get(if boxed.secret { 4 } else { 0 }).map(String::as_str).unwrap_or("?"),
            boxed.image
        );
    }
    Ok(code)
}

/// The container's first process, by the number this machine knows it by: there once it is set up, before anything in it runs
fn first_process(name: &str) -> Result<String, String> {
    let pid = asked(&["inspect", "--type", "container", "--format", "{{.State.Pid}}", name])?;
    if pid.parse::<u32>().unwrap_or(0) == 0 { Err("it has no process".into()) } else { Ok(pid) }
}

/// The mounts of a process, by where each is: the last at a place is the one that counts, and whether it is read-only. A blank or a
/// backslash in a path is written as its octal number
fn mounts_at(mountinfo: &[u8]) -> BTreeMap<PathBuf, bool> {
    let plain = |word: &[u8]| {
        let mut out = Vec::with_capacity(word.len());
        let mut at = 0;
        while at < word.len() {
            let octal = (word[at] == b'\\').then(|| word.get(at + 1..at + 4)).flatten().and_then(|digits| u8::from_str_radix(std::str::from_utf8(digits).ok()?, 8).ok());
            out.push(octal.unwrap_or(word[at]));
            at += if octal.is_some() { 4 } else { 1 };
        }
        PathBuf::from(std::ffi::OsString::from_vec(out))
    };
    mountinfo
        .split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let words: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
            Some((plain(words.get(4)?), words.get(5)?.split(|byte| *byte == b',').any(|option| option == b"ro")))
        })
        .collect()
}

/// The folder or file a path leads to with no link anywhere on the way: its device and number
fn without_links(path: &Path) -> std::io::Result<(u64, u64)> {
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    let fd = unsafe { libc::syscall(libc::SYS_openat2, libc::AT_FDCWD, name.as_ptr(), &how, std::mem::size_of::<libc::open_how>()) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let meta = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd as i32) }).metadata()?;
    Ok((meta.dev(), meta.ino()))
}

/// The first place that is not what it should be, if any: each is a mount of its own, read-only where it was made so, and one of
/// this computer's is what its path leads to now with no link on the way
fn wrong_place<'a>(expected: &'a [Expected], mounts: &BTreeMap<PathBuf, bool>, inside: &dyn Fn(&Path) -> Option<(u64, u64)>) -> Option<&'a Path> {
    let right = |wanted: &Expected| {
        mounts.get(&wanted.place).is_some_and(|read_only| *read_only || !wanted.read_only)
            && wanted.source.as_ref().is_none_or(|source| without_links(source).is_ok_and(|real| inside(&wanted.place) == Some(real)))
    };
    expected.iter().find(|wanted| !right(wanted)).map(|wanted| wanted.place.as_path())
}

/// `amethystora-agent-tools container-check PID`, run in podman's user namespace, which may look into the container: the places it
/// should have come on its input, and the first that is wrong is its answer
pub fn check(args: &[String]) -> i32 {
    let [pid] = args else { return 64 };
    let mut text = String::new();
    let read = std::io::stdin().read_to_string(&mut text).ok().and_then(|_| serde_json::from_str::<Vec<(PathBuf, Option<PathBuf>, bool)>>(&text).ok());
    let (Some(rows), Ok(pid)) = (read, pid.parse::<u32>()) else { return 64 };
    let expected: Vec<Expected> = rows.into_iter().map(|(place, source, read_only)| Expected { place, source, read_only }).collect();
    let Ok(mountinfo) = std::fs::read(format!("/proc/{pid}/mountinfo")) else { return 2 };
    let root = PathBuf::from(format!("/proc/{pid}/root"));
    // Its own root is a link of /proc's, so the place is opened below it, itself with no link
    let inside = |place: &Path| {
        let meta = std::fs::symlink_metadata(root.join(place.strip_prefix("/").ok()?)).ok()?;
        Some((meta.dev(), meta.ino()))
    };
    match wrong_place(&expected, &mounts_at(&mountinfo), &inside) {
        None => 0,
        Some(place) => {
            println!("{}", place.display());
            1
        }
    }
}

/// The container's mounts looked at from outside, before anything in it runs
fn look_again(boxed: &Boxed, pid: &str) -> Result<(), String> {
    let failed = |why: String| format!("the folders in the container could not be looked at ({why}), so nothing starts");
    let rows: Vec<Value> = boxed.places.iter().map(|wanted| json!([wanted.place, wanted.source, wanted.read_only])).collect();
    let mut process = podman()
        .arg("unshare")
        .arg(myself()?)
        .args(["container-check", pid])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| failed(error.to_string()))?;
    if let Some(mut input) = process.stdin.take() {
        let _ = input.write_all(Value::Array(rows).to_string().as_bytes());
    }
    let said = process.wait_with_output().map_err(|error| failed(error.to_string()))?;
    match said.status.code() {
        Some(0) => Ok(()),
        Some(1) => Err(format!(
            "{} is not what it was when it was looked at, so nothing starts: something changed it while the container was made, such as another agent at work in the same project. Look at it, then start again",
            String::from_utf8_lossy(&said.stdout).trim()
        )),
        _ => Err(failed("its processes cannot be seen".into())),
    }
}

/// What a container on the internet alone never reaches: the private networks, a VPN's and a provider's shared ones, what is on
/// this cable or Wi-Fi, and everything sent to more than one
const NEAR: &[&str] = &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"];

/// The networks this machine has a way of its own to, as /proc/net/route lists them: a home or office network with public
/// addresses, a VPN's. The way to everything else is not one, nor are the two halves of it that some VPNs use
fn routed(routes: &str) -> Vec<String> {
    let number = |word: &str| u32::from_str_radix(word, 16).ok().map(u32::from_be);
    let mut found: Vec<String> = routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let (to, mask) = (number(words.get(1)?)?, number(words.get(7)?)?);
            (mask.count_ones() >= 8).then(|| format!("{}/{}", std::net::Ipv4Addr::from(to), mask.count_ones()))
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

/// The firewall's rules: names are asked of podman's own address alone, which takes them to this machine's resolver
fn fence_rules(routed: &[String]) -> String {
    let near: Vec<&str> = NEAR.iter().copied().chain(routed.iter().map(String::as_str)).collect();
    format!(
        "table inet amethystora {{\n set near {{\n  type ipv4_addr; flags interval; auto-merge;\n  elements = {{ {} }}\n }}\n chain out {{\n  type filter hook output priority 0; policy accept;\n  \
         oifname \"lo\" accept\n  ip daddr 169.254.1.1 meta l4proto {{ tcp, udp }} th dport 53 accept\n  ip daddr @near reject\n  meta nfproto ipv6 reject\n }}\n}}\n",
        near.join(", ")
    )
}

/// The internet without what is near: a firewall in the container's own network, put there from outside by podman's own user
/// namespace, which owns that network. Nothing in the container has a capability over it. The local network's addresses are the
/// ones of the start: another Wi-Fi joined since is held by the private ones, which nearly every one uses
fn fence(pid: &str) -> Result<(), String> {
    let failed = |why: String| format!("the container could not be kept from your local network ({why}), so nothing starts");
    let rules = fence_rules(&routed(&std::fs::read_to_string("/proc/net/route").map_err(|error| failed(error.to_string()))?));
    let mut nft = podman()
        .args(["unshare", "/usr/bin/nsenter", "--target", pid, "--net", "--", NFT, "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| failed(error.to_string()))?;
    if let Some(mut input) = nft.stdin.take() {
        let _ = input.write_all(rules.as_bytes());
    }
    let said = nft.wait_with_output().map_err(|error| failed(error.to_string()))?;
    if said.status.success() { Ok(()) } else { Err(failed(String::from_utf8_lossy(&said.stderr).lines().next().unwrap_or("nft").to_string())) }
}

/// The forwarder, in the container's own network: util-linux's nsenter puts this program there, since a process joins a user
/// namespace only before it has threads
fn forward(pid: &str, socket: &Path) -> Result<std::process::Child, String> {
    let failed = |why: String| format!("the container's network could not be held to its list ({why}), so nothing starts");
    let mut process = Command::new("/usr/bin/nsenter")
        .args(["--target", pid, "--user", "--net", "--preserve-credentials", "--"])
        .arg(myself()?)
        .arg("net-forward")
        .arg(socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| failed(error.to_string()))?;
    let mut line = String::new();
    if let Some(said) = process.stdout.take() {
        let _ = std::io::BufReader::new(said).read_line(&mut line);
    }
    if line.trim() == "ready" {
        return Ok(process);
    }
    let _ = process.kill();
    let _ = process.wait();
    Err(failed("its forwarder did not start".into()))
}

// --- Volumes ----------------------------------------------------------------------------------------------------------------

/// The volumes of this account's containers, each with the folder it was made for
pub fn volumes() -> Result<Vec<Value>, String> {
    let said = asked(&["volume", "ls", "--filter", "label=amethystora.agent=home", "--format", "json"])?;
    let rows: Vec<Value> = if said.is_empty() { Vec::new() } else { serde_json::from_str(&said).map_err(|error| error.to_string())? };
    Ok(rows
        .iter()
        .filter_map(|row| {
            let name = row["Name"].as_str()?.strip_prefix(PREFIX)?;
            Some(json!({"name": name, "folder": row["Labels"]["amethystora.agent.folder"], "path": row["Mountpoint"], "created": row["CreatedAt"]}))
        })
        .collect())
}

/// A volume and everything in it, gone: refused by podman while a container uses it
pub fn remove_volume(name: &str) -> Result<String, String> {
    if !volume_name(name) {
        return Err(format!("{name} is not a container's volume: ame agent sandbox volume list names them"));
    }
    asked(&["volume", "rm", &format!("{PREFIX}{name}")])?;
    Ok(format!("The volume {name} is gone. The next container that uses it starts with an empty home"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents;
    use crate::sandbox::Mode;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("amethystora-container-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

    fn table() -> Table {
        let mut text: String = agents::AGENTS.iter().filter(|agent| **agent != "claude").map(|agent| format!("way {agent} mount\ndir {agent} .{agent}\n")).collect();
        text.push_str("way claude var CLAUDE_CONFIG_DIR .claude\ndir claude .claude\nenv claude ANTHROPIC_API_KEY\nproject claude .claude\nproject claude .mcp.json\n");
        text.push_str("tool - .local/bin\ntool - .local/share/claude\nhidden - .ssh\nhidden - .config/gh\nhidden - .npmrc\n");
        Table::parse(&text).unwrap()
    }

    /// A home with a project in it that is a repository
    fn home(name: &str) -> PathBuf {
        let home = temp(name);
        for dir in ["code/site/.git/hooks", "code/site/.git/objects", "code/site/.git/refs", ".ssh", ".config/gh", ".config/tool"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::write(home.join("code/site/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(home.join("code/site/.git/config"), "[core]\n").unwrap();
        home
    }

    fn request(home: &Path, allow: Vec<Permission>) -> Request {
        let top = home.join("code/site");
        Request {
            agent: "claude".into(),
            profile: DEFAULT.into(),
            mode: Mode::Container,
            project: Some(Project { top: top.clone(), git: Some(top.join(".git")), common: Some(top.join(".git")) }),
            allow,
            home: home.to_path_buf(),
            uid: 1000,
            run: home.join(".cache/run/77-abc"),
            dir: top,
            hosts: None,
            offline: false,
            place: Some(Place { image: Some("docker.io/library/debian:13".into()), volume: Some("site-1".into()), folder: "/x".into(), ..Place::default() }),
        }
    }

    fn none(_: &str) -> Option<String> {
        None
    }

    fn made(home: &Path, request: &Request) -> Boxed {
        let _ = home;
        boxed(&table(), request, &["claude".into(), "--help".into()], Vec::new(), &none).unwrap()
    }

    /// The kind of mount a place has: rw, ro, hidden, or nothing
    fn mount(boxed: &Boxed, place: &Path) -> &'static str {
        let wanted = format!("dst={}", place.display());
        let found = boxed.options.windows(2).filter(|pair| pair[0] == "--mount").map(|pair| &pair[1]).find(|word| word.split(',').any(|field| field == wanted));
        match found {
            None => "none",
            Some(word) if word.contains("type=tmpfs") || word.contains("src=/dev/null") => "hidden",
            Some(word) if word.contains("ro=true") => "ro",
            Some(_) => "rw",
        }
    }

    fn has(boxed: &Boxed, option: &str, value: &str) -> bool {
        boxed.options.windows(2).any(|pair| pair[0] == option && pair[1] == value)
    }

    #[test]
    fn a_machine_without_a_time_zone_starts_a_container_all_the_same() {
        assert_eq!(time_zone(Path::new("/etc/passwd")), ["--tz=local"]);
        assert!(time_zone(Path::new("/nonexistent/localtime")).is_empty());
    }

    #[test]
    fn it_starts_from_nothing_and_has_the_project_its_volume_and_what_was_allowed() {
        let home = home("nothing");
        std::fs::create_dir_all(home.join("data")).unwrap();
        let box_ = made(&home, &request(&home, vec![Permission::Write(home.join("data")), Permission::Show(home.join(".config/tool"))]));
        let site = home.join("code/site");
        assert_eq!(mount(&box_, &site), "rw");
        assert_eq!(mount(&box_, &home.join("data")), "rw");
        assert_eq!(mount(&box_, &home.join(".config/tool")), "ro");
        assert!(has(&box_, "--volume", &format!("amethystora-agent-site-1:{}:rw,nocopy", home.display())));
        // Nothing else of the machine: every mount is one of these, or lies in the project
        for pair in box_.options.windows(2).filter(|pair| pair[0] == "--mount") {
            let place = pair[1].split(',').find_map(|field| field.strip_prefix("dst=")).unwrap();
            assert!(Path::new(place).starts_with(&site) || [home.join("data"), home.join(".config/tool")].contains(&PathBuf::from(place)), "{place}");
        }
        // The home's own folders are never bound: not the home, not a folder above the project
        assert_eq!(mount(&box_, &home), "none");
        assert_eq!(mount(&box_, &home.join("code")), "none");
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn what_git_and_the_agents_run_later_is_read_only() {
        let home = home("held");
        std::fs::write(home.join("code/site/.mcp.json"), "{}").unwrap();
        let box_ = made(&home, &request(&home, Vec::new()));
        let site = home.join("code/site");
        for path in [".git/hooks", ".git/config", ".claude", ".mcp.json"] {
            assert_eq!(mount(&box_, &site.join(path)), "ro", "{path}");
        }
        assert_eq!(mount(&box_, &site.join(".git")), "rw");
        // .claude is not there: made for the launch, taken away after it
        assert!(box_.recipe.make.iter().any(|make| matches!(make, sandbox::Make::Placeholder(path) if *path == site.join(".claude"))));
        // A link left where one of them is mounted stops the launch
        std::fs::remove_file(site.join(".mcp.json")).unwrap();
        std::os::unix::fs::symlink("../../.ssh", site.join(".mcp.json")).unwrap();
        assert!(boxed(&table(), &request(&home, Vec::new()), &["claude".into()], Vec::new(), &none).is_err());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_secret_is_never_written_and_is_hidden_inside_a_folder_that_was_allowed() {
        let home = home("secrets");
        std::fs::write(home.join(".npmrc"), "token").unwrap();
        for path in [".ssh", ".config/gh"] {
            assert!(boxed(&table(), &request(&home, vec![Permission::Write(home.join(path))]), &["claude".into()], Vec::new(), &none).is_err(), "{path}");
        }
        let box_ = made(&home, &request(&home, vec![Permission::Write(home.join(".config"))]));
        assert_eq!(mount(&box_, &home.join(".config")), "rw");
        assert_eq!(mount(&box_, &home.join(".config/gh")), "hidden");
        // Shown by name, it is shown: read-only, whatever else is allowed around it
        let box_ = made(&home, &request(&home, vec![Permission::Write(home.join(".config")), Permission::Show(home.join(".config/gh"))]));
        assert_eq!(mount(&box_, &home.join(".config/gh")), "ro");
        assert_eq!(mount(&made(&home, &request(&home, Vec::new())), &home.join(".ssh")), "none");
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn what_the_developer_tools_recorded_is_hidden_even_before_it_is_there() {
        let home = home("recorded");
        let recorded = [home.join("Captures"), home.join(".local/state/amethystora/watch-run")];
        let made = |allow| boxed_with(&table(), &request(&home, allow), &["claude".into()], Vec::new(), &none, &recorded);
        std::fs::create_dir_all(home.join(".local/state")).unwrap();
        let box_ = made(vec![Permission::Write(home.join(".local/state"))]).unwrap();
        assert_eq!(mount(&box_, &recorded[1]), "hidden");
        assert!(box_.recipe.make.iter().any(|make| matches!(make, Make::Dir(path) if *path == recorded[1])), "made first, so that there is a place to hide");
        // Not in what was allowed, it is not in the container, and nothing is made
        assert_eq!(mount(&box_, &recorded[0]), "none");
        assert!(!box_.recipe.make.iter().any(|make| matches!(make, Make::Dir(path) if *path == recorded[0])));
        std::fs::create_dir_all(&recorded[0]).unwrap();
        assert!(made(vec![Permission::Write(recorded[0].clone())]).is_err(), "never writable");
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn it_can_gain_nothing_and_leaves_nothing_in_the_journal() {
        let home = home("gain");
        let box_ = made(&home, &request(&home, Vec::new()));
        for option in ["--cap-drop=all", "--rm", "--pull=never", "--log-driver=none", "--userns=keep-id", "--systemd=false", "--entrypoint=", "--no-healthcheck", "--image-volume=ignore"] {
            assert!(box_.options.iter().any(|word| word == option), "{option}");
        }
        assert!(has(&box_, "--security-opt", "no-new-privileges") && has(&box_, "--security-opt", "label=type:amethystora_agent_box_t") && has(&box_, "--security-opt", "label=level:s0"));
        for word in &box_.options {
            assert!(!word.contains("privileged") || word == "no-new-privileges", "{word}");
            assert!(!word.contains("label=disable") && !word.starts_with("--cap-add") && !word.contains("relabel"), "{word}");
        }
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn the_network_is_podmans_a_list_or_none() {
        let home = home("network");
        let mut asked = request(&home, vec![Permission::Port(5173)]);
        let box_ = made(&home, &asked);
        assert!(box_.options.contains(&"--network=pasta:--host-lo-to-ns-lo".to_string()) && has(&box_, "--publish", "127.0.0.1:5173:5173"));
        asked.hosts = Some(vec!["example.org".into()]);
        let box_ = made(&home, &asked);
        assert!(box_.options.contains(&"--network=none".to_string()) && box_.options.contains(&"--http-proxy=false".to_string()));
        assert!(has(&box_, "--env", "HTTPS_PROXY=http://127.0.0.1:3128") && !box_.options.contains(&"--publish".to_string()));
        asked.hosts = None;
        asked.offline = true;
        let box_ = made(&home, &asked);
        assert!(box_.options.contains(&"--network=none".to_string()) && !box_.options.iter().any(|word| word.contains("PROXY")));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn nothing_of_the_persons_environment_goes_in_but_their_terminal_and_the_agents_key() {
        let home = home("environment");
        let theirs = |name: &str| match name {
            "TERM" => Some("xterm-kitty".to_string()),
            "ANTHROPIC_API_KEY" => Some("sk-secret".into()),
            "GH_TOKEN" | "DATABASE_URL" | "SSH_AUTH_SOCK" => Some("hidden-value".into()),
            _ => None,
        };
        let mut asked = request(&home, Vec::new());
        let box_ = boxed(&table(), &asked, &["claude".into()], vec![("user.name".into(), "A Name".into())], &theirs).unwrap();
        // The key as a file in memory that the first command reads: podman, which writes the variables it is given to disk, is never
        // handed it. No other secret at all; a terminal the image does not know is a plain one
        assert!(!command_line(&box_).contains("sk-secret") && !command_line(&box_).contains("hidden-value") && box_.env.is_empty());
        assert_eq!(box_.keys, vec![("ANTHROPIC_API_KEY".to_string(), "sk-secret".to_string())]);
        assert!(!box_.options.iter().any(|word| word.contains("ANTHROPIC_API_KEY")));
        assert!(mount(&box_, Path::new(SECRETS_INSIDE)) == "ro" && box_.command[..2] == ["/bin/sh", "-c"] && box_.command[4..] == ["claude"]);
        assert!(has(&box_, "--env", "TERM=xterm-256color") && has(&box_, "--env", "GIT_CONFIG_VALUE_0=A Name") && has(&box_, "--env", "GIT_CONFIG_COUNT=1"));
        // Another profile is another account: its own volume, and the shell's key stays out
        asked.profile = "work".into();
        let box_ = boxed(&table(), &asked, &["claude".into()], Vec::new(), &theirs).unwrap();
        assert!(!box_.secret && box_.keys.is_empty() && box_.command == ["claude"] && mount(&box_, Path::new(SECRETS_INSIDE)) == "none");
        // One the person allows from the Vault is known by its variable alone until the launch, and wins over the shell's
        asked.profile = DEFAULT.into();
        asked.allow = vec![Permission::parse("secret=ANTHROPIC_API_KEY=my key", &home).unwrap()]; // an item's name, gitleaks:allow
        let box_ = boxed(&table(), &asked, &["claude".into()], Vec::new(), &theirs).unwrap();
        assert!(box_.secret && box_.keys.is_empty() && !command_line(&box_).contains("my key") && !command_line(&box_).contains("sk-secret"));
        asked.allow = Vec::new();
        asked.profile = "work".into();
        let box_ = boxed(&table(), &asked, &["claude".into()], Vec::new(), &theirs).unwrap();
        assert_eq!(box_.volume.as_deref(), Some("amethystora-agent-site-1.work"));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn the_agents_program_is_this_machines_read_only() {
        let home = home("program");
        std::fs::create_dir_all(home.join(".local/share/claude/versions")).unwrap();
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::fs::write(home.join(".local/share/claude/versions/2"), "").unwrap();
        std::fs::write(home.join(".local/bin/agy"), "").unwrap();
        std::os::unix::fs::symlink(home.join(".local/share/claude/versions/2"), home.join(".local/bin/claude")).unwrap();
        let path = home.join(".local/bin").to_string_lossy().into_owned();
        let lookup = move |name: &str| (name == "PATH").then(|| path.clone());
        let mut asked = request(&home, Vec::new());
        let box_ = boxed(&table(), &asked, &["claude".into(), "-p".into()], Vec::new(), &lookup).unwrap();
        assert_eq!(mount(&box_, &home.join(".local/share/claude")), "ro");
        assert_eq!(box_.command, vec![home.join(".local/share/claude/versions/2").to_string_lossy().into_owned(), "-p".to_string()]);
        // A program that lies in ~/.local/bin itself is given alone, never with the person's own scripts
        asked.agent = "agy".into();
        let box_ = boxed(&table(), &asked, &["agy".into()], Vec::new(), &lookup).unwrap();
        assert_eq!((mount(&box_, &home.join(".local/bin/agy")), mount(&box_, &home.join(".local/bin"))), ("ro", "none"));
        // One this machine does not have is the image's
        let box_ = boxed(&table(), &asked, &["codex".into()], Vec::new(), &lookup).unwrap();
        assert!(box_.command == ["codex"] && !box_.mounted_program);
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_path_with_a_comma_or_a_quote_is_one_field() {
        assert_eq!(fields(&["type=bind", "src=/a,b", "dst=/c\"d"]), "type=bind,\"src=/a,b\",\"dst=/c\"\"d\"");
        assert!(text(Path::new("/a\nb")).is_err() && text(Path::new("/a b:c")).is_ok());
    }

    #[test]
    fn a_folder_has_a_volume_of_its_own_and_a_rule_can_name_no_other_programs() {
        assert_ne!(folder_volume("/home/a/work/api"), folder_volume("/home/a/play/api"));
        assert!(folder_volume("/home/a/work/api").starts_with("api-"));
        for folder in ["/home/a/-Ünï code!", "/home/a/...", "/"] {
            assert!(volume_name(&folder_volume(folder)), "{folder}");
        }
        for name in ["", "-x", "a/b", "A", "a b", "../x"] {
            assert!(!volume_name(name), "{name}");
        }
        for image in ["docker.io/library/node:22", "fedora", "localhost/mine@sha256:ab"] {
            assert!(image_name(image), "{image}");
        }
        for image in ["", "--privileged", "a b", "x;y", "/x"] {
            assert!(!image_name(image), "{image}");
        }
    }

    #[test]
    fn a_rule_picks_the_image_and_the_volume_and_a_wrong_one_stops_the_launch() {
        let map = |rule: Value| Map { folders: BTreeMap::from([("/home/a/code".to_string(), rule)]), ..Default::default() };
        let find = |rule: Value| place_of(&map(rule), Path::new("/home/a/code/site"), Path::new("/home/a/code/site"));
        let own = find(json!({"mode": "container"})).unwrap();
        assert_eq!((own.image, own.volume.as_deref()), (None, Some(folder_volume("/home/a/code").as_str())));
        let shared = find(json!({"mode": "container", "image": "docker.io/library/node:22", "volume": "shared"})).unwrap();
        assert_eq!((shared.image.as_deref(), shared.volume.as_deref()), (Some("docker.io/library/node:22"), Some("shared")));
        assert!(find(json!({"image": "--privileged"})).is_err() && find(json!({"volume": "../../x"})).is_err() && find(json!({"image": 5})).is_err());
        // A profile and its memory, each only as the rule says it
        let given = find(json!({"mode": "container", "profile": "work", "memory": "shared"})).unwrap();
        assert!(given.profile.as_deref() == Some("work") && given.shared_memory && !own.shared_memory && own.profile.is_none());
        assert!(find(json!({"profile": "../../x"})).is_err() && find(json!({"limits": {"memory": "1"}})).is_err());
        // With no rule, the project's own
        let alone = place_of(&Map::default(), Path::new("/home/a/x/src"), Path::new("/home/a/x")).unwrap();
        assert_eq!(alone.volume, Some(folder_volume("/home/a/x")));
    }

    #[test]
    fn the_internet_alone_is_every_network_near_refused() {
        let home = home("fence");
        let mut asked = request(&home, vec![Permission::Port(5173)]);
        asked.place.as_mut().unwrap().fenced = true;
        assert!(made(&home, &asked).options.contains(&"--network=pasta:--ipv4-only,--host-lo-to-ns-lo".to_string()));
        std::fs::remove_dir_all(&home).unwrap();
        // As /proc/net/route writes them on a little-endian machine: the way to everything, an office with public addresses, a VPN's half
        let routes = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
            wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            wlan0\t007100CB\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
            tun0\t00000080\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n";
        assert_eq!(routed(routes), ["203.0.113.0/24"]);
        let rules = fence_rules(&routed(routes));
        assert!(rules.contains("192.168.0.0/16, ") && rules.contains(", 203.0.113.0/24 }") && rules.contains("ip daddr @near reject") && rules.contains("meta nfproto ipv6 reject"));
        // Names are asked of podman's own address, before what is near is refused
        assert!(rules.find("169.254.1.1 meta").unwrap() < rules.find("@near reject").unwrap());
    }

    #[test]
    fn a_place_swapped_between_the_look_and_the_mount_stops_the_launch() {
        let home = home("between");
        let (hooks, other) = (home.join("code/site/.git/hooks"), home.join("code/site/.git/refs"));
        let box_ = made(&home, &request(&home, Vec::new()));
        let wanted: Vec<Expected> = box_.places.iter().filter(|wanted| wanted.place == hooks || wanted.place == home.join("code/site")).cloned().collect();
        assert!(wanted.len() == 2 && wanted.iter().any(|wanted| wanted.read_only && wanted.source.as_ref() == Some(&hooks)));
        let mountinfo = |options: &str| format!("1 0 0:1 / {} rw,nosuid - btrfs x rw\n2 1 0:1 /h {} {options},nosuid - btrfs x rw\n", home.join("code/site").display(), hooks.display());
        let mounts = |text: &str| mounts_at(text.as_bytes());
        let real = |place: &Path| without_links(place).ok();
        assert_eq!(wrong_place(&wanted, &mounts(&mountinfo("ro")), &real), None);
        // Writable, or not a mount at all, or another folder's
        assert_eq!(wrong_place(&wanted, &mounts(&mountinfo("rw")), &real), Some(hooks.as_path()));
        assert_eq!(wrong_place(&wanted, &mounts(mountinfo("ro").lines().next().unwrap()), &real), Some(hooks.as_path()));
        assert_eq!(wrong_place(&wanted, &mounts(&mountinfo("ro")), &|place| real(if place == hooks { &other } else { place })), Some(hooks.as_path()));
        // A link left in its place, wherever on the way it is
        std::fs::remove_dir(&hooks).unwrap();
        std::os::unix::fs::symlink(&other, &hooks).unwrap();
        let hooks_alone: Vec<Expected> = wanted.iter().filter(|wanted| wanted.place == hooks).cloned().collect();
        assert_eq!(wrong_place(&hooks_alone, &mounts(&mountinfo("ro")), &|_| real(&other)), Some(hooks.as_path()));
        std::fs::rename(home.join("code"), home.join("moved")).unwrap();
        std::os::unix::fs::symlink(home.join("moved"), home.join("code")).unwrap();
        assert!(without_links(&home.join("code/site")).is_err() && without_links(&home.join("moved/site")).is_ok());
        // The last mount at a place is the one that counts, and a blank in a path is an octal number
        assert_eq!(mounts(r"1 0 0:1 / /a\040b rw - x x rw
2 1 0:1 / /a\040b ro - x x rw"), BTreeMap::from([(PathBuf::from("/a b"), true)]));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn it_has_half_the_machine_unless_told_otherwise() {
        assert_eq!(Limits::of_machine(32000, 16), Limits { memory: Some(16000), cpus: Some(1400) });
        assert_eq!(Limits::of_machine(8000, 4), Limits { memory: Some(4000), cpus: Some(300) });
        assert_eq!(Limits::of_machine(1500, 1), Limits { memory: Some(1024), cpus: None });
        let read = |kind: &str, value: &str| Limits::default().read(kind, value);
        assert_eq!(read("memory", "8G").unwrap().memory, Some(8192));
        assert_eq!(read("memory", "1536mb").unwrap().memory, Some(1536));
        assert_eq!(read("cpus", "1.5").unwrap().cpus, Some(150));
        for (kind, value) in [("memory", "8"), ("memory", "100M"), ("memory", ""), ("memory", "G"), ("memory", "-4G"), ("memory", "é"), ("cpus", "0"), ("cpus", "x"), ("cpus", "NaN"), ("cpus", "inf"), ("disk", "4G")] {
            assert!(read(kind, value).is_err(), "{kind}={value}");
        }
        assert_eq!(Limits::of_rule(Some(&json!("none"))).unwrap(), Limits::default());
        assert_eq!(Limits::of_rule(Some(&json!({"memory": "4G", "cpus": "none"}))).unwrap(), Limits { memory: Some(4096), cpus: None });
        assert!(Limits::of_rule(Some(&json!({"memory": 4}))).is_err() && Limits::of_rule(Some(&json!(5))).is_err());
        let home = home("limits");
        let mut asked = request(&home, Vec::new());
        asked.place.as_mut().unwrap().limits = Limits { memory: Some(2048), cpus: None };
        let box_ = made(&home, &asked);
        assert!(has(&box_, "--memory", "2048m") && has(&box_, "--memory-swap", "2048m") && !box_.options.contains(&"--cpus".to_string()));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn the_accounts_runtime_folder_is_never_given() {
        let home = home("runtime");
        let uid = request(&home, Vec::new()).uid;
        let with = |path: &str, runtime: Option<&str>| {
            let asked = request(&home, vec![Permission::Show(path.into())]);
            boxed(&table(), &asked, &["claude".into()], Vec::new(), &|name| if name == "XDG_RUNTIME_DIR" { runtime.map(String::from) } else { None })
        };
        for path in ["/run".to_string(), "/run/user".into(), format!("/run/user/{uid}"), format!("/run/user/{uid}/amethystora"), format!("/run/user/{uid}/bus")] {
            assert!(with(&path, None).is_err_and(|why| why.contains("runtime folder")), "{path}");
        }
        // Where the session has it somewhere else
        assert!(with("/srv/run/me/bus", Some("/srv/run")).is_err() && with("/srv", Some("/srv/run")).is_err());
        assert!(with("/srv/data", Some("/srv/run")).is_ok() && with("/srv/data", Some("")).is_ok());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_folder_made_to_look_like_the_projects_repository_is_refused_here_too() {
        let home = home("dressed");
        let folder = home.join("code/folder");
        let plain = folder.join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        for dir in ["objects", "refs", "hooks", "worktrees/w"] {
            std::fs::create_dir_all(folder.join(dir)).unwrap();
        }
        std::fs::write(folder.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(folder.join("config"), "[core]\n").unwrap();
        std::fs::write(folder.join("worktrees/w/gitdir"), format!("{}\n", plain.join(".git").display())).unwrap();
        std::fs::write(folder.join("worktrees/w/commondir"), "../..\n").unwrap();
        std::fs::write(plain.join(".git"), format!("gitdir: {}\n", folder.join("worktrees/w").display())).unwrap();
        let mut asked = request(&home, Vec::new());
        asked.project = Some(Project { top: plain.clone(), git: Some(folder.join("worktrees/w")), common: Some(folder.clone()) });
        asked.dir = plain;
        let of = |asked: &Request| boxed(&table(), asked, &["claude".into()], Vec::new(), &none);
        assert!(of(&asked).err().unwrap().contains("a folder that holds this one"));
        // A bare repository with nothing else in it is taken, with its settings and an agent's own held read-only
        std::fs::write(folder.join("config"), "[core]\n\tbare = true\n").unwrap();
        let box_ = of(&asked).unwrap();
        assert_eq!((mount(&box_, &folder), mount(&box_, &folder.join("config")), mount(&box_, &folder.join("hooks")), mount(&box_, &folder.join(".claude"))), ("rw", "ro", "ro", "ro"));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_folder_allowed_is_never_taken_through_a_link_made_since() {
        let home = home("swapped");
        std::fs::create_dir_all(home.join("data/reference")).unwrap();
        let kept = format!("show={}", home.join("data/reference").display());
        assert_eq!(Permission::stored(&kept, &home, "/home/a/code"), Ok(Permission::Show(home.join("data/reference"))));
        assert_eq!(Permission::stored("show=~/data/reference", &home, "/home/a/code"), Ok(Permission::Show(home.join("data/reference"))));
        std::fs::remove_dir(home.join("data/reference")).unwrap();
        std::os::unix::fs::symlink(home.join(".config/gh"), home.join("data/reference")).unwrap();
        assert!(Permission::stored(&kept, &home, "/home/a/code").is_err());
        // The person allowing a link's place by name still gets where it leads, which is what the rule then holds
        assert_eq!(Permission::parse(&kept, &home), Ok(Permission::Show(home.join(".config/gh"))));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn an_agent_is_refused_every_change_to_its_container() {
        for line in ["use . container", "image . fedora", "image build", "volume remove bots", "volume share . bots", "network . open", "allow . port=5173", "shell"] {
            let words: Vec<String> = ["ame", "agent", "sandbox"].into_iter().chain(line.split(' ')).map(String::from).collect();
            assert!(crate::never::refusal(&words).is_some(), "{line}");
        }
    }

    #[test]
    fn a_place_in_the_volume_is_never_made_through_a_link() {
        let root = temp("points");
        std::fs::create_dir_all(root.join("volume")).unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        let volume = root.join("volume");
        make_point(&volume, Path::new("code/site"), true).unwrap();
        make_point(&volume, Path::new("code/site"), true).unwrap();
        make_point(&volume, Path::new(".config/tool.json"), false).unwrap();
        assert!(volume.join("code/site").is_dir() && volume.join(".config/tool.json").is_file());
        std::os::unix::fs::symlink(root.join("outside"), volume.join("work")).unwrap();
        assert!(make_point(&volume, Path::new("work/api"), true).is_err());
        assert!(make_point(&volume, Path::new("work"), true).is_err());
        assert!(!root.join("outside/api").exists());
        assert!(make_point(&volume, Path::new(".config/tool.json"), true).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn what_is_mounted_in_the_home_is_made_in_the_volume_first() {
        let home = home("made-first");
        let box_ = made(&home, &request(&home, vec![Permission::Show(home.join(".config/tool"))]));
        let points: Vec<String> = box_.points.iter().map(|(path, _)| path.display().to_string()).collect();
        // The outermost places alone: what lies in the project is mounted on the project's own
        assert_eq!(points, vec![".config/tool", "code/site"]);
        std::fs::remove_dir_all(&home).unwrap();
    }
}
