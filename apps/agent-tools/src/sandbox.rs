//! An agent that can change its project and nothing else (plans/done/PLAN-agent-sandbox.md), and a profile's folders bound over
//! the home's for the agents with no variable of their own (plans/done/PLAN-agent-accounts.md, way 2): one recipe, built here and
//! nowhere else, printed by `ame agent sandbox show` and run by `amethystora-agent` exactly as printed (the command behind
//! a look at the mounts it was given, `mounted`).
//!
//! A sandbox starts from the whole machine and takes away: bubblewrap, with everything read-only, the project and the agent's
//! own folder writable, the build caches behind a layer of the launch's own that is thrown away when it ends, the keys and
//! logins hidden (an empty folder or file in their place), a /run, /tmp and /dev of its own, its own processes, and a seccomp
//! filter. A permission is a mount, nothing is a promise. It fails closed: what cannot be set up stops the launch, which never
//! starts plain instead.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;

use serde_json::{Value, json};

use crate::agents::{self, AgentPaths, Map, Table, Way, DEFAULT};
use crate::policy;

/// The closed run (`amethystora-closed-run`): this recipe, with a network of its own, a capture and a trace
#[path = "closed_run.rs"]
pub mod closed;

pub const BWRAP: &str = "/usr/bin/bwrap";
/// The filter build-apps.sh writes with libseccomp (seccomp/gen.c's agent mode): typing into the terminal, the kernel's
/// keyring, BPF and perf refused; namespaces of the agent's own allowed
pub const FILTER: &str = "/usr/share/amethystora/agent-sandbox.bpf";
pub const SANDBOX_VAR: &str = "AMETHYSTORA_AGENT_SANDBOX";
pub const PROJECT_VAR: &str = "AMETHYSTORA_AGENT_SANDBOX_PROJECT";
/// This program, as the sandbox sees it: the forwarder that stands in front of a command held to a list of hosts
const TOOLS: &str = "/usr/libexec/amethystora-agent-tools";
/// Where the sandbox sees its proxy's socket, and the loopback port programs are told (HTTPS_PROXY)
const PROXY_INSIDE: &str = "/run/amethystora-agent-proxy.sock";
pub const SHIM_PORT: u16 = 3128;
/// Connections open at once through the proxy: a package install opens many
const PROXY_CONNECTIONS: usize = 256;
/// The descriptor the filter is handed to bubblewrap on, as the plugins' is
const FILTER_FD: i32 = 9;
/// The descriptor the list of the planned mounts is read from inside (mounted)
const MOUNTS_FD: i32 = 8;
/// The last field of that list: one without it was cut short, or is not the list, and nothing starts
const LIST_END: &str = "end\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// No sandbox: a profile's folders bound over the home's, and nothing else changed
    Profile,
    /// The home read-only, its secrets hidden
    Open,
    /// None of the home but the project, the agent's folder, the caches and the toolchains
    Closed,
    /// A container of its own: another system's files, a home that is a volume, and what it is given (container.rs)
    Container,
}

impl Mode {
    pub fn word(self) -> &'static str {
        match self {
            Mode::Profile => "profile",
            Mode::Open => "open",
            Mode::Closed => "closed",
            Mode::Container => "container",
        }
    }

    pub fn parse(word: &str) -> Option<Mode> {
        match word {
            "open" => Some(Mode::Open),
            "closed" => Some(Mode::Closed),
            "container" => Some(Mode::Container),
            _ => None,
        }
    }
}

/// Whether REAL is the running system's: /proc, /sys, /dev, and /run or the account's RUNTIME folder, where the bus, the
/// keyring, containers and the launches' own marks (mark_of) are. Connecting to a socket needs no writing, so show= is no
/// less than write=. A disk under /run/media and a network share under the runtime folder's gvfs are files like any other.
/// /tmp and /var/tmp themselves are where every program keeps its sockets (tmux, X11): a folder in them is taken
fn of_the_session(real: &Path, runtime: &Path) -> bool {
    let below = |folder: &Path| real.starts_with(folder) && real != folder;
    if below(Path::new("/run/media")) || below(&runtime.join("gvfs")) {
        return false;
    }
    [Path::new("/tmp"), Path::new("/var/tmp")].contains(&real) || ["/proc", "/sys", "/dev", "/run", "/tmp/.X11-unix", "/tmp/.ICE-unix"].iter().any(|own| real.starts_with(own)) || real.starts_with(runtime) || runtime.starts_with(real)
}

/// What a folder may be given beyond the default, each by the person in a terminal (ame agent sandbox allow)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Permission {
    /// A second place it may write: another repository, a path dependency built in place
    Write(PathBuf),
    /// A hidden place shown read-only: a kubeconfig for one project
    Show(PathBuf),
    /// The ssh agent's socket: it can then log in with every key the agent holds, without reading one
    SshAgent,
    /// The graphics card's devices
    Gpu,
    /// One more host (or *.name) the sandbox may reach while its network is held to a list, or a closer rule for one (guard.rs)
    Network(crate::guard::Site),
    /// A port of a container's that this machine's localhost leads to: its development server, seen in the person's browser
    Port(u16),
    /// A secret of the Vault's, by its name there, given to the agent as a variable at each start (secrets.rs)
    Secret { variable: String, item: String },
    /// A token of the Vault's that the agent never has: a placeholder in the variable, and the token in its requests to these hosts
    Token { variable: String, item: String, hosts: Vec<String> },
}

/// The permissions, as a sentence that refuses another names them
const PERMISSIONS: &str = "write=PATH, show=PATH, network=HOST[,read][,by=PROGRAM], port=NUMBER, token=[VARIABLE=]NAME[@HOST], secret=[VARIABLE=]NAME, ssh-agent or gpu";

impl Permission {
    /// A permission as the folder's rule keeps it, read strictly: a path is a real one, inside the home or the machine's
    /// own folders, never the home itself or a folder above it
    pub fn parse(text: &str, home: &Path) -> Result<Permission, String> {
        match text {
            "ssh-agent" => return Ok(Permission::SshAgent),
            "gpu" => return Ok(Permission::Gpu),
            _ => {}
        }
        let (kind, path) = text.split_once('=').ok_or_else(|| format!("{text} is not a permission: {PERMISSIONS}"))?;
        if kind == "secret" {
            return crate::secrets::parse(path).map(|(variable, item)| Permission::Secret { variable, item });
        }
        if kind == "token" {
            return crate::guard::parse_token(path).map(|(variable, item, hosts)| Permission::Token { variable, item, hosts });
        }
        if kind == "port" {
            // Not one below 1024, which an account cannot open
            return path.parse::<u16>().ok().filter(|port| *port >= 1024 && port.to_string() == path).map(Permission::Port)
                .ok_or_else(|| format!("{path} is not a port: a number from 1024 to 65535"));
        }
        if kind == "network" {
            return crate::guard::Site::parse(path).map(Permission::Network);
        }
        let path = match path.strip_prefix("~/") {
            Some(rest) => home.join(rest),
            None => PathBuf::from(path),
        };
        if !path.is_absolute() {
            return Err(format!("{} is not a whole path", path.display()));
        }
        let real = std::fs::canonicalize(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        if real == Path::new("/") || home.starts_with(&real) {
            return Err(format!("{} is the home or a folder above it, which a sandbox is never given", real.display()));
        }
        if of_the_session(&real, &std::fs::canonicalize(crate::history::runtime_dir()).unwrap_or_else(|_| crate::history::runtime_dir())) {
            return Err(format!(
                "{} is the running system's own (its sockets, processes and devices), which a sandbox is never given: a program that listens there would act for the agent outside it. \
                 If a folder's rule has it, take it away: ame agent sandbox disallow FOLDER PERMISSION",
                real.display()
            ));
        }
        match kind {
            "write" => Ok(Permission::Write(real)),
            "show" => Ok(Permission::Show(real)),
            _ => Err(format!("{text} is not a permission: {PERMISSIONS}")),
        }
    }

    /// A permission read back from FOLDER's rule: its path must still be the real one that was allowed (`allow` keeps the real
    /// path). An agent sandboxed where that path lies can put a link in its place, and the next launch of the folder with
    /// the rule would be given where the link leads, which nobody allowed (the second review of audit 2026-12-23)
    pub fn stored(text: &str, home: &Path, folder: &str) -> Result<Permission, String> {
        let permission = Permission::parse(text, home)?;
        if let Permission::Write(real) | Permission::Show(real) = &permission {
            let written = text.split_once('=').map(|(_, path)| path.strip_prefix("~/").map(|rest| home.join(rest)).unwrap_or_else(|| PathBuf::from(path)));
            if written.as_deref() != Some(real.as_path()) {
                let folder = crate::history::quote(folder);
                let (text, word) = (crate::history::quote(text), crate::history::quote(&permission.word()));
                return Err(format!(
                    "{text} was allowed for {folder}, and that path now leads to {}: a link was put there since, which nobody allowed. Look at it. To allow the path again as it is now, take the old permission away and give the new one: ame agent sandbox disallow {folder} {text}, then ame agent sandbox allow {folder} {word}",
                    real.display()
                ));
            }
        }
        Ok(permission)
    }

    pub fn word(&self) -> String {
        match self {
            Permission::Write(path) => format!("write={}", path.display()),
            Permission::Show(path) => format!("show={}", path.display()),
            Permission::SshAgent => "ssh-agent".into(),
            Permission::Gpu => "gpu".into(),
            Permission::Network(site) => format!("network={}", site.word()),
            Permission::Token { variable, item, hosts } => crate::guard::token_word(variable, item, hosts),
            Permission::Port(port) => format!("port={port}"),
            Permission::Secret { variable, item } => format!("secret={variable}={item}"),
        }
    }

    /// What it gives away, said before it is asked
    pub fn cost(&self) -> String {
        match self {
            Permission::Write(path) => format!("The agent can change everything in {}, as it can its project.", path.display()),
            Permission::Show(path) => format!("The agent can read {}, which is hidden from it otherwise, and send what it reads.", path.display()),
            Permission::SshAgent => "The agent can log in, as you, with every key your ssh agent holds (git push, ssh to servers), without reading the keys.".into(),
            Permission::Gpu => "The agent's programs can use the graphics card, as any program of yours can.".into(),
            Permission::Network(site) => site.cost(),
            Permission::Token { variable, item, hosts } => crate::guard::token_cost(variable, item, hosts),
            Permission::Port(port) => format!("In a container, this computer's localhost:{port} leads to what listens on port {port} inside: your programs can reach it, and no other computer can. The other sandboxes have the machine's own ports."),
            Permission::Secret { variable, item } => crate::secrets::cost(variable, item),
        }
    }
}

/// The project a launch works on: the top of the git repository it was made in, else the folder itself
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub top: PathBuf,
    /// The repository's own folder (.git, or a worktree's), and the folder it shares with its worktrees
    pub git: Option<PathBuf>,
    pub common: Option<PathBuf>,
}

impl Project {
    /// The repository's shared folder where it is taken from outside the project and is no .git's: a bare repository, one kept
    /// apart, or a folder that an earlier sandboxed launch could write and dress up as one (shared_of says what the far
    /// side's word is worth). It is treated as a second top: the project's settings lines are held in it too (recipe), and
    /// gitguard walks it as it walks the project. Inside a folder named .git there is nothing of that kind to hold
    pub fn beside(&self) -> Option<&PathBuf> {
        self.common.as_ref().filter(|common| !common.starts_with(&self.top) && !common.components().any(|part| part.as_os_str() == ".git"))
    }
}

/// A folder named in a .git file or commondir: relative to the folder it is written in
fn git_path(base: &Path, text: &str) -> Option<PathBuf> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let path = if Path::new(text).is_absolute() { PathBuf::from(text) } else { base.join(text) };
    std::fs::canonicalize(path).ok()
}

/// The folder a launch made in DIR works on, and whether it has a .git: the nearest folder up to the home (never the home's own
/// repository, a dotfiles one) with a .git in it, else DIR itself
fn top_of(dir: &Path, home: &Path) -> Result<(PathBuf, bool), String> {
    let dir = std::fs::canonicalize(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    let mut at = dir.as_path();
    loop {
        if at == home || at == Path::new("/") {
            break;
        }
        if std::fs::symlink_metadata(at.join(".git")).is_ok() {
            return check(at.to_path_buf(), home).map(|top| (top, true));
        }
        let Some(up) = at.parent() else { break };
        at = up;
    }
    check(dir.clone(), home).map(|top| (top, false))
}

/// Whether a launch made in DIR is in a project at all, whatever its repository says of itself: a repository that
/// `project_of` refuses is still a project, so that such a launch is refused and never made without the sandbox instead
pub fn in_project(dir: &Path, home: &Path) -> bool {
    top_of(dir, home).is_ok()
}

/// One settings file of a repository folder, read as git writes it, without running git: what its [core] names as the work
/// tree (the last one, as git takes it), whether its [extensions] turn worktreeConfig on, and whether its [core] says it
/// is bare. gitguard.rs's reader is not used here: it takes a subsection ([core "x"]) as its section, which is right for a
/// warning and too wide for a proof
fn git_settings(path: &Path) -> (Option<String>, bool, bool) {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let (mut section, mut named, mut per_worktree, mut bare) = (String::new(), None, false, false);
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            section = line.to_ascii_lowercase();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let (key, value) = (key.trim().to_ascii_lowercase(), value.trim().trim_matches('"'));
        match (section.as_str(), key.as_str()) {
            ("[core]", "worktree") => named = Some(value.to_string()),
            ("[extensions]", "worktreeconfig") => per_worktree = value.eq_ignore_ascii_case("true"),
            ("[core]", "bare") => bare = value.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    (named, per_worktree, bare)
}

/// What `core.worktree` names in a repository folder's own settings, relative to that folder: the work tree of a submodule's
/// repository, which git writes there (git submodule add, update, absorbgitdirs). With a sparse checkout git keeps it in
/// config.worktree instead, read after config and only where config's extensions.worktreeConfig says so, as git does:
/// config is held read-only in a sandbox, and a config.worktree that is not there yet is not
fn core_worktree(git: &Path) -> Option<PathBuf> {
    let (named, per_worktree, _) = git_settings(&git.join("config"));
    let later = per_worktree.then(|| git_settings(&git.join("config.worktree")).0).flatten();
    later.or(named).and_then(|value| git_path(git, &value))
}

/// Whether a folder is a repository's own, as git makes one: HEAD a file, objects and refs folders, none of them a link
fn is_repository(folder: &Path) -> bool {
    let there = |name: &str, dir: bool| std::fs::symlink_metadata(folder.join(name)).is_ok_and(|meta| if dir { meta.is_dir() } else { meta.is_file() });
    there("HEAD", false) && there("objects", true) && there("refs", true)
}

/// A repository folder's commondir, which names the folder it shares with its worktrees: absent, or SHARED
fn shares(git: &Path, shared: &Path) -> bool {
    match std::fs::read_to_string(git.join("commondir")) {
        Ok(text) => git_path(git, &text).as_deref() == Some(shared),
        Err(_) => std::fs::symlink_metadata(git.join("commondir")).is_err(),
    }
}

/// The folder a repository shares with its worktrees, for the project at TOP whose repository folder is GIT (audit
/// 2026-12-23, A-1). The .git file and commondir on the project's side are the agent's to write in a sandbox (a project with
/// no repository has neither, and a missing file cannot be held read-only), and the folders they name are made writable at
/// the next launch: named by them alone, that would be any folder of the account. So a .git that is a folder shares nothing
/// with another, and a .git file that names a repository inside the project (the .bare layout) adds nothing to what is
/// writable. A folder outside the project is taken only on the far side's word: a worktree's repository folder is
/// REPOSITORY/worktrees/NAME, its own gitdir names this project's .git, and REPOSITORY is a repository itself (a project in
/// a folder that is only named worktrees would otherwise prove the folder above it by its own files); a submodule's names
/// this project as its work tree in its own settings.
/// What that word is worth: it lies in the folder it speaks for, so whoever could write that folder could write the word,
/// and an agent sandboxed earlier in a project that is, or holds, that folder could (the same project started one folder
/// higher, another project of the account). It proves only that the folder was such a launch's to write already. The rest
/// is project_of's and recipe's, which see that being given it again gives nothing that launch did not have: the folder is
/// refused when it has a .git of its own (it is a project's top, whose hooks and settings are in that .git, held there and
/// not here), when it holds this project by core.worktree (no submodule's does), when it lies in another repository's work
/// tree and that tree's .git does not name it, and when it is or holds an agent's own folder or a hidden place; and where
/// it is taken and is no .git's (Project::beside), the project's settings lines are held in it and gitguard walks it.
/// Where this stops: a .git file that was there below such a folder is not held as the project's own are, only said when
/// the launch ends if it changed. A folder with no .git of its own that an earlier launch dressed up as a repository, with
/// a folder in it as its worktree, would be given whole to every later launch in that folder, with what is put there
/// after: recipe refuses a repository's folder that holds the project unless it is bare and holds nothing else (stranger_in).
/// A repository kept apart with --separate-git-dir has no such word: git writes no core.worktree for it, so it is refused
/// until the person says so there once (the command is in the refusal, where it suits the layout and only there).
fn shared_of(top: &Path, git: &Path, folder: bool) -> Result<PathBuf, String> {
    let dot = top.join(".git");
    if folder {
        return if shares(git, git) {
            Ok(git.to_path_buf())
        } else {
            Err(format!(
                "{} has a commondir that names another folder as this repository's, which git never writes there: look at it, then remove it, and start the agent again",
                dot.display()
            ))
        };
    }
    // A repository kept inside the project, which its .git file names (git clone --bare URL .bare, worktrees beside it):
    // it is writable as the rest of the project is, and its hooks and settings are held as a .git folder's are
    if git.starts_with(top) && is_repository(git) && shares(git, git) {
        return Ok(git.to_path_buf());
    }
    let worktree = git.parent().filter(|parent| parent.file_name().is_some_and(|name| name == "worktrees")).and_then(Path::parent);
    if let Some(shared) = worktree {
        let back = std::fs::read_to_string(git.join("gitdir")).ok().and_then(|text| git_path(git, &text));
        if back.as_deref() == Some(dot.as_path()) && shares(git, shared) && is_repository(shared) {
            return Ok(shared.to_path_buf());
        }
    }
    let own = shares(git, git);
    if core_worktree(git).as_deref() == Some(top) && own {
        // A submodule's repository is never above its work tree: one that is was written from inside a project that holds
        // this folder (the same repository, started one folder higher), and would be given whole, its .git with it
        if top.starts_with(git) && top != git {
            return Err(format!(
                "{} names {}, a folder that holds this one, as its repository, by the core.worktree in its config: git writes that for a submodule, whose repository never holds its work tree, \
                 and an agent sandboxed in {} could have written both. Look at both, remove what you did not put there, and start the agent again",
                dot.display(),
                git.display(),
                git.display()
            ));
        }
        return Ok(git.to_path_buf());
    }
    // The command is given only where it puts things right: not for a worktree's folder (it would be written in the main
    // repository's settings, whose work tree this is not), nor for a bare repository (git then refuses to work there)
    let quote = |path: &Path| crate::history::quote(&s(path));
    let advice = if worktree.is_some() || !own {
        "A worktree is put right with git worktree repair.".to_string()
    } else if git_settings(&git.join("config")).2 {
        "It is a bare repository, which has no work tree of its own: start the agent in one of its worktrees, or keep the repository inside this folder.".to_string()
    } else {
        format!(
            "A worktree is put right with git worktree repair. If it is this project's own repository, kept apart (git's --separate-git-dir), say so there once: git --git-dir={} config core.worktree {}.",
            quote(git),
            quote(top)
        )
    };
    Err(format!(
        "{} names {} as this folder's repository, and nothing there says that it is. Look at that folder first. {advice} Else remove {}. Then start the agent again",
        dot.display(),
        git.display(),
        dot.display()
    ))
}

/// The project of a launch made in DIR, read without running git (a repository's own settings could run something)
pub fn project_of(dir: &Path, home: &Path) -> Result<Project, String> {
    let (top, repository) = top_of(dir, home)?;
    let dot = top.join(".git");
    let folder = repository && std::fs::symlink_metadata(&dot).is_ok_and(|meta| meta.is_dir());
    let git = if folder {
        std::fs::canonicalize(&dot).ok()
    } else if repository {
        std::fs::read_to_string(&dot).ok().and_then(|text| text.strip_prefix("gitdir:").and_then(|rest| git_path(&top, rest)))
    } else {
        None
    };
    let Some(git) = git else { return Ok(Project { top, git: None, common: None }) };
    let common = shared_of(&top, &git, folder)?;
    // Never the home, a folder above it, or a place a sandbox has its own of. A dot-folder of the home may hold a repository
    // (a submodule's, one kept apart): recipe refuses the ones that are an agent's, a profile's or a secret's
    for path in [&git, &common] {
        if home.starts_with(path) {
            return Err(format!("{} names {}, your home or a folder above it, as this folder's repository", dot.display(), path.display()));
        }
        if let Some(place) = OWN_PLACES.iter().find(|place| path.starts_with(place)) {
            return Err(format!("{} names {}, in {place}, as this folder's repository", dot.display(), path.display()));
        }
        // What the far side says of itself is the word of whoever could write there (shared_of). A folder with a .git of its
        // own is a project's top, not a repository's folder: taken, it would be writable whole, and the hooks and settings
        // of its own repository, in that .git, are not the ones held
        if !path.starts_with(&top) && std::fs::symlink_metadata(path.join(".git")).is_ok() {
            return Err(format!(
                "{} names {} as this folder's repository, and that folder has a .git of its own: it is a project, not a repository's folder, and a sandbox given it could change its \
                 repository's hooks and settings. An agent sandboxed there could have written what names it. Look at {} and at what git did not put in {} (config, HEAD, worktrees), \
                 remove them, and start the agent again",
                dot.display(),
                path.display(),
                dot.display(),
                path.display()
            ));
        }
    }
    let project = Project { top, git: Some(git), common: Some(common) };
    // ...nor is it a folder in another repository's work tree, where an agent sandboxed in that repository could have made
    // it, unless that tree's own .git names it (the .bare layout, launched in a worktree beside it): what that repository
    // holds below it (a submodule's .git file) would not be held here. The home's own repository is not looked at, as in top_of
    if let Some(beside) = project.beside() {
        for above in beside.ancestors().skip(1).take_while(|above| *above != home && *above != Path::new("/")) {
            let entry = above.join(".git");
            if std::fs::symlink_metadata(&entry).is_err() {
                continue;
            }
            let named = std::fs::read_to_string(&entry).ok().and_then(|text| text.strip_prefix("gitdir:").and_then(|rest| git_path(above, rest)));
            // The folder that .git names holds it (a submodule of a worktree of the .bare layout, whose repository is in
            // .bare/worktrees/NAME/modules): a launch there has all of that folder already
            if !named.is_some_and(|named| beside.starts_with(named)) {
                return Err(format!(
                    "{} names {} as this folder's repository, and that folder is in the work tree of the repository at {}, where an agent sandboxed in that repository could have made it. \
                     If {} is not meant to be a repository, the likely cause is a stray {} (a git init run there by mistake): remove it and this starts. \
                     Else look at {} and at {}, remove what you did not put there, or move the repository out of that work tree, and start the agent again",
                    dot.display(),
                    beside.display(),
                    above.display(),
                    above.display(),
                    entry.display(),
                    dot.display(),
                    beside.display()
                ));
            }
        }
    }
    Ok(project)
}

/// What git itself makes in a bare repository's folder
const GIT_MAKES: [&str; 20] = [
    "HEAD", "config", "config.worktree", "description", "hooks", "info", "objects", "refs", "packed-refs", "worktrees", "modules", "branches", "logs", "FETCH_HEAD",
    "ORIG_HEAD", "shallow", "lfs", "gc.log", "gc.pid", "reftable",
];

/// The first thing in a bare repository's folder that is not git's own (or its lock), a worktree of that repository (its
/// .git a file naming a folder of the repository's worktrees, which names it back) or one of KEPT, the settings a sandbox
/// holds read-only there. The folder itself when there is too much in it to say
fn stranger_in(shared: &Path, kept: &[String]) -> Option<PathBuf> {
    stranger_below(shared, shared, kept, 0)
}

/// ...in FOLDER, SHARED itself or a folder in it that only holds worktrees (git worktree add feature/x makes feature)
fn stranger_below(shared: &Path, folder: &Path, kept: &[String], depth: usize) -> Option<PathBuf> {
    let Ok(entries) = std::fs::read_dir(folder) else { return Some(folder.to_path_buf()) };
    for (count, entry) in entries.flatten().enumerate() {
        let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
        if count >= 4096 {
            return Some(shared.to_path_buf());
        }
        if depth == 0 && (GIT_MAKES.contains(&name.strip_suffix(".lock").unwrap_or(&name)) || kept.contains(&name)) {
            continue;
        }
        let dot = path.join(".git");
        if depth < 4 && entry.file_type().is_ok_and(|kind| kind.is_dir()) && std::fs::symlink_metadata(&dot).is_err() {
            match stranger_below(shared, &path, kept, depth + 1) {
                Some(stranger) => return Some(stranger),
                None => continue,
            }
        }
        let names = |file: &Path, base: &Path| std::fs::read_to_string(file).ok().and_then(|text| git_path(base, text.strip_prefix("gitdir:").unwrap_or(&text)));
        let own = std::fs::symlink_metadata(&dot).is_ok_and(|meta| meta.is_file()).then(|| names(&dot, &path)).flatten();
        if !own.is_some_and(|own| own.parent() == Some(shared.join("worktrees").as_path()) && names(&own.join("gitdir"), &own).as_deref() == Some(dot.as_path())) {
            return Some(path);
        }
    }
    None
}

/// The places a sandbox has its own of
const OWN_PLACES: [&str; 9] = ["/tmp", "/var/tmp", "/run", "/proc", "/sys", "/dev", "/usr", "/etc", "/boot"];

/// A project may not be the home, a folder above it, a dot-folder of the home, or a place a sandbox replaces
fn check(top: PathBuf, home: &Path) -> Result<PathBuf, String> {
    if home.starts_with(&top) {
        return Err(format!("{} is your home or a folder above it: start the agent in a project's folder", top.display()));
    }
    if let Ok(inside) = top.strip_prefix(home) {
        if inside.components().next().is_some_and(|first| first.as_os_str().to_string_lossy().starts_with('.')) {
            return Err(format!("{} is in a hidden folder of your home, which is not a project", top.display()));
        }
    }
    for place in OWN_PLACES {
        if top.starts_with(place) {
            return Err(format!("{} is in {place}, which a sandbox has its own of", top.display()));
        }
    }
    Ok(top)
}

/// What a launch asks for
#[derive(Debug, Clone)]
pub struct Request {
    pub agent: String,
    pub profile: String,
    pub mode: Mode,
    pub project: Option<Project>,
    pub allow: Vec<Permission>,
    pub home: PathBuf,
    pub uid: u32,
    /// The launch's own folder: its /tmp, its copies
    pub run: PathBuf,
    /// Where the agent starts
    pub dir: PathBuf,
    /// The network held to a list: the hosts it may reach over HTTPS, through the launch's proxy. None is the machine's network
    pub hosts: Option<Vec<String>>,
    /// No network at all but its own loopback
    pub offline: bool,
    /// The container, in that mode alone
    pub place: Option<crate::container::Place>,
}

/// The launch's proxy's socket: in the account's runtime folder, which no sandbox sees (its /run is its own), so that one sandbox
/// cannot use another launch's proxy and its list
pub(crate) fn proxy_socket(request: &Request) -> PathBuf {
    let name = request.run.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    crate::history::sessions_dir().with_file_name("agent-proxy").join(format!("{name}.sock"))
}

/// Something made before the launch, where it is not there already
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Make {
    /// A folder kept afterwards (an agent's own, and its empty settings folders)
    Dir(PathBuf),
    /// A file with its default contents, kept afterwards (an agent's settings file, empty)
    File(PathBuf, &'static str),
    /// An empty folder in the project or the agent's folder, taken away afterwards if it is still empty
    Placeholder(PathBuf),
    /// An empty file in the agent's folder, bound read-only where a later plain session would run or read a file that is not
    /// there yet (a script its settings name, an @file, an instructions file of its own): taken away afterwards if still empty,
    /// so that an empty instructions file is never left to stand in for none
    PlaceholderFile(PathBuf),
}

/// One recipe: bubblewrap's options and the environment, and what to make first
#[derive(Debug, Clone, Default)]
pub struct Recipe {
    pub args: Vec<String>,
    pub env: Vec<(String, Option<String>)>,
    pub make: Vec<Make>,
    /// Files copied into the launch's folder, each bound over the original: what the agent writes there is never written back
    pub copies: Vec<(PathBuf, PathBuf)>,
    /// Files in the project that are not there, which a write would make: looked at when the launch ends
    pub watched: Vec<PathBuf>,
    pub hidden: Vec<PathBuf>,
    pub writable: Vec<PathBuf>,
    /// Places it sees and writes through a layer of the launch's own, thrown away when it ends (the build caches, its memory):
    /// nothing written there is ever seen outside
    pub layers: Vec<PathBuf>,
}

/// Variables of the session's sockets, which a sandbox never passes on
const SOCKETS: &[&str] = &[
    "DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS", "SSH_AUTH_SOCK", "SSH_AGENT_PID", "GPG_AGENT_INFO", "GNUPGHOME",
    "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "DISPLAY", "XAUTHORITY", "XAUTHLOCALHOSTNAME", "PULSE_SERVER", "PIPEWIRE_REMOTE",
    "DOCKER_HOST", "CONTAINER_HOST", "KRB5CCNAME", "SESSION_MANAGER", "GNOME_KEYRING_CONTROL", "KITTY_LISTEN_ON", "TMUX",
    "NOTIFY_SOCKET", "LISTEN_FDS", "LISTEN_PID", "LISTEN_FDNAMES", "INVOCATION_ID", "JOURNAL_STREAM", "SYSTEMD_EXEC_PID",
    "MANAGERPID", "ATSPI_BUS_ADDRESS", "AT_SPI_BUS_ADDRESS", "VAULT_ADDR",
];

/// Whether a variable's name says it holds a secret, which a sandbox never passes on but for the agent's own. A password
/// in a short form (MYSQL_PWD, SMTP_PASS), a database's address (DATABASE_URL), a webhook's, a password manager's open
/// session (Bitwarden's BW_SESSION, 1Password's OP_SESSION_*) and a registry's login (NPM_CONFIG__AUTH) are secrets too.
/// PWD, OLDPWD, DESKTOP_SESSION, GIT_AUTHOR_NAME and SSH_ASKPASS are not.
pub fn secret_name(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    ["TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL", "COOKIE", "PRIVATE", "WEBHOOK", "JWT"].iter().any(|word| name.contains(word))
        || ["_KEY", "APIKEY", "_PWD", "_PASS", "_AUTH", "_DSN", "DATABASE_URL"].iter().any(|end| name.ends_with(end))
        || name.contains("_KEY_")
        || ["AWS_", "OP_SESSION_"].iter().any(|start| name.starts_with(start))
        || ["BW_SESSION", "DOCKER_AUTH_CONFIG"].contains(&name.as_str())
}

/// Whether a variable's value carries a login: an address with a password in it (postgres://app:password@db/x,
/// https://user:token@registry). One with a user's name and no password (https://git@host) does not
pub fn secret_value(value: &str) -> bool {
    let Some((_, rest)) = value.split_once("://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority.rsplit_once('@').is_some_and(|(user, _)| user.split_once(':').is_some_and(|(_, password)| !password.is_empty()))
}

/// A proxy's variable: its login, if it has one, is left, since the agent reaches nothing through that proxy without it
fn proxy_name(name: &str) -> bool {
    name.to_ascii_uppercase().ends_with("_PROXY")
}

fn s(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// A path's contents for a file made where an agent's settings file is not there: what each reads as nothing set
fn default_contents(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_string_lossy().to_string();
    if name.ends_with(".json") || name.ends_with(".jsonc") {
        Some("{}\n")
    } else if name.contains('.') && !name.starts_with('.') {
        Some("")
    } else {
        None
    }
}

/// The paths of a list that are not inside another one of it, so that no mount is made under a folder already hidden
fn outermost(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let sorted: BTreeSet<PathBuf> = paths.into_iter().collect();
    let mut kept: Vec<PathBuf> = Vec::new();
    for path in sorted {
        if !kept.iter().any(|outer| path.starts_with(outer)) {
            kept.push(path);
        }
    }
    kept
}

/// The home's secret places that are there: the table's hidden lines (* within a name for each one there is, for a name
/// with a space in it) and every credential-files pattern
fn home_secrets(table: &Table, home: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    for line in table.hidden.iter().filter(|path| !path.starts_with('/')) {
        if line.contains('*') {
            found.extend(agents::expand(home, line));
        } else {
            found.push(home.join(line));
        }
    }
    for glob in agents::credential_globs() {
        found.extend(agents::expand(home, &glob));
    }
    found.into_iter().filter(|path| std::fs::symlink_metadata(path).is_ok()).collect()
}

/// Every place no agent's container may write, and that is hidden inside a folder it was allowed: the home's secrets, each
/// agent's own folder outside (its login, and settings that a plain session runs), the machine's hidden places, and the rules
/// of the sandbox itself
pub(crate) fn hidden_places(table: &Table, home: &Path) -> Vec<PathBuf> {
    let agents = table.agents.values().flat_map(|paths| paths.dirs.iter().chain(&paths.copies)).map(|path| home.join(path));
    let machine = table.hidden.iter().filter(|path| path.starts_with('/')).map(PathBuf::from);
    let mut places = home_secrets(table, home);
    places.extend(agents.chain(machine).chain([home.join(agents::PROFILES), home.join(".config/amethystora")]));
    outermost(places.into_iter().filter(|path| std::fs::symlink_metadata(path).is_ok()).collect())
}

/// Hides one place: an empty folder of its own, made read-only at the end, or an empty file
fn hide_place(recipe: &mut Recipe, remount: &mut Vec<PathBuf>, path: PathBuf, is_dir: bool) {
    if is_dir {
        recipe.args.extend(["--tmpfs".into(), s(&path)]);
        remount.push(path.clone());
    } else {
        recipe.args.extend(["--ro-bind".into(), "/dev/null".into(), s(&path)]);
    }
    recipe.hidden.push(path);
}

/// A project's folder as Claude Code names it in its folder of projects: every character but a letter or a digit made -
/// (seen on 2026-11-26: D:\code\site is d--code-site; an underscore, a letter that is not ASCII and a path of more than 200
/// characters are unverified). A name that does not match only costs the transcript, which then goes with the layer
pub(crate) fn project_name(path: &Path) -> String {
    s(path).chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect()
}

/// Whether a settings key holds a command or what a command is given: a command (Claude Code's hooks and status line, an MCP
/// server's, Gemini CLI's discoveryCommand), a helper (apiKeyHelper), its args and env, and Codex's notify
fn command_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.contains("command") || key.contains("helper") || ["args", "env", "notify", "awsauthrefresh", "awscredentialexport"].contains(&key.as_str())
}

/// The words of a command, as a shell would split them well enough to find a path: NAME=PATH and --option=PATH give PATH
fn split_words(text: &str, words: &mut Vec<String>) {
    // A colon too, so that each folder of a PATH-like value (~/.claude/bin:/usr/bin) is a word of its own
    for word in text.split(|c: char| c.is_whitespace() || "\"'`;|&<>(){}[],:".contains(c)) {
        let word = word.split_once('=').map_or(word, |(_, after)| after);
        if !word.is_empty() {
            words.push(word.to_string());
        }
    }
}

fn walk_commands(value: &Value, command: bool, words: &mut Vec<String>) {
    match value {
        Value::String(text) if command => split_words(text, words),
        Value::Array(items) => items.iter().for_each(|item| walk_commands(item, command, words)),
        Value::Object(map) => map.iter().for_each(|(key, item)| walk_commands(item, command || command_key(key), words)),
        _ => {}
    }
}

/// What a file of the agent's own names that a later session runs or reads: in settings (JSON, or TOML, or JSON with comments,
/// read line by line) the words of each command; in an instructions file (Markdown) each @file it brings in
fn named_words(path: &Path, text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let name = path.file_name().map(|name| name.to_string_lossy().to_lowercase()).unwrap_or_default();
    if name.ends_with(".md") {
        for word in text.split_whitespace() {
            if let Some(rest) = word.strip_prefix('@') {
                let rest = rest.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '`', '"', '\'']);
                if !rest.is_empty() {
                    words.push(rest.to_string());
                }
            }
        }
        return words;
    }
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        walk_commands(&value, false, &mut words);
        return words;
    }
    // KEY = VALUE (TOML) or "KEY": VALUE, a list running on to its ], and every key of a table of variables ([...env])
    let (mut open, mut variables) = (false, false);
    for line in text.lines().map(str::trim) {
        if open {
            split_words(line, &mut words);
            open = !line.contains(']');
            continue;
        }
        if line.starts_with('[') && !line.contains('=') {
            variables = line.trim_matches(['[', ']', ' ']).rsplit('.').next() == Some("env");
            continue;
        }
        let Some(at) = line.find(['=', ':']) else { continue };
        let (key, value) = (line[..at].trim().trim_matches(['"', '\'']), &line[at + 1..]);
        if variables || command_key(key) {
            split_words(value, &mut words);
            open = value.trim_start().starts_with('[') && !value.contains(']');
        }
    }
    words
}

/// A path written without . or .., or nothing for one that leaves the root
fn normal(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() || out.as_os_str().is_empty() {
                    return None;
                }
            }
            Component::Normal(name) => out.push(name),
            Component::Prefix(_) => return None,
        }
    }
    out.is_absolute().then_some(out)
}

/// A word as the path the agent would find there: whole, from the home (~/, $HOME/) or from one of the agent's variables
/// ($CLAUDE_CONFIG_DIR/); for an @file, also relative to the file that names it. Anything else is not a path of the agent's
fn word_path(word: &str, base: &Path, home: &Path, vars: &[(String, PathBuf)], relative: bool) -> Option<PathBuf> {
    let mut starts: Vec<(String, PathBuf)> = vec![("~".into(), home.to_path_buf()), ("$HOME".into(), home.to_path_buf()), ("${HOME}".into(), home.to_path_buf())];
    for (name, dir) in vars {
        starts.push((format!("${name}"), dir.clone()));
        starts.push((format!("${{{name}}}"), dir.clone()));
    }
    let path = if word.starts_with('/') {
        PathBuf::from(word)
    } else if let Some(path) = starts.iter().find_map(|(start, dir)| word.strip_prefix(start.as_str()).and_then(|rest| rest.strip_prefix('/')).map(|rest| dir.join(rest))) {
        path
    } else if relative && !word.contains('$') && !word.starts_with('~') {
        base.join(word)
    } else {
        return None;
    };
    normal(&path)
}

/// The agent's folders for this launch: the profile's copy of each, at the place the agent will look for it
pub(crate) fn agent_folders(table: &Table, request: &Request) -> Result<Vec<(PathBuf, PathBuf)>, String> {
    let paths = table.agent(&request.agent)?;
    let root = agents::profile_root(&request.home, &request.profile);
    Ok(paths
        .dirs
        .iter()
        .map(|dir| {
            let source = root.join(dir);
            // A profile of way 1 is looked for where its variable points (inside the profile); of way 2, over the home's
            let dest = match (&paths.way, request.profile.as_str()) {
                (_, DEFAULT) | (Some(Way::Variable { .. }), _) => source.clone(),
                _ => request.home.join(dir),
            };
            (source, dest)
        })
        .collect())
}

/// A repository's folder outside the project, which a sandbox writes in, is never an agent's own folder, a profile's or a secret
/// place, or a folder that holds one, whatever the mode and the profile: an agent can write settings in its own folder that name
/// a project as their work tree, and a closed sandbox, or a launch on another profile, would then be given that folder, its login
/// and what it runs
pub(crate) fn check_repository(table: &Table, home: &Path, project: &Project, common: &Path) -> Result<(), String> {
    let kept = table.agents.values().flat_map(|paths| paths.dirs.iter()).map(|dir| home.join(dir)).chain([home.join(agents::PROFILES)]).chain(home_secrets(table, home));
    if let Some(place) = kept.into_iter().find(|place| place.starts_with(common) || common.starts_with(place)) {
        return Err(format!(
            "{}, which {} names as this project's repository, is in or holds {}, an agent's own folder or a hidden place, so it is never made writable",
            common.display(),
            project.top.join(".git").display(),
            place.display()
        ));
    }
    // A repository's folder that holds the project (by the worktree route: shared_of refuses the other) is a bare
    // repository with its worktree inside it, or a folder an agent started in before, with no repository of its
    // own, dressed up as one with this project as its worktree: every later launch here would then be given all of
    // it, and what the person puts there after (a clone, whose hooks then run at their next commit) with it (the
    // third review of audit 2026-12-23). Taken only when its settings say bare and nothing is in it but git's own
    // files, its worktrees and the settings held read-only below. Honest folders pay for it: a bare repository that
    // holds anything else (a README, an editor's folder) is refused until that is moved or the worktrees are beside it
    if project.top.starts_with(common) {
        let kept: Vec<String> = table.project.iter().chain(table.agents.values().flat_map(|paths| paths.project.iter()))
            .filter_map(|line| Path::new(line).components().next().map(|part| part.as_os_str().to_string_lossy().into_owned())).collect();
        let stranger = if git_settings(&common.join("config")).2 { stranger_in(common, &kept) } else { Some(common.join("config")) };
        if let Some(stranger) = stranger {
            return Err(format!(
                "{} names {}, a folder that holds this one, as its repository. That is a bare repository with its worktree inside it, or a folder made to look like one by an agent \
                 that was sandboxed in it, to be given all of it. It is taken only when its config says bare = true and nothing is in it but what git makes and its worktrees, and {} is not that. \
                 If you did not make this repository, look at its config, HEAD and worktrees and at {}, and remove them. If it is yours, move what is not git's out of it, \
                 or keep its worktrees beside it, and start the agent again",
                project.top.join(".git").display(),
                common.display(),
                stranger.display(),
                project.top.join(".git").display()
            ));
        }
    }
    Ok(())
}

/// A path a sandbox mounts in the project or its repository's folders is refused when it is a link, or a folder on the way to it
/// is (audit 2026-12-23, A-3): what an earlier sandboxed launch could write there, a project's settings file or a name in .git
/// that was not there, made a link, or .git/worktrees made a link to a folder of the home, would have the place it leads to
/// mounted, over what hides it. A link the person keeps there on purpose (a shared .claude) needs the folder itself in its
/// place, as in the agent's own folder
fn plain_in(project: &Project, path: &Path) -> Result<(), String> {
    match std::iter::once(&project.top).chain(&project.git).chain(&project.common).find_map(|place| link_on(place, path)) {
        Some(link) => Err(format!(
            "{} is a link in this project, on a path a sandbox mounts, and a mount is made where a link leads, not where it is: that could show a hidden place, or hold nothing read-only. Look at where it leads, then put the file or folder itself in its place or remove it, and start the agent again",
            link.display()
        )),
        None => Ok(()),
    }
}

/// What in the project a command outside would run later, held read-only, in every mode: bubblewrap's words for it, `--bind` and
/// `--ro-bind` alone, each with its two paths, which a container's recipe turns into podman's
pub(crate) fn hold_project(table: &Table, project: &Project, recipe: &mut Recipe) -> Result<(), String> {
    let plain = |path: &Path| plain_in(project, path);
    // Read-only inside what is writable: what a command outside would run later. The repository's hooks and settings
    // (a hook, core.fsmonitor, core.sshCommand or an alias written there runs at the developer's next git command), its
    // submodules' and worktrees' too, and every agent's settings in the project
    // Each repository folder is a mount of its own, so that it cannot be moved away and made again with settings of the agent's
    let mut gits: Vec<PathBuf> = project.git.iter().chain(project.common.iter()).cloned().collect();
    gits.sort();
    gits.dedup();
    // worktrees and modules are read below, and each folder found in them bound writable: neither is ever read through a link,
    // which an earlier launch could have left in their place (an ordinary repository has no worktrees folder, and one that is
    // there can be moved away) to have the folders of any place bound instead
    for git in &gits {
        plain(&git.join("worktrees"))?;
        plain(&git.join("modules"))?;
    }
    let mut read_only: Vec<PathBuf> = Vec::new();
    // A submodule's work tree's .git is a file naming its repository too, read by a plain git status at the top (it recurses
    // into each submodule), wherever it is (vendor/, node_modules/): each .git file of the project is read-only, and each folder
    // on the way to it from the top a mount of its own, bound before the repositories so that it covers none of them, so that
    // none can be moved away and made again with another gitdir in it. One made new is said when the launch ends (gitguard.rs)
    let pointers = crate::gitguard::pointers(&project.top, &gits);
    let ways: BTreeSet<PathBuf> = pointers
        .iter()
        .filter_map(|path| path.parent())
        .flat_map(|parent| parent.ancestors().take_while(|folder| *folder != project.top.as_path() && folder.starts_with(&project.top)).map(Path::to_path_buf))
        .collect();
    for folder in &ways {
        recipe.args.extend(["--bind".into(), s(folder), s(folder)]);
    }
    read_only.extend(pointers);
    for git in &gits {
        recipe.args.extend(["--bind".into(), s(git), s(git)]);
        // commondir and gitdir name another repository's folder, whose settings and hooks git would take instead
        for name in ["hooks", "config", "config.worktree", "info/attributes", "commondir", "gitdir"] {
            read_only.push(git.join(name));
        }
        // A submodule's repository and a worktree's are mounts of their own too, so that neither can be moved away and made
        // again, and a worktree's commondir and gitdir are read-only as the repository's own are. What is made new in them
        // cannot be held without breaking git: it is said when the launch ends (gitguard.rs)
        let mut inner: Vec<PathBuf> = Vec::new();
        if let Ok(modules) = walk_modules(&git.join("modules")) {
            inner.extend(modules.iter().filter(|path| path.ends_with("config")).filter_map(|path| path.parent().map(Path::to_path_buf)));
            read_only.extend(modules);
        }
        if let Ok(entries) = std::fs::read_dir(git.join("worktrees")) {
            for entry in entries.flatten().filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir())).take(256) {
                let worktree = entry.path();
                read_only.extend(["commondir", "gitdir", "config.worktree"].map(|name| worktree.join(name)));
                inner.push(worktree);
            }
        }
        inner.sort();
        for path in inner.iter().filter(|path| !gits.contains(path)) {
            // modules and worktrees are read through a link: one made of either would bind each folder it leads to, writable
            plain(path)?;
            recipe.args.extend(["--bind".into(), s(path), s(path)]);
        }
    }
    // A worktree's .git is a file naming its repository: another name would be another repository's hooks
    let dot_git = project.top.join(".git");
    if std::fs::symlink_metadata(&dot_git).is_ok_and(|meta| meta.is_file()) {
        read_only.push(dot_git);
    }
    for path in dedup(read_only) {
        plain(&path)?;
        match std::fs::symlink_metadata(&path) {
            Ok(_) => recipe.args.extend(["--ro-bind".into(), s(&path), s(&path)]),
            Err(_) if path.file_name().is_some_and(|name| name == "hooks") => {
                recipe.make.push(Make::Placeholder(path.clone()));
                recipe.args.extend(["--ro-bind".into(), s(&path), s(&path)]);
            }
            // A file git reads only when the read-only settings say so
            Err(_) => {}
        }
    }
    // In the project, and in its repository's folder where that is taken from outside and is no .git's (Project::beside):
    // it may be a folder an agent started in before, whose settings were held then
    let tops = std::iter::once(&project.top).chain(project.beside());
    let mut lines: Vec<PathBuf> =
        tops.flat_map(|top| table.project.iter().chain(table.agents.values().flat_map(|paths| paths.project.iter())).map(move |line| top.join(line))).collect();
    lines = dedup(lines);
    for path in lines {
        plain(&path)?;
        if std::fs::symlink_metadata(&path).is_ok() {
            recipe.args.extend(["--ro-bind".into(), s(&path), s(&path)]);
        } else if is_folder_line(&path) {
            // A settings folder that is not there is made empty, read-only, and taken away afterwards if it still is
            recipe.make.push(Make::Placeholder(path.clone()));
            recipe.args.extend(["--ro-bind".into(), s(&path), s(&path)]);
        } else {
            // A file would be made where every agent can see it (git status): it is looked at when the launch ends instead
            recipe.watched.push(path);
        }
    }
    Ok(())
}

/// The recipe of a launch. Pure but for looking at what is there: nothing is made, so that `show` prints what `run` would run.
pub fn recipe(table: &Table, request: &Request) -> Result<Recipe, String> {
    let home = &request.home;
    let paths: &AgentPaths = table.agent(&request.agent)?;
    let mut recipe = Recipe::default();
    let folders = agent_folders(table, request)?;
    if request.profile != DEFAULT && !table.has_profiles(&request.agent) {
        return Err(format!("{} has no profiles: it keeps its login in the keyring, which no folder isolates", agents::title(&request.agent)));
    }
    let args = &mut recipe.args;
    let mut push = |words: &[&str]| args.extend(words.iter().map(|word| word.to_string()));

    if request.mode == Mode::Profile {
        // Way 2: the machine as it is, the profile's folders over the home's. Nothing setuid runs inside (no sudo)
        push(&["--unshare-user", "--dev-bind", "/", "/", "--die-with-parent"]);
        for (source, dest) in &folders {
            recipe.make.push(Make::Dir(source.clone()));
            recipe.make.push(Make::Dir(dest.clone()));
            recipe.args.extend(["--bind".into(), s(source), s(dest)]);
            recipe.writable.push(dest.clone());
        }
        recipe.args.extend(["--chdir".into(), s(&request.dir)]);
        recipe.env = agents::environment(table, home, &request.agent, &request.profile);
        return Ok(recipe);
    }

    let project = request.project.as_ref().ok_or("a sandbox needs a project")?;
    let plain = |path: &Path| plain_in(project, path);
    let runtime = format!("/run/user/{}", request.uid);
    let tmp = request.run.join("tmp");
    let vartmp = request.run.join("var-tmp");
    // Its own processes, IPC and user namespace (in which nothing is setuid); the machine's network
    push(&["--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-cgroup-try", "--die-with-parent"]);
    push(&["--ro-bind", "/", "/", "--dev", "/dev", "--tmpfs", "/dev/shm", "--proc", "/proc"]);
    // No bus, no display, no keyring, no agent: an empty /run but for the resolver, and a runtime folder of its own.
    // Held to a list, not even the resolver: its socket would carry a name, and data in it, past the list
    push(&["--tmpfs", "/run"]);
    if request.hosts.is_none() {
        push(&["--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve"]);
    }
    push(&["--perms", "0700", "--dir", &runtime]);
    recipe.args.extend(["--bind".into(), s(&tmp), "/tmp".into(), "--bind".into(), s(&vartmp), "/var/tmp".into()]);
    if request.offline {
        recipe.args.push("--unshare-net".into());
    }
    if request.hosts.is_some() {
        // A network of its own with nothing but loopback: the one way out is the launch's proxy, on a socket bound in
        recipe.args.extend(["--unshare-net".into(), "--bind".into(), s(&proxy_socket(request)), PROXY_INSIDE.into()]);
    }

    // Hidden: the machine's own secret places always; in an open sandbox the home's secrets, the other agents' folders and
    // the other profiles (all of them: this launch's own is bound in again below)
    let mut hide: Vec<PathBuf> = table.hidden.iter().filter(|path| path.starts_with('/')).map(PathBuf::from).collect();
    let mut remount: Vec<PathBuf> = Vec::new();
    if request.mode == Mode::Closed {
        recipe.args.extend(["--tmpfs".into(), s(home)]);
        remount.push(home.clone());
    } else {
        hide.extend(home_secrets(table, home));
        for (other, other_paths) in &table.agents {
            if other != &request.agent {
                hide.extend(other_paths.dirs.iter().map(|dir| home.join(dir)));
            }
        }
        // On a profile of way 1, the home's own folders and files of this agent are the home's profile, another account
        if request.profile != DEFAULT && matches!(paths.way, Some(Way::Variable { .. })) {
            hide.extend(paths.dirs.iter().chain(paths.copies.iter()).map(|path| home.join(path)));
        }
    }
    // A shown place stays out of what is hidden: it is bound read-only below
    let shown: Vec<PathBuf> = request.allow.iter().filter_map(|permission| match permission {
        Permission::Show(path) => Some(path.clone()),
        _ => None,
    }).collect();
    let hide: Vec<PathBuf> = hide.into_iter().filter(|path| std::fs::symlink_metadata(path).is_ok()).collect();
    for path in outermost(hide) {
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        if project.top.starts_with(&path) {
            return Err(format!("{} is in a hidden place, which is never a project", project.top.display()));
        }
        hide_place(&mut recipe, &mut remount, path, meta.is_dir());
    }
    // What the developer image's tools recorded (traffic, with its TLS keys), hidden even before it is there
    if request.mode != Mode::Closed {
        for place in closed::records(home) {
            if !recipe.hidden.contains(&place) {
                recipe.make.push(Make::Dir(place.clone()));
                hide_place(&mut recipe, &mut remount, place, true);
            }
        }
    }

    // Writable: the project (and a worktree's repository), the agent's folder, and what was allowed
    let mut writable = vec![project.top.clone()];
    if let Some(common) = &project.common {
        if !common.starts_with(&project.top) {
            if let Some(hidden) = recipe.hidden.iter().find(|hidden| hidden.starts_with(common)) {
                return Err(format!("{}, this project's repository, holds {}, a hidden place, so it is never made writable", common.display(), hidden.display()));
            }
            check_repository(table, home, project, common)?;
            writable.push(common.clone());
        }
    }
    for (source, dest) in &folders {
        recipe.make.push(Make::Dir(source.clone()));
        if source != dest {
            recipe.make.push(Make::Dir(dest.clone()));
        }
    }
    for permission in &request.allow {
        if let Permission::Write(path) = permission {
            writable.push(path.clone());
        }
    }
    for path in &writable {
        if recipe.hidden.iter().any(|hidden| path.starts_with(hidden)) && !path.starts_with(home.join(agents::PROFILES)) {
            return Err(format!("{} is a hidden place, which a sandbox never makes writable", path.display()));
        }
        recipe.args.extend(["--bind".into(), s(path), s(path)]);
    }
    for (source, dest) in &folders {
        recipe.args.extend(["--bind".into(), s(source), s(dest)]);
        writable.push(dest.clone());
    }
    // The places of the agent's own that it writes and a later plain session runs or loads (below): each the machine's path
    // and the agent's, the folder's and each second place it was allowed
    let held: Vec<(PathBuf, PathBuf)> = folders.iter().cloned().chain(request.allow.iter().filter_map(|permission| match permission {
        Permission::Write(path) => Some((path.clone(), path.clone())),
        _ => None,
    })).collect();
    recipe.writable = writable;

    // The build caches that are there, behind a layer of the launch's own (layer(), on disk in the launch's folder): the agent
    // reads what is cached and writes what it fetches, and none of it is seen outside, since a build script, a package or a
    // browser changed in a cache would run at the developer's next plain build or test, with no diff to read. What it fetches
    // is fetched again at each launch. A layer that cannot be made stops the launch, which never makes a cache writable instead
    for cache in &table.caches {
        let path = home.join(cache);
        // A cache inside a place the person allowed it to write (write=PATH) is written as that place is
        if !path.is_dir() || held.iter().any(|(_, dest)| path.starts_with(dest)) {
            continue;
        }
        // A cache inside the project (Go's, in a project that is ~/go): never a link the agent left in its place
        plain(&path)?;
        if recipe.hidden.iter().any(|hidden| path.starts_with(hidden)) {
            return Err(format!("{} is a hidden place, which a sandbox never shows", path.display()));
        }
        // The layer is read from the machine's own cache, so that a hidden place inside it would be shown again, and the
        // project or a second place it may write inside it would have every change thrown away when the launch ends
        if let Some(hidden) = recipe.hidden.iter().find(|hidden| hidden.starts_with(&path)) {
            return Err(format!("{} is hidden but inside the build cache {}, which a sandbox would show again", hidden.display(), path.display()));
        }
        if let Some(place) = held.iter().map(|(_, dest)| dest).chain(std::iter::once(&project.top)).find(|place| place.starts_with(&path)) {
            return Err(format!(
                "{} is inside the build cache {}, whose changes a sandbox throws away when it ends: start the agent in a project outside the cache",
                place.display(),
                path.display()
            ));
        }
        layer(&mut recipe, &request.run, &path, &path);
    }

    // Closed: the toolchains, read-only
    if request.mode == Mode::Closed {
        let mut tools: Vec<PathBuf> = Vec::new();
        for tool in &table.tools {
            let path = home.join(tool);
            if std::fs::symlink_metadata(&path).is_ok() {
                plain(&path)?;
                recipe.args.extend(["--ro-bind".into(), s(&path), s(&path)]);
                tools.push(path);
            }
        }
        // A secret kept inside a toolchain's folder (git's credentials in ~/.config/git) is hidden over it again
        for path in outermost(home_secrets(table, home)) {
            if tools.iter().any(|tool| path.starts_with(tool) && &path != tool) {
                let is_dir = std::fs::metadata(&path).is_ok_and(|meta| meta.is_dir());
                hide_place(&mut recipe, &mut remount, path, is_dir);
            }
        }
    }

    hold_project(table, project, &mut recipe)?;
    // The agent's own settings, commands and hooks, read-only, made empty first where they are not there
    let root = agents::profile_root(home, &request.profile);
    let place_of = |line: &str| -> PathBuf {
        let path = root.join(line);
        // A way-2 profile's copy is seen at the home's place
        for (source, dest) in &folders {
            if let Ok(rest) = path.strip_prefix(source) {
                return dest.join(rest);
            }
        }
        path
    };
    // The machine's path of a place the agent sees: a way-2 profile's copy of its folder is seen at the home's place
    let host_of = |place: &Path| -> PathBuf {
        for (source, dest) in &held {
            if let Ok(rest) = place.strip_prefix(dest) {
                return source.join(rest);
            }
        }
        place.to_path_buf()
    };
    // bubblewrap reads a bind's source from the machine's own tree: the profile's file, put where the agent looks
    let mut protect: Vec<(PathBuf, PathBuf)> = Vec::new();
    for line in &paths.ro {
        let (source, place) = (root.join(line), place_of(line));
        if std::fs::symlink_metadata(&source).is_err() {
            // Settings an empty file means nothing to ({} for JSON) are kept; an instructions file or a folder is taken away
            // again while empty, since an empty one may stand in for the agent's own default (an override of AGENTS.md)
            recipe.make.push(match default_contents(&source) {
                Some("") => Make::PlaceholderFile(source.clone()),
                Some(contents) => Make::File(source.clone(), contents),
                None => Make::Placeholder(source.clone()),
            });
        }
        protect.push((source, place));
    }
    // The files it rewrites that name commands or that a later session reads as instructions, each given a private copy below.
    // Only where the agent would look: for an agent whose variable moves its folder, the home's file on the home's profile and
    // the folder's own on another (Claude Code's ~/.claude.json, or .claude.json inside CLAUDE_CONFIG_DIR)
    let copies: Vec<(usize, PathBuf, PathBuf)> = paths
        .copies
        .iter()
        .enumerate()
        .filter(|(_, line)| match &paths.way {
            Some(Way::Variable { dir, .. }) => (request.profile == DEFAULT) != Path::new(line.as_str()).starts_with(dir),
            _ => true,
        })
        .map(|(number, line)| (number, root.join(line), place_of(line)))
        .collect();

    // What those files run (a hook's script, the status line's, an MCP server's, a key helper) and what the instructions bring
    // in (CLAUDE.md's @file, and that file's own): read-only too wherever it lies in a place the agent can write, since a later
    // plain session runs or reads it. A word that is no path there is passed over
    let vars: Vec<(String, PathBuf)> = match &paths.way {
        Some(Way::Variable { name, dir }) => vec![(name.clone(), place_of(dir))],
        _ => Vec::new(),
    };
    let mut queue: Vec<(PathBuf, PathBuf, usize)> = Vec::new();
    for (source, place) in protect.iter().cloned().chain(copies.iter().map(|(_, source, place)| (source.clone(), place.clone()))) {
        if source.is_dir() {
            // A link in a read-only folder (a hook that is a link to a script elsewhere) cannot be changed, but where it leads
            // can, when that is a place the agent writes: refused, as a link on the way to one is
            for (link, seen) in links_in(&source, &place) {
                let Ok(target) = std::fs::canonicalize(&link) else { continue };
                let writes = held.iter().any(|(host, _)| target.starts_with(host)) || target.starts_with(&project.top)
                    || recipe.writable.iter().any(|path| target.starts_with(path));
                if writes {
                    return Err(format!(
                        "{} is a link to {}, which the agent can change, and a later session outside the sandbox would run or read it. Put the file itself in its place, then start again",
                        seen.display(),
                        target.display()
                    ));
                }
            }
            queue.extend(files_in(&source, &place));
        } else {
            queue.push((source, place, 0));
        }
    }
    let mut read: BTreeSet<PathBuf> = BTreeSet::new();
    let mut named: Vec<(PathBuf, PathBuf)> = Vec::new();
    // Named files that are not there yet, which the agent could make: an empty placeholder each, read-only
    let mut missing: BTreeSet<PathBuf> = BTreeSet::new();
    while let Some((source, place, depth)) = queue.pop() {
        if read.len() > 512 || !read.insert(source.clone()) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&source) else { continue };
        if !meta.is_file() || meta.len() > 4 << 20 {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&source) else { continue };
        let markdown = place.extension().is_some_and(|ext| ext == "md");
        let base = place.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("/"));
        for word in named_words(&source, &text) {
            let Some(path) = word_path(&word, &base, home, &vars, markdown) else { continue };
            let file = host_of(&path);
            if std::fs::symlink_metadata(&file).is_err() {
                // Not there yet: the agent could make it where it writes, and a later plain session would run or read it
                if !path.starts_with(&project.top) && held.iter().any(|(_, dest)| path.starts_with(dest) && &path != dest) {
                    missing.insert(file.clone());
                    named.push((file, path));
                }
                continue;
            }
            if markdown && depth < 5 && path.extension().is_some_and(|ext| ext == "md") {
                queue.push((file.clone(), path.clone(), depth + 1));
            }
            // A file only: a folder a command names may be one the agent must write (an MCP server's folder to work in)
            let is_file = std::fs::metadata(&file).is_ok_and(|meta| meta.is_file());
            if is_file && !path.starts_with(&project.top) && held.iter().any(|(_, dest)| path.starts_with(dest) && &path != dest) {
                named.push((file, path));
            }
        }
    }

    // Its places that a later plain session runs or reads as instructions but that it must still write (its memory, its
    // shell's snapshots): a layer of the launch's own over each, thrown away when it ends. Inside one, this project's own
    // folder is the real one again (its transcripts); the other sessions' places are an empty folder of its own
    let names: Vec<String> = dedup(vec![project.top.clone(), request.dir.clone()]).iter().map(|path| project_name(path)).collect();
    let mut own: Vec<(PathBuf, PathBuf, &str)> = Vec::new();
    for (kind, lines) in [("layer", &paths.layers), ("keep", &paths.keeps), ("empty", &paths.empties)] {
        for line in lines {
            let expanded: Vec<String> =
                if line.contains("{project}") { names.iter().map(|name| line.replace("{project}", name)).collect() } else { vec![line.clone()] };
            for line in expanded {
                own.push((place_of(&line), root.join(&line), kind));
            }
        }
    }
    own.sort();
    own.dedup();
    let empties: Vec<PathBuf> = own.iter().filter(|(_, _, kind)| *kind == "empty").map(|(place, _, _)| place.clone()).collect();

    // Each place held read-only once, never inside an empty folder of its own (which would show what it stands in for), and
    // never its login, which it renews, or a file it has a private copy of
    let logins: Vec<PathBuf> = paths.logins.iter().map(|line| place_of(line)).collect();
    // Inside a layer of its own (the deepest of its places that holds it says: a kept folder in a layer is real again) what it
    // writes is thrown away, so nothing there needs holding
    let thrown = |place: &Path| {
        recipe.layers.iter().any(|layer| place.starts_with(layer))
            || own.iter().filter(|(own_place, _, _)| place.starts_with(own_place)).max_by_key(|(own_place, _, _)| own_place.components().count())
                .is_some_and(|(_, _, kind)| *kind == "layer")
    };
    named.retain(|(_, place)| !logins.contains(place) && !copies.iter().any(|(_, _, copy)| copy == place) && !thrown(place));
    protect.extend(named);
    protect.retain(|(_, place)| !empties.iter().any(|empty| place.starts_with(empty)));
    protect.sort_by(|a, b| a.1.cmp(&b.1));
    protect.dedup_by(|a, b| a.1 == b.1);
    let mut kept: Vec<(PathBuf, PathBuf)> = Vec::new();
    for item in protect {
        if !kept.iter().any(|(_, outer)| item.1.starts_with(outer)) {
            kept.push(item);
        }
    }
    // The folders on the way to each, a mount of its own first, so that none can be moved away and made again with what
    // the agent wrote; a link on the way stops the launch
    let mut pins: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    let places = kept.iter().map(|(_, place)| place).chain(copies.iter().map(|(_, _, place)| place)).chain(own.iter().map(|(place, _, _)| place));
    for place in places {
        // A layer or a kept folder on the way is a mount of its own already
        for (source, folder) in way_to(&held, place)? {
            if !own.iter().any(|(own_place, _, _)| own_place == &folder) {
                pins.insert(folder, source);
            }
        }
    }
    // A folder on the way that lies inside one of its own places (a kept folder) is pinned after that place is mounted, which
    // would otherwise cover it; the others before, so that they cover none of them
    let inside_own = |folder: &Path| own.iter().any(|(own_place, _, _)| folder.starts_with(own_place) && folder != own_place.as_path());
    for (folder, source) in pins.iter().filter(|(folder, _)| !inside_own(folder)) {
        recipe.args.extend(["--bind".into(), s(source), s(folder)]);
    }
    for (place, source, kind) in &own {
        match *kind {
            "layer" => {
                if std::fs::symlink_metadata(source).is_err() {
                    recipe.make.push(Make::Placeholder(source.clone()));
                }
                layer(&mut recipe, &request.run, source, place);
            }
            "keep" => {
                recipe.make.push(Make::Dir(source.clone()));
                recipe.args.extend(["--bind".into(), s(source), s(place)]);
            }
            _ => recipe.args.extend(["--tmpfs".into(), s(place)]),
        }
    }
    for (folder, source) in pins.iter().filter(|(folder, _)| inside_own(folder)) {
        recipe.args.extend(["--bind".into(), s(source), s(folder)]);
    }
    for (source, _) in &kept {
        if missing.contains(source) {
            recipe.make.push(Make::PlaceholderFile(source.clone()));
        }
    }
    for (source, place) in &kept {
        recipe.args.extend(["--ro-bind".into(), s(source), s(place)]);
    }
    // The files it rewrites that name commands: a private copy each, which goes with the launch
    for (number, source, place) in copies {
        if std::fs::symlink_metadata(&source).is_err() {
            recipe.make.push(Make::File(source.clone(), default_contents(&source).unwrap_or("{}\n")));
        }
        let copy = request.run.join("copies").join(number.to_string());
        recipe.copies.push((source, copy.clone()));
        recipe.args.extend(["--bind".into(), s(&copy), s(&place)]);
    }

    // The agent's own program, where its installer keeps it in its folder: read-only, since the next plain launch runs it, and
    // there even when the folder is hidden (on another profile)
    for line in &paths.programs {
        let path = home.join(line);
        if std::fs::symlink_metadata(&path).is_ok() {
            // Never through a link in the agent's folder, which it could have left where its program was not installed
            if let Some(link) = paths.dirs.iter().find_map(|dir| link_on(&home.join(dir), &path)) {
                return Err(format!(
                    "{} is a link inside the agent's own folder, where its program is kept, and a mount is made where a link leads, not where it is. Put the folder itself in its place or remove the link, then start again",
                    link.display()
                ));
            }
            recipe.args.extend(["--ro-bind".into(), s(&path), s(&path)]);
        }
    }

    // What the folder was allowed beyond the default
    let mut env = agents::environment(table, home, &request.agent, &request.profile);
    for path in &shown {
        recipe.args.extend(["--ro-bind".into(), s(path), s(path)]);
    }
    for permission in &request.allow {
        match permission {
            Permission::SshAgent => {
                let socket = std::env::var("SSH_AUTH_SOCK").map_err(|_| "ssh-agent was allowed, but no ssh agent runs (SSH_AUTH_SOCK)".to_string())?;
                let inside = format!("{runtime}/ssh-agent");
                recipe.args.extend(["--bind".into(), socket, inside.clone()]);
                env.push(("SSH_AUTH_SOCK".into(), Some(inside)));
            }
            Permission::Gpu => recipe.args.extend(["--dev-bind-try".into(), "/dev/dri".into(), "/dev/dri".into()]),
            _ => {}
        }
    }
    for path in remount {
        recipe.args.extend(["--remount-ro".into(), s(&path)]);
    }
    recipe.args.extend(["--seccomp".into(), FILTER_FD.to_string(), "--chdir".into(), s(&request.dir)]);

    // The environment: the session's sockets and every secret-looking variable out, by its name or by an address with a
    // password in its value, but for the agent's own
    for (name, value) in std::env::vars_os().filter_map(|(name, value)| Some((name.into_string().ok()?, value))) {
        let kept = paths.env.contains(&name) || (name == "SSH_AUTH_SOCK" && request.allow.contains(&Permission::SshAgent));
        let login = !proxy_name(&name) && value.to_str().is_some_and(secret_value);
        if !kept && (SOCKETS.contains(&name.as_str()) || secret_name(&name) || login) {
            env.push((name, None));
        }
    }
    if std::env::var("TMPDIR").is_ok_and(|dir| !dir.starts_with("/tmp") && !dir.starts_with("/var/tmp")) {
        env.push(("TMPDIR".into(), None));
    }
    if request.hosts.is_some() {
        let proxy = format!("http://127.0.0.1:{SHIM_PORT}");
        for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
            env.push((name.into(), Some(proxy.clone())));
        }
        for name in ["NO_PROXY", "no_proxy"] {
            env.push((name.into(), Some("localhost,127.0.0.1,::1".into())));
        }
        env.push(("ALL_PROXY".into(), None));
        env.push(("all_proxy".into(), None));
    }
    env.push(("XDG_RUNTIME_DIR".into(), Some(runtime)));
    env.push((SANDBOX_VAR.into(), Some(request.mode.word().into())));
    env.push((PROJECT_VAR.into(), Some(s(&project.top))));
    // Amethystora's own tools, started inside with the agent, only read: a sandboxed agent works on a project, it does not
    // administer the machine
    env.push(("AMETHYSTORA_READ_ONLY".into(), Some("1".into())));
    recipe.env = env;
    Ok(recipe)
}

/// Whether a project line names a folder (an agent's settings folder: a dot and no other dot) rather than a file
fn is_folder_line(path: &Path) -> bool {
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    name.starts_with('.') && !name[1..].contains('.') && name != ".envrc"
}

fn dedup(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    paths.into_iter().filter(|path| seen.insert(path.clone())).collect()
}

/// The files of a folder of the agent's settings (its hooks, commands, plugins), three folders deep and 256 at most: each
/// the machine's path, the agent's, and how many @files deep it was reached (none)
fn files_in(source: &Path, place: &Path) -> Vec<(PathBuf, PathBuf, usize)> {
    let mut found = Vec::new();
    let mut stack = vec![(source.to_path_buf(), place.to_path_buf(), 0)];
    while let Some((at, seen, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&at) else { continue };
        for entry in entries.flatten() {
            if found.len() >= 256 {
                return found;
            }
            let Ok(kind) = entry.file_type() else { continue };
            let (path, inside) = (entry.path(), seen.join(entry.file_name()));
            if kind.is_dir() && depth < 3 {
                stack.push((path, inside, depth + 1));
            } else if kind.is_file() {
                found.push((path, inside, 0));
            }
        }
    }
    found
}

/// The links in a folder of the agent's settings, as deep as files_in looks: each the machine's path and the agent's
fn links_in(source: &Path, place: &Path) -> Vec<(PathBuf, PathBuf)> {
    let mut found = Vec::new();
    let mut stack = vec![(source.to_path_buf(), place.to_path_buf(), 0)];
    while let Some((at, seen, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&at) else { continue };
        for entry in entries.flatten() {
            if found.len() >= 256 {
                return found;
            }
            let Ok(kind) = entry.file_type() else { continue };
            let (path, inside) = (entry.path(), seen.join(entry.file_name()));
            if kind.is_symlink() {
                found.push((path, inside));
            } else if kind.is_dir() && depth < 3 {
                stack.push((path, inside, depth + 1));
            }
        }
    }
    found
}

/// The folders on the way to PLACE from the place of the agent's own that holds it (its folder, a second place it may
/// write), each the machine's path and the agent's: each is made a mount of its own, so that none can be moved away and made
/// again with what the agent wrote. A link on the way stops the launch, since a mount cannot hold a link: the agent could
/// change it to lead to its own file, which a later session outside the sandbox would run
fn way_to(held: &[(PathBuf, PathBuf)], place: &Path) -> Result<Vec<(PathBuf, PathBuf)>, String> {
    let Some((source, dest)) = held.iter().filter(|(_, dest)| place.starts_with(dest) && place != dest).max_by_key(|(_, dest)| dest.components().count()) else {
        return Ok(Vec::new());
    };
    let Ok(rest) = place.strip_prefix(dest) else { return Ok(Vec::new()) };
    let parts: Vec<Component> = rest.components().collect();
    let (mut host, mut seen) = (source.clone(), dest.clone());
    let mut folders = Vec::new();
    for (number, part) in parts.iter().enumerate() {
        host.push(part);
        seen.push(part);
        if std::fs::symlink_metadata(&host).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(format!(
                "{} is a link inside the agent's own folder, which a sandbox cannot hold read-only: the agent could change where it leads, and a later session outside the sandbox would run or read that. Put the file or folder itself in its place, then start again",
                seen.display()
            ));
        }
        if number + 1 < parts.len() {
            folders.push((host.clone(), seen.clone()));
        }
    }
    Ok(folders)
}

/// The first link at PATH, or on the way to it from BASE, where PATH lies in BASE: a place an earlier sandboxed launch could
/// write (the project, its repository's folder, the agent's own). A mount cannot hold a link, and one the agent left there
/// would be mounted where it leads: bubblewrap follows a link on the way to either end of a bind (seen with 0.13.1 on
/// 2026-12-23: a folder bound through such a link is put over the empty folder that hides the place it leads to; a link at the
/// very end it refuses itself, "Can't mount on symlink destination", which older ones did not).
/// This look and bubblewrap's mount are two moments (the second and third reviews of audit 2026-12-23, seen there with real
/// bubblewrap). With one sandbox at a time nothing can write in between, since its processes end with it; a second sandbox
/// running in the same project, or on the same agent's folder, can put the link there after the look. That is caught from
/// inside, before the command starts: `planned` notes what each source is with no link followed, and `mounted` holds every
/// mount to it (bubblewrap takes paths, and a descriptor given with --bind-fd it turns back into one, so it cannot be told
/// to bind what was looked at). What that leaves is written there
fn link_on(base: &Path, path: &Path) -> Option<PathBuf> {
    let rest = path.strip_prefix(base).ok()?;
    let mut at = base.to_path_buf();
    for part in rest.components() {
        at.push(part);
        if std::fs::symlink_metadata(&at).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Some(at);
        }
    }
    None
}

/// A repository's submodules keep a repository of their own, with its hooks and settings, under modules/
fn walk_modules(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), 0)];
    while let Some((at, depth)) = stack.pop() {
        if depth > 6 || found.len() > 400 {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&at) else { continue };
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let path = entry.path();
            if path.join("config").is_file() && path.join("HEAD").exists() {
                found.extend([path.join("hooks"), path.join("config")]);
                // A submodule's own modules is never read through a link: it is named instead, which stops the launch (recipe)
                let nested = path.join("modules");
                if std::fs::symlink_metadata(&nested).is_ok_and(|meta| meta.file_type().is_symlink()) {
                    found.push(nested);
                } else {
                    stack.push((nested, depth + 1));
                }
            } else {
                stack.push((path, depth + 1));
            }
        }
    }
    Ok(found)
}

// --- Running it --------------------------------------------------------------------------------------------------------

/// The launch's folder, in the account's cache, removed when it ends; one a launch that was killed left is taken away by the next
pub fn runs_dir(home: &Path) -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME").filter(|dir| !dir.is_empty()).map(PathBuf::from).unwrap_or_else(|| home.join(".cache"));
    base.join("amethystora/agent-sandbox")
}

/// The launches that are alive, each with the mark it holds: a file under a lock (flock) that goes when take_back is called
/// or, by itself, when this process ends however it ends. So a launch that was killed counts as dead with nothing to tidy,
/// and nothing here asks what the launch runs under (bubblewrap, a container)
static ALIVE: Mutex<Vec<(PathBuf, std::fs::File)>> = Mutex::new(Vec::new());

/// Where a launch's mark is: the path of its folder again, under the account's runtime folder. No sandbox sees that folder
/// (its /run is its own), so nothing in one can hold a mark, or the lock beside it, and stop every other launch
fn mark_of(run: &Path) -> PathBuf {
    crate::history::sessions_dir().with_file_name("agent-sandbox").join(run.strip_prefix("/").unwrap_or(run))
}

/// The descriptor of a launch's mark, for what must keep it alive until its container is gone (container.rs's watcher)
pub(crate) fn mark_fd(run: &Path) -> Option<std::os::fd::RawFd> {
    ALIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).iter().find(|(path, _)| path == run).map(|(_, file)| std::os::fd::AsRawFd::as_raw_fd(file))
}

fn flock(file: &std::fs::File, how: libc::c_int) -> bool {
    unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(file), how) == 0 }
}

/// Whether the launch whose mark this is is alive: its process still holds the lock. A mark nobody holds is taken away
fn held(mark: &Path) -> bool {
    let Ok(file) = std::fs::OpenOptions::new().write(true).open(mark) else { return false };
    if flock(&file, libc::LOCK_EX | libc::LOCK_NB) {
        let _ = std::fs::remove_file(mark);
        return false;
    }
    true
}

/// The lock of the launches that share RUN's folder of runs, held only while one of them looks at which are alive and makes
/// or takes back what they share (begin, prepare, take_back): a few milliseconds, never while an agent runs. Waited for ten
/// seconds at most, since a launcher stopped in the middle would otherwise stop every other
fn runs_lock(run: &Path) -> Result<std::fs::File, String> {
    let path = mark_of(run).with_file_name("lock");
    let open = || {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path.parent().unwrap_or(Path::new("/")))?;
        std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(&path)
    };
    let file = open().map_err(|error| format!("{}: {error}: without it the sandboxes of this account cannot be told apart, so nothing starts", path.display()))?;
    for _ in 0..200 {
        if flock(&file, libc::LOCK_EX | libc::LOCK_NB) {
            return Ok(file);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err(format!("{} stayed locked by another launch for ten seconds, so nothing starts: try again", path.display()))
}

/// Whether a launch other than RUN's, of those that share its folder of runs, is alive
fn others(run: &Path) -> bool {
    let own = mark_of(run);
    let Some(Ok(entries)) = own.parent().map(std::fs::read_dir) else { return false };
    entries.flatten().any(|entry| entry.path() != own && entry.file_name() != "lock" && held(&entry.path()))
}

/// The launch of RUN counts as alive from here, until take_back or the end of this process, and what dead launches left is
/// taken away. agent_run calls it before the recipe is made, so that what the recipe finds there (another launch's empty
/// placeholder, which the recipe then only binds) is not taken back before it is mounted, and so that a killed launch's
/// leftovers are gone before the recipe looks (the third review of audit 2026-12-23: its folder's name was bound, not there);
/// prepare calls it too, for a caller that did not
pub fn begin(run: &Path) -> Result<(), String> {
    let mut alive = ALIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if alive.iter().any(|(path, _)| path == run) {
        return Ok(());
    }
    let _lock = runs_lock(run)?;
    let mark = mark_of(run);
    let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(&mark).map_err(|error| format!("{}: {error}", mark.display()))?;
    if !flock(&file, libc::LOCK_EX | libc::LOCK_NB) {
        return Err(format!("{} is held by another process, so this launch cannot be told from it and nothing starts", mark.display()));
    }
    alive.push((run.to_path_buf(), file));
    drop(alive);
    sweep(run);
    Ok(())
}

/// What the dead launches beside RUN's left, under the runs' lock: their folders always (a layer holds what was fetched), the
/// empty placeholders they made only when no other launch is alive, which may have them mounted (take_back)
fn sweep(run: &Path) {
    let Some(Ok(entries)) = run.parent().map(std::fs::read_dir) else { return };
    let alone = !others(run);
    for path in entries.flatten().map(|entry| entry.path()).filter(|path| path != run) {
        let list = path.file_name().is_some_and(|name| name.to_string_lossy().starts_with("left-"));
        if list && path.is_file() {
            if alone {
                take(&path);
                let _ = std::fs::remove_file(&path);
            }
        } else if !list && !held(&mark_of(&path)) {
            if alone {
                take(&path.join("made"));
            } else {
                leave(&path);
            }
            remove_run(&path);
        }
    }
}

/// A layer of the launch's own over PLACE, read from SOURCE (bubblewrap's --overlay, 0.10): what the agent writes there goes
/// to the launch's own folder on disk, never to memory (a build fetches gigabytes), and is removed with that folder when the
/// launch ends. The upper and work folders are made first, on one filesystem as overlayfs needs, and empty. (unverified: that
/// bubblewrap mounts it with userxattr in the user namespace on the home's filesystem, as it does --tmp-overlay; the lab says)
fn layer(recipe: &mut Recipe, run: &Path, source: &Path, place: &Path) {
    let at = run.join("layers").join(recipe.layers.len().to_string());
    let (upper, work) = (at.join("upper"), at.join("work"));
    recipe.make.push(Make::Dir(upper.clone()));
    recipe.make.push(Make::Dir(work.clone()));
    recipe.args.extend(["--overlay-src".into(), s(source), "--overlay".into(), s(&upper), s(&work), s(place)]);
    recipe.layers.push(place.to_path_buf());
}

/// The launch's folder taken away whole: overlayfs leaves a folder of mode 0 in each work folder, which remove_dir_all cannot
/// read, so every folder in it is made the account's to open first (all of it is the account's own, never a link followed)
pub(crate) fn remove_run(run: &Path) {
    let mut stack = vec![run.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if !std::fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        let _ = std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                stack.push(entry.path());
            }
        }
    }
    let _ = std::fs::remove_dir_all(run);
}

/// The launch of RUN is over: the empty folders and files it made, as it noted them, are taken away while still empty, but
/// only when no other launch is alive. Another launch that found one there bound it read-only (~/.claude/hooks, a project's
/// .claude, .git/hooks), and removing a folder takes every mount on it in every other sandbox with it: that sandbox could
/// then make the folder again and write in it, in another project too, with no race to win (the third review of audit
/// 2026-12-23, seen with the published binary). So while another is alive the list is left beside the runs' folders, and the
/// last launch to end, or the next to start, takes it back (sweep). The caller removes the launch's folder after, as before
pub(crate) fn take_back(run: &Path) {
    ALIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).retain(|(path, _)| path != run);
    let _ = std::fs::remove_file(mark_of(run));
    // With no lock nothing is known of the others: as if one were alive
    match runs_lock(run) {
        Ok(_lock) if !others(run) => {
            take(&run.join("made"));
            sweep(run);
        }
        _ => leave(run),
    }
}

/// A launch's list of what it made, kept beside the runs' folders for the launch that finds no other alive
fn leave(run: &Path) {
    let made = run.join("made");
    if let (true, Some(runs), Some(name)) = (std::fs::metadata(&made).is_ok_and(|meta| meta.len() > 0), run.parent(), run.file_name()) {
        let _ = std::fs::rename(&made, runs.join(format!("left-{}", name.to_string_lossy())));
    }
}

/// What a list names, taken away while still empty
fn take(list: &Path) {
    for line in std::fs::read_to_string(list).unwrap_or_default().lines() {
        match std::fs::symlink_metadata(line) {
            Ok(meta) if meta.is_file() && meta.len() == 0 => {
                let _ = std::fs::remove_file(line);
            }
            Ok(meta) if meta.is_dir() => {
                let _ = std::fs::remove_dir(line);
            }
            _ => {}
        }
    }
}

/// Makes what the recipe needs: its folders and files where they are not there, the launch's folder and its copies
pub fn prepare(recipe: &Recipe, run: &Path) -> Result<(), String> {
    let folder = |path: &Path| std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path).map_err(|error| format!("{}: {error}", path.display()));
    // Alive before anything is made, and one launch at a time makes what several share: the one that makes a placeholder
    // notes it, the others find it there
    begin(run)?;
    let _lock = runs_lock(run)?;
    folder(&run.join("tmp"))?;
    folder(&run.join("var-tmp"))?;
    folder(&run.join("copies"))?;
    std::fs::set_permissions(run.join("tmp"), std::os::unix::fs::PermissionsExt::from_mode(0o1777)).map_err(|error| error.to_string())?;
    let mut made = String::new();
    for make in &recipe.make {
        match make {
            Make::Dir(path) => folder(path)?,
            Make::Placeholder(path) => {
                if std::fs::symlink_metadata(path).is_err() {
                    folder(path)?;
                    made.push_str(&format!("{}\n", path.display()));
                }
            }
            Make::PlaceholderFile(path) => {
                if std::fs::symlink_metadata(path).is_err() {
                    if let Some(parent) = path.parent() {
                        folder(parent)?;
                    }
                    std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(path).map_err(|error| format!("{}: {error}", path.display()))?;
                    made.push_str(&format!("{}\n", path.display()));
                }
            }
            Make::File(path, contents) => {
                if std::fs::symlink_metadata(path).is_err() {
                    if let Some(parent) = path.parent() {
                        folder(parent)?;
                    }
                    let mut file = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(path)
                        .map_err(|error| format!("{}: {error}", path.display()))?;
                    std::io::Write::write_all(&mut file, contents.as_bytes()).map_err(|error| error.to_string())?;
                }
            }
        }
    }
    std::fs::write(run.join("made"), made).map_err(|error| error.to_string())?;
    for (source, copy) in &recipe.copies {
        std::fs::copy(source, copy).map_err(|error| format!("{}: {error}", source.display()))?;
        std::fs::set_permissions(copy, std::os::unix::fs::PermissionsExt::from_mode(0o600)).map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// The command line, as a shell would need it, for `show`
pub fn command_line(recipe: &Recipe, command: &[String]) -> String {
    let mut words = vec![BWRAP.to_string()];
    words.extend(recipe.args.iter().cloned());
    words.push("--".into());
    words.extend(command.iter().cloned());
    words.iter().map(|word| crate::history::quote(word)).collect::<Vec<_>>().join(" ")
}

static CHILD: AtomicI32 = AtomicI32::new(0);

// Only what a signal handler may do: the person's Stop (SIGTERM to this runner) ends the sandbox's first process, which takes
// everything in it (bubblewrap's --die-with-parent)
extern "C" fn pass_on(signal: libc::c_int) {
    let child = CHILD.load(Ordering::SeqCst);
    if child > 0 {
        unsafe { libc::kill(child, signal) };
    }
}

/// The session's file in the account's runtime folder, for the pill, `ame agent profile running` and Stop: the tool server
/// inside a sandbox cannot see that folder, so the runner writes it, under its own process number
fn session_file(row: &Value) -> Option<PathBuf> {
    let dir = crate::history::sessions_dir();
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).ok()?;
    let path = dir.join(crate::history::host_pid().to_string());
    let mut file = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&path).ok()?;
    std::io::Write::write_all(&mut file, format!("{row}\n").as_bytes()).ok()?;
    Some(path)
}

/// The session's file of a sandboxed launch
pub(crate) fn session_of(request: &Request) -> Option<PathBuf> {
    session_file(&json!({"pid": crate::history::host_pid(), "started": crate::history::now(), "agent": request.agent, "profile": request.profile,
        "sandboxed": request.mode.word(), "project": request.project.as_ref().map(|project| s(&project.top)), "now": null, "recent": []}))
}

/// What holds a launch's network closer than its list, and is told of a refusal. NAMED where its forwarder is out of the sandbox's
/// reach and says which program asks
pub(crate) fn keeper(request: &Request, named: bool, given: Vec<crate::guard::Given>, authority: Option<crate::opened::Authority>) -> std::sync::Arc<crate::guard::Keeper> {
    let name = request.run.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let project = request.project.as_ref().map(|project| project.top.as_path()).unwrap_or(&request.dir);
    let launch = crate::guard::Launch { agent: &request.agent, project, dir: &request.dir, home: &request.home, name: &name, named };
    crate::guard::Keeper::new(&launch, &request.allow, given, authority)
}

/// The launch's proxy to its list of hosts, listening on a socket of the launch's own
pub(crate) fn start_proxy(request: &Request, keeper: &std::sync::Arc<crate::guard::Keeper>) -> Result<(), String> {
    let socket = proxy_socket(request);
    if let Some(folder) = socket.parent() {
        let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(folder);
    }
    let _ = std::fs::remove_file(&socket);
    let listener = std::os::unix::net::UnixListener::bind(&socket).map_err(|error| format!("the sandbox's proxy could not listen ({error}), so nothing starts"))?;
    let list = keeper.clone();
    let proxy = amethystora_net_proxy::proxy::Proxy::system(
        Box::new(move || amethystora_net_proxy::proxy::Policy { allowed: list.hosts(), unlimited: true, ..Default::default() }),
        Box::new(|_| {}),
    )
    .guarded(std::sync::Arc::new(crate::guard::Held(keeper.clone())));
    proxy.max_connections.store(PROXY_CONNECTIONS, Ordering::Relaxed);
    std::thread::spawn(move || proxy.serve(listener));
    Ok(())
}

/// What the person is told when a sandboxed launch ends
pub(crate) fn warn(watched: &[PathBuf], git_before: Option<crate::gitguard::Snapshot>, request: &Request) {
    // A settings file the sandbox made in the project is the next plain launch's to read: said, never run or removed
    for path in watched.iter().filter(|path| std::fs::symlink_metadata(path).is_ok()) {
        eprintln!("The sandboxed agent made {}, which an agent reads when it next starts in this project, outside a sandbox: read it first.", path.display());
    }
    // So is a .git, a commondir or a repository's settings or hook it made or changed: git uses it at the next command there
    for line in git_before.map(|before| crate::gitguard::warnings(&before, request)).unwrap_or_default() {
        eprintln!("{line}");
    }
}

/// Runs COMMAND under the recipe: bubblewrap as a child, waited for, so that the launch's folder, the empty folders it made
/// and its session's file go when it ends. Its exit is the command's.
pub fn run(recipe: &Recipe, request: &Request, command: &[String]) -> Result<i32, String> {
    if !Path::new(BWRAP).exists() {
        return Err("bubblewrap is not there, so the agent cannot be held in a sandbox".into());
    }
    let filter = if request.mode == Mode::Profile {
        None
    } else {
        Some(std::fs::File::open(FILTER).map_err(|error| format!("the sandbox's filter {FILTER} cannot be read ({error}), so nothing starts"))?)
    };
    prepare(recipe, &request.run).inspect_err(|_| {
        take_back(&request.run);
        remove_run(&request.run);
    })?;
    let session = (request.mode != Mode::Profile).then(|| session_of(request)).flatten();
    // The network held to a list: the proxy listens on a socket of the launch's folder, which the recipe binds in, and the
    // command starts behind the forwarder that takes the sandbox's loopback to it
    let mut inside: Vec<String> = Vec::new();
    // What is mounted is looked at from inside before the command starts (planned, mounted): the list goes in by a descriptor
    let mounts = if request.mode == Mode::Profile {
        None
    } else {
        let list = request.run.join("mounts");
        let written = planned(recipe, request).and_then(|text| std::fs::write(&list, text + LIST_END).and_then(|_| std::fs::File::open(&list)).map_err(|error| format!("{}: {error}", list.display())));
        inside = vec![TOOLS.into(), "mounted".into(), MOUNTS_FD.to_string(), "--".into()];
        Some(written.inspect_err(|_| {
            take_back(&request.run);
            remove_run(&request.run);
        })?)
    };
    let keeper = request.hosts.as_ref().map(|_| keeper(request, false, Vec::new(), None));
    if let Some(keeper) = &keeper {
        start_proxy(request, keeper).inspect_err(|_| {
            take_back(&request.run);
            remove_run(&request.run);
        })?;
        inside.extend([TOOLS.into(), "net-shim".into(), PROXY_INSIDE.into(), "--".into()]);
    }
    let watched: Vec<PathBuf> = recipe.watched.iter().filter(|path| std::fs::symlink_metadata(path).is_err()).cloned().collect();
    // What git would read as settings or run as a hook, anywhere in the project, looked at again when the launch ends
    let git_before = crate::gitguard::snapshot(request);
    let mut child = Command::new(BWRAP);
    child.args(&recipe.args).arg("--").args(&inside).args(command);
    for (name, value) in &recipe.env {
        match value {
            Some(value) => child.env(name, value),
            None => child.env_remove(name),
        };
    }
    for (file, at) in [(&filter, FILTER_FD), (&mounts, MOUNTS_FD)] {
        let Some(file) = file else { continue };
        // Above both numbers first (it goes with exec): with descriptors the terminal left open, one of the two could be
        // at the other's number, or at its own, which dup2 then leaves to close
        let fd = unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(file), libc::F_DUPFD_CLOEXEC, FILTER_FD.max(MOUNTS_FD) + 1) };
        unsafe {
            child.pre_exec(move || {
                if libc::dup2(fd, at) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let spawned = child.spawn();
    // Ctrl+C and a closed terminal are the agent's to answer: this runner waits for it, and cleans up after. Ignored only once
    // the child is started, which would otherwise inherit the ignoring
    for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP] {
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
    let code = match spawned {
        Ok(mut process) => {
            CHILD.store(process.id() as i32, Ordering::SeqCst);
            unsafe { libc::signal(libc::SIGTERM, pass_on as extern "C" fn(libc::c_int) as libc::sighandler_t) };
            let status = process.wait();
            CHILD.store(0, Ordering::SeqCst);
            status.map(|status| status.code().unwrap_or_else(|| 128 + std::os::unix::process::ExitStatusExt::signal(&status).unwrap_or(1))).unwrap_or(1)
        }
        Err(error) => {
            take_back(&request.run);
            remove_run(&request.run);
            if let Some(path) = &session {
                let _ = std::fs::remove_file(path);
            }
            return Err(format!("bubblewrap did not start: {error}"));
        }
    };
    take_back(&request.run);
    remove_run(&request.run);
    if request.hosts.is_some() {
        let _ = std::fs::remove_file(proxy_socket(request));
    }
    if let Some(path) = &session {
        let _ = std::fs::remove_file(path);
    }
    warn(&watched, git_before, request);
    for line in keeper.map(|keeper| keeper.end()).unwrap_or_default() {
        eprintln!("{line}");
    }
    Ok(code)
}

// --- What was planned is what is mounted --------------------------------------------------------------------------------

/// PATH opened with no link followed anywhere on its way (openat2, RESOLVE_NO_SYMLINKS): what is there itself, as a
/// descriptor to look at, never to read
fn open_plain(path: &Path) -> std::io::Result<std::fs::File> {
    let name = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()))?;
    let how: [u64; 3] = [(libc::O_PATH | libc::O_CLOEXEC) as u64, 0, libc::RESOLVE_NO_SYMLINKS];
    let fd = unsafe { libc::syscall(libc::SYS_openat2, libc::AT_FDCWD, name.as_ptr(), how.as_ptr(), std::mem::size_of_val(&how)) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd as i32) })
}

/// The names in a folder, each with whether it is a folder, sorted: what a layer shows of the folder under it. None for a
/// folder too large to list twice at a launch
fn names_in(folder: &std::fs::File) -> Option<Vec<String>> {
    let entries = std::fs::read_dir(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(folder))).ok()?;
    let mut names = Vec::new();
    for entry in entries.flatten() {
        if names.len() == 4096 {
            return None;
        }
        let kind = if entry.file_type().is_ok_and(|kind| kind.is_dir()) { 'd' } else { 'f' };
        names.push(format!("{kind}{}", entry.file_name().to_string_lossy()));
    }
    names.sort();
    Some(names)
}

/// The mounts a recipe makes, in its order: what kind (b a bind, o a layer, t a memory folder, x another), its source on
/// the machine and where it is seen
fn mounts_of(args: &[String]) -> Vec<(char, Option<&str>, &str)> {
    let mut mounts = Vec::new();
    let (mut at, mut lower) = (0, None);
    // With no slash at its end (~/.cache/opencode/ in the table), as the table of mounts writes a place
    let word = |at: usize| args.get(at).map(|word| word.trim_end_matches('/')).map(|word| if word.is_empty() { "/" } else { word });
    while at < args.len() {
        match args[at].as_str() {
            "--bind" | "--ro-bind" | "--bind-try" | "--ro-bind-try" | "--dev-bind" | "--dev-bind-try" => {
                mounts.extend(word(at + 2).map(|place| ('b', word(at + 1), place)));
                at += 3;
            }
            "--overlay-src" => {
                lower = word(at + 1);
                at += 2;
            }
            "--overlay" => {
                mounts.extend(word(at + 3).map(|place| ('o', lower.take(), place)));
                at += 4;
            }
            kind @ ("--tmpfs" | "--proc" | "--dev" | "--mqueue") => {
                mounts.extend(word(at + 1).map(|place| (if kind == "--tmpfs" { 't' } else { 'x' }, None, place)));
                at += 2;
            }
            _ => at += 1,
        }
    }
    mounts
}

/// The list `mounted` checks inside, made once everything is prepared: one record for each mount of the recipe at or below
/// a place the agent can write (the project, its repository, its own folder, what was allowed), where an agent that is
/// running in another sandbox on the same place can put a link between the recipe's look (link_on, way_to) and
/// bubblewrap's mount (the second and third reviews of audit 2026-12-23: 919 of 3110 launches beside such an agent wrote
/// ~/.config/autostart). A bind's source is opened here with no link followed, and what it is (device and inode) noted;
/// a layer's source so too, and the names in it. A record is: kind, device, inode, how many mounts the recipe makes at
/// that very place, the place, then for a layer the count of names and each name; every field ends with a NUL.
/// A mount that a later one covers (at the same place or above it) is not seen from inside: only that it is in the
/// table of mounts is asked (kind c). The launch's own files (its copies) are not the agent's to change and are read plainly
fn planned(recipe: &Recipe, request: &Request) -> Result<String, String> {
    let mounts = mounts_of(&recipe.args);
    let mut text = String::new();
    // The project, its repository and what was allowed are real paths already: a link on the way there was put there since.
    // On the way to the agent's own folder it is the person's (~/.config or ~/.cache kept on another disk), and followed:
    // the BELOW last parts of PATH are the agent's to change, the ones before them are not
    let real: Vec<&PathBuf> = request.project.iter().flat_map(|project| std::iter::once(&project.top).chain(&project.common)).chain(request.allow.iter().filter_map(|permission| match permission {
        Permission::Write(path) => Some(path),
        _ => None,
    })).collect();
    let led = |path: &Path, below: usize| -> PathBuf {
        let above = path.ancestors().nth(below + 1).unwrap_or(Path::new("/"));
        std::fs::canonicalize(above).map(|led| led.join(path.strip_prefix(above).unwrap_or(path))).unwrap_or_else(|_| path.to_path_buf())
    };
    for (index, (kind, source, place)) in mounts.iter().enumerate() {
        let path = Path::new(place);
        let Some(root) = recipe.writable.iter().filter(|root| path.starts_with(root)).min_by_key(|root| root.components().count()) else { continue };
        let rest = path.strip_prefix(root).unwrap_or(Path::new(""));
        let below = (!real.contains(&root)).then(|| rest.components().count());
        let shown = below.map(|below| led(path, below)).unwrap_or_else(|| path.to_path_buf());
        let count = mounts.iter().filter(|(_, _, other)| other == place).count();
        let covered = mounts[index + 1..].iter().any(|(_, _, later)| path.starts_with(later));
        let mut record = |kind: char, dev: u64, ino: u64| text.push_str(&format!("{kind}\0{dev}\0{ino}\0{count}\0{}\0", shown.display()));
        let (Some(source), false) = (source.filter(|_| *kind == 'b' || *kind == 'o'), covered) else {
            record(if covered || *kind == 'x' { 'c' } else { *kind }, 0, 0);
            continue;
        };
        let source = Path::new(source);
        let source = &below.filter(|_| !source.starts_with(&request.run)).map(|below| led(source, if source.ends_with(rest) { below } else { 0 })).unwrap_or_else(|| source.to_path_buf());
        let seen = if source.starts_with(&request.run) { std::fs::File::open(source) } else { open_plain(source) };
        let seen = seen.map_err(|error| {
            format!(
                "{}, which the sandbox mounts, could not be opened with no link followed ({error}): a link on its way, put there since the launch looked, would have another place mounted. \
                 Look at it, and at any other agent running in this project or on this agent's folder, then start the agent again",
                source.display()
            )
        })?;
        let meta = seen.metadata().map_err(|error| format!("{}: {error}", source.display()))?;
        let (dev, ino) = (std::os::unix::fs::MetadataExt::dev(&meta), std::os::unix::fs::MetadataExt::ino(&meta));
        record(*kind, dev, ino);
        if *kind == 'o' {
            match names_in(&seen) {
                Some(names) => text.push_str(&format!("{}\0{}", names.len(), names.iter().map(|name| format!("{name}\0")).collect::<String>())),
                None => text.push_str("-\0"),
            }
        }
    }
    Ok(text)
}

/// The table of mounts as /proc/self/mountinfo gives it: each mount's place and kind of filesystem by its number, and how
/// many mounts are at each place
fn mount_table(text: &str) -> (BTreeMap<String, (String, String)>, BTreeMap<String, usize>) {
    let (mut by_id, mut at) = (BTreeMap::new(), BTreeMap::new());
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let Some(dash) = fields.iter().position(|field| *field == "-") else { continue };
        let (Some(id), Some(point), Some(kind)) = (fields.first(), fields.get(4), fields.get(dash + 1)) else { continue };
        // A space, a tab, a line break and a backslash in a path are written \040, \011, \012 and \134
        let mut place = Vec::new();
        let bytes = point.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            let octal = bytes.get(index + 1..index + 4).filter(|_| bytes[index] == b'\\').and_then(|digits| u8::from_str_radix(std::str::from_utf8(digits).ok()?, 8).ok());
            place.push(octal.unwrap_or(bytes[index]));
            index += if octal.is_some() { 4 } else { 1 };
        }
        let place = String::from_utf8_lossy(&place).into_owned();
        *at.entry(place.clone()).or_insert(0) += 1;
        by_id.insert(id.to_string(), (place, kind.to_string()));
    }
    (by_id, at)
}

/// Whether what is mounted is what `planned` listed, by TABLE (this sandbox's /proc/self/mountinfo). For each place: the
/// table has as many mounts there as the recipe made (one that went where a link led is missing); and, where it is not
/// covered, the place opens with no link followed, the mount it is on is mounted at that very place, and it is what was
/// noted outside: the same device and inode for a bind (a source read through a link is another), a layer for a layer,
/// showing the names its source had
fn mounts_are(list: &str, table: &str) -> Result<(), String> {
    let (by_id, at) = mount_table(table);
    let mut fields = list.split('\0');
    while let (Some(kind), Some(dev), Some(ino), Some(count), Some(place)) = (fields.next(), fields.next(), fields.next(), fields.next(), fields.next()) {
        let names: Option<Vec<&str>> = match if kind == "o" { fields.next() } else { None } {
            None | Some("-") => None,
            Some(count) => Some(fields.by_ref().take(count.parse().map_err(|_| "the list of mounts cannot be read".to_string())?).collect()),
        };
        if at.get(place).copied().unwrap_or(0) < count.parse().unwrap_or(usize::MAX) {
            return Err(format!("{place} is not mounted where the sandbox planned it"));
        }
        if kind == "c" {
            continue;
        }
        let seen = open_plain(Path::new(place)).map_err(|error| format!("{place} cannot be opened with no link followed ({error})"))?;
        let number = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", std::os::fd::AsRawFd::as_raw_fd(&seen))).unwrap_or_default();
        let number = number.lines().find_map(|line| line.strip_prefix("mnt_id:")).map(str::trim).unwrap_or_default();
        let Some((point, filesystem)) = by_id.get(number) else { return Err(format!("the mount {place} is on is not in the table of mounts")) };
        if point != place {
            return Err(format!("{place} is not a mount of its own: what was to be mounted there went elsewhere"));
        }
        let meta = seen.metadata().map_err(|error| format!("{place}: {error}"))?;
        let same = match kind {
            "b" => dev == std::os::unix::fs::MetadataExt::dev(&meta).to_string() && ino == std::os::unix::fs::MetadataExt::ino(&meta).to_string(),
            "o" => filesystem == "overlay" && names.is_none_or(|names| names_in(&seen).is_some_and(|inside| names.iter().all(|name| inside.iter().any(|own| own == name)) && (!names.is_empty() || inside.is_empty()))),
            "t" => filesystem == "tmpfs",
            _ => false,
        };
        if !same {
            return Err(format!("{place} is not what the sandbox planned to mount there"));
        }
    }
    Ok(())
}

/// "amethystora-agent-tools mounted FD -- COMMAND...", the first thing run inside a sandbox: looks at what is mounted
/// against the list on FD (planned, mounts_are), and only then becomes the command. A launch looks at the project for
/// links before bubblewrap mounts, and those are two moments: an agent already running in another sandbox on the same
/// project, or on the same agent's folder, can put a link there in between, and the mount is then made where the link
/// leads, or from it. That is seen here, after the last mount and before anything of the agent's runs, and nothing starts.
/// Where this stops: a place the recipe mounts twice is looked at once (a worktree's repository outside the project, which
/// no sandbox can move); a layer's source is known by the names in it, not by what it is; and a file held read-only that
/// a program outside replaces by a rename (git config, an editor's save) is the old file's mount, not the new file's
/// (the manual says both)
pub fn mounted(args: &[String]) -> i32 {
    let (Some(fd), Some("--"), Some(program)) = (args.first().and_then(|fd| fd.parse::<i32>().ok()), args.get(1).map(String::as_str), args.get(2)) else {
        eprintln!("usage: amethystora-agent-tools mounted FD -- COMMAND...");
        return 64;
    };
    let mut list = String::new();
    let read = std::io::Read::read_to_string(&mut unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) }, &mut list);
    let checked = read.map_err(|error| format!("the list of its mounts cannot be read ({error})")).and_then(|_| {
        let table = std::fs::read_to_string("/proc/self/mountinfo").map_err(|error| format!("/proc/self/mountinfo: {error}"))?;
        mounts_are(list.strip_suffix(LIST_END).ok_or("the list of its mounts is not whole")?, &table)
    });
    if let Err(why) = checked {
        eprintln!(
            "The sandbox was not made as planned, so nothing was started: {why}. Something changed that path while the sandbox was being made: another agent running in \
             this project or on this agent's folder, or a program that saved the file at that moment. Look at that path, and at what an agent there is doing, then start again"
        );
        return 2;
    }
    let error = Command::new(program).args(&args[3..]).exec();
    eprintln!("{program}: {error}");
    127
}

/// "amethystora-agent-tools net-shim SOCKET -- COMMAND...", inside a sandbox whose network is held to a list: takes the
/// sandbox's loopback port to the proxy's socket, then runs the command and waits for it. With no forwarder nothing runs.
pub fn net_shim(args: &[String]) -> i32 {
    let (Some(socket), Some("--"), Some(program)) = (args.first(), args.get(1).map(String::as_str), args.get(2)) else {
        eprintln!("usage: amethystora-agent-tools net-shim SOCKET -- COMMAND...");
        return 64;
    };
    if let Err(error) = amethystora_net_proxy::shim::listen(socket, SHIM_PORT) {
        eprintln!("the sandbox's way to its list of hosts could not be set up ({error}), so nothing starts");
        return 2;
    }
    let spawned = Command::new(program).args(&args[3..]).spawn();
    // Ctrl+C is the command's to answer; this waits for it (ignored only once it is started, or it would inherit that)
    for signal in [libc::SIGINT, libc::SIGQUIT] {
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
    match spawned.and_then(|mut child| child.wait()) {
        Ok(status) => status.code().unwrap_or_else(|| 128 + std::os::unix::process::ExitStatusExt::signal(&status).unwrap_or(1)),
        Err(error) => {
            eprintln!("{program}: {error}");
            127
        }
    }
}

// --- What a launch gets ----------------------------------------------------------------------------------------------------

/// What `agent-run` was asked for
#[derive(Debug, Clone, Default)]
pub struct Asked {
    pub agent: String,
    pub profile: Option<String>,
    /// open, closed, container, no, or None for the folder's rule; run is `ame agent sandbox run`: the folder's container where
    /// its rule is one, else an open sandbox
    pub sandbox: Option<String>,
    pub dir: Option<PathBuf>,
    /// list or none for this launch, or None for the folder's rule
    pub network: Option<String>,
    /// `ame agent sandbox shell`: the person's own shell in the folder's container, with the home its agents have
    pub shell: bool,
}

/// The decision for one launch, worked out when it starts and belonging to it alone
#[derive(Debug, Clone)]
pub struct Plan {
    pub request: Request,
    pub why: &'static str,
    /// Whether anything is wrapped: a sandbox, or a way-2 profile
    pub wrapped: bool,
}

impl Plan {
    pub fn json(&self, table: &Table) -> Value {
        let request = &self.request;
        // A container's agent signs in inside it, once for its volume: the home's login, or the Vault's, is never given to it
        let login = table.agents.get(&request.agent).filter(|_| request.mode != Mode::Container).and_then(|paths| paths.logins.first()).map(|login| {
            let root = agents::profile_root(&request.home, &request.profile);
            s(root.join(login).strip_prefix(&request.home).unwrap_or(Path::new(login)))
        });
        json!({
            "agent": request.agent,
            "profile": request.profile,
            "why": self.why,
            "sandbox": (request.mode != Mode::Profile).then(|| request.mode.word()),
            "project": request.project.as_ref().map(|project| s(&project.top)),
            "allow": request.allow.iter().map(Permission::word).collect::<Vec<_>>(),
            "network": if request.mode == Mode::Profile { Value::Null } else if request.offline { json!("none") } else if request.hosts.is_some() { json!("list") }
                else if request.place.as_ref().is_some_and(|place| place.fenced) { json!("internet") } else { json!("open") },
            "image": request.place.as_ref().and_then(|place| place.image.clone()),
            "volume": request.place.as_ref().and_then(|place| place.volume.clone()),
            // A container given a profile of this computer's: its login is a file in the profile's folder, which the launcher
            // checks is not in the Vault, since what the Vault gives a command never reaches a container
            "given_login": request.place.as_ref().and_then(|place| place.profile.as_ref()).and_then(|name| {
                let login = table.agents.get(&request.agent)?.logins.first()?;
                Some(s(agents::profile_root(&request.home, name).join(login).strip_prefix(&request.home).unwrap_or(Path::new(login))))
            }),
            "memory": request.place.as_ref().filter(|place| place.profile.is_some()).map(|place| if place.shared_memory { "shared" } else { "isolated" }),
            "limits": request.place.as_ref().map(|place| place.limits.json()),
            "hosts": request.hosts,
            "wrapped": self.wrapped,
            "login": login,
            "env": agents::environment(table, &request.home, &request.agent, &request.profile).into_iter().filter(|_| request.mode != Mode::Container)
                .filter_map(|(name, value)| value.map(|value| (name, Value::String(value)))).collect::<serde_json::Map<_, _>>(),
        })
    }
}

/// The folder's sandbox rule, if it has one: its mode and what it was allowed
pub fn rule_of(home: &Path, dir: &Path) -> Result<Option<(String, Mode, Vec<Permission>)>, String> {
    Ok(rule_with_network(home, dir)?.map(|(folder, mode, allow, _)| (folder, mode, allow)))
}

/// The same, with whether the rule holds the network to a list
pub fn rule_with_network(home: &Path, dir: &Path) -> Result<Option<(String, Mode, Vec<Permission>, bool)>, String> {
    let map = Map::read(&agents::sandbox_map_path())?;
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let Some((folder, rule)) = map.find(&dir) else { return Ok(None) };
    if rule.get("mode").and_then(Value::as_str) == Some("off") {
        return Ok(None);
    }
    let mode = rule.get("mode").and_then(Value::as_str).and_then(Mode::parse).unwrap_or(Mode::Open);
    let allow = rule
        .get("allow")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).map(|text| Permission::stored(text, home, folder)).collect::<Result<Vec<_>, _>>())
        .transpose()
        .map_err(|why| format!("{}: {why}", agents::sandbox_map_path().display()))?
        .unwrap_or_default();
    Ok(Some((folder.to_string(), mode, allow, rule.get("network").and_then(Value::as_str) == Some("list"))))
}

/// The hosts a sandbox held to a list may reach: the shipped ones for its agent and for everyone, and the folder's own
pub fn hosts_for(agent: &str, allow: &[Permission]) -> Vec<String> {
    let mut hosts = agents::network_hosts(agent);
    hosts.extend(allow.iter().flat_map(|permission| match permission {
        Permission::Network(site) => vec![site.host.clone()],
        Permission::Token { hosts, .. } => hosts.clone(),
        _ => Vec::new(),
    }));
    hosts.sort();
    hosts.dedup();
    hosts
}

/// Works out a launch: its profile, whether it is sandboxed and how, from what was asked, the terminal's pin, the folder's
/// rules and the administrator's SANDBOX
pub fn plan(table: &Table, asked: &Asked) -> Result<Plan, String> {
    let home = agents::real_home();
    if !agents::agent_name(&asked.agent) && asked.agent != agents::NO_AGENT {
        return Err(format!("{} is not an agent amethystora-agent offers", asked.agent));
    }
    let dir = match &asked.dir {
        Some(dir) => dir.clone(),
        None => std::env::current_dir().map_err(|error| error.to_string())?,
    };
    let dir = std::fs::canonicalize(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    let pin = std::env::var(agents::PIN).ok();
    let (mut profile, mut why) = if asked.agent == agents::NO_AGENT {
        (DEFAULT.to_string(), "no agent's")
    } else {
        agents::which(&home, asked.profile.as_deref(), pin.as_deref(), &dir)?
    };
    if profile != DEFAULT && !table.has_profiles(&asked.agent) {
        return Err(format!("{} has no profiles: it keeps its login in the keyring, which no folder isolates", agents::title(&asked.agent)));
    }
    let always = policy::Conf::read(Path::new(policy::CONF)).sandbox_always;
    let rule = rule_with_network(&home, &dir)?;
    let rule_list = rule.as_ref().is_some_and(|(_, _, _, list)| *list);
    let has_project = in_project(&dir, &home);
    let (mode, allow) = match asked.sandbox.as_deref() {
        Some("no") if always && has_project => {
            return Err("an administrator has every agent started in a project sandboxed on this machine (SANDBOX=always)".into());
        }
        Some("no") => (Mode::Profile, Vec::new()),
        Some(word) => {
            let ruled = matches!(rule, Some((_, Mode::Container, _, _)));
            let mode = match word {
                "run" => if ruled { Mode::Container } else { Mode::Open },
                word => Mode::parse(word).ok_or_else(|| format!("{word} is not a sandbox: open, closed or container"))?,
            };
            (mode, rule.map(|(_, _, allow, _)| allow).unwrap_or_default())
        }
        None => match rule {
            Some((_, mode, allow, _)) => (mode, allow),
            None if always && has_project => (Mode::Open, Vec::new()),
            None => (Mode::Profile, Vec::new()),
        },
    };
    // A command nobody has read (sandbox run) is given none of the folder's secrets
    let allow: Vec<Permission> = allow.into_iter().filter(|permission| asked.agent != agents::NO_AGENT || asked.shell || !matches!(permission, Permission::Secret { .. } | Permission::Token { .. })).collect();
    let project = if mode == Mode::Profile { None } else { Some(project_of(&dir, &home)?) };
    // Held to a list, or off, by the folder's rule or for this launch; never loosened by a launch
    let map = Map::read(&agents::sandbox_map_path())?;
    let rule_none = map.find(&dir).is_some_and(|(_, rule)| rule.get("network").and_then(Value::as_str) == Some("none"));
    let (offline, list) = match asked.network.as_deref() {
        Some("none") => (true, false),
        Some("list") => (rule_none, true),
        Some("open" | "internet") | None => (rule_none, rule_list),
        Some(word) => return Err(format!("{word} is not a network: open, internet, list or none")),
    };
    // The internet without the home network is a container's alone: bubblewrap shares this machine's network, where an account
    // can block nothing. A rule that asks for it is never loosened by starting in another mode
    let fenced = !offline && !list
        && (asked.network.as_deref() == Some("internet") || map.find(&dir).is_some_and(|(_, rule)| rule.get("network").and_then(Value::as_str) == Some("internet")));
    if fenced && matches!(mode, Mode::Open | Mode::Closed) {
        return Err("this folder's network is the internet without your home network, which only a container can hold, so nothing starts. Start it in one (ame agent sandbox use FOLDER container), or choose another network: ame agent sandbox network FOLDER open|list|none".into());
    }
    let offline = mode != Mode::Profile && offline;
    // A site only read, one kept for a program and a token's placeholder are held by a container's own proxy, and by nothing else
    if let Some(permission) = crate::guard::needs(&allow).filter(|_| mode != Mode::Profile && !offline && (mode != Mode::Container || !list)) {
        let folder = crate::history::quote(map.find(&dir).map(|(folder, _)| folder).unwrap_or("FOLDER"));
        return Err(format!(
            "this folder's rule has {}, which only a container held to a list can keep, so nothing starts. Make it one: ame agent sandbox use {folder} container, then ame agent sandbox network {folder} list. \
             Or take that away: ame agent sandbox disallow {folder} {}",
            permission.word(),
            crate::history::quote(&permission.word())
        ));
    }
    let hosts = (mode != Mode::Profile && list && !offline).then(|| hosts_for(&asked.agent, &allow));
    let place = match &project {
        Some(project) if mode == Mode::Container => {
            let place = crate::container::place_of(&map, &dir, &project.top)?;
            // The profile its rule gives it is the one it starts on, unless another was asked for, which it is then not given: an
            // agent on that one signs in inside, as in a container given none
            let given = place.profile.clone().filter(|_| table.has_profiles(&asked.agent));
            if let Some(name) = given.as_ref().filter(|_| asked.profile.is_none() && pin.as_ref().is_none_or(|pin| pin.is_empty())) {
                if !agents::exists(&home, name) {
                    return Err(format!("{}'s container is given the profile {name}, which is not there any more, so no agent starts there on another account. To give it none: ame agent sandbox profile {} none", place.folder, place.folder));
                }
                (profile, why) = (name.clone(), "its container's");
            }
            let place = crate::container::Place { profile: given.filter(|name| *name == profile), fenced, ..place };
            // A command nobody has read (sandbox run) is given a home of its own, thrown away with it, never the one where an
            // agent's login is
            Some(crate::container::Place { volume: place.volume.filter(|_| asked.agent != agents::NO_AGENT || asked.shell), ..place })
        }
        _ => None,
    };
    if asked.shell && place.is_none() {
        return Err("only a container has a home of its own to open a shell in: ame agent sandbox use FOLDER container".into());
    }
    let wrapped = mode != Mode::Profile || (profile != DEFAULT && matches!(table.agent(&asked.agent)?.way, Some(Way::Mount)));
    let run = runs_dir(&home).join(format!("{}-{}", std::process::id(), crate::history::new_id()));
    Ok(Plan {
        request: Request { agent: asked.agent.clone(), profile, mode, project, allow, home, uid: unsafe { libc::getuid() }, run, dir, hosts, offline, place },
        why,
        wrapped,
    })
}

/// What the person is told at the start of a sandboxed launch: the project, what is hidden, that the network is open
pub fn say(plan: &Plan) -> Vec<String> {
    let request = &plan.request;
    let Some(project) = &request.project else { return Vec::new() };
    let tilde = |path: &Path| match path.strip_prefix(&request.home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    };
    if let Some(place) = &request.place {
        return say_container(request, place, &tilde(&project.top));
    }
    let mut lines = vec![format!(
        "{} is sandboxed{} to {}: it can change this project and nothing else.",
        agents::title(&request.agent),
        if request.mode == Mode::Closed { ", closed," } else { "" },
        tilde(&project.top)
    )];
    lines.push(if request.mode == Mode::Closed {
        "It sees nothing of your home but the project, its own folder, the build caches and your toolchains.".into()
    } else {
        "Your keys and logins, the other agents' folders and the bus are hidden from it; the rest of your home it can only read.".into()
    });
    lines.push(match &request.hosts {
        Some(hosts) => format!(
            "The network is held to a list of {} hosts over HTTPS (its maker, the package registries, the code hosts): a program that uses no proxy reaches nothing, and this machine's own services (localhost) are out of reach. It can still send what it reads to an account on one of those hosts. Nothing in it can become root.",
            hosts.len()
        ),
        None if request.offline => "It has no network at all. Nothing in it can become root.".into(),
        None => "The network is open: it can still send what it reads. Nothing in it can become root.".into(),
    });
    for permission in request.allow.iter().filter(|permission| !matches!(permission, Permission::Port(_))) {
        lines.push(format!("This folder allows it more: {}", permission.word()));
    }
    lines
}

/// The same of a container: what it is given, since it has nothing else
fn say_container(request: &Request, place: &crate::container::Place, project: &str) -> Vec<String> {
    let mut lines = vec![format!(
        "{} is in a container: of this computer it sees {project} and nothing else but what is listed here.",
        if request.agent == agents::NO_AGENT { "This command" } else { agents::title(&request.agent) }
    )];
    lines.push(match (&place.volume, &place.profile) {
        (Some(volume), None) => format!("Its home is a volume of its own ({volume}), kept from one start to the next: an agent signs in there once."),
        (Some(volume), Some(profile)) => format!(
            "It uses your profile {profile}: its login, and its settings, which it cannot change. {} Its home is a volume of its own ({volume}).",
            if place.shared_memory { "It shares the profile's memory and conversations." } else { "Its memory and conversations are its own, apart from the profile's." }
        ),
        (None, _) => "Its home is empty, and goes with it when it ends.".into(),
    });
    lines.push(match &request.hosts {
        Some(hosts) => format!(
            "The network is held to a list of {} hosts over HTTPS (its maker, the package registries, the code hosts): a program that uses no proxy reaches nothing. It can still send what it reads to an account on one of those hosts.",
            hosts.len()
        ),
        None if request.offline => "It has no network at all: an agent whose model is not in the container cannot answer.".into(),
        None if place.fenced => "The internet is open to it, and your home network is not: not your router, a NAS or another device near you, nor this computer's own services. It can still send what it reads.".into(),
        None => "The network is open, but for this computer's own services (localhost): it can still send what it reads, and reach your local network.".into(),
    });
    lines.push(place.limits.say());
    for permission in &request.allow {
        let words = permission.word();
        lines.push(match permission {
            Permission::Port(_) if request.offline || request.hosts.is_some() => format!("{words} waits for the open network: a container held to a list, or with no network, has no port that leads to it."),
            Permission::Secret { variable, item } => format!("The Vault gives it {item}, as {variable}: it can read it, and send it wherever its network reaches."),
            Permission::Token { variable, item, hosts } => format!("It has a placeholder for {item} in {variable}. The token itself goes only into its requests to {}.", hosts.join(", ")),
            Permission::Network(site) if site.closer() => format!(
                "{} is {}{} here.",
                site.host,
                if site.read { "only read" } else { "reached" },
                site.by.as_ref().map(|by| format!(", by {by} alone")).unwrap_or_default()
            ),
            _ => format!("This folder allows it more: {words}"),
        });
    }
    lines
}

/// `amethystora-agent-tools agent-run --agent A [--profile P] [--sandbox open|closed|no] [--dir D] [--quiet] -- COMMAND...`
pub fn agent_run(args: &[String]) -> i32 {
    let Some(split) = args.iter().position(|arg| arg == "--") else {
        eprintln!("usage: amethystora-agent-tools agent-run --agent AGENT [--profile NAME] [--sandbox open|closed|container|no] [--dir DIR] -- COMMAND...");
        return 64;
    };
    let (options, command) = (&args[..split], &args[split + 1..]);
    if command.is_empty() {
        eprintln!("agent-run: there is no command");
        return 64;
    }
    let asked = match asked_of(options) {
        Ok(asked) => asked,
        Err(why) => {
            eprintln!("{why}");
            return 64;
        }
    };
    let quiet = options.iter().any(|arg| arg == "--quiet");
    let table = match Table::load() {
        Ok(table) => table,
        Err(why) => {
            eprintln!("{why}");
            return 70;
        }
    };
    let plan = match plan(&table, &asked) {
        Ok(plan) => plan,
        Err(why) => {
            eprintln!("{why}");
            return 2;
        }
    };
    let words = agents::session_words(&json!({"agent": plan.request.agent, "profile": plan.request.profile,
        "sandboxed": (plan.request.mode != Mode::Profile).then(|| plan.request.mode.word())}));
    // The terminal's title says the account and the sandbox of the agent running in it, fixed at its start
    if unsafe { libc::isatty(2) } == 1 {
        eprint!("\x1b]2;{}\x07", words.replace(['\x1b', '\x07'], ""));
        if !quiet {
            for line in say(&plan) {
                eprintln!("{line}");
            }
        }
    }
    // The agent's own key variables of the shell, which a launch on another profile is never given: said, so that a missing key
    // is not a mystery
    if !quiet {
        if let Some(line) = agents::withheld_words(&table, &plan.request.agent, &plan.request.profile) {
            eprintln!("{line}");
        }
    }
    if !plan.wrapped {
        // A profile of way 1, or the home's: nothing to wrap, only the environment
        let mut process = Command::new(&command[0]);
        process.args(&command[1..]);
        for (name, value) in agents::environment(&table, &plan.request.home, &plan.request.agent, &plan.request.profile) {
            match value {
                Some(value) => process.env(name, value),
                None => process.env_remove(name),
            };
        }
        let error = process.exec();
        eprintln!("{}: {error}", command[0]);
        return 127;
    }
    // Alive, and what a killed launch left taken away, before the recipe looks at what is there (begin)
    let not_started = |_: &String| take_back(&plan.request.run);
    let ended = begin(&plan.request.run).inspect_err(not_started).and_then(|_| {
        if plan.request.mode == Mode::Container {
            container_of(&table, &plan.request, command).inspect_err(not_started).and_then(|boxed| crate::container::run(boxed, &plan.request))
        } else {
            let made = recipe(&table, &plan.request).and_then(|mut recipe| {
                // The Vault asks for each now, once nothing else can stop the launch
                recipe.env.extend(crate::secrets::fetch(&plan.request.allow)?.into_iter().map(|(name, value)| (name, Some(value))));
                Ok(recipe)
            });
            made.inspect_err(not_started).and_then(|recipe| run(&recipe, &plan.request, command))
        }
    });
    match ended {
        Ok(code) => code,
        Err(why) => {
            eprintln!("{why}");
            2
        }
    }
}

/// A launch's container, with the name its commits carry and this process's environment
fn container_of(table: &Table, request: &Request, command: &[String]) -> Result<crate::container::Boxed, String> {
    let identity = request.project.as_ref().map(|project| crate::container::identity(&project.top)).unwrap_or_default();
    crate::container::boxed(table, request, command, identity, &|name| std::env::var(name).ok())
}

fn asked_of(options: &[String]) -> Result<Asked, String> {
    let mut asked = Asked::default();
    let mut at = 0;
    while at < options.len() {
        let value = || options.get(at + 1).cloned().ok_or_else(|| format!("{} needs a value", options[at]));
        match options[at].as_str() {
            "--agent" => asked.agent = value()?,
            "--profile" => asked.profile = Some(value()?),
            "--sandbox" => asked.sandbox = Some(value()?),
            "--dir" => asked.dir = Some(PathBuf::from(value()?)),
            "--network" => asked.network = Some(value()?),
            "--shell" => {
                asked.shell = true;
                at += 1;
                continue;
            }
            "--quiet" => {
                at += 1;
                continue;
            }
            other => return Err(format!("agent-run: unknown option {other}")),
        }
        at += 2;
    }
    if asked.agent.is_empty() {
        return Err("agent-run needs --agent".into());
    }
    Ok(asked)
}

/// `amethystora-agent-tools agent-plan` (the same options): what a launch would get, as JSON, for the launcher; and `sandbox show`
pub fn agent_plan(args: &[String], show: bool) -> i32 {
    let options: Vec<String> = args.iter().take_while(|arg| *arg != "--").cloned().collect();
    let command: Vec<String> = args.iter().skip_while(|arg| *arg != "--").skip(1).cloned().collect();
    let json_out = options.iter().any(|arg| arg == "--json");
    let options: Vec<String> = options.into_iter().filter(|arg| arg != "--json").collect();
    let result = asked_of(&options).and_then(|asked| {
        let table = Table::load()?;
        let plan = plan(&table, &asked)?;
        Ok((table, plan))
    });
    let (table, plan) = match result {
        Ok(found) => found,
        Err(why) => {
            if json_out {
                println!("{}", json!({"error": why}));
            } else {
                eprintln!("{why}");
            }
            return 2;
        }
    };
    if !show {
        println!("{}", plan.json(&table));
        return 0;
    }
    let mut value = plan.json(&table);
    let command = if command.is_empty() { vec![plan.request.agent.clone()] } else { command };
    // The very command line, and the recipe it comes from
    let made = plan.wrapped.then(|| {
        if plan.request.mode == Mode::Container {
            return container_of(&table, &plan.request, &command).map(|boxed| (crate::container::command_line(&boxed), Some(boxed.image.clone()), boxed.recipe));
        }
        let recipe = recipe(&table, &plan.request)?;
        let mut command = command.clone();
        if plan.request.hosts.is_some() {
            command.splice(0..0, [TOOLS.to_string(), "net-shim".into(), PROXY_INSIDE.into(), "--".into()]);
        }
        Ok((command_line(&recipe, &command), None, recipe))
    });
    match &made {
        Some(Err(why)) => value["refused"] = json!(why),
        Some(Ok((command, image, recipe))) => {
            value["hidden"] = json!(recipe.hidden.iter().map(|path| s(path)).collect::<Vec<_>>());
            value["writable"] = json!(recipe.writable.iter().map(|path| s(path)).collect::<Vec<_>>());
            value["command"] = json!(command);
            if let Some(image) = image {
                value["image"] = json!(image);
            }
        }
        None => {}
    }
    if json_out {
        println!("{value:#}");
        return 0;
    }
    for line in say(&plan) {
        println!("{line}");
    }
    println!("Profile: {} ({})", plan.request.profile, plan.why);
    if let Some(why) = value["refused"].as_str() {
        println!("Refused: {why}");
        return 2;
    }
    if !plan.wrapped {
        println!("Not sandboxed: the agent starts as it always does here.");
        return 0;
    }
    if let Some(image) = value["image"].as_str() {
        println!("Image: {image}");
    }
    for (title, key) in [("Writable", "writable"), ("Hidden", "hidden"), ("Hosts it may reach, over HTTPS", "hosts")] {
        // A host that a rule holds closer says so beside its name
        let closer = |place: &str| {
            let rules: Vec<String> = plan.request.allow.iter().filter_map(|permission| match permission {
                Permission::Network(site) if key == "hosts" && site.host == place && site.closer() => Some(site.word()[site.host.len() + 1..].replace(',', ", ")),
                _ => None,
            }).collect();
            if rules.is_empty() { place.to_string() } else { format!("{place} ({})", rules.join("; ")) }
        };
        let places: Vec<String> = value[key].as_array().into_iter().flatten().filter_map(Value::as_str).map(closer).collect();
        if !places.is_empty() {
            println!("{title}:\n  {}", places.join("\n  "));
        }
    }
    println!("The command:\n  {}", value["command"].as_str().unwrap_or(""));
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A home of the test's own, never under /tmp, which a sandbox replaces and so never takes a project from
    fn temp(name: &str) -> PathBuf {
        // HOME only where it is a real folder: in the image's build it is /root, a link to a /var/roothome that is not there
        let base = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|home| home.is_dir() && !home.starts_with("/tmp"))
            .unwrap_or_else(|| PathBuf::from("/var/lib/amethystora-test"));
        let dir = base.join(format!("amethystora-sandbox-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

    fn table() -> Table {
        let mut text = String::new();
        for agent in agents::AGENTS {
            text.push_str(&match agent {
                "claude" => "way claude var CLAUDE_CONFIG_DIR .claude\ndir claude .claude\nlogin claude .claude/.credentials.json\n\
                    copy claude .claude.json\ncopy claude .claude/.claude.json\nro claude .claude/settings.json\nro claude .claude/hooks\n\
                    project claude .claude\nproject claude .mcp.json\nenv claude ANTHROPIC_API_KEY\nro claude .claude/CLAUDE.md\n\
                    layer claude .claude/shell-snapshots\nlayer claude .claude/projects\nkeep claude .claude/projects/{project}\n\
                    layer claude .claude/projects/{project}/memory\nempty claude .claude/ide\n".to_string(),
                "cursor-agent" => "way cursor-agent mount\ndir cursor-agent .cursor\n".to_string(),
                other => format!("way {other} none\ndir {other} .{other}\n"),
            });
        }
        text.push_str("hidden - .ssh\nhidden - .local/share/amethystora/agent-profiles\nhidden - /var/home/.snapshots\ncache - .cargo/registry\ntool - .cargo/bin\n");
        text.push_str("tool - .config/git\nhidden - .config/git/credentials\nhidden - .config/Bitwarden*CLI\n");
        Table::parse(&text).unwrap()
    }

    fn request(home: &Path, project: &Path, mode: Mode, profile: &str, agent: &str) -> Request {
        Request {
            agent: agent.into(),
            profile: profile.into(),
            mode,
            project: Some(project_of(project, home).unwrap()),
            allow: Vec::new(),
            home: home.to_path_buf(),
            uid: 1000,
            run: home.join(".cache/amethystora/agent-sandbox/1-x"),
            dir: project.to_path_buf(),
            hosts: None,
            offline: false,
            place: None,
        }
    }

    /// What git makes in every repository's folder, by which a worktree's shared folder is known for one
    fn repository(folder: &Path) {
        std::fs::create_dir_all(folder.join("objects")).unwrap();
        std::fs::create_dir_all(folder.join("refs")).unwrap();
        std::fs::write(folder.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    /// The position of a mount of PATH with OPTION in the recipe
    fn at(recipe: &Recipe, option: &str, path: &Path) -> Option<usize> {
        let path = s(path);
        recipe.args.windows(3).position(|w| w[0] == option && w[2] == path)
            .or_else(|| recipe.args.windows(2).position(|w| w[0] == option && w[1] == path))
    }

    /// The position of a layer over PATH, read from PATH itself, in the recipe
    fn layer_at(recipe: &Recipe, path: &Path) -> Option<usize> {
        let path = s(path);
        recipe.args.windows(6).position(|w| w[0] == "--overlay-src" && w[1] == path && w[2] == "--overlay" && w[5] == path)
    }

    #[test]
    fn a_project_is_the_repository_and_never_the_home() {
        let home = temp("project");
        std::fs::create_dir_all(home.join("code/site/.git/hooks")).unwrap();
        std::fs::create_dir_all(home.join("code/site/src")).unwrap();
        std::fs::create_dir_all(home.join(".config/x")).unwrap();
        std::fs::create_dir_all(home.join("loose")).unwrap();
        assert_eq!(project_of(&home.join("code/site/src"), &home).unwrap().top, home.join("code/site"));
        assert_eq!(project_of(&home.join("loose"), &home).unwrap().top, home.join("loose"));
        assert!(project_of(&home, &home).is_err());
        assert!(project_of(Path::new("/"), &home).is_err());
        assert!(project_of(&home.join(".config/x"), &home).is_err());
        // A dotfiles repository in the home is not every folder's project
        std::fs::create_dir_all(home.join(".git")).unwrap();
        assert_eq!(project_of(&home.join("loose"), &home).unwrap().top, home.join("loose"));
        // A worktree: its repository's folder is elsewhere
        repository(&home.join("code/site/.git"));
        std::fs::create_dir_all(home.join("code/site/.git/worktrees/wt")).unwrap();
        std::fs::write(home.join("code/site/.git/worktrees/wt/commondir"), "../..\n").unwrap();
        std::fs::write(home.join("code/site/.git/worktrees/wt/gitdir"), format!("{}\n", home.join("code/wt/.git").display())).unwrap();
        std::fs::create_dir_all(home.join("code/wt")).unwrap();
        std::fs::write(home.join("code/wt/.git"), format!("gitdir: {}\n", home.join("code/site/.git/worktrees/wt").display())).unwrap();
        let worktree = project_of(&home.join("code/wt"), &home).unwrap();
        assert_eq!(worktree.common, Some(home.join("code/site/.git")));
        // ...and one whose two pointers are relative, as git writes them with worktree.useRelativePaths
        std::fs::create_dir_all(home.join("code/site/.git/worktrees/rel")).unwrap();
        std::fs::write(home.join("code/site/.git/worktrees/rel/commondir"), "../..\n").unwrap();
        std::fs::write(home.join("code/site/.git/worktrees/rel/gitdir"), "../../../../rel/.git\n").unwrap();
        std::fs::create_dir_all(home.join("code/rel")).unwrap();
        std::fs::write(home.join("code/rel/.git"), "gitdir: ../site/.git/worktrees/rel\n").unwrap();
        let relative = project_of(&home.join("code/rel"), &home).unwrap();
        assert_eq!((relative.git, relative.common), (Some(home.join("code/site/.git/worktrees/rel")), Some(home.join("code/site/.git"))));
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// Audit 2026-12-23, A-1: what the project's side says of its repository is the agent's to write, and is not believed alone
    #[test]
    fn a_repository_folder_is_taken_only_when_the_far_side_says_so() {
        let home = temp("far-side");
        let refused = |dir: &Path| project_of(dir, &home).expect_err("refused");
        for dir in ["code/site/.git", "code/loose", "code/wt", "code/sub", "code/apart", ".config/autostart", "code/other/.git/worktrees/x", "elsewhere/git"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        let autostart = home.join(".config/autostart");
        // A commondir written into an ordinary repository: git writes none there
        let site = home.join("code/site");
        std::fs::write(site.join(".git/commondir"), format!("{}\n", autostart.display())).unwrap();
        assert!(refused(&site).contains("commondir"), "{}", refused(&site));
        assert!(in_project(&site, &home), "still a project: the launch is refused, not made without a sandbox");
        std::fs::write(site.join(".git/commondir"), ".\n").unwrap();
        assert_eq!(project_of(&site, &home).unwrap().common, Some(site.join(".git")));
        // A .git file written into a folder with no repository, naming any folder of the account
        let loose = home.join("code/loose");
        std::fs::write(loose.join(".git"), format!("gitdir: {}\n", autostart.display())).unwrap();
        assert!(refused(&loose).contains(".config/autostart"));
        // ...or a folder of the project's own, with a gitdir and a commondir of the agent's in it
        std::fs::create_dir_all(loose.join("fake/worktrees/x")).unwrap();
        std::fs::write(loose.join("fake/worktrees/x/gitdir"), format!("{}\n", loose.join(".git").display())).unwrap();
        std::fs::write(loose.join("fake/worktrees/x/commondir"), format!("{}\n", autostart.display())).unwrap();
        std::fs::write(loose.join(".git"), "gitdir: fake/worktrees/x\n").unwrap();
        refused(&loose);
        // ...which without that commondir is refused still, and with what a repository has is only the project's own folder
        std::fs::remove_file(loose.join("fake/worktrees/x/commondir")).unwrap();
        refused(&loose);
        repository(&loose.join("fake"));
        assert_eq!(project_of(&loose, &home).unwrap().common, Some(loose.join("fake")));
        // ...or another repository's worktree, whose gitdir names its own work tree and not this one
        let other = home.join("code/other/.git/worktrees/x");
        std::fs::write(other.join("gitdir"), format!("{}\n", home.join("code/elsewhere/.git").display())).unwrap();
        std::fs::write(other.join("commondir"), "../..\n").unwrap();
        std::fs::write(loose.join(".git"), format!("gitdir: {}\n", other.display())).unwrap();
        refused(&loose);
        // A worktree whose gitdir names it is taken, with the repository it is of, once that is a repository; with a commondir
        // that names another, not
        let wt = home.join("code/wt");
        std::fs::write(other.join("gitdir"), format!("{}\n", wt.join(".git").display())).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", other.display())).unwrap();
        refused(&wt);
        repository(&home.join("code/other/.git"));
        let project = project_of(&wt, &home).unwrap();
        assert_eq!((project.git, project.common), (Some(other.clone()), Some(home.join("code/other/.git"))));
        std::fs::write(other.join("commondir"), format!("{}\n", autostart.display())).unwrap();
        refused(&wt);
        // A submodule's repository names its work tree in its own settings. One kept apart (--separate-git-dir) has no such
        // word from git, and is refused with the command that says so there
        let sub = home.join("code/sub");
        let apart = home.join("elsewhere/git");
        std::fs::write(sub.join(".git"), format!("gitdir: {}\n", apart.display())).unwrap();
        std::fs::write(apart.join("config"), "[core]\n\tbare = false\n").unwrap();
        let why = refused(&sub);
        assert!(why.contains(&format!("git --git-dir={} config core.worktree {}", apart.display(), sub.display())), "{why}");
        std::fs::write(apart.join("config"), "[core]\n\tbare = false\n\tworktree = ../../code/sub\n[remote \"origin\"]\n\tworktree = /\n").unwrap();
        assert_eq!(project_of(&sub, &home).unwrap().common, Some(apart.clone()));
        std::fs::write(home.join("code/apart/.git"), format!("gitdir: {}\n", apart.display())).unwrap();
        refused(&home.join("code/apart"));
        // A subsection is not [core], and a submodule with a sparse checkout keeps the word in config.worktree, which counts
        // only where config turns extensions.worktreeConfig on, as git reads it, and then wins over config's
        std::fs::write(apart.join("config"), "[core \"x\"]\n\tworktree = ../../code/sub\n").unwrap();
        refused(&sub);
        std::fs::write(apart.join("config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::write(apart.join("config.worktree"), "[core]\n\tworktree = ../../code/sub\n").unwrap();
        refused(&sub);
        std::fs::write(apart.join("config"), "[core]\n\tbare = false\n\tworktree = ../../code/apart\n[extensions]\n\tworktreeConfig = true\n").unwrap();
        assert_eq!(project_of(&sub, &home).unwrap().common, Some(apart.clone()));
        refused(&home.join("code/apart"));
        // A .git file that names nothing there is no repository, as before
        std::fs::write(loose.join(".git"), "gitdir: /nowhere/at/all\n").unwrap();
        assert_eq!(project_of(&loose, &home).unwrap().git, None);
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// Audit 2026-12-23, A-1: a folder that is only named worktrees proves nothing of the folder above it
    #[test]
    fn a_worktrees_shared_folder_is_a_repository_itself() {
        let home = temp("worktrees-name");
        let refused = |dir: &Path| project_of(dir, &home).expect_err("refused");
        let code = home.join("code");
        // A project at code/worktrees/feature with no repository: a .git and a gitdir of the agent's, which name each other
        let feature = code.join("worktrees/feature");
        std::fs::create_dir_all(&feature).unwrap();
        std::fs::write(feature.join(".git"), "gitdir: .\n").unwrap();
        std::fs::write(feature.join("gitdir"), format!("{}\n", feature.join(".git").display())).unwrap();
        assert!(refused(&feature).contains("nothing there says"));
        // ...which with settings of its own is its own repository, and never the folder above
        std::fs::write(feature.join("config"), "[core]\n\tworktree = .\n").unwrap();
        assert_eq!(project_of(&feature, &home).unwrap().common, Some(feature.clone()));
        std::fs::remove_file(feature.join(".git")).unwrap();
        // A launch made in the folder named worktrees itself
        let folder = code.join("worktrees");
        std::fs::create_dir_all(folder.join("x")).unwrap();
        std::fs::write(folder.join(".git"), "gitdir: x\n").unwrap();
        std::fs::write(folder.join("x/gitdir"), format!("{}\n", folder.join(".git").display())).unwrap();
        refused(&folder);
        std::fs::remove_file(folder.join(".git")).unwrap();
        // An honest worktree checked out there, after its repository's worktrees folder (writable in a sandbox) was moved away
        // and a link to the folder of the checkouts left in its place: its .git file, unchanged, then leads to itself
        let repo = code.join("site/.git");
        repository(&repo);
        std::fs::create_dir_all(repo.join("worktrees/feature")).unwrap();
        std::fs::write(repo.join("worktrees/feature/gitdir"), format!("{}\n", feature.join(".git").display())).unwrap();
        std::fs::write(repo.join("worktrees/feature/commondir"), "../..\n").unwrap();
        std::fs::write(feature.join(".git"), format!("gitdir: {}\n", repo.join("worktrees/feature").display())).unwrap();
        std::fs::remove_file(feature.join("config")).unwrap();
        assert_eq!(project_of(&feature, &home).unwrap().common, Some(repo.clone()));
        std::fs::rename(repo.join("worktrees"), repo.join("w2")).unwrap();
        std::os::unix::fs::symlink(&folder, repo.join("worktrees")).unwrap();
        refused(&feature);
        // A bare repository with its worktrees checked out inside it is taken as before
        let bare = code.join("bare.git");
        repository(&bare);
        std::fs::create_dir_all(bare.join("worktrees/main")).unwrap();
        std::fs::create_dir_all(bare.join("main")).unwrap();
        std::fs::write(bare.join("worktrees/main/gitdir"), format!("{}\n", bare.join("main/.git").display())).unwrap();
        std::fs::write(bare.join("worktrees/main/commondir"), "../..\n").unwrap();
        std::fs::write(bare.join("main/.git"), format!("gitdir: {}\n", bare.join("worktrees/main").display())).unwrap();
        assert_eq!(project_of(&bare.join("main"), &home).unwrap().common, Some(bare.clone()));
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// Audit 2026-12-23, A-1, second review: the far side's word is the word of whoever could write there, and an agent
    /// sandboxed in an earlier launch could. Each sequence below is what such a launch leaves, and the launch after it
    #[test]
    fn what_an_earlier_launch_could_write_proves_no_repository() {
        let home = temp("earlier-launch");
        let refused = |dir: &Path| project_of(dir, &home).expect_err("refused");
        let code = home.join("code");
        // The same project, started in a subfolder. Launch 1 has the top B: settings in B that name B/sub as their work
        // tree, and a .git in B/sub that names B. Launch 2, in B/sub, would have all of B, its .git/hooks and its .claude
        let b = code.join("b");
        std::fs::create_dir_all(b.join("sub")).unwrap();
        repository(&b.join(".git"));
        std::fs::write(b.join("config"), "[core]\n\tworktree = sub\n").unwrap();
        std::fs::write(b.join("sub/.git"), "gitdir: ..\n").unwrap();
        let why = refused(&b.join("sub"));
        assert!(why.contains("holds this one") && !why.contains("config core.worktree"), "{why}");
        // ...or B dressed up as a repository with B/sub as its worktree, which no rule on the far side's files tells from
        // a bare repository with a worktree inside it: B has a .git of its own, so it is a project
        repository(&b);
        std::fs::create_dir_all(b.join("worktrees/w")).unwrap();
        std::fs::write(b.join("worktrees/w/gitdir"), format!("{}\n", b.join("sub/.git").display())).unwrap();
        std::fs::write(b.join("worktrees/w/commondir"), "../..\n").unwrap();
        std::fs::write(b.join("sub/.git"), "gitdir: ../worktrees/w\n").unwrap();
        assert!(refused(&b.join("sub")).contains(".git of its own"), "{}", refused(&b.join("sub")));
        // ...and B with no repository of its own, started in once: a submodule's repository never holds its work tree
        std::fs::remove_dir_all(b.join(".git")).unwrap();
        std::fs::write(b.join("sub/.git"), "gitdir: ..\n").unwrap();
        let why = refused(&b.join("sub"));
        assert!(why.contains("holds this one") && !why.contains("config core.worktree"), "{why}");
        // A folder in a repository's work tree, named by a folder beside it: launch 1 has the top T, and launch 2 in T/y
        // would have T/x with the .git file of the submodule in it
        let t = code.join("t");
        std::fs::create_dir_all(t.join("x/lib")).unwrap();
        std::fs::create_dir_all(t.join("y")).unwrap();
        repository(&t.join(".git"));
        std::fs::write(t.join("x/config"), "[core]\n\tworktree = ../y\n").unwrap();
        std::fs::write(t.join("y/.git"), "gitdir: ../x\n").unwrap();
        assert!(refused(&t.join("y")).contains(&format!("work tree of the repository at {}", t.display())), "{}", refused(&t.join("y")));
        // Across two projects. Launch 1, in `other`, which has no repository, dresses it up as one with `plain` as its
        // worktree; `plain` has no repository either, so its .git is the agent's to write in its own launch
        let (other, plain) = (code.join("other"), code.join("plain"));
        std::fs::create_dir_all(other.join("worktrees/w")).unwrap();
        std::fs::create_dir_all(other.join("vendor/x")).unwrap();
        std::fs::create_dir_all(&plain).unwrap();
        repository(&other);
        std::fs::write(other.join("worktrees/w/gitdir"), format!("{}\n", plain.join(".git").display())).unwrap();
        std::fs::write(other.join("worktrees/w/commondir"), "../..\n").unwrap();
        std::fs::write(other.join(".mcp.json"), "{}\n").unwrap();
        std::fs::write(plain.join(".git"), format!("gitdir: {}\n", other.join("worktrees/w").display())).unwrap();
        // With a .git of its own, `other` is a project and is refused. With none it is what a bare repository looks like, and
        // is taken: its settings lines are then held as the project's are, and gitguard walks it
        std::fs::create_dir_all(other.join(".git")).unwrap();
        assert!(refused(&plain).contains(".git of its own"));
        std::fs::remove_dir(other.join(".git")).unwrap();
        let request = request(&home, &plain, Mode::Open, DEFAULT, "claude");
        assert_eq!(request.project.as_ref().and_then(Project::beside), Some(&other));
        let recipe = recipe(&table(), &request).unwrap();
        let bound = at(&recipe, "--bind", &other).expect("writable");
        for line in [".claude", ".mcp.json"] {
            assert!(at(&recipe, "--ro-bind", &other.join(line)).is_some_and(|held| held > bound), "{line} is not held in the folder beside");
            assert!(at(&recipe, "--ro-bind", &plain.join(line)).is_some() || recipe.watched.contains(&plain.join(line)), "{line}");
        }
        assert!(recipe.make.contains(&Make::Placeholder(other.join(".claude"))));
        let before = crate::gitguard::snapshot(&request).unwrap();
        std::fs::write(other.join("vendor/x/.git"), "gitdir: ../../elsewhere\n").unwrap();
        let said = crate::gitguard::warnings(&before, &request);
        assert!(said.iter().any(|line| line.contains("vendor/x/.git")), "{said:?}");
        // A repository's own .git folder, or a submodule's inside one, is no folder beside: nothing is made in it
        let inside = Project { top: plain.clone(), git: None, common: Some(code.join("site/.git/modules/lib")) };
        assert!(inside.beside().is_none() && Project { common: Some(plain.join(".bare")), ..inside.clone() }.beside().is_none());

        // The .bare layout: a bare repository kept inside the project, which the .git file beside it names, and its
        // worktrees beside it. A launch at the top has the project and nothing more, the repository's hooks and settings held
        let top = code.join("bare-top");
        let bare = top.join(".bare");
        repository(&bare);
        std::fs::write(bare.join("config"), "[core]\n\tbare = true\n").unwrap();
        std::fs::create_dir_all(bare.join("worktrees/main")).unwrap();
        std::fs::create_dir_all(top.join("main")).unwrap();
        std::fs::write(top.join(".git"), "gitdir: ./.bare\n").unwrap();
        std::fs::write(bare.join("worktrees/main/gitdir"), format!("{}\n", top.join("main/.git").display())).unwrap();
        std::fs::write(bare.join("worktrees/main/commondir"), "../..\n").unwrap();
        std::fs::write(top.join("main/.git"), "gitdir: ../.bare/worktrees/main\n").unwrap();
        let project = project_of(&top, &home).unwrap();
        assert_eq!((project.git.clone(), project.common.clone(), project.beside()), (Some(bare.clone()), Some(bare.clone()), None));
        let recipe = super::recipe(&table(), &super::tests::request(&home, &top, Mode::Open, DEFAULT, "claude")).unwrap();
        assert!(!recipe.writable.contains(&bare) && at(&recipe, "--ro-bind", &bare.join("config")).is_some() && at(&recipe, "--ro-bind", &bare.join("hooks")).is_some());
        // ...and a launch in the worktree beside it has that repository, in a work tree whose own .git names it
        assert_eq!(project_of(&top.join("main"), &home).unwrap().common, Some(bare.clone()));
        // A folder inside the project that is no repository is not taken for one
        std::fs::remove_file(bare.join("HEAD")).unwrap();
        refused(&top);
        std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        // The refusal gives the command only where it puts things right: never for a bare repository elsewhere, where git
        // would then refuse to work, nor for a worktree's folder, where it would be written in the main repository's settings
        let far = home.join("git-dirs/far.git");
        repository(&far);
        std::fs::write(far.join("config"), "[core]\n\tbare = true\n").unwrap();
        let loose = code.join("loose");
        std::fs::create_dir_all(&loose).unwrap();
        std::fs::write(loose.join(".git"), format!("gitdir: {}\n", far.display())).unwrap();
        let why = refused(&loose);
        assert!(why.contains("bare repository") && !why.contains("config core.worktree"), "{why}");
        std::fs::write(loose.join(".git"), format!("gitdir: {}\n", bare.join("worktrees/main").display())).unwrap();
        let why = refused(&loose);
        assert!(why.contains("git worktree repair") && !why.contains("config core.worktree"), "{why}");
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// Audit 2026-12-23, A-1: an agent can write settings in its own folder that name a project as their work tree, so no
    /// agent's folder, profile or secret place is a project's repository, in any mode and on any profile
    #[test]
    fn an_agents_own_folder_or_a_secret_place_is_never_a_projects_repository() {
        let home = temp("own-repository");
        let profile = ".local/share/amethystora/agent-profiles/work/.claude";
        for dir in ["code/a", ".claude/x", ".cursor", ".ssh/x", ".config/git", "git-dirs/a", profile] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::write(home.join(".config/git/credentials"), "https://u:p@example.org\n").unwrap();
        let project = home.join("code/a");
        let named = |far: &Path| {
            std::fs::write(far.join("config"), format!("[core]\n\tworktree = {}\n", project.display())).unwrap();
            std::fs::write(project.join(".git"), format!("gitdir: {}\n", far.display())).unwrap();
        };
        // Its own folder and a folder in it, another agent's, a profile's, a secret folder, and a folder that holds a secret
        for place in [".claude", ".claude/x", ".cursor", ".ssh/x", ".config", format!("{profile}/x").as_str(), profile] {
            let far = home.join(place);
            std::fs::create_dir_all(&far).unwrap();
            named(&far);
            for (mode, on, agent) in [(Mode::Open, DEFAULT, "claude"), (Mode::Closed, DEFAULT, "claude"), (Mode::Closed, DEFAULT, "codex"), (Mode::Open, "work", "claude")] {
                let refused = recipe(&table(), &request(&home, &project, mode, on, agent)).expect_err(place);
                assert!(refused.contains("never"), "{place} {mode:?} {on} {agent}: {refused}");
            }
        }
        // A repository kept apart in a folder that is none of those is the project's, and writable
        let far = home.join("git-dirs/a");
        named(&far);
        for mode in [Mode::Open, Mode::Closed] {
            let recipe = recipe(&table(), &request(&home, &project, mode, DEFAULT, "claude")).unwrap();
            assert!(recipe.writable.contains(&far) && at(&recipe, "--bind", &far).is_some());
        }
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn nothing_writable_is_under_something_hidden_and_the_secrets_are_hidden() {
        let home = temp("recipe");
        for dir in [".ssh", ".cursor", "code/site/.git/hooks", ".cargo/registry", ".claude", ".local/share/amethystora/agent-profiles/work/.claude"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::write(home.join(".ssh/id_ed25519"), "k").unwrap();
        std::fs::write(home.join("code/site/.git/config"), "[core]\n").unwrap();
        let project = home.join("code/site");
        let recipe = recipe(&table(), &request(&home, &project, Mode::Open, DEFAULT, "claude")).unwrap();
        // Hidden: the keys, the other agents' folders, the profiles
        let ssh = at(&recipe, "--tmpfs", &home.join(".ssh")).expect(".ssh hidden");
        assert!(at(&recipe, "--tmpfs", &home.join(".cursor")).is_some(), "another agent's folder");
        assert!(recipe.args.iter().any(|arg| arg == "--remount-ro"));
        // Writable after: the project, the cache, its own folder
        let project_at = at(&recipe, "--bind", &project).expect("the project");
        assert!(project_at > ssh);
        // The cache behind a layer of its own, never bound writable
        assert!(at(&recipe, "--bind", &home.join(".cargo/registry")).is_none());
        assert!(layer_at(&recipe, &home.join(".cargo/registry")).is_some());
        assert!(at(&recipe, "--bind", &home.join(".claude")).is_some());
        // Read-only after the project: the repository's hooks and settings
        assert!(at(&recipe, "--ro-bind", &project.join(".git/hooks")).unwrap() > project_at);
        assert!(at(&recipe, "--ro-bind", &project.join(".git/config")).unwrap() > project_at);
        // Its own settings read-only, made first; its .claude.json a private copy
        assert!(at(&recipe, "--ro-bind", &home.join(".claude/settings.json")).is_some());
        assert!(recipe.make.contains(&Make::File(home.join(".claude/settings.json"), "{}\n")));
        assert!(recipe.copies.iter().any(|(source, _)| source == &home.join(".claude.json")));
        // A settings folder of the project that is not there is made empty, and a file is watched
        assert!(recipe.make.contains(&Make::Placeholder(project.join(".claude"))));
        assert!(recipe.watched.contains(&project.join(".mcp.json")));
        // The filter, last before the folder it starts in
        let filter = recipe.args.iter().position(|arg| arg == "--seccomp").unwrap();
        assert_eq!(recipe.args[filter + 1], "9");
        assert!(recipe.env.contains(&("AMETHYSTORA_READ_ONLY".into(), Some("1".into()))));
        assert!(recipe.env.contains(&(SANDBOX_VAR.into(), Some("open".into()))));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_profile_is_the_agents_folder_and_the_others_stay_hidden() {
        let home = temp("profile");
        for dir in ["code/a", ".claude", ".local/share/amethystora/agent-profiles/work/.claude", ".local/share/amethystora/agent-profiles/home/.claude"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        let project = home.join("code/a");
        let recipe = recipe(&table(), &request(&home, &project, Mode::Open, "work", "claude")).unwrap();
        let profiles = home.join(agents::PROFILES);
        let hidden = at(&recipe, "--tmpfs", &profiles).expect("the profiles hidden");
        let own = at(&recipe, "--bind", &profiles.join("work/.claude")).expect("its own profile's folder");
        assert!(own > hidden);
        assert!(at(&recipe, "--bind", &profiles.join("home/.claude")).is_none());
        assert!(recipe.env.contains(&("CLAUDE_CONFIG_DIR".into(), Some(s(&profiles.join("work/.claude"))))));
        // The remount that makes the profiles' folder read-only comes after its own folder is bound in it
        let remount = recipe.args.windows(2).position(|w| w[0] == "--remount-ro" && w[1] == s(&profiles)).unwrap();
        assert!(remount > own);
        // Way 2, no sandbox: the profile's copy over the home's
        let mut way2 = request(&home, &project, Mode::Profile, "work", "cursor-agent");
        way2.project = None;
        let recipe = super::recipe(&table(), &way2).unwrap();
        assert_eq!(recipe.args[..5], ["--unshare-user", "--dev-bind", "/", "/", "--die-with-parent"]);
        assert!(at(&recipe, "--bind", &profiles.join("work/.cursor")).is_some());
        assert!(recipe.args.contains(&s(&home.join(".cursor"))));
        // An agent with no profiles has none
        assert!(super::recipe(&table(), &request(&home, &project, Mode::Open, "work", "copilot")).is_err());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_closed_sandbox_has_only_what_it_names() {
        let home = temp("closed");
        for dir in ["code/a", ".cargo/bin", ".ssh"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        let project = home.join("code/a");
        let recipe = recipe(&table(), &request(&home, &project, Mode::Closed, DEFAULT, "claude")).unwrap();
        let tmpfs = at(&recipe, "--tmpfs", &home).expect("the home replaced");
        assert!(at(&recipe, "--ro-bind", &home.join(".cargo/bin")).unwrap() > tmpfs);
        assert!(at(&recipe, "--bind", &project).unwrap() > tmpfs);
        assert!(recipe.args.windows(2).any(|w| w[0] == "--remount-ro" && w[1] == s(&home)));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn permissions_are_read_strictly_and_say_their_cost() {
        let home = temp("allow");
        std::fs::create_dir_all(home.join("shared")).unwrap();
        assert_eq!(Permission::parse("write=~/shared", &home).unwrap(), Permission::Write(home.join("shared")));
        assert_eq!(Permission::parse("gpu", &home).unwrap(), Permission::Gpu);
        assert!(Permission::parse("write=/", &home).is_err());
        assert!(Permission::parse(&format!("write={}", home.display()), &home).is_err());
        assert!(Permission::parse("write=relative", &home).is_err());
        assert!(Permission::parse("network=any", &home).is_err());
        assert!(Permission::parse("show=~/missing", &home).is_err());
        // A permission read back from a rule is the real path that was allowed. With a link put in its place since (by an
        // agent sandboxed where it lies), it is refused, with the two commands that allow the path as it is now
        for dir in ["code/lib/build", ".config/autostart"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        let build = home.join("code/lib/build");
        for kind in ["write", "show"] {
            let text = format!("{kind}={}", build.display());
            assert_eq!(Permission::stored(&text, &home, "/home/a/app").unwrap().word(), text);
            assert!(Permission::stored(&format!("{kind}=~/code/lib/build"), &home, "/home/a/app").is_ok());
            std::fs::remove_dir(&build).unwrap();
            std::os::unix::fs::symlink(home.join(".config/autostart"), &build).unwrap();
            let why = Permission::stored(&text, &home, "/home/a/app").expect_err("a link since");
            let now = format!("{kind}={}", home.join(".config/autostart").display());
            assert!(why.contains(&format!("ame agent sandbox disallow /home/a/app {text}, then ame agent sandbox allow /home/a/app {now}")), "{why}");
            // ...while `allow` itself still takes a link the person names, and keeps where it leads
            assert_eq!(Permission::parse(&text, &home).unwrap().word(), now);
            std::fs::remove_file(&build).unwrap();
            std::fs::create_dir(&build).unwrap();
        }
        assert!(Permission::SshAgent.cost().contains("every key"));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_network_held_to_a_list_has_one_way_out() {
        let home = temp("network");
        std::fs::create_dir_all(home.join("code/a")).unwrap();
        let project = home.join("code/a");
        let mut held = request(&home, &project, Mode::Open, DEFAULT, "claude");
        held.hosts = Some(vec!["api.anthropic.com".into()]);
        let recipe = recipe(&table(), &held).unwrap();
        assert!(recipe.args.contains(&"--unshare-net".to_string()));
        assert!(at(&recipe, "--bind", Path::new(PROXY_INSIDE)).is_some(), "the proxy's socket bound in");
        let resolver = Path::new("/run/systemd/resolve");
        assert!(at(&recipe, "--ro-bind-try", resolver).is_none(), "a list has no use for the resolver, which would carry a name out");
        assert!(recipe.env.contains(&("HTTPS_PROXY".into(), Some("http://127.0.0.1:3128".into()))));
        // Open, it keeps the machine's network and is told of no proxy
        let open = super::recipe(&table(), &request(&home, &project, Mode::Open, DEFAULT, "claude")).unwrap();
        assert!(!open.args.contains(&"--unshare-net".to_string()) && !open.env.iter().any(|(name, _)| name == "HTTPS_PROXY"));
        assert!(at(&open, "--ro-bind-try", resolver).is_some(), "the machine's network has its resolver");
        // A folder's own host is a name, never an address, a port or a path
        assert_eq!(Permission::parse("network=*.example.org", &home).unwrap(), Permission::Network(crate::guard::Site::plain("*.example.org")));
        for bad in ["network=10.0.0.1", "network=example.org:22", "network=localhost", "network=example.org/x", "network=any"] {
            assert!(Permission::parse(bad, &home).is_err(), "{bad}");
        }
        assert_eq!(hosts_for("none", &[Permission::Network(crate::guard::Site::plain("b.example.org")), Permission::Gpu]), vec!["b.example.org".to_string()]);
        assert_eq!(agents::hosts_in("# c\nclaude api.anthropic.com\ncodex api.openai.com\n- github.com\n- 10.0.0.1\nclaude a b\n", "claude"), vec!["api.anthropic.com".to_string(), "github.com".to_string()]);
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn secret_looking_variables_are_not_passed_on() {
        for name in ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "NPM_TOKEN", "DB_PASSWORD", "STRIPE_API_KEY", "OPENAI_APIKEY", "MY_PRIVATE_THING"] {
            assert!(secret_name(name), "{name}");
        }
        for name in ["PATH", "HOME", "LANG", "TERM", "EDITOR", "KEYTIMEOUT", "CARGO_HOME"] {
            assert!(!secret_name(name), "{name}");
        }
        // A password in a short form, a database's address, a password manager's open session, a registry's login
        for name in ["DATABASE_URL", "TEST_DATABASE_URL", "MYSQL_PWD", "PGPASSWORD", "SMTP_PASS", "BORG_PASSPHRASE", "BW_SESSION", "OP_SESSION_my",
            "OP_SERVICE_ACCOUNT_TOKEN", "VAULT_TOKEN", "NPM_CONFIG__AUTH", "SENTRY_DSN", "SLACK_WEBHOOK_URL", "CI_JOB_JWT", "DOCKER_AUTH_CONFIG", "SOPS_AGE_KEY"] {
            assert!(secret_name(name), "{name}");
        }
        for name in ["PWD", "OLDPWD", "DESKTOP_SESSION", "XDG_SESSION_TYPE", "GIT_AUTHOR_NAME", "SSH_ASKPASS", "GIT_ASKPASS", "HTTPS_PROXY", "NO_PROXY", "KEYMAP"] {
            assert!(!secret_name(name), "{name}");
        }
        // By its value: an address with a password in it, and only that
        for value in ["postgres://app:hunter2@db.example/x", "https://user:ghp_x@github.com/o/r.git", "redis://:pw@cache:6379/0", "mysql://root:pw@localhost"] {
            assert!(secret_value(value), "{value}");
        }
        for value in ["https://github.com/o/r", "https://git@github.com/o/r", "user:pw", "http://[::1]:8080/a@b", "/usr/bin:/bin", "ssh://git@host:22/r", "postgres://app:@db/x"] {
            assert!(!secret_value(value), "{value}");
        }
        assert!(proxy_name("https_proxy") && proxy_name("HTTP_PROXY") && !proxy_name("DATABASE_URL"));
    }

    #[test]
    fn a_build_cache_is_a_layer_thrown_away_and_never_writable() {
        let home = temp("cache");
        for dir in ["code/a", ".cargo/registry/src", "shared"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        let project = home.join("code/a");
        for mode in [Mode::Open, Mode::Closed] {
            let recipe = recipe(&table(), &request(&home, &project, mode, DEFAULT, "claude")).unwrap();
            let cache = home.join(".cargo/registry");
            assert!(layer_at(&recipe, &cache).is_some(), "{mode:?}");
            assert!(at(&recipe, "--bind", &cache).is_none() && !recipe.writable.contains(&cache), "{mode:?}");
            assert!(recipe.layers.contains(&cache));
            // After the home is made and before the filter
            let filter = recipe.args.iter().position(|arg| arg == "--seccomp").unwrap();
            assert!(layer_at(&recipe, &cache).unwrap() < filter);
            if mode == Mode::Closed {
                assert!(layer_at(&recipe, &cache).unwrap() > at(&recipe, "--tmpfs", &home).unwrap());
            }
        }
        // A cache missing is not given a layer; one inside a place the person allowed it to write is written as that place
        let mut allowed = request(&home, &project, Mode::Open, DEFAULT, "claude");
        allowed.allow = vec![Permission::Write(home.join(".cargo"))];
        let recipe = recipe(&table(), &allowed).unwrap();
        assert!(layer_at(&recipe, &home.join(".cargo/registry")).is_none() && at(&recipe, "--bind", &home.join(".cargo")).is_some());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn what_its_settings_run_and_its_instructions_bring_in_is_read_only() {
        let home = temp("named");
        for dir in ["code/a/tools", ".claude/scripts", ".claude/more", ".claude/mcp"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        let project = home.join("code/a");
        let settings = r#"{
            "statusLine": {"type": "command", "command": "bash ~/.claude/statusline.sh"},
            "hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "$CLAUDE_CONFIG_DIR/scripts/guard.sh --log ~/.claude/.credentials.json"}]}]},
            "apiKeyHelper": "~/.claude/key.sh",
            "permissions": {"allow": ["Read(~/.claude/notes.txt)"]},
            "env": {"NODE_OPTIONS": "--require=/nowhere/x.js"}
        }"#;
        std::fs::write(home.join(".claude/settings.json"), settings).unwrap();
        std::fs::write(home.join(".claude.json"), format!(r#"{{"mcpServers": {{"x": {{"command": "node", "args": ["{}"]}}}}}}"#, home.join(".claude/mcp/server.js").display())).unwrap();
        std::fs::write(home.join(".claude/CLAUDE.md"), "Read @RTK.md first, and @~/code/a/tools/notes.md.\n").unwrap();
        std::fs::write(home.join(".claude/RTK.md"), "More in @more/deep.md\n").unwrap();
        for file in [".claude/statusline.sh", ".claude/scripts/guard.sh", ".claude/key.sh", ".claude/notes.txt", ".claude/.credentials.json", ".claude/more/deep.md",
            ".claude/mcp/server.js", "code/a/tools/notes.md"] {
            std::fs::write(home.join(file), "x").unwrap();
        }
        let recipe = recipe(&table(), &request(&home, &project, Mode::Open, DEFAULT, "claude")).unwrap();
        let own = at(&recipe, "--bind", &home.join(".claude")).unwrap();
        for file in [".claude/statusline.sh", ".claude/scripts/guard.sh", ".claude/key.sh", ".claude/RTK.md", ".claude/more/deep.md", ".claude/mcp/server.js"] {
            assert!(at(&recipe, "--ro-bind", &home.join(file)).is_some_and(|ro| ro > own), "{file} read-only");
        }
        // The folders on the way are mounts of their own, before what is read-only in them
        for (folder, file) in [(".claude/scripts", ".claude/scripts/guard.sh"), (".claude/more", ".claude/more/deep.md")] {
            let pin = at(&recipe, "--bind", &home.join(folder)).expect(folder);
            assert!(pin > own && pin < at(&recipe, "--ro-bind", &home.join(file)).unwrap(), "{folder}");
        }
        // Not a command's word, its login (which it renews), and the project (the diff the person reads) stay as they were
        // (held as itself: on an installed machine the login is also hidden, a /dev/null over it, from credential-files)
        for file in [".claude/notes.txt", ".claude/.credentials.json", "code/a/tools/notes.md"] {
            let path = s(&home.join(file));
            assert!(!recipe.args.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == path && w[2] == path), "{file}");
        }
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_layer_is_written_on_disk_in_the_launchs_folder_and_goes_with_it() {
        let home = temp("layer-disk");
        for dir in ["code/a", ".cargo/registry"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        let request = request(&home, &home.join("code/a"), Mode::Open, DEFAULT, "claude");
        let recipe = recipe(&table(), &request).unwrap();
        let cache = s(&home.join(".cargo/registry"));
        let at = recipe.args.windows(6).find(|w| w[0] == "--overlay-src" && w[1] == cache && w[2] == "--overlay").expect("the cache's layer");
        // Its upper and work folders in the launch's own folder, made first, and never a layer in memory
        assert!(at[3].starts_with(&s(&request.run)) && at[4].starts_with(&s(&request.run)) && at[3] != at[4], "{at:?}");
        assert!(recipe.make.contains(&Make::Dir(PathBuf::from(&at[3]))) && recipe.make.contains(&Make::Dir(PathBuf::from(&at[4]))));
        assert!(!recipe.args.iter().any(|arg| arg == "--tmp-overlay"));
        // The folder overlayfs leaves in a work folder has mode 0: the launch's folder goes all the same
        let stuck = request.run.join("layers/0/work/work");
        std::fs::create_dir_all(stuck.join("inside")).unwrap();
        std::fs::set_permissions(&stuck, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
        remove_run(&request.run);
        assert!(!request.run.exists());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn what_its_settings_name_but_is_not_there_yet_is_held_empty_and_taken_back() {
        let home = temp("missing");
        for dir in ["code/a", ".claude"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        let project = home.join("code/a");
        std::fs::write(
            home.join(".claude/settings.json"),
            r#"{"statusLine": {"type": "command", "command": "~/.claude/statusline.sh"}, "env": {"PATH": "~/.claude/bin:/usr/bin"}}"#,
        )
        .unwrap();
        let recipe = recipe(&table(), &request(&home, &project, Mode::Open, DEFAULT, "claude")).unwrap();
        // A script and a PATH folder that are not there: an empty file each, read-only, taken back afterwards
        for file in [".claude/statusline.sh", ".claude/bin"] {
            let path = home.join(file);
            assert!(recipe.make.contains(&Make::PlaceholderFile(path.clone())), "{file} made empty");
            assert!(at(&recipe, "--ro-bind", &path).is_some(), "{file} read-only");
        }
        // A read-only folder of its own that is not there is made empty and taken back, never left behind
        assert!(recipe.make.contains(&Make::Placeholder(home.join(".claude/hooks"))));
        // What prepare made is taken back while still empty, and kept once something is in it
        let run = home.join(".cache/amethystora/agent-sandbox/1-x");
        prepare(&recipe, &run).unwrap();
        assert!(home.join(".claude/statusline.sh").is_file() && home.join(".claude/hooks").is_dir());
        std::fs::write(home.join(".claude/bin"), "kept").unwrap();
        take_back(&run);
        assert!(!home.join(".claude/statusline.sh").exists() && !home.join(".claude/hooks").exists());
        assert!(home.join(".claude/bin").is_file(), "a file with something in it is never removed");
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// A request for PROJECT whose launch's folder is NAME, as two launches of one account have each their own
    fn launch(home: &Path, project: &Path, name: &str) -> Request {
        Request { run: home.join(".cache/amethystora/agent-sandbox").join(name), ..request(home, project, Mode::Open, DEFAULT, "claude") }
    }

    #[test]
    fn what_a_launch_made_stays_while_another_launch_is_alive() {
        let home = temp("alive");
        for dir in ["code/a", "code/b", ".claude"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        let (first, second) = (launch(&home, &home.join("code/a"), "1-a"), launch(&home, &home.join("code/b"), "2-b"));
        let runs = home.join(".cache/amethystora/agent-sandbox");
        let shared = [home.join(".claude/hooks"), home.join("code/a/.claude")];
        let start = |request: &Request| {
            begin(&request.run).unwrap();
            let recipe = recipe(&table(), request).unwrap();
            prepare(&recipe, &request.run).unwrap();
            recipe
        };
        // The first makes the agent's hooks folder and its project's settings folder, empty; the second, in another project,
        // finds the hooks folder there and only binds it
        assert!(start(&first).make.contains(&Make::Placeholder(shared[0].clone())));
        assert!(mark_of(&first.run).is_file() && !mark_of(&first.run).starts_with(&home), "a launch's mark is in the runtime folder, which no sandbox sees");
        let recipe = start(&second);
        assert!(!recipe.make.contains(&Make::Placeholder(shared[0].clone())) && at(&recipe, "--ro-bind", &shared[0]).is_some());
        // The first ends: what it made stays, since the second has it mounted, and its list is kept for the last one
        take_back(&first.run);
        remove_run(&first.run);
        assert!(shared.iter().all(|path| path.is_dir()), "removed under a launch that is alive");
        assert!(runs.join("left-1-a").is_file() && !first.run.exists() && !mark_of(&first.run).exists());
        // The second ends: nothing is left behind, of its own or of the first
        take_back(&second.run);
        remove_run(&second.run);
        assert!(shared.iter().all(|path| !path.exists()) && !home.join("code/b/.claude").exists(), "left behind");
        assert_eq!(std::fs::read_dir(&runs).unwrap().count(), 0);
        // A launch that was killed took nothing back and its mark went with its process: the other one takes its list too
        start(&first);
        start(&second);
        ALIVE.lock().unwrap().retain(|(path, _)| path != &first.run);
        assert!(others(&first.run) && !others(&second.run));
        take_back(&second.run);
        remove_run(&second.run);
        assert!(shared.iter().all(|path| !path.exists()) && !first.run.exists(), "a killed launch's placeholders stayed");
        // ...and with nobody left to do it, the next launch does before its recipe looks (begin)
        start(&first);
        ALIVE.lock().unwrap().retain(|(path, _)| path != &first.run);
        begin(&second.run).unwrap();
        assert!(shared.iter().all(|path| !path.exists()) && !first.run.exists());
        take_back(&second.run);
        // What was written in a placeholder is never removed
        start(&first);
        std::fs::write(shared[0].join("x.sh"), "kept").unwrap();
        take_back(&first.run);
        remove_run(&first.run);
        assert!(shared[0].join("x.sh").is_file() && !shared[1].exists());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_launch_is_alive_while_its_containers_watcher_holds_its_mark() {
        let home = temp("watched");
        let (killed, next) = (home.join("runs/1-a"), home.join("runs/2-b"));
        begin(&killed).unwrap();
        // The watcher's own copy of the descriptor: the launcher is gone, the container not yet
        let watcher = unsafe { libc::fcntl(mark_fd(&killed).unwrap(), libc::F_DUPFD_CLOEXEC, 3) };
        ALIVE.lock().unwrap().retain(|(path, _)| path != &killed);
        assert!(mark_fd(&killed).is_none() && others(&next));
        unsafe { libc::close(watcher) };
        assert!(!others(&next) && !mark_of(&killed).exists());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_repository_that_holds_the_project_is_bare_and_holds_nothing_else() {
        let home = temp("holds");
        let folder = home.join("code/folder");
        let plain = folder.join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        // A folder with no repository of its own, dressed up as one with a folder in it as its worktree
        repository(&folder);
        std::fs::create_dir_all(folder.join("worktrees/w")).unwrap();
        std::fs::write(folder.join("worktrees/w/gitdir"), format!("{}\n", plain.join(".git").display())).unwrap();
        std::fs::write(folder.join("worktrees/w/commondir"), "../..\n").unwrap();
        std::fs::write(plain.join(".git"), format!("gitdir: {}\n", folder.join("worktrees/w").display())).unwrap();
        let refused = || recipe(&table(), &request(&home, &plain, Mode::Open, DEFAULT, "claude")).unwrap_err();
        let taken = || recipe(&table(), &request(&home, &plain, Mode::Open, DEFAULT, "claude")).map(|recipe| recipe.writable.contains(&folder));
        assert_eq!(project_of(&plain, &home).unwrap().common, Some(folder.clone()));
        assert!(refused().contains("a folder that holds this one") && refused().contains(&s(&folder.join("config"))), "{}", refused());
        // A bare repository with its worktree in it and nothing else is taken; the settings held there and a lock are not "else"
        std::fs::write(folder.join("config"), "[core]\n\tbare = true\n").unwrap();
        for name in ["hooks", "info", ".claude"] {
            std::fs::create_dir_all(folder.join(name)).unwrap();
        }
        std::fs::write(folder.join("packed-refs.lock"), "").unwrap();
        assert_eq!(taken(), Ok(true));
        // What the person put there since (a clone, a file) would be the agent's to change: refused, and named
        std::fs::create_dir_all(folder.join("api/.git/hooks")).unwrap();
        assert!(refused().contains(&format!("{} is not that", folder.join("api").display())), "{}", refused());
        std::fs::remove_dir_all(folder.join("api")).unwrap();
        std::fs::write(folder.join("README"), "x").unwrap();
        assert!(refused().contains(&s(&folder.join("README"))));
        std::fs::remove_file(folder.join("README")).unwrap();
        // A folder that only says it is a worktree, with no folder of the repository's worktrees naming it back, is not one
        std::fs::create_dir_all(folder.join("other")).unwrap();
        std::fs::write(folder.join("other/.git"), format!("gitdir: {}\n", folder.join("worktrees/w").display())).unwrap();
        assert!(refused().contains(&s(&folder.join("other"))));
        std::fs::create_dir_all(folder.join("worktrees/o")).unwrap();
        std::fs::write(folder.join("worktrees/o/gitdir"), format!("{}\n", folder.join("other/.git").display())).unwrap();
        std::fs::write(folder.join("other/.git"), format!("gitdir: {}\n", folder.join("worktrees/o").display())).unwrap();
        assert_eq!(taken(), Ok(true));
        // ...and one kept a folder deeper (git worktree add feature/x), but nothing else there
        std::fs::create_dir_all(folder.join("feature/x")).unwrap();
        std::fs::create_dir_all(folder.join("worktrees/x")).unwrap();
        std::fs::write(folder.join("worktrees/x/gitdir"), format!("{}\n", folder.join("feature/x/.git").display())).unwrap();
        std::fs::write(folder.join("feature/x/.git"), format!("gitdir: {}\n", folder.join("worktrees/x").display())).unwrap();
        assert_eq!(taken(), Ok(true));
        std::fs::create_dir_all(folder.join("feature/hooks")).unwrap();
        std::fs::write(folder.join("feature/hooks/x"), "x").unwrap();
        assert!(refused().contains(&s(&folder.join("feature/hooks/x"))), "{}", refused());
        std::fs::remove_dir_all(folder.join("feature/hooks")).unwrap();

        // The .bare layout, a submodule in one of its worktrees: its repository is in the worktree's folder inside .bare,
        // which the .git at the top names by the folder that holds it
        let top = home.join("code/proj");
        let (bare, main) = (top.join(".bare"), top.join("main"));
        let module = bare.join("worktrees/main/modules/lib");
        std::fs::create_dir_all(main.join("lib")).unwrap();
        repository(&bare);
        repository(&module);
        std::fs::write(top.join(".git"), "gitdir: ./.bare\n").unwrap();
        std::fs::write(bare.join("worktrees/main/gitdir"), format!("{}\n", main.join(".git").display())).unwrap();
        std::fs::write(bare.join("worktrees/main/commondir"), "../..\n").unwrap();
        std::fs::write(main.join(".git"), format!("gitdir: {}\n", bare.join("worktrees/main").display())).unwrap();
        std::fs::write(main.join("lib/.git"), "gitdir: ../../.bare/worktrees/main/modules/lib\n").unwrap();
        std::fs::write(module.join("config"), "[core]\n\tbare = false\n\tworktree = ../../../../../main/lib\n").unwrap();
        let project = project_of(&main.join("lib"), &home).unwrap();
        assert_eq!((project.top.clone(), project.common.clone()), (main.join("lib"), Some(module.clone())));
        assert!(recipe(&table(), &request(&home, &main.join("lib"), Mode::Open, DEFAULT, "claude")).is_ok());
        // ...and a .git above that names another folder still refuses, naming the stray .git as the likely cause
        std::fs::write(top.join(".git"), "gitdir: ./main\n").unwrap();
        let why = project_of(&main.join("lib"), &home).unwrap_err();
        assert!(why.contains("is in the work tree of the repository at") && why.contains(&format!("a stray {}", top.join(".git").display())), "{why}");
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn what_is_mounted_is_looked_at_against_what_was_planned() {
        let home = temp("mounted");
        let project = home.join("code/p");
        std::fs::create_dir_all(project.join("a")).unwrap();
        std::fs::create_dir_all(home.join("cache/x")).unwrap();
        std::fs::write(home.join("cache/f"), "").unwrap();
        let v = |words: &[&str]| words.iter().map(|word| word.to_string()).collect::<Vec<String>>();
        let p = s(&project);
        let (a, cache, away) = (format!("{p}/a"), s(&home.join("cache")), format!("{p}/away"));
        // The recipe's mounts in order: a bind, a memory folder, a layer with its source, and what is no mount passed over
        let args = v(&["--ro-bind", "/", "/", "--tmpfs", "/run", "--perms", "0700", "--dir", "/x", "--bind", &p, &p, "--overlay-src", &cache, "--overlay", "/u", "/w", &a,
            "--bind", &a, &a, "--bind", &p, &p, "--tmpfs", &away, "--remount-ro", "/run", "--chdir", &p]);
        assert_eq!(
            mounts_of(&args),
            vec![('b', Some("/"), "/"), ('t', None, "/run"), ('b', Some(p.as_str()), p.as_str()), ('o', Some(cache.as_str()), a.as_str()), ('b', Some(a.as_str()), a.as_str()),
                ('b', Some(p.as_str()), p.as_str()), ('t', None, away.as_str())]
        );
        // Only what lies where the agent writes is listed. A mount that a later one covers is only counted; the last at a
        // place is noted by what it is, with how many the recipe makes there
        let mut request = request(&home, &project, Mode::Open, DEFAULT, "claude");
        let recipe = Recipe { args, writable: vec![project.clone()], ..Default::default() };
        let meta = std::fs::metadata(&project).unwrap();
        let (dev, ino) = (std::os::unix::fs::MetadataExt::dev(&meta), std::os::unix::fs::MetadataExt::ino(&meta));
        assert_eq!(planned(&recipe, &request).unwrap(), format!("c\x000\x000\x002\x00{p}\x00c\x000\x000\x002\x00{a}\x00c\x000\x000\x002\x00{a}\x00b\x00{dev}\x00{ino}\x002\x00{p}\x00t\x000\x000\x001\x00{away}\x00"));
        // A layer that nothing covers is listed with the names in its source
        let layer = Recipe { args: v(&["--overlay-src", &cache, "--overlay", "/u", "/w", &a]), writable: vec![project.clone()], ..Default::default() };
        let cache_meta = std::fs::metadata(home.join("cache")).unwrap();
        let listed = planned(&layer, &request).unwrap();
        assert_eq!(listed, format!("o\x00{}\x00{}\x001\x00{a}\x002\x00dx\x00ff\x00", std::os::unix::fs::MetadataExt::dev(&cache_meta), std::os::unix::fs::MetadataExt::ino(&cache_meta)));
        // A source with a link on its way is never opened: the launch stops; the launch's own files are read as they are
        std::os::unix::fs::symlink(home.join("cache"), project.join("link")).unwrap();
        let through = Recipe { args: v(&["--bind", &format!("{p}/link/x"), &format!("{p}/link/x")]), writable: vec![project.clone()], ..Default::default() };
        assert!(planned(&through, &request).unwrap_err().contains("with no link followed"));
        request.run = project.join("link");
        assert!(planned(&through, &request).is_ok());

        // Inside, against the table of mounts. /proc is a mount in every place this test runs; a folder made here is not
        let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let proc = std::fs::metadata("/proc").unwrap();
        let (dev, ino) = (std::os::unix::fs::MetadataExt::dev(&proc), std::os::unix::fs::MetadataExt::ino(&proc));
        let record = |kind: &str, dev: u64, ino: u64, count: usize, place: &str| format!("{kind}\x00{dev}\x00{ino}\x00{count}\x00{place}\x00");
        assert_eq!(mounts_are(&(record("b", dev, ino, 1, "/proc") + &record("c", 0, 0, 1, "/proc")), &table), Ok(()));
        let why = |list: String| mounts_are(&list, &table).unwrap_err();
        // What is there is another thing than was noted: the source was read through a link
        assert!(why(record("b", dev, ino + 1, 1, "/proc")).contains("not what the sandbox planned"));
        assert!(why(record("t", 0, 0, 1, "/proc")).contains("not what the sandbox planned"));
        // Fewer mounts at the place than the recipe made, covered or not: one went where a link led
        assert!(why(record("c", 0, 0, 1, &a)).contains("not mounted where"));
        assert!(why(record("b", dev, ino, 99, "/proc")).contains("not mounted where"));
        // The place is there but is no mount of its own, or has a link on its way
        let mut fake = table.clone();
        for place in [&a, &format!("{p}/link/x")] {
            fake.push_str(&format!("9999 1 0:1 / {place} rw - tmpfs tmpfs rw\n"));
        }
        let fake_is = |list: String| mounts_are(&list, &fake).unwrap_err();
        let meta = std::fs::metadata(&a).unwrap();
        assert!(fake_is(record("b", std::os::unix::fs::MetadataExt::dev(&meta), std::os::unix::fs::MetadataExt::ino(&meta), 1, &a)).contains("not a mount of its own"));
        assert!(fake_is(record("b", 1, 1, 1, &format!("{p}/link/x"))).contains("with no link followed"));
        // A path with a space in it is read from the table as it is
        let (by_id, places) = mount_table("36 35 98:0 /mnt1 /mnt\\0402/a rw,noatime master:1 - ext3 /dev/root rw\n37 36 0:5 / /mnt\\0402/a rw - overlay overlay rw\n");
        assert_eq!(by_id.get("37"), Some(&("/mnt 2/a".to_string(), "overlay".to_string())));
        assert_eq!(places.get("/mnt 2/a"), Some(&2));
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// The fourth review of audit 2026-12-23: opencode's ~/.cache/opencode/ was never found in the table of mounts, and an
    /// agent's folder under a link of the person's stopped the launch
    #[test]
    fn a_place_is_listed_as_the_table_of_mounts_writes_it() {
        let home = temp("listed");
        let (project, disk) = (home.join("code/site"), home.join("disk"));
        for dir in [&project, &disk.join("agent/inner"), &home.join("own")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::os::unix::fs::symlink(&disk, home.join(".cache")).unwrap();
        let request = request(&home, &project, Mode::Open, DEFAULT, "claude");
        let words = |list: &[String]| list.to_vec();
        let agent = home.join(".cache/agent");
        let bind = |source: &Path, place: &str| words(&["--bind".into(), s(source), place.into()]);
        let own = Recipe { args: bind(&agent, &format!("{}/", agent.display())), writable: vec![project.clone(), agent.clone()], ..Default::default() };
        assert!(planned(&own, &request).unwrap().ends_with(&format!("\x001\x00{}\x00", disk.join("agent").display())));
        // A link in the agent's own folder, or on the way to the project, is never followed
        std::os::unix::fs::symlink(home.join("own"), disk.join("agent/link")).unwrap();
        for (source, writable) in [(agent.join("link/x"), agent.clone()), (home.join(".cache/agent/inner"), home.join(".cache/agent/inner"))] {
            let request = Request { project: Some(Project { top: writable.clone(), git: None, common: None }), ..request.clone() };
            let through = Recipe { args: bind(&source, &s(&source)), writable: vec![writable], ..Default::default() };
            assert!(planned(&through, &request).unwrap_err().contains("with no link followed"), "{}", source.display());
        }
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_permission_never_gives_the_running_system() {
        let runtime = Path::new("/run/user/1000");
        for own in [
            "/run", "/run/user", "/run/user/1000", "/run/user/1000/bus", "/run/user/1000/gvfs", "/run/user/1000/amethystora/agent-sandbox", "/run/user/1001/gvfs/x", "/run/docker.sock",
            "/run/dbus/system_bus_socket", "/run/media", "/run/mediax/a", "/tmp", "/var/tmp", "/tmp/.X11-unix/X0", "/proc", "/proc/1/root", "/sys/fs/cgroup", "/dev", "/dev/shm/x",
        ] {
            assert!(of_the_session(Path::new(own), runtime), "{own}");
        }
        for file in ["/run/media/ada/USB", "/run/user/1000/gvfs/smb-share:server=nas,share=x", "/tmp/x", "/var/tmp/build", "/var/srv/x", "/mnt/x", "/devel/x", "/home/ada/run"] {
            assert!(!of_the_session(Path::new(file), runtime), "{file}");
        }
        // A runtime folder kept elsewhere is no more given, nor what holds it
        assert!(of_the_session(Path::new("/tmp/rt/bus"), Path::new("/tmp/rt")) && of_the_session(Path::new("/tmp"), Path::new("/tmp/rt")));
        let home = temp("session-places");
        for (kind, place) in [("write", "/proc"), ("show", "/proc"), ("show", "/dev/null"), ("write", "/sys")] {
            assert!(Permission::parse(&format!("{kind}={place}"), &home).unwrap_err().contains("which a sandbox is never given"), "{kind}={place}");
            assert!(Permission::stored(&format!("{kind}={place}"), &home, "/x").is_err());
        }
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_link_in_a_read_only_folder_to_where_it_writes_and_a_project_in_a_cache_stop_the_launch() {
        let home = temp("readonly-link");
        for dir in ["code/a", ".claude/hooks", ".claude/scripts", ".cargo/registry/src/x"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::write(home.join(".claude/scripts/guard.sh"), "x").unwrap();
        std::os::unix::fs::symlink(home.join(".claude/scripts/guard.sh"), home.join(".claude/hooks/guard.sh")).unwrap();
        let refused = recipe(&table(), &request(&home, &home.join("code/a"), Mode::Open, DEFAULT, "claude")).unwrap_err();
        assert!(refused.contains("hooks/guard.sh") && refused.contains("link"), "{refused}");
        std::fs::remove_file(home.join(".claude/hooks/guard.sh")).unwrap();
        // A project inside a build cache would lose every change with the cache's layer
        let cached = home.join(".cargo/registry/src/x");
        let mut inside = request(&home, &home.join("code/a"), Mode::Open, DEFAULT, "claude");
        inside.project = Some(Project { top: cached.clone(), git: None, common: None });
        let refused = recipe(&table(), &inside).unwrap_err();
        assert!(refused.contains("inside the build cache"), "{refused}");
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_link_in_the_agents_folder_that_must_be_read_only_stops_the_launch() {
        let home = temp("link");
        for dir in ["code/a", ".claude", "dotfiles"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::write(home.join("dotfiles/settings.json"), "{}").unwrap();
        std::os::unix::fs::symlink(home.join("dotfiles/settings.json"), home.join(".claude/settings.json")).unwrap();
        let project = home.join("code/a");
        let refused = recipe(&table(), &request(&home, &project, Mode::Open, DEFAULT, "claude")).unwrap_err();
        assert!(refused.contains(".claude/settings.json") && refused.contains("link"), "{refused}");
        // ...and a script a command names, behind a link
        std::fs::remove_file(home.join(".claude/settings.json")).unwrap();
        std::fs::write(home.join("dotfiles/line.sh"), "x").unwrap();
        std::os::unix::fs::symlink(home.join("dotfiles/line.sh"), home.join(".claude/line.sh")).unwrap();
        std::fs::write(home.join(".claude/settings.json"), r#"{"statusLine": {"command": "~/.claude/line.sh"}}"#).unwrap();
        assert!(recipe(&table(), &request(&home, &project, Mode::Open, DEFAULT, "claude")).is_err());
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// Audit 2026-12-23, A-3: a link an earlier launch left in the project, at a path the recipe mounts or on the way to one,
    /// stops the launch, since the mount would be made where the link leads
    #[test]
    fn a_link_in_the_project_on_a_path_that_is_mounted_stops_the_launch() {
        use std::os::unix::fs::symlink;
        let home = temp("project-link");
        for dir in ["code/site/.git/hooks", "code/site/.git/info", ".ssh", ".config/gh", ".claude", "go", ".codex", "elsewhere/packages"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::write(home.join(".ssh/id_ed25519"), "k").unwrap();
        std::fs::write(home.join("code/site/.git/config"), "[core]\n").unwrap();
        let project = home.join("code/site");
        // The project as it was read before the links were left
        let asked = request(&home, &project, Mode::Open, DEFAULT, "claude");
        let launch = || recipe(&table(), &asked);
        assert!(launch().is_ok());
        // A settings file of the project that was not there (only watched), a settings folder, and the names in .git that are
        // passed over while missing: each made a link to a hidden place
        for (name, target) in [
            (".mcp.json", "../../.ssh/id_ed25519"),
            (".claude", "../../.ssh"),
            (".git/config.worktree", "../../../.ssh/id_ed25519"),
            (".git/info/attributes", "../../../../.ssh/id_ed25519"),
            (".git/gitdir", "../../../.ssh/id_ed25519"),
        ] {
            symlink(target, project.join(name)).unwrap();
            let refused = launch().expect_err(name);
            assert!(refused.contains(&s(&project.join(name))) && refused.contains("is a link"), "{refused}");
            std::fs::remove_file(project.join(name)).unwrap();
        }
        // A folder on the way: .git/worktrees, which an ordinary repository has none of, made a link to a folder of the home,
        // whose folders (a hidden one among them) would each be bound writable where the link leads; .git/info, and
        // .git/modules with a repository behind it, the same
        symlink("../../../.config", project.join(".git/worktrees")).unwrap();
        let refused = launch().expect_err("worktrees");
        assert!(refused.contains(&s(&project.join(".git/worktrees"))) && !refused.contains("/gh"), "{refused}");
        std::fs::remove_file(project.join(".git/worktrees")).unwrap();
        std::fs::create_dir_all(home.join("elsewhere/modules/lib")).unwrap();
        std::fs::write(home.join("elsewhere/modules/lib/config"), "[core]\n").unwrap();
        std::fs::write(home.join("elsewhere/modules/lib/HEAD"), "ref: refs/heads/main\n").unwrap();
        symlink("../../../elsewhere/modules", project.join(".git/modules")).unwrap();
        assert!(launch().expect_err("modules").contains(&s(&project.join(".git/modules"))));
        std::fs::remove_file(project.join(".git/modules")).unwrap();
        std::fs::write(home.join("elsewhere/attributes"), "* text\n").unwrap();
        std::fs::remove_dir(project.join(".git/info")).unwrap();
        symlink("../../../elsewhere", project.join(".git/info")).unwrap();
        assert!(launch().expect_err("info").contains(&s(&project.join(".git/info"))));
        std::fs::remove_file(project.join(".git/info")).unwrap();
        assert!(launch().is_ok(), "the links gone, it starts again");
        // A build cache and a toolchain that lie inside the project (Go's, in a project that is ~/go)
        let mut go = table();
        go.caches.push("go/pkg".into());
        go.tools.push("go/bin".into());
        let mut inside = request(&home, &home.join("go"), Mode::Open, DEFAULT, "claude");
        symlink("../.ssh", home.join("go/pkg")).unwrap();
        assert!(recipe(&go, &inside).expect_err("a cache").contains(&s(&home.join("go/pkg"))));
        std::fs::remove_file(home.join("go/pkg")).unwrap();
        symlink("../.ssh", home.join("go/bin")).unwrap();
        inside.mode = Mode::Closed;
        assert!(recipe(&go, &inside).expect_err("a toolchain").contains(&s(&home.join("go/bin"))));
        // The agent's own program, where it was not installed and a link stands in its folder instead
        let mut codex = table();
        codex.agents.get_mut("codex").unwrap().programs.push(".codex/packages".into());
        let asked = request(&home, &project, Mode::Open, DEFAULT, "codex");
        assert!(recipe(&codex, &asked).is_ok());
        symlink("../elsewhere/packages", home.join(".codex/packages")).unwrap();
        assert!(recipe(&codex, &asked).expect_err("a program").contains(&s(&home.join(".codex/packages"))));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn its_memory_and_its_shells_snapshots_are_layers_and_its_transcripts_stay() {
        let home = temp("memory");
        for dir in ["code/site", ".claude/projects/-elsewhere/memory"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        let project = home.join("code/site");
        let name = project_name(&project);
        assert!(name.starts_with('-') && !name.contains('/') && name.ends_with("-code-site"), "{name}");
        let recipe = recipe(&table(), &request(&home, &project, Mode::Open, DEFAULT, "claude")).unwrap();
        let projects = home.join(".claude/projects");
        let layer = layer_at(&recipe, &projects).expect("the projects a layer");
        let keep = at(&recipe, "--bind", &projects.join(&name)).expect("this project's folder the real one");
        let memory = layer_at(&recipe, &projects.join(&name).join("memory")).expect("its memory a layer");
        assert!(at(&recipe, "--bind", &home.join(".claude")).unwrap() < layer && layer < keep && keep < memory);
        assert!(layer_at(&recipe, &home.join(".claude/shell-snapshots")).is_some());
        assert!(recipe.make.contains(&Make::Dir(projects.join(&name))));
        assert!(recipe.make.contains(&Make::Placeholder(projects.join(&name).join("memory"))));
        assert!(recipe.make.contains(&Make::Placeholder(home.join(".claude/shell-snapshots"))));
        assert!(recipe.layers.contains(&projects.join(&name).join("memory")));
        // The editor's connection: an empty folder of its own
        assert!(at(&recipe, "--tmpfs", &home.join(".claude/ide")).is_some_and(|ide| ide > at(&recipe, "--bind", &home.join(".claude")).unwrap()));
        // Started below the top of the project, its folder for that place stays the real one too
        let mut below = request(&home, &project, Mode::Open, DEFAULT, "claude");
        std::fs::create_dir_all(project.join("src")).unwrap();
        below.dir = project.join("src");
        let recipe = super::recipe(&table(), &below).unwrap();
        assert!(at(&recipe, "--bind", &projects.join(project_name(&project.join("src")))).is_some());
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// Audit 2026-12-23, A-4: the places in its own folder where an agent keeps programs that its next plain start runs are
    /// held by the shipped table, a layer where it must still write them and read-only where its installer does
    #[test]
    fn the_shipped_table_holds_the_places_an_agent_keeps_programs_in() {
        let table = crate::agents::shipped();
        let home = temp("programs");
        let project = home.join("code/site");
        std::fs::create_dir_all(&project).unwrap();
        for (agent, kind, folder, line) in [
            ("agy", "layer", ".gemini", ".gemini/bin"),
            ("agy", "layer", ".gemini", ".gemini/antigravity-cli/bin"),
            ("agy", "layer", ".gemini", ".gemini/antigravity-cli/builtin"),
            ("opencode", "layer", ".cache/opencode", ".cache/opencode"),
            ("opencode", "layer", ".local/share/opencode", ".local/share/opencode/bin"),
            ("copilot", "layer", ".copilot", ".copilot/pkg"),
            ("claude", "program", ".claude", ".claude/local"),
        ] {
            let place = home.join(line);
            std::fs::create_dir_all(&place).unwrap();
            let recipe = recipe(&table, &request(&home, &project, Mode::Open, DEFAULT, agent)).unwrap_or_else(|why| panic!("{agent}: {why}"));
            let bound = at(&recipe, "--bind", &home.join(folder)).unwrap_or_else(|| panic!("{agent}'s folder is not writable"));
            // A layer over the folder itself is named with the folder's last / (as its read-only places are)
            let layered = || recipe.args.windows(6).position(|w| w[0] == "--overlay-src" && Path::new(&w[1]) == place && w[2] == "--overlay" && Path::new(&w[5]) == place);
            let held = if kind == "layer" { layered() } else { at(&recipe, "--ro-bind", &place) };
            assert!(held.is_some_and(|held| held > bound), "{line} is not a {kind} over {agent}'s folder");
            assert!(line == folder || at(&recipe, "--bind", &place).is_none(), "{line} is bound writable");
        }
        // Where its program is kept on the home, a sandbox on a profile has it too, read-only, with the home's folder hidden
        std::fs::create_dir_all(home.join(agents::PROFILES).join("work/.claude")).unwrap();
        let recipe = recipe(&table, &request(&home, &project, Mode::Open, "work", "claude")).unwrap();
        assert!(at(&recipe, "--ro-bind", &home.join(".claude/local")).is_some() && at(&recipe, "--bind", &home.join(".claude")).is_none());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_closed_sandbox_hides_a_secret_inside_a_toolchain_and_a_hidden_line_takes_a_glob() {
        let home = temp("toolsecret");
        for dir in ["code/a", ".config/git", ".config/Bitwarden CLI"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::write(home.join(".config/git/config"), "[user]\n").unwrap();
        std::fs::write(home.join(".config/git/credentials"), "https://u:p@example.org\n").unwrap();
        std::fs::write(home.join(".config/Bitwarden CLI/data.json"), "{}").unwrap();
        let project = home.join("code/a");
        let closed = recipe(&table(), &request(&home, &project, Mode::Closed, DEFAULT, "claude")).unwrap();
        let tool = at(&closed, "--ro-bind", &home.join(".config/git")).expect("git's folder given");
        let credentials = home.join(".config/git/credentials");
        assert!(closed.args.windows(3).position(|w| w == ["--ro-bind", "/dev/null", s(&credentials).as_str()]).is_some_and(|hidden| hidden > tool));
        assert!(closed.hidden.contains(&credentials));
        let open = recipe(&table(), &request(&home, &project, Mode::Open, DEFAULT, "claude")).unwrap();
        assert!(open.hidden.contains(&credentials) && open.hidden.contains(&home.join(".config/Bitwarden CLI")));
        assert!(at(&open, "--tmpfs", &home.join(".config/Bitwarden CLI")).is_some());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn the_words_a_settings_file_runs_are_found_in_json_toml_and_markdown() {
        let toml = "model = \"x\"\nnotify = [\"python3\", \"/h/.codex/notify.py\"]\n[mcp_servers.docs]\ncommand = \"node\"\nargs = [\n  \"/h/.codex/docs.js\",\n]\n\
            [mcp_servers.docs.env]\nNODE_PATH = \"/h/.codex/lib\"\n[other]\npath = \"/h/.codex/not-a-command\"\n";
        let words = named_words(Path::new("/h/.codex/config.toml"), toml);
        for word in ["/h/.codex/notify.py", "/h/.codex/docs.js", "/h/.codex/lib"] {
            assert!(words.iter().any(|found| found == word), "{word} in {words:?}");
        }
        assert!(!words.iter().any(|found| found.contains("not-a-command")), "{words:?}");
        // JSON with comments, read line by line
        let jsonc = "{\n  // a comment\n  \"command\": \"bash $HOME/.cursor/hook.sh\",\n  \"name\": \"/h/.cursor/plain\"\n}\n";
        let words = named_words(Path::new("/h/.cursor/hooks.json"), jsonc);
        assert!(words.contains(&"$HOME/.cursor/hook.sh".to_string()) && !words.iter().any(|found| found.contains("plain")), "{words:?}");
        let words = named_words(Path::new("/h/.claude/CLAUDE.md"), "See @RTK.md, mail a@b and @~/x.md.");
        assert_eq!(words, vec!["RTK.md".to_string(), "~/x.md".to_string()]);
        // A word as a path: whole, from the home, from the agent's variable, relative only for an @file
        let (home, vars) = (Path::new("/h"), vec![("CLAUDE_CONFIG_DIR".to_string(), PathBuf::from("/p/.claude"))]);
        assert_eq!(word_path("~/a/../b.sh", Path::new("/x"), home, &vars, false), Some(PathBuf::from("/h/b.sh")));
        assert_eq!(word_path("${CLAUDE_CONFIG_DIR}/s.sh", Path::new("/x"), home, &vars, false), Some(PathBuf::from("/p/.claude/s.sh")));
        assert_eq!(word_path("$HOMEX/s.sh", Path::new("/x"), home, &vars, false), None);
        assert_eq!(word_path("s.sh", Path::new("/x"), home, &vars, false), None);
        assert_eq!(word_path("s.md", Path::new("/x"), home, &vars, true), Some(PathBuf::from("/x/s.md")));
        assert_eq!(word_path("/../etc", Path::new("/x"), home, &vars, false), None);
    }

    #[test]
    fn the_shipped_table_layers_claudes_memory_and_hides_the_new_secrets() {
        let table = crate::agents::shipped();
        let claude = &table.agents["claude"];
        for line in [".claude/projects", ".claude/projects/{project}/memory", ".claude/shell-snapshots"] {
            assert!(claude.layers.iter().any(|layer| layer == line), "{line}");
        }
        assert!(claude.keeps.iter().any(|keep| keep == ".claude/projects/{project}") && claude.empties.iter().any(|empty| empty == ".claude/ide"));
        for secret in [".config/git/credentials", ".cargo/credentials.toml", ".pgpass", ".my.cnf", ".config/glab-cli", ".vault-token", ".azure", ".config/hub",
            ".terraform.d/credentials.tfrc.json", ".config/op", ".config/Bitwarden*CLI"] {
            assert!(table.hidden.iter().any(|hidden| hidden == secret), "{secret}");
        }
        // No layer is a login, and every layer, kept place and empty folder is inside the agent's own folder
        for (agent, paths) in &table.agents {
            for line in paths.layers.iter().chain(&paths.keeps).chain(&paths.empties) {
                assert!(paths.dirs.iter().any(|dir| Path::new(line).starts_with(dir)) && !paths.logins.contains(line), "{agent} {line}");
            }
        }
    }
}
