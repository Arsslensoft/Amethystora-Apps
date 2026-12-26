//! `ame dev ci`: the repository's own GitHub workflow (`act`) or GitLab pipeline (`gitlab-ci-local`), run in containers on this
//! computer. The program that reads the repository runs in a sandbox that sees the repository read-only and, instead of the
//! account's podman socket, the filter of docker.rs, and a network of its own (network.rs). Secrets come from the Vault for one run, into memory inside the sandbox,
//! and only to a GitHub workflow.

mod network;

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Seek, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use amethystora_vault_client::{Refusal, exchange};
use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use self::network::{Network, SECRETS_FD};
use crate::docker::Filter;
use crate::util::{self, clean, say, tr, trf};

const USAGE: &str =
    "usage: ame dev ci [--secret NAME[=ITEM]]... [WORKFLOW] [JOB]  |  ame dev ci --gitlab [JOB]...";
/// Where act keeps the images of its runners
const LABELS: [&str; 3] = ["ubuntu-latest", "ubuntu-24.04", "ubuntu-22.04"];
const MOST_WORKFLOWS: usize = 64;

#[derive(Debug, Default, PartialEq)]
pub struct Asked {
    pub gitlab: bool,
    /// (the name the run sees, the name of the item in the Vault)
    pub secrets: Vec<(String, String)>,
    pub words: Vec<String>,
}

pub fn variable(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
}

/// A workflow file, a job: never an option of the program's
fn word(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && !text.starts_with('-')
        && !text.starts_with('.')
        && text
            .chars()
            .all(|c| c.is_alphanumeric() || "_.- :".contains(c))
}

pub fn asked(args: &[String]) -> Result<Asked, String> {
    let mut asked = Asked::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--gitlab" => asked.gitlab = true,
            "--secret" => {
                let value = args.next().ok_or(USAGE)?;
                let (name, item) = value.split_once('=').unwrap_or((value, value));
                if !variable(name)
                    || item.is_empty()
                    || asked.secrets.iter().any(|(n, _)| n == name)
                    || asked.secrets.len() >= 32
                {
                    return Err(tr(
                        "A secret is named as a variable is: letters, digits and _.",
                    ));
                }
                asked.secrets.push((name.to_string(), item.to_string()));
            }
            text if word(text) && asked.words.len() < 16 => asked.words.push(text.to_string()),
            _ => return Err(USAGE.into()),
        }
    }
    Ok(asked)
}

/// What GitHub does with a workflow and act does not
pub fn ignored(text: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim_start();
        for (start, what) in [
            ("concurrency:", "concurrency"),
            ("permissions:", "permissions"),
            ("id-token:", "OpenID Connect (id-token)"),
        ] {
            if line.starts_with(start) && !found.contains(&what) {
                found.push(what);
            }
        }
    }
    found
}

fn workflows(repo: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(repo.join(".github/workflows"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
        .take(MOST_WORKFLOWS)
        .collect();
    found.sort();
    found
}

/// Whether the run is GitHub's (act) or GitLab's. gitlab-ci-local puts every variable on the command line of `docker create`,
/// where every program of this computer can read it, so no secret of the vault is given to it.
pub fn pipeline(asked: &Asked, repo: &Path) -> Result<bool, String> {
    let github = !asked.gitlab && !workflows(repo).is_empty();
    if !github && !repo.join(".gitlab-ci.yml").is_file() {
        return Err(tr(
            "This repository has no .github/workflows and no .gitlab-ci.yml.",
        ));
    }
    if !github && !asked.secrets.is_empty() {
        return Err(tr(
            "--secret does not work with a GitLab pipeline: gitlab-ci-local puts every variable on a command line, where other programs of this computer can read it. Nothing was run.",
        ));
    }
    Ok(github)
}

/// The .secrets file act reads (godotenv): single quotes keep a value as it is; where that cannot, double quotes with escapes.
/// None where neither would give act the same value.
pub fn dotenv(secrets: &[(String, Zeroizing<String>)]) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::new());
    for (name, value) in secrets {
        if value.contains('\0') {
            return None;
        }
        if !value.contains('\'') && !value.ends_with('\\') {
            let _ = writeln!(out, "{name}='{}'", value.as_str());
        } else if value.ends_with('"') || value.ends_with('\\') {
            return None;
        } else {
            let escaped = Zeroizing::new(
                value
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('$', "\\$")
                    .replace('\n', "\\n")
                    .replace('\r', "\\r"),
            );
            let _ = writeln!(out, "{name}=\"{}\"", escaped.as_str());
        }
    }
    Some(out)
}

fn vault(request: &Value) -> Result<Value, String> {
    let socket = Path::new(amethystora_vault_client::SOCKET);
    let answer = exchange(socket, request, std::time::Duration::from_secs(300));
    let why = match answer {
        Ok(answer) if answer["ok"] == json!(true) => return Ok(answer),
        Ok(answer) => Refusal::from_name(answer["why"].as_str().unwrap_or("failed")),
        Err(why) => why,
    };
    Err(match why {
        Refusal::Closed => tr("The vault is closed. Open it with: ame vault open"),
        Refusal::NotSetUp => {
            tr("There is no vault on this account yet. Set one up with: ame vault setup")
        }
        Refusal::Refused => {
            tr("The vault did not give it: you said no, or this may not be asked here.")
        }
        _ => tr("The vault could not do that. Try again in a moment."),
    })
}

/// The passwords named, each asked of the person here and, as its own setting says, by the Vault
fn secrets(wanted: &[(String, String)]) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let listed = vault(&json!({"v": 1, "op": "list", "kind": "password"}))?;
    let mut ids = Vec::new();
    for (name, item) in wanted {
        let fitting: Vec<&str> = listed["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|i| i["name"].as_str() == Some(item))
            .filter_map(|i| i["id"].as_str())
            .collect();
        match fitting.as_slice() {
            [id] => ids.push((name.clone(), (*id).to_string())),
            [] => {
                return Err(trf(
                    "The vault has no password named {name}.",
                    &[("name", &clean(item))],
                ));
            }
            _ => {
                return Err(trf(
                    "The vault has more than one password named {name}.",
                    &[("name", &clean(item))],
                ));
            }
        }
    }
    let names: Vec<&str> = wanted.iter().map(|(name, _)| name.as_str()).collect();
    say(&tr(
        "The workflow can read a secret it is given and send it anywhere on the network.",
    ));
    say(&tr(
        "While a job runs, Podman holds what it was given in its own files. The job's container is removed when the run ends.",
    ));
    if !util::confirm(&trf(
        "Give these to this run: {names}?",
        &[("names", &names.join(", "))],
    )) {
        return Err(tr("Nothing was run."));
    }
    ids.into_iter()
        .map(|(name, id)| {
            let answer = vault(&json!({"v": 1, "op": "password-copy", "id": id}))?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(answer["secret"].as_str().unwrap_or(""))
                .map(Zeroizing::new)
                .map_err(|_| tr("The vault could not do that. Try again in a moment."))?;
            let value = std::str::from_utf8(&bytes)
                .map_err(|_| tr("The vault could not do that. Try again in a moment."))?;
            Ok((name, Zeroizing::new(value.to_string())))
        })
        .collect()
}

/// A file that exists only in memory, which the sandbox copies into its own tmpfs
fn in_memory(text: &[u8]) -> io::Result<OwnedFd> {
    // SAFETY: the name is a C string; no flag, so that the sandbox's program inherits it
    let fd = unsafe { libc::memfd_create(c"ame-ci".as_ptr(), 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor, owned from here
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut file = File::from(owned);
    file.write_all(text)?;
    file.rewind()?;
    Ok(file.into())
}

pub struct Sandbox<'a> {
    pub repo: &'a Path,
    pub socket: &'a Path,
    /// The programs' own cache between runs
    pub cache: &'a Path,
    /// gitlab-ci-local's state, mounted over the repository's .gitlab-ci-local
    pub state: Option<&'a Path>,
    pub secrets: Option<i32>,
    /// The resolv.conf of the run's network, and where it goes
    pub resolver: &'a (PathBuf, PathBuf),
    pub new_session: bool,
}

/// bubblewrap's arguments up to the program: the system read-only, the repository read-only, nothing else of the home. The network
/// it shares is the run's own: these are only ever run through `Network::command`.
pub fn bwrap(sandbox: &Sandbox) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    let mut add = |words: &[&dyn AsRef<std::ffi::OsStr>]| {
        args.extend(words.iter().map(|w| w.as_ref().to_os_string()))
    };
    add(&[
        &"--unshare-all",
        &"--share-net",
        &"--die-with-parent",
        &"--clearenv",
    ]);
    if sandbox.new_session {
        add(&[&"--new-session"]);
    }
    add(&[
        &"--ro-bind",
        &"/usr",
        &"/usr",
        &"--ro-bind",
        &"/etc",
        &"/etc",
    ]);
    for (from, to) in [
        ("usr/bin", "/bin"),
        ("usr/sbin", "/sbin"),
        ("usr/lib", "/lib"),
        ("usr/lib64", "/lib64"),
        ("var/home", "/home"),
    ] {
        add(&[&"--symlink", &from, &to]);
    }
    add(&[
        &"--ro-bind-try",
        &"/var/home/linuxbrew",
        &"/var/home/linuxbrew",
    ]);
    // Not the folder of this computer's resolver: its socket answers whoever reaches it
    let (file, place) = sandbox.resolver;
    if let Some(parent) = place.parent().filter(|p| p.starts_with("/run")) {
        add(&[&"--dir", &parent]);
    }
    add(&[&"--ro-bind", &file, &place]);
    add(&[
        &"--proc",
        &"/proc",
        &"--dev",
        &"/dev",
        &"--tmpfs",
        &"/tmp",
        &"--dir",
        &"/tmp/home",
    ]);
    add(&[&"--ro-bind", &sandbox.repo, &sandbox.repo]);
    if let Some(state) = sandbox.state {
        let inside = sandbox.repo.join(".gitlab-ci-local");
        add(&[&"--bind", &state, &inside]);
    }
    add(&[
        &"--bind",
        &sandbox.cache,
        &"/tmp/home/.cache",
        &"--bind",
        &sandbox.socket,
        &"/run/ci/api.sock",
    ]);
    if let Some(fd) = sandbox.secrets {
        add(&[
            &"--perms",
            &"0400",
            &"--ro-bind-data",
            &fd.to_string(),
            &"/run/ci/secrets",
        ]);
    }
    for (name, value) in [
        ("HOME", "/tmp/home"),
        ("PATH", "/home/linuxbrew/.linuxbrew/bin:/usr/bin"),
        ("DOCKER_HOST", "unix:///run/ci/api.sock"),
        // The engine behind the filter builds the classic way
        ("DOCKER_BUILDKIT", "0"),
        // act asks api.nektosact.com for notices, with its version, the system and the processor, unless this is set
        ("ACT_DISABLE_VERSION_CHECK", "1"),
    ] {
        add(&[&"--setenv", &name, &value]);
    }
    for name in ["TERM", "LANG", "COLORTERM", "NO_COLOR"] {
        if let Some(value) = std::env::var_os(name) {
            add(&[&"--setenv", &name, &value]);
        }
    }
    add(&[&"--chdir", &sandbox.repo, &"--"]);
    args
}

pub fn act_args(runner: &str, workflow: Option<&str>, job: Option<&str>) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    for label in LABELS {
        args.extend(["-P".into(), format!("{label}={runner}")]);
    }
    args.extend(
        [
            "--pull=false",
            // No engine socket in a job, no path of this computer or unsafe option from a workflow (the filter refuses them too)
            "--container-daemon-socket",
            "-",
            "--container-options-policy",
            "restrict",
            "--network",
            "bridge",
            "--bind=false",
            // act's cache server would listen on the network's address
            "--no-cache-server",
            "--rm",
            "--detect-event",
            // GitHub reads none of these from the repository, and they may hold what is not meant for CI
            "--secret-file",
            "/run/ci/secrets",
            "--env-file",
            "/dev/null",
            "--var-file",
            "/dev/null",
            "--input-file",
            "/dev/null",
        ]
        .map(String::from),
    );
    if let Some(workflow) = workflow {
        args.extend(["-W".into(), format!(".github/workflows/{workflow}")]);
    }
    if let Some(job) = job {
        args.extend(["-j".into(), job.to_string()]);
    }
    args
}

pub fn gitlab_args(jobs: &[String]) -> Vec<String> {
    let mut args: Vec<String> = [
        // Jobs run in containers: without these a job with no image runs on the computer itself, and the repository's own
        // .gitlab-ci-local-env may ask for that
        "--shell-executor-no-image=false",
        "--force-shell-executor=false",
        "--privileged=false",
        "--mount-cache=false",
        "--artifacts-to-source=false",
        "--container-executable=docker",
        "--state-dir=.gitlab-ci-local",
    ]
    .map(String::from)
    .into();
    args.extend(jobs.iter().cloned());
    args
}

/// Whether a program in the sandbox could type into this terminal (TIOCSTI), which a new session stops at the price of Ctrl+C
fn can_type() -> bool {
    fs::read_to_string("/proc/sys/dev/tty/legacy_tiocsti").map_or(true, |v| v.trim() != "0")
}

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What a repository's cache, volumes, containers and networks are told apart by
fn key(repo: &Path) -> String {
    let digest = Sha256::digest(repo.as_os_str().as_encoded_bytes());
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// `ci-filter SOCKET`: the filter alone on a socket of the account's, in front of its podman socket, for the lab's checks
pub fn filter_alone(args: &[String]) -> Result<(), String> {
    let [socket, engine] = args else {
        return Err("usage: amethystora-dev-project ci-filter SOCKET ENGINE".into());
    };
    let listener = UnixListener::bind(socket).map_err(|e| e.to_string())?;
    let here = std::env::current_dir().map_err(|e| e.to_string())?;
    Filter::new(PathBuf::from(engine), key(&here)).listen(listener);
    Ok(())
}

/// `ci-inside`: network.rs's second step
pub fn inside() -> Result<(), String> {
    let args: Vec<OsString> = std::env::args_os().skip(2).collect();
    std::process::exit(network::inside(&args)?)
}

pub fn run(args: &[String]) -> Result<(), String> {
    let asked = asked(args)?;
    let here = std::env::current_dir().map_err(|e| e.to_string())?;
    let repo = util::repository(&here).ok_or_else(|| tr("Run this inside a repository."))?;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|h| fs::canonicalize(h).ok())
        .unwrap_or_default();
    if home.starts_with(&repo) {
        return Err(tr(
            "Your whole home folder is a repository: ame dev ci would show all of it to the workflow. Run it in a project.",
        ));
    }
    let github = pipeline(&asked, &repo)?;
    let (mut workflow, mut job) = (None, None);
    if github {
        for text in &asked.words {
            if workflow.is_none() && repo.join(".github/workflows").join(text).is_file() {
                workflow = Some(text.as_str());
            } else if job.is_none() {
                job = Some(text.as_str());
            } else {
                return Err(USAGE.into());
            }
        }
        let mut unheard: Vec<&str> = workflows(&repo)
            .iter()
            .filter(|p| workflow.is_none_or(|w| p.file_name().is_some_and(|n| n == w)))
            .filter_map(|p| util::read_text(p, 256 * 1024).ok())
            .flat_map(|text| ignored(&text))
            .collect();
        unheard.sort_unstable();
        unheard.dedup();
        if !unheard.is_empty() {
            say(&trf(
                "act does not do what these ask, unlike GitHub: {list}",
                &[("list", &unheard.join(", "))],
            ));
        }
    }
    let program = util::fetch("brew", if github { "act" } else { "gitlab-ci-local" })?;
    let runner = if github {
        Some(util::fetch("container", "ci-runner")?)
    } else {
        None
    };
    let secrets = secrets(&asked.secrets)?;
    let file =
        if github {
            Some(dotenv(&secrets).ok_or_else(|| {
                tr("One of these secrets cannot be written the way act reads it.")
            })?)
        } else {
            None
        };

    let runtime = util::runtime().map_err(|e| e.to_string())?;
    let engine = runtime
        .parent()
        .map(|p| p.join("podman/podman.sock"))
        .ok_or_else(|| tr("The container engine could not be started."))?;
    if !Command::new("systemctl")
        .args(["--user", "start", "podman.socket"])
        .status()
        .is_ok_and(|s| s.success())
        || !engine.exists()
    {
        return Err(tr("The container engine could not be started."));
    }
    let folder = Folder(runtime.join(format!("ci-{}", std::process::id())));
    util::private_folder(&folder.0).map_err(|e| e.to_string())?;
    let socket = folder.0.join("api.sock");
    let listener = UnixListener::bind(&socket).map_err(|e| e.to_string())?;
    let key = key(&repo);
    let filter = Filter::new(engine, key.clone());
    let serving = filter.clone();
    std::thread::spawn(move || serving.listen(listener));

    // One cache a repository, so that one project's cannot change what another runs
    let cache = util::cache().join("ci").join(key);
    util::private_folder(&cache).map_err(|e| e.to_string())?;
    let state = (!github).then(|| cache.join("state"));
    if let Some(state) = &state {
        util::private_folder(state).map_err(|e| e.to_string())?;
        let inside = repo.join(".gitlab-ci-local");
        match fs::symlink_metadata(&inside) {
            Ok(found) if found.is_dir() => {}
            Ok(_) => {
                return Err(tr(
                    ".gitlab-ci-local in this repository is not a folder, so nothing is run.",
                ));
            }
            Err(_) => fs::create_dir(&inside).map_err(|e| e.to_string())?,
        }
    }

    let network = Network::new(&folder.0, file)?;
    let sandbox = Sandbox {
        repo: &repo,
        socket: &socket,
        cache: &cache,
        state: state.as_deref(),
        secrets: github.then_some(SECRETS_FD),
        resolver: &network.resolver,
        new_session: can_type(),
    };
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut arguments = bwrap(&sandbox);
    arguments.extend([
        "/usr/bin/env".into(),
        "--default-signal=INT".into(),
        program.into(),
    ]);
    let mut command = network.command(&[me.into(), "ci-inside".into()], &arguments);
    match &runner {
        Some(runner) => command.args(act_args(runner, workflow, job)),
        None => command.args(gitlab_args(&asked.words)),
    };
    // Ctrl+C and a closed terminal are the program's to answer (it stops its containers); this one stays to tidy up. What stands
    // between the two would end at a Ctrl+C and take the program with it, so it is started ignoring that key, and the last step
    // gives the key back. In a session of its own the program never gets the key, and ending what is between ends it.
    let answers = !sandbox.new_session;
    // SAFETY: ignoring signals, and putting the defaults back in the child before it runs
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        command.pre_exec(move || {
            if !answers {
                libc::signal(libc::SIGINT, libc::SIG_DFL);
            }
            libc::signal(libc::SIGHUP, libc::SIG_DFL);
            Ok(())
        });
    }
    let status = network::spoken(&mut command);
    if !secrets.is_empty() && !filter.sweep() {
        say(&tr(
            "A container of this run could not be removed, so Podman may still hold a secret in its files. Look with: podman ps -a",
        ));
    }
    let status = status.map_err(|e| e.to_string())?;
    if let Some(state) = &state {
        say(&trf(
            "Artifacts and logs of the jobs are in {folder}",
            &[("folder", &state.display().to_string())],
        ));
    }
    drop(folder);
    if status.success() {
        Ok(())
    } else {
        Err(tr("The run did not succeed."))
    }
}

#[cfg(test)]
mod tests;
