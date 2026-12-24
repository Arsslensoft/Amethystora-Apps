//! `ame dev open|close NAME`: a project of yours, from a record in your own configuration (~/.config/amethystora/dev/open), never
//! from a repository: its services, terminals with their folders and commands, the agent's profile and local names. `--suggest`
//! proposes lines from the repository's files, each said yes to by you, and asked again when its file changes.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::util::{self, clean, say, tr, trf};

const USAGE: &str = "usage: ame dev open NAME | ame dev open --suggest [NAME] | ame dev open --list | ame dev close NAME";
const SERVICES: &str = "/usr/libexec/amethystora-dev-services";
const NAMES: &str = "/usr/libexec/amethystora-dev-names";
const SELF: &str = "/usr/libexec/amethystora-dev-project";
const MOST_RECORD: u64 = 64 * 1024;
const MOST_TABS: usize = 16;
/// The repository's files that lines are suggested from
const SOURCES: [&str; 9] = [
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
    "Procfile",
    ".devcontainer/devcontainer.json",
    ".devcontainer.json",
    "justfile",
    "Justfile",
];

#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Record {
    pub folder: String,
    pub services: Vec<String>,
    pub profile: Option<String>,
    /// Whether what the folder would run by itself has been shown
    pub inspected: bool,
    pub tab: Vec<Tab>,
    pub name: Vec<Name>,
    /// File of the repository to the digest its lines were said yes to
    pub sources: BTreeMap<String, String>,
}

#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct Tab {
    pub title: String,
    /// Relative to the project's folder, or absolute
    pub folder: String,
    pub command: String,
    /// The repository file the line came from
    pub from: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Name {
    pub name: String,
    pub port: u16,
}

pub fn project_name(name: &str) -> bool {
    (1..=40).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !name.starts_with(['-', '_'])
}

/// As `ame dev service` names them
fn service_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn plain(text: &str, most: usize) -> bool {
    text.len() <= most
        && !text.chars().any(|c| {
            c.is_control()
                || matches!(c as u32, 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f)
        })
}

/// The record, or why it is not one this takes
pub fn parse(text: &str) -> Result<Record, String> {
    let record: Record = toml::from_str(text).map_err(|e| e.to_string())?;
    let bad = |what: &str| Err(what.to_string());
    if !Path::new(&record.folder).is_absolute() || !plain(&record.folder, 4096) {
        return bad("folder");
    }
    if record.services.len() > 16 || !record.services.iter().all(|s| service_name(s)) {
        return bad("services");
    }
    if record.profile.as_deref().is_some_and(|p| !project_name(p)) {
        return bad("profile");
    }
    if record.tab.len() > MOST_TABS
        || !record.tab.iter().all(|t| {
            plain(&t.title, 60)
                && plain(&t.folder, 4096)
                && plain(&t.command, 1000)
                && t.from.as_deref().is_none_or(|f| SOURCES.contains(&f))
        })
    {
        return bad("tab");
    }
    if record.name.len() > 16
        || !record
            .name
            .iter()
            .all(|n| amethystora_dev_names::names::short(&n.name).is_some() && n.port != 0)
    {
        return bad("name");
    }
    Ok(record)
}

fn folder_of_records() -> PathBuf {
    util::config().join("open")
}

fn path_of(name: &str) -> PathBuf {
    folder_of_records().join(format!("{name}.toml"))
}

fn load(name: &str) -> Result<Record, String> {
    if !project_name(name) {
        return Err(tr(
            "A project's name is lower-case letters, digits, - and _.",
        ));
    }
    let text = util::read_text(&path_of(name), MOST_RECORD).map_err(|_| {
        trf(
            "There is no project named {name}. Make one in its folder with: ame dev open --suggest",
            &[("name", name)],
        )
    })?;
    parse(&text).map_err(|why| {
        trf(
            "{file} is not a project record this can use: {why}",
            &[
                ("file", &path_of(name).display().to_string()),
                ("why", &clean(&why)),
            ],
        )
    })
}

fn save(name: &str, record: &Record) -> Result<(), String> {
    let text = toml::to_string_pretty(record).map_err(|e| e.to_string())?;
    util::write_new(&path_of(name), text.as_bytes()).map_err(|e| e.to_string())
}

fn digest(folder: &Path, file: &str) -> Option<String> {
    let path = folder.join(file);
    if !util::inside(folder, &path) {
        return None;
    }
    let bytes = util::read(&path, 256 * 1024).ok()?;
    Some(
        Sha256::digest(bytes)
            .iter()
            .fold(String::new(), |mut out, b| {
                let _ = write!(out, "{b:02x}");
                out
            }),
    )
}

/// A Procfile's `name: command` lines
pub fn procfile(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
        .map(|(name, command)| (name.to_string(), command.trim().to_string()))
        .filter(|(_, command)| !command.is_empty())
        .take(MOST_TABS)
        .collect()
}

/// A justfile's recipes a person runs while working on a project
pub fn recipes(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let Some((head, _)) = line.split_once(':') else {
            continue;
        };
        let name = head
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_start_matches('@');
        // A recipe that takes an argument cannot be run by its name alone
        if matches!(name, "dev" | "serve" | "start" | "run" | "watch")
            && head.trim() == head.trim_end()
            && !line.starts_with([' ', '\t'])
            && head.split_whitespace().count() == 1
        {
            found.push(name.to_string());
        }
    }
    found.dedup();
    found
}

/// The tabs the folder's files suggest
pub fn suggestions(folder: &Path) -> Vec<Tab> {
    let mut tabs = Vec::new();
    let read = |file: &str| {
        let path = folder.join(file);
        (util::inside(folder, &path))
            .then(|| util::read_text(&path, 256 * 1024).ok())
            .flatten()
    };
    let tab = |title: &str, command: String, from: &str| Tab {
        title: title.to_string(),
        folder: ".".into(),
        command,
        from: Some(from.to_string()),
    };
    for file in SOURCES {
        let Some(text) = read(file) else { continue };
        match file {
            "Procfile" => tabs.extend(
                procfile(&text)
                    .into_iter()
                    .map(|(name, command)| tab(&name, command, file)),
            ),
            "justfile" | "Justfile" => tabs.extend(
                recipes(&text)
                    .into_iter()
                    .map(|r| tab(&r, format!("just {r}"), file)),
            ),
            ".devcontainer/devcontainer.json" | ".devcontainer.json" => tabs.push(tab(
                "container",
                "ame dev container up && ame dev container shell".into(),
                file,
            )),
            _ => tabs.push(tab(
                "services",
                format!("podman compose -f {file} up"),
                file,
            )),
        }
    }
    tabs.retain(|t| plain(&t.command, 1000) && plain(&t.title, 60));
    tabs.truncate(MOST_TABS);
    tabs
}

fn suggest(name: Option<&str>) -> Result<(), String> {
    let folder = std::env::current_dir()
        .and_then(fs::canonicalize)
        .map_err(|e| e.to_string())?;
    let folder = util::repository(&folder).unwrap_or(folder);
    let name = match name {
        Some(name) => name.to_string(),
        None => folder
            .file_name()
            .map(|n| {
                n.to_string_lossy()
                    .to_ascii_lowercase()
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                    .collect::<String>()
            })
            .map(|n| n.trim_matches('-').chars().take(40).collect())
            .unwrap_or_default(),
    };
    if !project_name(&name) {
        return Err(tr(
            "A project's name is lower-case letters, digits, - and _.",
        ));
    }
    let proposed = suggestions(&folder);
    if proposed.is_empty() {
        say(&tr(
            "No compose.yaml, Procfile, devcontainer.json or justfile recipe here to suggest from.",
        ));
    }
    let held = if path_of(&name).exists() {
        Some(load(&name)?)
    } else {
        None
    };
    let mut record = held.unwrap_or_else(|| Record {
        folder: folder.display().to_string(),
        ..Record::default()
    });
    record.tab.retain(|t| t.from.is_none());
    record.sources.clear();
    record.inspected = true;
    util::what_runs(&folder);
    for tab in proposed {
        let from = tab.from.clone().unwrap_or_default();
        say(&format!("\n{}: {}", clean(&from), tab.command));
        if record.tab.len() < MOST_TABS
            && util::confirm(&tr("Run this in a terminal when you open the project?"))
            && let Some(digest) = digest(&folder, &from)
        {
            record.sources.insert(from, digest);
            record.tab.push(tab);
        }
    }
    if record.tab.is_empty() {
        record.tab.push(Tab {
            title: "shell".into(),
            folder: ".".into(),
            ..Tab::default()
        });
    }
    if !util::confirm(&trf("Write the project {name}?", &[("name", &name)])) {
        return Err(tr("Nothing was written."));
    }
    save(&name, &record)?;
    say(&trf(
        "Written: {file}. Open it with: ame dev open {name}",
        &[
            ("file", &path_of(&name).display().to_string()),
            ("name", &name),
        ],
    ));
    Ok(())
}

/// Lines whose file changed since they were said yes to are asked about again; a line not said yes to is left out this time
fn reconsider(name: &str, record: &mut Record, folder: &Path) -> Result<Vec<usize>, String> {
    let changed: Vec<String> = record
        .tab
        .iter()
        .filter_map(|t| t.from.clone())
        .filter(|from| {
            record.sources.get(from).cloned() != digest(folder, from)
                || digest(folder, from).is_none()
        })
        .collect();
    let mut left_out = Vec::new();
    let mut agreed = BTreeMap::new();
    for (index, tab) in record.tab.iter().enumerate() {
        let Some(from) = tab.from.as_ref().filter(|f| changed.contains(f)) else {
            continue;
        };
        say(&trf(
            "{file} changed since you said yes to this line:",
            &[("file", &clean(from))],
        ));
        say(&format!("  {}", tab.command));
        if digest(folder, from).is_some() && util::confirm(&tr("Run it still?")) {
            agreed.entry(from.clone()).or_insert(true);
        } else {
            agreed.insert(from.clone(), false);
            left_out.push(index);
        }
    }
    let mut written = false;
    for (from, all) in agreed {
        if all && let Some(digest) = digest(folder, &from) {
            record.sources.insert(from, digest);
            written = true;
        }
    }
    if written {
        save(name, record)?;
    }
    Ok(left_out)
}

fn unit(name: &str) -> String {
    format!("amethystora-project-{name}")
}

fn started_file(name: &str) -> Result<PathBuf, String> {
    Ok(util::runtime()
        .map_err(|e| e.to_string())?
        .join("projects")
        .join(format!("{name}.started")))
}

/// The services that are not running, started, and remembered so that `close` stops only those
fn start_services(name: &str, record: &Record) -> Result<(), String> {
    if record.services.is_empty() {
        return Ok(());
    }
    let listed = util::output(Command::new(SERVICES).args(["list", "--json"])).unwrap_or_default();
    let rows: serde_json::Value = serde_json::from_str(&listed).unwrap_or_default();
    let file = started_file(name)?;
    let mut started: Vec<String> = util::read_text(&file, 4096)
        .map(|t| t.lines().map(str::to_string).collect())
        .unwrap_or_default();
    for service in &record.services {
        let row = rows
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["name"].as_str() == Some(service));
        match row {
            None => say(&trf(
                "No service is named {name}: add it with ame dev service add.",
                &[("name", service)],
            )),
            Some(row) if row["state"].as_str() == Some("active") => {}
            Some(_) => {
                if Command::new(SERVICES)
                    .args(["start", service])
                    .status()
                    .is_ok_and(|s| s.success())
                    && !started.contains(service)
                {
                    started.push(service.clone());
                }
            }
        }
    }
    util::write_new(&file, started.join("\n").as_bytes()).map_err(|e| e.to_string())
}

/// A kitty session: tab titles made plain, and each tab a run of this program with the record's name and the tab's number, so
/// that no text of the record is read by the session's parser
pub fn session(name: &str, record: &Record, left_out: &[usize]) -> String {
    let mut out = String::new();
    for (index, tab) in record
        .tab
        .iter()
        .enumerate()
        .filter(|(index, _)| !left_out.contains(index))
    {
        let title: String = tab
            .title
            .chars()
            .filter(|c| c.is_alphanumeric() || " -_.".contains(*c))
            .take(60)
            .collect();
        let _ = writeln!(
            out,
            "new_tab {}\nlaunch {SELF} tab {name} {index}",
            if title.trim().is_empty() {
                "shell"
            } else {
                title.trim()
            }
        );
    }
    out
}

fn tab_folder(record: &Record, tab: &Tab) -> PathBuf {
    Path::new(&record.folder).join(if tab.folder.is_empty() {
        "."
    } else {
        &tab.folder
    })
}

fn open(name: &str) -> Result<(), String> {
    let mut record = load(name)?;
    let folder = PathBuf::from(&record.folder);
    if !folder.is_dir() {
        return Err(trf(
            "The project's folder {folder} is not there.",
            &[("folder", &clean(&record.folder))],
        ));
    }
    if !record.inspected {
        util::what_runs(&folder);
        record.inspected = true;
        save(name, &record)?;
    }
    let left_out = reconsider(name, &mut record, &folder)?;
    start_services(name, &record)?;
    for entry in &record.name {
        if Path::new(NAMES).exists()
            && !Command::new(NAMES)
                .args(["add", &entry.name, &entry.port.to_string()])
                .status()
                .is_ok_and(|s| s.success())
        {
            say(&trf(
                "The name {name} was not set up.",
                &[("name", &entry.name)],
            ));
        }
    }
    if let Some(profile) = &record.profile {
        // The agent is off unless the person turned it on: then there is nothing to switch
        if util::output(Command::new("amethystora-agent").arg("status")).is_some() {
            let _ = Command::new("amethystora-agent")
                .args(["profile", "use", profile])
                .arg(&folder)
                .status();
        }
    }
    let text = session(name, &record, &left_out);
    if text.is_empty() {
        return Ok(());
    }
    let file = util::runtime()
        .map_err(|e| e.to_string())?
        .join("projects")
        .join(format!("{name}.session"));
    util::write_new(&file, text.as_bytes()).map_err(|e| e.to_string())?;
    let unit = unit(name);
    if Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", &unit])
        .status()
        .is_ok_and(|s| s.success())
    {
        say(&trf(
            "The project's terminals are open already. Close them with: ame dev close {name}",
            &[("name", name)],
        ));
        return Ok(());
    }
    let started = Command::new("systemd-run")
        .args([
            "--user",
            "--quiet",
            "--collect",
            &format!("--unit={unit}"),
            "--",
            "kitty",
            "-o",
            "allow_remote_control=no",
            "--session",
        ])
        .arg(&file)
        .status();
    if !started.is_ok_and(|s| s.success()) {
        return Err(tr("The terminals could not be opened."));
    }
    Ok(())
}

fn close(name: &str) -> Result<(), String> {
    if !project_name(name) {
        return Err(tr(
            "A project's name is lower-case letters, digits, - and _.",
        ));
    }
    let _ = Command::new("systemctl")
        .args(["--user", "stop", &unit(name)])
        .stderr(Stdio::null())
        .status();
    let file = started_file(name)?;
    for service in util::read_text(&file, 4096)
        .unwrap_or_default()
        .lines()
        .filter(|s| service_name(s))
    {
        let _ = Command::new(SERVICES).args(["stop", service]).status();
    }
    let _ = fs::remove_file(file);
    say(&trf("{name} is closed.", &[("name", name)]));
    Ok(())
}

/// Inside one of the project's terminals: the tab's command, then a shell
pub fn tab(name: &str, index: &str) -> Result<(), String> {
    let record = load(name)?;
    let tab = index
        .parse::<usize>()
        .ok()
        .and_then(|i| record.tab.get(i))
        .ok_or(USAGE)?;
    std::env::set_current_dir(tab_folder(&record, tab)).map_err(|e| e.to_string())?;
    let shell = std::env::var_os("SHELL").unwrap_or_else(|| "bash".into());
    if !tab.command.is_empty() {
        say(&format!("$ {}", tab.command));
        // The person's own line, run by their shell as if they had typed it
        let _ = Command::new("bash")
            .args(["-l", "-c", &tab.command])
            .status();
    }
    Err(std::os::unix::process::CommandExt::exec(Command::new(shell).arg("-l")).to_string())
}

fn list() -> Result<(), String> {
    let mut names: Vec<String> = fs::read_dir(folder_of_records())
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .strip_suffix(".toml")
                .map(str::to_string)
        })
        .filter(|n| project_name(n))
        .collect();
    names.sort();
    if names.is_empty() {
        say(&tr(
            "No project yet. Make one in its folder with: ame dev open --suggest",
        ));
    }
    names.iter().for_each(|n| println!("{n}"));
    Ok(())
}

pub fn run(args: &[String]) -> Result<(), String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["open", "--list"] | ["open"] => list(),
        ["open", "--suggest"] => suggest(None),
        ["open", "--suggest", name] => suggest(Some(name)),
        ["open", name] => open(name),
        ["close", name] => close(name),
        ["tab", name, index] => tab(name, index),
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests;
