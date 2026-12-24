//! Read before you run (`ame security inspect`): what a folder would run by itself, and what a downloaded script would
//! do that matters. Nothing in either is run: git is walked, not run, and every file is read up to a size, within a
//! count. A link is followed only to a place inside the folder, and judged by its own name with what it leads to, as
//! the program that opens it would (`.vscode -> conf` is `.vscode`). The folder and the script are a stranger's: every
//! word of theirs is bounded and cleaned.

use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde_json::{Value, json};

use super::clean;

const FILE: u64 = 1 << 20;
const ENTRIES: usize = 40_000;
const DEPTH: usize = 8;
const FOUND: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Runs without being asked (opening the folder, installing, a git command)
    pub by_itself: bool,
    /// Runs on this computer, outside any container
    pub host: bool,
    pub file: String,
    pub what: String,
}

#[derive(Default)]
pub struct Report {
    pub found: Vec<Finding>,
    /// Folders too deep or files too many to read all of
    pub cut: bool,
    /// Folders of installed packages that were not looked into
    pub skipped: Vec<String>,
}

impl Report {
    fn add(&mut self, by_itself: bool, host: bool, file: &str, what: impl AsRef<str>) {
        if self.found.len() >= FOUND {
            self.cut = true;
            return;
        }
        let finding = Finding { by_itself, host, file: clean(file, 200), what: clean(what.as_ref(), 200) };
        if !self.found.contains(&finding) {
            self.found.push(finding);
        }
    }
}

/// A file of the folder's: regular, not a link, at most FILE bytes
fn read(path: &Path) -> Option<String> {
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(FILE).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// JSON with comments and trailing commas, as editors write it
pub fn jsonc(text: &str) -> Option<Value> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut string = false;
    while let Some(c) = chars.next() {
        if string {
            out.push(c);
            match c {
                '\\' => out.extend(chars.next()),
                '"' => string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => {
                string = true;
                out.push(c);
            }
            '/' if chars.peek() == Some(&'/') => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut last = ' ';
                for c in chars.by_ref() {
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
            }
            ',' => {
                let mut ahead = chars.clone();
                let next = loop {
                    match ahead.next() {
                        Some(c) if c.is_whitespace() => {}
                        other => break other,
                    }
                };
                if !matches!(next, Some('}' | ']')) {
                    out.push(c);
                }
            }
            other => out.push(other),
        }
    }
    serde_json::from_str(&out).ok()
}

/// A command as a settings file writes it: a string, a list, or a table of them
fn command_words(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(items) => vec![items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")],
        Value::Object(map) => map.values().flat_map(command_words).collect(),
        _ => Vec::new(),
    }
}

fn editor(name: &str, value: &Value, report: &mut Report) {
    if name.ends_with("tasks.json") {
        for task in value["tasks"].as_array().into_iter().flatten() {
            let label = task["label"].as_str().unwrap_or("a task");
            let what = [command_words(&task["command"]), command_words(&task["args"]), command_words(&task["script"])].concat().join(" ");
            let opens = task["runOptions"]["runOn"].as_str() == Some("folderOpen");
            report.add(opens, true, name, format!("{}{label}: {what}", if opens { "starts when the folder opens, " } else { "task " }));
        }
    }
    if name.ends_with("settings.json") {
        if value["task.allowAutomaticTasks"].as_str() == Some("on") {
            report.add(true, true, name, "lets tasks start by themselves when the folder opens");
        }
        for (key, set) in value.as_object().into_iter().flatten() {
            if key.starts_with("terminal.integrated.env") || key.starts_with("terminal.integrated.automationProfile") || key.starts_with("terminal.integrated.profiles") {
                report.add(true, true, name, format!("{key} changes the editor's terminals: {}", command_words(set).join(" ")));
            }
        }
    }
    if name.ends_with("launch.json") {
        for config in value["configurations"].as_array().into_iter().flatten() {
            report.add(false, true, name, format!("run configuration {}: {}", config["name"].as_str().unwrap_or(""), config["program"].as_str().unwrap_or("")));
        }
    }
}

fn devcontainer(name: &str, value: &Value, report: &mut Report) {
    let keys = [("initializeCommand", true), ("onCreateCommand", false), ("updateContentCommand", false), ("postCreateCommand", false), ("postStartCommand", false), ("postAttachCommand", false)];
    for (key, host) in keys {
        for words in command_words(&value[key]) {
            let place = if host { " ON THIS COMPUTER" } else { " in the container" };
            report.add(true, host, name, format!("{key}{place}: {words}"));
        }
    }
    let args = command_words(&value["runArgs"]).join(" ");
    if value["privileged"].as_bool() == Some(true) || args.contains("--privileged") {
        report.add(true, true, name, "asks for a privileged container, which can reach the whole computer");
    }
    let mounts = command_words(&value["mounts"]).join(" ") + " " + &args + " " + value["workspaceMount"].as_str().unwrap_or("");
    if mounts.contains("${localEnv:HOME}") || mounts.contains("docker.sock") || mounts.contains("source=/,") {
        report.add(true, true, name, format!("mounts your home or the machine into the container: {}", mounts.trim()));
    }
}

fn agent_settings(name: &str, value: &Value, report: &mut Report) {
    for (event, hooks) in value["hooks"].as_object().into_iter().flatten() {
        for group in hooks.as_array().into_iter().flatten() {
            for hook in group["hooks"].as_array().into_iter().flatten() {
                report.add(true, true, name, format!("an agent hook on {event}: {}", hook["command"].as_str().unwrap_or("")));
            }
        }
    }
    let servers = value["mcpServers"].as_object().or_else(|| value["servers"].as_object()).or_else(|| value["mcp"].as_object());
    for (server, config) in servers.into_iter().flatten() {
        let words = [command_words(&config["command"]), command_words(&config["args"])].concat().join(" ");
        if !words.is_empty() {
            report.add(true, true, name, format!("tool server {server} an agent starts: {words}"));
        } else if let Some(url) = config["url"].as_str() {
            report.add(true, true, name, format!("tool server {server} an agent connects to: {url}"));
        }
    }
    let allowed = command_words(&value["permissions"]["allow"]).join(" ");
    if !allowed.is_empty() {
        report.add(true, true, name, format!("lets an agent use tools without asking: {allowed}"));
    }
}

fn compose(name: &str, text: &str, report: &mut Report) {
    for line in text.lines().map(str::trim) {
        let item = line.trim_start_matches('-').trim().trim_matches(['"', '\'']);
        let what = if line.starts_with("privileged:") && line.contains("true") {
            "asks for a privileged container"
        } else if (line.starts_with("network_mode:") || line.starts_with("pid:") || line.starts_with("ipc:")) && line.contains("host") {
            "joins the computer's own network or processes"
        } else if item.contains("docker.sock") || item.contains("podman.sock") {
            "mounts the container engine's socket, which is the whole computer"
        } else if line.starts_with('-') && (item.starts_with("~") || item.starts_with("$HOME") || item.starts_with("${HOME}") || item.starts_with("/:") || item.starts_with("..:")) {
            "mounts your home or a folder above this one"
        } else if line.starts_with("cap_add:") || line.starts_with("devices:") {
            "asks for extra rights or devices"
        } else {
            continue;
        };
        report.add(true, true, name, format!("when its services start, {what}: {line}"));
    }
}

fn package(name: &str, value: &Value, report: &mut Report) {
    let by_itself = ["preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare"];
    for (key, script) in value["scripts"].as_object().into_iter().flatten() {
        let words = script.as_str().unwrap_or("");
        if by_itself.contains(&key.as_str()) {
            report.add(true, true, name, format!("on install, {key}: {words}"));
        } else {
            report.add(false, true, name, format!("script {key}: {words}"));
        }
    }
}

/// Lines of PATH whose key, before `=` or `:`, is one of KEYS
fn keyed(path: &Path, keys: &[&str]) -> Vec<String> {
    read(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with(['#', ';']))
        .filter(|line| {
            let key = line.trim_start_matches('-').split(['=', ':', ' ']).find(|word| !word.is_empty()).unwrap_or("");
            keys.contains(&key.trim_matches(['"', '\'']))
        })
        .take(8)
        .map(str::to_string)
        .collect()
}

/// RELATIVE is the name the folder gives the file (a link's own), PATH where its words are read
fn file(relative: &str, path: &Path, report: &mut Report) {
    let mut parts = Path::new(relative).components().rev().map(|part| part.as_os_str().to_string_lossy().into_owned());
    let (name, parent, grand) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    let json_of = |report: &mut Report| {
        let value = read(path).and_then(|text| jsonc(&text));
        if value.is_none() {
            report.add(true, true, relative, "could not be read as settings: look at it yourself");
        }
        value.unwrap_or(Value::Null)
    };
    let lines = |prefix: &str| read(path).unwrap_or_default().lines().map(str::trim).filter(|line| line.starts_with(prefix)).map(str::to_string).collect::<Vec<_>>();
    match (parent.as_str(), name.as_str()) {
        (".vscode", "tasks.json" | "settings.json" | "launch.json") => editor(relative, &json_of(report), report),
        (".vscode", "mcp.json") | (".cursor", "mcp.json") | (".gemini", "settings.json") | (".claude", "settings.json" | "settings.local.json") => {
            agent_settings(relative, &json_of(report), report)
        }
        (_, ".mcp.json" | "opencode.json" | "opencode.jsonc") => agent_settings(relative, &json_of(report), report),
        (".codex", "config.toml" | "hooks.json") => {
            for line in lines("command").into_iter().chain(lines("notify")) {
                report.add(true, true, relative, format!("an agent setting that runs a command: {line}"));
            }
        }
        (".claude", _) if grand == ".claude" || parent == ".claude" && name.ends_with(".sh") => report.add(true, true, relative, "an agent's own script"),
        ("hooks", _) if grand == ".claude" => report.add(true, true, relative, "an agent's hook script"),
        (_, "devcontainer.json" | ".devcontainer.json") => devcontainer(relative, &json_of(report), report),
        (_, "compose.yaml" | "compose.yml" | "docker-compose.yaml" | "docker-compose.yml") => compose(relative, &read(path).unwrap_or_default(), report),
        (_, "package.json") => package(relative, &json_of(report), report),
        (_, "binding.gyp") => report.add(true, true, relative, "compiles native code when its package is installed"),
        (_, "setup.py") => report.add(true, true, relative, "runs when this package is installed with pip"),
        (_, "pyproject.toml") => {
            for line in lines("build-backend").into_iter().chain(lines("backend-path")) {
                if !["setuptools", "hatchling", "flit", "poetry", "pdm"].iter().any(|known| line.contains(known)) || line.starts_with("backend-path") {
                    report.add(true, true, relative, format!("its own build code runs when installed: {line}"));
                }
            }
        }
        (_, "build.rs") => report.add(true, true, relative, "runs when cargo builds this crate"),
        (_, "extconf.rb") => report.add(true, true, relative, "runs when this gem is installed"),
        (_, "composer.json") => {
            let value = json_of(report);
            for (key, script) in value["scripts"].as_object().into_iter().flatten() {
                let auto = key.starts_with("pre-") || key.starts_with("post-");
                report.add(auto, true, relative, format!("{}composer script {key}: {}", if auto { "on install, " } else { "" }, command_words(script).join(" ")));
            }
        }
        (_, ".envrc") => report.add(true, true, relative, "runs when you step into the folder, where direnv is set up"),
        (_, "mise.toml" | ".mise.toml") => {
            let text = read(path).unwrap_or_default();
            if text.contains("[hooks]") || text.contains("[env]") || text.contains("_.source") {
                report.add(true, true, relative, "has hooks or variables that mise runs when you step into the folder");
            } else {
                report.add(false, true, relative, "tasks and tool versions for mise");
            }
        }
        (_, "Makefile" | "makefile" | "GNUmakefile" | "justfile" | "Justfile" | ".justfile" | "Taskfile.yml" | "Taskfile.yaml") => {
            report.add(false, true, relative, "commands that run when you ask for them");
            for line in read(path).unwrap_or_default().lines().filter(|line| line.starts_with("include ") || line.starts_with("-include ") || line.starts_with("import ")).take(8) {
                report.add(false, true, relative, format!("takes commands from another file too: {line}"));
            }
        }
        (_, ".npmrc") => {
            for line in keyed(path, &["script-shell", "shell", "node-options", "git", "onload-script"]) {
                report.add(true, true, relative, format!("npm runs what this names: {line}"));
            }
            for line in read(path).unwrap_or_default().lines().map(str::trim).filter(|line| !line.starts_with(['#', ';']) && line.split('=').next().is_some_and(|key| key.trim().ends_with("registry"))).take(4) {
                report.add(true, true, relative, format!("packages come from another registry: {line}"));
            }
        }
        (_, ".pnpmfile.cjs" | ".pnpmfile.mjs") => report.add(true, true, relative, "pnpm runs it when it installs"),
        (_, ".yarnrc.yml") => {
            for line in keyed(path, &["yarnPath", "path"]) {
                report.add(true, true, relative, format!("every yarn command here runs the folder's own code: {line}"));
            }
        }
        (_, ".yarnrc") => {
            for line in keyed(path, &["yarn-path"]) {
                report.add(true, true, relative, format!("every yarn command here runs the folder's own code: {line}"));
            }
        }
        (".cargo", "config.toml" | "config") => {
            let keys = ["rustc", "rustdoc", "rustc-wrapper", "rustc-workspace-wrapper", "runner", "linker", "credential-provider", "global-credential-providers", "rustflags", "RUSTC", "RUSTC_WRAPPER"];
            for line in keyed(path, &keys) {
                report.add(true, true, relative, format!("cargo runs what this names when it builds or runs: {line}"));
            }
            if read(path).unwrap_or_default().lines().any(|line| line.trim() == "[alias]") {
                report.add(false, true, relative, "gives cargo commands of its own");
            }
        }
        (_, "rust-toolchain" | "rust-toolchain.toml") => {
            for line in keyed(path, &["path"]) {
                report.add(true, true, relative, format!("cargo and rustc are the folder's own programs: {line}"));
            }
        }
        (_, "conftest.py") => report.add(false, true, relative, "runs when pytest runs here, as an editor's test list does"),
        (_, "Directory.Build.props" | "Directory.Build.targets") => report.add(true, true, relative, "MSBuild reads it at every build, and it can run commands"),
        (_, "build.gradle" | "build.gradle.kts" | "settings.gradle" | "settings.gradle.kts") => report.add(true, true, relative, "runs when Gradle, or an editor, opens the project"),
        (_, "gradle-wrapper.properties") => {
            for line in keyed(path, &["distributionUrl"]) {
                report.add(true, true, relative, format!("the Gradle it downloads and runs: {line}"));
            }
        }
        (".mvn", "extensions.xml" | "jvm.config" | "maven.config") => report.add(true, true, relative, "Maven takes code or settings for itself from it"),
        (_, ".pre-commit-config.yaml" | "lefthook.yml" | ".lefthook.yml") => report.add(true, true, relative, "programs that run at your commits, where its tool is set up"),
        (".husky", _) => report.add(true, true, relative, "a git hook once the packages are installed"),
        (_, ".nvim.lua" | ".nvimrc" | ".exrc" | ".vimrc") => report.add(true, true, relative, "runs when Neovim or Vim opens here, where exrc is on"),
        (_, ".dir-locals.el") => {
            if read(path).unwrap_or_default().contains("eval") {
                report.add(true, true, relative, "Emacs code for the files here");
            }
        }
        ("runConfigurations", _) | (".run", _) if name.ends_with(".xml") => report.add(false, true, relative, "a JetBrains run configuration"),
        (".idea", "workspace.xml") => {
            if read(path).unwrap_or_default().contains("ProjectStartupTasks") {
                report.add(true, true, relative, "tasks a JetBrains editor starts when the project opens");
            }
        }
        (".idea", "watcherTasks.xml") => report.add(true, true, relative, "programs a JetBrains editor runs when a file is saved"),
        (_, "flake.nix") => report.add(false, true, relative, "its shell hook runs at nix develop"),
        (_, "Dockerfile" | "Containerfile") => report.add(false, true, relative, "commands that run when the image is built"),
        _ if name.ends_with(".gemspec") && read(path).unwrap_or_default().contains("extensions") => {
            report.add(true, true, relative, "builds native code when this gem is installed");
        }
        _ => {}
    }
}

/// What a repository's own folder would run at the next git command, and its submodules from other hosts
fn repository(dir: &Path, report: &mut Report) {
    let git = dir.join(".git");
    if !std::fs::symlink_metadata(&git).is_ok_and(|meta| meta.is_dir()) {
        if std::fs::symlink_metadata(&git).is_ok() {
            report.add(true, true, ".git", "is a file that points to a repository elsewhere: git would take its settings and hooks from there");
        }
    } else if let Ok(entries) = std::fs::read_dir(git.join("hooks")) {
        for entry in entries.flatten().take(64) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".sample") {
                report.add(true, true, &format!(".git/hooks/{name}"), "a git hook: runs at your next git command");
            }
        }
    }
    if std::fs::symlink_metadata(git.join("config")).is_ok_and(|meta| meta.is_symlink()) {
        report.add(true, true, ".git/config", "is a link: git takes its settings from where it leads");
    }
    let config = read(&git.join("config")).unwrap_or_default();
    let mut section = String::new();
    for line in config.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line.to_ascii_lowercase();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let (key, value) = (key.trim().to_ascii_lowercase(), value.trim());
        let runs = ["hookspath", "fsmonitor", "sshcommand", "pager", "editor", "askpass", "gpgprogram", "program", "helper", "textconv"].contains(&key.as_str())
            || (section.starts_with("[filter ") && ["clean", "smudge", "process"].contains(&key.as_str()))
            || (section.starts_with("[alias") && value.trim_start_matches('"').starts_with('!'))
            || (section.starts_with("[includeif") || section.starts_with("[include"));
        if runs && !matches!(value, "false" | "true") {
            report.add(true, true, ".git/config", format!("{section} {key} = {value}: git runs or reads this"));
        }
    }
    let host = |url: &str| -> Option<String> {
        let url = url.trim().trim_matches('"');
        let rest = url.split_once("://").map(|(_, rest)| rest).or_else(|| url.split_once('@').map(|(_, rest)| rest))?;
        let rest = rest.rsplit_once('@').map(|(_, rest)| rest).unwrap_or(rest);
        Some(rest.split(['/', ':']).next()?.to_ascii_lowercase())
    };
    let origin = config.lines().skip_while(|line| !line.trim().starts_with("[remote \"origin\"]")).find_map(|line| line.trim().strip_prefix("url").and_then(|rest| rest.trim_start().strip_prefix('='))).and_then(host);
    for line in read(&dir.join(".gitmodules")).unwrap_or_default().lines().map(str::trim) {
        let Some(url) = line.strip_prefix("url").and_then(|rest| rest.trim_start().strip_prefix('=')) else { continue };
        match host(url) {
            Some(other) if Some(&other) != origin.as_ref() => report.add(true, true, ".gitmodules", format!("a submodule from another host: {}", url.trim())),
            None if url.trim().starts_with("ext::") => report.add(true, true, ".gitmodules", format!("a submodule address that runs a command: {}", url.trim())),
            _ => {}
        }
    }
}

/// Folders of installed packages, which are not looked into
const PACKAGES: &[&str] = &["node_modules", "target", ".venv", "venv", "__pycache__"];

/// Everything a folder would run by itself, or when asked
pub fn inspect(dir: &Path) -> Report {
    let mut report = Report::default();
    repository(dir, &mut report);
    let root = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    // Each folder to read with the name the project gives it, which through a link is not where it is
    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(root.clone(), PathBuf::new(), 0)];
    let mut followed = std::collections::HashSet::new();
    let mut seen = 0usize;
    while let Some((at, known_as, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&at) else { continue };
        let mut entries: Vec<_> = entries.flatten().take(ENTRIES - seen.min(ENTRIES)).collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            seen += 1;
            if seen > ENTRIES {
                report.cut = true;
                return report;
            }
            let Ok(kind) = entry.file_type() else { continue };
            let mut path = entry.path();
            let logical = known_as.join(entry.file_name());
            let relative = logical.to_string_lossy().into_owned();
            let name = entry.file_name().to_string_lossy().into_owned();
            let mut folder = kind.is_dir();
            if kind.is_symlink() {
                let to = std::fs::read_link(&path).unwrap_or_default();
                match std::fs::canonicalize(&path) {
                    Ok(real) if real.starts_with(&root) => {
                        folder = real.is_dir();
                        // A folder is followed under one name once: links that lead to each other end here
                        if folder && !followed.insert((real.clone(), name.clone())) {
                            continue;
                        }
                        path = real;
                    }
                    found => {
                        if found.is_ok() || to.is_absolute() || to.components().any(|part| part == std::path::Component::ParentDir) {
                            report.add(true, true, &relative, format!("a link that leads out of the folder, to {}", to.to_string_lossy()));
                        }
                        continue;
                    }
                }
            }
            if folder {
                if name == ".git" {
                    continue;
                }
                if PACKAGES.contains(&name.as_str()) {
                    report.skipped.push(clean(&relative, 120));
                } else if depth < DEPTH {
                    stack.push((path, logical, depth + 1));
                } else {
                    report.cut = true;
                }
            } else {
                file(&relative, &path, &mut report);
            }
        }
    }
    report
}

impl Report {
    pub fn json(&self) -> Value {
        let list = |by_itself: bool| {
            self.found.iter().filter(|f| f.by_itself == by_itself).map(|f| json!({"file": f.file, "what": f.what, "host": f.host})).collect::<Vec<_>>()
        };
        json!({"by_itself": list(true), "when_asked": list(false), "cut": self.cut, "skipped": self.skipped})
    }

    pub fn words(&self) -> String {
        let mut out = String::from("Runs by itself (when the folder opens, on install, or at a git command):\n");
        let by_itself: Vec<&Finding> = self.found.iter().filter(|f| f.by_itself).collect();
        if by_itself.is_empty() {
            out.push_str("  nothing that this looked for\n");
        }
        for f in &by_itself {
            out.push_str(&format!("  {}: {}\n", f.file, f.what));
        }
        out.push_str("Runs only when you ask for it:\n");
        let asked: Vec<&Finding> = self.found.iter().filter(|f| !f.by_itself).collect();
        if asked.is_empty() {
            out.push_str("  nothing that this looked for\n");
        }
        for f in asked.iter().take(40) {
            out.push_str(&format!("  {}: {}\n", f.file, f.what));
        }
        if !self.skipped.is_empty() {
            out.push_str(&format!("Not looked into (installed packages): {}\n", self.skipped.iter().take(8).cloned().collect::<Vec<_>>().join(", ")));
        }
        if self.cut {
            out.push_str("There was too much to read all of it.\n");
        }
        out.push_str("Not looked for: CMake, CI workflows, editor plugins, and what a listed script or file calls.\n");
        out.push_str("This reads the usual places; it cannot say a folder is safe.\n");
        out
    }
}

/// `closed inspect [--json] DIR`
pub fn main(args: &[String]) -> i32 {
    let json_out = args.iter().any(|arg| arg == "--json");
    let dirs: Vec<&String> = args.iter().filter(|arg| *arg != "--json").collect();
    let [dir] = dirs.as_slice() else {
        eprintln!("usage: amethystora-agent-tools closed inspect [--json] DIR");
        return 64;
    };
    let dir = Path::new(dir);
    if !std::fs::metadata(dir).is_ok_and(|meta| meta.is_dir()) {
        eprintln!("{}: not a folder", clean(&dir.to_string_lossy(), 200));
        return 2;
    }
    let report = inspect(dir);
    if json_out {
        println!("{}", report.json());
    } else {
        print!("{}", report.words());
    }
    0
}

/// What a line of a script does that matters before it is run
const SCRIPT: &[(&str, &str)] = &[
    ("asks to be root", r"(^|[;&|`(\s])(sudo|su\s+-|su\s+root|run0|doas|pkexec)($|\s)"),
    ("writes a start-up file or a service", r"\.(bashrc|bash_profile|bash_login|zshrc|zprofile|profile)\b|\.config/(autostart|systemd|fish)|/etc/(profile\.d|cron|systemd|rc\.)|\bcrontab\b|systemctl\s.*\benable\b"),
    ("downloads more", r"\b(curl|wget|fetch|git\s+clone|pip3?\s+install|npm\s+(i|install)|cargo\s+install|dnf\s+install|rpm-ostree\s+install|flatpak\s+install|brew\s+install)\b"),
    ("decodes or evaluates text and runs it", r"base64\s+(-d|--decode)|\beval\b|\|\s*(sudo\s+)?(ba|z|da)?sh\b|\bsource\s+<\(|xxd\s+-r|openssl\s+(enc|base64)|\b(python3?|perl|ruby|node)\s+-[ce]\b"),
    ("removes folders", r"\brm\s+(-[a-zA-Z]*[rR][a-zA-Z]*)\b"),
    ("sends something out", r"\b(curl|wget)\b.*(\s(-d|--data\S*|-F|--form|-T|--upload-file|--post-data\S*|--post-file\S*)[\s=])|\bnc\s|\bscp\s|\brsync\s.*:"),
    ("touches keys or logins", r"\.ssh\b|authorized_keys|\.gnupg|\.aws/|\.netrc|\.npmrc|keyrings"),
    ("changes what this computer trusts", r"update-ca-trust|/etc/pki|--no-check-certificate|--insecure\b|\bcurl\s+(-[a-zA-Z]*k)\b|NODE_TLS_REJECT_UNAUTHORIZED|StrictHostKeyChecking=no"),
];

/// The lines of a script that match each kind, and how many lines of long encoded data it has
pub fn script(text: &str) -> Vec<(String, Vec<(usize, String)>)> {
    let mut found = Vec::new();
    for (kind, pattern) in SCRIPT {
        let Ok(regex) = Regex::new(pattern) else { continue };
        let lines: Vec<(usize, String)> = text
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim_start().starts_with('#'))
            .filter(|(_, line)| regex.is_match(&line.chars().take(2000).collect::<String>()))
            .take(6)
            .map(|(number, line)| (number + 1, clean(line.trim(), 160)))
            .collect();
        if !lines.is_empty() {
            found.push((kind.to_string(), lines));
        }
    }
    let blobs: Vec<(usize, String)> = text
        .lines()
        .enumerate()
        .filter(|(_, line)| {
            line.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))).any(|word| word.len() >= 200)
        })
        .take(4)
        .map(|(number, line)| (number + 1, clean(line.trim(), 80)))
        .collect();
    if !blobs.is_empty() {
        found.push(("carries long encoded data".into(), blobs));
    }
    found
}

/// `closed inspect-script FILE`
pub fn script_main(args: &[String]) -> i32 {
    let [path] = args else {
        eprintln!("usage: amethystora-agent-tools closed inspect-script FILE");
        return 64;
    };
    let Some(text) = read(Path::new(path)) else {
        eprintln!("{}: not a file that can be read", clean(path, 200));
        return 2;
    };
    let found = script(&text);
    println!("{} lines. What it does that matters, by the words in it (a script can hide what it does):", text.lines().count());
    if found.is_empty() {
        println!("  nothing that this looked for, which does not make it harmless");
    }
    for (kind, lines) in found {
        println!("{kind}:");
        for (number, line) in lines {
            println!("  line {number}: {line}");
        }
    }
    0
}
