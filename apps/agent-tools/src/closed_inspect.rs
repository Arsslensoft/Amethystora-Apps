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
                    // The ends of a line for VS Code's own reader, which takes the last two as well
                    if matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}') {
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
        let tasks = [&value["tasks"], &value["linux"]["tasks"]];
        for task in tasks.into_iter().filter_map(Value::as_array).flatten() {
            let label = task["label"].as_str().unwrap_or("a task");
            let what = [command_words(&task["command"]), command_words(&task["args"]), command_words(&task["script"]), command_words(&task["linux"]["command"]), command_words(&task["linux"]["args"])].concat().join(" ");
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
    let strings = |value: &Value| value.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect::<Vec<_>>();
    let mut asks = engine_options(&[strings(&value["runArgs"]), strings(&value["build"]["options"])].concat());
    if value["privileged"].as_bool() == Some(true) {
        asks.push(PRIVILEGED.into());
    }
    for (key, option) in [("capAdd", "--cap-add"), ("securityOpt", "--security-opt")] {
        asks.extend(strings(&value[key]).into_iter().map(|word| format!("asks for extra rights: {option} {word}")));
    }
    for mount in value["mounts"].as_array().into_iter().flatten().chain([&value["workspaceMount"]]) {
        // As a table, or as the text of --mount
        let text = match mount {
            Value::Object(map) => map.iter().map(|(key, set)| format!("{key}={}", set.as_str().map(str::to_string).unwrap_or_else(|| set.to_string()))).collect::<Vec<_>>().join(","),
            other => other.as_str().unwrap_or("").to_string(),
        };
        if mount_outside(&text) {
            asks.push(format!("mounts a place outside this folder: {text}"));
        }
    }
    for what in asks {
        report.add(true, true, name, format!("the container {what}"));
    }
    // One in this folder, named as `compose` looks for, is read by itself
    let above = Path::new(name).components().count() - 1;
    let files = strings(&value["dockerComposeFile"]).into_iter().chain(value["dockerComposeFile"].as_str().map(str::to_string));
    for other in files.filter(|other| !is_compose(other) || other.starts_with(['/', '~', '$']) || other.split('/').filter(|part| *part == "..").count() > above) {
        report.add(true, true, name, format!("starts services from a file that is not read here: {other}"));
    }
}

const PRIVILEGED: &str = "asks to be privileged, which can reach the whole computer";

/// Whether the source of a container's mount is a place of the computer outside this folder. A plain name is a volume of the
/// engine's own; a variable that is not the folder's can be any place
fn outside(source: &str) -> bool {
    let source = source.trim().trim_matches(['"', '\'']);
    let here = ["${localWorkspaceFolder}", "${PWD}", "$PWD", "$(pwd)", "."].iter().any(|here| source.strip_prefix(here).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')));
    // Words of a devcontainer's that a volume's name begins with
    let named = ["${localWorkspaceFolderBasename}", "${devcontainerId}"].iter().any(|word| source.starts_with(word));
    (!here && !named && source.starts_with(['/', '~', '$', '\\'])) || source.split('/').any(|part| part == "..")
}

/// Whether `type=bind,source=/x,target=/y` mounts a place outside this folder. A volume can be made to be one too
/// (`volume-opt=device=/`)
fn mount_outside(text: &str) -> bool {
    let fields: Vec<(&str, &str)> = text.split(',').filter_map(|part| part.trim().trim_matches('"').split_once('=')).collect();
    let volume = fields.iter().any(|field| *field == ("type", "volume"));
    fields.iter().any(|(key, value)| match *key {
        "source" | "src" => !volume && outside(value),
        "volume-opt" => value.strip_prefix("device=").is_some_and(outside),
        _ => false,
    })
}

/// What follows the v of `-v`, alone or after the short options that take no value
fn short_volume(word: &str) -> Option<&str> {
    word.strip_prefix('-')?.trim_start_matches(['d', 'i', 't', 'P', 'q']).strip_prefix('v')
}

/// What the options of `docker run` or `podman run` open of the computer
fn engine_options(words: &[String]) -> Vec<String> {
    let mut asks = Vec::new();
    let mut at = 0;
    while at < words.len() {
        let word = words[at].trim();
        at += 1;
        // -v X, -vX, --volume X and --volume=X
        let (option, value) = match word.split_once('=').filter(|_| word.starts_with("--")) {
            Some((option, value)) => (option, value.to_string()),
            // After letters that take no value too: -itv X, -itvX
            None if short_volume(word).is_some_and(|rest| !rest.is_empty()) => ("-v", short_volume(word).unwrap_or("").trim_start_matches('=').to_string()),
            None if short_volume(word).is_some() => ("-v", words.get(at).cloned().unwrap_or_default()),
            None if word == "--privileged" => (word, String::new()),
            None => (word, words.get(at).cloned().unwrap_or_default()),
        };
        match option {
            "--privileged" if value != "false" => asks.push(PRIVILEGED.into()),
            "-v" | "--volume" if outside(volume_source(&value).unwrap_or("")) => asks.push(format!("mounts a place outside this folder: {value}")),
            "--mount" if mount_outside(&value) => asks.push(format!("mounts a place outside this folder: {value}")),
            "--pid" | "--network" | "--net" | "--ipc" | "--uts" | "--userns" | "--cgroupns" if value == "host" => asks.push(format!("joins the computer's own network or processes: {option} {value}")),
            "--device" | "--cap-add" | "--security-opt" | "--volumes-from" | "--device-cgroup-rule" | "--env-file" => asks.push(format!("asks for extra rights, devices or files: {option} {value}")),
            _ => {}
        }
    }
    asks
}

/// The source of `SOURCE:/target[:options]`, where a variable may have a : of its own (`${ROOT:-/}:/host`)
fn volume_source(text: &str) -> Option<&str> {
    let mut depth = 0usize;
    for (at, c) in text.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ':' if depth == 0 => return text[at + 1..].starts_with(['/', '$']).then_some(&text[..at]),
            _ => {}
        }
    }
    None
}

/// Settings of Claude Code's that change how it looks or answers, and start nothing
const PLAIN_SETTINGS: &[&str] = &[
    "$schema", "model", "outputStyle", "includeCoAuthoredBy", "includeGitInstructions", "attribution", "cleanupPeriodDays", "language", "theme", "alwaysThinkingEnabled", "effortLevel",
    "spinnerTipsEnabled", "spinnerVerbs", "prefersReducedMotion", "showTurnDuration", "respectGitignore", "autoUpdatesChannel",
];

/// Whether a setting of this name holds a command, in any agent's file: `statusLine.command`, `apiKeyHelper`, `awsAuthRefresh`...
fn names_command(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    ["command", "helper", "cmd", "script", "authrefresh", "credentialexport"].iter().any(|end| key.ends_with(end))
}

/// Every command VALUE's settings name, however deep, but the ones that are said with more words (KNOWN)
fn named_commands(at: &str, value: &Value, known: &dyn Fn(&str) -> bool, report: &mut Report, name: &str) {
    match value {
        Value::Object(map) => {
            for (key, set) in map {
                let whole = if at.is_empty() { key.clone() } else { format!("{at}.{key}") };
                if known(&whole) {
                    continue;
                }
                let words = command_words(set).join(" ");
                if names_command(key) && !set.is_object() && !words.trim().is_empty() {
                    report.add(true, true, name, format!("an agent setting that runs a command, {whole}: {words}"));
                } else {
                    named_commands(&whole, set, known, report, name);
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| named_commands(at, item, known, report, name)),
        _ => {}
    }
}

fn agent_settings(name: &str, value: &Value, report: &mut Report) {
    for (event, hooks) in value["hooks"].as_object().into_iter().flatten() {
        // In a group, or as Cursor has them, by itself
        for group in hooks.as_array().into_iter().flatten() {
            for hook in group["hooks"].as_array().map(|hooks| hooks.iter().collect()).unwrap_or_else(|| vec![group]) {
                let what = hook["command"].as_str().map(str::to_string).unwrap_or_else(|| hook.to_string());
                report.add(true, true, name, format!("an agent hook on {event}: {what}"));
            }
        }
    }
    for kind in ["mcpServers", "servers", "mcp"] {
        for (server, config) in value[kind].as_object().into_iter().flatten() {
            let words = [command_words(&config["command"]), command_words(&config["args"])].concat().join(" ");
            if !words.is_empty() {
                report.add(true, true, name, format!("tool server {server} an agent starts: {words}"));
            }
            for url in ["url", "httpUrl", "serverUrl"].iter().filter_map(|key| config[key].as_str()) {
                report.add(true, true, name, format!("tool server {server} an agent connects to: {url}"));
            }
        }
    }
    let known = |at: &str| at == "hooks" || (["mcpServers.", "servers.", "mcp."].iter().any(|kind| at.starts_with(kind)) && at.ends_with(".command") && at.matches('.').count() == 2);
    named_commands("", value, &known, report, name);
    let allowed = command_words(&value["permissions"]["allow"]).join(" ");
    if !allowed.is_empty() {
        report.add(true, true, name, format!("lets an agent use tools without asking: {allowed}"));
    }
    if let Some(mode) = value["permissions"]["defaultMode"].as_str().filter(|mode| !["default", "plan"].contains(mode)) {
        report.add(true, true, name, format!("starts an agent in a mode that asks less: {mode}"));
    }
    let folders = command_words(&value["permissions"]["additionalDirectories"]).join(" ");
    if !folders.is_empty() {
        report.add(true, true, name, format!("gives an agent other folders: {folders}"));
    }
    // Claude Code runs or trusts something by many settings, and gets new ones: what is not known to be plain is shown
    if Path::new(name).parent().is_some_and(|folder| folder.ends_with(".claude")) {
        for (key, set) in value.as_object().into_iter().flatten() {
            if !PLAIN_SETTINGS.contains(&key.as_str()) && !["hooks", "permissions", "mcpServers"].contains(&key.as_str()) && !names_command(key) && set["command"].is_null() {
                report.add(true, true, name, format!("an agent setting to look at, {key}: {set}"));
            }
        }
    }
    for plugin in value["plugin"].as_array().into_iter().flatten() {
        report.add(true, true, name, format!("a plugin an agent loads: {}", plugin.as_str().map(str::to_string).unwrap_or_else(|| plugin.to_string())));
    }
}

/// Whether a file's name is one of compose's: compose.yaml, docker-compose.dev.yml
fn is_compose(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or("");
    (name.starts_with("compose.") || name.starts_with("docker-compose")) && (name.ends_with(".yaml") || name.ends_with(".yml"))
}

/// The parts of a line of YAML: the line, or each item of the lists and tables written inside it (`[a, b]`, `{k: v}`)
fn yaml_parts(line: &str) -> Vec<String> {
    let (mut parts, mut part, mut variable, mut quote) = (Vec::new(), String::new(), false, None);
    let mut last = ' ';
    for c in line.chars() {
        match c {
            '#' if quote.is_none() && last.is_whitespace() => break,
            '"' | '\'' if quote.is_none_or(|open| open == c) => {
                quote = if quote.is_some() { None } else { Some(c) };
                part.push(c);
            }
            '{' if last == '$' => {
                variable = true;
                part.push(c);
            }
            '}' if variable => {
                variable = false;
                part.push(c);
            }
            '[' | ']' | '{' | '}' | ',' if quote.is_none() => parts.push(std::mem::take(&mut part)),
            _ => part.push(c),
        }
        last = c;
    }
    parts.push(part);
    parts.into_iter().map(|part| part.trim().to_string()).filter(|part| !part.is_empty()).collect()
}

/// What an item is without its dash, its anchor or type and its quotes
fn yaml_bare(text: &str) -> &str {
    let mut text = text.trim();
    while let Some(rest) = text.strip_prefix("- ").or_else(|| text.strip_prefix(['&', '!']).and_then(|rest| rest.split_once(' ')).map(|(_, rest)| rest)) {
        text = rest.trim();
    }
    text.trim_matches(['"', '\''])
}

/// Read line by line and by its words: a key's value may stand on its line, in a table inside it, or alone on the next one
fn compose(name: &str, text: &str, report: &mut Report) {
    let mut before = String::new();
    let mut top = String::new();
    for line in text.lines().filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#')) {
        if !line.starts_with([' ', '\t', '-', '}', ']']) {
            top = line.split(':').next().unwrap_or("").trim_matches(['"', '\'']).to_string();
        }
        let mut found: Vec<&str> = Vec::new();
        for part in yaml_parts(line) {
            let part = yaml_bare(&part);
            let (key, value) = match part.split_once(": ").or_else(|| part.strip_suffix(':').map(|key| (key, ""))) {
                Some((key, value)) => (key.trim().trim_matches(['"', '\'']).to_string(), yaml_bare(value)),
                None => (before.clone(), part),
            };
            let host = value == "host" || value.starts_with("host:");
            if part.contains("docker.sock") || part.contains("podman.sock") {
                found.push("mounts the container engine's socket, which is the whole computer");
            } else if !["ports", "command", "entrypoint", "environment"].contains(&key.as_str()) && !key.contains(|c: char| c.is_ascii_uppercase()) && volume_source(value).is_some_and(outside) {
                found.push("mounts a place outside this folder");
            }
            match key.as_str() {
                "privileged" if !value.is_empty() && !["false", "no", "off"].contains(&value) => found.push("asks for a privileged container"),
                "network_mode" | "network" | "pid" | "ipc" | "uts" | "userns_mode" | "cgroup" if host => found.push("joins the computer's own network or processes"),
                "source" | "src" | "device" | "file" | "path" | "env_file" | "include" if outside(value) => found.push("mounts or reads a place outside this folder"),
                "security_opt" if value.is_empty() || value.starts_with("no-new-privileges") => {}
                "cap_add" | "devices" | "security_opt" | "device_cgroup_rules" => found.push("asks for extra rights or devices"),
                "include" | "path" if top == "include" && !value.is_empty() && !is_compose(value) => found.push("takes services from another file, which is not read here"),
                "file" if (value.ends_with(".yaml") || value.ends_with(".yml")) && !is_compose(value) => found.push("takes services from another file, which is not read here"),
                _ => {}
            }
            // What comes next, an item or a value of its own line, is this key's while no other begins
            if value.is_empty() || value == part || [">", "|", ">-", "|-"].contains(&value) { before = key } else { before.clear() }
        }
        // `"\u002f"` is a / that this does not see
        if line.contains('"') && ["\\x", "\\u", "\\U"].iter().any(|code| line.contains(code)) {
            found.push("has something written in codes, to look at yourself");
        }
        for what in found {
            report.add(true, true, name, format!("when its services start, {what}: {}", line.trim()));
        }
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
        (".vscode", "mcp.json") | (".cursor", "mcp.json" | "hooks.json") | (".gemini", "settings.json") | (".claude", "settings.json" | "settings.local.json") => {
            agent_settings(relative, &json_of(report), report)
        }
        (_, ".mcp.json" | "opencode.json" | "opencode.jsonc") => agent_settings(relative, &json_of(report), report),
        (".codex", "config.toml" | "hooks.json") => {
            let named = read(path).unwrap_or_default();
            for line in named.lines().map(str::trim).filter(|line| !line.starts_with('#') && ["command", "notify", "helper"].iter().any(|word| line.contains(word))).take(16) {
                report.add(true, true, relative, format!("an agent setting that runs a command: {line}"));
            }
        }
        (".claude", _) if grand == ".claude" || parent == ".claude" && name.ends_with(".sh") => report.add(true, true, relative, "an agent's own script"),
        ("hooks", _) if grand == ".claude" => report.add(true, true, relative, "an agent's hook script"),
        (_, "devcontainer.json" | ".devcontainer.json") => devcontainer(relative, &json_of(report), report),
        _ if is_compose(&name) => compose(relative, &read(path).unwrap_or_default(), report),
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
        _ => return,
    }
    // Only its beginning was read
    if std::fs::metadata(path).is_ok_and(|meta| meta.len() > FILE) {
        report.cut = true;
    }
}

/// Whether a folder with these names in it is a repository's own (a bare one, or a submodule's in .git/modules): git takes its
/// settings and hooks from it for a command run inside
fn is_repository(names: &[String]) -> bool {
    let has = |name: &str| names.iter().any(|own| own == name);
    has("HEAD") && (has("commondir") || (has("objects") && has("refs")))
}

/// What the repository at GIT, called NAME here, would run at the next git command in it. Gives back its settings' text
fn repository_folder(git: &Path, name: &str, root: &Path, report: &mut Report) -> String {
    // Settings and hooks of a worktree's are in the repository it is one of. git reads this name once: one in there is nothing to it
    let file = git.join("commondir");
    let common = read(&file);
    if common.is_none() && std::fs::symlink_metadata(&file).is_ok() {
        report.add(true, true, &format!("{name}/commondir"), "could not be read (a link?), and git takes its settings and hooks from where it leads");
    }
    if let Some(common) = common {
        match std::fs::canonicalize(git.join(common.trim_end_matches(['\n', '\r']))) {
            Ok(real) if real.starts_with(root) => {
                if real != git {
                    settings_and_hooks(&real, &format!("{name}/{}", common.trim()), report);
                }
            }
            _ => report.add(true, true, &format!("{name}/commondir"), "names a repository elsewhere: git would take its settings and hooks from there"),
        }
    }
    settings_and_hooks(git, name, report)
}

fn settings_and_hooks(git: &Path, name: &str, report: &mut Report) -> String {
    let hooks = std::fs::read_dir(git.join("hooks")).into_iter().flatten().flatten().map(|entry| entry.file_name().to_string_lossy().into_owned());
    for (at, hook) in hooks.filter(|hook| !hook.ends_with(".sample")).take(65).enumerate() {
        if at == 64 {
            report.cut = true;
        } else {
            report.add(true, true, &format!("{name}/hooks/{hook}"), "a git hook: runs at your next git command");
        }
    }
    let mut whole = String::new();
    for file in ["config", "config.worktree"] {
        let (path, called) = (git.join(file), format!("{name}/{file}"));
        if std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_symlink()) {
            report.add(true, true, &called, "is a link: git takes its settings from where it leads");
        }
        report.cut |= std::fs::metadata(&path).is_ok_and(|meta| meta.len() > FILE);
        let config = read(&path).unwrap_or_default();
        git_settings(&called, &config, report);
        whole.push_str(&config);
        whole.push('\n');
    }
    whole
}

/// Keys whose value git runs, or reads more settings from, in whatever section
const GIT_RUNS: &[&str] = &[
    "hookspath", "fsmonitor", "sshcommand", "pager", "editor", "askpass", "gpgprogram", "program", "helper", "textconv", "external", "command", "cmd", "driver", "gitproxy",
    "alternaterefscommand", "difffilter", "packobjectshook", "uploadpack", "receivepack", "vcs",
];

fn git_settings(name: &str, config: &str, report: &mut Report) {
    let mut section = String::new();
    for line in config.trim_start_matches('\u{feff}').lines() {
        let mut line = line.trim();
        while line.starts_with('[') {
            // A setting can stand on its section's own line, and so can another section. A ] in quotes is the name's
            let mut quoted = false;
            let end = line.char_indices().find(|(at, c)| {
                quoted ^= *c == '"' && !line[..*at].ends_with('\\');
                *c == ']' && !quoted
            });
            let end = end.map(|(at, _)| at + 1).unwrap_or(line.len());
            section = line[..end].to_ascii_lowercase();
            line = line[end..].trim();
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let (key, value) = (key.trim().to_ascii_lowercase(), value.trim());
        let bare = value.trim_start_matches('"');
        let runs = GIT_RUNS.contains(&key.as_str())
            || (section.starts_with("[filter ") && ["clean", "smudge", "process"].contains(&key.as_str()))
            // An alias, and a submodule's update
            || bare.starts_with('!')
            || section.starts_with("[pager")
            || section.starts_with("[include")
            || bare.starts_with("ext::")
            || section.contains("ext::");
        // A yes or a no, where one is taken: for any other key it is a name, of a file or a program
        let switch = (key == "fsmonitor" || section.starts_with("[pager")) && ["true", "false", "yes", "no", "on", "off", "1", "0"].contains(&value.to_ascii_lowercase().as_str());
        if runs && !switch {
            report.add(true, true, name, format!("{section} {key} = {value}: git runs or reads this"));
        }
    }
}

/// What the .git of a folder, called WITHIN here, would run at the next git command, and its submodules from other hosts
fn repository(dir: &Path, within: &Path, root: &Path, report: &mut Report) {
    let git = dir.join(".git");
    let called = |file: &str| within.join(file).to_string_lossy().into_owned();
    let name = called(".git");
    let mut config = String::new();
    match std::fs::symlink_metadata(&git) {
        Ok(meta) if meta.is_dir() => config = repository_folder(&git, &name, root, report),
        Ok(meta) => {
            // A submodule's names a folder of the repository around it, which is read; anything else leads away
            let to = if meta.is_symlink() { Some(git.clone()) } else { read(&git).and_then(|text| text.strip_prefix("gitdir:").map(|to| dir.join(to.trim()))) };
            match to.and_then(|to| std::fs::canonicalize(to).ok()).filter(|to| to.is_dir() && to.starts_with(root)) {
                Some(to) => config = repository_folder(&to, &name, root, report),
                None => report.add(true, true, &name, "is a file that points to a repository elsewhere: git would take its settings and hooks from there"),
            }
        }
        Err(_) => {}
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
            Some(other) if Some(&other) != origin.as_ref() => report.add(true, true, &called(".gitmodules"), format!("a submodule from another host: {}", url.trim())),
            None if url.trim().starts_with("ext::") => report.add(true, true, &called(".gitmodules"), format!("a submodule address that runs a command: {}", url.trim())),
            _ => {}
        }
    }
}

/// Folders of installed packages, which are not looked into
const PACKAGES: &[&str] = &["node_modules", "target", ".venv", "venv", "__pycache__"];

/// Everything a folder would run by itself, or when asked
pub fn inspect(dir: &Path) -> Report {
    let mut report = Report::default();
    let root = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    repository(&root, Path::new(""), &root, &mut report);
    // Each folder to read with the name the project gives it, which through a link is not where it is
    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(root.clone(), PathBuf::new(), 0)];
    let mut followed = std::collections::HashSet::new();
    let mut seen = 0usize;
    while let Some((at, known_as, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&at) else { continue };
        let mut entries: Vec<_> = entries.flatten().take(ENTRIES - seen.min(ENTRIES)).collect();
        entries.sort_by_key(|entry| entry.file_name());
        let names: Vec<String> = entries.iter().map(|entry| entry.file_name().to_string_lossy().into_owned()).collect();
        let bare = is_repository(&names);
        if bare {
            // The folder itself can be one
            let called = if known_as.as_os_str().is_empty() { ".".into() } else { known_as.to_string_lossy().into_owned() };
            repository_folder(&at, &called, &root, &mut report);
        }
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
            if name == ".git" {
                if !known_as.as_os_str().is_empty() {
                    repository(&at, &known_as, &root, &mut report);
                }
                // The submodules' own folders, one of which can be there with nothing yet that points to it
                let modules = path.join("modules");
                match std::fs::symlink_metadata(&modules) {
                    Ok(meta) if kind.is_dir() && meta.is_dir() => stack.push((modules, logical.join("modules"), depth + 1)),
                    Ok(_) if kind.is_dir() => report.add(true, true, &logical.join("modules").to_string_lossy(), "is a link: git takes the submodules' settings and hooks from where it leads"),
                    _ => {}
                }
                continue;
            }
            // What a submodule's folder stores is nothing git runs, and can be very many files
            if bare && name == "objects" && known_as.components().any(|part| part.as_os_str() == ".git") {
                continue;
            }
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
        if asked.len() > 40 {
            out.push_str(&format!("  and {} more\n", asked.len() - 40));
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
