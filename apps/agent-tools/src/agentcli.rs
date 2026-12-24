//! The commands of profiles and sandboxes, which `ame agent profile ...` and `ame agent sandbox ...` run through
//! amethystora-agent. What asks the person (a removal, a permission) asks in the recipe's terminal before it comes here.
//!
//!   profile list [--json] | add NAME | use NAME [FOLDER] | which [FOLDER] [--agent AGENT] | running [--json]
//!   profile in-use NAME | ask NAME | ask-profile | root NAME | env --shell bash|zsh|fish [--dir DIR] [--keys]
//!   sandbox list [--json] | use FOLDER [open|closed|container] | off FOLDER | allow FOLDER PERMISSION | disallow FOLDER PERMISSION
//!   sandbox network FOLDER open|internet|list|none | image build | image FOLDER IMAGE|default
//!   sandbox profile FOLDER NAME|none | memory FOLDER shared|isolated | limit FOLDER memory=SIZE cpus=NUMBER|none|default
//!   sandbox volume list [--json] | volume share FOLDER NAME | volume own FOLDER | volume remove NAME
//!   sandbox cost PERMISSION [FOLDER] | show ... (agent-plan's options)

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::agents::{self, Map, Table, Way, DEFAULT};
use crate::container;
use crate::sandbox::{self, Permission};

fn table() -> Result<Table, String> {
    Table::load()
}

fn folder_arg(arg: Option<&String>) -> Result<PathBuf, String> {
    match arg {
        Some(folder) => agents::real_folder(Path::new(folder)),
        None => std::env::current_dir().map_err(|error| error.to_string()).and_then(|dir| agents::real_folder(&dir)),
    }
}

fn out(result: Result<String, String>) -> i32 {
    match result {
        Ok(text) => {
            if !text.is_empty() {
                println!("{text}");
            }
            0
        }
        Err(why) => {
            eprintln!("{why}");
            1
        }
    }
}

/// A word for a shell, quoted as that shell reads it
fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

pub fn profile(args: &[String]) -> i32 {
    let home = agents::real_home();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["list"] | [] | ["list", "--json"] => out(table().and_then(|table| agents::list(&table, &home)).map(|listed| {
            if words.contains(&"--json") {
                return listed.to_string();
            }
            let mut lines = Vec::new();
            for row in listed["profiles"].as_array().into_iter().flatten() {
                let agents: Vec<&str> = row["agents"].as_array().into_iter().flatten().filter_map(Value::as_str).map(agents::title).collect();
                let folders: Vec<&str> = row["folders"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                lines.push(format!(
                    "{}{}: {}{}",
                    row["name"].as_str().unwrap_or("?"),
                    if row["ask"] == true { " (the pill's questions)" } else { "" },
                    if agents.is_empty() { "no agent signed in".to_string() } else { format!("signed in to {}", agents.join(", ")) },
                    if folders.is_empty() { String::new() } else { format!("; folders {}", folders.join(", ")) }
                ));
            }
            lines.join("\n")
        })),
        ["add", name] => out(agents::add(&home, name)),
        ["use", name] => out(folder_arg(None).and_then(|folder| agents::use_folder(&home, name, &folder))),
        ["use", name, folder] => out(agents::use_folder(&home, name, &PathBuf::from(folder))),
        ["which", rest @ ..] => {
            let mut folder = None;
            let mut agent = None;
            let mut at = 0;
            while at < rest.len() {
                if rest[at] == "--agent" {
                    agent = rest.get(at + 1).map(|agent| agent.to_string());
                    at += 2;
                } else {
                    folder = Some(rest[at].to_string());
                    at += 1;
                }
            }
            out(folder_arg(folder.as_ref()).and_then(|dir| {
                let pin = std::env::var(agents::PIN).ok();
                let (name, why) = agents::which(&home, None, pin.as_deref(), &dir)?;
                let mut said = format!("{name} ({why})");
                if let Some(agent) = agent {
                    let table = table()?;
                    if name != DEFAULT && !table.has_profiles(&agent) {
                        said.push_str(&format!(": {} has no profiles and starts on the home's", agents::title(&agent)));
                    }
                }
                if let Ok(Some((folder, mode, _))) = sandbox::rule_of(&home, &dir) {
                    said.push_str(&format!("; sandboxed ({}) by the rule of {folder}", mode.word()));
                }
                Ok(said)
            }))
        }
        ["running"] | ["running", "--json"] => {
            let rows = agents::running();
            if words.contains(&"--json") {
                println!("{}", Value::Array(rows));
                return 0;
            }
            if rows.is_empty() {
                println!("No agent runs now.");
            }
            for row in rows {
                let project = row["project"].as_str().map(|project| format!(", in {project}")).unwrap_or_default();
                println!("{}: {}{project}, since {}", row["pid"], agents::session_words(&row), crate::history::ago(row["started"].as_u64().unwrap_or(0)));
            }
            0
        }
        // For `remove`, which the recipe asks in a terminal and then moves to the trash: refused while a session runs on it
        ["in-use", name] => {
            if agents::in_use(name) {
                println!("yes");
                0
            } else {
                1
            }
        }
        ["root", name] if *name != DEFAULT && agents::exists(&home, name) => {
            println!("{}", agents::profile_root(&home, name).display());
            0
        }
        ["ask", name] => out(agents::set_ask(&home, name)),
        // A removed profile's folders, and the pill's questions if they went to it, follow the home's again
        ["forget", name] => out(agents::forget(name)),
        ["ask-profile"] => out(agents::ask_profile(&home)),
        ["env", rest @ ..] => env(rest, &home),
        _ => {
            eprintln!("usage: amethystora-agent-tools profile list|add|use|which|running|in-use|ask|ask-profile|root|env ...");
            64
        }
    }
}

/// A word for fish, whose single quotes take \\ and \' as escapes
fn fish_quoted(word: &str) -> String {
    format!("'{}'", word.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// The hook's own variable, never exported: what could not be worked out, which the shell says once until it changes
const WARNING_VAR: &str = "__amethystora_agent_warning";

/// What a hooked shell evaluates before each prompt (and a pinned terminal once): each agent of way 1's variable for the
/// folder's profile, our own profile variable, and the words of the prompt's segment. A pinned shell keeps its pin, whatever
/// the folder. What cannot be worked out (the table or a map unreadable, a folder whose profile is gone) is said on standard
/// error and in the hook's own variable, the prompt says `agent ?`, the way-1 variables that point into a profile (the last
/// folder's) are taken away and our profile variable says `?`: `command claude`, an IDE started from that shell or a script
/// never goes on to the last folder's account. An agent typed there goes through agent-run, which refuses to start for the
/// same reason. With --keys (a shell switched to a profile, agent-profile NAME) the agents' own key variables are taken
/// away too on any profile but `default`, as `ame agent profile terminal` starts its shell without them.
fn env(args: &[&str], home: &Path) -> i32 {
    let shell = args.windows(2).find(|pair| pair[0] == "--shell").map(|pair| pair[1]).unwrap_or("bash");
    let dir = args.windows(2).find(|pair| pair[0] == "--dir").map(|pair| PathBuf::from(pair[1]));
    let dir = dir.or_else(|| std::env::current_dir().ok()).unwrap_or_else(|| home.to_path_buf());
    let pin = std::env::var(agents::PIN).ok().filter(|pin| !pin.is_empty());
    let lookup = |name: &str| std::env::var_os(name);
    let table = table();
    let mut withheld = Vec::new();
    if args.contains(&"--keys") {
        if let (Ok(table), Ok((profile, _))) = (&table, agents::which(home, None, pin.as_deref(), &dir)) {
            withheld = key_lines(table, &profile);
        }
    }
    let (mut set, problems) = env_lines(table, home, pin.as_deref(), &dir, &lookup);
    let said: Vec<&str> = withheld.iter().map(|(name, _)| name.as_str()).filter(|name| lookup(name).is_some_and(|value| !value.is_empty())).collect();
    if !said.is_empty() {
        eprintln!("This shell now goes without {}: its agents use the profile's own login.", said.join(", "));
    }
    set.extend(withheld);
    for (name, value) in set {
        let line = match (shell, value) {
            ("fish", Some(value)) => format!("set -gx {name} {}", fish_quoted(&value)),
            ("fish", None) => format!("set -e {name}"),
            (_, Some(value)) => format!("export {name}={}", quoted(&value)),
            (_, None) => format!("unset {name}"),
        };
        println!("{line}");
    }
    let warning = problems.join(" ");
    for problem in &problems {
        eprintln!("{problem}");
    }
    match shell {
        "fish" => println!("set -g {WARNING_VAR} {}", fish_quoted(&warning)),
        _ => println!("{WARNING_VAR}={}", quoted(&warning)),
    }
    if problems.is_empty() { 0 } else { 1 }
}

/// The agents' own key variables (the table's env lines, of the agents that have profiles), taken away from a shell switched
/// to PROFILE: none on `default`, where a key is the person's to use
fn key_lines(table: &Table, profile: &str) -> Vec<(String, Option<String>)> {
    if profile == DEFAULT {
        return Vec::new();
    }
    let mut names: Vec<String> = table
        .agents
        .iter()
        .filter(|(agent, _)| table.has_profiles(agent))
        .flat_map(|(_, paths)| paths.env.iter().cloned())
        .collect();
    names.sort();
    names.dedup();
    names.into_iter().map(|name| (name, None)).collect()
}

/// The variables of way 1 in the shipped table (claude's and codex's), for when the table itself cannot be read
const WAY_VARIABLES: &[&str] = &["CLAUDE_CONFIG_DIR", "CODEX_HOME"];

/// The variables profile env sets (None: unset) for a shell in DIR, and what could not be worked out. LOOKUP reads the
/// shell's variables (the process's own environment, which the shell passed down)
fn env_lines(
    table: Result<Table, String>,
    home: &Path,
    pin: Option<&str>,
    dir: &Path,
    lookup: &dyn Fn(&str) -> Option<OsString>,
) -> (Vec<(String, Option<String>)>, Vec<String>) {
    // As agents::ours: a variable is ours when it points into the profiles' folder
    let ours = |name: &str| lookup(name).is_some_and(|value| Path::new(&value).starts_with(agents::profiles_dir(home)));
    let mut problems = Vec::new();
    let table = table.map_err(|why| problems.push(why)).ok();
    let profile = agents::which(home, None, pin, dir).map(|(profile, _)| profile).map_err(|why| problems.push(why)).ok();
    let rule = sandbox::rule_of(home, dir).map(|rule| rule.map(|(_, mode, _)| mode)).map_err(|why| problems.push(why)).ok();
    let mut set: Vec<(String, Option<String>)> = Vec::new();
    if let (Some(table), Some(profile)) = (&table, &profile) {
        for paths in table.agents.values() {
            if let Some(Way::Variable { name, dir }) = &paths.way {
                let value = (profile != DEFAULT).then(|| agents::profile_root(home, profile).join(dir).to_string_lossy().into_owned());
                // On the home's profile a variable is taken away only when it is ours (it points into a profile): one the
                // person set in their own shell files to a place of their own is theirs
                if value.is_some() || ours(name.as_str()) {
                    set.push((name.clone(), value));
                }
            }
        }
        set.push((agents::PROFILE_VAR.into(), Some(profile.clone())));
    } else {
        // The profile not known: what points into a profile (the last folder's, left by the last prompt) is taken away, so
        // that `command claude`, an IDE started from this shell or a script never works on the last folder's account. One
        // the person set to a place of their own stays theirs. Our own variable says it is not known, never the home's
        let names: Vec<String> = match &table {
            Some(table) => table
                .agents
                .values()
                .filter_map(|paths| match &paths.way {
                    Some(Way::Variable { name, .. }) => Some(name.clone()),
                    _ => None,
                })
                .collect(),
            None => WAY_VARIABLES.iter().map(|name| name.to_string()).collect(),
        };
        for name in names {
            if ours(name.as_str()) && !set.iter().any(|(each, _)| *each == name) {
                set.push((name, None));
            }
        }
        set.push((agents::PROFILE_VAR.into(), Some("?".into())));
    }
    if let Some(rule) = rule {
        set.push(("AMETHYSTORA_AGENT_SANDBOX_RULE".into(), rule.map(|mode| mode.word().to_string())));
    }
    let mut prompt: Vec<String> = Vec::new();
    if let Some(profile) = profile.as_ref().filter(|profile| *profile != DEFAULT) {
        prompt.push(profile.clone());
    }
    if let Some(mode) = rule.flatten() {
        prompt.push(if mode == sandbox::Mode::Container { "in a container" } else { "sandboxed" }.into());
    }
    // Not known is said as such, never as the home's plain one
    if !problems.is_empty() {
        prompt = vec!["?".into()];
    }
    set.push(("AMETHYSTORA_AGENT_PROMPT".into(), (!prompt.is_empty()).then(|| prompt.join(" · "))));
    (set, problems)
}

/// A rule whose network is the internet alone is not one the other sandboxes can hold, and never loosened by a change of mode
fn not_fenced(rule: &serde_json::Map<String, Value>, folder: &str) -> Result<(), String> {
    if rule.get("network").and_then(Value::as_str) != Some("internet") {
        return Ok(());
    }
    Err(format!("{folder}'s network is the internet without your home network, which only a container can hold. Choose another first: ame agent sandbox network {folder} open|list|none"))
}

type Rule = serde_json::Map<String, Value>;

/// Changes the rule of the folder that a launch made in DIR follows: the answer to a launch's question (guard.rs)
pub fn change_rule_of(dir: &Path, edit: &dyn Fn(&mut Rule)) -> Result<(), String> {
    let path = agents::sandbox_map_path();
    let mut map = Map::read(&path)?;
    let folder = map.find(dir).map(|(folder, _)| folder.to_string()).ok_or("no folder's rule covers it")?;
    let mut rule = map.folders.get(&folder).and_then(Value::as_object).cloned().unwrap_or_default();
    edit(&mut rule);
    map.folders.insert(folder, Value::Object(rule));
    map.write(&path)
}

/// A permission added to a rule, in the place of the one it stands against: a host has one rule for a program, or for all, and a
/// variable is a secret or a token's placeholder, never both
pub fn add_permission(rule: &mut Rule, permission: &Permission) {
    let word = json!(permission.word());
    let mut allow: Vec<Value> = rule.get("allow").and_then(Value::as_array).cloned().unwrap_or_default();
    let stands_against = |other: &str| match permission {
        Permission::Network(site) => other.strip_prefix("network=").and_then(|text| crate::guard::Site::parse(text).ok()).is_some_and(|own| own.host == site.host && own.by == site.by),
        Permission::Secret { variable, .. } | Permission::Token { variable, .. } => ["secret", "token"].iter().any(|kind| other.starts_with(&format!("{kind}={variable}="))),
        _ => false,
    };
    allow.retain(|other| *other == word || !stands_against(other.as_str().unwrap_or("")));
    if !allow.contains(&word) {
        allow.push(word);
    }
    rule.insert("allow".into(), Value::Array(allow));
    if let Permission::Network(site) = permission {
        keep_quiet(rule, &site.host, false);
    }
}

/// A host the person does not want to be asked about in a folder
pub fn add_quiet(rule: &mut Rule, host: &str) {
    keep_quiet(rule, host, true);
}

fn keep_quiet(rule: &mut Rule, host: &str, quiet: bool) {
    let mut hosts: Vec<Value> = rule.get("quiet").and_then(Value::as_array).cloned().unwrap_or_default();
    hosts.retain(|own| own.as_str() != Some(host));
    if quiet {
        hosts.push(json!(host));
    }
    if hosts.is_empty() {
        rule.remove("quiet");
    } else {
        rule.insert("quiet".into(), Value::Array(hosts));
    }
}

/// A permission taken out of a rule: by its whole word, a secret or a token by its variable alone, and a host by its name alone,
/// with every rule for it
fn take_permission(rule: &mut Rule, permission: &str, home: &Path) {
    if let Some(host) = permission.strip_prefix("quiet=") {
        return keep_quiet(rule, host, false);
    }
    let Some(Value::Array(allow)) = rule.get_mut("allow") else { return };
    let parsed = Permission::parse(permission, home).ok();
    let whole = parsed.as_ref().filter(|permission| matches!(permission, Permission::Secret { .. } | Permission::Token { .. } | Permission::Network(_))).map(Permission::word);
    let variable = ["secret=", "token="].iter().find(|kind| permission.starts_with(**kind)).map(|_| format!("{permission}="));
    let host = match &parsed {
        Some(Permission::Network(site)) if !site.closer() => Some(format!("network={},", site.host)),
        _ => None,
    };
    allow.retain(|word| {
        let word = word.as_str().unwrap_or("");
        let begins = |start: &Option<String>| start.as_ref().is_some_and(|start| word.starts_with(start));
        word != permission && Some(word) != whole.as_deref() && !begins(&variable) && !begins(&host)
    });
    if allow.is_empty() {
        rule.remove("allow");
    }
}

/// What a rule that has just been given a permission still needs to keep it
fn still_needs(rule: &Rule, permission: &Permission, folder: &str) -> String {
    let word = |key: &str| rule.get(key).and_then(Value::as_str).unwrap_or("");
    if crate::guard::needs(std::slice::from_ref(permission)).is_none() || (word("mode") == "container" && ["list", "none"].contains(&word("network"))) {
        return String::new();
    }
    let folder = crate::history::quote(folder);
    let steps: Vec<String> = [
        (word("mode") != "container").then(|| format!("ame agent sandbox use {folder} container")),
        (!["list", "none"].contains(&word("network"))).then(|| format!("ame agent sandbox network {folder} list")),
    ].into_iter().flatten().collect();
    format!(". Only a container held to a list keeps it, so no agent starts there until you run: {}", steps.join(", then "))
}

pub fn sandbox_cmd(args: &[String]) -> i32 {
    let home = agents::real_home();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let map_path = agents::sandbox_map_path();
    let change = |folder: &str, edit: &dyn Fn(&mut serde_json::Map<String, Value>) -> Result<String, String>| -> Result<String, String> {
        let folder = agents::real_folder(Path::new(folder))?;
        let key = folder.to_string_lossy().into_owned();
        if home.starts_with(&folder) {
            return Err(format!("{key} is your home or a folder above it: a rule is for the folders your projects are in"));
        }
        let mut map = Map::read(&map_path)?;
        let mut rule = map.folders.get(&key).and_then(Value::as_object).cloned().unwrap_or_default();
        let said = edit(&mut rule)?;
        if rule.is_empty() {
            map.folders.remove(&key);
        } else {
            map.folders.insert(key, Value::Object(rule));
        }
        map.write(&map_path)?;
        Ok(said)
    };
    match words.as_slice() {
        [] | ["list"] | ["list", "--json"] => {
            let map = match Map::read(&map_path) {
                Ok(map) => map,
                Err(why) => {
                    eprintln!("{why}");
                    return 1;
                }
            };
            let running: Vec<Value> = agents::running().into_iter().filter(|row| row["sandboxed"].is_string()).collect();
            if words.contains(&"--json") {
                println!("{}", json!({"folders": map.folders, "running": running}));
                return 0;
            }
            if map.folders.is_empty() {
                println!("No folder has a sandbox rule: agents start as they always do, unless started with --sandbox.");
            }
            for (folder, rule) in &map.folders {
                let allow: Vec<&str> = rule["allow"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                println!(
                    "{folder}: {}{}{}{}{}{}{}",
                    rule["mode"].as_str().unwrap_or("open"),
                    rule["image"].as_str().map(|image| format!(", image {image}")).unwrap_or_default(),
                    rule["volume"].as_str().map(|volume| format!(", volume {volume}")).unwrap_or_default(),
                    match (rule["profile"].as_str(), rule["memory"].as_str()) {
                        (Some(profile), Some("shared")) => format!(", given the profile {profile} and its memory"),
                        (Some(profile), _) => format!(", given the profile {profile}, with a memory of its own"),
                        _ => String::new(),
                    },
                    match &rule["limits"] {
                        Value::Object(limits) => format!(", limits {}", limits.iter().map(|(kind, value)| format!("{kind}={}", value.as_str().unwrap_or("?"))).collect::<Vec<_>>().join(" ")),
                        Value::String(word) => format!(", limits {word}"),
                        _ => String::new(),
                    },
                    match rule["network"].as_str() {
                        Some("list") => ", network held to a list",
                        Some("internet") => ", the internet without the local network",
                        Some("none") => ", no network",
                        _ => "",
                    },
                    if allow.is_empty() { String::new() } else { format!(", allowed {}", allow.join(", ")) }
                );
            }
            for row in running {
                println!("Running: {} in {}", agents::session_words(&row), row["project"].as_str().unwrap_or("?"));
            }
            0
        }
        ["use", folder] | ["use", folder, "open"] => out(change(folder, &|rule| {
            not_fenced(rule, folder)?;
            rule.insert("mode".into(), json!("open"));
            Ok(format!("Agents started in {folder}, or a folder in it, are sandboxed to their project"))
        })),
        ["use", folder, "closed"] => out(change(folder, &|rule| {
            not_fenced(rule, folder)?;
            rule.insert("mode".into(), json!("closed"));
            Ok(format!("Agents started in {folder}, or a folder in it, are sandboxed to their project and see nothing else of your home"))
        })),
        ["use", folder, "container"] => out(change(folder, &|rule| {
            rule.insert("mode".into(), json!("container"));
            Ok(format!("Agents started in {folder}, or a folder in it, run in a container of their own, with a home that is a volume, and see of this computer their project alone"))
        })),
        // The system's own image, built now rather than at the first launch
        ["image", "build"] => out(container::build_own().map(|image| format!("The agent's container has its image: {image}"))),
        // Another image for a folder's container, fetched here in the terminal where it is not there
        ["image", folder, image] => out(if *image != "default" && !container::image_name(image) {
            Err(format!("{image} is not an image's name: docker.io/library/node:22, or default for the system's own"))
        } else {
            change(folder, &|rule| {
                if *image == "default" {
                    rule.remove("image");
                } else {
                    rule.insert("image".into(), json!(image));
                }
                rule.entry("mode").or_insert(json!("container"));
                Ok(match rule["mode"].as_str() {
                    Some("container") => format!("Agents started in {folder} run in a container of {}", if *image == "default" { "the system's own image" } else { image }),
                    _ => format!("Kept for when {folder}'s sandbox is a container: ame agent sandbox use {folder} container"),
                })
            })
        }),
        ["volume", "list"] | ["volume", "list", "--json"] => out(container::volumes().map(|rows| {
            if words.contains(&"--json") {
                return Value::Array(rows).to_string();
            }
            if rows.is_empty() {
                return "No agent's container has a volume yet.".into();
            }
            let lines: Vec<String> = rows.iter().map(|row| format!("{}: made for {}", row["name"].as_str().unwrap_or("?"), row["folder"].as_str().unwrap_or("?"))).collect();
            lines.join("\n")
        })),
        // One home for several folders: one login, and what one project's agent leaves there is the others' to run
        ["volume", "share", folder, name] => out(if !container::volume_name(name) {
            Err(format!("{name} is not a volume's name: small letters, digits, dots and dashes"))
        } else {
            change(folder, &|rule| {
                rule.insert("volume".into(), json!(name));
                rule.entry("mode").or_insert(json!("container"));
                Ok(format!("{folder}'s container has the volume {name} as its home, as every folder given that name does"))
            })
        }),
        ["volume", "own", folder] => out(change(folder, &|rule| {
            rule.remove("volume");
            Ok(format!("{folder}'s container has a volume of its own as its home"))
        })),
        ["volume", "remove", name] => out(container::remove_volume(name)),
        // The profile whose login and settings a folder's container is given: asked in the terminal by the recipe, as allow is
        ["profile", folder, "none"] => out(change(folder, &|rule| {
            rule.remove("profile");
            rule.remove("memory");
            Ok(format!("{folder}'s container is given no profile: an agent signs in inside it, once"))
        })),
        ["profile", folder, name] => out(if !agents::profile_name(name) || !agents::exists(&home, name) {
            Err(format!("there is no profile {name}: ame agent profile list names them"))
        } else {
            change(folder, &|rule| {
                rule.insert("profile".into(), json!(name));
                rule.entry("mode").or_insert(json!("container"));
                Ok(match rule["mode"].as_str() {
                    Some("container") => format!("Agents started in {folder} use the profile {name} in their container, with {}", if rule.get("memory").is_some() { "its memory" } else { "a memory of their own" }),
                    _ => format!("Kept for when {folder}'s sandbox is a container: ame agent sandbox use {folder} container"),
                })
            })
        }),
        ["memory", folder, word @ ("shared" | "isolated")] => out(change(folder, &|rule| {
            if !rule.contains_key("profile") {
                return Err(format!("{folder}'s container is given no profile, so its memory is its own: ame agent sandbox profile {folder} NAME gives it one"));
            }
            if *word == "shared" {
                rule.insert("memory".into(), json!("shared"));
                Ok(format!("Agents in {folder}'s container share their profile's memory and conversations"))
            } else {
                rule.remove("memory");
                Ok(format!("Agents in {folder}'s container have a memory of their own, kept in its volume"))
            }
        })),
        // How much of the machine a folder's container may use
        ["limit", folder, words @ ..] if !words.is_empty() => out(change(folder, &|rule| {
            match words {
                ["default"] => {
                    rule.remove("limits");
                }
                ["none"] => {
                    rule.insert("limits".into(), json!("none"));
                }
                _ => {
                    let mut kept = match rule.get("limits") {
                        Some(Value::Object(kept)) => kept.clone(),
                        Some(_) => json!({"memory": "none", "cpus": "none"}).as_object().cloned().unwrap_or_default(),
                        None => Default::default(),
                    };
                    for word in words {
                        let (kind, value) = word.split_once('=').unwrap_or((word, ""));
                        let said = container::Limits::default().read(kind, value)?.json();
                        kept.insert(kind.into(), json!(said[kind].as_str().unwrap_or("none")));
                    }
                    rule.insert("limits".into(), Value::Object(kept));
                }
            }
            if rule.contains_key("limits") {
                rule.entry("mode").or_insert(json!("container"));
            }
            let limits = container::Limits::of_rule(rule.get("limits"))?.say();
            Ok(format!("{folder}'s container: {limits}"))
        })),
        // `off` takes the rule away; a folder inside one with a rule can say off for itself
        ["off", folder] => out(change(folder, &|rule| {
            let inherited = rule.is_empty();
            rule.clear();
            if inherited {
                rule.insert("mode".into(), json!("off"));
            }
            Ok(format!("Agents started in {folder} start as they always do"))
        })),
        ["allow", folder, permission] => out(Permission::parse(permission, &home).and_then(|permission| {
            change(folder, &|rule| {
                add_permission(rule, &permission);
                rule.entry("mode").or_insert(json!("open"));
                Ok(format!("{folder}'s sandbox allows {}{}", permission.word(), still_needs(rule, &permission, folder)))
            })
        })),
        ["disallow", folder, permission] => out(change(folder, &|rule| {
            take_permission(rule, permission, &home);
            Ok(format!("{folder}'s sandbox no longer allows {permission}"))
        })),
        // The network held to a list of hosts (the shipped ones and the folder's own), or the machine's again
        ["network", folder, "list"] => out(change(folder, &|rule| {
            rule.insert("network".into(), json!("list"));
            rule.entry("mode").or_insert(json!("open"));
            Ok(format!("Agents started in {folder} reach only their list of hosts, over HTTPS: ame agent sandbox show says which"))
        })),
        ["network", folder, "internet"] => out(change(folder, &|rule| {
            if rule.get("mode").and_then(Value::as_str).is_some_and(|mode| mode != "container") {
                return Err(format!("only a container can have the internet without your home network: ame agent sandbox use {folder} container first"));
            }
            rule.insert("network".into(), json!("internet"));
            rule.entry("mode").or_insert(json!("container"));
            Ok(format!("Agents started in {folder} reach the internet and nothing of your home network, nor this computer's own services"))
        })),
        ["network", folder, "none"] => out(change(folder, &|rule| {
            rule.insert("network".into(), json!("none"));
            rule.entry("mode").or_insert(json!("open"));
            Ok(format!("What is started in {folder}'s sandbox has no network at all: an agent whose model is elsewhere cannot answer"))
        })),
        ["network", folder, "open"] => out(change(folder, &|rule| {
            rule.remove("network");
            Ok(match rule.get("mode").and_then(Value::as_str) {
                Some("container") => format!("Agents started in {folder} reach the internet and your local network again, never this computer's own services"),
                _ => format!("Agents started in {folder} have the machine's network again"),
            })
        })),
        // What the launches held to a list were refused since the login
        ["blocked", rest @ ..] if rest.iter().filter(|word| **word != "--json").count() <= 1 => {
            let folder = rest.iter().find(|word| **word != "--json");
            out(folder.map(|folder| agents::real_folder(Path::new(folder))).transpose().map(|folder| {
                let rows = crate::guard::blocked(folder.as_deref());
                if rest.contains(&"--json") { Value::Array(rows).to_string() } else { crate::guard::blocked_words(&rows) }
            }))
        }
        // What a permission gives away, for the recipe to say before it asks
        ["cost", "profile", name] => out(Ok(container::profile_cost(name))),
        ["cost", "memory"] => out(Ok(container::memory_cost())),
        ["cost", permission] => out(Permission::parse(permission, &home).map(|permission| permission.cost())),
        ["show", rest @ ..] => sandbox::agent_plan(&rest.iter().map(|word| word.to_string()).collect::<Vec<_>>(), true),
        _ => {
            eprintln!("usage: amethystora-agent-tools sandbox list|use|off|network|profile|memory|limit|image|volume|allow|disallow|blocked|cost|show ...");
            64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table_of_two_ways() -> Table {
        Table::parse(
            &agents::AGENTS
                .iter()
                .map(|agent| match *agent {
                    "claude" => "way claude var CLAUDE_CONFIG_DIR .claude\ndir claude .claude\n".to_string(),
                    other => format!("way {other} mount\ndir {other} .{other}\n"),
                })
                .collect::<String>(),
        )
        .unwrap()
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("amethystora-agentcli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(agents::PROFILES).join("work")).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

    fn rule(words: &[&str]) -> Rule {
        let mut rule = Rule::new();
        rule.insert("allow".into(), json!(words));
        rule
    }

    fn allowed(rule: &Rule) -> Vec<&str> {
        rule.get("allow").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect()
    }

    #[test]
    fn a_permission_takes_the_place_of_the_one_it_stands_against() {
        let home = Path::new("/home/a");
        let add = |rule: &mut Rule, word: &str| add_permission(rule, &Permission::parse(word, home).unwrap());
        let mut own = rule(&["gpu", "network=github.com", "secret=T=x"]);
        // One rule for a host and a program: only read now, then all of it again
        add(&mut own, "network=github.com,read");
        assert_eq!(allowed(&own), ["gpu", "secret=T=x", "network=github.com,read"]);
        add(&mut own, "network=github.com,by=git");
        add(&mut own, "network=api.github.com");
        assert_eq!(allowed(&own), ["gpu", "secret=T=x", "network=github.com,read", "network=github.com,by=git", "network=api.github.com"]);
        add(&mut own, "network=github.com");
        assert_eq!(allowed(&own), ["gpu", "secret=T=x", "network=github.com,by=git", "network=api.github.com", "network=github.com"]);
        // A variable is a secret or a token's placeholder, never both; another whose name begins like it stays
        let mut own = rule(&["secret=T=x", "secret=TT=x"]);
        add(&mut own, "token=T=y@example.org");
        assert_eq!(allowed(&own), ["secret=TT=x", "token=T=y@example.org"]);
        add(&mut own, "token=T=y@example.org");
        assert_eq!(allowed(&own).len(), 2);
        add(&mut own, "secret=T=x");
        assert_eq!(allowed(&own), ["secret=TT=x", "secret=T=x"]);
    }

    #[test]
    fn a_permission_is_taken_away_by_its_word_its_variable_or_its_host() {
        let all = ["network=github.com,read", "network=github.com,by=git", "network=github.com.example.org", "token=T=my item@example.org", "secret=S=x", "secret=SS=x", "gpu"];
        let without = |word: &str| {
            let mut own = rule(&all);
            take_permission(&mut own, word, Path::new("/home/a"));
            all.iter().filter(|other| !allowed(&own).contains(other)).copied().collect::<Vec<_>>()
        };
        assert_eq!(without("network=github.com"), ["network=github.com,read", "network=github.com,by=git"]);
        assert_eq!(without("network=github.com,by=git"), ["network=github.com,by=git"]);
        assert_eq!(without("token=T"), ["token=T=my item@example.org"]);
        assert_eq!(without("token=T=my item@example.org"), ["token=T=my item@example.org"]);
        assert_eq!(without("secret=S"), ["secret=S=x"]);
        assert_eq!(without("gpu"), ["gpu"]);
        assert!(without("network=example.org").is_empty() && without("secret=T").is_empty());
        let mut own = rule(&["gpu"]);
        take_permission(&mut own, "gpu", Path::new("/home/a"));
        assert!(!own.contains_key("allow"));
    }

    #[test]
    fn a_host_kept_quiet_is_asked_about_again_when_it_is_said_or_allowed() {
        let mut own = rule(&["gpu"]);
        add_quiet(&mut own, "a.example.org");
        add_quiet(&mut own, "a.example.org");
        add_quiet(&mut own, "b.example.org");
        assert_eq!(own["quiet"], json!(["a.example.org", "b.example.org"]));
        take_permission(&mut own, "quiet=b.example.org", Path::new("/home/a"));
        assert_eq!(own["quiet"], json!(["a.example.org"]));
        add_permission(&mut own, &Permission::Network(crate::guard::Site::plain("a.example.org")));
        assert!(!own.contains_key("quiet") && allowed(&own) == ["gpu", "network=a.example.org"]);
    }

    #[test]
    fn a_rule_only_a_container_keeps_says_what_is_missing() {
        let read = Permission::Network(crate::guard::Site::parse("a.example.org,read").unwrap());
        let mut own = Rule::new();
        own.insert("mode".into(), json!("open"));
        let said = still_needs(&own, &read, "/home/a/my code");
        assert!(said.ends_with("until you run: ame agent sandbox use '/home/a/my code' container, then ame agent sandbox network '/home/a/my code' list"), "{said}");
        assert_eq!(still_needs(&own, &Permission::Network(crate::guard::Site::plain("a.example.org")), "/x"), "");
        own.insert("mode".into(), json!("container"));
        assert!(still_needs(&own, &read, "/x").ends_with("until you run: ame agent sandbox network /x list"));
        own.insert("network".into(), json!("list"));
        assert_eq!(still_needs(&own, &read, "/x"), "");
    }

    fn value<'a>(set: &'a [(String, Option<String>)], name: &str) -> Option<&'a Option<String>> {
        set.iter().find(|(each, _)| each == name).map(|(_, value)| value)
    }

    #[test]
    fn fish_reads_its_quotes_back() {
        assert_eq!(fish_quoted("work"), "'work'");
        assert_eq!(fish_quoted("a'b\\"), "'a\\'b\\\\'");
        assert_eq!(quoted("a'b"), "'a'\\''b'");
    }

    /// A shell with no variable of its own
    fn none(_: &str) -> Option<OsString> {
        None
    }

    #[test]
    fn what_cannot_be_read_is_said_and_never_the_homes() {
        let home = temp("unread");
        // The table unread: nothing of a profile is set, and the prompt says it is not known
        let (set, problems) = env_lines(Err("agent-paths: unreadable".into()), &home, Some("work"), &home, &none);
        assert!(problems.iter().any(|problem| problem.contains("unreadable")));
        assert!(value(&set, "CLAUDE_CONFIG_DIR").is_none());
        assert_eq!(value(&set, agents::PROFILE_VAR), Some(&Some("?".to_string())));
        assert_eq!(value(&set, "AMETHYSTORA_AGENT_PROMPT"), Some(&Some("?".to_string())));
        // A pin on a profile that is not there: the same, not the home's
        let (set, problems) = env_lines(Ok(table_of_two_ways()), &home, Some("nope"), &home, &none);
        assert!(problems.iter().any(|problem| problem.contains("nope")));
        assert_eq!(value(&set, agents::PROFILE_VAR), Some(&Some("?".to_string())));
        assert_eq!(value(&set, "AMETHYSTORA_AGENT_PROMPT"), Some(&Some("?".to_string())));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_gone_profile_takes_away_the_last_folders_variables_and_keeps_the_persons() {
        let home = temp("gone");
        let last = agents::profile_root(&home, "work").join(".claude").into_os_string();
        let left_by_the_last_folder = |name: &str| match name {
            "CLAUDE_CONFIG_DIR" | "CODEX_HOME" => Some(last.clone()),
            agents::PROFILE_VAR => Some("work".into()),
            _ => None,
        };
        // A pin on a profile that is gone, the table read: the variable into the last profile goes, ours says not known
        let (set, problems) = env_lines(Ok(table_of_two_ways()), &home, Some("nope"), &home, &left_by_the_last_folder);
        assert!(!problems.is_empty());
        assert_eq!(value(&set, "CLAUDE_CONFIG_DIR"), Some(&None));
        assert_eq!(value(&set, agents::PROFILE_VAR), Some(&Some("?".to_string())));
        // CODEX_HOME is of way 2 in this table, so it is not ours to take away here
        assert!(value(&set, "CODEX_HOME").is_none());
        // The table unread: the shipped variables of way 1 that point into a profile go
        let (set, _) = env_lines(Err("agent-paths: unreadable".into()), &home, Some("work"), &home, &left_by_the_last_folder);
        assert_eq!(value(&set, "CLAUDE_CONFIG_DIR"), Some(&None));
        assert_eq!(value(&set, "CODEX_HOME"), Some(&None));
        assert_eq!(value(&set, agents::PROFILE_VAR), Some(&Some("?".to_string())));
        // One the person set to a place of their own is theirs, and stays
        let mine = home.join("mine").into_os_string();
        let their_own = |name: &str| (name == "CLAUDE_CONFIG_DIR").then(|| mine.clone());
        for table in [Ok(table_of_two_ways()), Err("agent-paths: unreadable".to_string())] {
            let (set, problems) = env_lines(table, &home, Some("nope"), &home, &their_own);
            assert!(!problems.is_empty());
            assert!(value(&set, "CLAUDE_CONFIG_DIR").is_none());
        }
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_pinned_shell_gets_its_profiles_variable() {
        let home = temp("pinned");
        let (set, _) = env_lines(Ok(table_of_two_ways()), &home, Some("work"), &home, &none);
        let dir = agents::profile_root(&home, "work").join(".claude").to_string_lossy().into_owned();
        assert_eq!(value(&set, "CLAUDE_CONFIG_DIR"), Some(&Some(dir)));
        assert_eq!(value(&set, agents::PROFILE_VAR), Some(&Some("work".to_string())));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_switched_shell_goes_without_the_keys_of_agents_with_profiles() {
        let mut text: String = agents::AGENTS
            .iter()
            .map(|agent| match *agent {
                "claude" => "way claude var CLAUDE_CONFIG_DIR .claude\ndir claude .claude\nenv claude ANTHROPIC_API_KEY\n".to_string(),
                "copilot" => "way copilot none\ndir copilot .copilot\nenv copilot GH_TOKEN\n".to_string(),
                other => format!("way {other} mount\ndir {other} .{other}\n"),
            })
            .collect();
        text.push_str("env codex ANTHROPIC_API_KEY\n");
        let table = Table::parse(&text).unwrap();
        assert_eq!(key_lines(&table, "work"), vec![("ANTHROPIC_API_KEY".to_string(), None)]);
        assert!(key_lines(&table, DEFAULT).is_empty());
    }
}
