//! `ame dev container up|shell|editor [FOLDER]`: a repository's devcontainer, run by the reference program (`devcontainer`, over
//! rootless podman). What the files would run or reach on this computer is shown first and asked about, and asked again when a
//! file changed; what the container is built from may add its own, which is shown after the build and before the start.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::jsonc;
use crate::util::{self, clean, say, tr, trf};

const USAGE: &str = "usage: ame dev container up|shell|editor [FOLDER]";
const MOST_CONFIG: u64 = 256 * 1024;
const MOST_FILES: usize = 64;
/// The one program that reads compose files, for the question and for the run: `podman compose` would pick whichever it finds
/// first, and two of them make different things of the same files
const COMPOSE: &str = "/usr/libexec/docker/cli-plugins/docker-compose";
const PODMAN: [&str; 4] = ["--docker-path", "podman", "--docker-compose-path", COMPOSE];

#[derive(Debug)]
pub struct Found {
    pub folder: PathBuf,
    pub config: PathBuf,
    pub json: Value,
}

/// The folder's devcontainer.json, where the reference program looks
pub fn find(folder: &Path) -> Result<Found, String> {
    let folder = fs::canonicalize(folder).map_err(|_| tr("There is no such folder."))?;
    let mut places = vec![
        folder.join(".devcontainer/devcontainer.json"),
        folder.join(".devcontainer.json"),
    ];
    let mut sub: Vec<PathBuf> = fs::read_dir(folder.join(".devcontainer"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .take(MOST_FILES)
        .map(|e| e.path().join("devcontainer.json"))
        .filter(|p| p.is_file())
        .collect();
    sub.sort();
    places.retain(|p| p.exists());
    let config = match (places.first(), sub.as_slice()) {
        (Some(first), _) => first.clone(),
        (None, [one]) => one.clone(),
        (None, []) => return Err(tr("This folder has no devcontainer.json.")),
        _ => {
            return Err(tr(
                "This folder has several devcontainer.json files and no main one (.devcontainer/devcontainer.json), so none is picked.",
            ));
        }
    };
    if !util::inside(&folder, &config) {
        return Err(tr(
            "devcontainer.json leads outside the folder, so nothing is run.",
        ));
    }
    // The reference program puts names after this folder as text, and the system would follow the link first
    let base = config.parent().unwrap_or(&folder);
    if fs::canonicalize(base).ok().as_deref() != Some(base) {
        return Err(tr(
            "The folder of devcontainer.json is a link, so the files it names could be others than the ones shown. Nothing is run.",
        ));
    }
    let text = util::read_text(&config, MOST_CONFIG)
        .map_err(|_| tr("devcontainer.json could not be read (a link, or too large)."))?;
    let json = jsonc::parse(&text)
        .filter(Value::is_object)
        .ok_or_else(|| tr("devcontainer.json is not valid."))?;
    let found = Found {
        folder,
        config,
        json,
    };
    checked(&found)?;
    Ok(found)
}

/// A name as the reference program reads it: after the folder of devcontainer.json, its `..` taken out as text
fn named(base: &Path, name: &str) -> PathBuf {
    util::plain(&base.join(name))
}

/// A key the reference program would take as an object's prototype: what is under it counts there and is not seen here
fn prototype(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(prototype),
        Value::Object(map) => map
            .iter()
            .any(|(key, member)| key == "__proto__" || prototype(member)),
        _ => false,
    }
}

/// Every text of a value, the names of its members left out
fn texts(value: &Value) -> Vec<&str> {
    match value {
        Value::String(text) => vec![text],
        Value::Array(items) => items.iter().flat_map(texts).collect(),
        Value::Object(map) => map.values().flat_map(texts).collect(),
        _ => Vec::new(),
    }
}

/// What the question that follows could not show is refused: an image built from more than the folder, a file whose name is only
/// known once variables are put in, and compose files the program would find by itself
fn checked(found: &Found) -> Result<(), String> {
    let json = &found.json;
    let base = found.config.parent().unwrap_or(&found.folder);
    if prototype(json) {
        return Err(tr(
            "devcontainer.json has a __proto__ key, which hides what it asks for, so nothing is run.",
        ));
    }
    if let Some(compose) = json.get("dockerComposeFile") {
        let files = list(compose);
        if files.is_empty() || files.iter().any(|f| !f.is_string()) {
            return Err(tr(
                "devcontainer.json does not name its compose files (dockerComposeFile), so what would run cannot be shown and nothing is run.",
            ));
        }
    }
    // Of two of these, the program builds one and starts another, so the image asked about would not be the one that runs
    let kinds = [
        json.get("dockerComposeFile").is_some(),
        json.get("image").is_some(),
        json.get("dockerFile").is_some() || json["build"].get("dockerfile").is_some(),
    ];
    if kinds.into_iter().filter(|there| *there).count() > 1 {
        return Err(tr(
            "devcontainer.json names more than one thing to start from (image, dockerFile, dockerComposeFile), so what would run cannot be told and nothing is run. Keep one of them.",
        ));
    }
    let contexts = [&json["context"], &json["build"]["context"]];
    let names = [
        &json["dockerComposeFile"],
        &json["dockerFile"],
        &json["build"]["dockerfile"],
    ];
    if names
        .into_iter()
        .chain(contexts)
        .flat_map(texts)
        .any(|name| name.contains("${"))
    {
        return Err(tr(
            "devcontainer.json names a file or a folder to build from with a variable in it, so what it is cannot be shown and nothing is run.",
        ));
    }
    // Without a context it is the folder the Dockerfile is in
    let dockerfiles = [&json["dockerFile"], &json["build"]["dockerfile"]];
    let from = |value: &Value| value.as_str().map(|name| named(base, name));
    for (context, folder) in contexts.into_iter().map(|c| (c, from(c))).chain(
        dockerfiles
            .into_iter()
            .map(|d| (d, from(d).and_then(|f| f.parent().map(Path::to_path_buf)))),
    ) {
        if !context.is_null() && !folder.is_some_and(|f| util::inside(&found.folder, &f)) {
            return Err(trf(
                "The image would be built from a folder outside this project ({folder}), and could read all of it. Nothing is run. If it is part of the project, run this in the folder above.",
                &[("folder", &shown(context))],
            ));
        }
    }
    leads_out(found, base, json)
}

/// Refuses a path that looks like the project's own and is a link out of it: the question would show the harmless name. podman
/// starts from the project's folder and the reference program from the configuration's, so a name is tried after both
fn leads_out(found: &Found, base: &Path, value: &Value) -> Result<(), String> {
    let folder = found.folder.display().to_string();
    let name = found.folder.file_name().unwrap_or_default();
    for text in texts(value) {
        let text = text
            .replace("${localWorkspaceFolder}", &folder)
            .replace("${localWorkspaceFolderBasename}", &name.to_string_lossy());
        for part in std::iter::once(text.as_str()).chain(text.split([':', '=', ',', '\n'])) {
            let part = part.trim().trim_matches(['"', '\'']);
            // The name joined to its option: -v./data
            let joined = part
                .strip_prefix('-')
                .filter(|rest| !rest.starts_with('-'))
                .and_then(|rest| rest.split_once('v'))
                .map(|(_, path)| path);
            for part in [Some(part), joined].into_iter().flatten() {
                for start in [base, &found.folder] {
                    let whole = start.join(part);
                    let path = util::plain(&whole);
                    if part.is_empty() || !path.starts_with(&found.folder) {
                        continue;
                    }
                    // `..` as text, and as the system takes it, after the links before it
                    if [path, whole].iter().any(|path| {
                        fs::canonicalize(path).is_ok_and(|real| !real.starts_with(&found.folder))
                    }) {
                        return Err(trf(
                            "{file} is a link that leads outside this project, so nothing is run.",
                            &[("file", &shown(&Value::from(part)))],
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// The project's name for compose, as the reference program makes it: from the folder of the first compose file
fn project_name(found: &Found) -> String {
    let files = named_files(found);
    let folder = files.first().and_then(|f| f.parent()).unwrap_or(&found.folder);
    let last = |path: &Path| path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let name = match (last(folder), folder.parent()) {
        (own, Some(above)) if own == ".devcontainer" => format!("{}_devcontainer", last(above)),
        (own, _) => own,
    };
    let name: String = name
        .to_lowercase()
        .chars()
        .filter(|c| matches!(c, 'a'..='z' | '0'..='9' | '-' | '_'))
        .collect();
    let name = name.trim_start_matches(['-', '_']);
    let name = if name.is_empty() { "project" } else { name };
    name.to_string()
}

/// Where and with what the engine is started, the same for the question and for the run: a compose file can read any of it
fn engine(command: &mut Command, found: &Found, tmp: &Path) {
    command
        .current_dir(&found.folder)
        // The folder's files stay the person's inside a rootless container
        .env("PODMAN_USERNS", "keep-id")
        .env("PODMAN_COMPOSE_PROVIDER", COMPOSE)
        .env("COMPOSE_PROJECT_NAME", project_name(found))
        // Nothing is fetched before the person has said yes, and no file from elsewhere is one they were shown
        .env("COMPOSE_EXPERIMENTAL_GIT_REMOTE", "false")
        .env("COMPOSE_EXPERIMENTAL_OCI_REMOTE", "false")
        .env("TMPDIR", tmp);
}

fn temporary() -> PathBuf {
    util::cache().join("container-tmp")
}

/// What the compose files come to, by the program that will run them: with what they include or extend, every profile's services
/// and the variables put in. It is shown, asked about and remembered. Empty without compose files.
fn composed(found: &Found) -> Result<String, String> {
    let base = found.config.parent().unwrap_or(&found.folder);
    let files: Vec<PathBuf> = list(&found.json["dockerComposeFile"])
        .into_iter()
        .filter_map(Value::as_str)
        .map(|name| named(base, name))
        .collect();
    if files.is_empty() {
        return Ok(String::new());
    }
    let mut command = Command::new(PODMAN[1]);
    engine(&mut command, found, &temporary());
    command.arg("compose");
    for file in &files {
        command.arg("-f").arg(file);
    }
    let text = util::output(command.args(["--profile", "*", "config", "--format", "json"]))
        .ok_or_else(|| tr("The compose files could not be read, so nothing is run. Files taken from the network (include) are not."))?;
    compose_checked(found, &text)?;
    Ok(text)
}

fn compose_checked(found: &Found, text: &str) -> Result<(), String> {
    let whole = Some(text)
        .filter(|text| text.len() as u64 <= MOST_CONFIG)
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .filter(|whole| whole["services"].is_object())
        .ok_or_else(|| tr("A compose file could not be read, so nothing is run."))?;
    leads_out(found, &found.folder, &whole)
}

fn list(value: &Value) -> Vec<&Value> {
    match value {
        Value::Array(items) => items.iter().collect(),
        Value::Null => Vec::new(),
        one => vec![one],
    }
}

/// The compose files and Dockerfiles the configuration names, relative to its folder
pub fn named_files(found: &Found) -> Vec<PathBuf> {
    let base = found.config.parent().unwrap_or(&found.folder);
    let json = &found.json;
    list(&json["dockerComposeFile"])
        .into_iter()
        .chain([&json["dockerFile"], &json["build"]["dockerfile"]])
        .filter_map(Value::as_str)
        .map(|name| named(base, name))
        .take(MOST_FILES)
        .collect()
}

/// Somebody else's text as a person is asked about it: whole, so that nothing hides past a cut, and with what a terminal would
/// act on or leave out written out
fn shown(value: &Value) -> String {
    let text = match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control()
            || matches!(c as u32, 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0xfeff | 0xe0000..=0xe007f)
        {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// The keys whose commands run in the container
const INSIDE: [&str; 5] = [
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
];

/// Keys that reach nothing of this computer: names, what holds inside the container, and an editor's own settings. Any other
/// is shown.
const HARMLESS: [&str; 23] = [
    "$schema",
    "name",
    "context", // checked before: a folder of the project
    "workspaceFolder",
    "service",
    "remoteUser",
    "containerUser",
    "updateRemoteUserUID",
    "containerEnv",
    "remoteEnv",
    "userEnvProbe",
    "overrideCommand",
    "shutdownAction",
    "init",
    "waitFor",
    "hostRequirements", // its GPU is shown
    "overrideFeatureInstallOrder",
    "portsAttributes",
    "otherPortsAttributes",
    "secrets",
    "customizations",
    "extensions",
    "settings",
];

/// The variables of this computer a value reads, in both forms the reference program takes
fn variables(value: &Value) -> BTreeSet<String> {
    let whole = value.to_string();
    ["${localEnv:", "${env:"]
        .into_iter()
        .flat_map(|form| whole.split(form).skip(1))
        .map(|rest| {
            rest.chars()
                .take_while(|c| !matches!(c, '}' | ':'))
                .collect()
        })
        .collect()
}

fn reads(variables: &BTreeSet<String>) -> Option<String> {
    let names: Vec<&str> = variables.iter().map(String::as_str).collect();
    (!names.is_empty()).then(|| {
        trf(
            "reads these variables of yours: {names}",
            &[("names", &shown(&Value::from(names.join(", "))))],
        )
    })
}

/// What the configuration runs or reaches on this computer, a line each, and what it runs in the container
pub fn reaches(json: &Value) -> (Vec<String>, Vec<String>) {
    let (mut here, mut inside, mut known) = (Vec::new(), Vec::new(), Vec::new());
    for (key, what) in [
        (
            "initializeCommand",
            tr("runs on this computer, before the container"),
        ),
        ("mounts", tr("mounts into the container")),
        ("workspaceMount", tr("mounts into the container")),
        ("runArgs", tr("options given to podman")),
        ("privileged", tr("runs the container with every privilege")),
        ("capAdd", tr("adds capabilities")),
        ("securityOpt", tr("changes the container's confinement")),
        ("appPort", tr("publishes ports on this computer")),
        ("forwardPorts", tr("forwards ports")),
        (
            "dockerComposeFile",
            tr("starts the services of a compose file (shown below)"),
        ),
        (
            "runServices",
            tr("starts these services of the compose files"),
        ),
        ("build", tr("builds an image")),
        ("dockerFile", tr("builds an image")),
        ("image", tr("starts from the image")),
        (
            "features",
            tr("adds features, downloaded from their registries"),
        ),
    ] {
        let value = &json[key];
        known.push(key);
        if !value.is_null() && value != &json!(false) {
            here.push(format!("{key} ({what}): {}", shown(value)));
        }
    }
    if !matches!(
        json["hostRequirements"]["gpu"],
        Value::Null | Value::Bool(false)
    ) {
        here.push(tr("hostRequirements: gives it this computer's GPU"));
    }
    here.extend(reads(&variables(json)));
    known.extend(INSIDE);
    for (key, value) in json.as_object().into_iter().flatten() {
        if !known.contains(&key.as_str()) && !HARMLESS.contains(&key.as_str()) {
            here.push(format!(
                "{} ({}): {}",
                shown(&Value::from(key.as_str())),
                tr("not known here: the devcontainer program may act on it"),
                shown(value)
            ));
        }
    }
    for key in INSIDE {
        if !json[key].is_null() {
            inside.push(format!("{key}: {}", shown(&json[key])));
        }
    }
    (here, inside)
}

/// A digest of all that decides what is run: the configuration, its folder, the files it names, and what the compose files come
/// to (`composed`)
pub fn digest(found: &Found, composed: &str) -> Result<String, String> {
    let mut files = vec![found.config.clone()];
    files.extend(named_files(found));
    let mut pending = vec![found.folder.join(".devcontainer")];
    while let Some(folder) = pending.pop() {
        for entry in fs::read_dir(folder)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
        {
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(entry.path()),
                _ => files.push(entry.path()),
            }
            if files.len() + pending.len() > MOST_FILES * 4 {
                return Err(tr(
                    "The .devcontainer folder holds too many files to be checked, so nothing is run.",
                ));
            }
        }
    }
    files.sort();
    files.dedup();
    let mut hash = Sha256::new();
    for file in files {
        let bytes = util::read(&file, 4 * MOST_CONFIG).map_err(|_| {
            trf(
                "{file} could not be read (a link, missing or too large), so nothing is run.",
                &[("file", &clean(&file.display().to_string()))],
            )
        })?;
        hash.update(file.as_os_str().as_encoded_bytes());
        hash.update([0]);
        hash.update(Sha256::digest(bytes));
    }
    hash.update(Sha256::digest(composed));
    Ok(hex(&hash.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn key(folder: &Path) -> String {
    hex(&Sha256::digest(folder.as_os_str().as_encoded_bytes()))[..16].to_string()
}

/// What was said yes to for this folder: the digest of the files, and of what the image adds
fn approved(folder: &Path) -> Value {
    util::read(
        &util::config().join("approved").join(key(folder)),
        64 * 1024,
    )
    .ok()
    .and_then(|b| serde_json::from_slice(&b).ok())
    .unwrap_or(Value::Null)
}

fn approve(folder: &Path, files: &str, image: &str) {
    let text =
        json!({"folder": folder.display().to_string(), "files": files, "image": image}).to_string();
    let _ = util::write_new(
        &util::config().join("approved").join(key(folder)),
        text.as_bytes(),
    );
}

/// What an image's devcontainer.metadata label adds that reaches this computer. `config` was shown already.
pub fn image_reaches(label: &str, config: &Value) -> Vec<String> {
    let entries: Vec<Value> = match serde_json::from_str::<Value>(label) {
        Ok(Value::Array(items)) => items,
        Ok(one) if one.is_object() => vec![one],
        // No label at all
        _ if matches!(label, "" | "<no value>") => return Vec::new(),
        // What is not read here may still be read by the program: all of it is asked about
        _ => {
            return vec![format!(
                "devcontainer.metadata: {}",
                shown(&Value::from(label))
            )];
        }
    };
    let mut out = Vec::new();
    for entry in &entries {
        for key in ["privileged", "capAdd", "securityOpt", "mounts"] {
            let value = &entry[key];
            if !value.is_null() && value != &json!(false) && value != &json!([]) {
                let line = format!("{key}: {}", shown(value));
                if !out.contains(&line) {
                    out.push(line);
                }
            }
        }
    }
    let gpu = |value: &Value| !matches!(value["hostRequirements"]["gpu"], Value::Null | Value::Bool(false));
    if entries.iter().any(gpu) && !gpu(config) {
        out.push(tr("hostRequirements: gives it this computer's GPU"));
    }
    let shown_before = variables(config);
    let more = variables(&Value::from(entries));
    out.extend(reads(&more.difference(&shown_before).cloned().collect()));
    out
}

fn section(title: &str, lines: &[String]) {
    if !lines.is_empty() {
        say(&format!("\n{title}"));
        for line in lines {
            say(&format!("  {line}"));
        }
    }
}

/// Shows what the files would do and asks, unless these same files were already said yes to
fn consent(found: &Found, files: &str, composed: &str) -> Result<(), String> {
    if approved(&found.folder)["files"].as_str() == Some(files) {
        say(&tr("These files are the ones you said yes to before."));
        return Ok(());
    }
    util::what_runs(&found.folder);
    let (here, inside) = reaches(&found.json);
    say(&trf(
        "\n{file} asks for this:",
        &[("file", &clean(&found.config.display().to_string()))],
    ));
    section(&tr("On this computer, or reaching it:"), &here);
    section(&tr("Inside the container:"), &inside);
    for file in list(&found.json["dockerComposeFile"])
        .iter()
        .filter_map(|f| f.as_str())
    {
        let path = named(found.config.parent().unwrap_or(&found.folder), file);
        let text = util::read_text(&path, MOST_CONFIG)
            .map_err(|_| tr("A compose file could not be read, so nothing is run."))?;
        section(
            &clean(file),
            &text
                .lines()
                .map(|l| shown(&Value::from(l)))
                .collect::<Vec<_>>(),
        );
    }
    section(
        &tr("What the compose files come to, with what they include and your variables put in:"),
        &composed
            .lines()
            .map(|l| shown(&Value::from(l)))
            .collect::<Vec<_>>(),
    );
    if found.json["workspaceMount"].is_null() && found.json["dockerComposeFile"].is_null() {
        say(&trf(
            "\nThe folder is mounted into the container, which can change everything in it. It is labelled for containers; restorecon -RF {folder} puts the labels back.",
            &[(
                "folder",
                &shown(&Value::from(found.folder.display().to_string())),
            )],
        ));
    }
    if !util::confirm(&tr("Build and start it?")) {
        return Err(tr("Nothing was run."));
    }
    Ok(())
}

/// The reference program asks containers.dev for a list (Features reported as harmful) whenever the copy in its folder under
/// TMPDIR is over five minutes old, and has no switch for that. It is given a TMPDIR of its own, `tmp`, holding an empty list
/// dated years ahead, so nothing is asked of that server.
pub fn no_fetch(tmp: &Path, user: &str) -> std::io::Result<()> {
    let folder = tmp.join(format!("devcontainercli-{user}"));
    let list = folder.join("control-manifest.json");
    util::write_new(
        &list,
        br#"{"disallowedFeatures":[],"featureAdvisories":[]}"#,
    )?;
    fs::File::options()
        .write(true)
        .open(&list)?
        .set_modified(SystemTime::now() + Duration::from_secs(10 * 365 * 24 * 3600))?;
    // What the program unpacked for earlier builds: /tmp would have been emptied at a restart, this folder is not
    let day = Duration::from_secs(24 * 3600);
    for entry in fs::read_dir(folder.join("container-features"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let old = entry.metadata().is_ok_and(|m| {
            m.is_dir()
                && m.modified()
                    .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > day))
        });
        if old {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    Ok(())
}

/// `up` reads the copy of the configuration that was shown (`overridden`); `build` takes no such copy and runs nothing on this
/// computer, so the files are looked at again after it
pub fn devcontainer(
    program: &str,
    verb: &str,
    found: &Found,
    overridden: Option<&Path>,
    tmp: &Path,
) -> Command {
    let mut command = Command::new(program);
    command
        .arg(verb)
        .args(PODMAN)
        .arg("--workspace-folder")
        .arg(&found.folder)
        .arg("--config")
        .arg(&found.config);
    engine(&mut command, found, tmp);
    if let Some(overridden) = overridden {
        command.arg("--override-config").arg(overridden);
    }
    command
}

/// The configuration as it is run: where it names no mount of the folder, one that labels it for containers (SELinux stays on
/// for them), at the place the reference program would use
pub fn labelled(json: &Value) -> Value {
    let mut json = json.clone();
    if json["workspaceMount"].is_null() && json["dockerComposeFile"].is_null() && json.is_object() {
        let target = json["workspaceFolder"]
            .as_str()
            .unwrap_or("/workspaces/${localWorkspaceFolderBasename}")
            .to_string();
        if !target.contains(',') {
            json["workspaceMount"] = Value::from(format!(
                "type=bind,source=${{localWorkspaceFolder}},target={target},relabel=shared"
            ));
            json["workspaceFolder"] = Value::from(target);
        }
    }
    json
}

/// The last line of JSON the program prints is its answer; what it logs goes to the terminal
fn outcome(command: &mut Command) -> Result<Value, String> {
    let done = command
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| e.to_string())?;
    let answer: Value = String::from_utf8_lossy(&done.stdout)
        .lines()
        .rev()
        .find_map(|line| serde_json::from_str(line).ok())
        .unwrap_or(Value::Null);
    if done.status.success() && answer["outcome"] == json!("success") {
        Ok(answer)
    } else {
        let said = answer["description"]
            .as_str()
            .or_else(|| answer["message"].as_str())
            .unwrap_or("");
        Err(format!(
            "{} {}",
            tr("The container could not be made."),
            shown(&Value::from(said))
        ))
    }
}

struct Temporary(Vec<PathBuf>);

impl Drop for Temporary {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn up(folder: &Path) -> Result<(), String> {
    let found = find(folder)?;
    // The folder is labelled for containers, which a home folder must never be
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|h| fs::canonicalize(h).ok())
        .unwrap_or_default();
    if home.starts_with(&found.folder) {
        return Err(tr(
            "Your home folder cannot be a container's workspace. Run it in a project.",
        ));
    }
    let compose = composed(&found)?;
    let files = digest(&found, &compose)?;
    consent(&found, &files, &compose)?;
    let program = util::fetch("brew", "devcontainer")?;
    // What is run is what was shown: the program reads this copy, not the repository's file again
    let runtime = util::runtime().map_err(|e| e.to_string())?;
    let overridden = runtime.join(format!("devcontainer-{}.json", std::process::id()));
    let _temporary = Temporary(vec![overridden.clone()]);
    util::write_new(&overridden, labelled(&found.json).to_string().as_bytes())
        .map_err(|e| e.to_string())?;
    let tmp = temporary();
    let user = util::username().ok_or_else(|| tr("The container could not be made."))?;
    no_fetch(&tmp, &user).map_err(|e| e.to_string())?;
    let mut added = String::new();
    let built = outcome(&mut devcontainer(&program, "build", &found, None, &tmp))?;
    // With compose files it is the image of the service, which the program made with the same label
    let compose_image = !found.json["dockerComposeFile"].is_null();
    let names: Vec<&str> = list(&built["imageName"])
        .iter()
        .filter_map(|n| n.as_str())
        .collect();
    let name = names
        .first()
        .copied()
        .or_else(|| found.json["image"].as_str().filter(|_| !compose_image))
        .ok_or_else(|| tr("The container could not be made."))?;
    if !compose_image
        && util::output(Command::new("podman").args(["image", "exists", "--", name])).is_none()
    {
        let _ = Command::new("podman").args(["pull", "--", name]).status();
    }
    let label = util::output(Command::new("podman").args([
        "image",
        "inspect",
        "--format",
        "{{ index .Config.Labels \"devcontainer.metadata\" }}",
        "--",
        name,
    ]))
    .ok_or_else(|| tr("The image could not be looked at, so the container is not started."))?;
    let more = image_reaches(label.trim(), &found.json);
    if !more.is_empty() {
        added = hex(&Sha256::digest(more.join("\n").as_bytes()));
        if approved(&found.folder)["image"].as_str() != Some(added.as_str()) {
            section(&tr("The image and its features also ask for this:"), &more);
            if !util::confirm(&tr("Start it with these?")) {
                return Err(tr("Nothing was started."));
            }
        }
    }
    if digest(&found, &composed(&found)?)? != files {
        return Err(tr(
            "The files changed while the image was built, so nothing is started. Run it again.",
        ));
    }
    let started = outcome(&mut devcontainer(
        &program,
        "up",
        &found,
        Some(&overridden),
        &tmp,
    ))?;
    approve(&found.folder, &files, &added);
    let state = json!({
        "id": started["containerId"], "user": started["remoteUser"], "workspace": started["remoteWorkspaceFolder"],
    });
    util::write_new(
        &util::config().join("containers").join(key(&found.folder)),
        state.to_string().as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    say(&tr(
        "It runs. A terminal in it: ame dev container shell. Your editor on it: ame dev container editor",
    ));
    Ok(())
}

#[derive(Debug, PartialEq)]
pub struct Running {
    pub id: String,
    pub user: String,
    pub workspace: String,
}

/// What `up` recorded, checked again before any of it is put into a command
pub fn running(state: &Value) -> Option<Running> {
    let text = |key: &str, ok: fn(char) -> bool| {
        state[key]
            .as_str()
            .filter(|s| (1..=256).contains(&s.len()) && s.chars().all(ok) && !s.starts_with('-'))
            .map(str::to_string)
    };
    Some(Running {
        id: text("id", |c| c.is_ascii_hexdigit())?,
        user: text("user", |c| c.is_ascii_alphanumeric() || "_.-".contains(c))?,
        workspace: text("workspace", |c| {
            c.is_ascii_alphanumeric() || "_.-/".contains(c)
        })?,
    })
}

fn current(folder: &Path) -> Result<(PathBuf, Running), String> {
    let folder = fs::canonicalize(folder).map_err(|_| tr("There is no such folder."))?;
    let not = || tr("Start it first: ame dev container up");
    let state = util::read(&util::config().join("containers").join(key(&folder)), 4096)
        .map_err(|_| not())?;
    let running = serde_json::from_slice(&state)
        .ok()
        .and_then(|s| running(&s))
        .ok_or_else(not)?;
    if util::output(Command::new("podman").args([
        "container",
        "inspect",
        "--format",
        "{{.State.Running}}",
        &running.id,
    ]))
    .is_none_or(|s| s.trim() != "true")
    {
        return Err(not());
    }
    Ok((folder, running))
}

fn shell(folder: &Path) -> Result<(), String> {
    let (_, running) = current(folder)?;
    let status = Command::new("podman")
        .args([
            "exec",
            "-it",
            "-u",
            &running.user,
            "-w",
            &running.workspace,
            &running.id,
        ])
        .args([
            "sh",
            "-c",
            "command -v bash >/dev/null && exec bash -l; exec sh -l",
        ])
        .status()
        .map_err(|e| e.to_string())?;
    if status.code().is_some_and(|c| c >= 125) {
        Err(tr("The terminal could not be opened in the container."))
    } else {
        Ok(())
    }
}

/// The host entry of one container: an SSH server run over `podman exec`, so no port is opened anywhere
pub fn ssh_entry(host: &str, running: &Running, sshd: &str, folder: &Path) -> Option<String> {
    let safe = |text: &str| {
        text.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-/@+".contains(c))
    };
    let folder = folder.to_str().filter(|f| safe(f))?;
    safe(sshd).then(|| {
        format!(
            "Host {host}\n    User {user}\n    IdentityFile {folder}/key\n    IdentitiesOnly yes\n    UserKnownHostsFile {folder}/known_hosts-{host}\n    \
             StrictHostKeyChecking yes\n    ProxyCommand podman exec -i -u root {id} {sshd} -i\n",
            user = running.user,
            id = running.id,
        )
    })
}

fn editor(folder: &Path) -> Result<(), String> {
    let (folder, running) = current(folder)?;
    let exec = |args: &[&str]| {
        util::output(
            Command::new("podman")
                .args(["exec", "-u", "root", &running.id])
                .args(args),
        )
    };
    let sshd = exec(&["sh", "-c", "command -v sshd || ls /usr/sbin/sshd /usr/local/sbin/sshd 2>/dev/null"])
        .and_then(|s| s.lines().next().map(str::to_string))
        .filter(|s| s.starts_with('/'))
        .ok_or_else(|| tr("This container has no SSH server. Add the feature ghcr.io/devcontainers/features/sshd to devcontainer.json, or use: ame dev container shell"))?;
    exec(&["sh", "-c", "mkdir -p /run/sshd && ssh-keygen -A"])
        .ok_or_else(|| tr("The SSH server could not be prepared."))?;
    let host_key = exec(&["cat", "/etc/ssh/ssh_host_ed25519_key.pub"])
        .ok_or_else(|| tr("The SSH server could not be prepared."))?;
    let ssh = util::config().join("ssh");
    util::private_folder(&ssh).map_err(|e| e.to_string())?;
    let identity = ssh.join("key");
    if !identity.exists() {
        let made = Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "ame-dev-container",
                "-f",
            ])
            .arg(&identity)
            .status();
        if !made.is_ok_and(|s| s.success()) {
            return Err(tr("The SSH server could not be prepared."));
        }
    }
    let public = util::read(&ssh.join("key.pub"), 4096).map_err(|e| e.to_string())?;
    let mut add = Command::new("podman")
        .args(["exec", "-i", "-u", &running.user, &running.id, "sh", "-c"])
        .arg(r#"umask 077; mkdir -p ~/.ssh; IFS= read -r key; grep -qxF -- "$key" ~/.ssh/authorized_keys 2>/dev/null || printf '%s\n' "$key" >>~/.ssh/authorized_keys"#)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    add.stdin
        .take()
        .ok_or("no pipe")?
        .write_all(&public)
        .map_err(|e| e.to_string())?;
    if !add.wait().is_ok_and(|s| s.success()) {
        return Err(tr("The SSH server could not be prepared."));
    }
    let name: String = folder.file_name().map_or_else(String::new, |n| {
        n.to_string_lossy()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(20)
            .collect()
    });
    let host = format!("dev-{}-{}", name.to_ascii_lowercase(), &key(&folder)[..4]);
    let line: String = host_key
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    util::write_new(
        &ssh.join(format!("known_hosts-{host}")),
        format!("{host} {line}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    let entry = ssh_entry(&host, &running, &sshd, &ssh)
        .ok_or_else(|| tr("The SSH server could not be prepared."))?;
    util::write_new(&ssh.join(format!("{host}.conf")), entry.as_bytes())
        .map_err(|e| e.to_string())?;
    include(&ssh)?;
    say(&trf("The editor reaches it as {host}.", &[("host", &host)]));
    let target = format!("ssh-remote+{host}");
    if !Command::new("codium")
        .args(["--remote", &target, &running.workspace])
        .status()
        .is_ok_and(|s| s.success())
    {
        say(&trf(
            "In VSCodium: Remote-SSH, Connect to Host, {host}. In a terminal: ssh {host}",
            &[("host", &host)],
        ));
    }
    Ok(())
}

/// `Include` of the containers' entries at the top of ~/.ssh/config, once: after a Host line it would belong to that host
pub fn with_include(config: &str, folder: &Path) -> Option<String> {
    let line = format!("Include {}/*.conf", folder.display());
    (!config.lines().any(|l| l.trim() == line)).then(|| format!("{line}\n{config}"))
}

fn include(ssh: &Path) -> Result<(), String> {
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    let path = home.join(".ssh/config");
    let said = || {
        tr(
            "~/.ssh/config could not be changed (a link, or too large). Add the Include line yourself.",
        )
    };
    let held = match fs::symlink_metadata(&path) {
        Ok(_) => util::read_text(&path, 1 << 20).map_err(|_| said())?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => return Err(said()),
    };
    match with_include(&held, ssh) {
        Some(text) => util::write_new(&path, text.as_bytes()).map_err(|_| said()),
        None => Ok(()),
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    let folder = match args.len() {
        1 => PathBuf::from("."),
        2 => PathBuf::from(&args[1]),
        _ => return Err(USAGE.into()),
    };
    match args[0].as_str() {
        "up" => up(&folder),
        "shell" => shell(&folder),
        "editor" => editor(&folder),
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests;
