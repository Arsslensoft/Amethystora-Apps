//! A container that is given a profile of this computer's (`ame agent sandbox profile FOLDER NAME`): the agent's login and
//! settings are the profile's, so it is signed in already, and its memory is the profile's or its own, as the person says.
//!
//! The profile's folder is read and run by plain sessions outside, so it is held as a bubblewrap sandbox holds it, by the same
//! code: sandbox::recipe works out the mounts, and they are read here from its options and turned into a container's. Settings,
//! hooks, skills and what they name are read-only, and what a later session would run is never shared, whatever was said of the memory.
//!
//! What is not shared is the container's own: a place in its volume (OWN) mounted over the profile's, kept between starts. How much
//! that is depends on how the agent writes its login, which it renews while it runs:
//!
//! - One that puts a new file in place of the old needs its folder to be the real one, since a file that is a mount cannot be
//!   replaced (Claude Code, seen with 2.1.357). Its `own` lines, and every folder in it that the table does not name, are the container's
//! - The others have a folder of the container's, with the login file and the read-only places of the profile's in it (unverified:
//!   that each writes its login in place). Sharing the memory gives them the real folder, since their conversations are in
//!   databases that cannot be divided

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::agents::{self, Table, DEFAULT};
use crate::sandbox::{self, Make, Mode, Permission, Request};

/// Where the volume keeps what it has in place of a profile's, relative to the container's home
const OWN: &str = ".amethystora";

/// What stands at a place
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// This computer's, written or read
    Write(PathBuf),
    Read(PathBuf),
    /// The container's own: the place in its volume, and whether it is a folder
    Own(PathBuf, bool),
}

#[derive(Debug, Default)]
pub struct Given {
    pub places: Vec<(PathBuf, Held)>,
    pub make: Vec<Make>,
    /// The files it has a private copy of, each with the copy
    pub copies: Vec<(PathBuf, PathBuf)>,
}

/// Whether a line of the table names a folder: a file of an agent's has an extension (history.jsonl)
fn is_folder(path: &Path) -> bool {
    path.extension().is_none()
}

/// The mounts that bubblewrap's options make, as they stand at the end: one made later covers what was at its place and below. An
/// option this does not know is an error, never passed over
fn mounts_of(args: &[String]) -> Result<Vec<(PathBuf, Held)>, String> {
    let unread = || "the agent's folder could not be worked out, so nothing starts".to_string();
    let mut found: Vec<(PathBuf, Held)> = Vec::new();
    let mut words = args.iter();
    while let Some(option) = words.next() {
        let count = match option.as_str() {
            "--unshare-user" | "--unshare-pid" | "--unshare-ipc" | "--unshare-cgroup-try" | "--die-with-parent" => 0,
            "--dev" | "--proc" | "--dir" | "--perms" | "--chdir" | "--remount-ro" | "--seccomp" | "--tmpfs" | "--overlay-src" => 1,
            "--bind" | "--ro-bind" | "--ro-bind-try" | "--dev-bind-try" => 2,
            "--overlay" => 3,
            _ => return Err(unread()),
        };
        let values: Vec<&String> = words.by_ref().take(count).collect();
        let last = values.last().map(|place| PathBuf::from(place.as_str()));
        let held = match option.as_str() {
            "--bind" => Held::Write(PathBuf::from(values[0].as_str())),
            "--ro-bind" => Held::Read(PathBuf::from(values[0].as_str())),
            // Where it goes in the volume is worked out below
            "--tmpfs" | "--overlay" => Held::Own(PathBuf::new(), true),
            _ => continue,
        };
        let place = last.filter(|_| values.len() == count).ok_or_else(unread)?;
        found.retain(|(there, _)| !there.starts_with(&place));
        found.push((place, held));
    }
    Ok(found)
}

/// The profile's folder as this launch's container is given it
pub fn given(table: &Table, request: &Request, shared_memory: bool) -> Result<Given, String> {
    let paths = table.agent(&request.agent)?;
    let project = request.project.as_ref().ok_or("a sandbox needs a project")?;
    let folders = sandbox::agent_folders(table, request)?;
    let root = agents::profile_root(&request.home, &request.profile);

    // As an open sandbox would hold it. The caches, the toolchains and the hidden places are no concern here: a container has none
    // of the home but what it is given
    let bare = Table { caches: Vec::new(), tools: Vec::new(), hidden: Vec::new(), ..table.clone() };
    let writes: Vec<PathBuf> = request.allow.iter().filter_map(|permission| match permission {
        Permission::Write(path) => Some(path.clone()),
        _ => None,
    }).collect();
    let inner = Request {
        mode: Mode::Open,
        allow: writes.iter().cloned().map(Permission::Write).collect(),
        hosts: None,
        offline: false,
        place: None,
        ..request.clone()
    };
    let made = sandbox::recipe(&bare, &inner)?;
    let copies = request.run.join("copies");
    let is_copy = |held: &Held| matches!(held, Held::Write(source) if source.starts_with(&copies));
    let mut places = mounts_of(&made.args)?;
    places.retain(|(place, held)| {
        folders.iter().any(|(_, dest)| place.starts_with(dest)) || writes.iter().any(|path| place.starts_with(path) && place != path) || is_copy(held)
    });
    // Of what it makes first, only what is the profile's: its layers' folders and the project's are not this one's
    let mut make: Vec<Make> = made.make.into_iter().filter(|make| {
        let (Make::Dir(path) | Make::File(path, _) | Make::Placeholder(path) | Make::PlaceholderFile(path)) = make;
        path.starts_with(&root) && !path.starts_with(&request.run) && !path.starts_with(&project.top)
    }).collect();

    let place_of = |source: &Path| folders.iter().find_map(|(from, dest)| source.strip_prefix(from).ok().map(|rest| dest.join(rest))).unwrap_or_else(|| source.to_path_buf());
    let names: BTreeSet<String> = [&project.top, &request.dir].map(|path| sandbox::project_name(path)).into();
    let expanded = |lines: &[String]| -> Vec<PathBuf> {
        lines.iter().flat_map(|line| if line.contains("{project}") { names.iter().map(|name| root.join(line.replace("{project}", name))).collect() } else { vec![root.join(line)] }).collect()
    };
    let memories = expanded(&paths.memories);
    let inside = |outer: &Path, places: &[(PathBuf, Held)]| {
        // Whether the nearest mount around a place is the container's own already
        places.iter().filter(|(place, _)| outer.starts_with(place) && outer != place).max_by_key(|(place, _)| place.components().count())
            .is_some_and(|(_, held)| matches!(held, Held::Own(..)))
    };

    if paths.owns.is_empty() && !shared_memory {
        // A folder of the container's own, with the profile's login in it, each file as it is there, and its read-only places
        places.retain(|(place, held)| {
            let its = folders.iter().any(|(_, dest)| place.starts_with(dest));
            !its || matches!(held, Held::Read(_)) || (is_copy(held) && !memories.iter().any(|memory| place_of(memory) == *place))
        });
        for (source, dest) in &folders {
            if !places.iter().any(|(place, _)| place == dest) {
                places.push((dest.clone(), Held::Own(PathBuf::new(), true)));
            }
            for login in paths.logins.iter().map(|login| root.join(login)).filter(|login| login.starts_with(source)) {
                match std::fs::symlink_metadata(&login) {
                    Ok(meta) if meta.is_file() => places.push((place_of(&login), Held::Write(login))),
                    Ok(_) => return Err(format!("{} is not a plain file, so a container cannot be given it as its login", login.display())),
                    Err(_) => {}
                }
            }
        }
    } else {
        for source in &memories {
            let place = place_of(source);
            places.retain(|(there, _)| !there.starts_with(&place));
            if shared_memory {
                places.push((place, Held::Write(source.clone())));
            } else if !inside(&place, &places) {
                places.push((place.clone(), Held::Own(PathBuf::new(), is_folder(source))));
            }
        }
        // What it keeps of every project, by name, and every folder the table does not know: a later version's, a plugin's
        let mut own: Vec<(PathBuf, bool)> = expanded(&paths.owns).into_iter().map(|source| (source.clone(), is_folder(&source))).collect();
        if !paths.owns.is_empty() {
            let lines = [&paths.logins, &paths.ro, &paths.copies, &paths.programs, &paths.layers, &paths.keeps, &paths.empties, &paths.owns, &paths.memories];
            let known: Vec<PathBuf> = lines.iter().flat_map(|lines| lines.iter()).map(|line| root.join(line)).collect();
            for (source, _) in &folders {
                for entry in std::fs::read_dir(source).into_iter().flatten().flatten() {
                    let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
                    // A lock is a folder that comes and goes, which it shares with the sessions outside to renew one login in turn
                    let passing = name.starts_with('.') || name.ends_with(".lock");
                    if entry.file_type().is_ok_and(|kind| kind.is_dir()) && !passing && !known.iter().any(|line| line.starts_with(&path)) {
                        own.push((path, true));
                    }
                }
            }
        }
        for (source, is_dir) in own {
            let place = place_of(&source);
            places.retain(|(there, _)| !there.starts_with(&place));
            make.push(if is_dir { Make::Placeholder(source) } else { Make::PlaceholderFile(source) });
            places.push((place, Held::Own(PathBuf::new(), is_dir)));
        }
    }

    // Each place of its own by the profile and the path in it, so that two profiles never share one
    for (place, held) in &mut places {
        if let Held::Own(at, _) = held {
            let line = place.strip_prefix(&root).or_else(|_| place.strip_prefix(&request.home)).map_err(|_| "the agent's folder is not in the home, so nothing starts")?;
            *at = Path::new(OWN).join(&request.profile).join(line);
        }
    }
    places.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Given { places, make, copies: made.copies })
}

/// The variables that point the agent at the profile, for the ones that have such a way
pub fn environment(table: &Table, request: &Request) -> Vec<(String, String)> {
    if request.profile == DEFAULT {
        return Vec::new();
    }
    let given = agents::environment(table, &request.home, &request.agent, &request.profile);
    given.into_iter().filter_map(|(name, value)| Some((name, value?))).filter(|(name, _)| !name.starts_with("AMETHYSTORA_")).collect()
}

/// A private copy of an agent's file of everything (Claude Code's .claude.json) names every project of the person's, with what each
/// was allowed. A container is told of its own alone. A file that is not such JSON stays as it is
pub fn trim(copy: &Path, project: &Path) {
    let Some(mut value) = std::fs::read(copy).ok().and_then(|text| serde_json::from_slice::<Value>(&text).ok()) else { return };
    let Some(all) = value.as_object_mut() else { return };
    let mut changed = all.remove("githubRepoPaths").is_some();
    if let Some(projects) = all.get_mut("projects").and_then(Value::as_object_mut) {
        let before = projects.len();
        projects.retain(|folder, _| Path::new(folder).starts_with(project));
        changed |= projects.len() != before;
    }
    if changed {
        let _ = std::fs::write(copy, value.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::Place;
    use crate::sandbox::Project;

    /// The table the system ships, a home with a signed-in profile, and a launch of AGENT in a container given it
    fn set(name: &str, agent: &str, files: &[&str]) -> (Table, Request, PathBuf) {
        let table = agents::shipped();
        // Never under /tmp, which a sandbox replaces
        let base = std::env::var_os("HOME").map(PathBuf::from).filter(|home| home.is_dir() && !home.starts_with("/tmp")).unwrap_or_else(|| PathBuf::from("/var/lib/amethystora-test"));
        let home = base.join(format!("amethystora-given-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("code/site/.git")).unwrap();
        let home = std::fs::canonicalize(&home).unwrap();
        let root = agents::profile_root(&home, "work");
        for file in files {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "{}").unwrap();
        }
        let top = home.join("code/site");
        let request = Request {
            agent: agent.into(),
            profile: "work".into(),
            mode: Mode::Container,
            project: Some(Project { top: top.clone(), git: Some(top.join(".git")), common: Some(top.join(".git")) }),
            allow: Vec::new(),
            home: home.clone(),
            uid: 1000,
            run: home.join(".cache/amethystora/agent-sandbox/1-x"),
            dir: top,
            hosts: None,
            offline: false,
            place: Some(Place { profile: Some("work".into()), ..Place::default() }),
        };
        (table, request, root)
    }

    /// What a program in the container finds at PLACE: the nearest mount at it or around it
    fn stands<'a>(given: &'a Given, place: &Path) -> &'a Held {
        given.places.iter().filter(|(at, _)| place.starts_with(at)).max_by_key(|(at, _)| at.components().count()).map(|(_, held)| held).expect("a mount")
    }

    const CLAUDE: &[&str] = &[".claude/.credentials.json", ".claude/settings.json", ".claude/.claude.json", ".claude/history.jsonl", ".claude/projects/-other/a.jsonl",
        ".claude/projects/-other/memory/MEMORY.md", ".claude/file-history/x/y", ".claude/later-versions-folder/z", ".claude/skills/one/SKILL.md", ".claude/ide/1.lock"];

    #[test]
    fn claude_code_has_its_profiles_login_and_settings_and_a_memory_of_its_own() {
        let (table, request, root) = set("claude", "claude", CLAUDE);
        let folder = root.join(".claude");
        let project = folder.join("projects").join(sandbox::project_name(&request.dir));
        let given_ = given(&table, &request, false).unwrap();
        // Its folder is the real one, so that a login renewed inside is the profile's
        assert_eq!(*stands(&given_, &folder.join(".credentials.json")), Held::Write(folder.clone()));
        for read in ["settings.json", "skills/one/SKILL.md"] {
            assert!(matches!(stands(&given_, &folder.join(read)), Held::Read(_)), "{read}");
        }
        // Everything it keeps of every project, what the table does not know, the other sessions' keys and the memory: its own
        for own in ["history.jsonl", "projects/-other/memory/MEMORY.md", "file-history/x", "later-versions-folder/z", "ide/1.lock", "shell-snapshots/a", "todos/a", "sessions/a"] {
            assert!(matches!(stands(&given_, &folder.join(own)), Held::Own(at, _) if at.starts_with(".amethystora/work")), "{own}: {:?}", stands(&given_, &folder.join(own)));
        }
        assert!(matches!(stands(&given_, &project.join("memory/MEMORY.md")), Held::Own(..)));
        // Its file of everything is a private copy
        assert!(matches!(stands(&given_, &folder.join(".claude.json")), Held::Write(source) if source.starts_with(&request.run)));
        // Shared: this project's conversations and memory are the profile's, and no other project's
        let given_ = given(&table, &request, true).unwrap();
        assert_eq!(*stands(&given_, &project.join("memory/MEMORY.md")), Held::Write(project.clone()));
        assert!(matches!(stands(&given_, &folder.join("projects/-other/a.jsonl")), Held::Own(..)));
        assert!(matches!(stands(&given_, &folder.join("history.jsonl")), Held::Own(_, false)));
        assert!(environment(&table, &request).contains(&("CLAUDE_CONFIG_DIR".to_string(), folder.to_string_lossy().into_owned())));
        std::fs::remove_dir_all(&request.home).unwrap();
    }

    #[test]
    fn the_homes_own_account_is_given_the_same_way() {
        let (table, mut request, _) = set("default", "claude", &[]);
        request.profile = DEFAULT.into();
        let folder = request.home.join(".claude");
        std::fs::create_dir_all(folder.join("projects/-other")).unwrap();
        std::fs::write(folder.join(".credentials.json"), "{}").unwrap();
        std::fs::write(request.home.join(".claude.json"), "{}").unwrap();
        let given_ = given(&table, &request, false).unwrap();
        assert_eq!(*stands(&given_, &folder.join(".credentials.json")), Held::Write(folder.clone()));
        assert!(matches!(stands(&given_, &folder.join("projects/-other/a")), Held::Own(at, _) if at.starts_with(".amethystora/default")));
        // Its file of everything is beside the folder here, and a copy all the same; nothing else of the home is given
        assert!(matches!(stands(&given_, &request.home.join(".claude.json")), Held::Write(source) if source.starts_with(&request.run)));
        assert!(given_.places.iter().all(|(place, _)| place.starts_with(&folder) || *place == request.home.join(".claude.json")), "{:?}", given_.places);
        assert!(environment(&table, &request).is_empty());
        std::fs::remove_dir_all(&request.home).unwrap();
    }

    #[test]
    fn the_others_have_a_folder_of_their_own_with_the_profiles_login_in_it() {
        let (table, request, root) = set("codex", "codex", &[".codex/auth.json", ".codex/config.toml", ".codex/sessions/2026/a.jsonl", ".codex/history.jsonl"]);
        let folder = root.join(".codex");
        let given_ = given(&table, &request, false).unwrap();
        assert!(matches!(stands(&given_, &folder.join("sessions/2026/a.jsonl")), Held::Own(..)));
        assert!(matches!(stands(&given_, &folder.join("history.jsonl")), Held::Own(..)));
        assert_eq!(*stands(&given_, &folder.join("auth.json")), Held::Write(folder.join("auth.json")));
        assert!(matches!(stands(&given_, &folder.join("config.toml")), Held::Read(_)));
        // Shared, the real folder, and still nothing a later session outside would run
        let given_ = given(&table, &request, true).unwrap();
        assert_eq!(*stands(&given_, &folder.join("sessions/2026/a.jsonl")), Held::Write(folder.clone()));
        assert!(matches!(stands(&given_, &folder.join("config.toml")), Held::Read(_)) && matches!(stands(&given_, &folder.join("shell_snapshots/a")), Held::Own(..)));
        // A login that is a link leads who knows where
        std::fs::remove_file(folder.join("auth.json")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", folder.join("auth.json")).unwrap();
        assert!(given(&table, &request, false).is_err());
        std::fs::remove_dir_all(&request.home).unwrap();
    }

    #[test]
    fn every_agent_with_profiles_can_be_given_one() {
        for agent in agents::AGENTS {
            let (table, request, root) = set(&format!("each-{agent}"), agent, &[]);
            if !table.has_profiles(agent) {
                std::fs::remove_dir_all(&request.home).unwrap();
                continue;
            }
            for dir in &table.agent(agent).unwrap().dirs {
                std::fs::create_dir_all(root.join(dir)).unwrap();
            }
            for shared in [false, true] {
                let given = given(&table, &request, shared).unwrap_or_else(|why| panic!("{agent}: {why}"));
                // Never the home's own folder, which is another account's
                for (place, held) in &given.places {
                    if let Held::Write(source) | Held::Read(source) = held {
                        assert!(source.starts_with(&root) || source.starts_with(&request.run) || source.starts_with(&request.dir) || !source.starts_with(&request.home), "{agent}: {place:?} {held:?}");
                    }
                }
            }
            std::fs::remove_dir_all(&request.home).unwrap();
        }
    }

    #[test]
    fn an_option_it_does_not_know_stops_the_launch() {
        let words = |text: &str| text.split(' ').map(String::from).collect::<Vec<_>>();
        assert_eq!(mounts_of(&words("--bind /a /b --ro-bind /c /b/d --tmpfs /b")).unwrap(), [(PathBuf::from("/b"), Held::Own(PathBuf::new(), true))]);
        assert!(mounts_of(&words("--bind-data 9 /x")).is_err() && mounts_of(&words("--bind /a")).is_err());
    }

    #[test]
    fn the_private_copy_names_no_other_project() {
        let copy = std::env::temp_dir().join(format!("amethystora-trim-{}", std::process::id()));
        std::fs::write(&copy, r#"{"oauthAccount":{"a":1},"githubRepoPaths":{"x/y":["/home/a/other"]},"projects":{"/home/a/site":{"b":2},"/home/a/other":{}}}"#).unwrap();
        trim(&copy, Path::new("/home/a/site"));
        let value: Value = serde_json::from_slice(&std::fs::read(&copy).unwrap()).unwrap();
        assert_eq!(value, serde_json::json!({"oauthAccount": {"a": 1}, "projects": {"/home/a/site": {"b": 2}}}));
        std::fs::write(&copy, "not json").unwrap();
        trim(&copy, Path::new("/home/a/site"));
        assert_eq!(std::fs::read(&copy).unwrap(), b"not json");
        std::fs::remove_file(&copy).unwrap();
    }
}
