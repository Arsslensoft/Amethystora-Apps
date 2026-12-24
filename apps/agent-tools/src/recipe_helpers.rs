//! What a recipe is refused for, the helper it runs is refused for too: an agent reaches a helper by its path as easily
//! as by `ame`. The pairs are read from the just files themselves, so a recipe added later is held to this with no list
//! to keep. A recipe's body says which helper it runs and with which words; where it passes the person's own words on
//! ("$@"), they are tried with each word the just files use.

use std::collections::{BTreeMap, BTreeSet};

use crate::never;

/// The checkout's just files: under AMETHYSTORA_ROOT, as the apps layer sets it, or in the repository the crate is in
fn just_files() -> std::path::PathBuf {
    std::env::var_os("AMETHYSTORA_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../system_files/shared"))
        .join("usr/share/amethystora/just")
}

/// The justfiles 00-entry.just takes in as modules: their recipes are `ame FILE RECIPE`. The others are `ame RECIPE`
const MODULES: [&str; 11] = ["agent", "apps", "desktop", "dev", "lab", "pill", "plugin", "security", "setup", "system", "vault"];
/// Verbs the helpers take that no recipe's body spells out, since it passes the person's words on
const VERBS: [&str; 24] = [
    "new", "start", "stop", "remove", "add", "on", "off", "run", "shell", "end", "up", "save", "restore", "drop", "branch",
    "enter", "close", "open", "forget", "fix", "allow", "--yes", "--fetch-key", "--pull",
];

/// Words that only read: a helper given one by its path does no more than say what is there, though the recipe that runs
/// it takes no such words and is refused for them as an unknown command
const READS: [&str; 12] = ["status", "list", "--json", "name", "paused", "rules", "points", "what", "allowed", "refresh", "ports", "x"];

/// A helper a recipe runs where running it by its path is not refused though the recipe's words would be, and why
const EXCEPTIONS: &[(&str, &str)] = &[
    ("amethystora-dx-only", "it prints one line saying which image has the command"),
    ("amethystora-dev-tools", "`run` is allowed by the helper alone: a container with no network over copies of the files"),
    ("amethystora-fetch", "`--path` only prints where a fetched program is"),
];

struct Invocation {
    /// `ame` words that name the recipe
    recipe: Vec<String>,
    helper: String,
    /// The words the body gives the helper before the person's own
    prefix: Vec<String>,
    /// The case arm the line stands in, as words of the recipe's
    arm: Option<String>,
    passes: bool,
    variables: usize,
}

fn header(line: &str) -> Option<&str> {
    if !line.starts_with(|c: char| c.is_ascii_lowercase()) || line.contains(":=") || !line.contains(':') {
        return None;
    }
    let name = line.split([' ', ':']).next()?;
    (!["set", "mod", "import", "alias", "export"].contains(&name)).then_some(name)
}

/// The words of a command after its program, up to where the shell ends it
fn words(rest: &str) -> (Vec<String>, bool, usize) {
    let (mut literal, mut passes, mut variables) = (Vec::new(), false, 0);
    for word in rest.split_whitespace() {
        if word == "\"$@\"" || word.starts_with("\"${@") || word == "${@}" {
            passes = true;
            break;
        }
        let end = word.find([';', ')', '|', '&', '>', '<']);
        let word = match end {
            Some(at) => &word[..at],
            None => word,
        };
        if word.contains('$') {
            variables += 1;
        } else if !word.is_empty() && word != "]]" && word != "--" && word.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
            literal.push(word.to_string());
        } else {
            break;
        }
        if end.is_some() {
            break;
        }
    }
    (literal, passes, variables)
}

fn invocations() -> Vec<Invocation> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(just_files()).expect("the just files") {
        let path = entry.expect("a just file").path();
        let group = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
        let text = std::fs::read_to_string(&path).expect("a just file");
        let mut recipe: Vec<String> = Vec::new();
        let mut variables: BTreeMap<String, String> = BTreeMap::new();
        let mut arm: Option<String> = None;
        for line in text.lines() {
            if let Some(name) = header(line) {
                recipe = if MODULES.contains(&group.as_str()) { vec![group.clone(), name.into()] } else { vec![name.into()] };
                variables.clear();
                arm = None;
                continue;
            }
            let body = line.trim();
            if recipe.is_empty() || !line.starts_with(' ') || body.starts_with('#') || body.starts_with("echo ") {
                continue;
            }
            if body == ";;" || body == "esac" {
                arm = None;
                continue;
            }
            // `VERB)` or `"" | list)` opens an arm, alone or with its command after it
            if let Some((pattern, _)) = body.split_once(')') {
                if !pattern.contains(['(', '$', '=', '[']) && pattern.split('|').all(|p| !p.trim().contains(' ')) {
                    let first = pattern.split('|').next().unwrap_or_default().trim().trim_matches('"');
                    arm = (first != "*" && !first.starts_with('-') && !first.starts_with('/')).then(|| first.to_string());
                }
            }
            if let Some((name, value)) = body.split_once('=') {
                if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && value.starts_with("/usr/libexec/amethystora-") {
                    variables.insert(name.into(), value.into());
                    continue;
                }
            }
            if body.starts_with("[[ ") && !body.contains("; then") && !body.contains("|| exec") {
                continue;
            }
            let mut command = body.to_string();
            for (name, value) in &variables {
                command = command.replace(&format!("\"${{{name}}}\""), value);
            }
            let mut rest = command.as_str();
            while let Some(at) = rest.find("amethystora-") {
                let before = &rest[..at];
                let after = &rest[at..];
                let end = after.find(|c: char| !(c.is_ascii_lowercase() || c == '-')).unwrap_or(after.len());
                let helper = &after[..end];
                rest = &after[end..];
                // A program that is run: at the start of a command, or by its path; not a unit, a folder or a file
                let run = before.ends_with("/usr/libexec/") || before.ends_with("/usr/bin/") || before.is_empty()
                    || before.ends_with("sudo ") || before.ends_with("exec ") || before.ends_with("$(") || before.ends_with(") ");
                if !run || rest.starts_with(['.', '/']) || rest.starts_with("\" ]]") || rest.trim_start().starts_with("]]") {
                    continue;
                }
                let (prefix, passes, count) = words(rest.trim_start_matches('"'));
                found.push(Invocation { recipe: recipe.clone(), helper: helper.into(), prefix, arm: arm.clone(), passes, variables: count });
            }
        }
    }
    found
}

fn refused(argv: &[String]) -> bool {
    never::refusal(argv).is_some()
}

fn joined(parts: &[&[String]]) -> Vec<String> {
    parts.iter().flat_map(|part| part.iter().cloned()).collect()
}

#[test]
fn a_helper_is_refused_for_what_its_recipe_is_refused_for() {
    let found = invocations();
    let pairs: BTreeSet<(&str, &str)> = found.iter().map(|i| (i.recipe.last().unwrap().as_str(), i.helper.as_str())).collect();
    // The reading of the just files is what this test stands on: it finds the known ones
    for pair in [("wifi", "amethystora-wifi"), ("checks", "amethystora-net-config"), ("network", "amethystora-network"),
        ("vm", "amethystora-dev-vm"), ("try-image", "amethystora-try-image"), ("raid", "amethystora-raid")]
    {
        assert!(pairs.contains(&pair), "{pair:?} not read from the just files: {pairs:?}");
    }

    let mut verbs: BTreeSet<String> = VERBS.iter().map(|v| v.to_string()).collect();
    verbs.extend(found.iter().flat_map(|i| i.prefix.iter().cloned()));
    let x = "x".to_string();
    let mut wrong = BTreeSet::new();
    for call in &found {
        if EXCEPTIONS.iter().any(|(helper, _)| *helper == call.helper) {
            continue;
        }
        let ame: Vec<String> = joined(&[&["ame".to_string()], &call.recipe]);
        let helper = vec![format!("/usr/libexec/{}", call.helper)];
        // What the person may add after the body's own words
        let mut tails: Vec<Vec<String>> = vec![vec![x.clone(); call.variables]];
        if call.passes {
            tails = vec![vec![]];
            for verb in &verbs {
                tails.push(vec![verb.clone()]);
                tails.push(vec![verb.clone(), x.clone()]);
            }
        }
        for tail in &tails {
            let given = joined(&[&call.prefix, tail]);
            // The recipe's words that lead to this line: its case arm's, or else the helper's own words
            let typed = match &call.arm {
                Some(arm) => {
                    let after = if call.prefix.first() == Some(arm) { &call.prefix[1..] } else { &[][..] };
                    let arm: Vec<String> = if arm.is_empty() { vec![] } else { vec![arm.clone()] };
                    joined(&[&arm, after, tail])
                }
                // Passed on, the person's words are the recipe's; else the body's words stand for them
                None if call.passes => tail.clone(),
                None => given.clone(),
            };
            let (recipe, by_path) = (joined(&[&ame, &typed]), joined(&[&helper, &given]));
            let reads = given.first().is_none_or(|word| READS.contains(&word.as_str()));
            if refused(&recipe) && !reads && !refused(&by_path) {
                wrong.insert(format!("{}   is refused, yet   {}   is not", recipe.join(" "), by_path.join(" ")));
            }
        }
    }
    assert!(wrong.is_empty(), "{} helpers pass by path what their recipe may not:\n{}", wrong.len(), wrong.into_iter().collect::<Vec<_>>().join("\n"));
}
