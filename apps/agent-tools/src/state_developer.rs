//! `state developer`: what of `ame dev` is set up and running, a projection of each helper's own --json answer. Never
//! a secret, a variable's value, a command line, an address of a person's: names, states and sizes.

use std::thread;
use std::time::Duration;

use serde_json::Value;

use crate::history::ago;
use crate::run;
use crate::text;

const QUICK: Duration = Duration::from_secs(4);
/// A helper only the developer image has
const DEVELOPER: &str = "/usr/libexec/amethystora-dev-vm";
/// The most of one list that is named
const MOST: usize = 12;

/// What the helpers answered; Null is one that could not
#[derive(Default)]
pub struct Read {
    pub crash: Value,
    pub services: Value,
    pub machines: Value,
    pub fetched: Value,
    pub names: Value,
    pub secrets: Value,
    pub install_guard: Value,
    pub identity: Value,
    pub projects: Value,
}

fn parsed(argv: &[&str]) -> Value {
    serde_json::from_str(&run::run(argv, QUICK).stdout).unwrap_or(Value::Null)
}

fn gather() -> Read {
    thread::scope(|scope| {
        let ask = |argv: &'static [&'static str]| scope.spawn(move || parsed(argv));
        let crash = ask(&["/usr/libexec/amethystora-dev-crash", "last", "--json"]);
        let services = ask(&["/usr/libexec/amethystora-dev-services", "list", "--json"]);
        let machines = ask(&["/usr/libexec/amethystora-dev-vm", "list", "--json"]);
        let fetched = ask(&["/usr/libexec/amethystora-fetch", "list", "--json"]);
        let names = ask(&["/usr/libexec/amethystora-dev-names", "list", "--json"]);
        let secrets = ask(&["/usr/libexec/amethystora-dev-secrets", "status", "--json"]);
        let install_guard = ask(&["/usr/libexec/amethystora-dev-install-guard", "status", "--json"]);
        let identity = ask(&["/usr/libexec/amethystora-dev-identity", "--json"]);
        let projects = ask(&["/usr/libexec/amethystora-dev-projects", "list", "--json"]);
        Read {
            crash: crash.join().unwrap_or_default(),
            services: services.join().unwrap_or_default(),
            machines: machines.join().unwrap_or_default(),
            fetched: fetched.join().unwrap_or_default(),
            names: names.join().unwrap_or_default(),
            secrets: secrets.join().unwrap_or_default(),
            install_guard: install_guard.join().unwrap_or_default(),
            identity: identity.join().unwrap_or_default(),
            projects: projects.join().unwrap_or_default(),
        }
    })
}

pub fn topic() -> String {
    if !std::path::Path::new(DEVELOPER).exists() {
        return "Base image: `ame dev service`, `ports` and `gpu` work here; the rest of `ame dev` and `ame lab` need the developer image (`ame system devmode on`).".into();
    }
    render(&gather())
}

fn word(value: &Value) -> String {
    text::field(value.as_str().unwrap_or("?"), 60)
}

/// A list's entries in words, at most MOST of them; "could not be read" for no answer
fn listed(value: &Value, one: impl Fn(&Value) -> Option<String>) -> String {
    let Some(list) = value.as_array() else {
        return "could not be read".into();
    };
    let mut found: Vec<String> = list.iter().filter_map(one).collect();
    if found.is_empty() {
        return "none".into();
    }
    let more = found.len().saturating_sub(MOST);
    found.truncate(MOST);
    if more > 0 {
        found.push(format!("{more} more"));
    }
    found.join(", ")
}

fn switch(value: &Value) -> &'static str {
    match value["on"].as_bool() {
        Some(true) => "on",
        Some(false) => "off",
        None => "unknown",
    }
}

pub fn render(read: &Read) -> String {
    let mut out = vec!["Developer image.".to_string()];
    let crashes = &read.crash["crashes"];
    if let Some(crash) = crashes.as_array().and_then(|list| list.first()) {
        out.push(format!(
            "Problem: {} crashed ({}) in project {}, {} ago (ame dev crash trace {})",
            word(&crash["program"]),
            word(&crash["signal"]),
            word(&crash["project"]),
            ago(crash["when"].as_u64().unwrap_or(0)),
            crash["pid"].as_u64().unwrap_or(0)
        ));
    }
    out.push(format!("Crash card: {}", match read.crash["card"].as_bool() {
        Some(true) => "on",
        Some(false) => "off (ame dev crash on)",
        None => "unknown",
    }));
    out.push(format!(
        "Services: {}",
        listed(&read.services, |s| {
            let ports: Vec<String> = s["ports"].as_array().into_iter().flatten().filter_map(|p| p["port"].as_u64()).map(|p| p.to_string()).collect();
            Some(format!("{} ({}{}{})", word(&s["name"]), word(&s["state"]), if ports.is_empty() { "" } else { ", port " }, ports.join(" ")))
        })
    ));
    out.push(format!(
        "Virtual machines: {}",
        listed(&read.machines, |m| Some(format!("{} ({})", word(&m["name"]), if m["running"] == true { "running" } else { "off" })))
    ));
    out.push(format!(
        "Fetched programs: {}",
        listed(&read.fetched, |f| {
            (f["state"] != "not here").then(|| {
                let size = f["size"].as_u64().map(|b| format!(", {} MB", b / 1_000_000)).unwrap_or_default();
                format!("{} ({}{size})", word(&f["name"]), word(&f["state"]))
            })
        })
    ));
    out.push(format!(
        "Local names (https://NAME.localhost) and their proxy: {}; names: {}",
        switch(&read.names),
        listed(&read.names["names"], |n| Some(format!("{} to port {}", word(&n["name"]), n["port"].as_u64().unwrap_or(0))))
    ));
    out.push(format!(
        "Secret check before each commit: {}; hold on package installs: {}",
        switch(&read.secrets),
        switch(&read.install_guard)
    ));
    out.push(match &read.identity {
        Value::Null => "Git identity in this folder: could not be read".into(),
        identity => format!(
            "Git identity in this folder: {}; {} identities made (ame dev identity)",
            identity["here"].as_str().map(|name| text::field(name, 60)).unwrap_or_else(|| "your own default".into()),
            identity["identities"].as_u64().unwrap_or(0)
        ),
    });
    out.push(match read.projects["narrowed"].as_array() {
        Some(folders) if folders.is_empty() => "Projects: every folder under the home with a .git".into(),
        Some(folders) => format!("Projects: only {} folder(s) added with ame dev projects add", folders.len()),
        None => "Projects: could not be read".into(),
    });
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn names_states_and_sizes_and_nothing_secret() {
        let read = Read {
            crash: json!({"card": true, "crashes": [{"pid": 42, "program": "app", "signal": "SIGSEGV", "project": "shop", "when": 0}]}),
            services: json!([{"name": "postgres", "state": "active", "ports": [{"address": "127.0.0.1", "port": 5432}],
                "connect": "PGPASSWORD=hunter2 psql", "env": "/var/home/a/x.env"}]),
            machines: json!([{"name": "fedora", "running": false}]),
            fetched: json!([{"name": "tools", "state": "ready", "size": 143_000_000}, {"name": "bib", "state": "not here", "size": 1}]),
            names: json!({"on": false, "names": [{"name": "shop", "port": 5174}]}),
            secrets: json!({"on": true}),
            install_guard: json!({"on": false}),
            identity: json!({"here": null, "identities": 1}),
            projects: json!({"narrowed": []}),
        };
        let said = render(&read);
        for words in ["Problem: app crashed (SIGSEGV)", "trace 42", "postgres (active, port 5432)", "fedora (off)", "tools (ready, 143 MB)",
            "shop to port 5174", "commit: on", "installs: off", "your own default"]
        {
            assert!(said.contains(words), "{words}: {said}");
        }
        for left_out in ["hunter2", "x.env", "bib"] {
            assert!(!said.contains(left_out), "{left_out}: {said}");
        }
    }

    #[test]
    fn a_helper_that_answers_nothing_is_said() {
        assert!(render(&Read::default()).contains("Services: could not be read"));
    }
}
