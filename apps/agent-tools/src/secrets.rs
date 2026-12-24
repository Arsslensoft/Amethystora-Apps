//! Secrets of the Vault's given to a sandbox (`ame agent sandbox allow FOLDER secret=[VARIABLE=]NAME`): a token for one project,
//! which its agent has while it runs and nowhere else.
//!
//! - **The folder's rule keeps the secret's name, never its value.** Each start takes it from the Vault, which asks the person as
//!   it does for `ame vault run`, and a closed vault or a no starts nothing
//! - **The Vault's own command takes it**, so its rules hold here with no second copy of them: a variable that decides how
//!   programs start is refused, and what cannot be had is said in the Vault's words
//! - **It is never written to disk, in a command line or in what `show` prints.** Under bubblewrap it is a variable. podman writes
//!   a container's variables into its own files, so there it is a file in the account's memory folder that the container's
//!   first command reads (container.rs, with_secrets)
//!
//! What this cannot do is said before it is asked (cost): an agent that has a secret can use it, show it to its model and send it.

use std::process::{Command, Stdio};

use crate::sandbox::Permission;

const VAULT: &str = "/usr/libexec/amethystora-vault-cli";

fn plain_variable(text: &str) -> bool {
    !text.is_empty() && text.len() <= 64 && !text.as_bytes()[0].is_ascii_digit() && text.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// What a variable is called when nobody says, as `ame vault run` calls it: `github token` is `GITHUB_TOKEN`
fn variable_for(name: &str) -> String {
    let text: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    if plain_variable(&text) { text } else { format!("_{text}") }
}

/// `[VARIABLE=]NAME`, as `ame vault run` takes it: the variable and the item's name
pub fn parse(text: &str) -> Result<(String, String), String> {
    let (variable, item) = match text.split_once('=') {
        Some((variable, item)) => (variable.to_string(), item),
        None => (variable_for(text), text),
    };
    if !plain_variable(&variable) {
        return Err(format!("{variable} is not a variable's name: capital letters, digits and _, as in secret=GITHUB_TOKEN=NAME"));
    }
    // What a sandbox says of itself is never a secret's to replace. The Vault refuses the ones that decide how programs start
    if variable.starts_with("AMETHYSTORA_") {
        return Err(format!("{variable} is one of the sandbox's own variables: name another, as in secret=GITHUB_TOKEN=NAME"));
    }
    if item.trim().is_empty() || item.len() > 200 || item.chars().any(char::is_control) {
        return Err("a secret is named as it is in the Vault: secret=NAME, or secret=VARIABLE=NAME".into());
    }
    Ok((variable, item.to_string()))
}

/// What giving one gives away, said before it is asked
pub fn cost(variable: &str, item: &str) -> String {
    format!(
        "Each time an agent starts there, the Vault asks you, then gives it {item} as the variable {variable}. The agent and everything it runs can read it and use it, \
         its model's maker may see it, and it can be sent wherever the sandbox's network reaches. Give a token made for this project, with as few rights as it needs and an \
         end date, never your main one. Holding the network to a list narrows where it can go."
    )
}

/// The secrets a launch was allowed, each taken from the Vault now: (variable, value). One that cannot be had stops the launch
pub fn fetch(allow: &[Permission]) -> Result<Vec<(String, String)>, String> {
    let mut found = Vec::new();
    for permission in allow {
        let Permission::Secret { variable, item } = permission else { continue };
        found.push((variable.clone(), fetch_one(variable, item, &permission.word())?));
    }
    Ok(found)
}

/// One item of the Vault's, asked for now. WORD is the permission that asks, as the person would take it away
pub fn fetch_one(variable: &str, item: &str, word: &str) -> Result<String, String> {
    let failed = |why: &str| format!("{variable} could not be had from the Vault{why}, so nothing starts. To start without it: ame agent sandbox disallow FOLDER {}", crate::history::quote(word));
    // Its answer comes through a pipe, and what it says or asks goes to the person
    let said = Command::new(VAULT)
        .arg("run")
        .arg(format!("{variable}={item}"))
        .args(["--", "/usr/bin/printenv", variable])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| failed(&format!(" ({error})")))?;
    if !said.status.success() {
        return Err(failed(""));
    }
    let mut value = String::from_utf8(said.stdout).map_err(|_| failed(" (it is not text)"))?;
    // printenv's own line end, and no more: a key's last line keeps its own
    if value.ends_with('\n') {
        value.pop();
    }
    if value.is_empty() {
        return Err(failed(" (it is empty there)"));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn a_secret_is_named_as_the_vault_names_it_and_its_rule_holds_no_value() {
        assert_eq!(parse("github token").unwrap(), ("GITHUB_TOKEN".into(), "github token".into()));
        assert_eq!(parse("GH_TOKEN=github token").unwrap(), ("GH_TOKEN".into(), "github token".into()));
        // An item whose own name has a = in it is named with its variable
        assert_eq!(parse("KEY=a=b").unwrap(), ("KEY".into(), "a=b".into()));
        assert_eq!(parse("2fa").unwrap().0, "_2FA");
        for bad in ["", "=x", "KEY=", "key=x", "a b=x", "AMETHYSTORA_AGENT_SANDBOX=x", "amethystora agent", "KEY=a\nb"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let permission = Permission::parse("secret=github token", Path::new("/home/a")).unwrap();
        assert_eq!(permission.word(), "secret=GITHUB_TOKEN=github token");
        assert_eq!(Permission::stored(&permission.word(), Path::new("/home/a"), "/home/a/code").unwrap(), permission);
        assert!(permission.cost().contains("the Vault asks you") && permission.cost().contains("end date"));
    }

    #[test]
    fn nothing_is_asked_of_the_vault_where_no_secret_is_allowed() {
        assert!(fetch(&[Permission::Gpu, Permission::Port(5173)]).unwrap().is_empty());
    }
}
