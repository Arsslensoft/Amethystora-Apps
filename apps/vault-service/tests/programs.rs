//! Audit 2026-12-26, P-1: the programs the Vault, Notes, the phone link and the plugin host start are named by their place in /usr, never
//! looked for on the PATH, where a folder of the account's own comes first: such a tool is given a security key's PIN, an
//! authenticator's secret or recovery codes, or says what a person answered.

use std::path::{Path, PathBuf};

/// Started by name on purpose: the git that called a helper, and a tool that is only ever on the person's own PATH. Neither is given a secret.
const BY_NAME: [&str; 2] = ["git", "kubectl"];
/// What starts a program, up to its name
const STARTS: [&str; 7] = ["Command::new(", "process::run(", "process::run_with(", "process::launch(", " fido(", "run_fido(", " tool("];

fn sources(folder: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

/// The names in a source text that a program is started by without saying where it is
fn bare(text: &str) -> Vec<String> {
    // The tests at a file's end may start what they like
    let text = text.split("#[cfg(test)]\nmod tests").next().unwrap();
    let mut found = Vec::new();
    for start in STARTS {
        for (at, _) in text.match_indices(start) {
            let Some(name) = text[at + start.len()..].trim_start().strip_prefix('"').and_then(|rest| rest.split('"').next()) else { continue };
            if !name.starts_with('/') && !BY_NAME.contains(&name) {
                found.push(name.to_string());
            }
        }
    }
    // Handed to `timeout` or a scope as a word of its own
    for name in ["zenity", "bwrap", "systemd-run", "fido2-token", "fido2-assert", "fido2-cred"] {
        let quoted = format!("\"{name}\"");
        // Notes puts /usr/bin before the name itself (`program_path`)
        if text.contains(&quoted) && !text.contains("format!(\"/usr/bin/{tool}\")") {
            found.push(name.to_string());
        }
    }
    found
}

#[test]
fn no_program_is_started_by_a_bare_name() {
    assert_eq!(bare("Command::new(\"qrencode\")"), ["qrencode"]);
    assert_eq!(bare("Command::new(\n    \"/usr/bin/qrencode\")"), Vec::<String>::new());
    let apps = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for name in ["vault", "vault-service", "vault-core", "vault-client", "vault-pkcs11", "notes", "connect", "phone", "phone-setup", "qr", "plugin-host"] {
        let mut files = Vec::new();
        sources(&apps.join(name).join("src"), &mut files);
        assert!(!files.is_empty(), "{name}");
        for file in files {
            assert_eq!(bare(&std::fs::read_to_string(&file).unwrap()), Vec::<String>::new(), "{}", file.display());
        }
    }
}
