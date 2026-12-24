//! The launchers the system installed, which name an app. The account's own (~/.local/share/applications, a user's
//! Flatpak exports) are never read: a program could write any name there.

use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

/// Largest launcher read
const MOST: u64 = 64 << 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    /// The base name of the program Exec= starts
    pub exec: String,
    pub terminal_app: bool,
}

pub struct Desktops(pub Vec<PathBuf>);

impl Desktops {
    pub fn system() -> Desktops {
        Desktops(["/usr/local/share/applications", "/var/lib/flatpak/exports/share/applications", "/usr/share/applications"].map(PathBuf::from).to_vec())
    }

    pub fn lookup(&self, id: &str) -> Option<Entry> {
        if !is_id(id) {
            return None;
        }
        self.0.iter().find_map(|folder| {
            let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(folder.join(format!("{id}.desktop"))).ok()?;
            if !file.metadata().ok()?.is_file() {
                return None;
            }
            let mut words = Vec::new();
            file.take(MOST).read_to_end(&mut words).ok()?;
            parse(&String::from_utf8_lossy(&words))
        })
    }
}

/// An app's id: what a file name and a unit name can hold without leaving their folder
pub fn is_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 200 && !id.starts_with('.') && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub fn parse(words: &str) -> Option<Entry> {
    let mut group = false;
    let (mut name, mut exec, mut terminal_app) = (None, String::new(), false);
    for line in words.lines() {
        if line.starts_with('[') {
            group = line.trim_end() == "[Desktop Entry]";
            continue;
        }
        if !group {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        match key.trim_end() {
            "Name" => name = Some(crate::clean::text(value, 60)),
            "Exec" => exec = program_of(value),
            "Categories" => terminal_app = value.split(';').any(|c| c.trim() == "TerminalEmulator"),
            _ => {}
        }
    }
    name.filter(|n| !n.is_empty()).map(|name| Entry { name, exec, terminal_app })
}

/// The program an Exec= line starts, past `env` and its variables
fn program_of(exec: &str) -> String {
    let word = exec.split_whitespace().map(|w| w.trim_matches('"')).find(|w| {
        let base = w.rsplit('/').next().unwrap_or(w);
        base != "env" && !w.contains('=') && !w.starts_with('-')
    });
    word.and_then(|w| w.rsplit('/').next()).unwrap_or_default().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_name_and_the_program() {
        let entry = parse("[Desktop Entry]\nName=Web\u{202e} Thing\nName[fr]=Autre\nExec=env A=1 /usr/bin/thing %U\n[Desktop Action x]\nName=No\nExec=other\n").unwrap();
        assert_eq!(entry, Entry { name: "Web Thing".into(), exec: "thing".into(), terminal_app: false });
        assert!(parse("[Desktop Entry]\nName=T\nExec=ptyxis\nCategories=GNOME;System;TerminalEmulator;\n").unwrap().terminal_app);
        assert_eq!(parse("Name=no group\n"), None);
    }

    #[test]
    fn an_id_never_leaves_its_folder() {
        for bad in ["", "..", ".x", "a/b", "a\0b", "a b"] {
            assert!(!is_id(bad), "{bad:?}");
        }
        assert!(is_id("org.gnome.Weather"));
    }
}
