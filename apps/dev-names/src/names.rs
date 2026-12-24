//! The account's names (`~/.config/amethystora/dev/names`, "NAME PORT" a line) and what the Vault's certificate for them covers
//! (`names.cert`, beside it). Only the account writes either; both are read as if anybody had.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

/// What a certificate of the Vault's names at most
pub const MOST_NAMES: usize = 31;
const MOST_BYTES: u64 = 64 * 1024;
pub const SUFFIX: &str = ".localhost";
/// The port the names themselves answer on
pub const HTTPS: u16 = 443;

/// A label of a host name: letters, digits and hyphens, neither end a hyphen
fn label(text: &str) -> bool {
    (1..=63).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !text.starts_with('-')
        && !text.ends_with('-')
}

/// What a person gives as NAME: `shop`, `api.shop` or `shop.localhost`, to the part before `.localhost`
pub fn short(name: &str) -> Option<String> {
    let name = name.to_ascii_lowercase();
    let name = name.strip_suffix(SUFFIX).unwrap_or(&name);
    (name.len() <= 100 && name != "localhost" && name.split('.').all(label))
        .then(|| name.to_string())
}

pub fn full(short: &str) -> String {
    format!("{short}{SUFFIX}")
}

pub fn port(text: &str) -> Option<u16> {
    text.parse::<u16>()
        .ok()
        .filter(|&port| port != 0 && port != HTTPS && text.bytes().all(|b| b.is_ascii_digit()))
}

pub fn folder() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .unwrap_or_else(|| PathBuf::from("/nonexistent"))
        .join("amethystora/dev")
}

/// The file's text, never through a link and never more than `MOST_BYTES`
fn read(path: &Path) -> Option<String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(MOST_BYTES).read_to_string(&mut text).ok()?;
    Some(text)
}

pub fn write_new(path: &Path, text: &str) -> io::Result<()> {
    let folder = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(folder)?;
    fs::set_permissions(folder, fs::Permissions::from_mode(0o700))?;
    let temporary = folder.join(format!(".new-{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&temporary, path)
}

/// Lines that are not a name and a port are left out, and a name twice is its last line
pub fn parse(text: &str) -> Vec<(String, u16)> {
    let mut found: Vec<(String, u16)> = Vec::new();
    for line in text.lines() {
        let mut words = line.split_ascii_whitespace();
        let (Some(name), Some(number), None) = (words.next(), words.next(), words.next()) else {
            continue;
        };
        let (Some(name), Some(number)) = (short(name), port(number)) else {
            continue;
        };
        found.retain(|(held, _)| held != &name);
        if found.len() < MOST_NAMES {
            found.push((name, number));
        }
    }
    found
}

pub fn load(folder: &Path) -> Vec<(String, u16)> {
    read(&folder.join("names"))
        .map(|text| parse(&text))
        .unwrap_or_default()
}

pub fn save(folder: &Path, names: &[(String, u16)]) -> io::Result<()> {
    let text: String = names
        .iter()
        .map(|(name, port)| format!("{name} {port}\n"))
        .collect();
    write_new(&folder.join("names"), &text)
}

/// The certificate the Vault holds for these names
#[derive(Debug, Clone, PartialEq)]
pub struct Cert {
    pub id: String,
    pub hosts: Vec<String>,
    pub not_after: i64,
}

impl Cert {
    pub fn covers(&self, names: &[(String, u16)], now: i64) -> bool {
        // Two weeks before it ends a new one is made
        self.not_after - 14 * 86400 > now
            && names
                .iter()
                .all(|(name, _)| self.hosts.contains(&full(name)))
    }
}

pub fn load_cert(folder: &Path) -> Option<Cert> {
    let value: Value = serde_json::from_str(&read(&folder.join("names.cert"))?).ok()?;
    let id = value["id"].as_str().filter(|id| {
        (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
    })?;
    let hosts = value["hosts"]
        .as_array()?
        .iter()
        .take(MOST_NAMES)
        .filter_map(|host| host.as_str().map(str::to_string))
        .collect();
    Some(Cert {
        id: id.to_string(),
        hosts,
        not_after: value["not_after"].as_i64()?,
    })
}

pub fn save_cert(folder: &Path, cert: &Cert) -> io::Result<()> {
    write_new(
        &folder.join("names.cert"),
        &json!({"id": cert.id, "hosts": cert.hosts, "not_after": cert.not_after}).to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_labels_under_localhost() {
        assert_eq!(short("Shop"), Some("shop".into()));
        assert_eq!(short("api.shop.localhost"), Some("api.shop".into()));
        for bad in [
            "",
            "localhost",
            "a b",
            "-a",
            "a-",
            "a..b",
            "a/b",
            "a;rm",
            "é",
            &"a".repeat(101),
            "a.localhost.evil.com/",
        ] {
            assert_eq!(short(bad), None, "{bad}");
        }
    }

    #[test]
    fn ports_are_numbers_and_not_the_names_own() {
        assert_eq!(port("5174"), Some(5174));
        for bad in ["0", "443", "65536", "+80", "-1", "80 ", "eighty"] {
            assert_eq!(port(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_damaged_registry_gives_what_it_can() {
        let names =
            parse("shop 5174\nbad\x07 1\nshop 3000\n\nx y z\nblog 443\nblog 8080\n\u{0}\u{0}");
        assert_eq!(
            names,
            [("shop".to_string(), 3000), ("blog".to_string(), 8080)]
        );
        let many: String = (0..100).map(|i| format!("n{i} {}\n", 1000 + i)).collect();
        assert_eq!(parse(&many).len(), MOST_NAMES);
    }

    #[test]
    fn a_certificate_covers_its_names_until_near_its_end() {
        let cert = Cert {
            id: "ab".into(),
            hosts: vec!["shop.localhost".into()],
            not_after: 100 * 86400,
        };
        let names = [("shop".to_string(), 1)];
        assert!(cert.covers(&names, 0));
        assert!(!cert.covers(&names, 90 * 86400));
        assert!(!cert.covers(&[("blog".to_string(), 1)], 0));
    }
}
