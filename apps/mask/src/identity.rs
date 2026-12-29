//! The computer a profile's apps see: made once, kept with the profile, and never guessed again when its file is damaged.

use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The longest name of a profile
const NAME: usize = 64;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub machine_id: String,
    pub mac: String,
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// A version 4 UUID, as the kernel makes its boot_id
pub fn uuid() -> io::Result<String> {
    let mut b: [u8; 16] = random()?;
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let hex = hex(&b);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Identity {
    pub fn new() -> io::Result<Self> {
        let mut mac: [u8; 6] = random()?;
        // Locally administered, and one computer's rather than a group's
        mac[0] = mac[0] & 0xfc | 0x02;
        Ok(Self {
            // A machine-id is a version 4 UUID without its dashes (machine-id(5))
            machine_id: uuid()?.replace('-', ""),
            mac: mac.map(|byte| format!("{byte:02x}")).join(":"),
        })
    }

    fn good(&self) -> bool {
        let id = self.machine_id.len() == 32
            && self
                .machine_id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let parts: Vec<_> = self.mac.split(':').collect();
        let bytes: Vec<u8> = parts
            .iter()
            .filter(|part| part.len() == 2)
            .filter_map(|part| u8::from_str_radix(part, 16).ok())
            .collect();
        id && parts.len() == 6 && bytes.len() == 6 && bytes[0] & 0x03 == 0x02
    }

    /// The profile's, made the first time. A file that does not read is an error and is left as it is: another identity in its
    /// place would show a site or an app that this is a new computer, and lose the one the person had
    pub fn of(folder: &Path) -> Result<Self, String> {
        let file = folder.join("identity.json");
        match fs::read_to_string(&file) {
            Ok(text) => serde_json::from_str::<Self>(&text)
                .ok()
                .filter(Self::good)
                .ok_or_else(|| {
                    format!("{} is damaged, and is left as it is: move it away for a new identity, or put it back", file.display())
                }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let made = Self::new().map_err(|error| format!("no identity could be made: {error}"))?;
                made.write(folder, &file)
                    .map_err(|error| format!("{} could not be written: {error}", file.display()))?;
                Ok(made)
            }
            Err(error) => Err(format!("{} could not be read: {error}", file.display())),
        }
    }

    fn write(&self, folder: &Path, file: &Path) -> io::Result<()> {
        private(folder)?;
        // Whole or not at all: a power cut in the middle must not leave a damaged one
        let new = folder.join(format!(".identity.{}", std::process::id()));
        let mut to = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)?;
        to.write_all(serde_json::to_string(self)?.as_bytes())?;
        to.sync_all()?;
        // Two first launches at once: the first one's identity stays
        let linked = fs::hard_link(&new, file);
        fs::remove_file(&new)?;
        linked
    }
}

/// A folder only its owner enters, whatever it was before
pub fn private(folder: &Path) -> io::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)?;
    fs::set_permissions(folder, Permissions::from_mode(0o700))
}

/// Where a profile is kept, for a name that is one: it becomes a folder's, and part of an app's id on the bus
pub fn folder(state: &Path, profile: &str) -> Result<PathBuf, String> {
    let good = !profile.is_empty()
        && profile.len() <= NAME
        && profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if !good {
        return Err(format!(
            "a profile's name is 1 to {NAME} letters, digits, - and _"
        ));
    }
    Ok(state.join("amethystora/mask").join(profile))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("mask-{name}-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn an_identity_is_a_plausible_computers() {
        for _ in 0..200 {
            let one = Identity::new().unwrap();
            assert!(one.good(), "{one:?}");
            assert_eq!(&one.machine_id[12..13], "4");
        }
        assert_ne!(Identity::new().unwrap(), Identity::new().unwrap());
        assert_eq!(uuid().unwrap().len(), 36);
    }

    #[test]
    fn it_is_kept_for_its_owner_alone() {
        let folder = scratch("kept").join("p");
        let first = Identity::of(&folder).unwrap();
        assert_eq!(Identity::of(&folder).unwrap(), first);
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&folder), 0o700);
        assert_eq!(mode(&folder.join("identity.json")), 0o600);
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
    }

    #[test]
    fn a_damaged_one_stops_the_launch_and_stays() {
        let folder = scratch("damaged");
        let file = folder.join("identity.json");
        for text in [
            "",
            "{",
            r#"{"machine_id":"x","mac":"02:00:00:00:00:00"}"#,
            // Of another computer's maker, and a group's
            r#"{"machine_id":"0123456789abcdef0123456789abcdef","mac":"00:11:22:33:44:55"}"#,
            r#"{"machine_id":"0123456789abcdef0123456789abcdef","mac":"03:11:22:33:44:55"}"#,
        ] {
            fs::write(&file, text).unwrap();
            assert!(
                Identity::of(&folder).unwrap_err().contains("damaged"),
                "{text}"
            );
            assert_eq!(fs::read_to_string(&file).unwrap(), text);
        }
    }

    #[test]
    fn a_profiles_name_is_never_a_path() {
        let state = Path::new("/s");
        let long = "a".repeat(65);
        for name in ["", ".", "..", "../x", "a/b", ".x", "a b", "a\n", "é", &long] {
            assert!(folder(state, name).is_err(), "{name:?}");
        }
        assert_eq!(
            folder(state, "Work-2_b").unwrap(),
            Path::new("/s/amethystora/mask/Work-2_b")
        );
    }
}
