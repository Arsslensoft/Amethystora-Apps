//! What is in the room's folder, and an encrypted copy of a file of it.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::SystemTime;

use amethystora_safe_room_service::wire::MAX_FILE;

/// 7-Zip, which the image may lack: nothing offers to save a file then
pub const PROGRAM: &str = "/usr/bin/7z";

/// As many as the panel lists
const MOST: usize = 50;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub name: String,
    pub size: u64,
    pub modified: SystemTime,
}

impl Held {
    /// Still being saved, or a download that was cancelled: it holds what had come by then all the same
    pub fn partial(&self) -> bool {
        self.name.ends_with(".part")
    }
}

/// The plain files here, by name, and how many more there are
pub fn held(folder: &Path) -> (Vec<Held>, usize) {
    let mut held: Vec<Held> = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let about = entry.metadata().ok().filter(fs::Metadata::is_file)?;
            Some(Held { name: entry.file_name().into_string().ok()?, size: about.len(), modified: about.modified().ok()? })
        })
        .collect();
    held.sort_by(|a, b| a.name.cmp(&b.name));
    let more = held.len().saturating_sub(MOST);
    held.truncate(MOST);
    (held, more)
}

/// The tables in a ZIP, put beside it. The names in it are not followed: each lands in this folder, and none replaces a file there.
pub fn unpacked(folder: &Path, name: &str) -> bool {
    Command::new(PROGRAM)
        .args(["e", "-y", "-aou", "-tzip", "-bso0", "-bse0", "-bsp0", "-o."])
        .args(["-i!*.csv", "--"])
        .arg(format!("./{name}"))
        .current_dir(folder)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// The file in a `.7z` whose names are encrypted too, with this password. The password goes to 7-Zip on its standard input and the
/// file's name in a list, since a command line is anyone's to read.
pub fn encrypted(folder: &Path, name: &str, password: &str) -> Option<Vec<u8>> {
    // The list has a name a line
    if name.chars().any(char::is_control) {
        return None;
    }
    let (out, list) = (folder.parent()?.join("encrypted.7z"), folder.parent()?.join("list"));
    let _ = fs::remove_file(&out);
    fs::write(&list, format!("\"./{name}\"\n")).ok()?;
    let bytes = (|| {
        let mut child = Command::new(PROGRAM)
            // -spd: a name with a star in it is that name
            .args(["a", "-t7z", "-mhe=on", "-mx=1", "-spd", "-p", "-bso0", "-bse0", "-bsp0", "-scsUTF-8"])
            .arg(&out)
            .arg(format!("-i@{}", list.display()))
            .current_dir(folder)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let written = child.stdin.take().is_some_and(|mut stdin| stdin.write_all(password.as_bytes()).and_then(|()| stdin.write_all(b"\n")).is_ok());
        (child.wait().ok()?.success() && written).then_some(())?;
        (fs::metadata(&out).ok()?.len() <= MAX_FILE).then_some(())?;
        fs::read(&out).ok()
    })();
    let _ = fs::remove_file(&out);
    let _ = fs::remove_file(&list);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> std::path::PathBuf {
        let folder = std::env::temp_dir().join(format!("safe-room-{name}-{}", std::process::id())).join("Files");
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn a_cancelled_download_is_listed_and_a_link_is_not() {
        let folder = folder("list");
        fs::write(folder.join("b.csv"), "x").unwrap();
        fs::write(folder.join("a.csv.part"), "xy").unwrap();
        std::os::unix::fs::symlink("/etc/hostname", folder.join("link.csv")).unwrap();
        fs::create_dir(folder.join("folder")).unwrap();
        let (held, more) = held(&folder);
        assert_eq!(more, 0);
        assert_eq!(held.iter().map(|one| (one.name.as_str(), one.size, one.partial())).collect::<Vec<_>>(), [("a.csv.part", 2, true), ("b.csv", 1, false)]);
        fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_encrypted_copy_opens_with_its_password_alone_and_hides_the_name() {
        if !Path::new("/usr/bin/7z").exists() {
            return;
        }
        let folder = folder("7z");
        // Names that 7-Zip would take for a switch, a list of files and a pattern
        for name in ["export.csv", "-x!export.csv", "@export.csv", "ex*.csv", " export é\".csv "] {
            fs::write(folder.join(name), format!("secret of {name}")).unwrap();
            let bytes = encrypted(&folder, name, "one-two-three").unwrap();
            assert_eq!(bytes[..6], amethystora_safe_room_service::wire::SEVEN_ZIP);
            assert!(!bytes.windows(6).any(|part| part == b"export" || part == b"secret"));
            let archive = folder.parent().unwrap().join("check.7z");
            fs::write(&archive, &bytes).unwrap();
            let open = |password: &str| Command::new(PROGRAM).args(["x", "-so", password]).arg(&archive).stdin(Stdio::null()).output().unwrap();
            assert_eq!(open("-pone-two-three").stdout, format!("secret of {name}").as_bytes());
            assert!(!open("-pwrong").status.success());
        }
        assert!(encrypted(&folder, "missing", "x").is_none());
        assert!(!folder.parent().unwrap().join("encrypted.7z").exists());
        fs::remove_dir_all(folder.parent().unwrap()).unwrap();
    }
}
