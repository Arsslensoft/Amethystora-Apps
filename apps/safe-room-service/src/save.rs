//! The one way a file leaves the room: an encrypted archive, written into the person's Downloads by a process of the person's own
//! account. Root never opens a path in a folder the person owns, so a link planted there leads nowhere the person could not already go.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use crate::keyboards::Account;
use crate::wire::{MAX_FILE, SEVEN_ZIP};

/// How long the person's side has. Their own programs can stop that process, so root waits for it no longer than this.
const PATIENCE: Duration = Duration::from_secs(60);
/// A `user-dirs.dirs` is a few lines
const SETTINGS: u64 = 64 * 1024;

/// As root: hands the bytes to `write` below, running as the person, and gives the name it wrote
pub fn as_person(account: &Account, bytes: Vec<u8>) -> Option<String> {
    if !bytes.starts_with(&SEVEN_ZIP) || bytes.len() as u64 > MAX_FILE {
        return None;
    }
    let mut child = Command::new(std::env::current_exe().ok()?)
        .arg("write")
        .env_clear()
        .env("HOME", &account.home)
        .env("PATH", "/usr/bin")
        .current_dir("/")
        // The standard library also empties the list of groups when root gives a uid
        .uid(account.uid)
        .gid(*account.groups.first()?)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (stdin, stdout) = (child.stdin.take(), child.stdout.take());
    let (tell, told) = mpsc::channel();
    std::thread::spawn(move || {
        let sent = stdin.is_some_and(|mut stdin| stdin.write_all(&bytes).is_ok());
        let mut said = String::new();
        let heard = stdout.is_some_and(|stdout| stdout.take(4096).read_to_string(&mut said).is_ok());
        let _ = tell.send((sent && heard).then_some(said));
    });
    let said = told.recv_timeout(PATIENCE).ok().flatten();
    if said.is_none() {
        let _ = child.kill();
    }
    finished(child).then_some(())?;
    let said = said?;
    let name = said.trim_end_matches('\n');
    (!name.is_empty() && !name.chars().any(char::is_control)).then(|| name.to_string())
}

/// Whether it ended well. It has said all it had to say, or has been killed, so it is given a moment and no more.
fn finished(mut child: Child) -> bool {
    for _ in 0..50 {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => return false,
        }
    }
    let _ = child.kill();
    // One that waits for a disk of the person's own making may never die, and nothing here waits for it
    let _ = std::thread::Builder::new().spawn(move || child.wait());
    false
}

/// What the person's settings say, if they are a file: a link there may lead to a device that never ends
fn settings(path: &Path) -> Option<String> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path).ok()?;
    file.metadata().ok()?.is_file().then_some(())?;
    let mut text = String::new();
    file.take(SETTINGS).read_to_string(&mut text).ok()?;
    Some(text)
}

/// The Downloads folder a `user-dirs.dirs` names, which is a shell assignment with nothing but `$HOME` to expand
fn downloads_in(settings: &str, home: &Path) -> Option<PathBuf> {
    let value = settings.lines().find_map(|line| line.trim().strip_prefix("XDG_DOWNLOAD_DIR=\"")?.strip_suffix('"'))?.replace("\\\"", "\"");
    match value.strip_prefix("$HOME") {
        Some(rest) => Some(home.join(rest.trim_start_matches('/'))),
        None => Some(PathBuf::from(value)).filter(|path| path.is_absolute()),
    }
}

/// A file of this name that was not there before, only the person's to read
fn new_file(folder: &Path, stem: &str) -> io::Result<(File, PathBuf)> {
    for again in 0..100 {
        let path = folder.join(if again == 0 { format!("{stem}.7z") } else { format!("{stem} ({again}).7z") });
        // O_EXCL follows no link in the last part of the name
        match OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&path) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            other => return other.map(|file| (file, path)),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

fn stamp() -> String {
    // SAFETY: time with no address, and localtime_r into a value of its own
    let now = unsafe {
        let seconds = libc::time(std::ptr::null_mut());
        let mut now: libc::tm = std::mem::zeroed();
        libc::localtime_r(&raw const seconds, &raw mut now);
        now
    };
    format!("{:04}-{:02}-{:02} {:02}.{:02}", now.tm_year + 1900, now.tm_mon + 1, now.tm_mday, now.tm_hour, now.tm_min)
}

/// As the person: the archive on standard input into Downloads, and its name on standard output
pub fn write() -> io::Result<()> {
    // SAFETY: getuid cannot fail
    if unsafe { libc::getuid() } == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let home = PathBuf::from(std::env::var_os("HOME").ok_or(io::ErrorKind::NotFound)?);
    let folder = settings(&home.join(".config/user-dirs.dirs")).and_then(|settings| downloads_in(&settings, &home)).filter(|folder| folder.is_dir()).unwrap_or_else(|| home.join("Downloads"));
    fs::create_dir_all(&folder)?;
    let (mut file, path) = new_file(&folder, &format!("Safe room {}", stamp()))?;
    let written = io::copy(&mut io::stdin().lock().take(MAX_FILE), &mut file).and_then(|_| file.sync_all());
    if let Err(error) = written {
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    println!("{}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_downloads_folder_is_the_persons() {
        let home = Path::new("/home/a");
        assert_eq!(downloads_in("# x\nXDG_DOWNLOAD_DIR=\"$HOME/Téléchargements\"\n", home), Some("/home/a/Téléchargements".into()));
        assert_eq!(downloads_in("XDG_DOWNLOAD_DIR=\"/data/in\"", home), Some("/data/in".into()));
        assert_eq!(downloads_in("XDG_DOWNLOAD_DIR=\"$HOME/\"", home), Some("/home/a/".into()));
        for none in ["", "XDG_DOWNLOAD_DIR=\"relative\"", "XDG_DESKTOP_DIR=\"$HOME/x\""] {
            assert_eq!(downloads_in(none, home), None, "{none}");
        }
    }

    #[test]
    fn a_link_in_the_way_is_never_written_through() {
        let folder = std::env::temp_dir().join(format!("safe-room-save-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let outside = folder.join("outside");
        fs::write(&outside, "before").unwrap();
        std::os::unix::fs::symlink(&outside, folder.join("a.7z")).unwrap();
        std::os::unix::fs::symlink(folder.join("nowhere"), folder.join("a (1).7z")).unwrap();
        let (mut file, path) = new_file(&folder, "a").unwrap();
        file.write_all(b"x").unwrap();
        assert_eq!(path, folder.join("a (2).7z"));
        assert_eq!(fs::read_to_string(&outside).unwrap(), "before");
        assert!(!folder.join("nowhere").exists());
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn settings_that_never_end_are_not_read() {
        assert_eq!(settings(Path::new("/dev/zero")), None);
        assert_eq!(settings(Path::new("/not-there")), None);
        assert!(settings(Path::new("/proc/self/status")).is_some());
    }

    #[test]
    fn only_an_archive_leaves() {
        let account = Account { uid: 65534, name: "nobody".into(), home: "/".into(), groups: vec![65534] };
        assert_eq!(as_person(&account, b"name,url,username,password\n".to_vec()), None);
        assert_eq!(as_person(&account, Vec::new()), None);
    }
}
