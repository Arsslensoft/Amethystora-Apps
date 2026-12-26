//! Small things the three commands share. What a repository holds is somebody else's: read bounded and never through a link,
//! shown with its control characters taken out, and nothing it asks for is started before the person said yes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

pub use amethystora_dev_names::text::{clean, tr, trf};

/// The account's name as the system's list of accounts has it
pub fn username() -> Option<String> {
    let mut buffer = vec![0u8; 16 * 1024];
    // SAFETY: an all-zero passwd is one getpwuid_r writes over
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer is to a live value of the size given
    let code = unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            &mut entry,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut found,
        )
    };
    if code != 0 || found.is_null() {
        return None;
    }
    // SAFETY: the entry was found, so its name is a C string in the buffer
    let name = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) };
    name.to_str().ok().map(str::to_string)
}

pub fn say(text: &str) {
    println!("{text}");
    let _ = io::stdout().flush();
}

/// Yes or no, asked of a person at a terminal. Anything else, or nobody to ask, is no.
pub fn confirm(question: &str) -> bool {
    let input = io::stdin();
    if !input.is_terminal() {
        say(question);
        say(&tr("There is nobody to ask here, so the answer is no."));
        return false;
    }
    print!("{question} [y/N] ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    input.lock().take(64).read_line(&mut line).is_ok() && yes(&line)
}

pub fn yes(line: &str) -> bool {
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// A regular file of at most `most` bytes, never through a link at its last name and never waiting on a pipe
pub fn read(path: &Path, most: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    read_bounded(file, most)
}

pub fn read_bounded(file: impl Read, most: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(most + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > most {
        return Err(io::Error::other("too large"));
    }
    Ok(bytes)
}

pub fn read_text(path: &Path, most: u64) -> io::Result<String> {
    String::from_utf8(read(path, most)?).map_err(|_| io::Error::other("not text"))
}

/// Whether `path`, followed through every link, is inside `folder`
pub fn inside(folder: &Path, path: &Path) -> bool {
    match (fs::canonicalize(folder), fs::canonicalize(path)) {
        (Ok(folder), Ok(path)) => path.starts_with(folder),
        _ => false,
    }
}

/// The path with its `.` and `..` taken out as text, no link followed
pub fn plain(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Writes through a temporary file of the same folder, flushed, then renamed: a reader sees the old text or the new one
pub fn write_new(path: &Path, text: &[u8]) -> io::Result<()> {
    let folder = path.parent().ok_or_else(|| io::Error::other("no folder"))?;
    private_folder(folder)?;
    let temporary = folder.join(format!(".new-{}", std::process::id()));
    let _ = fs::remove_file(&temporary);
    let mut file: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(text)?;
    file.sync_all()?;
    fs::rename(temporary, path)
}

pub fn private_folder(folder: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)
}

fn under_home(variable: &str, fallback: &str) -> PathBuf {
    std::env::var_os(variable)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(fallback)
        })
}

/// ~/.config/amethystora/dev
pub fn config() -> PathBuf {
    under_home("XDG_CONFIG_HOME", ".config").join("amethystora/dev")
}

/// ~/.cache/amethystora/dev
pub fn cache() -> PathBuf {
    under_home("XDG_CACHE_HOME", ".cache").join("amethystora/dev")
}

/// The session's runtime folder, in memory
pub fn runtime() -> io::Result<PathBuf> {
    let folder = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    let folder = folder
        .ok_or_else(|| io::Error::other("XDG_RUNTIME_DIR is not set"))?
        .join("amethystora");
    private_folder(&folder)?;
    Ok(folder)
}

/// A command's standard output, when it succeeded
pub fn output(command: &mut Command) -> Option<String> {
    let done = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    done.status
        .success()
        .then(|| String::from_utf8_lossy(&done.stdout).into_owned())
}

/// What the person's `amethystora-fetch` says of a program that is not in the image: fetched with their yes, then its place
pub fn fetch(kind: &str, name: &str) -> Result<String, String> {
    const FETCH: &str = "/usr/libexec/amethystora-fetch";
    let fetcher = std::env::var_os("AMETHYSTORA_DEV_FETCH")
        .map_or_else(|| PathBuf::from(FETCH), PathBuf::from);
    if !fetcher.exists() {
        return Err(tr(
            "This image has no way to fetch programs yet, so this cannot run.",
        ));
    }
    let status = Command::new(&fetcher)
        .args([kind, name])
        .status()
        .map_err(|e| e.to_string())?;
    match status.code() {
        Some(0) => {}
        Some(3) => {
            return Err(tr(
                "It was not fetched, so there is nothing to run it with.",
            ));
        }
        _ => return Err(trf("{name} could not be fetched.", &[("name", name)])),
    }
    output(Command::new(&fetcher).args(["--path", name]))
        .map(|path| path.trim().to_string())
        .filter(|path| !path.is_empty())
        .ok_or_else(|| trf("{name} could not be fetched.", &[("name", name)]))
}

/// A repository's folder: the nearest one above `from` (or `from`) that has a .git
pub fn repository(from: &Path) -> Option<PathBuf> {
    let from = fs::canonicalize(from).ok()?;
    from.ancestors()
        .find(|folder| folder.join(".git").exists())
        .map(Path::to_path_buf)
}

/// What a folder would run by itself (`ame security inspect`), shown before anything of a repository's is started
pub fn what_runs(folder: &Path) {
    const INSPECT: &str = "/usr/libexec/amethystora-sec-inspect";
    if Path::new(INSPECT).exists() {
        let _ = Command::new(INSPECT)
            .arg("dir")
            .arg(folder)
            .stdin(Stdio::null())
            .status();
    } else {
        say(&tr(
            "This repository's own editor and build files can run programs by themselves: read them before you trust it.",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_yes_is_yes() {
        assert!(yes("y\n") && yes(" Yes ") && !yes("") && !yes("n") && !yes("yeah"));
    }

    #[test]
    fn a_link_is_not_read_and_a_large_file_is_refused() {
        let folder = std::env::temp_dir().join(format!("dev-project-util-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("a"), "1234").unwrap();
        std::os::unix::fs::symlink(folder.join("a"), folder.join("l")).unwrap();
        assert_eq!(read(&folder.join("a"), 4).unwrap(), b"1234");
        assert!(read(&folder.join("a"), 3).is_err());
        assert!(read(&folder.join("l"), 4).is_err());
        assert!(inside(&folder, &folder.join("l")));
        std::os::unix::fs::symlink("/etc", folder.join("out")).unwrap();
        assert!(!inside(&folder, &folder.join("out")));
        write_new(&folder.join("b"), b"new").unwrap();
        assert_eq!(fs::read(folder.join("b")).unwrap(), b"new");
        fs::remove_dir_all(folder).unwrap();
    }
}
