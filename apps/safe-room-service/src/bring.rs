//! A file on its way into the room: a copy of it, in memory and sealed, made before the room opens.
//!
//! The person's program gives a descriptor, and what is behind that may be a file system of its own, which can leave a read, or even a
//! close, without an answer for ever. A process that waits for one cannot be killed. So the room is never handed the descriptor, or its
//! memory would stay for as long as that program likes, and this service touches it only on threads that nothing waits for.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use crate::keyboards::Account;
use crate::wire::{self, MAX_FILE};

/// For 64 MB from a slow disk
const PATIENCE: Duration = Duration::from_secs(10);

/// A descriptor from the person's program, closed on a thread of its own whatever becomes of it
pub struct Handed(Option<OwnedFd>);

impl Handed {
    pub fn new(file: OwnedFd) -> Handed {
        Handed(Some(file))
    }
}

impl Drop for Handed {
    fn drop(&mut self) {
        if let Some(file) = self.0.take() {
            let _ = std::thread::Builder::new().spawn(move || drop(file));
        }
    }
}

/// The same bytes in memory that nobody can change, open for reading from the start; or nothing, if they did not come in time
pub fn copied(account: &Account, mut file: Handed) -> Option<OwnedFd> {
    let memory = memory().ok()?;
    let into = memory.try_clone().ok()?;
    let mut command = Command::new(std::env::current_exe().ok()?);
    // As the person: it reads a file of theirs, and has nothing of root's to lose
    command.arg("copy").env_clear().current_dir("/").uid(account.uid).gid(*account.groups.first()?).stdout(Stdio::from(into)).stderr(Stdio::null());
    let (tell, told) = mpsc::channel();
    let file = file.0.take()?;
    // Starting it closes the descriptor too, so that is not done here either
    std::thread::Builder::new()
        .spawn(move || {
            let _ = tell.send(command.stdin(Stdio::from(file)).status().is_ok_and(|status| status.success()));
        })
        .ok()?;
    told.recv_timeout(PATIENCE).ok().filter(|done| *done)?;
    sealed(&memory).ok().filter(wire::may_enter)
}

fn memory() -> io::Result<OwnedFd> {
    // SAFETY: a NUL-terminated name and flags; a descriptor that is not negative is new, and owned here alone
    unsafe {
        let made = libc::memfd_create(c"safe-room".as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING);
        if made < 0 { Err(io::Error::last_os_error()) } else { Ok(OwnedFd::from_raw_fd(made)) }
    }
}

/// Fixed as it is, and opened again for reading alone
fn sealed(memory: &OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: a flag set on a descriptor owned here
    if unsafe { libc::fcntl(memory.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL) } != 0 {
        return Err(io::Error::last_os_error());
    }
    File::open(format!("/proc/self/fd/{}", memory.as_raw_fd())).map(OwnedFd::from)
}

/// As the person: standard input to standard output, if it is not too large
pub fn copy() -> io::Result<()> {
    // SAFETY: neither call can fail. The kernel ends this if it is still here long after anybody waits for it.
    unsafe {
        if libc::getuid() == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        libc::alarm(PATIENCE.as_secs() as u32 + 5);
    }
    let mut out = io::stdout().lock();
    let copied = io::copy(&mut io::stdin().lock().take(MAX_FILE + 1), &mut out)?;
    io::Write::flush(&mut out)?;
    if copied > MAX_FILE { Err(io::ErrorKind::InvalidData.into()) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, Write};

    #[test]
    fn a_copy_is_read_from_the_start_and_changed_by_nobody() {
        let memory = memory().unwrap();
        let mut writing = File::from(memory.try_clone().unwrap());
        writing.write_all(b"name,url\n").unwrap();
        let sealed = sealed(&memory).unwrap();
        assert!(wire::may_enter(&sealed));
        writing.rewind().unwrap();
        assert!(writing.write_all(b"x").is_err() && writing.set_len(0).is_err() && writing.set_len(100).is_err());
        let mut text = String::new();
        File::from(sealed).read_to_string(&mut text).unwrap();
        assert_eq!(text, "name,url\n");
    }

    #[test]
    fn a_descriptor_that_is_dropped_is_closed() {
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        drop(Handed::new(theirs.into()));
        assert_eq!(ours.read(&mut [0u8; 1]).unwrap(), 0);
    }
}
