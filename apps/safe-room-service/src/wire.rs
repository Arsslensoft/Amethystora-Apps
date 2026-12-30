//! What the service is asked, one line of JSON a connection, and what it takes of it. The person's programs and the room are told
//! apart by the kernel's word for their account (`SO_PEERCRED`), never by anything they say. A value that reaches a unit's
//! environment is one of a fixed shape: no path, no command and no address is taken from anyone.

use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub const SOCKET: &str = "/run/amethystora-safe-room/service.sock";
/// The room's account
pub const ACCOUNT: &str = "amethystora-safe-room";
/// Whose room is open, in a file only root writes: the Vault takes an offer for that account and no other
pub const PERSON: &str = "/run/amethystora-safe-room/person";
/// One request, or one answer
pub const MAX_LINE: usize = 16 * 1024;
/// A file brought in, and an encrypted one that goes out
pub const MAX_FILE: u64 = 64 * 1024 * 1024;
/// What every `.7z` starts with
pub const SEVEN_ZIP: [u8; 6] = [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c];

/// What a program of the person's asks. A file to bring in comes beside `open`, as a descriptor.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum FromPerson {
    Open {
        /// The id of one of the managers the panel knows, or nothing for just a browser
        #[serde(default)]
        manager: String,
        #[serde(default)]
        look: Look,
        /// The person has read the warnings `Status` gives
        #[serde(default)]
        anyway: bool,
    },
    Status {},
}

/// What the room asks
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum FromRoom {
    Hello {},
    /// Every second. `idle`: milliseconds since a key or the mouse, in the compositor's words.
    Alive { idle: u64 },
    Mark { picture: String, word: String },
    /// The file the person brought in, as a descriptor beside the answer
    File {},
    /// So many bytes follow, an encrypted archive for the person's Downloads
    Save { size: u64 },
    /// The Vault holds this many logins for the person to accept
    Offered { count: u32 },
    Close {},
}

/// The person's settings the room follows
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Look {
    /// xkb layouts, each with its variant after a `+`, as GNOME writes them
    pub layouts: Vec<String>,
    pub options: Vec<String>,
    pub language: String,
    pub text_scale: f64,
    pub high_contrast: bool,
}

/// What tells the real room from a pretend one
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Mark {
    pub picture: String,
    pub word: String,
}

impl Mark {
    pub fn fits(&self) -> bool {
        (1..=16).contains(&self.picture.chars().count()) && (1..=40).contains(&self.word.chars().count()) && !self.picture.chars().chain(self.word.chars()).any(char::is_control)
    }
}

fn plain(text: &str, most: usize, also: &[u8]) -> bool {
    (1..=most).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || also.contains(&b))
}

pub fn valid_manager(id: &str) -> bool {
    id.is_empty() || plain(id, 32, b"-")
}

impl Look {
    /// Only what has the shape it should: anything else is left out, and the room opens with the default for it
    pub fn checked(mut self) -> Look {
        self.layouts.retain(|layout| plain(layout, 48, b"_-+") && layout.matches('+').count() <= 1);
        self.layouts.truncate(4);
        self.options.retain(|option| plain(option, 48, b"_-+:"));
        self.options.truncate(8);
        if !plain(&self.language, 32, b"_.@-") {
            self.language = String::new();
        }
        self.text_scale = if self.text_scale.is_finite() && self.text_scale > 0.0 { self.text_scale.clamp(0.5, 3.0) } else { 1.0 };
        self
    }

    /// The room's environment, as systemd reads a file of it
    pub fn environment(&self) -> String {
        let halves: Vec<(&str, &str)> = self.layouts.iter().map(|layout| layout.split_once('+').unwrap_or((layout, ""))).collect();
        let mut lines = Vec::new();
        if !halves.is_empty() {
            lines.push(format!("XKB_DEFAULT_LAYOUT={}", halves.iter().map(|(layout, _)| *layout).collect::<Vec<_>>().join(",")));
            lines.push(format!("XKB_DEFAULT_VARIANT={}", halves.iter().map(|(_, variant)| *variant).collect::<Vec<_>>().join(",")));
        }
        let mut options = self.options.clone();
        // Two layouts and no key of the person's own to go between them: GNOME's
        if halves.len() > 1 && !options.iter().any(|option| option.starts_with("grp:")) {
            options.push("grp:win_space_toggle".into());
        }
        lines.push(format!("XKB_DEFAULT_OPTIONS={}", options.join(",")));
        if !self.language.is_empty() {
            lines.push(format!("LANG={}", self.language));
        }
        lines.push(format!("ROOM_TEXT_SCALE={}", self.text_scale));
        lines.push(format!("ROOM_HIGH_CONTRAST={}", self.high_contrast));
        lines.join("\n") + "\n"
    }
}

/// The account at the other end, as the kernel has it
pub fn peer_uid(stream: &UnixStream) -> Option<u32> {
    // SAFETY: the kernel writes at most `length` bytes to a value of that size
    unsafe {
        let mut credentials: libc::ucred = std::mem::zeroed();
        let mut length = size_of::<libc::ucred>() as libc::socklen_t;
        let asked = libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut credentials).cast(), &mut length);
        (asked == 0 && length as usize == size_of::<libc::ucred>()).then_some(credentials.uid)
    }
}

/// Space for one descriptor beside the bytes, aligned as a `cmsghdr` is
#[repr(C, align(8))]
struct Control([u8; 64]);

/// One line, and the descriptor that came with it, if one did. What follows the line stays in the socket: it is read byte by byte
/// past the first chunk only as far as the newline. `within` is for all of it, however slowly it comes.
pub fn read_line(stream: &UnixStream, within: Duration) -> io::Result<(Vec<u8>, Option<OwnedFd>)> {
    let until = Instant::now() + within;
    stream.set_read_timeout(Some(within))?;
    let mut line = Vec::new();
    let mut brought = None;
    let mut byte = [0u8; 1];
    loop {
        if Instant::now() > until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut control = Control([0; 64]);
        let mut part = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
        // SAFETY: a zeroed msghdr is a valid one; it then points at the byte and the control space, which outlive the call
        let got = unsafe {
            let mut message: libc::msghdr = std::mem::zeroed();
            message.msg_iov = &raw mut part;
            message.msg_iovlen = 1;
            message.msg_control = control.0.as_mut_ptr().cast();
            message.msg_controllen = control.0.len();
            let got = libc::recvmsg(stream.as_raw_fd(), &raw mut message, libc::MSG_CMSG_CLOEXEC);
            if got > 0 {
                let mut header = libc::CMSG_FIRSTHDR(&raw const message);
                while !header.is_null() {
                    if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                        let bytes = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                        for at in 0..bytes / size_of::<RawFd>() {
                            // Each is owned at once, so that every one but the last is closed here
                            brought = Some(OwnedFd::from_raw_fd(libc::CMSG_DATA(header).cast::<RawFd>().add(at).read_unaligned()));
                        }
                    }
                    header = libc::CMSG_NXTHDR(&raw const message, header);
                }
            }
            got
        };
        match got {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            1 if byte[0] == b'\n' => return Ok((line, brought)),
            1 if line.len() < MAX_LINE => line.push(byte[0]),
            1 => return Err(io::ErrorKind::InvalidData.into()),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

/// Sends a line, with a descriptor beside it if there is one
pub fn send_line(stream: &UnixStream, line: &str, with: Option<RawFd>) -> io::Result<()> {
    use std::io::Write;
    let mut bytes = line.as_bytes().to_vec();
    bytes.push(b'\n');
    let mut sent = 0;
    if let Some(descriptor) = with {
        let mut control = Control([0; 64]);
        let mut part = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
        // SAFETY: as in `read_line`; the one control message is written inside the control space, which has room for it
        let went = unsafe {
            let mut message: libc::msghdr = std::mem::zeroed();
            message.msg_iov = &raw mut part;
            message.msg_iovlen = 1;
            message.msg_control = control.0.as_mut_ptr().cast();
            message.msg_controllen = libc::CMSG_SPACE(size_of::<RawFd>() as u32) as usize;
            let header = libc::CMSG_FIRSTHDR(&raw const message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as usize;
            libc::CMSG_DATA(header).cast::<RawFd>().write_unaligned(descriptor);
            libc::sendmsg(stream.as_raw_fd(), &raw const message, libc::MSG_NOSIGNAL)
        };
        if went < 0 {
            return Err(io::Error::last_os_error());
        }
        sent = went as usize;
    }
    (&*stream).write_all(&bytes[sent..])
}

/// Whether a descriptor is one the room may be handed: open for reading only, a regular file, and not too large
pub fn may_enter(file: &OwnedFd) -> bool {
    // SAFETY: fcntl and fstat on a descriptor owned here, the second into a value of its own size
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        let mut about: libc::stat = std::mem::zeroed();
        flags >= 0
            && flags & libc::O_ACCMODE == libc::O_RDONLY
            && flags & libc::O_PATH == 0
            && libc::fstat(file.as_raw_fd(), &raw mut about) == 0
            && about.st_mode & libc::S_IFMT == libc::S_IFREG
            && (0..=MAX_FILE as i64).contains(&about.st_size)
    }
}

/// Exactly `size` bytes, or an error
pub fn read_exactly(stream: &mut UnixStream, size: u64) -> io::Result<Vec<u8>> {
    if size > MAX_FILE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    stream.take(size).read_to_end(&mut bytes)?;
    if bytes.len() as u64 == size { Ok(bytes) } else { Err(io::ErrorKind::UnexpectedEof.into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::io::Write;

    #[test]
    fn a_request_says_nothing_the_service_does_not_know() {
        assert!(serde_json::from_str::<FromPerson>(r#"{"op":"open","manager":"nordpass"}"#).is_ok());
        for bad in [r#"{"op":"open","address":"https://example.org"}"#, r#"{"op":"alive","idle":1}"#, r#"{"op":"save","size":4}"#, r#"{"op":"close"}"#, "[]", "{}"] {
            assert!(serde_json::from_str::<FromPerson>(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<FromRoom>(r#"{"op":"open","manager":"nordpass"}"#).is_err());
    }

    #[test]
    fn what_reaches_the_environment_is_of_a_fixed_shape() {
        let look = Look {
            layouts: vec!["fr+oss".into(), "us".into(), "a\nLD_PRELOAD=/x".into(), "../x".into(), "a+b+c".into(), "$(x)".into()],
            options: vec!["caps:escape".into(), "x\"y".into()],
            language: "fr_FR.UTF-8\nX=1".into(),
            text_scale: f64::NAN,
            high_contrast: true,
        }
        .checked();
        assert_eq!(look.layouts, ["fr+oss", "us"]);
        assert_eq!(look.environment(), "XKB_DEFAULT_LAYOUT=fr,us\nXKB_DEFAULT_VARIANT=oss,\nXKB_DEFAULT_OPTIONS=caps:escape,grp:win_space_toggle\nROOM_TEXT_SCALE=1\nROOM_HIGH_CONTRAST=true\n");
        assert_eq!(Look { language: "ar_TN.UTF-8".into(), text_scale: 99.0, ..Look::default() }.checked().environment(), "XKB_DEFAULT_OPTIONS=\nLANG=ar_TN.UTF-8\nROOM_TEXT_SCALE=3\nROOM_HIGH_CONTRAST=false\n");
        assert!(valid_manager("nordpass") && valid_manager("") && !valid_manager("https://x") && !valid_manager("a b"));
    }

    #[test]
    fn a_line_comes_with_its_descriptor_and_leaves_what_follows() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let file = File::open("/proc/self/stat").unwrap();
        send_line(&a, "one", Some(file.as_raw_fd())).unwrap();
        (&a).write_all(b"rest").unwrap();
        drop(a);
        let (line, brought) = read_line(&b, Duration::from_secs(5)).unwrap();
        assert_eq!((line.as_slice(), brought.is_some()), (&b"one"[..], true));
        assert!(read_exactly(&mut b, 5).is_err());
    }

    #[test]
    fn a_line_without_an_end_is_refused() {
        let (a, b) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || (&a).write_all(&vec![b'x'; MAX_LINE + 2]));
        assert!(read_line(&b, Duration::from_secs(5)).is_err());
        drop(b);
        let _ = writer.join();
    }

    #[test]
    fn a_line_that_drips_ends_at_its_time() {
        let (a, b) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || while (&a).write_all(b"x").is_ok() { std::thread::sleep(Duration::from_millis(10)) });
        let began = Instant::now();
        assert_eq!(read_line(&b, Duration::from_millis(200)).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(2));
        drop(b);
        writer.join().unwrap();
    }

    #[test]
    fn only_a_file_open_for_reading_enters() {
        let name = std::env::temp_dir().join(format!("safe-room-enter-{}", std::process::id()));
        std::fs::write(&name, "x").unwrap();
        assert!(may_enter(&File::open(&name).unwrap().into()));
        assert!(!may_enter(&OpenOptions::new().read(true).write(true).open(&name).unwrap().into()));
        assert!(!may_enter(&File::open("/dev/null").unwrap().into()));
        assert!(!may_enter(&File::open("/tmp").unwrap().into()));
        OpenOptions::new().write(true).open(&name).unwrap().set_len(MAX_FILE + 1).unwrap();
        assert!(!may_enter(&File::open(&name).unwrap().into()));
        std::fs::remove_file(&name).unwrap();
    }

    #[test]
    fn a_mark_is_short_and_plain() {
        let mark = |picture: &str, word: &str| Mark { picture: picture.into(), word: word.into() };
        assert!(mark("🦊", "olive").fits());
        assert!(!mark("", "olive").fits() && !mark("🦊", "").fits() && !mark("🦊", "a\nb").fits() && !mark("🦊", &"x".repeat(41)).fits());
    }
}
