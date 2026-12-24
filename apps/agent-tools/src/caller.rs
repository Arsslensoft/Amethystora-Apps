//! Which program holds the other end of a connection the forwarder of a container took (container.rs, net_forward).
//!
//! The forwarder runs outside the container and in its network, so nothing in the container can speak for it, and it sees the
//! container's processes by the machine's own /proc. It says two things of the program that asks: its path, and whether the
//! container's account could have written it. A copy of git in /tmp is not git.
//!
//! What this holds is a program, not a person's intent: git run by the agent with an agent's settings is still git, and a
//! process can be made to carry another's code while it runs. A rule by program keeps a build script or a package's installer
//! from a host; what must not be done at all is refused by what is asked for (opened.rs) or not given (a placeholder's token).

use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// The program that asked, as the forwarder's first line says it: `fixed PATH`, `own PATH`, or nothing where it is not known
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Caller {
    pub path: String,
    /// The account the agent runs as could not have written it
    pub fixed: bool,
}

impl Caller {
    pub fn parse(line: &str) -> Caller {
        match line.split_once(' ') {
            Some((word @ ("fixed" | "own"), path)) => Caller { path: path.to_string(), fixed: word == "fixed" },
            _ => Caller::default(),
        }
    }

    fn line(&self) -> String {
        format!("{} {}", if self.fixed { "fixed" } else { "own" }, self.path)
    }

    /// What a person calls it: the file's name, or for a program kept as versions/2.1.3 the name of the folder that holds them
    pub fn name(&self) -> &str {
        let numbered = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit() || byte == b'.');
        self.path.rsplit('/').find(|part| !part.is_empty() && !numbered(part) && *part != "versions").unwrap_or("")
    }

    /// Whether this is the program a rule names. python3 is python3.14 too, and git reaches the web by a program of its own
    pub fn is(&self, name: &str) -> bool {
        let own = self.name();
        let numbered = own.strip_prefix(name).is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_digit() || b".-".contains(&byte)));
        let git = name == "git" && self.path.contains("/git-core/") && ["git-remote-http", "git-remote-https", "git-http-push"].contains(&own);
        self.fixed && !name.is_empty() && (numbered || git)
    }
}

/// The inode of the socket whose own end is 127.0.0.1:PORT, in the text of /proc/net/tcp
fn inode_of(table: &str, port: u16) -> Option<u64> {
    let mine = format!("0100007F:{port:04X}");
    table.lines().skip(1).find_map(|line| {
        let mut words = line.split_whitespace();
        (words.nth(1)? == mine).then(|| words.nth(7)?.parse().ok()).flatten().filter(|inode| *inode != 0)
    })
}

/// Whether a process's program is one the account UID could not have written: another account's file that nobody else may
/// write, or one on a mount that is read-only there. A program that is gone, or that another process steers, is not
fn fixed(process: &Path, uid: u32) -> bool {
    let status = std::fs::read_to_string(process.join("status")).unwrap_or_default();
    if status.lines().find_map(|line| line.strip_prefix("TracerPid:")).is_none_or(|tracer| tracer.trim() != "0") {
        return false;
    }
    let Ok(file) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(process.join("exe")) else { return false };
    let Ok(meta) = file.metadata() else { return false };
    let mut mount: libc::statvfs = unsafe { std::mem::zeroed() };
    let read_only = unsafe { libc::fstatvfs(file.as_raw_fd(), &mut mount) } == 0 && mount.f_flag & libc::ST_RDONLY != 0;
    meta.nlink() > 0 && (read_only || (meta.uid() != uid && meta.mode() & 0o022 == 0))
}

/// The processes of this network that hold the socket
fn holders(inode: u64) -> Vec<(String, bool)> {
    let socket = format!("socket:[{inode}]");
    let link = |path: &Path| std::fs::read_link(path).ok().map(|to| to.to_string_lossy().into_owned());
    let network = link(Path::new("/proc/self/ns/net"));
    let uid = unsafe { libc::getuid() };
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let process = entry.path();
        if !entry.file_name().to_string_lossy().bytes().all(|byte| byte.is_ascii_digit()) || network.is_none() || link(&process.join("ns/net")) != network {
            continue;
        }
        let holds = std::fs::read_dir(process.join("fd")).into_iter().flatten().flatten().any(|fd| link(&fd.path()).as_deref() == Some(socket.as_str()));
        if holds {
            found.push((link(&process.join("exe")).unwrap_or_default(), fixed(&process, uid)));
        }
    }
    found
}

/// The first line for the launch's proxy: who holds the other end of a connection just taken. Where several processes do, all
/// must be the same program
pub fn of(client: &TcpStream) -> String {
    let port = client.peer_addr().map(|address| address.port()).unwrap_or(0);
    let Some(inode) = std::fs::read_to_string("/proc/self/net/tcp").ok().and_then(|table| inode_of(&table, port)) else { return String::new() };
    let found = holders(inode);
    let Some((path, _)) = found.first() else { return String::new() };
    Caller { path: path.clone(), fixed: found.iter().all(|(other, fixed)| *fixed && other == path) }.line()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(line: &str) -> Caller {
        Caller::parse(line)
    }

    #[test]
    fn a_program_is_known_by_its_name_and_only_where_the_agent_could_not_write_it() {
        assert!(caller("fixed /usr/bin/git").is("git") && caller("fixed /usr/libexec/git-core/git-remote-http").is("git"));
        assert!(!caller("own /tmp/git").is("git") && !caller("own /tmp/git-core/git-remote-http").is("git"));
        assert!(!caller("fixed /usr/bin/git-remote-http").is("git") && !caller("fixed /usr/bin/github").is("git"));
        assert!(caller("fixed /usr/bin/python3.14").is("python3") && caller("fixed /usr/bin/python3.14").is("python") && caller("fixed /usr/bin/node-22").is("node"));
        assert!(!caller("fixed /usr/bin/python3-config").is("python3") && !caller("fixed /usr/bin/node").is(""));
        // Kept as versions, a program is called what holds them
        let kept = caller("fixed /home/a/.local/share/claude/versions/2.1.3");
        assert!(kept.name() == "claude" && kept.is("claude"));
        // Nothing said, or something else: no program at all
        for line in ["", "git", "fixed", "root /usr/bin/git"] {
            assert_eq!(caller(line), Caller::default(), "{line}");
            assert!(!caller(line).is("git") && caller(line).name().is_empty());
        }
        assert_eq!(caller(&caller("own /tmp/a b").line()).path, "/tmp/a b");
    }

    #[test]
    fn the_table_of_connections_is_read_by_the_programs_own_end() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            \x20  0: 0100007F:0C38 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 5001 1 0 100 0 0 10 0\n\
            \x20  1: 0100007F:0C38 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 5002 1 0 20 4 30 10 -1\n\
            \x20  2: 0100007F:9C40 0100007F:0C38 01 00000000:00000000 00:00000000 00000000  1000        0 5003 1 0 20 4 30 10 -1\n\
            \x20  3: 0100007F:9C41 0100007F:0C38 06 00000000:00000000 00:00000000 00000000     0        0 0 1 0 20 4 30 10 -1\n";
        assert_eq!(inode_of(table, 40000), Some(5003));
        assert_eq!((inode_of(table, 40001), inode_of(table, 1)), (None, None));
    }

    #[test]
    fn says_this_very_program_of_a_connection_of_its_own() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _mine = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (taken, _) = listener.accept().unwrap();
        let said = Caller::parse(&of(&taken));
        assert_eq!(Path::new(&said.path), std::env::current_exe().unwrap());
    }
}
