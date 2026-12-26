//! The network a CI run's programs get: a namespace of their own behind pasta, which reaches other machines and not this one.
//! On this computer's own network they would reach every service that listens for it alone, and the abstract sockets, the
//! display's among them. The rules are those of the closed runs (agent-tools, closed_run.rs).
//!
//! The chain: this process, then pasta, then `ci-inside` in pasta's namespace (which closes it to this computer's addresses, or
//! starts nothing), then bubblewrap, then the program. This process and `ci-inside` talk over a socket in the run's own folder: the
//! addresses, the secrets, then each address this computer gets while the run lasts. Its end is the end of the run.

use std::ffi::{OsStr, OsString};
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::util::{self, tr};

const PASTA: &str = "/usr/bin/pasta";
const NFT: &str = "/usr/sbin/nft";
const IP: &str = "/usr/sbin/ip";
const NIC: &str = "ci0";
/// The addresses inside the namespace that pasta hands to this computer's resolver
const DNS4: &str = "169.254.1.1";
const DNS6: &str = "fd41:6d65::1";
/// How often this computer's addresses are looked at again (another network, a VPN)
const LOOK: Duration = Duration::from_secs(5);
/// Where bubblewrap finds the secrets
pub const SECRETS_FD: i32 = 60;
const MOST_SECRETS: usize = 16 * 1024 * 1024;

const RULES: &str = "add table inet amethystora
add set inet amethystora own4 { type ipv4_addr; }
add set inet amethystora own6 { type ipv6_addr; }
add chain inet amethystora out { type filter hook output priority 0; }
add rule inet amethystora out oif lo accept
add rule inet amethystora out ip daddr @own4 reject
add rule inet amethystora out ip6 daddr @own6 reject
add rule inet amethystora out ip daddr { 224.0.0.0/4, 255.255.255.255 } drop
add rule inet amethystora out icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
add rule inet amethystora out ip6 daddr ff00::/8 drop
";

fn failed() -> String {
    tr("The run's own network could not be set up, so nothing is run.")
}

/// The addresses in what `ip -json address` says, the broadcast ones among them; the loopback is pasta's to keep out
pub fn addresses(said: &str) -> Option<Vec<IpAddr>> {
    let read: Value = serde_json::from_str(said).ok()?;
    let mut found = Vec::new();
    for one in read
        .as_array()?
        .iter()
        .filter_map(|link| link["addr_info"].as_array())
        .flatten()
    {
        for key in ["local", "broadcast"] {
            if let Some(text) = one[key].as_str() {
                let address: IpAddr = text.parse().ok()?;
                if !address.is_loopback() && !address.is_unspecified() && !found.contains(&address)
                {
                    found.push(address);
                }
            }
        }
    }
    Some(found)
}

fn own_addresses() -> Option<Vec<IpAddr>> {
    addresses(&util::output(Command::new(IP).args(["-json", "address"]))?)
}

fn refusals(addresses: &[IpAddr]) -> String {
    addresses
        .iter()
        .map(|address| {
            let set = if address.is_ipv4() { "own4" } else { "own6" };
            format!("add element inet amethystora {set} {{ {address} }}\n")
        })
        .collect()
}

fn nft(lines: &str) -> bool {
    Command::new(NFT)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .and_then(|mut nft| {
            nft.stdin
                .take()
                .ok_or_else(|| io::Error::other("no pipe"))?
                .write_all(lines.as_bytes())?;
            nft.wait()
        })
        .is_ok_and(|status| status.success())
}

fn resolver(text: &str) -> Option<IpAddr> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .find_map(|rest| rest.trim().parse().ok())
}

/// pasta's arguments: nothing of this computer's loopback is handed through, in either direction
fn pasta(host: Option<IpAddr>, forward: &str) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        PASTA,
        "--config-net",
        "--quiet",
        "-f",
        "-I",
        NIC,
        "-t",
        "none",
        "-u",
        "none",
        "-T",
        "none",
        "-U",
        "none",
        "--no-map-gw",
        "--map-host-loopback",
        "none",
        "--map-guest-addr",
        "none",
    ]
    .map(OsString::from)
    .into();
    if let Some(host) = host {
        args.extend(["--dns-forward", forward, "--dns-host"].map(OsString::from));
        args.push(host.to_string().into());
    }
    args.push("--".into());
    args
}

pub struct Network {
    link: PathBuf,
    host: Option<IpAddr>,
    forward: &'static str,
    /// The resolv.conf of the run, and where it goes
    pub resolver: (PathBuf, PathBuf),
}

impl Network {
    /// Prepared in the run's own folder, which the sandbox never sees. The secrets wait for `ci-inside` in this process.
    pub fn new(folder: &Path, secrets: Option<Zeroizing<String>>) -> Result<Network, String> {
        let own = own_addresses().ok_or_else(failed)?;
        let link = folder.join("link.sock");
        let listener = UnixListener::bind(&link).map_err(|_| failed())?;
        let host = resolver(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
        let forward = if host.is_some_and(|host| host.is_ipv6()) {
            DNS6
        } else {
            DNS4
        };
        let file = folder.join("resolv.conf");
        util::write_new(&file, format!("nameserver {forward}\n").as_bytes())
            .map_err(|_| failed())?;
        let place = std::fs::canonicalize("/etc/resolv.conf")
            .unwrap_or_else(|_| PathBuf::from("/etc/resolv.conf"));
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let _ = tell(stream, own, secrets);
            }
        });
        Ok(Network {
            link,
            host,
            forward,
            resolver: (file, place),
        })
    }

    /// The command that runs bubblewrap with `args` in the network. `inside` is this program's `ci-inside`.
    pub fn command(&self, inside: &[OsString], bwrap: &[OsString]) -> Command {
        let mut chain = pasta(self.host, self.forward);
        chain.extend_from_slice(inside);
        chain.push(self.link.clone().into());
        // SAFETY: both only read
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        chain.extend([uid.to_string().into(), gid.to_string().into()]);
        chain.extend_from_slice(bwrap);
        let mut command = Command::new(&chain[0]);
        command.args(&chain[1..]);
        command
    }
}

/// Runs it and waits. SELinux does not let pasta hold a file of the home, and what is written to one it was given is lost without
/// a word (`ame dev ci >log`): where the output is not a terminal it comes through this process.
pub fn spoken(command: &mut Command) -> io::Result<ExitStatus> {
    let (out, err) = (io::stdout().is_terminal(), io::stderr().is_terminal());
    if !out {
        command.stdout(Stdio::piped());
    }
    if !err {
        command.stderr(Stdio::piped());
    }
    let mut child = command.spawn()?;
    let (from_out, from_err) = (child.stdout.take(), child.stderr.take());
    std::thread::scope(|scope| {
        if let Some(mut from) = from_out {
            scope.spawn(move || io::copy(&mut from, &mut io::stdout()));
        }
        if let Some(mut from) = from_err {
            scope.spawn(move || io::copy(&mut from, &mut io::stderr()));
        }
    });
    child.wait()
}

fn tell(
    mut to: UnixStream,
    mut said: Vec<IpAddr>,
    secrets: Option<Zeroizing<String>>,
) -> io::Result<()> {
    let lines: String = said.iter().map(|address| format!("{address}\n")).collect();
    let length = secrets
        .as_ref()
        .map_or_else(|| "none".to_string(), |s| s.len().to_string());
    to.write_all(format!("{lines}\n{length}\n").as_bytes())?;
    if let Some(secrets) = secrets {
        to.write_all(secrets.as_bytes())?;
    }
    loop {
        std::thread::sleep(LOOK);
        for address in own_addresses().unwrap_or_default() {
            if !said.contains(&address) {
                writeln!(to, "{address}")?;
                said.push(address);
            }
        }
    }
}

/// What `tell` says first: the addresses, and the secrets
type Told = (Vec<IpAddr>, Option<Zeroizing<Vec<u8>>>);

fn told(from: &mut impl BufRead) -> Option<Told> {
    let mut line = || {
        let mut line = String::new();
        from.read_line(&mut line).ok().filter(|&n| n > 0)?;
        line.strip_suffix('\n').map(str::to_string)
    };
    let mut addresses = Vec::new();
    loop {
        match line()?.as_str() {
            "" => break,
            address => addresses.push(address.parse().ok()?),
        }
    }
    let length = line()?;
    if length == "none" {
        return Some((addresses, None));
    }
    let length = length.parse().ok().filter(|&n| n <= MOST_SECRETS)?;
    let mut secrets = Zeroizing::new(vec![0; length]);
    from.read_exact(&mut secrets).ok()?;
    Some((addresses, Some(secrets)))
}

/// `ci-inside LINK UID GID BWRAP-ARGUMENTS...`, run by pasta in its namespace: closes the network, then becomes the run's parent.
/// Outside such a namespace the rules cannot be set, and nothing starts.
pub fn inside(args: &[OsString]) -> Result<i32, String> {
    let [link, uid, gid, bwrap @ ..] = args else {
        return Err(failed());
    };
    let die_with_parent = || {
        // SAFETY: only sets a flag of this process
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    die_with_parent().map_err(|_| failed())?;
    let mut link = BufReader::new(UnixStream::connect(link).map_err(|_| failed())?);
    let (own, secrets) = told(&mut link).ok_or_else(failed)?;
    if !nft(&format!("{RULES}{}", refusals(&own))) {
        return Err(failed());
    }
    let memory = match &secrets {
        Some(text) => Some(super::in_memory(text).map_err(|_| failed())?),
        None => None,
    };
    drop(secrets);
    let mut command = Command::new("bwrap");
    // pasta makes the account root in the namespace: bubblewrap gives it its own number back and drops every capability
    command
        .args([OsStr::new("--uid"), uid, OsStr::new("--gid"), gid])
        .args(["--cap-drop", "ALL"])
        .args(bwrap);
    let fd = memory.as_ref().map(AsRawFd::as_raw_fd);
    // SAFETY: only system calls that are safe between fork and exec
    unsafe {
        command.pre_exec(move || {
            die_with_parent()?;
            if let Some(fd) = fd
                && libc::dup2(fd, SECRETS_FD) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut process = command.spawn().map_err(|_| failed())?;
    drop(memory);
    let pid = process.id() as libc::pid_t;
    std::thread::spawn(move || {
        for line in link.lines() {
            let closed = line
                .ok()
                .and_then(|line| line.parse::<IpAddr>().ok())
                .is_some_and(|address| nft(&refusals(&[address])));
            if !closed {
                break;
            }
        }
        // SAFETY: the child is waited for only below, and this process ends right after
        unsafe { libc::kill(pid, libc::SIGKILL) };
    });
    let status = process.wait().map_err(|_| failed())?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

#[cfg(test)]
mod tests;
