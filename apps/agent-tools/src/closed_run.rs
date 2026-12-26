//! The closed run (`/usr/libexec/amethystora-closed-run`, dx): a command that may not be trusted, held in the agent
//! sandbox's recipe (sandbox.rs, of which this is a child) with the network it is given and, when asked, a capture
//! of its traffic and a trace of what it reached for. What it adds to the sandbox:
//!
//!   - every network but `none` and `list` is a namespace of its own behind pasta, with no way to this computer's
//!     loopback or to its other addresses: never the machine's own network, whose abstract sockets (the display's) would
//!     be in reach;
//!   - the resolver's socket is hidden (it answers lookups from inside a sandbox with no network at all);
//!   - the capture and the trace are written from outside the sandbox, into a folder it cannot see;
//!   - a folder whose .git points elsewhere, or a link in it that leads out, stops the run.
//!
//! The chain: this process (the launcher), then pasta where the run has a network, then `closed inside` (which shapes
//! the network, opens the filter, starts strace), then bubblewrap, then the command.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use serde_json::json;

use super::*;

#[path = "closed_inspect.rs"]
pub mod inspect;
#[path = "closed_trace.rs"]
pub mod trace;

const PASTA: &str = "/usr/bin/pasta";
const STRACE: &str = "/usr/bin/strace";
const UNSHARE: &str = "/usr/bin/unshare";
const TC: &str = "/usr/sbin/tc";
const NFT: &str = "/usr/sbin/nft";
/// The namespace's firewall: nothing goes to an address of this computer's, so a service listening on all of them is out
/// of reach, and nothing by multicast or broadcast, which reaches its listeners too. What stays on the namespace's own
/// loopback never leaves it (and pasta carries the ports the run was given)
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
/// How often the launcher looks for an address this computer has got since (another network, a VPN)
const LOOK: std::time::Duration = std::time::Duration::from_secs(2);
/// The developer image's name for this: where it is, its tools record things that no sandbox may read
const HELPER: &str = "/usr/libexec/amethystora-closed-run";
/// The Python helpers' own folders, amethystora-NAME-PID-..., which a killed one leaves behind
const HELPER_FOLDERS: [&str; 3] = ["guard", "inspect", "https"];
/// The namespace's network card, named here so that the shaping and the capture do not depend on the machine's
const NIC: &str = "closed0";
/// The address inside the namespace that pasta hands to the machine's resolver
const DNS4: &str = "169.254.1.1";
const DNS6: &str = "fd41:6d65::1";
/// A capture and a trace stop growing here: a program in a loop must not fill the disk
const CAPTURE_LIMIT: u64 = 1 << 30;
const TRACE_LIMIT: u64 = 256 << 20;
/// Files the run's own failure is told apart from the command's: as `docker run` does
pub const FAILED: i32 = 125;
/// Where the run sees the file its TLS keys are written to (--keys)
const KEYS_INSIDE: &str = "/run/amethystora-closed-keys";

/// The profiles of `--net slow:NAME`: netem's words, never the caller's
const PROFILES: &[(&str, &[&str])] = &[
    ("train", &["delay", "150ms", "80ms", "loss", "2%", "rate", "2mbit"]),
    ("3g", &["delay", "100ms", "30ms", "loss", "0.5%", "rate", "750kbit"]),
    ("lossy", &["delay", "30ms", "10ms", "loss", "10%"]),
    ("edge", &["delay", "400ms", "100ms", "loss", "1%", "rate", "240kbit"]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Net {
    None,
    Open,
    List,
    Slow(&'static str),
}

impl Net {
    pub fn parse(text: &str) -> Result<Net, String> {
        match text {
            "none" => Ok(Net::None),
            "open" => Ok(Net::Open),
            "list" => Ok(Net::List),
            _ => text
                .strip_prefix("slow:")
                .and_then(|name| PROFILES.iter().find(|(known, _)| *known == name))
                .map(|(name, _)| Net::Slow(name))
                .ok_or_else(|| format!("{text} is not a network: none, open, list or slow:{}", PROFILES.iter().map(|(name, _)| *name).collect::<Vec<_>>().join("|"))),
        }
    }

    /// Whether the run has a namespace pasta serves
    fn pasta(self) -> bool {
        matches!(self, Net::Open | Net::Slow(_))
    }

    fn word(self) -> String {
        match self {
            Net::None => "none".into(),
            Net::Open => "open".into(),
            Net::List => "list".into(),
            Net::Slow(name) => format!("slow:{name}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    pub project: Option<PathBuf>,
    pub net: Net,
    pub then_offline: bool,
    pub pcap: Option<PathBuf>,
    pub trace: Option<PathBuf>,
    pub keys: Option<PathBuf>,
    pub report: Option<PathBuf>,
    pub home_open: bool,
    /// An empty folder thrown away afterwards, and nothing of the home at all
    pub empty: bool,
    pub ro: Vec<PathBuf>,
    pub env: Vec<(String, String)>,
    pub pass: Vec<String>,
    pub hosts: Vec<String>,
    pub local: Vec<u16>,
    pub held: Option<String>,
    pub quiet: bool,
    pub command: Vec<String>,
    /// The second command of --then-offline, run with no network
    pub second: Vec<String>,
}

pub const USAGE: &str = "usage: amethystora-closed-run [OPTIONS] -- COMMAND [ARGUMENT...]
  --project DIR       the folder it may write (default: the repository you are in, else an empty one that goes after)
  --net NETWORK       none (default), list (code hosts and registries over HTTPS), open, or slow:train|3g|lossy|edge
  --then-offline      COMMAND is FIRST... --then SECOND...: SECOND runs with no network
  --pcap FILE         capture what it sends and receives (implies --net open)
  --trace FILE        record what it opened, started and connected to (slows it)
  --keys FILE         have programs that can write their TLS keys there
  --report FILE       JSON: exit, hosts asked and refused
  --home closed|open  closed (default): none of your home but the folder, caches and toolchains
  --empty             an empty folder thrown away afterwards, and nothing of your home at all
  --ro PATH           also readable (repeatable)
  --env NAME=VALUE    set (repeatable)        --pass NAME  keep a variable that is taken out
  --host NAME         one more host for --net list (repeatable)
  --local PORT        this computer's port PORT reachable as localhost (open and slow only, repeatable)
  --held NAME         keep NAME's build caches for this project from one run to the next
  --quiet             say nothing of its own";

fn env_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && !name.starts_with(|c: char| c.is_ascii_digit()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A held cache's name is a folder of ours: never a path
fn held_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && !name.starts_with('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl Options {
    pub fn parse(args: &[String]) -> Result<Options, String> {
        let split = args.iter().position(|arg| arg == "--").ok_or("there is no command: it comes after --")?;
        let (options, rest) = (&args[..split], &args[split + 1..]);
        let mut found = Options {
            project: None, net: Net::None, then_offline: false, pcap: None, trace: None, keys: None, report: None, home_open: false, empty: false,
            ro: Vec::new(), env: Vec::new(), pass: Vec::new(), hosts: Vec::new(), local: Vec::new(), held: None, quiet: false,
            command: rest.to_vec(), second: Vec::new(),
        };
        let mut net = None;
        let mut at = 0;
        while at < options.len() {
            let name = options[at].as_str();
            match name {
                "--then-offline" => {
                    found.then_offline = true;
                    at += 1;
                    continue;
                }
                "--quiet" => {
                    found.quiet = true;
                    at += 1;
                    continue;
                }
                "--empty" => {
                    found.empty = true;
                    at += 1;
                    continue;
                }
                _ => {}
            }
            let value = options.get(at + 1).ok_or_else(|| format!("{name} needs a value"))?;
            match name {
                "--project" => found.project = Some(PathBuf::from(value)),
                "--net" => net = Some(Net::parse(value)?),
                "--pcap" => found.pcap = Some(PathBuf::from(value)),
                "--trace" => found.trace = Some(PathBuf::from(value)),
                "--keys" => found.keys = Some(PathBuf::from(value)),
                "--report" => found.report = Some(PathBuf::from(value)),
                "--home" => found.home_open = match value.as_str() {
                    "open" => true,
                    "closed" => false,
                    _ => return Err(format!("{value} is not --home open or closed")),
                },
                "--ro" => found.ro.push(PathBuf::from(value)),
                "--env" => {
                    let (key, val) = value.split_once('=').ok_or_else(|| format!("--env {value}: NAME=VALUE"))?;
                    if !env_name(key) {
                        return Err(format!("--env {value}: {key} is not a variable's name"));
                    }
                    found.env.push((key.into(), val.into()));
                }
                "--pass" => {
                    if !env_name(value) {
                        return Err(format!("--pass {value}: not a variable's name"));
                    }
                    found.pass.push(value.clone());
                }
                "--host" => {
                    if !amethystora_net_proxy::valid_host(value) {
                        return Err(format!("--host {value}: not a host's name"));
                    }
                    found.hosts.push(value.clone());
                }
                "--local" => found.local.push(value.parse::<u16>().ok().filter(|port| *port != 0).ok_or_else(|| format!("--local {value}: not a port"))?),
                "--held" => {
                    if !held_name(value) {
                        return Err(format!("--held {value}: not a name"));
                    }
                    found.held = Some(value.clone());
                }
                _ => return Err(format!("unknown option {name}")),
            }
            at += 2;
        }
        found.net = net.unwrap_or(if found.pcap.is_some() { Net::Open } else { Net::None });
        if found.then_offline {
            let split = found.command.iter().position(|arg| arg == "--then").ok_or("--then-offline needs two commands: FIRST... --then SECOND...")?;
            found.second = found.command.split_off(split + 1);
            found.command.pop();
            if found.second.is_empty() {
                return Err("there is no command after --then".into());
            }
        }
        if found.command.is_empty() {
            return Err("there is no command".into());
        }
        if found.pcap.is_some() && !found.net.pasta() {
            return Err("--pcap records a network of the run's own: --net open or slow (a list of hosts is reached through a proxy, which a capture cannot see)".into());
        }
        if !found.local.is_empty() && !found.net.pasta() {
            return Err("--local needs --net open or slow".into());
        }
        if !found.hosts.is_empty() && found.net != Net::List {
            return Err("--host adds to the list: --net list".into());
        }
        if found.held.is_some() && found.home_open {
            return Err("--held keeps caches of a closed home: leave --home out".into());
        }
        if found.empty && (found.project.is_some() || found.home_open || found.held.is_some()) {
            return Err("--empty is nothing of yours: leave --project, --home and --held out".into());
        }
        Ok(found)
    }
}

// --- What may not happen -------------------------------------------------------------------------------------------------

/// Every path the recipe mounts or makes inside the project (and its repository) stays inside it once links are followed
fn no_way_out(recipe: &Recipe, project: &Project) -> Result<(), String> {
    let roots: Vec<&PathBuf> = std::iter::once(&project.top).chain(project.git.iter()).chain(project.common.iter()).collect();
    let inside = |path: &Path| roots.iter().any(|root| path.starts_with(root));
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut args = recipe.args.iter();
    while let Some(arg) = args.next() {
        let take = match arg.as_str() {
            "--bind" | "--ro-bind" | "--ro-bind-try" | "--dev-bind" => 2,
            "--tmpfs" | "--dir" | "--overlay-src" => 1,
            _ => continue,
        };
        seen.extend(args.by_ref().take(take).map(PathBuf::from));
    }
    seen.extend(recipe.make.iter().map(|make| match make {
        Make::Dir(path) | Make::Placeholder(path) | Make::PlaceholderFile(path) | Make::File(path, _) => path.clone(),
    }));
    for path in seen.iter().filter(|path| inside(path)) {
        // The nearest part that is there says where the whole leads
        let mut at = path.as_path();
        let real = loop {
            if std::fs::symlink_metadata(at).is_ok() {
                break std::fs::canonicalize(at).ok();
            }
            match at.parent() {
                Some(up) => at = up,
                None => break None,
            }
        };
        if !real.as_deref().is_some_and(inside) {
            return Err(format!("{} is a link that leads out of the project, so nothing starts", at.display()));
        }
    }
    Ok(())
}

/// The folder of pull requests being tried (`ame dev try`), a project although it is in a hidden folder of the home
fn try_dir() -> PathBuf {
    cache_base(&crate::agents::real_home()).join("amethystora/try")
}

fn cache_base(home: &Path) -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME").filter(|dir| !dir.is_empty()).map(PathBuf::from).unwrap_or_else(|| home.join(".cache"))
}

fn project_at(dir: &Path, home: &Path, tries: &Path) -> Result<Project, String> {
    let dir = std::fs::canonicalize(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    if !std::fs::metadata(&dir).is_ok_and(|meta| meta.is_dir() && meta.uid() == unsafe { libc::getuid() }) {
        return Err(format!("{} is not a folder of yours", dir.display()));
    }
    if std::fs::canonicalize(tries).is_ok_and(|tries| dir.starts_with(&tries) && dir != tries) {
        // A clone this image made: its .git is a folder in it (no walking up, no file that names another place)
        let git = dir.join(".git");
        let git = std::fs::symlink_metadata(&git).is_ok_and(|meta| meta.is_dir()).then_some(git);
        return Ok(Project { top: dir, common: git.clone(), git });
    }
    project_of(&dir, home)
}

/// The project a run is started in, or None where there is none (the home, /tmp). One whose .git names a repository that is not
/// its own (project_of) is an error: run in an empty folder instead, the command would find nothing and say nothing of why
fn project_here(cwd: &Path, home: &Path, tries: &Path) -> Result<Option<Project>, String> {
    match project_at(cwd, home, tries) {
        Ok(project) => Ok(Some(project)),
        Err(why) if top_of(cwd, home).is_ok_and(|(_, repository)| repository) => Err(why),
        Err(_) => Ok(None),
    }
}

/// Where the outputs may not be: anywhere the command can write, which would let it edit what is said of it
fn output_path(path: &Path, writable: &[PathBuf]) -> Result<PathBuf, String> {
    let path = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().map_err(|error| error.to_string())?.join(path) };
    let name = path.file_name().ok_or_else(|| format!("{}: not a file's name", path.display()))?.to_os_string();
    let parent = path.parent().ok_or_else(|| format!("{}: no folder", path.display()))?;
    let parent = std::fs::canonicalize(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
    let real = parent.join(name);
    if writable.iter().any(|folder| real.starts_with(folder)) {
        return Err(format!("{} is in a folder the command can write, which could then change it", real.display()));
    }
    Ok(real)
}

/// The output, held open from before the run: no path is looked up again, and a link in its place is never followed
fn output_file(path: &Path) -> Result<File, String> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let meta = file.metadata().map_err(|error| error.to_string())?;
    if !meta.is_file() || meta.uid() != unsafe { libc::getuid() } {
        return Err(format!("{} is not a file of yours", path.display()));
    }
    file.set_len(0).map_err(|error| error.to_string())?;
    Ok(file)
}

fn copy_out(from: &Path, to: &mut File) -> Result<(), String> {
    let mut source = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(from).map_err(|error| format!("{}: {error}", from.display()))?;
    std::io::copy(&mut source, to).map_err(|error| error.to_string())?;
    Ok(())
}

// --- The launcher ---------------------------------------------------------------------------------------------------------

/// The run's folder in /var/tmp: the capture and the trace land here, on disk, where pasta may write and the sandbox
/// (whose /var/tmp is its own) cannot look. TLS keys are secrets, so theirs is a folder of its own in the account's
/// runtime folder, which is memory
struct Stage(PathBuf, PathBuf);

impl Stage {
    fn new() -> Result<Stage, String> {
        sweep_stages(Path::new("/var/tmp"));
        let path = PathBuf::from(format!("/var/tmp/amethystora-closed-{}-{}-{}", unsafe { libc::getuid() }, std::process::id(), crate::history::new_id()));
        std::fs::DirBuilder::new().mode(0o700).create(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let memory = crate::history::sessions_dir().with_file_name(path.file_name().unwrap_or_default());
        if let Some(runtime) = memory.parent() {
            sweep_stages(runtime);
        }
        if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|dir| !dir.is_empty()) {
            sweep_stages(Path::new(&runtime));
        }
        Ok(Stage(path, memory))
    }

    fn keys(&self) -> PathBuf {
        self.1.join("keys")
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// What a run or a helper that was killed left behind: our own folders whose process is gone, never another account's
fn sweep_stages(base: &Path) {
    let stages = format!("amethystora-closed-{}-", unsafe { libc::getuid() });
    let Ok(entries) = std::fs::read_dir(base) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let helper = || HELPER_FOLDERS.iter().find_map(|helper| name.strip_prefix(&format!("amethystora-{helper}-")));
        let Some(rest) = name.strip_prefix(&stages).or_else(helper) else { continue };
        let pid = rest.split('-').next().unwrap_or("");
        let mine = std::fs::symlink_metadata(entry.path()).is_ok_and(|meta| meta.is_dir() && meta.uid() == unsafe { libc::getuid() });
        if mine && !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) && !Path::new("/proc").join(pid).exists() {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// An address of this computer's that pasta's namespace could reach it by. The loopback is pasta's to keep out
/// (--no-map-gw), and the forwarders are pasta's own
fn blockable(address: IpAddr) -> bool {
    !(address.is_loopback() || address.is_unspecified() || [DNS4, DNS6].contains(&address.to_string().as_str()))
}

/// This computer's own addresses, and its networks' broadcast addresses, or nothing starts
fn host_addresses() -> Result<Vec<IpAddr>, String> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(format!("this computer's addresses cannot be read ({}), so nothing starts", std::io::Error::last_os_error()));
    }
    let mut found = Vec::new();
    let mut at = list;
    while let Some(entry) = unsafe { at.as_ref() } {
        at = entry.ifa_next;
        let Some(socket) = (unsafe { entry.ifa_addr.as_ref() }) else { continue };
        let v4 = |socket: *const libc::sockaddr| IpAddr::V4(Ipv4Addr::from(u32::from_be(unsafe { (*socket.cast::<libc::sockaddr_in>()).sin_addr.s_addr })));
        let (address, broadcast) = match i32::from(socket.sa_family) {
            libc::AF_INET => {
                let broadcast = (entry.ifa_flags & libc::IFF_BROADCAST as u32 != 0 && !entry.ifa_ifu.is_null()).then(|| v4(entry.ifa_ifu));
                (v4(entry.ifa_addr), broadcast)
            }
            libc::AF_INET6 => (IpAddr::V6(Ipv6Addr::from(unsafe { (*entry.ifa_addr.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr })), None),
            _ => continue,
        };
        for address in [Some(address), broadcast].into_iter().flatten() {
            if blockable(address) && !found.contains(&address) {
                found.push(address);
            }
        }
    }
    unsafe { libc::freeifaddrs(list) };
    Ok(found)
}

/// Where the developer image's tools keep what they recorded, a program's TLS keys among it: no sandbox sees these, and
/// they are made before one starts, or a first capture made later would appear in one already running
pub fn records(home: &Path) -> Vec<PathBuf> {
    if !Path::new(HELPER).exists() {
        return Vec::new();
    }
    record_places(home, std::env::var_os("XDG_STATE_HOME").map(PathBuf::from))
}

fn record_places(home: &Path, state: Option<PathBuf>) -> Vec<PathBuf> {
    let state = state.filter(|dir| dir.is_absolute()).unwrap_or_else(|| home.join(".local/state"));
    [home.join("Captures"), state.join("amethystora/watch-run")]
        .into_iter()
        .filter_map(|place| match std::fs::symlink_metadata(&place) {
            // Not there yet: it is made. A link is followed; one that leads nowhere, or to a file, has nothing to hide
            Err(_) => Some(place),
            Ok(_) => std::fs::canonicalize(&place).ok().filter(|real| real.is_dir()),
        })
        .collect()
}

/// nft's lines that close the namespace to these addresses
fn refusals(addresses: &[IpAddr]) -> String {
    addresses.iter().map(|address| format!("add element inet amethystora own{} {{ {address} }}\n", if address.is_ipv4() { 4 } else { 6 })).collect()
}

fn nft(lines: &str) -> bool {
    Command::new(NFT)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .and_then(|mut nft| {
            nft.stdin.take().expect("piped").write_all(lines.as_bytes())?;
            nft.wait()
        })
        .is_ok_and(|status| status.success())
}

/// The launcher's end of the fifo the inner stage listens on: this computer's addresses, an empty line, then each one it
/// gets while the run lasts. The fifo ends when the launcher drops this, or is killed: the run ends with it
fn open_link(path: &Path, addresses: Option<Vec<IpAddr>>) -> Result<std::sync::mpsc::Sender<()>, String> {
    let failed = |error: std::io::Error| format!("{}: {error}", path.display());
    let _ = std::fs::remove_file(path);
    let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|error| error.to_string())?;
    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } != 0 {
        return Err(failed(std::io::Error::last_os_error()));
    }
    // Read and write, which never waits for the other end; closed on exec, or a child would hold the fifo open
    let mut link = std::fs::OpenOptions::new().read(true).write(true).open(path).map_err(failed)?;
    let mut said = addresses.clone().unwrap_or_default();
    let lines: String = said.iter().map(|address| format!("{address}\n")).collect();
    link.write_all(format!("{lines}\n").as_bytes()).map_err(failed)?;
    let (over, ended) = std::sync::mpsc::channel::<()>();
    let follows = addresses.is_some();
    std::thread::spawn(move || {
        while ended.recv_timeout(LOOK) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            for address in if follows { host_addresses().unwrap_or_default() } else { Vec::new() } {
                if !said.contains(&address) && writeln!(link, "{address}").is_ok() {
                    said.push(address);
                }
            }
        }
    });
    Ok(over)
}

/// The inner stage's end: the addresses to close from the start, and the fifo to go on listening to
fn listen(path: &Path) -> Result<(Vec<IpAddr>, std::io::BufReader<File>), String> {
    let gone = || "the run's launcher is gone, so nothing starts".to_string();
    // Without waiting for a writer: a launcher already gone must not leave this waiting for ever
    let link = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path).map_err(|_| gone())?;
    unsafe {
        let flags = libc::fcntl(link.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(link.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
    }
    let mut link = std::io::BufReader::new(link);
    let mut addresses = Vec::new();
    loop {
        let mut line = String::new();
        if !link.read_line(&mut line).is_ok_and(|read| read > 0) {
            return Err(gone());
        }
        match line.trim_end() {
            "" => return Ok((addresses, link)),
            word => addresses.push(word.parse().map_err(|_| "an address could not be read, so nothing starts")?),
        }
    }
}

/// The kernel kills this process when the one that started it goes, however it goes: a launcher that is killed takes
/// the held program, and its network, with it
fn die_with_parent() -> std::io::Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The machine's resolver, as pasta is told it
fn resolver(text: &str) -> Option<String> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.trim().parse::<std::net::IpAddr>().ok())
        .next()
        .map(|address| address.to_string())
}

/// Splices what the closed run changes into the recipe, before the folders it made read-only are remounted
fn splice(args: &mut Vec<String>, more: Vec<String>) {
    let at = args.iter().position(|arg| arg == "--remount-ro" || arg == "--seccomp").unwrap_or(args.len());
    args.splice(at..at, more);
}

/// The resolver's socket answers a lookup from a sandbox with no network (a name is a message to whoever serves it), so
/// its folder is never bound in; a run with a network reads pasta's forwarder instead
fn hide_resolver(args: &mut Vec<String>, file: Option<&Path>) {
    let triple = ["--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve"];
    if let Some(at) = args.windows(3).position(|window| window.iter().map(String::as_str).eq(triple)) {
        args.drain(at..at + 3);
    }
    let Some(file) = file else { return };
    let target = std::fs::canonicalize("/etc/resolv.conf").unwrap_or_else(|_| "/etc/resolv.conf".into());
    let mut more = Vec::new();
    if let Some(parent) = target.parent().filter(|parent| parent.starts_with("/run")) {
        more.extend(["--dir".to_string(), s(parent)]);
    }
    more.extend(["--ro-bind".to_string(), s(file), s(&target)]);
    splice(args, more);
}

/// A project's own name among the held caches: a package one project brought must not be what the next builds from
fn project_key(project: &Path) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(project.as_os_str().as_encoded_bytes()).iter().take(8).map(|byte| format!("{byte:02x}")).collect()
}

/// The kept caches of `--held NAME` over the throwaway layers: ~/.cache/amethystora/held/NAME/PROJECT/<cache>
fn held_caches(recipe: &mut Recipe, table: &Table, home: &Path, name: &str, project: &Path) -> Result<(), String> {
    let base = cache_base(home).join("amethystora/held").join(name).join(project_key(project));
    let mut caches = table.caches.clone();
    // Caches the sandbox does not layer, which these managers write on every install
    caches.extend([".cache/composer", ".gem", ".local/share/gem", ".cache/yarn-berry"].map(String::from));
    let mut more = Vec::new();
    for cache in &caches {
        let place = home.join(cache);
        // Credentials kept in a cache's folder stay hidden: the folder is then not kept
        if recipe.hidden.iter().any(|hidden| hidden.starts_with(&place) || place.starts_with(hidden)) {
            continue;
        }
        // --overlay-src SOURCE --overlay UPPER WORK PLACE
        if let Some(at) = recipe.args.windows(4).position(|window| window[0] == "--overlay" && Path::new(&window[3]) == place) {
            recipe.args.drain(at.saturating_sub(2)..at + 4);
            recipe.layers.retain(|layer| layer != &place);
        }
        let kept = base.join(cache);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&kept).map_err(|error| format!("{}: {error}", kept.display()))?;
        if std::fs::canonicalize(&kept).ok().as_deref() != Some(kept.as_path()) {
            return Err(format!("{} is a link, so nothing starts", kept.display()));
        }
        more.extend(["--bind".to_string(), s(&kept), s(&place)]);
        recipe.writable.push(place);
    }
    splice(&mut recipe.args, more);
    Ok(())
}

struct Launch {
    table: Table,
    home: PathBuf,
    project: Project,
    /// Where the command starts
    dir: PathBuf,
    run: PathBuf,
}

/// Hosts the run asked for through the proxy, and why any was refused
#[derive(Default)]
pub(crate) struct Asked {
    pub(crate) hosts: Vec<String>,
    refused: Vec<String>,
}

/// Builds one phase's recipe, fresh: what an earlier phase left in the project is looked at again
fn phase_recipe(launch: &Launch, options: &Options, net: Net, stage: &Stage) -> Result<(Recipe, Request), String> {
    let hosts = (net == Net::List).then(|| {
        let mut extra: Vec<Permission> = options.hosts.iter().map(|host| Permission::Network(crate::guard::Site::plain(host))).collect();
        extra.dedup();
        hosts_for(crate::agents::NO_AGENT, &extra)
    });
    let request = Request {
        agent: crate::agents::NO_AGENT.into(),
        profile: DEFAULT.into(),
        mode: if options.home_open { Mode::Open } else { Mode::Closed },
        project: Some(launch.project.clone()),
        allow: Vec::new(),
        home: launch.home.clone(),
        uid: unsafe { libc::getuid() },
        run: launch.run.clone(),
        dir: launch.dir.clone(),
        hosts,
        offline: net == Net::None,
        place: None,
    };
    let mut recipe = recipe(&launch.table, &request)?;
    no_way_out(&recipe, &launch.project)?;
    let resolv = net.pasta().then(|| stage.file("resolv.conf"));
    hide_resolver(&mut recipe.args, resolv.as_deref());
    if let Some(name) = &options.held {
        held_caches(&mut recipe, &launch.table, &launch.home, name, &launch.project.top)?;
    }
    let mut more = Vec::new();
    for path in &options.ro {
        let real = std::fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))?;
        if launch.home.starts_with(&real) || recipe.hidden.iter().any(|hidden| real.starts_with(hidden)) {
            return Err(format!("{} is a hidden place or your whole home, which is never shown", real.display()));
        }
        more.extend(["--ro-bind".to_string(), s(&real), s(&real)]);
    }
    if options.keys.is_some() {
        more.extend(["--bind".to_string(), s(&stage.keys()), KEYS_INSIDE.into()]);
    }
    splice(&mut recipe.args, more);
    // The environment: what the recipe takes out stays out, but what was passed by name
    recipe.env.retain(|(name, value)| value.is_some() || !options.pass.contains(name));
    for (name, value) in &options.env {
        recipe.env.retain(|(known, _)| known != name);
        recipe.env.push((name.clone(), Some(value.clone())));
    }
    if options.keys.is_some() {
        recipe.env.push(("SSLKEYLOGFILE".into(), Some(KEYS_INSIDE.into())));
        // Node writes them only when told
        let node = std::env::var("NODE_OPTIONS").unwrap_or_default();
        recipe.env.push(("NODE_OPTIONS".into(), Some(format!("{node} --tls-keylog={KEYS_INSIDE}").trim().to_string())));
    }
    if net == Net::List {
        recipe.env.push(("NODE_USE_ENV_PROXY".into(), Some("1".into())));
    }
    recipe.env.push(("AMETHYSTORA_HELD".into(), Some(net.word())));
    Ok((recipe, request))
}

type Resolve = Box<dyn Fn(&str, u16) -> std::io::Result<Vec<IpAddr>> + Send + Sync>;
type Dial = Box<dyn Fn(&[IpAddr], u16) -> std::io::Result<std::net::TcpStream> + Send + Sync>;

/// A proxy to HOSTS that keeps what was asked, and knows this machine's own addresses: one that does not refuses every host
pub(crate) fn list_proxy(hosts: Vec<String>, asked: &Arc<Mutex<Asked>>, resolve: Resolve, dial: Dial) -> Arc<amethystora_net_proxy::proxy::Proxy> {
    let record = asked.clone();
    amethystora_net_proxy::proxy::Proxy::new(
        Box::new(move || amethystora_net_proxy::proxy::Policy { allowed: hosts.clone(), unlimited: true, ..Default::default() }),
        Box::new(move |host, port| {
            let mut asked = record.lock().unwrap();
            let host_name = host.to_string();
            if asked.hosts.len() < 200 && !asked.hosts.contains(&host_name) {
                asked.hosts.push(host_name);
            }
            drop(asked);
            resolve(host, port)
        }),
        dial,
        Box::new(|_| {}),
    )
    .knowing_itself()
}

/// The proxy of `--net list`, as sandbox::run makes it, keeping what was asked
fn start_proxy(request: &Request, asked: &Arc<Mutex<Asked>>) -> Result<Arc<amethystora_net_proxy::proxy::Proxy>, String> {
    use std::net::ToSocketAddrs;
    let socket = proxy_socket(request);
    if let Some(folder) = socket.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(folder).map_err(|error| error.to_string())?;
    }
    let _ = std::fs::remove_file(&socket);
    let listener = std::os::unix::net::UnixListener::bind(&socket).map_err(|error| format!("the run's proxy could not listen ({error}), so nothing starts"))?;
    let proxy = list_proxy(
        request.hosts.clone().unwrap_or_default(),
        asked,
        Box::new(|host, port| Ok((host, port).to_socket_addrs()?.map(|a| a.ip()).collect())),
        Box::new(|ips, port| {
            let mut last = std::io::Error::other("no address");
            for ip in ips {
                match std::net::TcpStream::connect_timeout(&(*ip, port).into(), std::time::Duration::from_secs(10)) {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last = error,
                }
            }
            Err(last)
        }),
    );
    proxy.max_connections.store(PROXY_CONNECTIONS, Ordering::Relaxed);
    let serving = proxy.clone();
    std::thread::spawn(move || serving.serve(listener));
    Ok(proxy)
}

/// What Ctrl+C, Ctrl+\ and a closing terminal did when this program started. A command gets exactly that back: an
/// ignored signal is inherited, and every program between the terminal and the command ignores Ctrl+C and Ctrl+\, so
/// that the command answers them itself (pasta and bubblewrap would otherwise end, and kill it mid-answer)
fn signals_at_start() -> &'static [(libc::c_int, libc::sighandler_t); 3] {
    static AT_START: std::sync::OnceLock<[(libc::c_int, libc::sighandler_t); 3]> = std::sync::OnceLock::new();
    AT_START.get_or_init(|| {
        [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP].map(|signal| {
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            unsafe { libc::sigaction(signal, std::ptr::null(), &mut old) };
            (signal, old.sa_sigaction)
        })
    })
}

/// What bubblewrap starts: the look at what is mounted first, then the forwarder to a list, then the command with its keys back.
/// `closed exec` is always the last of ours, which is how a trace is read (closed_trace.rs)
fn within(listed: bool, signals: &str, command: &[String]) -> Vec<String> {
    let fd = MOUNTS_FD.to_string();
    let mut chain = vec![TOOLS, "mounted", &fd, "--"];
    if listed {
        chain.extend([TOOLS, "net-shim", PROXY_INSIDE, "--"]);
    }
    chain.extend([TOOLS, "closed", "exec", signals, "--"]);
    chain.into_iter().map(String::from).chain(command.iter().cloned()).collect()
}

/// One phase, run: the launcher's part of the chain
fn run_phase(launch: &Launch, options: &Options, net: Net, command: &[String], stage: &Stage, asked: &Arc<Mutex<Asked>>) -> Result<i32, String> {
    // (A second command's run counts as alive again: the first one's end took its mark back)
    begin(&launch.run)?;
    let (recipe, request) = phase_recipe(launch, options, net, stage)?;
    if !options.quiet {
        eprintln!("{}", say_phase(&request, net, options));
    }
    prepare(&recipe, &request.run).inspect_err(|_| {
        take_back(&request.run);
        remove_run(&request.run);
    })?;
    // What is mounted is looked at from inside before the command starts, as sandbox::run has it: another program held in this
    // project could put a link in a mount's way between the look above (no_way_out) and bubblewrap's mount (audit 2026-12-26, A-4)
    let listed = planned(&recipe, &request).and_then(|text| std::fs::write(stage.file("mounts"), text + LIST_END).map_err(|error| format!("the list of its mounts could not be written ({error}), so nothing starts")));
    listed.inspect_err(|_| {
        take_back(&request.run);
        remove_run(&request.run);
    })?;
    let proxy = if net == Net::List { Some(start_proxy(&request, asked)?) } else { None };
    let mut chain: Vec<std::ffi::OsString> = Vec::new();
    let mut word = |text: &dyn AsRef<OsStr>| chain.push(text.as_ref().to_os_string());
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let mut old = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut old) };
    if net.pasta() {
        for part in [PASTA, "--config-net", "--quiet", "-f", "-I", NIC, "-t", "none", "-u", "none", "-U", "none", "--no-map-gw", "--map-host-loopback", "none", "--map-guest-addr", "none"] {
            word(&part);
        }
        // With ports of this computer's to reach, IPv4 alone: a program that says `localhost` is then refused on ::1 and goes
        // on to 127.0.0.1, where this computer's services listen (`ame dev service` publishes there), instead of being reset
        let host = resolver(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
        if !options.local.is_empty() && !host.as_deref().is_some_and(|host| host.contains(':')) {
            word(&"-4");
        }
        let ports = if options.local.is_empty() { "none".to_string() } else { options.local.iter().map(u16::to_string).collect::<Vec<_>>().join(",") };
        word(&"-T");
        word(&ports);
        let forward = if host.as_deref().is_some_and(|host| host.contains(':')) { DNS6 } else { DNS4 };
        std::fs::write(stage.file("resolv.conf"), format!("nameserver {forward}\n")).map_err(|error| error.to_string())?;
        if let Some(host) = &host {
            for part in ["--dns-forward", forward, "--dns-host", host.as_str()] {
                word(&part);
            }
        }
        if options.pcap.is_some() {
            word(&"--pcap");
            word(&stage.file("capture.pcap"));
        }
        word(&"--");
    }
    let link = open_link(&stage.file("link"), if net.pasta() { Some(host_addresses()?) } else { None })?;
    word(&TOOLS);
    for part in ["closed", "inside", "--status"] {
        word(&part);
    }
    word(&stage.file("status"));
    word(&"--user");
    word(&format!("{uid}:{gid}"));
    word(&"--fsize");
    word(&old.rlim_cur.to_string());
    word(&"--link");
    word(&stage.file("link"));
    word(&"--mounts");
    word(&stage.file("mounts"));
    if net.pasta() {
        word(&"--wall");
    }
    if let Net::Slow(name) = net {
        word(&"--slow");
        word(&name);
        if !options.local.is_empty() {
            word(&"--slow-local");
        }
    }
    if options.pcap.is_some() && net.pasta() {
        word(&"--capture");
        word(&stage.file("capture.pcap"));
    }
    if options.trace.is_some() {
        word(&"--trace");
        word(&stage.file("trace"));
    }
    word(&"--");
    for arg in &recipe.args {
        word(arg);
    }
    word(&"--");
    let answers: Vec<String> = signals_at_start()
        .iter()
        .filter(|(signal, handler)| *signal != libc::SIGHUP && *handler != libc::SIG_IGN)
        .map(|(signal, _)| signal.to_string())
        .collect();
    for arg in within(request.hosts.is_some(), &answers.join(","), command) {
        word(&arg);
    }
    let mut child = Command::new(&chain[0]);
    child.args(&chain[1..]).current_dir("/");
    for (name, value) in &recipe.env {
        match value {
            Some(value) => child.env(name, value),
            None => child.env_remove(name),
        };
    }
    let signals = *signals_at_start();
    unsafe {
        child.pre_exec(move || {
            die_with_parent()?;
            for (signal, handler) in signals {
                // The keys are the command's to answer: `closed exec`, the last step before it, gives them back
                libc::signal(signal, if signal == libc::SIGHUP { handler } else { libc::SIG_IGN });
            }
            Ok(())
        });
    }
    if net.pasta() {
        let limit = libc::rlimit { rlim_cur: CAPTURE_LIMIT.min(old.rlim_cur) as libc::rlim_t, rlim_max: old.rlim_max };
        unsafe {
            child.pre_exec(move || {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                libc::setrlimit(libc::RLIMIT_FSIZE, &limit);
                Ok(())
            });
        }
    }
    let spawned = child.spawn();
    // Ctrl+C is the command's to answer: this waits for it and cleans up after
    for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP] {
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
    let code = match spawned {
        Ok(mut process) => {
            CHILD.store(process.id() as i32, Ordering::SeqCst);
            unsafe { libc::signal(libc::SIGTERM, pass_on as extern "C" fn(libc::c_int) as libc::sighandler_t) };
            let status = process.wait();
            CHILD.store(0, Ordering::SeqCst);
            // The inner stage's word, for pasta keeps no exit status of a command ended by a signal
            std::fs::read_to_string(stage.file("status")).ok().and_then(|text| text.trim().parse::<i32>().ok()).unwrap_or_else(|| {
                let status = status.map(|status| status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(1))).unwrap_or(FAILED);
                if status == 0 { FAILED } else { status }
            })
        }
        Err(error) => {
            take_back(&request.run);
            remove_run(&request.run);
            return Err(format!("{}: {error}", chain[0].to_string_lossy()));
        }
    };
    drop(link);
    let _ = std::fs::remove_file(stage.file("status"));
    let _ = std::fs::remove_file(stage.file("link"));
    let _ = std::fs::remove_file(stage.file("mounts"));
    if let Some(proxy) = proxy {
        let mut asked = asked.lock().unwrap();
        for why in proxy.refused.lock().unwrap().iter() {
            if !asked.refused.contains(why) {
                asked.refused.push(why.clone());
            }
        }
        let _ = std::fs::remove_file(proxy_socket(&request));
    }
    take_back(&request.run);
    Ok(code)
}

/// What is said before a phase: the folder, what is hidden, the network
fn say_phase(request: &Request, net: Net, options: &Options) -> String {
    let folder = request.project.as_ref().map(|project| s(&project.top)).unwrap_or_default();
    let folder = if options.empty { "an empty folder of its own".into() } else { folder };
    let home = if options.home_open { "your keys and logins hidden" } else { "nothing else of your home" };
    let network = match net {
        Net::None => "no network".to_string(),
        Net::Open => "its own network, not this computer's services".into(),
        Net::List => "HTTPS to code hosts and package registries only".into(),
        Net::Slow(name) => format!("a slow network ({name})"),
    };
    // A port handed through is a service of this computer the program does reach: it is said
    let ports: Vec<String> = options.local.iter().map(u16::to_string).collect();
    let network = if ports.is_empty() { network } else { format!("{network}, and this computer's port {}", ports.join(", ")) };
    format!("Closed run: it can write {}; {home}; {network}.", clean(&folder, 200))
}

/// Text another program or folder chose, made safe to print: no control character, no mark that turns text around
pub fn clean(text: &str, most: usize) -> String {
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') { ' ' } else { c })
        .filter(|c| !matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{061c}'))
        .take(most + 1)
        .collect();
    if out.chars().count() > most {
        out.pop();
        out.push('…');
    }
    out
}

fn launch_of(options: &Options) -> Result<(Launch, Option<PathBuf>), String> {
    let mut table = Table::load()?;
    let home = crate::agents::real_home();
    if options.empty {
        // Nothing of the account's at all: no caches (they hold private packages), no toolchain or git setting of the home
        table.tools.clear();
        table.caches.clear();
    }
    let cwd = std::env::current_dir().and_then(std::fs::canonicalize).map_err(|error| error.to_string())?;
    let run = runs_dir(&home).join(format!("{}-{}", std::process::id(), crate::history::new_id()));
    let tries = try_dir();
    // Alive, and what a killed run left taken away, before anything of it is made or looked at
    begin(&run)?;
    // An empty folder of the run's own, gone after
    let empty = || -> Result<(Project, Option<PathBuf>), String> {
        let scratch = run.join("work");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&scratch).map_err(|error| format!("{}: {error}", scratch.display()))?;
        // By its real path, as any project: with ~/.cache kept on another disk, what is mounted is looked at with no link followed
        let scratch = std::fs::canonicalize(&scratch).map_err(|error| format!("{}: {error}", scratch.display()))?;
        Ok((Project { top: scratch.clone(), git: None, common: None }, Some(scratch)))
    };
    let (project, scratch) = match &options.project {
        _ if options.empty => empty()?,
        Some(dir) => (project_at(dir, &home, &tries)?, None),
        None => match project_here(&cwd, &home, &tries)? {
            Some(project) => (project, None),
            None => empty()?,
        },
    };
    // It starts where the person is, where that is in the project or (in an open home) a folder it can see
    let visible = cwd.starts_with(&project.top) || (options.home_open && !cwd.starts_with("/tmp") && !cwd.starts_with("/var/tmp") && !cwd.starts_with("/run"));
    let dir = if visible { cwd } else { project.top.clone() };
    Ok((Launch { table, home, project, dir, run }, scratch))
}

fn start(args: &[String]) -> Result<i32, (i32, String)> {
    let options = Options::parse(args).map_err(|why| (64, why))?;
    let fail = |why: String| (FAILED, why);
    if !Path::new(BWRAP).exists() || (options.net.pasta() && !Path::new(PASTA).exists()) || (options.trace.is_some() && !Path::new(STRACE).exists()) {
        return Err(fail("bubblewrap, pasta or strace is not there, so nothing starts".into()));
    }
    signals_at_start();
    let (launch, scratch) = launch_of(&options).map_err(fail)?;
    if scratch.is_some() && !options.quiet && !options.empty {
        eprintln!("This folder is not a project, so it runs in an empty one: what it writes there is thrown away.");
    }
    let mut writable = vec![launch.project.top.clone(), launch.run.clone()];
    writable.extend(launch.project.git.iter().chain(launch.project.common.iter()).cloned());
    if let Some(name) = &options.held {
        writable.push(cache_base(&launch.home).join("amethystora/held").join(name));
    }
    // Every output is opened before anything runs: a mistake in a path costs no run
    let mut outputs: Vec<(Option<File>, PathBuf)> = Vec::new();
    for path in [&options.pcap, &options.trace, &options.keys, &options.report] {
        outputs.push(match path {
            Some(path) => {
                let path = output_path(path, &writable).map_err(fail)?;
                (Some(output_file(&path).map_err(fail)?), path)
            }
            None => (None, PathBuf::new()),
        });
    }
    let stage = Stage::new().map_err(fail)?;
    if options.keys.is_some() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&stage.1).map_err(|error| fail(format!("{}: {error}", stage.1.display())))?;
        output_file(&stage.keys()).map_err(fail)?;
    }
    let asked = Arc::new(Mutex::new(Asked::default()));
    let request_for_git = Request {
        agent: crate::agents::NO_AGENT.into(), profile: DEFAULT.into(), mode: Mode::Closed, project: Some(launch.project.clone()),
        allow: Vec::new(), home: launch.home.clone(), uid: unsafe { libc::getuid() }, run: launch.run.clone(), dir: launch.dir.clone(), hosts: None,
        offline: false, place: None,
    };
    let git_before = crate::gitguard::snapshot(&request_for_git);
    let mut result = run_phase(&launch, &options, options.net, &options.command, &stage, &asked);
    if options.then_offline && result == Ok(0) {
        result = run_phase(&launch, &options, Net::None, &options.second, &stage, &asked);
    }
    let made: Vec<String> = git_before.map(|before| crate::gitguard::warnings(&before, &request_for_git)).unwrap_or_default();
    take_back(&launch.run);
    remove_run(&launch.run);
    for line in &made {
        eprintln!("{}", clean(line, 400));
    }
    // The outputs, moved out of the folder the run never saw
    for (number, staged) in [stage.file("capture.pcap"), stage.file("trace"), stage.keys()].iter().enumerate() {
        if let (Some(file), path) = &mut outputs[number]
            && staged.exists()
        {
            copy_out(staged, file).map_err(|why| fail(format!("{}: {why}", path.display())))?;
        }
    }
    let asked = asked.lock().unwrap();
    let refused: Vec<String> = asked.refused.iter().map(|why| clean(why, 300)).collect();
    if let Some(file) = &mut outputs[3].0 {
        let report = json!({
            "exit": result.as_ref().copied().unwrap_or(FAILED),
            "network": options.net.word(),
            "project": s(&launch.project.top),
            "asked": asked.hosts.iter().map(|host| clean(host, 253)).collect::<Vec<_>>(),
            "refused": refused,
            "made": made.iter().map(|line| clean(line, 400)).collect::<Vec<_>>(),
        });
        file.write_all(format!("{report:#}\n").as_bytes()).map_err(|error| fail(error.to_string()))?;
    }
    if !options.quiet && !refused.is_empty() {
        eprintln!("The network list refused: {}", refused.join("; "));
    }
    result.map_err(fail)
}

// --- Inside the chain ---------------------------------------------------------------------------------------------------

struct Inside {
    status: PathBuf,
    uid: u32,
    gid: u32,
    fsize: u64,
    slow: Option<&'static str>,
    slow_local: bool,
    capture: Option<PathBuf>,
    trace: Option<PathBuf>,
    /// The launcher's fifo, and whether the namespace is closed to the addresses it names
    link: PathBuf,
    wall: bool,
    /// What the launcher planned to have mounted, for `mounted` to look at
    mounts: PathBuf,
    bwrap: Vec<std::ffi::OsString>,
}

fn inside_of(args: &[String]) -> Result<Inside, String> {
    let split = args.iter().position(|arg| arg == "--").ok_or("no command")?;
    let (options, rest) = (&args[..split], &args[split + 1..]);
    let mut found = Inside { status: PathBuf::new(), uid: 0, gid: 0, fsize: 0, slow: None, slow_local: false, capture: None, trace: None, link: PathBuf::new(), wall: false, mounts: PathBuf::new(), bwrap: rest.iter().map(Into::into).collect() };
    let mut at = 0;
    while at < options.len() {
        if options[at] == "--slow-local" {
            found.slow_local = true;
            at += 1;
            continue;
        }
        if options[at] == "--wall" {
            found.wall = true;
            at += 1;
            continue;
        }
        let value = options.get(at + 1).ok_or("no value")?;
        match options[at].as_str() {
            "--status" => found.status = value.into(),
            "--user" => {
                let (uid, gid) = value.split_once(':').ok_or("user")?;
                (found.uid, found.gid) = (uid.parse().map_err(|_| "uid")?, gid.parse().map_err(|_| "gid")?);
            }
            "--fsize" => found.fsize = value.parse().map_err(|_| "fsize")?,
            "--slow" => found.slow = PROFILES.iter().find(|(name, _)| name == value).map(|(name, _)| *name),
            "--capture" => found.capture = Some(value.into()),
            "--link" => found.link = value.into(),
            "--mounts" => found.mounts = value.into(),
            "--trace" => found.trace = Some(value.into()),
            _ => return Err("unknown option".into()),
        }
        at += 2;
    }
    Ok(found)
}

/// strace's output goes through a FIFO, so that it stops growing at TRACE_LIMIT without stopping the command
struct TraceSink {
    fifo: PathBuf,
    keep_open: Option<File>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl TraceSink {
    fn new(out: &Path) -> Result<TraceSink, String> {
        let fifo = out.with_extension("fifo");
        let _ = std::fs::remove_file(&fifo);
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).map_err(|error| error.to_string())?;
        if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } != 0 {
            return Err(format!("{}: {}", fifo.display(), std::io::Error::last_os_error()));
        }
        // The read end first (without waiting for a writer), then a writer of our own, so that the reader ends only when
        // both strace and we have closed theirs
        let read = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&fifo).map_err(|error| error.to_string())?;
        let keep_open = std::fs::OpenOptions::new().write(true).open(&fifo).map_err(|error| error.to_string())?;
        unsafe {
            let flags = libc::fcntl(read.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(read.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
        let mut file = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(out).map_err(|error| error.to_string())?;
        // Where a phase begins is said by this program, in a file the traced one cannot reach. What follows, until `closed exec` has
        // become the command, is the sandbox being set up, and nothing the command does later is taken for that
        file.write_all(format!("{}\n", trace::PHASE).as_bytes()).map_err(|error| error.to_string())?;
        let mut size = file.metadata().map(|meta| meta.len()).unwrap_or(0);
        let reader = std::thread::spawn(move || {
            let mut read = read;
            let mut buffer = vec![0u8; 1 << 16];
            while let Ok(n) = read.read(&mut buffer) {
                if n == 0 {
                    break;
                }
                if size < TRACE_LIMIT {
                    let take = n.min((TRACE_LIMIT - size) as usize);
                    if file.write_all(&buffer[..take]).is_err() {
                        size = TRACE_LIMIT;
                        continue;
                    }
                    size += take as u64;
                    if size >= TRACE_LIMIT {
                        let _ = file.write_all(format!("\n{}\n", trace::FULL).as_bytes());
                    }
                }
            }
        });
        Ok(TraceSink { fifo, keep_open: Some(keep_open), reader: Some(reader) })
    }

    fn finish(&mut self) {
        drop(self.keep_open.take());
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let _ = std::fs::remove_file(&self.fifo);
    }
}

fn inside_run(args: &[String]) -> Result<i32, String> {
    die_with_parent().map_err(|error| error.to_string())?;
    let inside = inside_of(args)?;
    // The capture's limit was pasta's: the command has the account's own again
    unsafe {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit);
        limit.rlim_cur = (inside.fsize as libc::rlim_t).min(limit.rlim_max);
        libc::setrlimit(libc::RLIMIT_FSIZE, &limit);
        libc::signal(libc::SIGXFSZ, libc::SIG_DFL);
    }
    if let Some(capture) = &inside.capture {
        // pasta carries on when it cannot write its capture: the run does not
        if !std::fs::symlink_metadata(capture).is_ok_and(|meta| meta.file_type().is_file() && !meta.file_type().is_fifo()) {
            return Err("the capture could not be written, so nothing starts".into());
        }
    }
    let (addresses, link) = listen(&inside.link)?;
    if inside.wall && !nft(&format!("{RULES}{}", refusals(&addresses))) {
        return Err("this computer's own addresses could not be kept out of reach, so nothing starts".into());
    }
    if let Some(name) = inside.slow {
        let words = PROFILES.iter().find(|(known, _)| *known == name).map(|(_, words)| *words).unwrap_or(&[]);
        let devices = if inside.slow_local { vec![NIC, "lo"] } else { vec![NIC] };
        for device in devices {
            let status = Command::new(TC).args(["qdisc", "add", "dev", device, "root", "netem"]).args(words).status();
            if !status.is_ok_and(|status| status.success()) {
                return Err("the slow network could not be set up, so nothing starts".into());
            }
        }
    }
    let filter = File::open(FILTER).map_err(|error| format!("the sandbox's filter {FILTER} cannot be read ({error}), so nothing starts"))?;
    let mounts = File::open(&inside.mounts).map_err(|error| format!("the list of the sandbox's mounts cannot be read ({error}), so nothing starts"))?;
    let root = unsafe { libc::getuid() } == 0;
    let mut chain: Vec<std::ffi::OsString> = Vec::new();
    let mut sink = None;
    if let Some(trace) = &inside.trace {
        // strace stands outside bubblewrap, where the traced program can neither reach it nor its file. Without pasta's
        // namespace, one of our own gives it the capability the strict kernel setting asks for
        if !root {
            chain.extend([UNSHARE, "--user", "--map-root-user", "--"].map(Into::into));
        }
        let opened = TraceSink::new(trace)?;
        chain.extend([STRACE, "-f", "-qq", "-y", "-yy", "-s", "256", "-e", "trace=%file,%network,%process", "-o"].map(Into::into));
        chain.push(opened.fifo.clone().into());
        chain.push("--".into());
        sink = Some(opened);
    }
    chain.push(BWRAP.into());
    // As root in a namespace (pasta's, or strace's), bubblewrap gives the account its own number back and drops every
    // capability, which it would otherwise keep
    if root || inside.trace.is_some() {
        chain.extend(["--uid".into(), inside.uid.to_string().into(), "--gid".into(), inside.gid.to_string().into(), "--cap-drop".into(), "ALL".into()]);
    }
    chain.extend(inside.bwrap.iter().cloned());
    let mut child = Command::new(&chain[0]);
    child.args(&chain[1..]).stderr(Stdio::inherit());
    unsafe { child.pre_exec(die_with_parent) };
    // The filter on the descriptor the recipe names and the list on the one `mounted` reads. Above both numbers first, so that
    // neither is in the other's place, or in its own, which dup2 leaves to close
    for (file, at) in [(&filter, FILTER_FD), (&mounts, MOUNTS_FD)] {
        let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, FILTER_FD.max(MOUNTS_FD) + 1) };
        unsafe {
            child.pre_exec(move || {
                if libc::dup2(fd, at) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut process = child.spawn().map_err(|error| format!("{}: {error}", chain[0].to_string_lossy()))?;
    for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP] {
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
    // The launcher's word while the command runs: an address got since is closed too, and the fifo's end is the launcher
    // gone, however it went. pasta changes user, so the kernel's word of a parent's death does not come through it
    let (pid, wall) = (process.id() as libc::pid_t, inside.wall);
    std::thread::spawn(move || {
        for line in link.lines() {
            let Ok(line) = line else { break };
            if wall && line.parse::<IpAddr>().is_ok_and(|address| !nft(&refusals(&[address]))) {
                break;
            }
        }
        unsafe { libc::kill(pid, libc::SIGKILL) };
    });
    let status = process.wait().map_err(|error| error.to_string())?;
    if let Some(mut sink) = sink {
        sink.finish();
    }
    let code = status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(1));
    std::fs::write(&inside.status, format!("{code}\n")).map_err(|error| error.to_string())?;
    Ok(code)
}

/// The last step inside the sandbox: `closed exec SIGNALS -- COMMAND` gives the command back the keys that were ignored on
/// the way to it, then becomes it
fn exec_command(args: &[String]) -> i32 {
    let (Some(signals), Some(command)) = (args.first(), args.get(2..).filter(|command| !command.is_empty())) else { return 64 };
    for signal in signals.split(',').filter_map(|number| number.parse::<libc::c_int>().ok()) {
        if signal == libc::SIGINT || signal == libc::SIGQUIT {
            unsafe { libc::signal(signal, libc::SIG_DFL) };
        }
    }
    let error = Command::new(&command[0]).args(&command[1..]).exec();
    eprintln!("{}: {error}", clean(&command[0], 200));
    if error.kind() == std::io::ErrorKind::NotFound { 127 } else { 126 }
}

/// `amethystora-agent-tools closed run|inside|inspect|inspect-script|trace-summary ...`
pub fn main(args: &[String]) -> i32 {
    let rest = args.get(1..).unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("run") => {
            if rest.first().is_some_and(|arg| arg == "--help" || arg == "-h") {
                println!("{USAGE}");
                return 0;
            }
            match start(rest) {
                Ok(code) => code,
                Err((code, why)) => {
                    eprintln!("{}", clean(&why, 500));
                    if code == 64 {
                        eprintln!("{USAGE}");
                    }
                    code
                }
            }
        }
        Some("exec") => exec_command(rest),
        Some("inside") => match inside_run(rest) {
            Ok(code) => code,
            Err(why) => {
                eprintln!("{}", clean(&why, 500));
                let status = inside_of(rest).map(|inside| inside.status).unwrap_or_default();
                let _ = std::fs::write(status, format!("{FAILED}\n"));
                FAILED
            }
        },
        Some("inspect") => inspect::main(rest),
        Some("inspect-script") => inspect::script_main(rest),
        Some("trace-summary") => trace::main(rest),
        _ => {
            eprintln!("usage: amethystora-agent-tools closed run|inspect|inspect-script|trace-summary ...");
            64
        }
    }
}

#[cfg(test)]
#[path = "closed_tests.rs"]
mod tests;
