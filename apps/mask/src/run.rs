//! A launch. This process makes the app's network and firewall, starts bubblewrap in it and waits. Beside it runs the keeper,
//! which stays in the usual namespaces, starts pasta, the bus proxy and the app's sound server from there, and ends them when this process ends, however
//! that was. Anything that cannot be set up ends the launch with 125, and the app is not started.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use crate::identity::{self, Identity};
use crate::plan::{self, Arg, Host, Net, Options, Plan};
use crate::sound;

const BWRAP: &str = "/usr/bin/bwrap";
const PASTA: &str = "/usr/bin/pasta";
const NFT: &str = "/usr/bin/nft";
const PROXY: &str = "/usr/bin/xdg-dbus-proxy";
/// The launch could not be set up
pub const NOT_SET_UP: i32 = 125;

type Said<T> = Result<T, String>;

fn failed<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> String + '_ {
    move |error| format!("{what}: {error}")
}

/// The launch's own folder in $XDG_RUNTIME_DIR: the proxy's socket, pasta's number, and for an ephemeral one its empty folder
struct Scratch(PathBuf);

impl Scratch {
    fn new(runtime: &Path) -> Said<Self> {
        if runtime.as_os_str().is_empty() {
            return Err("there is no $XDG_RUNTIME_DIR, so nothing starts".into());
        }
        let folder = runtime.join(format!("amethystora-mask-{}", std::process::id()));
        identity::private(&folder).map_err(failed("no folder of its own"))?;
        Ok(Self(folder))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `prepare` adds to the plan what a probe needs in it
pub fn launch(
    options: &Options,
    stdin: Option<Vec<u8>>,
    prepare: impl FnOnce(&mut Plan),
) -> Said<i32> {
    if options.command.is_empty() {
        return Err("no command: it comes after --".into());
    }
    let mut host = Host::read(options);
    if options.gui && !host.wayland.as_ref().is_some_and(|socket| socket.exists()) {
        return Err("--gui needs a Wayland session: an X11 one lets any app read the others' windows and keys".into());
    }
    let scratch = Scratch::new(&host.runtime)?;
    let (identity, folder) = who(options, &scratch.0)?;
    let boot_id = identity::uuid().map_err(failed("no boot_id"))?;

    let mut keeper = None;
    if options.net == Net::Isolated || options.gui || options.audio {
        keeper = Some(Keeper::start(options, &identity, &scratch.0)?);
    }
    if options.net == Net::Isolated {
        // Read before the namespace is left: inside there is none of it
        let rules = plan::firewall(&near()?);
        own_network()?;
        load(&rules)?;
    }
    if let Some(keeper) = &mut keeper {
        keeper.go()?;
    }
    if options.gui {
        host.bus = Some(scratch.0.join("bus"));
    }
    if options.audio {
        host.sound = Some(sound::served(&scratch.0));
    }
    let mut plan = plan::sandbox(options, &identity, &boot_id, &host, &folder);
    prepare(&mut plan);
    run(&plan, options, &host.runtime, stdin)
}

fn who(options: &Options, scratch: &Path) -> Said<(Identity, PathBuf)> {
    let Some(profile) = &options.profile else {
        identity::private(&scratch.join("empty")).map_err(failed("no empty folder"))?;
        return Ok((
            Identity::new().map_err(failed("no identity"))?,
            scratch.into(),
        ));
    };
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|state| state.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".local/state")))
        .ok_or("no $HOME, so no profile")?;
    let folder = identity::folder(&state, profile)?;
    let identity = Identity::of(&folder)?;
    for name in ["home", "work", "empty"] {
        identity::private(&folder.join(name)).map_err(failed("the profile's folder"))?;
    }
    Ok((identity, folder))
}

/// This computer's own addresses, with how much of each is its network
fn near() -> Said<Vec<(IpAddr, u8)>> {
    let out = Command::new("/usr/sbin/ip")
        .args(["-json", "address"])
        .output()
        .map_err(failed("this computer's networks cannot be read"))?;
    let links: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout)
        .map_err(failed("this computer's networks cannot be read"))?;
    Ok(links
        .iter()
        .filter_map(|link| link["addr_info"].as_array())
        .flatten()
        .filter_map(|one| {
            let address = one["local"].as_str()?.parse().ok()?;
            Some((address, one["prefixlen"].as_u64()?.try_into().ok()?))
        })
        .collect())
}

/// A user and a network namespace for this process, in which it is root: what loads a firewall and hands bubblewrap the network
fn own_network() -> Said<()> {
    // SAFETY: both only read; and this process has one thread, as unshare asks
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
        return Err(format!(
            "no network of its own: {}",
            io::Error::last_os_error()
        ));
    }
    fs::write("/proc/self/setgroups", "deny")
        .and_then(|()| fs::write("/proc/self/uid_map", format!("0 {uid} 1")))
        .and_then(|()| fs::write("/proc/self/gid_map", format!("0 {gid} 1")))
        .map_err(failed("no user of its own"))
}

fn load(rules: &str) -> Said<()> {
    let mut nft = Command::new(NFT)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(failed("the firewall"))?;
    let written = nft
        .stdin
        .take()
        .map(|mut to| to.write_all(rules.as_bytes()));
    let status = nft.wait().map_err(failed("the firewall"))?;
    match (written, status.success()) {
        (Some(Ok(())), true) => Ok(()),
        _ => Err("the firewall was refused".into()),
    }
}

/// A file in memory, which bubblewrap inherits
fn in_memory(bytes: &[u8]) -> io::Result<OwnedFd> {
    // SAFETY: the name is a C string, and the descriptor is new and nobody else's
    let mut file = unsafe {
        let fd = libc::memfd_create(c"mask".as_ptr(), 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        File::from_raw_fd(fd)
    };
    file.write_all(bytes)?;
    io::Seek::rewind(&mut file)?;
    Ok(file.into())
}

/// Every word goes through a descriptor: the app reads bubblewrap's command line in /proc/1, and it holds this computer's paths
fn run(plan: &Plan, options: &Options, runtime: &Path, stdin: Option<Vec<u8>>) -> Said<i32> {
    let files = plan
        .files
        .iter()
        .map(|bytes| in_memory(bytes))
        .collect::<io::Result<Vec<_>>>()
        .map_err(failed("a file of the app's"))?;
    let mut words = Vec::new();
    for arg in &plan.args {
        match arg {
            Arg::Word(word) => words.extend_from_slice(word.as_encoded_bytes()),
            Arg::File(at) => words.extend_from_slice(files[*at].as_raw_fd().to_string().as_bytes()),
        }
        words.push(0);
    }
    let words = in_memory(&words).map_err(failed("the arguments"))?;
    let (status, status_in) = io::pipe().map_err(failed("a pipe"))?;
    // The app waits behind this one until its record is written
    let (go, go_in) = io::pipe().map_err(failed("a pipe"))?;
    let (status_fd, go_fd) = (status_in.as_raw_fd(), go.as_raw_fd());
    let mut bwrap = Command::new(BWRAP);
    bwrap
        .args([
            "--args",
            &words.as_raw_fd().to_string(),
            "--json-status-fd",
            &status_fd.to_string(),
            "--block-fd",
            &go_fd.to_string(),
            "--",
        ])
        .args(&options.command)
        // The app reads bubblewrap's environment in /proc/1 as well
        .env_clear();
    if stdin.is_some() {
        bwrap.stdin(Stdio::piped());
    }
    // SAFETY: between fork and exec, only system calls that are safe there
    unsafe {
        bwrap.pre_exec(move || {
            inherit(status_fd)?;
            inherit(go_fd)?;
            for signal in [libc::SIGINT, libc::SIGQUIT] {
                libc::signal(signal, libc::SIG_DFL);
            }
            Ok(())
        });
        // The terminal's Ctrl+C is the app's to answer: this process waits for what it says
        for signal in [libc::SIGINT, libc::SIGQUIT] {
            libc::signal(signal, libc::SIG_IGN);
        }
    }
    let mut child = bwrap.spawn().map_err(failed("bubblewrap"))?;
    drop((status_in, go, words, files));
    let mut lines = BufReader::new(status).lines().map_while(Result::ok);
    // The first line names the app's process and its namespaces, as Flatpak's record does
    let first = lines.next().unwrap_or_default();
    let mut record = None;
    if options.gui {
        match Instance::new(runtime, options, &first) {
            Ok(made) => record = Some(made),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("the record for the portals: {error}"));
            }
        }
    }
    drop(go_in);
    if let (Some(bytes), Some(mut to)) = (stdin, child.stdin.take()) {
        // An app that does not read it is no failure
        let _ = to.write_all(&bytes);
    }
    let started = lines
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(&line).ok())
        .any(|said| said.get("exit-code").is_some());
    let status = child.wait().map_err(failed("bubblewrap"))?;
    drop(record);
    match status.signal() {
        Some(signal) => Ok(128 + signal),
        // bubblewrap says an exit code of the app's only when there was an app
        None if started => Ok(status.code().unwrap_or(NOT_SET_UP)),
        None => Err("bubblewrap could not set the app's computer up".into()),
    }
}

/// The keeper, from the launch's side
struct Keeper {
    child: Child,
}

impl Keeper {
    fn start(options: &Options, identity: &Identity, scratch: &Path) -> Said<Self> {
        let me = std::process::id();
        let mut args: Vec<OsString> = vec!["keep".into(), me.to_string().into(), scratch.into()];
        let list = |args: &mut Vec<OsString>, list: Vec<OsString>| {
            args.push(list.len().to_string().into());
            args.extend(list);
        };
        let six = fs::read_to_string("/proc/net/ipv6_route").is_ok_and(|routes| {
            routes.lines().any(|line| {
                line.starts_with(&format!("{} 00 ", "0".repeat(32))) && !line.ends_with(" lo")
            })
        });
        list(
            &mut args,
            if options.net == Net::Isolated {
                plan::pasta(options, identity, me, &scratch.join("pasta"), six)
            } else {
                Vec::new()
            },
        );
        list(
            &mut args,
            if options.gui {
                let address =
                    std::env::var_os("DBUS_SESSION_BUS_ADDRESS").ok_or("no session bus")?;
                fs::write(
                    scratch.join("flatpak-info"),
                    plan::flatpak_info(options, me),
                )
                .map_err(failed("the bus"))?;
                let mut words = vec![address, scratch.join("bus").into()];
                words.extend(plan::bus_rules().into_iter().map(OsString::from));
                words
            } else {
                Vec::new()
            },
        );
        list(
            &mut args,
            if options.audio {
                sound::prepare(scratch, identity, options.microphone)
                    .map_err(failed("the app's sound"))?;
                let runtime = scratch.parent().ok_or("no folder")?;
                sound::server(scratch, &runtime.join("pulse"))
            } else {
                Vec::new()
            },
        );
        let child = Command::new("/proc/self/exe")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // Out of the terminal's reach: a Ctrl+C there is for the app, whose network must outlive it
            .process_group(0)
            .spawn()
            .map_err(failed("the keeper"))?;
        Ok(Self { child })
    }

    /// The namespaces are there: pasta and the proxy start, and this waits until both serve
    fn go(&mut self) -> Said<()> {
        if let Some(mut to) = self.child.stdin.take() {
            to.write_all(b"\n").map_err(failed("the keeper"))?;
        }
        let mut said = String::new();
        if let Some(from) = self.child.stdout.take() {
            BufReader::new(from)
                .read_line(&mut said)
                .map_err(failed("the keeper"))?;
        }
        if said == "ready\n" {
            Ok(())
        } else {
            Err("the app's network, its bus or its sound could not be started".into())
        }
    }
}

/// `keep PID FOLDER N PASTA-ARGUMENTS… N PROXY-ARGUMENTS… N SOUND-ARGUMENTS…`: the keeper itself
pub fn keep(mut args: impl Iterator<Item = OsString>) -> Said<()> {
    let mut next = || args.next().ok_or("too few words");
    let number = |word: OsString| {
        word.to_str()
            .and_then(|word| word.parse::<i32>().ok())
            .ok_or("no number")
    };
    let launch = number(next()?)?;
    let folder = PathBuf::from(next()?);
    let mut list = || -> Said<Vec<OsString>> {
        let length = number(next()?)?;
        (0..length).map(|_| Ok(next()?)).collect()
    };
    let (pasta, proxy, sound) = (list()?, list()?, list()?);
    // SAFETY: a number in, a new descriptor out
    let launched = unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, launch, 0);
        if fd < 0 {
            return Err("the launch is gone".into());
        }
        OwnedFd::from_raw_fd(fd as i32)
    };
    let mut started = Started::default();
    // Nothing on the pipe: the launch ended before its namespaces were there
    if io::stdin().read(&mut [0]).map_err(failed("the launch"))? == 1 {
        if !pasta.is_empty() {
            started.pasta = Some(start_pasta(&pasta, &folder.join("pasta"))?);
        }
        if !proxy.is_empty() {
            started.proxy = Some(start_proxy(&proxy, &folder)?);
        }
        if !sound.is_empty() {
            let server = started.sound.insert(start_sound(&sound)?);
            if !sound::ready(&folder, || matches!(server.try_wait(), Ok(None))) {
                return Err("the app's sound server did not start".into());
            }
        }
        println!("ready");
        // PipeWire's tunnel ends its server when the computer's one is away for a moment, so it is looked after
        let every = if sound.is_empty() { -1 } else { 2000 };
        while !ended(&launched, every) {
            if let Some(server) = &mut started.sound
                && !matches!(server.try_wait(), Ok(None))
                && let Ok(new) = start_sound(&sound)
            {
                *server = new;
            }
        }
        // A launch that was killed left its folder behind
        let _ = fs::remove_dir_all(&folder);
    }
    Ok(())
}

/// Whether the process ended, after `wait` milliseconds at most (-1 for no end)
fn ended(process: &OwnedFd, wait: i32) -> bool {
    let mut one = libc::pollfd {
        fd: process.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one descriptor, which is open
    unsafe { libc::poll(&mut one, 1, wait) > 0 }
}

fn start_sound(args: &[OsString]) -> Said<Child> {
    Command::new(BWRAP)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        // It says at every start that it found no bus
        .stderr(Stdio::null())
        .spawn()
        .map_err(failed("the app's sound server"))
}

/// What the keeper ends
#[derive(Default)]
struct Started {
    sound: Option<Child>,
    pasta: Option<OwnedFd>,
    proxy: Option<(Child, io::PipeReader)>,
}

impl Drop for Started {
    fn drop(&mut self) {
        if let Some(pasta) = &self.pasta {
            // SAFETY: a signal to the very process the descriptor names, never to another that got its number since
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pasta.as_raw_fd(),
                    libc::SIGTERM,
                    0,
                    0,
                )
            };
        }
        if let Some(sound) = &mut self.sound {
            let _ = sound.kill();
            let _ = sound.wait();
        }
        if let Some((proxy, _)) = &mut self.proxy {
            let _ = proxy.kill();
            let _ = proxy.wait();
        }
    }
}

/// pasta goes to the background once it serves, and leaves its number in a file
fn start_pasta(args: &[OsString], pid_file: &Path) -> Said<OwnedFd> {
    let status = Command::new(PASTA)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map_err(failed("pasta"))?;
    if !status.success() {
        return Err("pasta could not serve the network".into());
    }
    let pid: i32 = fs::read_to_string(pid_file)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .ok_or("pasta did not say its number")?;
    // SAFETY: a number in, a new descriptor out
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err("pasta is gone".into());
    }
    // SAFETY: as above
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// The proxy runs under a root with /.flatpak-info in it, by which the portals know that the one asking is an app in a sandbox
/// and which: without it they would take it for this computer's own, and give it paths it cannot open
fn start_proxy(args: &[OsString], folder: &Path) -> Said<(Child, io::PipeReader)> {
    let info = folder.join("flatpak-info");
    let runtime = folder.parent().ok_or("no folder")?;
    // The proxy writes one byte here once it answers, and ends when this side is closed, as a killed keeper's is
    let (mut ready, ready_in) = io::pipe().map_err(failed("a pipe"))?;
    let fd = ready_in.as_raw_fd();
    let mut proxy = Command::new(BWRAP);
    proxy
        .args(["--unshare-user", "--unshare-pid", "--die-with-parent"])
        .args(["--ro-bind", "/usr", "/usr", "--proc", "/proc"])
        .args([
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/lib",
            "/lib",
        ])
        .arg("--bind")
        .args([runtime, runtime])
        .arg("--ro-bind")
        .args([info.as_path(), Path::new("/.flatpak-info")]);
    // A bus that is not in the usual folder, as a test's is
    if let Some(bus) = args[0].to_str().and_then(bus_socket) {
        proxy.arg("--ro-bind-try").args([bus, bus]);
    }
    proxy
        .args(["--", PROXY, &format!("--fd={fd}")])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    // SAFETY: between fork and exec, one system call that is safe there
    unsafe { proxy.pre_exec(move || inherit(fd)) };
    let child = proxy.spawn().map_err(failed("the bus proxy"))?;
    drop(ready_in);
    // Nothing to read: it ended instead
    match ready.read(&mut [0]) {
        Ok(1) => Ok((child, ready)),
        _ => Err("the bus proxy did not start".into()),
    }
}

/// The socket's path in a bus address
fn bus_socket(address: &str) -> Option<&Path> {
    let path = address.strip_prefix("unix:path=")?;
    path.split([',', ';']).next().map(Path::new)
}

/// Has a descriptor go on into the program this process becomes
fn inherit(fd: i32) -> io::Result<()> {
    // SAFETY: only takes a flag of a descriptor away
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// What Flatpak keeps of a running app, for the portals: they ask which process the one on the bus is by it. The lock says that
/// it runs, or the next Flatpak to start would clear the record away
struct Instance {
    folder: PathBuf,
    _lock: File,
}

impl Instance {
    fn new(runtime: &Path, options: &Options, bwrap: &str) -> io::Result<Self> {
        let me = std::process::id();
        let folder = runtime.join(".flatpak").join(plan::instance(me));
        fs::create_dir_all(&folder)?;
        // One descriptor for good: a lock of this kind goes when any of the file's is closed
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(folder.join(".ref"))?;
        // SAFETY: all of its fields are numbers, for which zero is one
        let mut whole: libc::flock = unsafe { std::mem::zeroed() };
        whole.l_type = libc::F_RDLCK as _;
        // SAFETY: an open descriptor, and a lock that outlives the call
        if unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_SETLK, &whole) } < 0 {
            return Err(io::Error::last_os_error());
        }
        fs::write(folder.join("info"), plan::flatpak_info(options, me))?;
        fs::write(folder.join("bwrapinfo.json"), bwrap)?;
        Ok(Self {
            folder,
            _lock: lock,
        })
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}
