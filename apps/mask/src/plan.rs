//! What a launch is given, worked out before anything starts: the options, bubblewrap's arguments, pasta's, and the firewall.
//!
//! The root is empty. A folder of this computer's comes in through a read-only overlay and a file as a copy, never as a bind
//! mount where that can be helped: a bind mount's line in /proc/self/mountinfo names the disk (under encryption, its UUID) and the
//! folder it came from (under the home, the account's name).

use std::ffi::{OsStr, OsString};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::identity::Identity;

pub const HOME: &str = "/home/user";
const ENDING: [&str; 6] = ["--remount-ro", "/etc", "--remount-ro", "/", "--chdir", HOME];
const RUNTIME: &str = "/run/user/1000";
/// The same on every masked computer, so it says nothing
pub const HOSTNAME: &str = "localhost";
/// pasta hands what is sent here to this computer's resolver, so Part A's tracker blocker covers a masked app too
const RESOLVER: &str = "169.254.1.1";
/// Never shared, nor anything that leads to one or holds one
const NEVER: [&str; 11] = [
    "/", "/etc", "/proc", "/sys", "/dev", "/run", "/boot", "/var/lib", "/usr", "/tmp", "/efi",
];
/// What an app needs of /etc, and no more: this is a list of what is let in, for nobody can list what an administrator may have
/// left there (an old fstab with every disk's UUID, for one)
const ETC: [&str; 41] = [
    "ImageMagick-7",
    "OpenCL",
    "X11",
    "alsa",
    "alternatives",
    "asound.conf",
    "bashrc",
    "brave",
    "chromium",
    "crypto-policies",
    "egl",
    "fedora-release",
    "firefox",
    "fonts",
    "gai.conf",
    "glvnd",
    "gtk-2.0",
    "gtk-3.0",
    "gtk-4.0",
    "host.conf",
    "inputrc",
    "ld.so.cache",
    "ld.so.conf",
    "ld.so.conf.d",
    "locale.conf",
    "localtime",
    "mailcap",
    "mime.types",
    "nsswitch.conf",
    "os-release",
    "pki",
    "profile",
    "profile.d",
    "protocols",
    "pulse",
    "redhat-release",
    "services",
    "shells",
    "ssl",
    "vulkan",
    "xdg",
];
/// Files of /proc that name this computer's disks and devices, and folders of it that do
const PROC_FILES: [&str; 9] = [
    "bootconfig",
    "diskstats",
    "interrupts",
    "keys",
    "mdstat",
    "modules",
    "partitions",
    "swaps",
    "version",
];
const PROC_FOLDERS: [&str; 7] = ["acpi", "asound", "bus", "driver", "fs", "scsi", "irq"];

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Net {
    /// A network of its own behind pasta, with no way to this computer or the local network
    Isolated,
    None,
    Host,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Options {
    /// None keeps nothing: the home is gone with the app
    pub profile: Option<String>,
    pub strict: bool,
    pub gui: bool,
    pub gpu: bool,
    pub audio: bool,
    /// Only with `audio`: a sound server gives both, so what is given is said
    pub microphone: bool,
    pub net: Net,
    pub ports: Vec<u16>,
    /// A folder or a file, and whether it is read-only
    pub shares: Vec<(PathBuf, bool)>,
    pub command: Vec<OsString>,
}

/// `[--profile NAME | --ephemeral] [--strict] [--gui] [--gpu | --no-gpu] [--audio] [--microphone] [--net WHICH]
/// [--host-port PORT] [--share PATH] [--ro PATH] -- COMMAND…`
pub fn options(args: impl IntoIterator<Item = OsString>) -> Result<Options, String> {
    let mut found = Options {
        profile: Some("default".into()),
        strict: false,
        gui: false,
        gpu: false,
        audio: false,
        microphone: false,
        net: Net::Isolated,
        ports: Vec::new(),
        shares: Vec::new(),
        command: Vec::new(),
    };
    let mut gpu = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let word = arg.to_str().ok_or("an option that is not text")?;
        let mut value = || args.next().ok_or(format!("{word} needs a value"));
        match word {
            "--" => {
                found.command = args.by_ref().collect();
                break;
            }
            "--profile" => {
                found.profile = Some(
                    value()?
                        .into_string()
                        .map_err(|_| "a profile's name that is not text")?,
                )
            }
            "--ephemeral" => found.profile = None,
            "--strict" => found.strict = true,
            "--gui" => found.gui = true,
            "--gpu" => gpu = Some(true),
            "--no-gpu" => gpu = Some(false),
            "--audio" => found.audio = true,
            "--microphone" => found.microphone = true,
            "--net" => {
                found.net = match value()?.to_str() {
                    Some("isolated") => Net::Isolated,
                    Some("none") => Net::None,
                    Some("host") => Net::Host,
                    _ => return Err("--net is isolated, none or host".into()),
                }
            }
            "--host-port" => found.ports.push(
                value()?
                    .to_str()
                    .and_then(|port| port.parse().ok())
                    .filter(|port| *port != 0)
                    .ok_or("--host-port is a port, 1 to 65535")?,
            ),
            "--share" => found.shares.push((share(Path::new(&value()?))?, false)),
            "--ro" => found.shares.push((share(Path::new(&value()?))?, true)),
            _ => return Err(format!("{word} is no option")),
        }
    }
    if !found.ports.is_empty() && found.net != Net::Isolated {
        return Err(
            "--host-port is for --net isolated: none has no network, and host has every port"
                .into(),
        );
    }
    if found.microphone && !found.audio {
        return Err("--microphone comes with --audio".into());
    }
    if found.strict && gpu == Some(true) {
        return Err("--strict draws without the graphics card, which would name itself".into());
    }
    found.gpu = !found.strict && gpu.unwrap_or(found.gui);
    Ok(found)
}

/// A path the person shares, with every link in it followed first: a link to /etc is /etc
fn share(path: &Path) -> Result<PathBuf, String> {
    let real = fs::canonicalize(path)
        .map_err(|error| format!("{} cannot be shared: {error}", path.display()))?;
    if the_computers(&real) {
        return Err(format!(
            "{} is this computer's own, and is never shared",
            real.display()
        ));
    }
    Ok(real)
}

/// Whether a path, with no link left in it, is the computer's own, or holds something that is
fn the_computers(real: &Path) -> bool {
    let refused = NEVER.iter().map(Path::new).any(|never| {
        // On an image-based system some of these are links themselves
        let never_real = fs::canonicalize(never).unwrap_or_else(|_| never.into());
        [never, &never_real].iter().any(|never| {
            never.starts_with(real) || (*never != Path::new("/") && real.starts_with(never))
        })
    });
    // A drive the desktop mounted is under /run/media, and the only thing of /run that is a person's files
    let drive = real.starts_with("/run/media") && real.components().count() > 4;
    refused && !drive
}

/// Where a shared path is inside: what is in the home is in the masked home, and the rest is where it was
fn inside(path: &Path, home: &Path) -> PathBuf {
    match path.strip_prefix(home) {
        Ok(rest) => Path::new(HOME).join(rest),
        Err(_) => path.into(),
    }
}

/// What there is on this computer, read once, so that the plan itself reads nothing
#[derive(Debug, Clone, Default)]
pub struct Host {
    pub home: PathBuf,
    /// $XDG_RUNTIME_DIR
    pub runtime: PathBuf,
    pub wayland: Option<PathBuf>,
    /// The filtered bus's socket, which the keeper has started
    pub bus: Option<PathBuf>,
    /// The folder of the app's own sound server, which the keeper has started
    pub sound: Option<PathBuf>,
    pub language: String,
    /// Entries of ETC that are here, under their names
    pub etc: Vec<(String, Entry)>,
    /// Entries of PROC_FILES and PROC_FOLDERS that are here
    pub proc_files: Vec<String>,
    pub proc_folders: Vec<String>,
    /// Where /etc/resolv.conf leads
    pub resolv: PathBuf,
    pub gpu: Vec<GpuFile>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    Folder(PathBuf),
    File(Vec<u8>),
    Link(PathBuf),
}

/// What the graphics card's libraries ask for: a device, or a file or link of /sys or /proc made for them
#[derive(Debug, Clone, PartialEq)]
pub enum GpuFile {
    Device(PathBuf),
    File(PathBuf, Vec<u8>),
    Link(PathBuf, PathBuf),
}

impl Host {
    pub fn read(options: &Options) -> Self {
        let env = |name| std::env::var_os(name).map(PathBuf::from);
        let runtime = env("XDG_RUNTIME_DIR").unwrap_or_default();
        let etc = ETC
            .iter()
            .filter_map(|name| Some((name.to_string(), entry(&Path::new("/etc").join(name))?)))
            .collect();
        let there = |names: &[&str]| {
            names
                .iter()
                .filter(|name| Path::new("/proc").join(name).exists())
                .map(|name| name.to_string())
                .collect()
        };
        Self {
            home: env("HOME")
                .and_then(|home| fs::canonicalize(home).ok())
                .unwrap_or_default(),
            wayland: env("WAYLAND_DISPLAY").map(|name| runtime.join(name)),
            runtime,
            bus: None,
            sound: None,
            language: std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".into()),
            etc,
            proc_files: there(&PROC_FILES),
            proc_folders: there(&PROC_FOLDERS),
            resolv: fs::canonicalize("/etc/resolv.conf")
                .unwrap_or_else(|_| "/etc/resolv.conf".into()),
            gpu: if options.gpu {
                crate::gpu::files()
            } else {
                Vec::new()
            },
        }
    }
}

fn entry(path: &Path) -> Option<Entry> {
    let kind = fs::symlink_metadata(path).ok()?.file_type();
    if kind.is_symlink() {
        Some(Entry::Link(fs::read_link(path).ok()?))
    } else if kind.is_dir() {
        Some(Entry::Folder(path.into()))
    } else {
        Some(Entry::File(fs::read(path).ok()?))
    }
}

/// bubblewrap's arguments, and the bytes of the files among them, whose number is where the descriptor goes
#[derive(Debug, Default)]
pub struct Plan {
    pub args: Vec<Arg>,
    pub files: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Arg {
    Word(OsString),
    File(usize),
}

impl Plan {
    fn add<S: AsRef<OsStr>>(&mut self, words: impl IntoIterator<Item = S>) {
        self.args.extend(
            words
                .into_iter()
                .map(|word| Arg::Word(word.as_ref().into())),
        );
    }

    /// A copy. In a folder of the mask's own it is a plain file, which an app's own sandbox can bind again (the image loaders and
    /// the browsers have one). Over a file of /proc it has to be a mount, which names a deleted file and nothing of where it is from
    pub fn file(&mut self, to: impl AsRef<Path>, bytes: impl Into<Vec<u8>>, mode: &str) {
        let how = if to.as_ref().starts_with("/proc") {
            "--ro-bind-data"
        } else {
            "--file"
        };
        self.add(["--perms", mode, how]);
        self.args.push(Arg::File(self.files.len()));
        self.add([to.as_ref()]);
        self.files.push(bytes.into());
    }

    /// The last of it, after which nothing more has a place to go
    fn end(&mut self) {
        self.add(ENDING);
    }

    /// A program put beside the rest, for the probe
    pub fn program(&mut self, to: &str, bytes: Vec<u8>) {
        self.args.truncate(self.args.len() - ENDING.len());
        self.file(to, bytes, "0555");
        self.end();
    }

    fn overlay(&mut self, empty: &Path, from: &Path, to: &Path) {
        // bubblewrap's read-only overlay is of two folders at least
        self.add([
            OsStr::new("--overlay-src"),
            empty.as_os_str(),
            OsStr::new("--overlay-src"),
            from.as_os_str(),
        ]);
        self.add([OsStr::new("--ro-overlay"), to.as_os_str()]);
    }
}

/// The accounts of the masked computer
pub fn passwd() -> String {
    format!("root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000:user:{HOME}:/bin/bash\n")
}

/// `folder` is the profile's, with `home`, `work` and `empty` in it; an ephemeral launch has only `empty`
pub fn sandbox(
    options: &Options,
    identity: &Identity,
    boot_id: &str,
    host: &Host,
    folder: &Path,
) -> Plan {
    let mut plan = Plan::default();
    let empty = folder.join("empty");
    plan.add([
        "--unshare-user",
        "--uid",
        "1000",
        "--gid",
        "1000",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
    ]);
    plan.add([
        "--unshare-cgroup",
        "--hostname",
        HOSTNAME,
        "--die-with-parent",
        "--cap-drop",
        "ALL",
    ]);
    if options.net == Net::None {
        plan.add(["--unshare-net"]);
    }

    plan.overlay(&empty, Path::new("/usr"), Path::new("/usr"));
    for (link, to) in [
        ("/bin", "usr/bin"),
        ("/sbin", "usr/sbin"),
        ("/lib", "usr/lib"),
        ("/lib64", "usr/lib64"),
    ] {
        plan.add(["--symlink", to, link]);
    }
    plan.add([
        "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/run", "--tmpfs", "/tmp", "--tmpfs",
        "/var", "--dir", "/var/tmp",
    ]);
    plan.add([
        "--perms", "0700", "--dir", RUNTIME, "--dir", "/sys", "--tmpfs", "/etc",
    ]);

    for (name, entry) in &host.etc {
        let to = Path::new("/etc").join(name);
        match entry {
            Entry::Folder(from) => plan.overlay(&empty, from, &to),
            Entry::File(bytes) => plan.file(&to, bytes.clone(), "0644"),
            Entry::Link(target) => {
                plan.add([OsStr::new("--symlink"), target.as_os_str(), to.as_os_str()])
            }
        }
    }
    let made = [
        ("/etc/machine-id", format!("{}\n", identity.machine_id)),
        ("/etc/hostname", format!("{HOSTNAME}\n")),
        ("/etc/hosts", "127.0.0.1 localhost\n::1 localhost\n".into()),
        ("/etc/passwd", passwd()),
        ("/etc/group", "root:x:0:\nuser:x:1000:\n".into()),
        ("/etc/fstab", String::new()),
        ("/etc/crypttab", String::new()),
        ("/proc/cmdline", "quiet\n".into()),
        ("/proc/sys/kernel/random/boot_id", format!("{boot_id}\n")),
    ];
    for (to, text) in made {
        plan.file(to, text, "0444");
    }
    for name in &host.proc_files {
        plan.file(Path::new("/proc").join(name), "", "0444");
    }
    for name in &host.proc_folders {
        plan.add([
            OsStr::new("--tmpfs"),
            Path::new("/proc").join(name).as_os_str(),
        ]);
    }
    if options.net == Net::Isolated {
        // /etc/resolv.conf leads to systemd-resolved's file on this image: the text goes where the link does
        if host.resolv != Path::new("/etc/resolv.conf") {
            plan.add([
                OsStr::new("--symlink"),
                host.resolv.as_os_str(),
                OsStr::new("/etc/resolv.conf"),
            ]);
        }
        plan.file(&host.resolv, format!("nameserver {RESOLVER}\n"), "0444");
    } else if options.net == Net::Host {
        plan.add([
            OsStr::new("--ro-bind-try"),
            host.resolv.as_os_str(),
            OsStr::new("/etc/resolv.conf"),
        ]);
    }

    if options.profile.is_some() {
        plan.add([
            OsStr::new("--overlay-src"),
            empty.as_os_str(),
            OsStr::new("--overlay"),
        ]);
        plan.add([
            folder.join("home").as_os_str(),
            folder.join("work").as_os_str(),
            OsStr::new(HOME),
        ]);
    } else {
        plan.add(["--perms", "0700", "--tmpfs", HOME]);
    }
    for (path, read_only) in &options.shares {
        let how = if *read_only { "--ro-bind" } else { "--bind" };
        plan.add([
            OsStr::new(how),
            path.as_os_str(),
            inside(path, &host.home).as_os_str(),
        ]);
    }

    plan.add(["--clearenv"]);
    let mut set = |name: &str, value: &str| plan.add(["--setenv", name, value]);
    set("PATH", "/usr/bin");
    set("HOME", HOME);
    set("USER", "user");
    set("LOGNAME", "user");
    set("SHELL", "/bin/bash");
    set("TERM", "xterm-256color");
    set("XDG_RUNTIME_DIR", RUNTIME);
    set(
        "LANG",
        if options.strict {
            "C.UTF-8"
        } else {
            &host.language
        },
    );
    if options.strict {
        set("TZ", "UTC");
        set("LIBGL_ALWAYS_SOFTWARE", "1");
    }
    if options.gui {
        set("WAYLAND_DISPLAY", "wayland-0");
        set("XDG_SESSION_TYPE", "wayland");
        set("XDG_CURRENT_DESKTOP", "GNOME");
        set("ELECTRON_OZONE_PLATFORM_HINT", "auto");
        // dconf is not one of the names the app reaches: its settings are a file of the masked home
        set("GSETTINGS_BACKEND", "keyfile");
        // GTK 3 and 4 ask the portals for a file. Not by a /.flatpak-info here: libraries that see one have Flatpak's portal start
        // their helpers, outside the mask if it were let through, and abort when it is not (glycin, in Firefox)
        set("GTK_USE_PORTAL", "1");
        set("GDK_DEBUG", "portals");
        set(
            "DBUS_SESSION_BUS_ADDRESS",
            &format!("unix:path={RUNTIME}/bus"),
        );
    }
    if options.audio {
        set("PULSE_SERVER", &format!("unix:{RUNTIME}/pulse/native"));
    }
    if options.gui {
        if let Some(socket) = &host.wayland {
            plan.add([
                OsStr::new("--ro-bind"),
                socket.as_os_str(),
                OsStr::new(&format!("{RUNTIME}/wayland-0")),
            ]);
        }
        if let Some(socket) = &host.bus {
            plan.add([
                OsStr::new("--ro-bind"),
                socket.as_os_str(),
                OsStr::new(&format!("{RUNTIME}/bus")),
            ]);
        }
        // A file the portal gives has this path, on both sides
        let documents = host.runtime.join("doc");
        plan.add([
            OsStr::new("--bind-try"),
            documents.join("by-app").join(app_id(options)).as_os_str(),
            documents.as_os_str(),
        ]);
    }
    if options.audio
        && let Some(folder) = &host.sound
    {
        // The folder, not the socket: a server that started again has another one
        plan.add([
            OsStr::new("--ro-bind"),
            folder.as_os_str(),
            OsStr::new(&format!("{RUNTIME}/pulse")),
        ]);
    }
    for file in &host.gpu {
        match file {
            GpuFile::Device(path) => {
                plan.add([OsStr::new("--dev-bind"), path.as_os_str(), path.as_os_str()])
            }
            GpuFile::File(path, bytes) => plan.file(path, bytes.clone(), "0444"),
            GpuFile::Link(path, to) => {
                plan.add([OsStr::new("--symlink"), to.as_os_str(), path.as_os_str()])
            }
        }
    }
    plan.end();
    plan
}

/// The app's id for the portals. Two profiles are two apps to them, so a file given to one is not the other's
pub fn app_id(options: &Options) -> String {
    let profile = options.profile.as_deref().unwrap_or("ephemeral");
    format!("org.amethystora.Mask.p_{}", profile.replace('-', "_"))
}

/// The name of a launch's record beside Flatpak's own, whose names are numbers
pub fn instance(launch: u32) -> String {
    format!("amethystora-mask-{launch}")
}

pub fn flatpak_info(options: &Options, launch: u32) -> String {
    format!(
        "[Application]\nname={}\nruntime=runtime/org.amethystora.Mask/x86_64/1\n\n[Instance]\ninstance-id={}\n\n[Context]\nshared={}\n",
        app_id(options),
        instance(launch),
        if options.net == Net::None {
            ""
        } else {
            "network;"
        },
    )
}

/// The bus proxy's arguments after its address and its socket. An app reaches these portals and nothing else: not the one that
/// opens a link (it starts the usual browser, with the real identity), nor the one that starts programs (Flatpak), nor the ones
/// that say who and where the person is (Account, Location)
pub fn bus_rules() -> Vec<String> {
    let desktop = "org.freedesktop.portal.Desktop";
    let mut rules = vec!["--filter".to_string()];
    for interface in [
        "FileChooser",
        "Settings",
        "Notification",
        "Print",
        "Inhibit",
    ] {
        rules.push(format!(
            "--call={desktop}=org.freedesktop.portal.{interface}.*@/org/freedesktop/portal/desktop"
        ));
    }
    rules.push(format!(
        "--call={desktop}=org.freedesktop.DBus.Properties.*@/org/freedesktop/portal/desktop"
    ));
    rules.push(format!(
        "--call={desktop}=org.freedesktop.portal.Request.*@/org/freedesktop/portal/desktop/*"
    ));
    rules.push(format!("--broadcast={desktop}=*@/org/freedesktop/portal/*"));
    rules.push("--call=org.freedesktop.portal.Documents=org.freedesktop.portal.Documents.GetMountPoint@/org/freedesktop/portal/documents".into());
    rules
}

/// pasta's, for the namespace of the process `pid`. The app's network is the same on every masked computer but for the MAC
pub fn pasta(
    options: &Options,
    identity: &Identity,
    pid: u32,
    pid_file: &Path,
    six: bool,
) -> Vec<OsString> {
    let ports = |list: &[u16]| {
        if list.is_empty() {
            "none".to_string()
        } else {
            list.iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",")
        }
    };
    let mut args: Vec<OsString> = [
        "--config-net",
        "--quiet",
        "--ns-ifname",
        "eth0",
        "--ns-mac-addr",
        &identity.mac,
    ]
    .map(OsString::from)
    .into();
    args.extend(
        [
            "--address",
            "10.0.2.15/24",
            "--gateway",
            "10.0.2.2",
            "--dns-forward",
            RESOLVER,
        ]
        .map(OsString::from),
    );
    if six {
        args.extend(["--address", "fd00:2::15", "--gateway", "fe80::2"].map(OsString::from));
    } else {
        args.push("--ipv4-only".into());
    }
    // Nothing of this computer's loopback, in either direction, but the ports given
    args.extend(
        [
            "--no-map-gw",
            "--map-guest-addr",
            "none",
            "--no-dhcp",
            "--no-dhcpv6",
        ]
        .map(OsString::from),
    );
    args.extend(
        [
            "-t",
            "none",
            "-u",
            "none",
            "-U",
            "none",
            "-T",
            &ports(&options.ports),
        ]
        .map(OsString::from),
    );
    // SELinux does not let pasta watch the namespace's folder: the keeper ends it
    args.extend(["--no-netns-quit".into(), "--pid".into(), pid_file.into()]);
    args.extend(["--userns".into(), format!("/proc/{pid}/ns/user").into()]);
    args.extend(["--netns".into(), format!("/proc/{pid}/ns/net").into()]);
    args
}

/// The firewall of an isolated network, loaded before the app starts. The resolver's address and the wide world are open; private
/// networks are not, nor is any network this computer is on, whose addresses may be public ones (IPv6)
pub fn firewall(near: &[(IpAddr, u8)]) -> String {
    let mut four = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3".to_string();
    let mut six = "::/8, 64:ff9b:1::/48, fc00::/7, fe80::/10, ff00::/8".to_string();
    for (address, length) in near.iter().filter(|(address, _)| !address.is_loopback()) {
        let set = if address.is_ipv4() {
            &mut four
        } else {
            &mut six
        };
        set.push_str(&format!(", {address}/{length}"));
    }
    format!(
        "table inet mask {{
 set four {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {four} }} }}
 set six {{ type ipv6_addr; flags interval; auto-merge; elements = {{ {six} }} }}
 chain out {{
  type filter hook output priority 0; policy drop;
  oifname \"lo\" accept
  ip daddr {RESOLVER} meta l4proto {{ tcp, udp }} th dport 53 accept
  icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} accept
  ip daddr @four reject
  ip6 daddr @six reject
  accept
 }}
}}
"
    )
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
