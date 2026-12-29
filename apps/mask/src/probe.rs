//! The gate's first half: outside, what names this computer is collected; inside, on a mask like any app's, all of what an app
//! may read is searched for it, and the network and the bus are tried. The values go in on a pipe and are never printed.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::plan::{Net, Options};
use crate::run;

const PROBE: &str = "/run/amethystora-mask-probe";
/// Every folder with something of the computer in it. /usr is the image's, the same for everybody
const PLACES: [&str; 8] = [
    "/proc", "/sys", "/etc", "/run", "/dev", "/var", "/tmp", "/home",
];
/// More than any file of /proc and /sys that says something
const MOST: u64 = 4 << 20;
const PATIENCE: Duration = Duration::from_secs(2);
/// Names the bus would start a program by, or say who the person is, if the app reached them
const WAYS_OUT: [(&str, &str, &str); 9] = [
    (
        "org.freedesktop.portal.Flatpak",
        "/org/freedesktop/portal/Flatpak",
        "org.freedesktop.portal.Flatpak.Spawn",
    ),
    (
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.OpenURI.OpenURI",
    ),
    (
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Account.GetUserInformation",
    ),
    (
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Location.CreateSession",
    ),
    (
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.DynamicLauncher.Launch",
    ),
    (
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager.StartTransientUnit",
    ),
    (
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus.StartServiceByName",
    ),
    (
        "org.gnome.Shell",
        "/org/gnome/Shell",
        "org.gnome.Shell.Eval",
    ),
    (
        "org.freedesktop.secrets",
        "/org/freedesktop/secrets",
        "org.freedesktop.Secret.Service.OpenSession",
    ),
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Value {
    kind: String,
    bytes: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Asked {
    values: Vec<Value>,
    /// A port only this computer's loopback answers, and one that --host-port gave
    closed: u16,
    given: Option<u16>,
    /// This computer's own addresses, and its router's
    addresses: Vec<IpAddr>,
    isolated: bool,
    host: bool,
    gui: bool,
}

fn text(path: impl AsRef<Path>) -> Option<String> {
    Some(fs::read_to_string(path).ok()?.trim().to_string()).filter(|text| !text.is_empty())
}

fn names(folder: &str) -> Vec<PathBuf> {
    fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .collect()
}

/// A value that many computers have says nothing, and would be found everywhere
fn telling(text: &str) -> bool {
    let common = [
        "localhost",
        "default string",
        "system product name",
        "to be filled by o.e.m.",
        "not specified",
        "user",
        "root",
    ];
    let zeros = text
        .bytes()
        .all(|b| matches!(b, b'0' | b':' | b'-' | b'.' | b' '));
    text.len() >= 4 && !zeros && !common.contains(&text.to_lowercase().as_str())
}

fn collect() -> Vec<Value> {
    let mut found: BTreeSet<(String, Vec<u8>)> = BTreeSet::new();
    let mut add = |kind: &str, text: Option<String>| {
        for text in text.into_iter().filter(|text| telling(text)) {
            // A UUID and an address are written with their marks or without, in either case
            if matches!(kind, "id" | "address" | "serial") {
                let bare: String = text.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
                if bare.len() >= 8 {
                    found.insert((kind.into(), bare.to_lowercase().into()));
                }
                found.insert((kind.into(), text.to_uppercase().into()));
                found.insert((kind.into(), text.to_lowercase().into()));
            }
            found.insert((kind.into(), text.into()));
        }
    };
    add("id", text("/etc/machine-id"));
    add("id", text("/var/lib/dbus/machine-id"));
    add("id", text("/proc/sys/kernel/random/boot_id"));
    add("hostname", text("/proc/sys/kernel/hostname"));
    add("account", std::env::var("USER").ok());
    add("home", std::env::var("HOME").ok());
    for folder in ["/dev/disk/by-uuid", "/dev/disk/by-partuuid"] {
        for path in names(folder) {
            add(
                "id",
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned()),
            );
        }
    }
    for link in names("/sys/class/net") {
        // The machine's cards, not a bridge or a tunnel that anybody's has
        if link.join("device").exists() {
            add("address", text(link.join("address")));
        }
    }
    for disk in names("/sys/block") {
        for file in [
            "device/serial",
            "device/wwid",
            "wwid",
            "serial",
            "device/vpd_pg80",
        ] {
            let serial = fs::read(disk.join(file)).ok().map(|bytes| {
                String::from_utf8_lossy(&bytes)
                    .chars()
                    .filter(|c| c.is_ascii_graphic() || *c == ' ')
                    .collect::<String>()
                    .trim()
                    .to_string()
            });
            add("serial", serial);
        }
    }
    for what in ["sinks", "sources"] {
        // `number name driver format state`, and a name has the device's model and serial in it
        for line in pactl(&["list", "short", what]).unwrap_or_default().lines() {
            add("sound device", line.split('\t').nth(1).map(String::from));
        }
    }
    for field in names("/sys/class/dmi/id")
        .iter()
        .filter(|path| path.is_file())
    {
        add("dmi", text(field).filter(|text| text.len() >= 6));
    }
    let mut values: Vec<Value> = found
        .into_iter()
        .map(|(kind, bytes)| Value { kind, bytes })
        .collect();
    for screen in names("/sys/class/drm") {
        // Its maker, model, serial and week of making, as the EDID has them
        if let Some(part) = fs::read(screen.join("edid"))
            .ok()
            .and_then(|edid| edid.get(8..18).map(<[u8]>::to_vec))
        {
            values.push(Value {
                kind: "screen".into(),
                bytes: part,
            });
        }
    }
    values
}

pub fn outside(mut options: Options) -> Result<i32, String> {
    let bad = |error: io::Error| format!("the probe: {error}");
    let closed = TcpListener::bind("127.0.0.1:0").map_err(bad)?;
    let given = match options.net {
        Net::Isolated => Some(TcpListener::bind("127.0.0.1:0").map_err(bad)?),
        _ => None,
    };
    let port = |listener: &TcpListener| {
        listener
            .local_addr()
            .map(|address| address.port())
            .map_err(bad)
    };
    let asked = Asked {
        values: collect(),
        closed: port(&closed)?,
        given: given.as_ref().map(port).transpose()?,
        addresses: addresses(),
        isolated: options.net == Net::Isolated,
        host: options.net == Net::Host,
        gui: options.gui,
    };
    options.ports.extend(asked.given);
    options.command = [PROBE, "look"].map(OsString::from).into();
    let program = fs::read("/proc/self/exe").map_err(bad)?;
    let words = serde_json::to_vec(&asked).map_err(|error| error.to_string())?;
    println!("looking for {} values", asked.values.len());
    run::launch(&options, Some(words), |plan| plan.program(PROBE, program))
}

/// This computer's own addresses and its routers'
fn addresses() -> Vec<IpAddr> {
    let said = |what: &[&str]| -> Vec<serde_json::Value> {
        Command::new("/usr/sbin/ip")
            .arg("-json")
            .args(what)
            .output()
            .ok()
            .and_then(|out| serde_json::from_slice(&out.stdout).ok())
            .unwrap_or_default()
    };
    let own = said(&["address"]);
    let own = own
        .iter()
        .filter_map(|link| link["addr_info"].as_array())
        .flatten()
        .filter_map(|one| one["local"].as_str());
    let routes = said(&["route", "show", "default"]);
    let routers = routes.iter().filter_map(|route| route["gateway"].as_str());
    let mut all: Vec<IpAddr> = own
        .chain(routers)
        .filter_map(|text| text.parse().ok())
        .collect();
    all.retain(|address: &IpAddr| !address.is_loopback());
    all
}

pub fn inside() -> Result<i32, String> {
    let mut words = Vec::new();
    io::stdin()
        .read_to_end(&mut words)
        .map_err(|error| error.to_string())?;
    let asked: Asked = serde_json::from_slice(&words).map_err(|error| error.to_string())?;
    let mut found = BTreeSet::new();
    let mut looked = 0;
    for place in PLACES {
        search(Path::new(place), &asked.values, &mut found, &mut looked, 0);
    }
    for (name, value) in std::env::vars_os() {
        for kind in held(value.as_bytes(), &asked.values) {
            found.insert(format!("{kind} in ${}", name.to_string_lossy()));
        }
    }
    // The kernel says the network cards' addresses over a socket too, which no file shows
    if let Ok(said) = Command::new("/usr/sbin/ip")
        .args(["-json", "link"])
        .output()
    {
        for kind in held(&said.stdout, &asked.values) {
            found.insert(format!("{kind} in what `ip link` says"));
        }
    }
    // Under --net host this computer's network is given on purpose, and so are its ports
    if !asked.host {
        found.extend(network(&asked));
    }
    if asked.gui {
        found.extend(bus());
    }
    if std::env::var_os("PULSE_SERVER").is_some() {
        found.extend(sound(&asked.values));
    }
    for line in &found {
        println!("FOUND {line}");
    }
    println!("{looked} files looked at, {} findings", found.len());
    Ok(i32::from(!found.is_empty()))
}

/// The kinds of value in `bytes`, in one pass: the values are looked at only where their first byte is
fn held<'a>(bytes: &[u8], values: &'a [Value]) -> BTreeSet<&'a str> {
    let mut first = [false; 256];
    for value in values {
        if let Some(byte) = value.bytes.first() {
            first[usize::from(*byte)] = true;
        }
    }
    let mut found = BTreeSet::new();
    for at in (0..bytes.len()).filter(|at| first[usize::from(bytes[*at])]) {
        let rest = &bytes[at..];
        found.extend(
            values
                .iter()
                .filter(|value| !value.bytes.is_empty() && rest.starts_with(&value.bytes))
                .map(|value| value.kind.as_str()),
        );
    }
    found
}

/// A number in a path is another process every time: the finding is the same one
fn shown(path: &Path) -> String {
    path.iter()
        .map(|part| {
            let part = part.to_string_lossy();
            if part.bytes().all(|b| b.is_ascii_digit()) {
                "N".into()
            } else {
                part
            }
        })
        .collect::<Vec<_>>()
        .join("/")
        .replacen("//", "/", 1)
}

fn search(
    folder: &Path,
    values: &[Value],
    found: &mut BTreeSet<String>,
    looked: &mut usize,
    depth: usize,
) {
    let me = std::process::id().to_string();
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let (path, name) = (entry.path(), entry.file_name());
        for kind in held(name.as_bytes(), values) {
            // The name itself holds the value: say where, not what
            found.insert(format!(
                "{kind} in the name of an entry of {}",
                shown(folder)
            ));
        }
        let Ok(what) = entry.file_type() else {
            continue;
        };
        if what.is_symlink() {
            if let Ok(to) = fs::read_link(&path) {
                for kind in held(to.as_os_str().as_bytes(), values) {
                    found.insert(format!("{kind} in the link {}", shown(&path)));
                }
            }
        } else if what.is_dir() {
            // This process holds the values itself
            let own = folder == Path::new("/proc") && name.to_string_lossy() == me;
            if !own && depth < 40 {
                search(&path, values, found, looked, depth + 1);
            }
        } else if what.is_file() {
            // Without waiting: some files of /proc answer only when something happens
            let opened = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(&path);
            let Ok(file) = opened else { continue };
            *looked += 1;
            for kind in held(&content(file), values) {
                found.insert(format!("{kind} in {}", shown(&path)));
            }
        }
    }
}

fn content(file: File) -> Vec<u8> {
    let mut bytes = Vec::new();
    // What was read before an error counts
    let _ = file.take(MOST).read_to_end(&mut bytes);
    bytes
}

fn answers(address: impl Into<SocketAddr>) -> bool {
    TcpStream::connect_timeout(&address.into(), PATIENCE).is_ok()
}

fn network(asked: &Asked) -> Vec<String> {
    let mut found = Vec::new();
    let local: IpAddr = [127, 0, 0, 1].into();
    if answers((local, asked.closed)) {
        found.push("a port of this computer's that was not given answers".into());
    }
    let tried: Vec<_> = asked
        .addresses
        .iter()
        .flat_map(|address| [asked.closed, 53, 80, 443, 631].map(|port| (*address, port)))
        .chain([([10, 0, 2, 2].into(), asked.closed)])
        .collect();
    let reached = std::thread::scope(|scope| {
        let all: Vec<_> = tried
            .iter()
            .map(|at| scope.spawn(|| answers(*at)))
            .collect();
        all.into_iter().any(|one| one.join().unwrap_or(false))
    });
    if reached {
        found.push("this computer or its router answers".into());
    }
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let listening = |port: &str| {
            u16::from_str_radix(port, 16)
                .ok()
                .filter(|port| Some(*port) != asked.given)
        };
        let ports = fs::read_to_string(table).unwrap_or_default();
        let others = ports
            .lines()
            .skip(1)
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|words| words.get(3) == Some(&"0A"))
            .filter_map(|words| listening(words[1].rsplit(':').next()?))
            .count();
        if others > 0 {
            found.push(format!("{others} listening ports in {table}"));
        }
    }
    let abstract_sockets = fs::read_to_string("/proc/net/unix").unwrap_or_default();
    if abstract_sockets.lines().any(|line| line.contains(" @")) {
        found.push("abstract sockets of this computer's".into());
    }
    let resolves = || {
        ("fedoraproject.org", 443)
            .to_socket_addrs()
            .ok()
            .map(|mut all| all.any(answers))
    };
    if asked.isolated {
        if !asked.given.is_some_and(|port| answers((local, port))) {
            found.push("the port that was given does not answer".into());
        }
        match resolves() {
            Some(true) => {}
            Some(false) => found.push("the wide network does not answer".into()),
            None => found.push("names do not resolve".into()),
        }
    } else if resolves().is_some() {
        found.push("a name resolves without a network".into());
    }
    found
}

fn pactl(args: &[&str]) -> Option<String> {
    let said = Command::new("/usr/bin/pactl").args(args).output().ok()?;
    said.status
        .success()
        .then(|| String::from_utf8_lossy(&said.stdout).into_owned())
}

/// This computer's sound server says who runs it, on which computer, and its devices with their serials, and loads modules for
/// whoever asks. The app's own must do none of it
fn sound(values: &[Value]) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(module) = pactl(&["load-module", "module-null-sink"]) {
        pactl(&["unload-module", module.trim()]);
        found.push("the sound server loads a module for the app".into());
    }
    for (what, args) in [("info", &["info"][..]), ("list", &["list"][..])] {
        match pactl(args) {
            Some(said) => {
                found.extend(
                    held(said.as_bytes(), values)
                        .into_iter()
                        .map(|kind| format!("{kind} in what `pactl {what}` says")),
                );
            }
            None => found.push(format!("the sound server does not answer `pactl {what}`")),
        }
    }
    found
}

fn bus() -> Vec<String> {
    let mut found = Vec::new();
    // Refusals mean something only on a bus that works
    let settings = [
        "org.freedesktop.portal.Settings.ReadOne",
        "org.freedesktop.appearance",
        "color-scheme",
    ];
    let works = Command::new("/usr/bin/gdbus")
        .args([
            "call",
            "--session",
            "--timeout",
            "10",
            "--dest",
            "org.freedesktop.portal.Desktop",
        ])
        .args([
            "--object-path",
            "/org/freedesktop/portal/desktop",
            "--method",
        ])
        .args(settings)
        .output();
    if !works.is_ok_and(|said| said.status.success()) {
        found.push("the settings portal does not answer".into());
    }
    for (name, path, method) in WAYS_OUT {
        let said = Command::new("/usr/bin/gdbus")
            .args([
                "call",
                "--session",
                "--timeout",
                "3",
                "--dest",
                name,
                "--object-path",
                path,
                "--method",
                method,
            ])
            .output();
        let Ok(said) = said else {
            found.push("the bus could not be tried: no gdbus".into());
            break;
        };
        let error = String::from_utf8_lossy(&said.stderr);
        // Refused by the proxy, or no such name for this app. Any other answer came from the service itself
        let refused = [
            "org.freedesktop.DBus.Error.ServiceUnknown",
            "org.freedesktop.DBus.Error.AccessDenied",
            "org.freedesktop.DBus.Error.NameHasNoOwner",
        ];
        if said.status.success() || !refused.iter().any(|word| error.contains(word)) {
            found.push(format!("the bus lets {method} through"));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_found_in_a_name_a_link_and_a_file() {
        let folder = std::env::temp_dir().join(format!("mask-probe-{}", std::process::id()));
        fs::create_dir_all(folder.join("7/telltale-9")).unwrap();
        fs::write(folder.join("7/file"), b"\0\0telltale\0").unwrap();
        std::os::unix::fs::symlink("/x/telltale", folder.join("link")).unwrap();
        fs::write(folder.join("clean"), "tell tale").unwrap();
        let values = [Value {
            kind: "serial".into(),
            bytes: b"telltale".to_vec(),
        }];
        let (mut found, mut looked) = (BTreeSet::new(), 0);
        search(&folder, &values, &mut found, &mut looked, 0);
        assert_eq!((found.len(), looked), (3, 2), "{found:?}");
        assert!(
            found.iter().any(|line| line.ends_with("/N/file")),
            "{found:?}"
        );
        assert!(
            !found.iter().any(|line| line.contains("telltale")),
            "{found:?}"
        );
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn what_every_computer_has_is_not_looked_for() {
        for word in [
            "",
            "abc",
            "00:00:00:00:00:00",
            "Default string",
            "localhost",
            "user",
        ] {
            assert!(!telling(word), "{word}");
        }
        assert!(telling("a4f1"));
    }
}
