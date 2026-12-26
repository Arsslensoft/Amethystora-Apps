//! `share`: one loopback port of this computer, shown to a phone on the same network while the command runs, over plain HTTP (a
//! phone does not trust this machine's own certificates). The firewall is opened by `amethystora-hardening hold-port dev-share`,
//! which asks an administrator, keeps the rule only while this program holds its pipe, and narrows it to a paired phone's address
//! when there is exactly one. The forwarder listens on the address of the link the computer is connected through, lets in only the
//! addresses the firewall was opened to, and stops when Enter is pressed, the network changes, or the time is up.

use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::names;
use crate::relay;
use crate::text::{clean, tr, trf};

/// The port the forwarder listens on, one of hold-port's own list
pub const PORT: u16 = 44597;
const HARDENING: &str = "/usr/libexec/amethystora-hardening";
/// Root's door, by its full path: never found through the PATH, which is the account's (audit 2026-12-23, E-2)
const PKEXEC: &str = "/usr/bin/pkexec";
const MOST_CONNECTIONS: usize = 64;
const IDLE: Duration = Duration::from_secs(10 * 60);
/// hold-port's own limit for dev-share
const LONGEST: Duration = Duration::from_secs(14700);
const A_PASSWORD: Duration = Duration::from_secs(180);
const DEVICE: &str = "org.amethystora.Connect.Device";

#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    pub iface: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
}

/// An IPv4 network, as the firewall rules are written with
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Net {
    address: Ipv4Addr,
    prefix: u8,
}

impl Net {
    pub fn parse(text: &str) -> Option<Net> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, prefix.parse().ok()?),
            None => (text, 32),
        };
        (prefix <= 32).then_some(Net {
            address: address.parse().ok()?,
            prefix,
        })
    }

    pub fn holds(&self, other: Ipv4Addr) -> bool {
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.prefix))
            .unwrap_or(0);
        u32::from(self.address) & mask == u32::from(other) & mask
    }
}

fn interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        && !name.starts_with('-')
}

fn said(command: &mut Command) -> Option<String> {
    let done = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    done.status
        .success()
        .then(|| String::from_utf8_lossy(&done.stdout).into_owned())
}

/// The interface of the default route, from `ip -j route show default`
pub fn default_interface(json: &str) -> Option<String> {
    let routes: Value = serde_json::from_str(json).ok()?;
    routes
        .as_array()?
        .iter()
        .find_map(|route| route["dev"].as_str())
        .filter(|dev| interface(dev))
        .map(str::to_string)
}

/// The interface's first global IPv4 address, from `ip -j -4 addr show dev IFACE`
pub fn address_of(json: &str, iface: &str) -> Option<Link> {
    let shown: Value = serde_json::from_str(json).ok()?;
    let info = shown
        .as_array()?
        .iter()
        .flat_map(|link| link["addr_info"].as_array().into_iter().flatten())
        .find(|info| info["family"] == "inet" && info["scope"] == "global")?;
    Some(Link {
        iface: iface.to_string(),
        address: info["local"].as_str()?.parse().ok()?,
        prefix: u8::try_from(info["prefixlen"].as_u64()?)
            .ok()
            .filter(|&p| p <= 32)?,
    })
}

fn link() -> Option<Link> {
    let iface = default_interface(&said(
        Command::new("/usr/bin/ip").args(["-j", "route", "show", "default"]),
    )?)?;
    address_of(
        &said(Command::new("/usr/bin/ip").args(["-j", "-4", "addr", "show", "dev", &iface]))?,
        &iface,
    )
}

#[derive(Debug, Clone, PartialEq)]
pub struct Phone {
    pub path: String,
    pub name: String,
    pub address: Ipv4Addr,
    pub takes_links: bool,
}

/// One phone from `busctl --json=short get-property PATH Device Paired Connected Type Name Address Features`: paired, connected, a
/// phone or a tablet, at an IPv4 address inside the link's network
pub fn phone(path: &str, properties: &str, link: &Link) -> Option<Phone> {
    let values: Vec<Value> = properties
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .map(|v| v["data"].clone())
        .collect();
    let [paired, connected, kind, name, address, features] = values.try_into().ok()?;
    if paired != true || connected != true || !matches!(kind.as_str()?, "phone" | "tablet") {
        return None;
    }
    let address = match address.as_str()?.parse::<SocketAddr>().ok()?.ip() {
        IpAddr::V4(address) => address,
        IpAddr::V6(address) => address.to_ipv4_mapped()?,
    };
    let takes_links = features.as_array()?.iter().any(|f| f == "share");
    Net {
        address: link.address,
        prefix: link.prefix,
    }
    .holds(address)
    .then(|| Phone {
        path: path.to_string(),
        name: clean(name.as_str().unwrap_or("")),
        address,
        takes_links,
    })
}

fn device_path(path: &str) -> bool {
    path.strip_prefix("/org/amethystora/Connect/Device/")
        .is_some_and(|id| {
            (1..=64).contains(&id.len())
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

fn busctl() -> Command {
    let mut command = Command::new("/usr/bin/busctl");
    command.args(["--user", "--auto-start=no", "--timeout=5", "--json=short"]);
    command
}

/// The phones the phone link knows on this network; none when it is off
fn phones(link: &Link) -> Vec<Phone> {
    let Some(listed) = said(busctl().args([
        "call",
        "org.amethystora.Connect",
        "/org/amethystora/Connect",
        "org.amethystora.Connect",
        "GetDevices",
    ])) else {
        return Vec::new();
    };
    let paths: Vec<String> = serde_json::from_str::<Value>(&listed)
        .ok()
        .and_then(|v| {
            v["data"][0].as_array().map(|a| {
                a.iter()
                    .filter_map(|p| p.as_str().map(str::to_string))
                    .collect()
            })
        })
        .unwrap_or_default();
    paths
        .iter()
        .filter(|path| device_path(path))
        .take(16)
        .filter_map(|path| {
            let properties = said(busctl().args([
                "get-property",
                "org.amethystora.Connect",
                path,
                DEVICE,
                "Paired",
                "Connected",
                "Type",
                "Name",
                "Address",
                "Features",
            ]))?;
            phone(path, &properties, link)
        })
        .collect()
}

/// The helper's one line, "open IFACE CIDR...", for this interface
pub fn opened(line: &str, iface: &str) -> Option<Vec<Net>> {
    let mut words = line.split_ascii_whitespace();
    if words.next() != Some("open") || words.next() != Some(iface) {
        return None;
    }
    let nets: Vec<Net> = words.filter_map(Net::parse).collect();
    (!nets.is_empty()).then_some(nets)
}

static SIGNALLED: AtomicI32 = AtomicI32::new(-1);

extern "C" fn signalled(_: libc::c_int) {
    let fd = SIGNALLED.load(Ordering::Relaxed);
    // SAFETY: write is async-signal-safe, and the descriptor is a pipe that stays open for the program's life
    unsafe { libc::write(fd, b"x".as_ptr().cast(), 1) };
}

/// A pipe that becomes readable on Ctrl+C, a closed terminal or a stop
fn signals() -> io::Result<OwnedFd> {
    let mut ends = [0; 2];
    // SAFETY: the array takes the two descriptors pipe2 returns
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    SIGNALLED.store(ends[1], Ordering::Relaxed);
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only writes to a pipe
        unsafe {
            libc::signal(
                signal,
                signalled as extern "C" fn(libc::c_int) as libc::sighandler_t,
            )
        };
    }
    // SAFETY: the descriptor is new and owned from here
    Ok(unsafe { OwnedFd::from_raw_fd(ends[0]) })
}

/// The kernel's word that a link or an address changed
fn route_events() -> io::Result<OwnedFd> {
    // SAFETY: a netlink socket, closed by the OwnedFd
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: owned from here
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: a zeroed sockaddr_nl is valid
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as u16;
    address.nl_groups =
        (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV4_ROUTE) as u32;
    // SAFETY: the address and its length are of the same local
    if unsafe {
        libc::bind(
            fd,
            (&raw const address).cast(),
            std::mem::size_of_val(&address) as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

/// Whether the netlink messages say the address of interface `index` was taken away, or the interface went
pub fn took_away(mut buffer: &[u8], index: u32) -> bool {
    while buffer.len() >= 16 {
        let length = u32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
        let kind = u16::from_ne_bytes([buffer[4], buffer[5]]);
        if length < 16 || length > buffer.len() {
            return false;
        }
        // ifaddrmsg and ifinfomsg both hold the index at the fifth byte of their body
        if (kind == libc::RTM_DELADDR || kind == libc::RTM_DELLINK) && length >= 24 {
            let at = &buffer[20..24];
            if u32::from_ne_bytes([at[0], at[1], at[2], at[3]]) == index {
                return true;
            }
        }
        buffer = &buffer[((length + 3) & !3).min(buffer.len())..];
    }
    false
}

fn drain(fd: RawFd, index: u32) -> bool {
    let mut buffer = [0u8; 8192];
    let mut gone = false;
    loop {
        // SAFETY: the buffer is as long as the length says
        let got = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        if got <= 0 {
            // ENOBUFS: messages were lost, so what happened is not known and the share ends
            return gone
                || (got < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOBUFS));
        }
        gone |= took_away(&buffer[..got as usize], index);
    }
}

struct Held {
    child: Child,
    line: String,
}

impl Drop for Held {
    fn drop(&mut self) {
        // Closing its standard input is what takes the rules away; it is root's process, so it is not signalled
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

/// The root helper that opens the firewall. A password may be asked: Ctrl+C or three minutes ends the wait.
fn hold(only: Option<Ipv4Addr>, stop: RawFd) -> Result<Held, String> {
    let mut command = Command::new(PKEXEC);
    command.args([HARDENING, "hold-port", "dev-share"]);
    if let Some(only) = only {
        command.args(["--only", &only.to_string()]);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| tr("The firewall could not be asked."))?;
    let out = child
        .stdout
        .take()
        .ok_or_else(|| tr("The firewall could not be asked."))?;
    let fd = out.as_raw_fd();
    let mut held = Held {
        child,
        line: String::new(),
    };
    let end = Instant::now() + A_PASSWORD;
    loop {
        let left = end
            .checked_duration_since(Instant::now())
            .ok_or_else(|| tr("The firewall was not opened in time, so nothing is shared."))?;
        let mut polled = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stop,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: the array is two long, as said
        unsafe {
            libc::poll(
                polled.as_mut_ptr(),
                2,
                i32::try_from(left.as_millis()).unwrap_or(i32::MAX),
            )
        };
        if polled[1].revents != 0 {
            return Err(tr("Stopped before the share was opened."));
        }
        if polled[0].revents != 0 {
            break;
        }
    }
    // The helper writes its one line whole, and then only reads
    BufReader::new(out)
        .read_line(&mut held.line)
        .map_err(|_| tr("The firewall could not be opened, so nothing is shared."))?;
    Ok(held)
}

/// What a framework the folder's project uses needs, so that it answers to this address
pub fn hint(folder: &std::path::Path, address: Ipv4Addr) -> Option<String> {
    let address = address.to_string();
    if folder.join("manage.py").is_file() {
        return Some(trf(
            "This looks like Django: add {address} to ALLOWED_HOSTS, or it refuses the phone.",
            &[("address", &address)],
        ));
    }
    let package = folder.join("package.json");
    let small = std::fs::symlink_metadata(&package)
        .ok()
        .filter(|m| m.is_file() && m.len() < 1 << 20)?;
    let text = std::fs::read_to_string(package)
        .ok()
        .filter(|_| small.len() > 0)?;
    text.contains("\"next\"").then(|| trf("This looks like Next.js: if its scripts are refused, add {address} to allowedDevOrigins.", &[("address", &address)]))
}

fn let_in(peer: IpAddr, allowed: &[Net]) -> bool {
    matches!(peer, IpAddr::V4(peer) if allowed.iter().any(|net| net.holds(peer)))
}

fn carry(mut client: TcpStream, port: u16) {
    let Ok(mut up) = relay::upstream(port) else {
        return;
    };
    if client.set_nonblocking(true).is_ok() && up.set_nonblocking(true).is_ok() {
        let _ = relay::relay(&mut client, &mut up, &[], IDLE);
    }
}

fn say(text: &str) {
    println!("{text}");
    let _ = io::stdout().flush();
}

/// `share [--network] PORT`
pub fn run(args: &[String]) -> Result<(), String> {
    let mut everyone = false;
    let mut port = None;
    for arg in args {
        match arg.as_str() {
            "--network" => everyone = true,
            word if port.is_none() => port = names::port(word).filter(|&p| p != PORT),
            _ => return Err("usage: ame dev share [--network] PORT".into()),
        }
    }
    let port = port.ok_or("usage: ame dev share [--network] PORT")?;
    relay::upstream(port).map_err(|_| {
        trf(
            "Nothing listens on port {port} of this computer. Start your server first.",
            &[("port", &port.to_string())],
        )
    })?;
    let link = link().ok_or_else(|| {
        tr("This computer is not on a network, so there is nothing to share over.")
    })?;
    let phones = if everyone { Vec::new() } else { phones(&link) };
    let only = match phones.as_slice() {
        [one] => Some(one.address),
        _ => None,
    };
    let stop = signals().map_err(|error| error.to_string())?;
    let events = route_events().map_err(|error| error.to_string())?;
    // SAFETY: the name is a C string of the interface's
    let index = std::ffi::CString::new(link.iface.as_str())
        .map(|name| unsafe { libc::if_nametoindex(name.as_ptr()) })
        .unwrap_or(0);
    let listener = TcpListener::bind(SocketAddrV4::new(link.address, PORT)).map_err(|_| {
        trf(
            "Port {port} is taken on this computer: is another share running?",
            &[("port", &PORT.to_string())],
        )
    })?;
    listener
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    let mut held = hold(only, stop.as_raw_fd())?;
    let mut allowed = opened(&held.line, &link.iface)
        .ok_or_else(|| tr("The firewall could not be opened, so nothing is shared."))?;
    if let Some(only) = only {
        allowed = vec![Net {
            address: only,
            prefix: 32,
        }];
    }
    let url = format!("http://{}:{PORT}/", link.address);
    say("");
    say(&trf(
        "Open {url} on your phone. This is plain HTTP, for this network only.",
        &[("url", &url)],
    ));
    match phones.as_slice() {
        [one] => say(&trf("Only {phone} can open it.", &[("phone", &one.name)])),
        [] if !everyone => say(&tr(
            "No paired phone is connected here, so any device on this network can open it.",
        )),
        _ => say(&tr("Any device on this network can open it.")),
    }
    for one in phones.iter().filter(|p| p.takes_links) {
        let _ = said(busctl().args([
            "call",
            "org.amethystora.Connect",
            &one.path,
            DEVICE,
            "SendUrl",
            "s",
            &url,
        ]));
        say(&trf("Sent the link to {phone}.", &[("phone", &one.name)]));
    }
    let _ = Command::new("/usr/bin/qrencode")
        .args(["-t", "ANSIUTF8", "-m", "2", "--", &url])
        .stdin(Stdio::null())
        .status();
    if let Some(hint) = std::env::current_dir()
        .ok()
        .and_then(|folder| hint(&folder, link.address))
    {
        say(&hint);
    }
    say(&tr("Press Enter to stop."));

    let open = Arc::new(AtomicUsize::new(0));
    let end = Instant::now() + LONGEST;
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        let mut polled = [
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: 0,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stop.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: events.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: the array is four long, as said
        let ready = unsafe {
            libc::poll(
                polled.as_mut_ptr(),
                4,
                i32::try_from(left.as_millis()).unwrap_or(i32::MAX),
            )
        };
        if ready < 0 {
            continue;
        }
        if polled[1].revents != 0 || polled[2].revents != 0 {
            break;
        }
        if polled[3].revents != 0 && drain(events.as_raw_fd(), index) {
            say(&tr("The network changed, so the share is closed."));
            break;
        }
        // The helper ending (its own time limit, or it was stopped) means the firewall is closed
        if held.child.try_wait().is_ok_and(|status| status.is_some()) {
            break;
        }
        if polled[0].revents != 0
            && let Ok((client, peer)) = listener.accept()
            && let_in(peer.ip(), &allowed)
            && open.load(Ordering::Relaxed) < MOST_CONNECTIONS
        {
            open.fetch_add(1, Ordering::Relaxed);
            let theirs = open.clone();
            let spawned = std::thread::Builder::new()
                .stack_size(128 * 1024)
                .spawn(move || {
                    carry(client, port);
                    theirs.fetch_sub(1, Ordering::Relaxed);
                });
            if spawned.is_err() {
                open.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
    drop(held);
    say(&tr("Closed: the firewall is as it was."));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link() -> Link {
        Link {
            iface: "wlp2s0".into(),
            address: "192.168.1.20".parse().unwrap(),
            prefix: 24,
        }
    }

    #[test]
    fn root_is_asked_by_its_full_path() {
        assert_eq!(PKEXEC, "/usr/bin/pkexec");
    }

    #[test]
    fn the_link_comes_from_ips_own_answers() {
        assert_eq!(
            default_interface(r#"[{"dst":"default","dev":"wlp2s0"}]"#),
            Some("wlp2s0".into())
        );
        assert_eq!(default_interface(r#"[{"dev":"-x"}]"#), None);
        assert_eq!(default_interface("garbage"), None);
        let shown = r#"[{"addr_info":[{"family":"inet","local":"169.254.1.1","prefixlen":16,"scope":"link"},{"family":"inet","local":"192.168.1.20","prefixlen":24,"scope":"global"}]}]"#;
        assert_eq!(address_of(shown, "wlp2s0"), Some(link()));
        assert_eq!(address_of("[]", "wlp2s0"), None);
    }

    fn properties(paired: bool, address: &str, kind: &str) -> String {
        format!(
            "{{\"type\":\"b\",\"data\":{paired}}}\n{{\"type\":\"b\",\"data\":true}}\n{{\"type\":\"s\",\"data\":\"{kind}\"}}\n{{\"type\":\"s\",\"data\":\"Pixel\\u001b[2J\"}}\n{{\"type\":\"s\",\"data\":\"{address}\"}}\n{{\"type\":\"as\",\"data\":[\"share\"]}}\n"
        )
    }

    #[test]
    fn only_a_paired_phone_on_this_network_narrows_the_rule() {
        let found = phone(
            "/p",
            &properties(true, "192.168.1.33:1716", "phone"),
            &link(),
        )
        .unwrap();
        assert_eq!(found.address, "192.168.1.33".parse::<Ipv4Addr>().unwrap());
        assert_eq!(found.name, "Pixel[2J");
        assert!(found.takes_links);
        assert_eq!(
            phone(
                "/p",
                &properties(false, "192.168.1.33:1716", "phone"),
                &link()
            ),
            None
        );
        assert_eq!(
            phone("/p", &properties(true, "10.0.0.2:1716", "phone"), &link()),
            None
        );
        assert_eq!(
            phone(
                "/p",
                &properties(true, "192.168.1.33:1716", "desktop"),
                &link()
            ),
            None
        );
        assert_eq!(phone("/p", &properties(true, "", "phone"), &link()), None);
        assert_eq!(phone("/p", "{}", &link()), None);
        assert!(device_path("/org/amethystora/Connect/Device/ab_12"));
        assert!(!device_path("/org/amethystora/Connect/Device/../x"));
    }

    #[test]
    fn the_helpers_line_and_the_source_filter() {
        let allowed = opened("open wlp2s0 192.168.1.0/24 fd00::/64\n", "wlp2s0").unwrap();
        assert!(let_in("192.168.1.9".parse().unwrap(), &allowed));
        assert!(!let_in("192.168.2.9".parse().unwrap(), &allowed));
        assert!(!let_in("::1".parse().unwrap(), &allowed));
        assert_eq!(opened("open eth0 192.168.1.0/24", "wlp2s0"), None);
        assert_eq!(opened("", "wlp2s0"), None);
        assert!(
            Net::parse("0.0.0.0/0")
                .unwrap()
                .holds("8.8.8.8".parse().unwrap())
        );
        assert_eq!(Net::parse("1.2.3.4/33"), None);
    }

    #[test]
    fn netlink_says_when_the_address_is_taken() {
        let message = |kind: u16, index: u32| {
            let mut m = Vec::new();
            m.extend(24u32.to_ne_bytes());
            m.extend(kind.to_ne_bytes());
            m.extend([0u8; 10]);
            m.extend([2, 24, 0, 0]);
            m.extend(index.to_ne_bytes());
            m
        };
        assert!(took_away(&message(libc::RTM_DELADDR, 3), 3));
        assert!(!took_away(&message(libc::RTM_DELADDR, 4), 3));
        assert!(!took_away(&message(libc::RTM_NEWADDR, 3), 3));
        assert!(!took_away(&[1, 2, 3], 3));
        assert!(!took_away(&[0u8; 32], 3));
    }

    #[test]
    fn a_framework_is_named() {
        let folder = std::env::temp_dir().join(format!("dev-share-hint-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(
            folder.join("package.json"),
            r#"{"dependencies":{"next":"15"}}"#,
        )
        .unwrap();
        assert!(
            hint(&folder, "192.168.1.20".parse().unwrap())
                .unwrap()
                .contains("allowedDevOrigins")
        );
        std::fs::write(folder.join("manage.py"), "").unwrap();
        assert!(
            hint(&folder, "192.168.1.20".parse().unwrap())
                .unwrap()
                .contains("ALLOWED_HOSTS")
        );
        std::fs::remove_dir_all(folder).unwrap();
    }
}
