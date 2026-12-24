//! What NetworkManager says of each link that is up: its profile, access point, addresses, lease and name servers. Read
//! whole when a signal says something changed, so no signal is ever trusted for more than that.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::clean::{clean, name};
use crate::dbus::{Arg, Connection, Value};
use crate::event::{Ap, Kind, Lease, Link, Route};
use crate::netlink::Protection;
use crate::parse::mac_parse;

pub const NM: &str = "org.freedesktop.NetworkManager";
const PATH: &str = "/org/freedesktop/NetworkManager";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const WAIT: Duration = Duration::from_secs(5);
/// Links read, and access points looked at for a known one
const LINKS: usize = 32;
const APS: usize = 64;

/// The signals that mean the state is worth reading again: of the interfaces that are read and no other, so that the
/// signal strength every access point reports all the time does not wake the guard
macro_rules! changes {
    ($interface:literal) => {
        concat!(
            "type='signal',sender='org.freedesktop.NetworkManager',interface='org.freedesktop.DBus.Properties',",
            "member='PropertiesChanged',arg0='org.freedesktop.NetworkManager",
            $interface,
            "'"
        )
    };
}

pub const MATCHES: [&str; 8] = [
    changes!(""),
    changes!(".Device"),
    changes!(".Device.Wireless"),
    changes!(".Connection.Active"),
    changes!(".IP4Config"),
    changes!(".IP6Config"),
    changes!(".DHCP4Config"),
    "type='signal',sender='org.freedesktop.NetworkManager',member='ConnectionRemoved'",
];

/// A device's state, when a PropertiesChanged is a device's and says it
pub fn device_state(interface: &str, changed: &Value) -> Option<u64> {
    (interface == "org.freedesktop.NetworkManager.Device")
        .then(|| changed.get("State").and_then(Value::uint))
        .flatten()
}

/// NMDeviceState: managed from "unavailable" on, and "prepare" is the start of a join
pub const MANAGED: u64 = 20;
pub const PREPARE: u64 = 40;

/// An adapter NetworkManager manages or could: Ethernet, Wi-Fi or a virtual cable
pub struct Adapter {
    pub ifindex: u32,
    pub iface: String,
    pub state: u64,
}

pub fn adapter(bus: &mut Connection, path: &str) -> Option<Adapter> {
    let d = props(bus, path, "org.freedesktop.NetworkManager.Device").ok()?;
    // NM_DEVICE_TYPE_ETHERNET, _WIFI, _VETH
    if !matches!(d.get("DeviceType").and_then(Value::uint), Some(1 | 2 | 20)) {
        return None;
    }
    let iface = d.get("Interface").and_then(Value::str)?.to_string();
    let index = ifindex(&iface);
    (index != 0).then_some(Adapter {
        ifindex: index,
        iface,
        state: d.get("State").and_then(Value::uint)?,
    })
}

/// Every adapter that is managed
pub fn adapters(bus: &mut Connection) -> io::Result<Vec<Adapter>> {
    let body = bus.call(NM, PATH, NM, "GetDevices", &[], WAIT)?;
    Ok(body
        .first()
        .map(Value::array)
        .unwrap_or_default()
        .iter()
        .take(LINKS)
        .filter_map(|p| p.str())
        .filter_map(|p| adapter(bus, p))
        .filter(|a| a.state >= MANAGED)
        .collect())
}

/// A change worth reading the state for: one of a property that is read. Signal strength, bit rates, scans and counters
/// are not changes of the network.
pub fn worth_reading(interface: &str, changed: &Value) -> bool {
    let Value::Dict(entries) = changed else {
        return false;
    };
    let Some(rest) = interface.strip_prefix(NM) else {
        return false;
    };
    let read: &[&str] = match rest {
        "" => &[
            "ActiveConnections",
            "PrimaryConnection",
            "Connectivity",
            "State",
        ],
        ".Device" => &[
            "State",
            "Ip4Config",
            "Ip6Config",
            "Dhcp4Config",
            "HwAddress",
            "IpInterface",
        ],
        ".Device.Wireless" => &["ActiveAccessPoint", "HwAddress"],
        ".Connection.Active" => &[
            "State",
            "Default",
            "Devices",
            "Ip4Config",
            "Ip6Config",
            "Dhcp4Config",
            "Id",
        ],
        ".IP4Config" => &[
            "AddressData",
            "Gateway",
            "NameserverData",
            "Domains",
            "Searches",
        ],
        ".IP6Config" => &["AddressData", "Gateway", "RouteData"],
        ".DHCP4Config" => &["Options"],
        _ => &[],
    };
    entries
        .iter()
        .filter_map(|(k, _)| k.str())
        .any(|n| read.contains(&n))
}

/// Routes as NetworkManager writes a lease's option: "10.0.0.0/8 192.168.1.1 172.16.0.0/12 192.168.1.1" (classless), or
/// pairs of addresses (the old static routes option, which carries no length)
pub fn parse_routes(text: &str) -> Vec<Route> {
    let mut out = Vec::new();
    let mut tokens = text
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .filter(|t| !t.is_empty());
    while let (Some(dest), Some(via)) = (tokens.next(), tokens.next()) {
        let (dest, prefix) = match dest.split_once('/') {
            Some((d, p)) => (d, p.parse::<u8>().ok()),
            None => (dest, Some(32)),
        };
        if let (Ok(dest), Some(prefix), Ok(via)) =
            (dest.parse::<IpAddr>(), prefix, via.parse::<IpAddr>())
        {
            let most = if dest.is_ipv4() { 32 } else { 128 };
            if prefix <= most {
                out.push(Route {
                    dest,
                    prefix,
                    via: Some(via),
                });
            }
        }
        if out.len() == 64 {
            break;
        }
    }
    out
}

fn props(bus: &mut Connection, path: &str, interface: &str) -> io::Result<Value> {
    let mut body = bus.call(NM, path, PROPERTIES, "GetAll", &[Arg::Str(interface)], WAIT)?;
    body.pop()
        .ok_or_else(|| io::Error::other("an empty answer"))
}

/// An object path property that is set ("/" says there is none)
fn object<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::str).filter(|p| *p != "/")
}

fn text(v: &Value, key: &str, max: usize) -> String {
    clean(v.get(key).and_then(Value::str).unwrap_or_default(), max)
}

/// The `address` entries of an `aa{sv}` property
fn addresses(v: &Value, key: &str) -> Vec<IpAddr> {
    v.get(key)
        .map(Value::array)
        .unwrap_or_default()
        .iter()
        .filter_map(|e| e.get("address").and_then(Value::str)?.parse().ok())
        .take(16)
        .collect()
}

fn options_v4(options: &Value, key: &str) -> Vec<Ipv4Addr> {
    options
        .get(key)
        .and_then(Value::str)
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|s| s.parse().ok())
        .take(8)
        .collect()
}

/// The lease as the address server's options say it
pub fn lease(options: &Value) -> Lease {
    let mut routes = Vec::new();
    for key in [
        "rfc3442_classless_static_routes",
        "ms_classless_static_routes",
        "static_routes",
    ] {
        if let Some(text) = options.get(key).and_then(Value::str) {
            routes.extend(parse_routes(text));
        }
    }
    Lease {
        server: options_v4(options, "dhcp_server_identifier")
            .first()
            .copied(),
        routers: options_v4(options, "routers"),
        dns: options_v4(options, "domain_name_servers"),
        expiry: options
            .get("expiry")
            .and_then(Value::str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        routes,
    }
}

/// What NetworkManager's flags of an access point ask (NM80211ApFlags, NM80211ApSecurityFlags)
pub fn protection(flags: u64, wpa: u64, rsn: u64) -> Protection {
    Protection {
        privacy: flags & 1 != 0,
        wpa: wpa != 0,
        wpa2: rsn & (0x100 | 0x200) != 0,
        wpa3: rsn & (0x400 | 0x2000) != 0,
        owe: rsn & (0x800 | 0x1000) != 0,
        mfp_capable: false,
        mfp_required: false,
    }
}

fn access_point(bus: &mut Connection, path: &str) -> Option<(Ap, Vec<u8>)> {
    let p = props(bus, path, "org.freedesktop.NetworkManager.AccessPoint").ok()?;
    let ssid = p
        .get("Ssid")
        .and_then(Value::bytes)
        .unwrap_or_default()
        .to_vec();
    Some((
        Ap {
            bssid: mac_parse(p.get("HwAddress").and_then(Value::str)?)?,
            frequency: p.get("Frequency").and_then(Value::uint).unwrap_or(0) as u32,
            strength: p
                .get("Strength")
                .and_then(Value::uint)
                .unwrap_or(0)
                .min(100) as u8,
            scanned: false,
            protection: protection(
                p.get("Flags").and_then(Value::uint).unwrap_or(0),
                p.get("WpaFlags").and_then(Value::uint).unwrap_or(0),
                p.get("RsnFlags").and_then(Value::uint).unwrap_or(0),
            ),
        },
        ssid,
    ))
}

/// The profile: whether it joins by itself, and whether it is an open Wi-Fi network
fn profile(bus: &mut Connection, path: &str) -> (bool, bool) {
    let Ok(body) = bus.call(
        NM,
        path,
        "org.freedesktop.NetworkManager.Settings.Connection",
        "GetSettings",
        &[],
        WAIT,
    ) else {
        return (false, false);
    };
    let Some(settings) = body.first() else {
        return (false, false);
    };
    let autoconnect = settings
        .get("connection")
        .and_then(|c| c.get("autoconnect"))
        .and_then(Value::bool)
        .unwrap_or(true);
    let open = settings.get("802-11-wireless").is_some()
        && settings.get("802-11-wireless-security").is_none();
    (autoconnect, open)
}

fn ifindex(iface: &str) -> u32 {
    let Ok(c) = CString::new(iface) else { return 0 };
    // SAFETY: a terminated string
    unsafe { libc::if_nametoindex(c.as_ptr()) }
}

fn link(
    bus: &mut Connection,
    active: &str,
    home: &BTreeSet<String>,
    full: bool,
    primary: bool,
) -> io::Result<Option<Link>> {
    let a = props(
        bus,
        active,
        "org.freedesktop.NetworkManager.Connection.Active",
    )?;
    // NM_ACTIVE_CONNECTION_STATE_ACTIVATED
    if a.get("State").and_then(Value::uint) != Some(2) {
        return Ok(None);
    }
    let uuid = text(&a, "Uuid", 64);
    let kind = match a.get("Type").and_then(Value::str).unwrap_or_default() {
        "802-11-wireless" => Kind::Wifi,
        "802-3-ethernet" => Kind::Ethernet,
        "vpn" | "wireguard" => Kind::Vpn,
        "loopback" => return Ok(None),
        _ => Kind::Other,
    };
    let kind = if a.get("Vpn").and_then(Value::bool) == Some(true) {
        Kind::Vpn
    } else {
        kind
    };
    let default = primary || a.get("Default").and_then(Value::bool) == Some(true);
    // Bridges, tunnels and virtual cables that carry nothing of this machine's own, such as containers make and take
    // away all day, are not read: no detector looks at them
    if kind == Kind::Other && !default {
        return Ok(None);
    }
    let Some(device) = a
        .get("Devices")
        .map(Value::array)
        .and_then(|d| d.first())
        .and_then(Value::str)
    else {
        return Ok(None);
    };
    let device = device.to_string();
    let d = props(bus, &device, "org.freedesktop.NetworkManager.Device")?;
    let iface = d
        .get("IpInterface")
        .and_then(Value::str)
        .filter(|s| !s.is_empty())
        .or_else(|| d.get("Interface").and_then(Value::str))
        .unwrap_or_default()
        .to_string();
    let index = ifindex(&iface);
    if uuid.is_empty() || index == 0 {
        return Ok(None);
    }
    let mut link = Link::new(index, &uuid);
    link.iface = clean(&iface, 15);
    link.name = text(&a, "Id", 32);
    link.kind = kind;
    link.home = home.contains(&uuid);
    link.primary = default;
    link.online = full && link.primary;
    link.own_mac = d.get("HwAddress").and_then(Value::str).and_then(mac_parse);

    if kind == Kind::Wifi {
        let w = props(
            bus,
            &device,
            "org.freedesktop.NetworkManager.Device.Wireless",
        )?;
        if link.own_mac.is_none() {
            link.own_mac = w.get("HwAddress").and_then(Value::str).and_then(mac_parse);
        }
        if let Some(path) = object(&w, "ActiveAccessPoint")
            && let Some((ap, ssid)) = access_point(bus, path)
        {
            if link.name.is_empty() {
                link.name = name(&ssid);
            }
            link.ap = Some(ap);
        }
        if let Some(path) = object(&a, "Connection") {
            let (autoconnect, open) = profile(bus, path);
            link.open_auto = autoconnect && open;
        }
        if link.open_auto {
            let paths: Vec<String> = w
                .get("AccessPoints")
                .map(Value::array)
                .unwrap_or_default()
                .iter()
                .filter_map(|p| Some(p.str()?.to_string()))
                .take(APS)
                .collect();
            for p in paths {
                if let Some((ap, _)) = access_point(bus, &p) {
                    link.seen.push(ap.bssid);
                }
            }
        }
    }

    if let Some(path) = object(&a, "Ip4Config") {
        let c = props(bus, path, "org.freedesktop.NetworkManager.IP4Config")?;
        link.gateway = c
            .get("Gateway")
            .and_then(Value::str)
            .and_then(|g| g.parse().ok());
        link.address = c
            .get("AddressData")
            .map(Value::array)
            .and_then(|d| d.first())
            .and_then(|e| {
                Some((
                    e.get("address")?.str()?.parse().ok()?,
                    e.get("prefix")?.uint()?.min(32) as u8,
                ))
            });
        link.dns = addresses(&c, "NameserverData");
        for key in ["Domains", "Searches"] {
            for d in c
                .get(key)
                .map(Value::array)
                .unwrap_or_default()
                .iter()
                .take(8)
            {
                if let Some(d) = d.str() {
                    link.domains
                        .push(clean(d, 253).trim_end_matches('.').to_ascii_lowercase());
                }
            }
        }
    }
    if let Some(path) = object(&a, "Dhcp4Config") {
        let c = props(bus, path, "org.freedesktop.NetworkManager.DHCP4Config")?;
        if let Some(options) = c.get("Options") {
            link.lease = Some(lease(options));
        }
    }
    if let Some(path) = object(&a, "Ip6Config") {
        let c = props(bus, path, "org.freedesktop.NetworkManager.IP6Config")?;
        link.gateway6 = c
            .get("Gateway")
            .and_then(Value::str)
            .and_then(|g| g.parse().ok());
        for e in c
            .get("AddressData")
            .map(Value::array)
            .unwrap_or_default()
            .iter()
            .take(16)
        {
            let (Some(addr), Some(prefix)) = (
                e.get("address")
                    .and_then(Value::str)
                    .and_then(|s| s.parse::<Ipv6Addr>().ok()),
                e.get("prefix").and_then(Value::uint),
            ) else {
                continue;
            };
            link.prefixes6.push((addr, prefix.min(128) as u8));
        }
        link.dns.extend(
            c.get("Nameservers")
                .map(Value::array)
                .unwrap_or_default()
                .iter()
                .filter_map(|n| Some(IpAddr::from(<[u8; 16]>::try_from(n.bytes()?).ok()?)))
                .take(8),
        );
        // Routes with a next hop that is not the gateway itself were handed out by the network
        for e in c
            .get("RouteData")
            .map(Value::array)
            .unwrap_or_default()
            .iter()
            .take(64)
        {
            let (Some(dest), Some(prefix), Some(via)) = (
                e.get("dest")
                    .and_then(Value::str)
                    .and_then(|s| s.parse::<IpAddr>().ok()),
                e.get("prefix").and_then(Value::uint),
                e.get("next-hop")
                    .and_then(Value::str)
                    .and_then(|s| s.parse::<IpAddr>().ok()),
            ) else {
                continue;
            };
            link.routes6.push(Route {
                dest,
                prefix: prefix.min(128) as u8,
                via: Some(via),
            });
        }
    }
    Ok(Some(link))
}

/// Every link that is up, with the default one marked. A link that vanishes while it is read is left out.
pub fn read(bus: &mut Connection, home: &BTreeSet<String>) -> io::Result<Vec<Link>> {
    let manager = props(bus, PATH, NM)?;
    // NM_CONNECTIVITY_FULL; a portal or limited network is asked nothing. None, portal and limited (1 to 3) are what
    // "not online" means; unknown (0, the check switched off) is not.
    let connectivity = manager.get("Connectivity").and_then(Value::uint);
    let full = connectivity == Some(4);
    let offline = matches!(connectivity, Some(1..=3));
    let primary = object(&manager, "PrimaryConnection").map(str::to_string);
    let active: Vec<String> = manager
        .get("ActiveConnections")
        .map(Value::array)
        .unwrap_or_default()
        .iter()
        .filter_map(|p| Some(p.str()?.to_string()))
        .take(LINKS)
        .collect();
    let mut links = Vec::new();
    for path in active {
        let first = primary.as_deref() == Some(path.as_str());
        if let Ok(Some(mut l)) = link(bus, &path, home, full, first) {
            l.offline = offline && l.primary;
            links.push(l);
        }
    }
    Ok(links)
}

/// Whether NetworkManager still has a profile of this UUID: `None` when it cannot be asked
pub fn exists(bus: &mut Connection, uuid: &str) -> Option<bool> {
    match bus.call(
        NM,
        "/org/freedesktop/NetworkManager/Settings",
        "org.freedesktop.NetworkManager.Settings",
        "GetConnectionByUuid",
        &[Arg::Str(uuid)],
        WAIT,
    ) {
        Ok(_) => Some(true),
        Err(e) if e.to_string().ends_with("InvalidConnection") => Some(false),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dict(entries: &[(&str, &str)]) -> Value {
        Value::Dict(
            entries
                .iter()
                .map(|(k, v)| {
                    (
                        Value::Str((*k).into()),
                        Value::Variant(Box::new(Value::Str((*v).into()))),
                    )
                })
                .collect(),
        )
    }

    #[test]
    fn the_lease_and_its_routes() {
        let l = lease(&dict(&[
            ("dhcp_server_identifier", "10.0.0.1"),
            ("routers", "10.0.0.1 10.0.0.2"),
            ("domain_name_servers", "10.0.0.1"),
            ("expiry", "1700000000"),
            (
                "rfc3442_classless_static_routes",
                "10.8.0.0/16 10.0.0.1 0.0.0.0/0 10.0.0.1",
            ),
            ("static_routes", "192.0.2.7 10.0.0.1"),
        ]));
        assert_eq!(l.server, Some([10, 0, 0, 1].into()));
        assert_eq!(l.routers.len(), 2);
        assert_eq!(l.expiry, 1_700_000_000);
        let r: Vec<String> = l
            .routes
            .iter()
            .map(|r| format!("{}/{}", r.dest, r.prefix))
            .collect();
        assert_eq!(r, ["10.8.0.0/16", "0.0.0.0/0", "192.0.2.7/32"]);
        assert!(parse_routes("10.0.0.0/99 1.1.1.1 junk more /8 x 1.2.3.4").is_empty());
        assert_eq!(parse_routes("").len(), 0);
        assert_eq!(parse_routes(&"1.0.0.0/8 2.2.2.2 ".repeat(1000)).len(), 64);
    }

    #[test]
    fn only_the_interfaces_that_are_read_wake_it() {
        for rule in MATCHES.iter().filter(|r| r.contains("PropertiesChanged")) {
            assert!(
                rule.contains(",arg0='org.freedesktop.NetworkManager"),
                "{rule}"
            );
            assert!(!rule.contains("AccessPoint") && !rule.contains("Statistics"));
        }
        let driver = dict(&[("Driver", "")]);
        assert!(!worth_reading(
            "org.freedesktop.NetworkManager.Device",
            &driver
        ));
    }

    #[test]
    fn only_what_changes_the_network_is_read_again() {
        let changed = |k: &str| dict(&[(k, "")]);
        assert!(!worth_reading(
            "org.freedesktop.NetworkManager.AccessPoint",
            &changed("Strength")
        ));
        assert!(!worth_reading(
            "org.freedesktop.NetworkManager.Device.Wireless",
            &changed("LastScan")
        ));
        assert!(worth_reading(
            "org.freedesktop.NetworkManager.Device.Wireless",
            &changed("ActiveAccessPoint")
        ));
        assert!(worth_reading(
            "org.freedesktop.NetworkManager.DHCP4Config",
            &changed("Options")
        ));
        assert!(worth_reading(
            "org.freedesktop.NetworkManager",
            &changed("Connectivity")
        ));
        assert!(!worth_reading(
            "org.freedesktop.NetworkManager",
            &changed("Metered")
        ));
        assert!(!worth_reading(
            "org.freedesktop.login1.Manager",
            &changed("Connectivity")
        ));
    }
}
