//! What a detector is told: a link as NetworkManager and the kernel see it, and each thing that happens to it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use crate::netlink::{Mlme, Protection};
use crate::parse::{Frame, Mac};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    Wifi,
    Ethernet,
    /// A VPN or a WireGuard link
    Vpn,
    #[default]
    Other,
}

impl Kind {
    /// A link that joins a local network, where the frames of it can be read
    pub fn local(self) -> bool {
        matches!(self, Kind::Wifi | Kind::Ethernet)
    }
}

/// A route: its destination, prefix length and next hop
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub dest: IpAddr,
    pub prefix: u8,
    pub via: Option<IpAddr>,
}

/// What the address server handed out
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lease {
    pub server: Option<Ipv4Addr>,
    pub routers: Vec<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    /// The end of the lease, seconds since the epoch, which only a new lease moves
    pub expiry: u64,
    /// Classless (option 121 and 249) and static routes it pushed
    pub routes: Vec<Route>,
}

/// The access point a Wi-Fi link is on
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ap {
    pub bssid: Mac,
    pub frequency: u32,
    pub strength: u8,
    pub protection: Protection,
    /// Whether what the access point advertises was read, which alone says whether it protects management frames
    pub scanned: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    pub ifindex: u32,
    pub iface: String,
    /// This adapter's own hardware address
    pub own_mac: Option<Mac>,
    pub uuid: String,
    /// The profile's name, cleaned
    pub name: String,
    pub kind: Kind,
    /// Named home (`ame security home-networks`)
    pub home: bool,
    /// The default route goes over it
    pub primary: bool,
    pub ap: Option<Ap>,
    /// An open Wi-Fi network this profile joins by itself
    pub open_auto: bool,
    /// The bssids the last scan saw, for the profile's known access points
    pub seen: Vec<Mac>,
    pub address: Option<(Ipv4Addr, u8)>,
    pub gateway: Option<Ipv4Addr>,
    pub gateway_mac: Option<Mac>,
    pub dns: Vec<IpAddr>,
    /// The search domains the network hands out
    pub domains: Vec<String>,
    /// NetworkManager's check says the internet is reached, over this link
    pub online: bool,
    /// The default link, and NetworkManager says the internet is not reached over it: a login page, or no way out
    pub offline: bool,
    pub lease: Option<Lease>,
    pub gateway6: Option<Ipv6Addr>,
    /// The subnets of the link's own IPv6 addresses
    pub prefixes6: Vec<(Ipv6Addr, u8)>,
    /// IPv6 routes the router pushed
    pub routes6: Vec<Route>,
    /// When this link came up
    pub since: Instant,
    /// The practice network of `ame security network drill`: nothing of it is learned, kept or reacted to
    pub practice: bool,
    /// Whether the access point of this join was already known, set by the guard before any detector sees it
    pub known_ap: Option<bool>,
}

impl Link {
    pub fn new(ifindex: u32, uuid: &str) -> Link {
        Link {
            ifindex,
            iface: String::new(),
            own_mac: None,
            uuid: uuid.to_string(),
            name: String::new(),
            kind: Kind::Other,
            home: false,
            primary: false,
            ap: None,
            open_auto: false,
            seen: Vec::new(),
            address: None,
            gateway: None,
            gateway_mac: None,
            dns: Vec::new(),
            domains: Vec::new(),
            online: false,
            offline: false,
            lease: None,
            gateway6: None,
            prefixes6: Vec::new(),
            routes6: Vec::new(),
            since: Instant::now(),
            practice: false,
            known_ap: None,
        }
    }

    /// The range of the link's own IPv4 address, as network address and prefix length
    pub fn subnet(&self) -> Option<(Ipv4Addr, u8)> {
        let (addr, prefix) = self.address?;
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(prefix.min(32)))
        };
        Some((Ipv4Addr::from(u32::from(addr) & mask), prefix.min(32)))
    }
}

/// A name resolved answered, with the addresses it came back with
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub ifindex: u32,
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

#[derive(Debug)]
pub enum Event<'a> {
    /// A link came up with its picture
    Joined(&'a Link),
    /// Its picture changed: a new access point, a renewed lease, other name servers
    Changed {
        link: &'a Link,
        old: &'a Link,
    },
    Left(&'a Link),
    /// A frame the packet socket took
    Frame {
        link: &'a Link,
        frame: &'a Frame,
    },
    Neighbour {
        link: &'a Link,
        ip: IpAddr,
        mac: Option<Mac>,
        state: u16,
        table: &'a [(IpAddr, Mac)],
    },
    Wifi {
        link: &'a Link,
        event: &'a Mlme,
    },
    /// What resolved's monitor saw
    Dns(&'a DnsAnswer),
    /// The answer to a lookup the detector asked for
    Resolved {
        token: u64,
        addresses: &'a [IpAddr],
    },
    /// The clock was set: by how many seconds, and whether it was synchronised before
    ClockSet {
        seconds: i64,
        synced: bool,
    },
    /// A network adapter that is hardware appeared
    Appeared {
        iface: &'a str,
    },
}
