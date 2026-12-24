//! rtnetlink (the neighbour table and new interfaces) and generic netlink's nl80211 (what a Wi-Fi link refused or was
//! told, and what the access point advertises). Only the kernel's messages are read: the sender's port must be 0.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::parse::Mac;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;
pub const RTNLGRP_LINK: u32 = 1;
pub const RTNLGRP_NEIGH: u32 = 3;

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
/// A neighbour entry that answers: reachable, stale, delay, probe or permanent
pub const NUD_VALID: u16 = 0x02 | 0x04 | 0x08 | 0x10 | 0x80;

const GENL_CTRL: u16 = 16;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;

const NL80211_CMD_GET_SCAN: u8 = 32;
pub const NL80211_CMD_DEAUTHENTICATE: u8 = 39;
pub const NL80211_CMD_DISASSOCIATE: u8 = 40;
pub const NL80211_CMD_DISCONNECT: u8 = 48;
pub const NL80211_CMD_UNPROT_DEAUTHENTICATE: u8 = 70;
pub const NL80211_CMD_UNPROT_DISASSOCIATE: u8 = 71;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_BSS: u16 = 47;
const NL80211_ATTR_FRAME: u16 = 51;
const NL80211_ATTR_REASON_CODE: u16 = 54;
const NL80211_ATTR_DISCONNECTED_BY_AP: u16 = 71;
const NL80211_BSS_BSSID: u16 = 1;
const NL80211_BSS_BEACON_INTERVAL: u16 = 4;
const NL80211_BSS_CAPABILITY: u16 = 5;
const NL80211_BSS_INFORMATION_ELEMENTS: u16 = 6;
const NL80211_BSS_STATUS: u16 = 9;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The attributes of a message, at most 256 of them, each inside what holds it
pub fn attrs(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut left = 256;
    std::iter::from_fn(move || {
        if left == 0 {
            return None;
        }
        left -= 1;
        let len = usize::from(u16_at(b, 0)?);
        let kind = u16_at(b, 2)? & 0x3fff;
        if len < 4 {
            return None;
        }
        let value = b.get(4..len)?;
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, value))
    })
}

/// Each netlink message of a datagram: its type and what follows the header
pub fn messages(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::try_from(u32_at(b, 0)?).ok()?;
        let kind = u16_at(b, 4)?;
        if len < 16 {
            return None;
        }
        let payload = b.get(16..len)?;
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, payload))
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum RouteEvent {
    Neighbour {
        ifindex: u32,
        ip: IpAddr,
        mac: Option<Mac>,
        state: u16,
    },
    Link {
        ifindex: u32,
        name: String,
    },
    LinkGone {
        ifindex: u32,
    },
}

fn ip_of(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
        _ => None,
    }
}

pub fn route_events(datagram: &[u8]) -> Vec<RouteEvent> {
    let mut out = Vec::new();
    for (kind, p) in messages(datagram) {
        match kind {
            // ndmsg: family, 2 bytes of padding, ifindex, state, flags, type
            RTM_NEWNEIGH => {
                let (Some(ifindex), Some(state), Some(rest)) =
                    (u32_at(p, 4), u16_at(p, 8), p.get(12..))
                else {
                    continue;
                };
                let (mut ip, mut mac) = (None, None);
                for (attr, value) in attrs(rest) {
                    match attr {
                        NDA_DST => ip = ip_of(value),
                        NDA_LLADDR => mac = Mac::try_from(value).ok(),
                        _ => {}
                    }
                }
                if let Some(ip) = ip {
                    out.push(RouteEvent::Neighbour {
                        ifindex,
                        ip,
                        mac,
                        state,
                    });
                }
            }
            // ifinfomsg: family, padding, type, index, flags, change
            RTM_NEWLINK | RTM_DELLINK => {
                let Some(ifindex) = u32_at(p, 4) else {
                    continue;
                };
                if kind == RTM_DELLINK {
                    out.push(RouteEvent::LinkGone { ifindex });
                    continue;
                }
                let name = attrs(p.get(16..).unwrap_or_default())
                    .find(|(a, _)| *a == 3)
                    .map(|(_, v)| {
                        String::from_utf8_lossy(v.split(|&c| c == 0).next().unwrap_or_default())
                            .into_owned()
                    })
                    .unwrap_or_default();
                out.push(RouteEvent::Link { ifindex, name });
            }
            _ => {}
        }
    }
    out
}

pub struct Socket {
    fd: OwnedFd,
    seq: u32,
}

impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

fn check(n: libc::c_int) -> io::Result<libc::c_int> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}

impl Socket {
    pub fn open(protocol: i32) -> io::Result<Socket> {
        // SAFETY: a new descriptor, owned from here on
        let fd = unsafe {
            let fd = check(libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                protocol,
            ))?;
            OwnedFd::from_raw_fd(fd)
        };
        // SAFETY: a zeroed sockaddr_nl of this process, any port
        unsafe {
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as u16;
            check(libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast(),
                size_of_val(&addr) as u32,
            ))?;
        }
        // A dump never waits longer than this
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        // SAFETY: a timeval of its own size
        unsafe {
            check(libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                size_of_val(&tv) as u32,
            ))?;
        }
        Ok(Socket { fd, seq: 0 })
    }

    pub fn join(&self, group: u32) -> io::Result<()> {
        // SAFETY: one integer
        unsafe {
            check(libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_NETLINK,
                libc::NETLINK_ADD_MEMBERSHIP,
                (&raw const group).cast(),
                size_of_val(&group) as u32,
            ))?;
        }
        Ok(())
    }

    /// A datagram from the kernel, or `None` when there is none (with `dontwait`) or it came from somebody else
    pub fn recv(&self, buf: &mut [u8], dontwait: bool) -> io::Result<Option<usize>> {
        // SAFETY: the buffers and their sizes are our own
        let (n, addr) = unsafe {
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            let mut len = size_of_val(&addr) as libc::socklen_t;
            let n = libc::recvfrom(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                if dontwait { libc::MSG_DONTWAIT } else { 0 },
                (&raw mut addr).cast(),
                &mut len,
            );
            (n, addr)
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            // ENOBUFS: the kernel dropped messages in a burst; what is next still counts
            return match err.raw_os_error() {
                Some(libc::EAGAIN | libc::EINTR | libc::ENOBUFS) => Ok(None),
                _ => Err(err),
            };
        }
        Ok((addr.nl_pid == 0).then_some(n as usize))
    }

    fn request(&mut self, kind: u16, flags: u16, body: &[u8]) -> io::Result<u32> {
        self.seq += 1;
        let mut msg = Vec::with_capacity(16 + body.len());
        msg.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
        msg.extend_from_slice(&kind.to_ne_bytes());
        msg.extend_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
        msg.extend_from_slice(&self.seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(body);
        // SAFETY: the message and its length
        let n = unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(self.seq)
    }

    /// Sends a request and hands each answer of it to `each`, until the end of a dump or the acknowledgement
    fn exchange(
        &mut self,
        kind: u16,
        flags: u16,
        body: &[u8],
        mut each: impl FnMut(u16, &[u8]),
    ) -> io::Result<()> {
        self.request(kind, flags, body)?;
        let mut buf = vec![0u8; 32 * 1024];
        // At most this many datagrams, so that a dump can never keep the guard from the rest
        for _ in 0..256 {
            let Some(n) = self.recv(&mut buf, false)? else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no answer from the kernel",
                ));
            };
            for (kind, payload) in messages(&buf[..n]) {
                match kind {
                    NLMSG_DONE => return Ok(()),
                    NLMSG_ERROR => {
                        let code = u32_at(payload, 0).unwrap_or(0) as i32;
                        return if code == 0 {
                            Ok(())
                        } else {
                            Err(io::Error::from_raw_os_error(-code))
                        };
                    }
                    _ => each(kind, payload),
                }
            }
        }
        Ok(())
    }

    /// The neighbour table now (both families)
    pub fn neighbours(&mut self) -> io::Result<Vec<RouteEvent>> {
        let mut out = Vec::new();
        let body = [0u8; 12];
        self.request(RTM_GETNEIGH, NLM_F_DUMP, &body)?;
        let mut buf = vec![0u8; 32 * 1024];
        for _ in 0..256 {
            let Some(n) = self.recv(&mut buf, false)? else {
                break;
            };
            out.extend(route_events(&buf[..n]));
            if messages(&buf[..n]).any(|(kind, _)| kind == NLMSG_DONE || kind == NLMSG_ERROR) {
                break;
            }
            if out.len() > 4096 {
                break;
            }
        }
        Ok(out)
    }

    /// The nl80211 family's id and its `mlme` group
    pub fn nl80211_family(&mut self) -> io::Result<(u16, u32)> {
        let mut body = vec![CTRL_CMD_GETFAMILY, 1, 0, 0];
        put_attr(&mut body, CTRL_ATTR_FAMILY_NAME, b"nl80211\0");
        let (mut family, mut group) = (None, None);
        self.exchange(GENL_CTRL, NLM_F_ACK, &body, |_, p| {
            for (attr, value) in attrs(p.get(4..).unwrap_or_default()) {
                match attr {
                    CTRL_ATTR_FAMILY_ID => family = u16_at(value, 0),
                    CTRL_ATTR_MCAST_GROUPS => {
                        for (_, entry) in attrs(value) {
                            let name = attrs(entry)
                                .find(|(a, _)| *a == CTRL_ATTR_MCAST_GRP_NAME)
                                .map(|(_, v)| v);
                            if name == Some(b"mlme\0".as_slice()) {
                                group = attrs(entry)
                                    .find(|(a, _)| *a == CTRL_ATTR_MCAST_GRP_ID)
                                    .and_then(|(_, v)| u32_at(v, 0));
                            }
                        }
                    }
                    _ => {}
                }
            }
        })?;
        match (family, group) {
            (Some(f), Some(g)) => Ok((f, g)),
            _ => Err(io::Error::other("no nl80211")),
        }
    }

    /// What the access points this interface's last scan saw advertise
    pub fn scan(&mut self, family: u16, ifindex: u32) -> io::Result<Vec<Bss>> {
        let mut body = vec![NL80211_CMD_GET_SCAN, 1, 0, 0];
        put_attr(&mut body, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        let mut out = Vec::new();
        self.exchange(family, NLM_F_DUMP, &body, |_, p| {
            if out.len() < 256
                && let Some((_, bss)) =
                    attrs(p.get(4..).unwrap_or_default()).find(|(a, _)| *a == NL80211_ATTR_BSS)
                && let Some(bss) = bss_of(bss)
            {
                out.push(bss);
            }
        })?;
        Ok(out)
    }
}

fn put_attr(buf: &mut Vec<u8>, kind: u16, value: &[u8]) {
    buf.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(value);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// An access point as it advertises itself
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bss {
    pub bssid: Mac,
    pub beacon_interval: u16,
    /// The one this interface is associated with
    pub associated: bool,
    pub protection: Protection,
}

/// What it asks of those who join
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Protection {
    pub privacy: bool,
    pub wpa: bool,
    pub wpa2: bool,
    /// WPA3 (SAE), or enterprise with its 192-bit suite
    pub wpa3: bool,
    pub owe: bool,
    /// Protected management frames offered, and demanded
    pub mfp_capable: bool,
    pub mfp_required: bool,
}

fn bss_of(b: &[u8]) -> Option<Bss> {
    let mut bss = Bss::default();
    let mut found = false;
    for (attr, value) in attrs(b) {
        match attr {
            NL80211_BSS_BSSID => {
                bss.bssid = value.try_into().ok()?;
                found = true;
            }
            NL80211_BSS_BEACON_INTERVAL => bss.beacon_interval = u16_at(value, 0).unwrap_or(0),
            NL80211_BSS_CAPABILITY => {
                bss.protection.privacy = u16_at(value, 0).unwrap_or(0) & 0x10 != 0
            }
            NL80211_BSS_STATUS => bss.associated = u32_at(value, 0) == Some(1),
            NL80211_BSS_INFORMATION_ELEMENTS => elements(value, &mut bss.protection),
            _ => {}
        }
    }
    found.then_some(bss)
}

/// The information elements of a beacon: id, length, value
pub fn elements(mut b: &[u8], p: &mut Protection) {
    for _ in 0..128 {
        let (Some(&id), Some(&len)) = (b.first(), b.get(1)) else {
            return;
        };
        let Some(value) = b.get(2..2 + usize::from(len)) else {
            return;
        };
        match id {
            48 => rsn(value, p),
            // The vendor element WPA used before RSN
            221 if value.starts_with(&[0x00, 0x50, 0xf2, 0x01]) => p.wpa = true,
            _ => {}
        }
        b = &b[2 + usize::from(len)..];
    }
}

/// The RSN element (IEEE 802.11 9.4.2.24): version, group suite, pairwise suites, key management suites, capabilities
fn rsn(b: &[u8], p: &mut Protection) {
    let suite_list = |at: usize| -> Option<(Vec<[u8; 4]>, usize)> {
        let count = usize::from(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?)).min(16);
        let mut out = Vec::new();
        for i in 0..count {
            out.push(b.get(at + 2 + i * 4..at + 6 + i * 4)?.try_into().ok()?);
        }
        Some((out, at + 2 + count * 4))
    };
    // version (2) and group suite (4)
    let Some((_, at)) = suite_list(6) else { return };
    let Some((akms, at)) = suite_list(at) else {
        return;
    };
    for akm in akms {
        match akm {
            // 802.1X, PSK and their FT and SHA-256 forms
            [0x00, 0x0f, 0xac, 1..=6] => p.wpa2 = true,
            // SAE, FT-SAE, the 192-bit enterprise suites
            [0x00, 0x0f, 0xac, 8 | 9 | 11 | 12 | 13 | 24 | 25] => p.wpa3 = true,
            [0x00, 0x0f, 0xac, 18] => p.owe = true,
            _ => {}
        }
    }
    if let Some(caps) = b.get(at..at + 2) {
        p.mfp_required = caps[0] & 0x40 != 0;
        p.mfp_capable = caps[0] & 0x80 != 0;
    }
}

/// A message of the mlme group
#[derive(Debug, PartialEq, Eq)]
pub enum Mlme {
    /// A deauthentication or disassociation frame: who sent it, and the reason it gave
    Frame {
        ifindex: u32,
        from: Mac,
        to: Mac,
        reason: u16,
    },
    /// A forged one the kernel refused, on a protected link
    Refused { ifindex: u32 },
    /// The link ended: whether the access point (or what claims to be it) did it
    Disconnect {
        ifindex: u32,
        by_ap: bool,
        reason: u16,
    },
}

pub fn mlme_events(datagram: &[u8], family: u16) -> Vec<Mlme> {
    let mut out = Vec::new();
    for (kind, p) in messages(datagram) {
        if kind != family {
            continue;
        }
        let Some(&cmd) = p.first() else { continue };
        let (mut ifindex, mut frame, mut reason, mut by_ap) = (0, None, 0, false);
        for (attr, value) in attrs(p.get(4..).unwrap_or_default()) {
            match attr {
                NL80211_ATTR_IFINDEX => ifindex = u32_at(value, 0).unwrap_or(0),
                NL80211_ATTR_FRAME => frame = Some(value),
                NL80211_ATTR_REASON_CODE => reason = u16_at(value, 0).unwrap_or(0),
                NL80211_ATTR_DISCONNECTED_BY_AP => by_ap = true,
                _ => {}
            }
        }
        match cmd {
            NL80211_CMD_UNPROT_DEAUTHENTICATE | NL80211_CMD_UNPROT_DISASSOCIATE => {
                out.push(Mlme::Refused { ifindex })
            }
            NL80211_CMD_DEAUTHENTICATE | NL80211_CMD_DISASSOCIATE => {
                // frame control, duration, destination, source, BSSID, sequence, then the reason
                let Some(f) = frame else { continue };
                let (Some(to), Some(from), Some(r)) = (f.get(4..10), f.get(10..16), f.get(24..26))
                else {
                    continue;
                };
                out.push(Mlme::Frame {
                    ifindex,
                    from: from.try_into().unwrap_or_default(),
                    to: to.try_into().unwrap_or_default(),
                    reason: u16::from_le_bytes([r[0], r[1]]),
                });
            }
            NL80211_CMD_DISCONNECT => out.push(Mlme::Disconnect {
                ifindex,
                by_ap,
                reason,
            }),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut m = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        m.extend_from_slice(&kind.to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend_from_slice(body);
        while !m.len().is_multiple_of(4) {
            m.push(0);
        }
        m
    }

    fn neighbour(ip: [u8; 4], mac: Mac, state: u16) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0];
        body.extend_from_slice(&3u32.to_ne_bytes());
        body.extend_from_slice(&state.to_ne_bytes());
        body.extend_from_slice(&[0, 0]);
        put_attr(&mut body, NDA_DST, &ip);
        put_attr(&mut body, NDA_LLADDR, &mac);
        message(RTM_NEWNEIGH, &body)
    }

    #[test]
    fn a_neighbour_reads_and_garbage_does_not() {
        let mac = [2, 0, 0, 0, 0, 9];
        let bytes = neighbour([10, 0, 0, 1], mac, 2);
        assert_eq!(
            route_events(&bytes),
            vec![RouteEvent::Neighbour {
                ifindex: 3,
                ip: [10, 0, 0, 1].into(),
                mac: Some(mac),
                state: 2
            }]
        );
        let mut seed = 77u64;
        for i in 0..50_000usize {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let mut b = bytes.clone();
            let at = (seed >> 8) as usize % b.len();
            b[at] = seed as u8;
            if i % 5 == 0 {
                b.truncate((seed >> 16) as usize % b.len());
            }
            route_events(&b);
            mlme_events(&b, RTM_NEWNEIGH);
        }
    }

    #[test]
    fn a_beacon_says_what_it_asks() {
        // WPA3 transition: PSK and SAE, management frames offered
        let ie = [
            48, 24, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 2, 0, 0, 15, 172, 2, 0, 15, 172, 8,
            0x80, 0,
        ];
        let mut p = Protection::default();
        elements(&ie, &mut p);
        assert!(p.wpa2 && p.wpa3 && p.mfp_capable && !p.mfp_required && !p.wpa);
        // Cut anywhere, it stays inside what it was given
        for n in 0..ie.len() {
            let mut p = Protection::default();
            elements(&ie[..n], &mut p);
        }
        let mut p = Protection::default();
        elements(&[221, 6, 0x00, 0x50, 0xf2, 0x01, 1, 0], &mut p);
        assert!(p.wpa && !p.wpa2);
    }

    #[test]
    fn a_disconnect_frame_reads() {
        let family = 30;
        let mut frame = vec![0xc0, 0, 0, 0];
        frame.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&[2, 0, 0, 0, 0, 2]);
        frame.extend_from_slice(&[2, 0, 0, 0, 0, 2]);
        frame.extend_from_slice(&[0, 0, 7, 0]);
        let mut body = vec![NL80211_CMD_DEAUTHENTICATE, 1, 0, 0];
        put_attr(&mut body, NL80211_ATTR_IFINDEX, &4u32.to_ne_bytes());
        put_attr(&mut body, NL80211_ATTR_FRAME, &frame);
        assert_eq!(
            mlme_events(&message(family, &body), family),
            vec![Mlme::Frame {
                ifindex: 4,
                from: [2, 0, 0, 0, 0, 2],
                to: [2, 0, 0, 0, 0, 1],
                reason: 7
            }]
        );
    }
}
