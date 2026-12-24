//! The kernel's socket table over sock_diag: which socket a queued packet left, its inode and the control group it was
//! made in. TCP is asked only for sockets that are connecting (a first packet is a SYN), UDP for all of them, since an
//! unconnected socket matches on its own port alone.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::netlink::{self, Message, Socket};
use crate::packet::{Flow, TCP, UDP};

const SOCK_DIAG: i32 = 4;
const BY_FAMILY: u16 = 20;
const CGROUP_ID: u16 = 21;
const SYN_SENT: u32 = 1 << 2;
const ALL_STATES: u32 = u32::MAX;
/// struct inet_diag_msg
const ENTRY: usize = 72;
/// Sockets read at most in one lookup
const MOST_SOCKETS: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub inode: u64,
    pub uid: u32,
    pub cgroup: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    local: IpAddr,
    lport: u16,
    remote: IpAddr,
    rport: u16,
    found: Found,
}

fn address(family: u8, bytes: &[u8]) -> Option<IpAddr> {
    Some(match i32::from(family) {
        libc::AF_INET => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes.get(..4)?).ok()?)),
        libc::AF_INET6 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(..16)?).ok()?)),
        _ => return None,
    })
}

fn entry(payload: &[u8]) -> Option<Entry> {
    if payload.len() < ENTRY {
        return None;
    }
    let family = payload[0];
    let word = |at: usize| payload[at..at + 4].try_into().map(u32::from_ne_bytes).ok();
    let cgroup = netlink::attributes(&payload[ENTRY..])
        .find(|(kind, _)| *kind == CGROUP_ID)
        .and_then(|(_, value)| value.get(..8).and_then(|b| b.try_into().ok()).map(u64::from_ne_bytes));
    Some(Entry {
        lport: u16::from_be_bytes([payload[4], payload[5]]),
        rport: u16::from_be_bytes([payload[6], payload[7]]),
        local: address(family, &payload[8..24])?.to_canonical(),
        remote: address(family, &payload[24..40])?.to_canonical(),
        found: Found { uid: word(64)?, inode: u64::from(word(68)?), cgroup },
    })
}

/// How well a socket fits the packet: 2 for the connection itself, 1 for an unconnected UDP socket on the port, 0 not at all
fn fits(entry: &Entry, flow: &Flow) -> u8 {
    if entry.lport != flow.sport || !(entry.local == flow.src || entry.local.is_unspecified()) {
        return 0;
    }
    if entry.rport == flow.dport && entry.remote == flow.dst {
        2
    } else if flow.proto == UDP && entry.rport == 0 && entry.remote.is_unspecified() {
        1
    } else {
        0
    }
}

fn request(family: i32, proto: u8, seq: u32) -> Vec<u8> {
    let mut body = [0u8; 56];
    body[0] = family as u8;
    body[1] = proto;
    let states = if proto == TCP { SYN_SENT } else { ALL_STATES };
    body[4..8].copy_from_slice(&states.to_ne_bytes());
    Message::new(BY_FAMILY, netlink::REQUEST | netlink::DUMP, seq, &body).finish()
}

pub struct Diag {
    socket: Option<Socket>,
    seq: u32,
    /// The tables read for the packets of this batch: each was sent before the first of them is looked up
    read: HashMap<(i32, u8), Vec<Entry>>,
}

impl Diag {
    pub fn new() -> Diag {
        Diag { socket: None, seq: 0, read: HashMap::new() }
    }

    /// Begins with the packets just read: the socket table is read again, once for all of them
    pub fn batch(&mut self) {
        self.read.clear();
    }

    /// The socket of `uid` that `flow` left, or None when it is gone already
    pub fn find(&mut self, flow: &Flow, uid: u32) -> Option<Found> {
        // An IPv4 packet may come from an IPv6 socket
        let families: &[i32] = if flow.dst.is_ipv4() { &[libc::AF_INET, libc::AF_INET6] } else { &[libc::AF_INET6] };
        let mut best: Option<(u8, Found)> = None;
        for family in families {
            let table = (*family, flow.proto);
            if !self.read.contains_key(&table) {
                match self.dump(*family, flow.proto) {
                    Ok(entries) => {
                        self.read.insert(table, entries);
                    }
                    Err(error) => {
                        eprintln!("The socket table could not be read: {error}");
                        self.socket = None;
                        continue;
                    }
                }
            }
            if let Some(found) = self.read.get(&table).and_then(|entries| choose(entries, flow, uid)) {
                if found.0 == 2 {
                    return Some(found.1);
                }
                best = best.or(Some(found));
            }
        }
        best.map(|(_, found)| found)
    }

    fn dump(&mut self, family: i32, proto: u8) -> io::Result<Vec<Entry>> {
        if self.socket.is_none() {
            self.socket = Some(Socket::open(SOCK_DIAG)?);
        }
        let Some(socket) = &self.socket else { return Ok(Vec::new()) };
        self.seq = self.seq.wrapping_add(1);
        socket.send(&request(family, proto, self.seq))?;
        let mut buffer = vec![0u8; 64 << 10];
        let mut entries = Vec::new();
        loop {
            let read = socket.recv(&mut buffer, true)?;
            for (kind, seq, payload) in netlink::messages(&buffer[..read]) {
                if seq != self.seq {
                    continue;
                }
                match kind {
                    netlink::DONE => return Ok(entries),
                    netlink::ERROR => return Err(io::Error::other("sock_diag refused")),
                    _ => {
                        if entries.len() < MOST_SOCKETS && let Some(entry) = entry(payload) {
                            entries.push(entry);
                        }
                    }
                }
            }
        }
    }
}

/// The best fit among the account's sockets
fn choose(entries: &[Entry], flow: &Flow, uid: u32) -> Option<(u8, Found)> {
    entries
        .iter()
        // A socket with no inode is one already closed
        .filter(|e| e.found.uid == uid && e.found.inode != 0)
        .map(|e| (fits(e, flow), e.found))
        .filter(|(fit, _)| *fit > 0)
        .max_by_key(|(fit, _)| *fit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn raw(family: i32, local: &[u8], lport: u16, remote: &[u8], rport: u16, uid: u32, inode: u32, cgroup: u64) -> Vec<u8> {
        let mut p = vec![0u8; ENTRY];
        p[0] = family as u8;
        p[4..6].copy_from_slice(&lport.to_be_bytes());
        p[6..8].copy_from_slice(&rport.to_be_bytes());
        p[8..8 + local.len()].copy_from_slice(local);
        p[24..24 + remote.len()].copy_from_slice(remote);
        p[64..68].copy_from_slice(&uid.to_ne_bytes());
        p[68..72].copy_from_slice(&inode.to_ne_bytes());
        p.extend(12u16.to_ne_bytes());
        p.extend(CGROUP_ID.to_ne_bytes());
        p.extend(cgroup.to_ne_bytes());
        p
    }

    fn flow(proto: u8) -> Flow {
        Flow { proto, src: "10.0.0.2".parse().unwrap(), sport: 40000, dst: "1.2.3.4".parse().unwrap(), dport: 443 }
    }

    #[test]
    fn the_connection_wins_over_a_socket_that_only_has_the_port() {
        let mapped = |a: [u8; 4]| {
            let mut m = [0u8; 16];
            m[10] = 0xff;
            m[11] = 0xff;
            m[12..].copy_from_slice(&a);
            m
        };
        let entries: Vec<Entry> = [
            raw(libc::AF_INET, &[0; 4], 40000, &[0; 4], 0, 1000, 11, 7),
            raw(libc::AF_INET6, &mapped([10, 0, 0, 2]), 40000, &mapped([1, 2, 3, 4]), 443, 1000, 12, 8),
        ]
        .iter()
        .map(|p| entry(p).unwrap())
        .collect();
        assert_eq!(choose(&entries, &flow(UDP), 1000), Some((2, Found { inode: 12, uid: 1000, cgroup: Some(8) })));
        // Unconnected: only UDP counts it
        assert_eq!(choose(&entries[..1], &flow(UDP), 1000).unwrap().0, 1);
        assert_eq!(choose(&entries[..1], &flow(TCP), 1000), None);
        // Another account's socket, and a closed one, are nobody
        assert_eq!(choose(&entries, &flow(UDP), 1001), None);
        let closed = entry(&raw(libc::AF_INET, &[10, 0, 0, 2], 40000, &[1, 2, 3, 4], 443, 1000, 0, 1)).unwrap();
        assert_eq!(choose(&[closed], &flow(TCP), 1000), None);
    }

    #[test]
    fn a_short_or_strange_reply_is_nothing() {
        assert_eq!(entry(&[0; 71]), None);
        assert_eq!(entry(&[99; 72]), None);
        let mut lies = raw(libc::AF_INET, &[1; 4], 1, &[2; 4], 2, 1, 1, 1);
        lies[72] = 250;
        assert_eq!(entry(&lies).unwrap().found.cgroup, None);
    }
}
