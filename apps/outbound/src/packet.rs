//! The first bytes of a queued packet: an IP header and a TCP or UDP header, which whoever made the packet chose. Every
//! read is bounds-checked, and anything that is not plainly one of those is `None`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// Where a packet goes from and to
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flow {
    pub proto: u8,
    pub src: IpAddr,
    pub sport: u16,
    pub dst: IpAddr,
    pub dport: u16,
}

/// IPv6 extension headers followed before giving up
const MOST_EXTENSIONS: usize = 8;

pub fn parse(packet: &[u8]) -> Option<Flow> {
    match packet.first()? >> 4 {
        4 => ipv4(packet),
        6 => ipv6(packet),
        _ => None,
    }
}

fn ipv4(packet: &[u8]) -> Option<Flow> {
    let header = usize::from(packet.first()? & 0x0f) * 4;
    if header < 20 {
        return None;
    }
    // A later fragment has no ports
    if u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]) & 0x1fff != 0 {
        return None;
    }
    let proto = *packet.get(9)?;
    let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
    let dst: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
    ports(packet.get(header..)?, proto, IpAddr::V4(Ipv4Addr::from(src)), IpAddr::V4(Ipv4Addr::from(dst)))
}

fn ipv6(packet: &[u8]) -> Option<Flow> {
    let src: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
    let dst: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
    let mut next = *packet.get(6)?;
    let mut at = 40usize;
    for _ in 0..=MOST_EXTENSIONS {
        match next {
            TCP | UDP => {
                return ports(packet.get(at..)?, next, IpAddr::V6(Ipv6Addr::from(src)), IpAddr::V6(Ipv6Addr::from(dst)));
            }
            // Hop-by-hop, routing, destination options
            0 | 43 | 60 => {
                next = *packet.get(at)?;
                at = at.checked_add((usize::from(*packet.get(at + 1)?) + 1) * 8)?;
            }
            // Fragment: only the first one has ports
            44 => {
                if u16::from_be_bytes([*packet.get(at + 2)?, *packet.get(at + 3)?]) & 0xfff8 != 0 {
                    return None;
                }
                next = *packet.get(at)?;
                at = at.checked_add(8)?;
            }
            // Authentication header: its length is in four-byte words, minus two
            51 => {
                next = *packet.get(at)?;
                at = at.checked_add((usize::from(*packet.get(at + 1)?) + 2) * 4)?;
            }
            _ => return None,
        }
    }
    None
}

fn ports(header: &[u8], proto: u8, src: IpAddr, dst: IpAddr) -> Option<Flow> {
    if proto != TCP && proto != UDP {
        return None;
    }
    Some(Flow {
        proto,
        src,
        sport: u16::from_be_bytes([*header.first()?, *header.get(1)?]),
        dst,
        dport: u16::from_be_bytes([*header.get(2)?, *header.get(3)?]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn v4(proto: u8, src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, proto, 0, 0];
        p.extend(src);
        p.extend(dst);
        p.extend(sport.to_be_bytes());
        p.extend(dport.to_be_bytes());
        p.extend([0; 16]);
        p
    }

    #[test]
    fn reads_ipv4_and_ipv6() {
        let flow = parse(&v4(TCP, [10, 0, 0, 1], 40000, [93, 184, 216, 34], 443)).unwrap();
        assert_eq!((flow.proto, flow.sport, flow.dport), (TCP, 40000, 443));
        assert_eq!(flow.dst.to_string(), "93.184.216.34");

        let mut p = vec![0x60, 0, 0, 0, 0, 20, 0, 64];
        p.extend([0xfd; 16]);
        p.extend([0x20; 16]);
        // Hop-by-hop, then UDP
        p[6] = 0;
        p.extend([UDP, 0, 0, 0, 0, 0, 0, 0]);
        p.extend([0x13, 0x88, 0x00, 0x35, 0, 8, 0, 0]);
        let flow = parse(&p).unwrap();
        assert_eq!((flow.proto, flow.sport, flow.dport), (UDP, 5000, 53));
    }

    #[test]
    fn refuses_what_is_cut_short_or_not_tcp_or_udp() {
        let whole = v4(UDP, [1, 2, 3, 4], 1, [5, 6, 7, 8], 2);
        for length in 0..24 {
            assert_eq!(parse(&whole[..length]), None, "length {length}");
        }
        assert_eq!(parse(&v4(1, [1, 2, 3, 4], 1, [5, 6, 7, 8], 2)), None);
        let mut fragment = whole.clone();
        fragment[7] = 1;
        assert_eq!(parse(&fragment), None);
        // A header length that lies, and a chain of extension headers with no end
        let mut short = whole.clone();
        short[0] = 0x41;
        assert_eq!(parse(&short), None);
        let mut chain = vec![0x60, 0, 0, 0, 0, 20, 0, 64];
        chain.extend([0; 32]);
        for _ in 0..40 {
            chain.extend([0u8; 8]);
        }
        assert_eq!(parse(&chain), None);
        // Garbage of every kind never panics
        let mut seed = 1u64;
        for _ in 0..20000 {
            let mut bytes = Vec::new();
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            for i in 0..(seed % 90) {
                bytes.push((seed >> (i % 56)) as u8 ^ i as u8);
            }
            let _ = parse(&bytes);
        }
    }
}
