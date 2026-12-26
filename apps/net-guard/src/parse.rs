//! The frames anyone on the network can send, read with bounds everywhere: ARP, DHCP and DHCPv6, router and neighbour
//! messages, and the names of LLMNR and mDNS answers. A frame out of shape is nothing; nothing here panics or loops.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub type Mac = [u8; 6];

pub fn mac_text(mac: &Mac) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

pub fn mac_parse(text: &str) -> Option<Mac> {
    let mut mac = [0; 6];
    let mut parts = text.split(':');
    for byte in &mut mac {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    pub dst: Mac,
    pub src: Mac,
    pub body: Body,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Body {
    Arp(Arp),
    Dhcp(Dhcp),
    Dhcp6(Dhcp6),
    /// A router advertisement, with the address it came from
    Advert(Advert),
    /// A neighbour solicitation or advertisement
    Neighbour {
        source: Ipv6Addr,
        target: Ipv6Addr,
        mac: Option<Mac>,
        advert: bool,
    },
    /// An LLMNR, mDNS or NetBIOS answer
    Names(Names),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Arp {
    pub reply: bool,
    pub sender_mac: Mac,
    pub sender: Ipv4Addr,
    pub target: Ipv4Addr,
}

#[derive(Debug, PartialEq, Eq, Default)]
pub struct Dhcp {
    /// 2 offer, 5 acknowledgement
    pub kind: u8,
    pub from: Option<Ipv4Addr>,
    pub xid: u32,
    pub server: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Dhcp6 {
    /// 2 advertise, 7 reply
    pub kind: u8,
    pub source: Ipv6Addr,
    pub server: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Advert {
    pub source: Ipv6Addr,
    pub mac: Option<Mac>,
    pub lifetime: u16,
    pub dns: Vec<Ipv6Addr>,
    /// The pushed routes (route information options), as prefix and length
    pub routes: Vec<(Ipv6Addr, u8)>,
    pub prefixes: Vec<(Ipv6Addr, u8)>,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum NameService {
    Llmnr,
    Mdns,
    Netbios,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Names {
    pub service: NameService,
    pub source: IpAddr,
    /// The names it answers, lowercase, without the last dot
    pub answered: Vec<String>,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn v4(b: &[u8], at: usize) -> Option<Ipv4Addr> {
    let o: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
    Some(o.into())
}

fn v6(b: &[u8], at: usize) -> Option<Ipv6Addr> {
    let o: [u8; 16] = b.get(at..at + 16)?.try_into().ok()?;
    Some(o.into())
}

fn mac_at(b: &[u8], at: usize) -> Option<Mac> {
    b.get(at..at + 6)?.try_into().ok()
}

/// An Ethernet frame as the packet socket gives it
pub fn frame(b: &[u8]) -> Option<Frame> {
    let dst = mac_at(b, 0)?;
    let src = mac_at(b, 6)?;
    let mut ethertype = be16(b, 12)?;
    let mut at = 14;
    // One VLAN tag, which some networks leave on
    if ethertype == 0x8100 {
        ethertype = be16(b, 16)?;
        at = 18;
    }
    let payload = b.get(at..)?;
    let body = match ethertype {
        0x0806 => Body::Arp(arp(payload)?),
        0x0800 => ipv4(payload)?,
        0x86dd => ipv6(payload)?,
        _ => return None,
    };
    Some(Frame { dst, src, body })
}

fn arp(b: &[u8]) -> Option<Arp> {
    if be16(b, 0)? != 1 || be16(b, 2)? != 0x0800 || b.get(4..6)? != [6, 4] {
        return None;
    }
    let op = be16(b, 6)?;
    if op != 1 && op != 2 {
        return None;
    }
    Some(Arp {
        reply: op == 2,
        sender_mac: mac_at(b, 8)?,
        sender: v4(b, 14)?,
        target: v4(b, 24)?,
    })
}

fn ipv4(b: &[u8]) -> Option<Body> {
    let first = *b.first()?;
    let ihl = usize::from(first & 0xf) * 4;
    if first >> 4 != 4 || ihl < 20 || *b.get(9)? != 17 || be16(b, 6)? & 0x1fff != 0 {
        return None;
    }
    let total = usize::from(be16(b, 2)?).min(b.len());
    let source = v4(b, 12)?;
    udp(b.get(ihl..total)?, IpAddr::V4(source))
}

fn ipv6(b: &[u8]) -> Option<Body> {
    if b.first()? >> 4 != 6 {
        return None;
    }
    let source = v6(b, 8)?;
    let hop = *b.get(7)?;
    let end = (40 + usize::from(be16(b, 4)?)).min(b.len());
    let mut next = *b.get(6)?;
    let mut at = 40;
    let mut fragment = false;
    // The extension headers the kernel walks: hop-by-hop, routing and destination options, and fragments. Each moves on
    // by at least 8 bytes, so the frame's length ends the walk.
    loop {
        match next {
            0 | 43 | 60 => {
                next = *b.get(at)?;
                at += (usize::from(*b.get(at + 1)?) + 1) * 8;
            }
            // Only the first piece has the headers; the others are not put together
            44 => {
                if be16(b, at + 2)? & 0xfff8 != 0 {
                    return None;
                }
                fragment = true;
                next = *b.get(at)?;
                at += 8;
            }
            _ => break,
        }
    }
    let payload = b.get(at..end)?;
    match next {
        17 => udp(payload, IpAddr::V6(source)),
        // Router and neighbour messages only count from the link itself, and never in fragments, which the kernel
        // ignores too (RFC 6980, suppress_frag_ndisc)
        58 if hop == 255 && !fragment => icmp6(payload, source),
        _ => None,
    }
}

fn udp(b: &[u8], source: IpAddr) -> Option<Body> {
    let sport = be16(b, 0)?;
    let dport = be16(b, 2)?;
    let len = usize::from(be16(b, 4)?).clamp(8, b.len().max(8));
    let payload = b.get(8..len)?;
    match source {
        IpAddr::V4(from) if sport == 67 && dport == 68 => dhcp(payload, from).map(Body::Dhcp),
        IpAddr::V6(from) if sport == 547 && dport == 546 => dhcp6(payload, from).map(Body::Dhcp6),
        _ => {
            let service = match sport {
                5355 => NameService::Llmnr,
                5353 => NameService::Mdns,
                137 => NameService::Netbios,
                _ => return None,
            };
            Some(Body::Names(Names {
                service,
                source,
                answered: answers(payload, service)?,
            }))
        }
    }
}

fn dhcp(b: &[u8], from: Ipv4Addr) -> Option<Dhcp> {
    if *b.first()? != 2 || be32(b, 236)? != 0x6382_5363 {
        return None;
    }
    let mut out = Dhcp {
        from: Some(from),
        xid: be32(b, 4)?,
        ..Dhcp::default()
    };
    let mut at = 240;
    // At most 128 options, each inside the message
    for _ in 0..128 {
        let code = *b.get(at)?;
        if code == 255 {
            break;
        }
        if code == 0 {
            at += 1;
            continue;
        }
        let len = usize::from(*b.get(at + 1)?);
        let value = b.get(at + 2..at + 2 + len)?;
        match code {
            53 => out.kind = *value.first()?,
            54 => out.server = v4(value, 0),
            3 => out.router = v4(value, 0),
            6 => {
                out.dns = value
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .take(8)
                    .filter_map(|c| v4(c, 0))
                    .collect()
            }
            _ => {}
        }
        at += 2 + len;
    }
    (out.kind == 2 || out.kind == 5).then_some(out)
}

/// The number of the DHCP exchange a frame this machine sent asks in
pub fn dhcp_asked(b: &[u8]) -> Option<u32> {
    let ip = b.get(14..)?;
    let udp = ip.get(usize::from(ip.first()? & 0xf) * 4..)?;
    let bootp = udp.get(8..)?;
    if be16(b, 12)? != 0x0800 || be16(udp, 0)? != 68 || *bootp.first()? != 1 {
        return None;
    }
    be32(bootp, 4)
}

fn dhcp6(b: &[u8], source: Ipv6Addr) -> Option<Dhcp6> {
    let kind = *b.first()?;
    if kind != 2 && kind != 7 {
        return None;
    }
    let mut at = 4;
    let mut server = Vec::new();
    for _ in 0..64 {
        let (Some(code), Some(len)) = (be16(b, at), be16(b, at + 2)) else {
            break;
        };
        let value = b.get(at + 4..at + 4 + usize::from(len))?;
        if code == 2 {
            server = value[..value.len().min(130)].to_vec();
        }
        at += 4 + usize::from(len);
    }
    Some(Dhcp6 {
        kind,
        source,
        server,
    })
}

fn icmp6(b: &[u8], source: Ipv6Addr) -> Option<Body> {
    let kind = *b.first()?;
    match kind {
        134 => {
            let mut advert = Advert {
                source,
                mac: None,
                lifetime: be16(b, 6)?,
                dns: Vec::new(),
                routes: Vec::new(),
                prefixes: Vec::new(),
            };
            options(b.get(16..)?, |kind, value| match kind {
                1 => advert.mac = mac_at(value, 2),
                3 => {
                    if let (Some(len), Some(prefix)) = (value.get(2), v6(value, 16)) {
                        advert.prefixes.push((prefix, (*len).min(128)));
                    }
                }
                24 => {
                    // The prefix is as long as the option has room for: 0, 8 or 16 bytes
                    let mut prefix = [0u8; 16];
                    let have = value.len().saturating_sub(8).min(16);
                    prefix[..have].copy_from_slice(&value[8..8 + have]);
                    if let Some(len) = value.get(2) {
                        advert.routes.push((prefix.into(), (*len).min(128)));
                    }
                }
                25 => {
                    for chunk in value
                        .get(8..)
                        .unwrap_or_default()
                        .as_chunks::<16>()
                        .0
                        .iter()
                        .take(8)
                    {
                        advert.dns.extend(v6(chunk, 0));
                    }
                }
                _ => {}
            });
            Some(Body::Advert(advert))
        }
        135 | 136 => {
            let target = v6(b, 8)?;
            let mut mac = None;
            options(b.get(24..)?, |option, value| {
                if (option == 1 && kind == 135) || (option == 2 && kind == 136) {
                    mac = mac_at(value, 2);
                }
            });
            Some(Body::Neighbour {
                source,
                target,
                mac,
                advert: kind == 136,
            })
        }
        _ => None,
    }
}

/// The options of a router or neighbour message: each its kind, its length in eights (never 0) and its value
fn options(mut b: &[u8], mut each: impl FnMut(u8, &[u8])) {
    for _ in 0..64 {
        let (Some(&kind), Some(&len)) = (b.first(), b.get(1)) else {
            return;
        };
        let len = usize::from(len) * 8;
        let Some(value) = (len > 0).then(|| b.get(..len)).flatten() else {
            return;
        };
        each(kind, value);
        b = &b[len..];
    }
}

/// A DNS name at `at`: its text and where the message goes on. Pointers are followed at most 16 times.
fn name(msg: &[u8], at: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut pos = at;
    let mut after = None;
    let mut jumps = 0;
    loop {
        let len = usize::from(*msg.get(pos)?);
        if len == 0 {
            return Some((out, after.unwrap_or(pos + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let target = usize::from(be16(msg, pos)? & 0x3fff);
            after.get_or_insert(pos + 2);
            jumps += 1;
            if jumps > 16 || target >= msg.len() {
                return None;
            }
            pos = target;
            continue;
        }
        if len > 63 {
            return None;
        }
        let label = msg.get(pos + 1..pos + 1 + len)?;
        if out.len() + len + 1 > 255 {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        for &b in label {
            out.push(if b.is_ascii_graphic() {
                b.to_ascii_lowercase() as char
            } else {
                '?'
            });
        }
        pos += 1 + len;
    }
}

/// The names a response answers: LLMNR's and mDNS's answer records, NetBIOS's as they are
fn answers(msg: &[u8], service: NameService) -> Option<Vec<String>> {
    let flags = be16(msg, 2)?;
    if flags & 0x8000 == 0 {
        return None;
    }
    let questions = be16(msg, 4)?.min(16);
    let records = be16(msg, 6)?.min(32);
    let mut at = 12;
    for _ in 0..questions {
        let (_, next) = name(msg, at)?;
        at = next + 4;
    }
    let mut out = Vec::new();
    for _ in 0..records {
        let (mut owner, next) = name(msg, at)?;
        let len = usize::from(be16(msg, next + 8)?);
        at = next + 10 + len;
        if at > msg.len() {
            return None;
        }
        if service == NameService::Netbios {
            owner = netbios_name(&owner)?;
        }
        out.push(owner);
    }
    Some(out)
}

/// NetBIOS writes a name of 16 bytes as 32 letters from A to P
fn netbios_name(encoded: &str) -> Option<String> {
    let label = encoded.split('.').next()?.as_bytes();
    if label.len() != 32 {
        return None;
    }
    let mut out = String::new();
    for pair in label.as_chunks::<2>().0 {
        let high = pair[0].checked_sub(b'a')?;
        let low = pair[1].checked_sub(b'a')?;
        if high > 15 || low > 15 {
            return None;
        }
        let b = high << 4 | low;
        if b != 0 && b != b' ' && b.is_ascii_graphic() {
            out.push(b.to_ascii_lowercase() as char);
        }
    }
    Some(out)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const ME: Mac = [2, 0, 0, 0, 0, 1];
    pub const OTHER: Mac = [2, 0, 0, 0, 0, 2];

    pub fn ether(dst: Mac, src: Mac, kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&kind.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    pub fn udp4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut ip = vec![0x45, 0];
        ip.extend_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        ip.extend_from_slice(&sport.to_be_bytes());
        ip.extend_from_slice(&dport.to_be_bytes());
        ip.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        ip.extend_from_slice(&[0, 0]);
        ip.extend_from_slice(payload);
        ip
    }

    pub fn arp_frame(reply: bool, mac: Mac, sender: [u8; 4], target: [u8; 4]) -> Vec<u8> {
        let mut a = vec![0, 1, 8, 0, 6, 4, 0, if reply { 2 } else { 1 }];
        a.extend_from_slice(&mac);
        a.extend_from_slice(&sender);
        a.extend_from_slice(&[0; 6]);
        a.extend_from_slice(&target);
        ether(ME, mac, 0x0806, &a)
    }

    /// What this machine sends to ask for an address
    pub fn dhcp_request(xid: u32) -> Vec<u8> {
        let mut d = vec![0u8; 240];
        d[0] = 1;
        d[4..8].copy_from_slice(&xid.to_be_bytes());
        ether([255; 6], ME, 0x0800, &udp4([0; 4], [255; 4], 68, 67, &d))
    }

    /// An answer to the exchange numbered 7
    pub fn dhcp_frame(kind: u8, server: [u8; 4], router: [u8; 4], dns: [u8; 4]) -> Vec<u8> {
        dhcp_answer(7, kind, server, router, dns)
    }

    pub fn dhcp_answer(
        xid: u32,
        kind: u8,
        server: [u8; 4],
        router: [u8; 4],
        dns: [u8; 4],
    ) -> Vec<u8> {
        let mut d = vec![0u8; 240];
        d[0] = 2;
        d[4..8].copy_from_slice(&xid.to_be_bytes());
        d[236..240].copy_from_slice(&0x6382_5363u32.to_be_bytes());
        d.extend_from_slice(&[53, 1, kind, 54, 4]);
        d.extend_from_slice(&server);
        d.extend_from_slice(&[3, 4]);
        d.extend_from_slice(&router);
        d.extend_from_slice(&[6, 4]);
        d.extend_from_slice(&dns);
        d.push(255);
        ether(ME, OTHER, 0x0800, &udp4(server, [255; 4], 67, 68, &d))
    }

    /// A response holding one answer for `name`
    pub fn dns_response(name: &str) -> Vec<u8> {
        let mut m = vec![0, 1, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 0, 0, 9]);
        m
    }

    pub fn llmnr_frame(mac: Mac, from: [u8; 4], name: &str) -> Vec<u8> {
        ether(
            ME,
            mac,
            0x0800,
            &udp4(from, [10, 0, 0, 5], 5355, 40000, &dns_response(name)),
        )
    }

    pub fn advert_frame(
        source: Ipv6Addr,
        mac: Mac,
        dns: Option<Ipv6Addr>,
        route: Option<(Ipv6Addr, u8)>,
    ) -> Vec<u8> {
        let mut icmp = vec![134, 0, 0, 0, 64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0];
        icmp.extend_from_slice(&[1, 1]);
        icmp.extend_from_slice(&mac);
        if let Some(dns) = dns {
            icmp.extend_from_slice(&[25, 3, 0, 0, 0, 0, 0, 100]);
            icmp.extend_from_slice(&dns.octets());
        }
        if let Some((prefix, len)) = route {
            icmp.extend_from_slice(&[24, 3, len, 0, 0, 0, 0, 100]);
            icmp.extend_from_slice(&prefix.octets());
        }
        let mut ip = vec![0x60, 0, 0, 0];
        ip.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
        ip.extend_from_slice(&[58, 255]);
        ip.extend_from_slice(&source.octets());
        ip.extend_from_slice(&[0; 16]);
        ip.extend_from_slice(&icmp);
        ether([0x33, 0x33, 0, 0, 0, 1], mac, 0x86dd, &ip)
    }

    #[test]
    fn each_kind_reads() {
        let f = frame(&arp_frame(true, OTHER, [10, 0, 0, 1], [10, 0, 0, 5])).unwrap();
        assert_eq!(
            f.body,
            Body::Arp(Arp {
                reply: true,
                sender_mac: OTHER,
                sender: [10, 0, 0, 1].into(),
                target: [10, 0, 0, 5].into()
            })
        );
        let f = frame(&dhcp_frame(2, [10, 0, 0, 1], [10, 0, 0, 1], [1, 1, 1, 1])).unwrap();
        assert_eq!(dhcp_asked(&dhcp_request(7)), Some(7));
        for n in 0..60 {
            assert_eq!(dhcp_asked(&dhcp_request(7)[..n.min(49)]), None);
        }
        assert_eq!(
            dhcp_asked(&dhcp_frame(2, [10, 0, 0, 1], [10, 0, 0, 1], [1; 4])),
            None
        );
        let Body::Dhcp(d) = f.body else {
            panic!("not DHCP")
        };
        assert_eq!(
            (d.kind, d.server, d.router, d.xid),
            (2, Some([10, 0, 0, 1].into()), Some([10, 0, 0, 1].into()), 7)
        );
        let f = frame(&llmnr_frame(OTHER, [10, 0, 0, 9], "SRV-ab12")).unwrap();
        let Body::Names(n) = f.body else {
            panic!("not names")
        };
        assert_eq!(
            (n.service, n.answered),
            (NameService::Llmnr, vec!["srv-ab12".to_string()])
        );
        let dns: Ipv6Addr = "fe80::53".parse().unwrap();
        let route: Ipv6Addr = "2001:db8::".parse().unwrap();
        let f = frame(&advert_frame(
            "fe80::1".parse().unwrap(),
            OTHER,
            Some(dns),
            Some((route, 48)),
        ))
        .unwrap();
        let Body::Advert(a) = f.body else {
            panic!("not an advertisement")
        };
        assert_eq!(
            (a.mac, a.dns, a.routes, a.lifetime),
            (Some(OTHER), vec![dns], vec![(route, 48)], 1800)
        );
    }

    /// `frame` with `headers` between its IPv6 header and what it carried: each header's first byte names the next
    pub fn extended(frame: &[u8], headers: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let (mut out, inner) = (frame[..54].to_vec(), frame[20]);
        for (i, (kind, rest)) in headers.iter().enumerate() {
            if i == 0 {
                out[20] = *kind;
            }
            out.push(headers.get(i + 1).map_or(inner, |h| h.0));
            out.extend_from_slice(rest);
        }
        out.extend_from_slice(&frame[54..]);
        let length = (out.len() - 54) as u16;
        out[18..20].copy_from_slice(&length.to_be_bytes());
        out
    }

    #[test]
    fn an_advertisement_behind_extension_headers_is_read() {
        let plain = advert_frame("fe80::1".parse().unwrap(), OTHER, None, None);
        let options = vec![0, 1, 4, 0, 0, 0, 0];
        for chain in [
            vec![(0, options.clone())],
            vec![(60, options.clone())],
            vec![(43, options.clone())],
            vec![
                (0, options.clone()),
                (60, options.clone()),
                (60, options.clone()),
            ],
            (0..20).map(|_| (60, options.clone())).collect(),
        ] {
            let f = frame(&extended(&plain, &chain)).expect("dropped");
            assert!(matches!(f.body, Body::Advert(_)), "{chain:?}");
        }
        // In fragments the kernel ignores it too
        let atomic = vec![0, 0, 0, 0, 0, 0, 1];
        assert!(frame(&extended(&plain, &[(44, atomic)])).is_none());
        // A header that says it is longer than the frame, and every length cut
        let long = extended(&plain, &[(60, vec![200, 0, 0, 0, 0, 0, 0])]);
        assert!(frame(&long).is_none());
        let good = extended(&plain, &[(0, options.clone()), (60, options)]);
        for n in 0..good.len() {
            let _ = frame(&good[..n]);
        }
    }

    #[test]
    fn what_does_not_fit_is_nothing() {
        let good = [
            arp_frame(true, OTHER, [10, 0, 0, 1], [10, 0, 0, 5]),
            dhcp_frame(5, [10, 0, 0, 1], [10, 0, 0, 1], [1, 1, 1, 1]),
            llmnr_frame(OTHER, [10, 0, 0, 9], "abc"),
            advert_frame(
                "fe80::1".parse().unwrap(),
                OTHER,
                Some("fe80::2".parse().unwrap()),
                Some(("2001::".parse().unwrap(), 3)),
            ),
        ];
        for f in &good {
            for n in 0..f.len() {
                let _ = frame(&f[..n]);
            }
        }
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for i in 0..200_000usize {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let mut bytes = good[i % good.len()].clone();
            for k in 0..(seed % 8 + 1) {
                let at = ((seed >> k) as usize) % bytes.len();
                bytes[at] = (seed >> (k + 17)) as u8;
            }
            if i % 7 == 0 {
                bytes.truncate((seed as usize) % bytes.len());
            }
            let _ = frame(&bytes);
        }
        assert!(frame(&[]).is_none());
        assert!(frame(&vec![0xff; 9000]).is_none());
    }

    #[test]
    fn a_name_that_points_at_itself_ends() {
        let mut m = vec![0, 1, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(answers(&m, NameService::Llmnr), None);
    }

    #[test]
    fn a_query_is_no_answer_and_netbios_reads() {
        let mut m = dns_response("x");
        m[2] = 0;
        assert_eq!(answers(&m, NameService::Llmnr), None);
        assert_eq!(
            netbios_name(&format!("gegb{}aa", "ca".repeat(13))).as_deref(),
            Some("da")
        );
        assert_eq!(netbios_name("zz"), None);
    }

    #[test]
    fn a_mac_reads_and_writes() {
        assert_eq!(mac_parse("0a:1B:ff:00:00:01"), Some([10, 27, 255, 0, 0, 1]));
        assert_eq!(mac_parse("0a:1b:ff:00:00"), None);
        assert_eq!(mac_parse("0a:1b:ff:00:00:01:02"), None);
        assert_eq!(mac_parse("x:x:x:x:x:x"), None);
        assert_eq!(mac_text(&[10, 27, 255, 0, 0, 1]), "0a:1b:ff:00:00:01");
    }
}
