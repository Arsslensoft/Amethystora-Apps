//! N5, something answers for names that do not exist (NET_POISON). On an away network, a little after joining and then
//! now and again, the guard asks for one made-up host name over LLMNR and mDNS from its own packet socket, so no resolver
//! setting and no cache stands between. Anything that answers for it is lying.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::{Detector, Needs};
use crate::config::Key;
use crate::event::{Event, Link};
use crate::guard::{Action, Finding, Guard, Level, tactic};
use crate::packet::IPV4;
use crate::parse::{Body, Mac, NameService, mac_text};

const FIRST: (u64, u64) = (20, 60);
const LATER: (u64, u64) = (20 * 60, 40 * 60);
/// Names asked and still waiting for an answer
const ASKED: usize = 32;
const ANSWER_WINDOW: Duration = Duration::from_secs(30);

const LLMNR: (Ipv4Addr, Mac, u16) = (
    Ipv4Addr::new(224, 0, 0, 252),
    [0x01, 0x00, 0x5e, 0, 0, 0xfc],
    5355,
);
const MDNS: (Ipv4Addr, Mac, u16) = (
    Ipv4Addr::new(224, 0, 0, 251),
    [0x01, 0x00, 0x5e, 0, 0, 0xfb],
    5353,
);

/// What a name of a machine looks like, so that a poisoner answers it as it would a real one
const HOSTS: [&str; 8] = [
    "desktop",
    "laptop",
    "fileserver",
    "printer",
    "nas",
    "srv",
    "backup",
    "scanner",
];

#[derive(Default)]
pub struct Poison {
    asked: VecDeque<(String, u32, Instant)>,
}

fn token(ifindex: u32) -> u64 {
    u64::from(ifindex)
}

fn between(guard: &mut Guard, (low, high): (u64, u64)) -> Duration {
    Duration::from_secs(low + guard.random() % (high - low + 1))
}

/// A made-up host name, never one used before and never a real one
pub fn made_up(guard: &mut Guard) -> String {
    let host = HOSTS[(guard.random() % HOSTS.len() as u64) as usize];
    let mut suffix = String::new();
    let mut r = guard.random();
    for _ in 0..6 {
        suffix.push(char::from(
            b"abcdefghjkmnpqrstuvwxyz23456789"[(r % 31) as usize],
        ));
        r /= 31;
    }
    format!("{host}-{suffix}")
}

fn checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in header.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A query for the A record of `name`, as an Ethernet frame
pub fn query(
    src_mac: Mac,
    src: Ipv4Addr,
    to: (Ipv4Addr, Mac, u16),
    sport: u16,
    id: u16,
    name: &str,
) -> Vec<u8> {
    let mut dns = id.to_be_bytes().to_vec();
    dns.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        dns.push(label.len().min(63) as u8);
        dns.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    dns.extend_from_slice(&[0, 0, 1, 0, 1]);
    let udp_len = (8 + dns.len()) as u16;
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&(20 + udp_len).to_be_bytes());
    ip.extend_from_slice(&id.to_be_bytes());
    ip.extend_from_slice(&[0, 0, 255, 17, 0, 0]);
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&to.0.octets());
    let sum = checksum(&ip);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut frame = to.1.to_vec();
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&sport.to_be_bytes());
    frame.extend_from_slice(&to.2.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    // IPv4 lets UDP go without its checksum
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&dns);
    frame
}

impl Poison {
    fn ask(&mut self, guard: &mut Guard, link: &Link) {
        let (Some((source, _)), Some(mac)) = (link.address, link.own_mac) else {
            return;
        };
        let name = made_up(guard);
        let sport = 32768 + (guard.random() % 28000) as u16;
        let id = guard.random() as u16;
        for to in [LLMNR, MDNS] {
            let asked = if to.2 == MDNS.2 {
                format!("{name}.local")
            } else {
                name.clone()
            };
            guard.actions.push(Action::Send {
                ifindex: link.ifindex,
                protocol: IPV4,
                dst: to.1,
                frame: query(mac, source, to, sport, id, &asked),
            });
        }
        if self.asked.len() >= ASKED {
            self.asked.pop_front();
        }
        self.asked.push_back((name, link.ifindex, guard.instant));
    }

    fn away(link: &Link) -> bool {
        link.kind.local() && !link.home && link.address.is_some()
    }
}

impl Detector for Poison {
    fn name(&self) -> &'static str {
        "poison"
    }

    fn keys(&self) -> &'static [Key] {
        &[Key::Poison]
    }

    fn needs(&self) -> Needs {
        Needs {
            frames: true,
            ..Needs::default()
        }
    }

    fn event(&mut self, guard: &mut Guard, event: &Event) {
        match event {
            Event::Joined(link) | Event::Changed { link, .. } => {
                let t = token(link.ifindex);
                let pending = guard
                    .timers
                    .iter()
                    .any(|&(_, o, k)| o == guard.owner && k == t);
                if !Self::away(link) {
                    guard.cancel(t);
                } else if !pending {
                    let wait = between(guard, FIRST);
                    guard.after(wait, t);
                }
            }
            Event::Left(link) => guard.cancel(token(link.ifindex)),
            Event::Frame { link, frame } => {
                let Body::Names(names) = &frame.body else {
                    return;
                };
                let now = guard.instant;
                self.asked
                    .retain(|(_, _, t)| now.duration_since(*t) <= ANSWER_WINDOW);
                let hit = self.asked.iter().position(|(name, ifindex, _)| {
                    *ifindex == link.ifindex
                        && names.answered.iter().any(|a| match names.service {
                            NameService::Mdns => a.strip_suffix(".local") == Some(name),
                            _ => a == name,
                        })
                });
                let Some(i) = hit else { return };
                self.asked.remove(i);
                let from = names.source.to_string();
                let mac = mac_text(&frame.src);
                guard.finding(Finding {
                    key: Key::Poison,
                    level: Level::Critical,
                    tactic: tactic::CREDENTIAL_ACCESS,
                    text: format!(
                        "Something on {} answers for names that do not exist ({from}, hardware address {mac}): it can \
                         steal passwords from computers that believe it",
                        link.name
                    ),
                    allow: Some(format!("{} {mac}", link.uuid)),
                    subject: None,
                    about: "",
                    uuid: Some(link.uuid.clone()),
                });
            }
            _ => {}
        }
    }

    fn timer(&mut self, guard: &mut Guard, t: u64) {
        let Some(link) = guard
            .links
            .values()
            .find(|l| token(l.ifindex) == t && Self::away(l))
            .cloned()
        else {
            return;
        };
        self.ask(guard, &link);
        let wait = between(guard, LATER);
        guard.after(wait, t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::tests::{config, wifi};
    use crate::parse::frame;
    use crate::parse::tests::{OTHER, llmnr_frame};

    fn away() -> Link {
        let mut l = wifi("u");
        l.home = false;
        l
    }

    fn joined(g: &mut Guard, d: &mut Poison, link: &Link) {
        g.owner = "poison";
        g.links.insert(link.uuid.clone(), link.clone());
        d.event(g, &Event::Joined(link));
    }

    #[test]
    fn asked_a_little_after_then_every_so_often() {
        let mut g = Guard::seeded(config(&[Key::Poison]));
        let mut d = Poison::default();
        let link = away();
        joined(&mut g, &mut d, &link);
        let (at, _, t) = g.timers[0];
        let wait = at.duration_since(g.instant).as_secs();
        assert!((FIRST.0..=FIRST.1).contains(&wait), "{wait}");
        g.timers.clear();
        d.timer(&mut g, t);
        assert_eq!(g.actions.len(), 2);
        let wait = g.timers[0].0.duration_since(g.instant).as_secs();
        assert!((LATER.0..=LATER.1).contains(&wait), "{wait}");
        // At home nothing is asked
        let mut g = Guard::seeded(config(&[Key::Poison]));
        joined(&mut g, &mut d, &wifi("u"));
        assert!(g.timers.is_empty() && g.actions.is_empty());
    }

    #[test]
    fn an_answer_to_exactly_that_name_is_critical_once() {
        let mut g = Guard::seeded(config(&[Key::Poison]));
        let mut d = Poison::default();
        let link = away();
        joined(&mut g, &mut d, &link);
        let t = g.timers[0].2;
        d.timer(&mut g, t);
        let name = d.asked[0].0.clone();
        let feed = |g: &mut Guard, d: &mut Poison, name: &str| {
            let bytes = llmnr_frame(OTHER, [10, 0, 0, 9], name);
            d.event(
                g,
                &Event::Frame {
                    link: &link,
                    frame: &frame(&bytes).unwrap(),
                },
            );
        };
        feed(&mut g, &mut d, "printer");
        assert!(g.found.is_empty());
        feed(&mut g, &mut d, &name);
        let f = g.found.pop().unwrap();
        assert_eq!(f.level, Level::Critical);
        assert!(f.text.contains("10.0.0.9"));
        feed(&mut g, &mut d, &name);
        assert!(g.found.is_empty());
    }

    #[test]
    fn the_query_is_well_formed_and_the_name_is_never_reused() {
        let mut g = Guard::seeded(config(&[Key::Poison]));
        assert_ne!(made_up(&mut g), made_up(&mut g));
        let f = query([2; 6], [10, 0, 0, 5].into(), LLMNR, 40000, 1, "abc");
        assert_eq!(checksum(&f[14..34]), 0);
        assert_eq!(&f[0..6], &LLMNR.1);
        // A query is not an answer, so our own would never alarm
        assert!(frame(&f).is_none());
    }
}
