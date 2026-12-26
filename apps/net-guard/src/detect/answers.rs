//! N7, the network's answers checked (NET_ANSWERS): one made-up name when a network reaches the internet, and a public
//! name that turns to a private address (DNS rebinding). resolved cannot refuse an answer by its content, so this says
//! it and does not prevent it.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use super::{Detector, Needs};
use crate::config::Key;
use crate::event::{DnsAnswer, Event, Link};
use crate::guard::{Action, Finding, Guard, Level, tactic};

/// How long after a public address a private one for the same name counts
const REBIND_WINDOW: Duration = Duration::from_secs(600);
/// Names remembered as public, by hash, in memory
const KEPT: usize = 4096;
/// Endings that only ever name the local network
const LOCAL: [&str; 7] = [
    "local",
    "localhost",
    "home.arpa",
    "internal",
    "lan",
    "localdomain",
    "arpa",
];

#[derive(Default)]
pub struct Answers {
    /// Networks already asked about a made-up name in this connection
    asked: HashSet<String>,
    /// The token of a lookup in flight, by link
    waiting: HashMap<u64, String>,
    next: u64,
    /// Names that had a public address, by link, family and a keyed hash, in memory
    public: HashMap<u64, Instant>,
    hasher: RandomState,
}

/// Addresses that only the local network or this machine can have
pub fn private(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.segments()[0] & 0xfe00 == 0xfc00
                || a.segments()[0] & 0xffc0 == 0xfe80
                || a.to_ipv4_mapped().is_some_and(|v| private(IpAddr::V4(v)))
        }
    }
}

/// An address a block list answers with, which says nothing
fn blocked(a: &IpAddr) -> bool {
    a.is_unspecified() || *a == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
}

fn under(name: &str, suffix: &str) -> bool {
    name == suffix
        || name
            .strip_suffix(suffix)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// A name the network has every right to point anywhere: a local ending, a search domain or a single label
pub fn local_name(name: &str, domains: &[String]) -> bool {
    !name.contains('.')
        || LOCAL.iter().any(|s| under(name, s))
        || domains.iter().any(|d| !d.is_empty() && under(name, d))
}

impl Answers {
    fn ask(&mut self, guard: &mut Guard, link: &Link) {
        if !link.online
            || !link.kind.local()
            || guard.encrypted_dns
            || !link.primary
            || !self.asked.insert(link.uuid.clone())
        {
            return;
        }
        let mut letters = |n: usize| -> String {
            (0..n)
                .map(|_| char::from(b'a' + (guard.random() % 26) as u8))
                .collect()
        };
        // Two labels under an ending that does not exist: a single one would be asked over LLMNR instead
        let name = format!("{}.{}", letters(14), letters(10));
        self.next += 1;
        self.waiting.insert(self.next, link.uuid.clone());
        guard.actions.push(Action::Resolve {
            owner: "answers",
            ifindex: link.ifindex,
            name,
            token: self.next,
        });
    }

    fn seen(&mut self, guard: &mut Guard, answer: &DnsAnswer) {
        let name = answer.name.trim_end_matches('.').to_ascii_lowercase();
        // An answer that came over an interface NetworkManager does not run (another program's tunnel) is not the
        // network's
        let link = guard.links.values().find(|l| match answer.ifindex {
            0 => l.primary,
            i => l.ifindex == i,
        });
        let Some(link) = link.cloned() else { return };
        // A login page answers for every name with its own address, which says nothing about the name
        if link.offline || local_name(&name, &link.domains) {
            return;
        }
        let addresses: Vec<IpAddr> = answer
            .addresses
            .iter()
            .copied()
            .filter(|a| !blocked(a))
            .collect();
        if addresses.is_empty() {
            return;
        }
        let now = guard.instant;
        // Each family for itself: a name may well have a public IPv4 address and a private IPv6 one
        let mut turned = false;
        for v4 in [true, false] {
            let family: Vec<IpAddr> = addresses
                .iter()
                .copied()
                .filter(|a| a.is_ipv4() == v4)
                .collect();
            if family.is_empty() {
                continue;
            }
            let key = self.hasher.hash_one((&link.uuid, &name, v4));
            if family.iter().any(|&a| !private(a)) {
                if self.public.len() >= KEPT {
                    self.public
                        .retain(|_, t| now.duration_since(*t) < REBIND_WINDOW);
                    if self.public.len() >= KEPT {
                        self.public.clear();
                    }
                }
                self.public.insert(key, now);
            } else {
                turned |= self
                    .public
                    .remove(&key)
                    .is_some_and(|t| now.duration_since(t) <= REBIND_WINDOW);
            }
        }
        if !turned {
            return;
        }
        // The name is in no sentence, entry or file: it is what was looked up. An allowlist's glob of it still holds.
        guard.finding(Finding {
            key: Key::Answers,
            level: Level::Normal,
            tactic: tactic::CREDENTIAL_ACCESS,
            text: format!(
                "A name that had a public address now answers with one inside your network on {}: a trick that lets a \
                 web page reach your own devices",
                link.name
            ),
            allow: Some(format!("{} rebinding", link.uuid)),
            subject: Some(name),
            about: "",
            uuid: Some(link.uuid.clone()),
        });
    }
}

impl Detector for Answers {
    fn name(&self) -> &'static str {
        "answers"
    }

    fn keys(&self) -> &'static [Key] {
        &[Key::Answers]
    }

    fn needs(&self) -> Needs {
        Needs {
            names: true,
            ..Needs::default()
        }
    }

    fn event(&mut self, guard: &mut Guard, event: &Event) {
        // What a name resolved to on the links there were says nothing about what it resolves to on these: a tunnel
        // coming up or a login page going away changes the answers
        match event {
            Event::Joined(_) | Event::Left(_) => self.public.clear(),
            Event::Changed { link, old }
                if (
                    link.offline,
                    link.primary,
                    &link.address,
                    &link.dns,
                    &link.domains,
                ) != (
                    old.offline,
                    old.primary,
                    &old.address,
                    &old.dns,
                    &old.domains,
                ) =>
            {
                self.public.clear();
            }
            _ => {}
        }
        match event {
            Event::Joined(link) => self.ask(guard, link),
            Event::Changed { link, old } if link.online && !old.online => self.ask(guard, link),
            Event::Left(link) => {
                self.asked.remove(&link.uuid);
            }
            Event::Resolved {
                token, addresses, ..
            } => {
                let Some(uuid) = self.waiting.remove(token) else {
                    return;
                };
                let Some(link) = guard.link(&uuid).cloned() else {
                    return;
                };
                if addresses.iter().all(blocked) {
                    return;
                }
                guard.finding(Finding {
                    key: Key::Answers,
                    level: Level::Normal,
                    tactic: tactic::CREDENTIAL_ACCESS,
                    text: format!(
                        "The network {} answers for names that do not exist: what it says about a name cannot be \
                         trusted",
                        link.name
                    ),
                    allow: Some(link.uuid.clone()),
                    subject: None,
                    about: "",
                    uuid: Some(link.uuid.clone()),
                });
            }
            Event::Dns(answer) => self.seen(guard, answer),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::tests::{config, wifi};

    fn bench() -> (Guard, Answers, Link) {
        let mut g = Guard::seeded(config(&[Key::Answers]));
        let mut link = wifi("u");
        link.online = true;
        link.domains = vec!["corp.example".into()];
        g.links.insert("u".into(), link.clone());
        (g, Answers::default(), link)
    }

    fn dns(name: &str, addresses: &[&str]) -> DnsAnswer {
        DnsAnswer {
            ifindex: 3,
            name: name.into(),
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn a_made_up_name_asked_once_and_an_answer_said() {
        let (mut g, mut d, link) = bench();
        d.event(&mut g, &Event::Joined(&link));
        d.event(&mut g, &Event::Joined(&link));
        assert_eq!(g.actions.len(), 1);
        let Action::Resolve { name, token, .. } = &g.actions[0] else {
            panic!()
        };
        assert!(name.contains('.') && !local_name(name, &link.domains));
        let token = *token;
        d.event(
            &mut g,
            &Event::Resolved {
                token,
                addresses: &["192.0.2.1".parse().unwrap()],
            },
        );
        assert_eq!(g.found.pop().unwrap().level, Level::Normal);
        // Not while encrypted DNS answers, nor before the internet is reached
        let (mut g, mut d, link) = bench();
        g.encrypted_dns = true;
        d.event(&mut g, &Event::Joined(&link));
        let mut offline = link.clone();
        offline.online = false;
        g.encrypted_dns = false;
        d.event(&mut g, &Event::Joined(&offline));
        assert!(g.actions.is_empty());
    }

    #[test]
    fn public_then_private_is_rebinding() {
        let (mut g, mut d, _) = bench();
        d.event(
            &mut g,
            &Event::Dns(&dns("evil.example.org", &["93.184.216.34"])),
        );
        g.instant += Duration::from_secs(60);
        d.event(
            &mut g,
            &Event::Dns(&dns("Evil.Example.ORG.", &["192.168.1.1"])),
        );
        let f = g.found.pop().unwrap();
        assert_eq!(f.allow.as_deref(), Some("u rebinding"));
        assert_eq!(f.subject.as_deref(), Some("evil.example.org"));
        assert!(
            !f.text.contains("evil"),
            "the name that was looked up is said"
        );
        // Split horizon: only ever private
        d.event(
            &mut g,
            &Event::Dns(&dns("nas.example.org", &["192.168.1.2"])),
        );
        d.event(
            &mut g,
            &Event::Dns(&dns("nas.example.org", &["192.168.1.2"])),
        );
        // A block list, a search domain, a local ending, and too long after
        for name in ["a.example.org", "db.corp.example", "printer.local"] {
            d.event(&mut g, &Event::Dns(&dns(name, &["93.184.216.34"])));
        }
        d.event(&mut g, &Event::Dns(&dns("a.example.org", &["0.0.0.0"])));
        d.event(&mut g, &Event::Dns(&dns("db.corp.example", &["10.0.0.1"])));
        d.event(&mut g, &Event::Dns(&dns("printer.local", &["10.0.0.1"])));
        d.event(
            &mut g,
            &Event::Dns(&dns("late.example.org", &["93.184.216.34"])),
        );
        g.instant += REBIND_WINDOW + Duration::from_secs(1);
        d.event(
            &mut g,
            &Event::Dns(&dns("late.example.org", &["127.0.0.1"])),
        );
        assert!(g.found.is_empty());
    }

    #[test]
    fn another_network_and_a_login_page_are_no_rebinding() {
        let (mut g, mut d, link) = bench();
        let public = |d: &mut Answers, g: &mut Guard| {
            d.event(g, &Event::Dns(&dns("work.example.org", &["93.184.216.34"])));
        };
        let private = |d: &mut Answers, g: &mut Guard| {
            d.event(g, &Event::Dns(&dns("work.example.org", &["10.8.0.7"])));
        };
        // Looked up in a cafe, and again once the office's tunnel is up
        public(&mut d, &mut g);
        let mut vpn = Link::new(9, "v");
        vpn.kind = crate::event::Kind::Vpn;
        d.event(&mut g, &Event::Joined(&vpn));
        private(&mut d, &mut g);
        assert!(g.found.is_empty());
        // A login page that comes back answers with its own address
        public(&mut d, &mut g);
        let mut portal = link.clone();
        (portal.online, portal.offline) = (false, true);
        g.links.insert("u".into(), portal.clone());
        d.event(
            &mut g,
            &Event::Changed {
                link: &portal,
                old: &link,
            },
        );
        private(&mut d, &mut g);
        public(&mut d, &mut g);
        private(&mut d, &mut g);
        assert!(g.found.is_empty());
        // Another program's tunnel, which NetworkManager does not run
        g.links.insert("u".into(), link.clone());
        public(&mut d, &mut g);
        let mut tunnel = dns("work.example.org", &["100.100.0.7"]);
        tunnel.ifindex = 42;
        d.event(&mut g, &Event::Dns(&tunnel));
        assert!(g.found.is_empty());
        // A public IPv4 address and a private IPv6 one are not one turning into the other
        d.event(
            &mut g,
            &Event::Dns(&dns("nas.example.org", &["93.184.216.34"])),
        );
        d.event(&mut g, &Event::Dns(&dns("nas.example.org", &["fd00::5"])));
        assert!(g.found.is_empty());
    }

    #[test]
    fn what_is_private() {
        for a in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(private(a.parse().unwrap()), "{a}");
        }
        for a in ["8.8.8.8", "100.128.0.1", "2001:db8::1"] {
            assert!(!private(a.parse().unwrap()), "{a}");
        }
    }
}
