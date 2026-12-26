//! N4 and S14, a second router appeared and someone is in the middle (NET_ROUTER): the router's hardware address changing
//! mid-session, a second address server, a new IPv6 router, and name servers changing without a new lease.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use super::{Detector, Needs};
use crate::config::Key;
use crate::event::{Event, Link};
use crate::guard::{Finding, Guard, Level, tactic};
use crate::netlink::NUD_VALID;
use crate::parse::{Advert, Body, Dhcp, Mac, mac_text};

/// Both the old and the new hardware address answering within this long is two machines claiming the router
pub const BOTH_ANSWER: Duration = Duration::from_secs(30);
/// Two address servers in one exchange
const EXCHANGE: Duration = Duration::from_secs(10);
/// A router heard in the first minutes of a session is part of the network
pub const SETTLE: Duration = Duration::from_secs(120);
/// Name servers arrive in steps while a link comes up
const DNS_SETTLE: Duration = Duration::from_secs(60);
const KEPT: usize = 16;

/// What an address server handed out
struct Offer {
    xid: u32,
    server: IpAddr,
    at: Instant,
    router: Option<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
    /// In an exchange this machine started
    asked: bool,
}

#[derive(Default)]
struct Session {
    /// The router's hardware address, and when it was last heard
    router: Option<(Mac, Instant)>,
    /// A change waiting to see whether the old one still answers
    pending: Option<Mac>,
    /// Offers and acknowledgements lately
    servers: VecDeque<Offer>,
    routers6: Vec<Ipv6Addr>,
    /// When the link last moved to another access point
    roamed: Option<Instant>,
    /// Hardware addresses the router has had in this session
    had: Vec<Mac>,
}

#[derive(Default)]
pub struct Router {
    links: HashMap<String, Session>,
}

fn find(guard: &mut Guard, link: &Link, level: Level, about: &'static str, entry: &str, text: String) {
    guard.finding(Finding {
        key: Key::Router,
        level,
        tactic: tactic::CREDENTIAL_ACCESS,
        text,
        allow: Some(format!("{} {entry}", link.uuid)),
        subject: None,
        about,
        uuid: Some(link.uuid.clone()),
    });
}

fn learning(guard: &Guard, link: &Link) -> bool {
    guard
        .store
        .networks
        .get(&link.uuid)
        .is_none_or(|n| n.learning(guard.now))
}

/// A token for a link's timer
fn token(uuid: &str) -> u64 {
    uuid.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

impl Router {
    fn session(&mut self, guard: &Guard, link: &Link) -> &mut Session {
        self.links
            .entry(link.uuid.clone())
            .or_insert_with(|| Session {
                router: link.gateway_mac.map(|m| (m, guard.instant)),
                ..Session::default()
            })
    }

    /// `mac` answered for the router's address
    fn claim(&mut self, guard: &mut Guard, link: &Link, mac: Mac, table: &[(IpAddr, Mac)]) {
        let now = guard.instant;
        let session = self.session(guard, link);
        let Some((current, heard)) = session.router else {
            session.router = Some((mac, now));
            return;
        };
        if mac == current {
            session.router = Some((current, now));
            // The old one answers again while a new one was claiming: both are there
            if let Some(other) = session.pending.take() {
                let owner = guard.owner;
                guard
                    .timers
                    .retain(|&(_, o, t)| o != owner || t != token(&link.uuid));
                find(
                    guard,
                    link,
                    Level::Critical,
                    "router",
                    &mac_text(&other),
                    format!(
                        "Two machines answer as the router of {}: {} and {}. Something may be in the middle of your \
                         connection",
                        link.name,
                        mac_text(&current),
                        mac_text(&other)
                    ),
                );
            }
            return;
        }
        // Another of the machines on the network, whose own address is in the table, now says it is the router
        let known_elsewhere = table
            .iter()
            .any(|&(ip, m)| m == mac && ip.is_ipv4() && Some(ip) != link.gateway.map(IpAddr::V4));
        // Behind another access point, an extender often shows the router under an address of its own, and the old one
        // cannot answer there: that alone is no second machine
        let roamed = session
            .roamed
            .is_some_and(|t| now.duration_since(t) < SETTLE);
        if known_elsewhere
            || !roamed && now.duration_since(heard) < BOTH_ANSWER && session.pending == Some(mac)
        {
            find(
                guard,
                link,
                Level::Critical,
                "router",
                &mac_text(&mac),
                format!(
                    "The router of {} now answers from {}, another machine on this network: something may be in the \
                     middle of your connection",
                    link.name,
                    mac_text(&mac)
                ),
            );
            return;
        }
        if session.pending != Some(mac) {
            session.pending = Some(mac);
            guard.after(BOTH_ANSWER, token(&link.uuid));
        }
    }

    fn dhcp(&mut self, guard: &mut Guard, link: &Link, d: &Dhcp) {
        let Some(server) = d.server.or(d.from).map(IpAddr::V4) else {
            return;
        };
        let now = guard.instant;
        // The practice network's attacker makes up its exchange
        let asked = link.practice || guard.asked(link.ifindex, d.xid);
        let session = self.session(guard, link);
        session
            .servers
            .retain(|o| now.duration_since(o.at) <= EXCHANGE);
        if session.servers.len() >= KEPT {
            // Made-up answers never push out those to this machine
            let i = session.servers.iter().position(|o| !o.asked);
            if i.is_none() && !asked {
                return;
            }
            session.servers.remove(i.unwrap_or(0));
        }
        let second = session
            .servers
            .iter()
            .any(|o| o.xid == d.xid && o.server != server);
        session.servers.push_back(Offer {
            xid: d.xid,
            server,
            at: now,
            router: d.router,
            dns: d.dns.iter().copied().take(8).collect(),
            asked,
        });
        if !second {
            return;
        }
        let lease = link.lease.as_ref();
        let own = lease.and_then(|l| l.server).map(IpAddr::V4);
        // The one that is not the lease's server is the newcomer, and what it hands out is what is judged
        let Some(newcomer) = session
            .servers
            .iter()
            .rev()
            .find(|o| o.xid == d.xid && Some(o.server) != own)
        else {
            return;
        };
        let other = newcomer.server;
        let changes = lease.is_some_and(|l| {
            newcomer.router.is_some_and(|r| !l.routers.contains(&r))
                || newcomer.dns.iter().any(|a| !l.dns.contains(a))
        });
        find(
            guard,
            link,
            // An answer nobody here asked for hands this machine nothing, and anybody can make one up
            if changes && asked {
                Level::Critical
            } else {
                Level::Normal
            },
            "dhcp",
            &other.to_string(),
            format!(
                "A second address server answers on {}: {other}{}",
                link.name,
                if changes {
                    ", and it hands out another router or name servers"
                } else {
                    ""
                }
            ),
        );
    }

    fn advert(&mut self, guard: &mut Guard, link: &Link, advert: &Advert, src_mac: Mac) {
        if advert.lifetime == 0 && advert.dns.is_empty() {
            return;
        }
        let now = guard.instant;
        let learn = learning(guard, link);
        let remembered = guard.store.networks.get(&link.uuid).is_some_and(|n| {
            n.pictures
                .iter()
                .any(|p| p.routers6.contains(&advert.source.to_string()))
        });
        let session = self.session(guard, link);
        if session.routers6.contains(&advert.source)
            || remembered
            || link.gateway6 == Some(advert.source)
        {
            return;
        }
        if now.duration_since(link.since) < SETTLE {
            if session.routers6.len() < KEPT {
                session.routers6.push(advert.source);
            }
            return;
        }
        let dns = !advert.dns.is_empty();
        // The router itself starting to advertise (a phone's hotspot once its mobile network hands it IPv6) is not
        // another machine
        let own =
            session.router.map(|(m, _)| m) == Some(src_mac) || link.gateway_mac == Some(src_mac);
        find(
            guard,
            link,
            match (learn, dns && !own) {
                (true, _) => Level::Quiet,
                (false, true) => Level::Critical,
                (false, false) => Level::Normal,
            },
            "advert",
            &advert.source.to_string(),
            format!(
                "A new IPv6 router appeared on {} ({}, hardware address {}){}",
                link.name,
                advert.source,
                mac_text(&src_mac),
                if dns && !own {
                    " and hands out name servers, as an attacker in the middle does"
                } else {
                    ""
                }
            ),
        );
    }

    fn changed(&mut self, guard: &mut Guard, link: &Link, old: &Link) {
        let (Some(lease), Some(before)) = (&link.lease, &old.lease) else {
            return;
        };
        if lease.server != before.server && lease.server.is_some() && before.server.is_some() {
            let changes = lease.routers != before.routers || lease.dns != before.dns;
            let server = lease.server.map(|s| s.to_string()).unwrap_or_default();
            // Signing in on a login page often moves the computer to another part of the network, with its own servers
            find(
                guard,
                link,
                if changes && !old.offline {
                    Level::Critical
                } else {
                    Level::Normal
                },
                "lease",
                &server,
                format!(
                    "The address server of {} changed to {server} at the renewal{}",
                    link.name,
                    if changes {
                        ", with another router or name servers"
                    } else {
                        ""
                    }
                ),
            );
        } else if lease.expiry == before.expiry
            && link.dns != old.dns
            && !old.dns.is_empty()
            && guard.instant.duration_since(link.since) >= DNS_SETTLE
        {
            let new: Vec<String> = link
                .dns
                .iter()
                .filter(|d| !old.dns.contains(d))
                .map(|d| d.to_string())
                .collect();
            if new.is_empty() {
                return;
            }
            let new = new.join(", ");
            find(
                guard,
                link,
                Level::Normal,
                "names",
                &new.clone(),
                format!(
                    "The name servers of {} changed without a new lease: now also {new}",
                    link.name
                ),
            );
        }
    }
}

impl Detector for Router {
    fn name(&self) -> &'static str {
        "router"
    }

    fn keys(&self) -> &'static [Key] {
        &[Key::Router]
    }

    fn needs(&self) -> Needs {
        Needs {
            frames: true,
            neighbours: true,
            ..Needs::default()
        }
    }

    fn event(&mut self, guard: &mut Guard, event: &Event) {
        match event {
            Event::Joined(link) if link.kind.local() => {
                self.links.remove(&link.uuid);
                self.session(guard, link);
            }
            Event::Left(link) => {
                self.links.remove(&link.uuid);
                guard.cancel(token(&link.uuid));
            }
            Event::Changed { link, old } if link.kind.local() => {
                let bssid = |l: &Link| l.ap.as_ref().map(|a| a.bssid);
                if bssid(link) != bssid(old) {
                    guard.cancel(token(&link.uuid));
                    let now = guard.instant;
                    let session = self.session(guard, link);
                    session.roamed = Some(now);
                    session.pending = None;
                }
                self.changed(guard, link, old);
            }
            Event::Neighbour {
                link,
                ip,
                mac: Some(mac),
                state,
                table,
            } if state & NUD_VALID != 0 => {
                if Some(*ip) == link.gateway.map(IpAddr::V4) {
                    self.claim(guard, link, *mac, table);
                }
            }
            Event::Frame { link, frame } => match &frame.body {
                Body::Arp(arp)
                    if Some(arp.sender) == link.gateway && Some(arp.sender_mac) != link.own_mac =>
                {
                    self.claim(guard, link, arp.sender_mac, &[]);
                }
                Body::Dhcp(d) => self.dhcp(guard, link, d),
                Body::Advert(a) if Some(frame.src) != link.own_mac => {
                    self.advert(guard, link, a, frame.src)
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn timer(&mut self, guard: &mut Guard, timer: u64) {
        let Some((uuid, session)) = self.links.iter_mut().find(|(u, _)| token(u) == timer) else {
            return;
        };
        let Some(new) = session.pending.take() else {
            return;
        };
        // It changed once and stayed
        let again = session.had.contains(&new);
        if let Some((old, _)) = session.router.replace((new, guard.instant))
            && !session.had.contains(&old)
            && session.had.len() < KEPT
        {
            session.had.push(old);
        }
        let uuid = uuid.clone();
        let Some(link) = guard.link(&uuid).cloned() else {
            return;
        };
        // Going back and forth between access points is said once
        let level = if again || learning(guard, &link) {
            Level::Quiet
        } else {
            Level::Normal
        };
        find(
            guard,
            &link,
            level,
            "router",
            &mac_text(&new),
            format!(
                "The router of {} changed its hardware address to {}",
                link.name,
                mac_text(&new)
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::tests::{config, wifi};
    use crate::parse::frame;
    use crate::parse::tests::{ME, OTHER, advert_frame, arp_frame, dhcp_answer, dhcp_frame};
    use crate::store::Network;

    const ROUTER: Mac = [0xaa, 0, 0, 0, 0, 1];

    struct Bench {
        g: Guard,
        d: Router,
        link: Link,
    }

    fn bench() -> Bench {
        let mut g = Guard::seeded(config(&[Key::Router]));
        g.store.networks.insert(
            "u".into(),
            Network {
                joins: 10,
                first_seen: 1,
                ..Network::default()
            },
        );
        let mut d = Router::default();
        let link = wifi("u");
        g.links.insert("u".into(), link.clone());
        g.owner = "router";
        d.event(&mut g, &Event::Joined(&link));
        Bench { g, d, link }
    }

    impl Bench {
        fn frame(&mut self, bytes: &[u8], secs: u64) {
            self.g.instant += Duration::from_secs(secs);
            let f = frame(bytes).unwrap();
            self.d.event(
                &mut self.g,
                &Event::Frame {
                    link: &self.link,
                    frame: &f,
                },
            );
        }

        fn arp(&mut self, mac: Mac, secs: u64) {
            self.frame(&arp_frame(true, mac, [10, 0, 0, 1], [10, 0, 0, 5]), secs);
        }

        fn levels(&mut self) -> Vec<Level> {
            self.g.found.drain(..).map(|f| f.level).collect()
        }
    }

    #[test]
    fn a_move_to_an_extender_is_not_two_routers() {
        let mut b = bench();
        b.arp(ROUTER, 1);
        let mut old = b.link.clone();
        b.link.ap.as_mut().unwrap().bssid = [0xbb, 0, 0, 0, 0, 2];
        b.d.event(
            &mut b.g,
            &Event::Changed {
                link: &b.link,
                old: &old,
            },
        );
        b.arp(OTHER, 1);
        b.arp(OTHER, 1);
        assert_eq!(b.levels(), vec![], "critical for an extender");
        // The old one answering after all is two machines
        b.arp(ROUTER, 1);
        assert_eq!(b.levels(), vec![Level::Critical]);
        // Signing in on a login page brings other servers, which is said but not certain
        old = b.link.clone();
        old.offline = true;
        let mut signed_in = b.link.clone();
        let lease = signed_in.lease.as_mut().unwrap();
        (lease.server, lease.routers) = (Some([10, 0, 0, 2].into()), vec![[10, 0, 0, 2].into()]);
        b.d.event(
            &mut b.g,
            &Event::Changed {
                link: &signed_in,
                old: &old,
            },
        );
        assert_eq!(b.levels(), vec![Level::Normal]);
    }

    #[test]
    fn the_router_that_starts_ipv6_late_is_not_another() {
        let mut b = bench();
        b.link.gateway_mac = Some(ROUTER);
        let dns = Some("fe80::53".parse().unwrap());
        b.frame(
            &advert_frame("fe80::1".parse().unwrap(), ROUTER, dns, None),
            SETTLE.as_secs() + 60,
        );
        assert_eq!(b.levels(), vec![Level::Normal]);
        b.frame(
            &advert_frame("fe80::66".parse().unwrap(), OTHER, dns, None),
            1,
        );
        assert_eq!(b.levels(), vec![Level::Critical]);
    }

    #[test]
    fn both_answering_is_critical_and_one_change_is_normal() {
        let mut b = bench();
        b.arp(ROUTER, 1);
        b.arp(OTHER, 1);
        assert!(b.levels().is_empty());
        b.arp(ROUTER, 5);
        assert_eq!(b.levels(), vec![Level::Critical]);
        assert!(b.g.timers.is_empty());

        let mut b = bench();
        b.arp(OTHER, 1);
        assert_eq!(b.g.timers.len(), 1);
        let t = b.g.timers.pop().unwrap().2;
        b.g.instant += BOTH_ANSWER;
        b.d.timer(&mut b.g, t);
        assert_eq!(b.levels(), vec![Level::Normal]);
    }

    #[test]
    fn a_neighbour_that_becomes_the_router_is_critical() {
        let mut b = bench();
        let table = [(IpAddr::from([10, 0, 0, 9]), OTHER)];
        let gw = IpAddr::from([10, 0, 0, 1]);
        b.d.event(
            &mut b.g,
            &Event::Neighbour {
                link: &b.link,
                ip: gw,
                mac: Some(OTHER),
                state: 2,
                table: &table,
            },
        );
        assert_eq!(b.levels(), vec![Level::Critical]);
        // A failed entry says nothing
        b.d.event(
            &mut b.g,
            &Event::Neighbour {
                link: &b.link,
                ip: gw,
                mac: Some([9; 6]),
                state: 0x20,
                table: &[],
            },
        );
        assert!(b.levels().is_empty() && b.g.timers.is_empty());
    }

    #[test]
    fn a_second_address_server() {
        let mut b = bench();
        b.frame(
            &dhcp_frame(2, [10, 0, 0, 1], [10, 0, 0, 1], [10, 0, 0, 1]),
            1,
        );
        assert!(b.levels().is_empty());
        b.frame(
            &dhcp_frame(2, [10, 0, 0, 7], [10, 0, 0, 1], [10, 0, 0, 1]),
            1,
        );
        assert_eq!(b.levels(), vec![Level::Normal]);
        b.frame(
            &dhcp_frame(2, [10, 0, 0, 7], [10, 0, 0, 7], [10, 0, 0, 7]),
            1,
        );
        assert_eq!(b.levels(), vec![Level::Critical]);
        // The newcomer answering first is judged by what it hands out, not by what the real server says after it
        let mut b = bench();
        b.frame(
            &dhcp_frame(2, [10, 0, 0, 7], [10, 0, 0, 7], [10, 0, 0, 7]),
            1,
        );
        b.frame(
            &dhcp_frame(2, [10, 0, 0, 1], [10, 0, 0, 1], [10, 0, 0, 1]),
            0,
        );
        assert_eq!(b.levels(), vec![Level::Critical]);
        // Far apart, they are two exchanges
        let mut b = bench();
        b.frame(
            &dhcp_frame(5, [10, 0, 0, 1], [10, 0, 0, 1], [10, 0, 0, 1]),
            1,
        );
        b.frame(
            &dhcp_frame(5, [10, 0, 0, 7], [10, 0, 0, 1], [10, 0, 0, 1]),
            60,
        );
        assert!(b.levels().is_empty());
    }

    #[test]
    fn only_an_answer_to_this_machine_is_certain() {
        let evil = |xid, n: u16| {
            let [a, b] = n.to_be_bytes();
            let server = [10, 1, a, b];
            dhcp_answer(xid, 2, server, server, server)
        };
        let mut b = bench();
        b.g.ask(b.link.ifindex, 7);
        b.frame(
            &dhcp_frame(2, [10, 0, 0, 1], [10, 0, 0, 1], [10, 0, 0, 1]),
            1,
        );
        // Made-up exchanges are said, as no certain thing, and do not push the real one out
        for n in 0..5000 {
            b.frame(&evil(9, n), 0);
        }
        let levels = b.levels();
        assert!(!levels.is_empty() && !levels.contains(&Level::Critical));
        assert!(b.d.links["u"].servers.len() <= KEPT);
        b.frame(&evil(7, 1), 1);
        assert_eq!(b.levels(), vec![Level::Critical]);
        // Exchanges older than the newest few are over
        for xid in 100..200 {
            b.g.ask(b.link.ifindex, xid);
        }
        assert!(!b.g.asked(b.link.ifindex, 7) && b.g.asked(b.link.ifindex, 199));
        b.g.ask_afresh(b.link.ifindex);
        assert!(b.g.asked(b.link.ifindex, 7));
    }

    #[test]
    fn a_new_ipv6_router() {
        let mut b = bench();
        let first: Ipv6Addr = "fe80::1".parse().unwrap();
        let rogue: Ipv6Addr = "fe80::bad".parse().unwrap();
        b.frame(&advert_frame(first, ROUTER, None, None), 10);
        b.frame(&advert_frame(rogue, OTHER, None, None), 200);
        assert_eq!(b.levels(), vec![Level::Normal]);
        b.frame(&advert_frame(rogue, OTHER, Some(rogue), None), 1);
        assert_eq!(b.levels(), vec![Level::Critical]);
        b.frame(&advert_frame(first, ROUTER, Some(first), None), 1);
        assert!(b.levels().is_empty());
        // Our own advertisement, sharing the connection, is not another router
        b.frame(&advert_frame(rogue, ME, Some(rogue), None), 1);
        assert!(b.levels().is_empty());
    }

    #[test]
    fn a_renewal_from_elsewhere_and_dns_changing() {
        let mut b = bench();
        let mut new = b.link.clone();
        new.lease.as_mut().unwrap().server = Some([10, 0, 0, 7].into());
        b.d.event(
            &mut b.g,
            &Event::Changed {
                link: &new,
                old: &b.link,
            },
        );
        assert_eq!(b.levels(), vec![Level::Normal]);
        new.lease.as_mut().unwrap().dns = vec![[10, 0, 0, 7].into()];
        b.d.event(
            &mut b.g,
            &Event::Changed {
                link: &new,
                old: &b.link,
            },
        );
        assert_eq!(b.levels(), vec![Level::Critical]);
        let mut new = b.link.clone();
        new.dns = vec![IpAddr::from([10, 0, 0, 7])];
        b.g.instant += Duration::from_secs(90);
        b.d.event(
            &mut b.g,
            &Event::Changed {
                link: &new,
                old: &b.link,
            },
        );
        assert_eq!(b.levels(), vec![Level::Normal]);
        // With a new lease, the network's own doing
        new.lease.as_mut().unwrap().expiry += 100;
        b.d.event(
            &mut b.g,
            &Event::Changed {
                link: &new,
                old: &b.link,
            },
        );
        assert!(b.levels().is_empty());
    }
}
