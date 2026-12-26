//! N10, detection (NET_ROUTES): routes a network pushed (classless static routes, IPv6 route information), critical when
//! a VPN is up and the route covers public addresses, which pulls that traffic out of the tunnel; and an adapter just
//! plugged in that takes all traffic.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use super::{Detector, Needs};
use crate::config::Key;
use crate::event::{Event, Kind, Link, Route};
use crate::guard::{Finding, Guard, Level, tactic};
use crate::parse::Body;

/// An adapter that becomes the default route this soon after appearing was what plugging it in was for, or not
const FRESH: Duration = Duration::from_secs(30);
const KEPT: usize = 32;

#[derive(Default)]
pub struct Routes {
    appeared: HashMap<String, Instant>,
    /// Pushed by router advertisements, per link
    advertised: HashMap<String, Vec<Route>>,
}

/// Whether any address of `dest/prefix` is a public one
pub fn covers_public(dest: IpAddr, prefix: u8) -> bool {
    match dest {
        IpAddr::V4(a) => {
            let ranges: [(Ipv4Addr, u8); 7] = [
                (Ipv4Addr::new(10, 0, 0, 0), 8),
                (Ipv4Addr::new(172, 16, 0, 0), 12),
                (Ipv4Addr::new(192, 168, 0, 0), 16),
                (Ipv4Addr::new(100, 64, 0, 0), 10),
                (Ipv4Addr::new(169, 254, 0, 0), 16),
                (Ipv4Addr::new(127, 0, 0, 0), 8),
                // multicast and reserved
                (Ipv4Addr::new(224, 0, 0, 0), 3),
            ];
            !ranges.iter().any(|&(net, len)| {
                prefix >= len && u32::from(a) >> (32 - len) == u32::from(net) >> (32 - len)
            })
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            let inside = |net: u16, len: u8| prefix >= len && s >> (16 - len) == net >> (16 - len);
            !(inside(0xfc00, 7) || inside(0xfe80, 10) || inside(0xff00, 8))
        }
    }
}

/// Whether `route` is inside the link's own IPv4 or IPv6 range, which the link reaches anyway
fn own_range(link: &Link, route: &Route) -> bool {
    match route.dest {
        IpAddr::V4(d) => link.subnet().is_some_and(|(net, len)| {
            route.prefix >= len
                && (len == 0 || u32::from(d) >> (32 - len) == u32::from(net) >> (32 - len))
        }),
        IpAddr::V6(d) => link.prefixes6.iter().any(|&(net, len)| {
            route.prefix >= len
                && (len == 0 || u128::from(d) >> (128 - len) == u128::from(net) >> (128 - len))
        }),
    }
}

impl Routes {
    /// The routes pushed to this link, without the default and the link's own range
    fn pushed(&self, link: &Link) -> Vec<Route> {
        let lease = link.lease.iter().flat_map(|l| l.routes.iter());
        let advertised = self.advertised.get(&link.uuid).into_iter().flatten();
        let mut out: Vec<Route> = Vec::new();
        for r in lease.chain(link.routes6.iter()).chain(advertised) {
            if r.prefix != 0
                && !own_range(link, r)
                && !out.iter().any(|o| o.dest == r.dest && o.prefix == r.prefix)
            {
                out.push(r.clone());
                if out.len() == KEPT {
                    break;
                }
            }
        }
        out
    }

    fn check(&self, guard: &mut Guard, link: &Link, already: &[Route]) {
        // A tunnel's own routes are what it is for; only what the network under it pushed is judged
        if !link.kind.local() {
            return;
        }
        let vpn = guard.links.values().any(|l| l.kind == Kind::Vpn);
        let learning = guard
            .store
            .networks
            .get(&link.uuid)
            .is_none_or(|n| n.learning(guard.now));
        for r in self.pushed(link) {
            if already
                .iter()
                .any(|o| o.dest == r.dest && o.prefix == r.prefix)
            {
                continue;
            }
            let critical = vpn && covers_public(r.dest, r.prefix);
            let level = match (critical, learning) {
                (true, _) => Level::Critical,
                (false, true) => Level::Quiet,
                (false, false) => Level::Normal,
            };
            let what = format!("{}/{}", r.dest, r.prefix);
            guard.finding(Finding {
                key: Key::Routes,
                level,
                tactic: tactic::CREDENTIAL_ACCESS,
                text: if critical {
                    format!("The network {} pushed a route to {what} while a VPN is up: that traffic goes outside the VPN", link.name)
                } else {
                    format!("The network {} pushed a route to {what}, which now goes through it", link.name)
                },
                allow: Some(format!("{} {what}", link.uuid)),
                subject: None,
                about: "",
                uuid: Some(link.uuid.clone()),
            });
        }
    }

    fn adapter(&mut self, guard: &mut Guard, link: &Link, was_primary: bool) {
        if !link.primary || was_primary || !link.kind.local() {
            return;
        }
        let Some(at) = self.appeared.remove(&link.iface) else {
            return;
        };
        if guard.instant.duration_since(at) > FRESH {
            return;
        }
        guard.finding(Finding {
            key: Key::Routes,
            level: Level::Normal,
            tactic: tactic::CREDENTIAL_ACCESS,
            text: format!(
                "The network adapter {} was just plugged in and takes all traffic now",
                link.iface
            ),
            allow: Some(link.uuid.clone()),
            subject: None,
            about: "",
            uuid: Some(link.uuid.clone()),
        });
    }
}

impl Detector for Routes {
    fn name(&self) -> &'static str {
        "routes"
    }

    fn keys(&self) -> &'static [Key] {
        &[Key::Routes]
    }

    fn needs(&self) -> Needs {
        Needs {
            frames: true,
            ..Needs::default()
        }
    }

    fn event(&mut self, guard: &mut Guard, event: &Event) {
        match event {
            Event::Appeared { iface } => {
                if self.appeared.len() >= KEPT {
                    self.appeared.clear();
                }
                self.appeared.insert((*iface).to_string(), guard.instant);
            }
            Event::Joined(link) => {
                self.adapter(guard, link, false);
                self.check(guard, link, &[]);
            }
            Event::Changed { link, old } => {
                self.adapter(guard, link, old.primary);
                let before = self.pushed(old);
                self.check(guard, link, &before);
            }
            Event::Left(link) => {
                self.advertised.remove(&link.uuid);
            }
            Event::Frame { link, frame } => {
                let Body::Advert(a) = &frame.body else { return };
                if Some(frame.src) == link.own_mac {
                    return;
                }
                let before = self.pushed(link);
                let routes = self.advertised.entry(link.uuid.clone()).or_default();
                for &(dest, prefix) in &a.routes {
                    let route = Route {
                        dest: dest.into(),
                        prefix,
                        via: Some(a.source.into()),
                    };
                    if routes.len() < KEPT && !routes.contains(&route) {
                        routes.push(route);
                    }
                }
                self.check(guard, link, &before);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::tests::{config, wifi};
    use crate::parse::frame;
    use crate::parse::tests::{OTHER, advert_frame};
    use crate::store::Network;

    fn route(dest: &str, prefix: u8) -> Route {
        Route {
            dest: dest.parse().unwrap(),
            prefix,
            via: None,
        }
    }

    fn bench() -> (Guard, Routes, Link) {
        let mut g = Guard::seeded(config(&[Key::Routes]));
        g.store.networks.insert(
            "u".into(),
            Network {
                joins: 10,
                first_seen: 1,
                ..Network::default()
            },
        );
        let link = wifi("u");
        (g, Routes::default(), link)
    }

    fn vpn(g: &mut Guard) {
        let mut v = Link::new(9, "v");
        v.kind = Kind::Vpn;
        g.links.insert("v".into(), v);
    }

    #[test]
    fn what_is_public() {
        for (a, p) in [
            ("10.1.0.0", 16),
            ("192.168.5.0", 24),
            ("100.64.0.0", 10),
            ("fd00::", 8),
            ("224.0.0.0", 4),
        ] {
            assert!(!covers_public(a.parse().unwrap(), p), "{a}/{p}");
        }
        for (a, p) in [
            ("0.0.0.0", 1),
            ("128.0.0.0", 1),
            ("10.0.0.0", 7),
            ("8.8.8.0", 24),
            ("2000::", 3),
        ] {
            assert!(covers_public(a.parse().unwrap(), p), "{a}/{p}");
        }
    }

    #[test]
    fn pushed_routes_and_the_vpn() {
        let (mut g, mut d, mut link) = bench();
        let lease = link.lease.as_mut().unwrap();
        // The default route and the link's own range say nothing
        lease.routes = vec![
            route("0.0.0.0", 0),
            route("10.0.0.0", 24),
            route("10.0.0.128", 25),
        ];
        d.event(&mut g, &Event::Joined(&link));
        assert!(g.found.is_empty());
        link.lease.as_mut().unwrap().routes = vec![route("10.9.0.0", 16), route("8.0.0.0", 8)];
        d.event(&mut g, &Event::Joined(&link));
        assert_eq!(
            g.found.drain(..).map(|f| f.level).collect::<Vec<_>>(),
            vec![Level::Normal, Level::Normal]
        );
        vpn(&mut g);
        d.event(&mut g, &Event::Joined(&link));
        let levels: Vec<Level> = g.found.drain(..).map(|f| f.level).collect();
        assert_eq!(levels, vec![Level::Normal, Level::Critical]);
        // Unchanged on a renewal
        d.event(
            &mut g,
            &Event::Changed {
                link: &link,
                old: &link,
            },
        );
        assert!(g.found.is_empty());
    }

    #[test]
    fn a_route_from_an_advertisement() {
        let (mut g, mut d, link) = bench();
        vpn(&mut g);
        let bytes = advert_frame(
            "fe80::9".parse().unwrap(),
            OTHER,
            None,
            Some(("2000::".parse().unwrap(), 3)),
        );
        d.event(
            &mut g,
            &Event::Frame {
                link: &link,
                frame: &frame(&bytes).unwrap(),
            },
        );
        assert_eq!(g.found.pop().unwrap().level, Level::Critical);
        d.event(
            &mut g,
            &Event::Frame {
                link: &link,
                frame: &frame(&bytes).unwrap(),
            },
        );
        assert!(g.found.is_empty());
    }

    #[test]
    fn an_adapter_just_plugged_in() {
        let (mut g, mut d, mut link) = bench();
        link.kind = Kind::Ethernet;
        link.iface = "enx1".into();
        d.event(&mut g, &Event::Appeared { iface: "enx1" });
        g.instant += Duration::from_secs(10);
        d.event(&mut g, &Event::Joined(&link));
        assert_eq!(g.found.pop().unwrap().level, Level::Normal);
        d.event(&mut g, &Event::Appeared { iface: "enx1" });
        g.instant += Duration::from_secs(60);
        d.event(&mut g, &Event::Joined(&link));
        assert!(g.found.is_empty());
    }
}
