//! N1, same name, different network (NET_TWIN): at each join of a saved network, and at each roam, the access point, the
//! router and the address server are compared with what the network looked like before. Every one of them can be forged,
//! so these are tripwires.

use super::{Detector, Needs};
use crate::config::Key;
use crate::event::{Event, Kind, Link};
use crate::guard::{Finding, Guard, Level, tactic};
use crate::netlink::Protection;
use crate::parse::mac_text;
use crate::store::{AccessPoint, Network, Picture};

/// 0 open, 1 WEP or WPA, 2 WPA2 or OWE, 3 WPA3
pub fn strength(p: &Protection) -> u8 {
    if p.wpa3 {
        3
    } else if p.wpa2 || p.owe {
        2
    } else if p.wpa || p.privacy {
        1
    } else {
        0
    }
}

/// What the link's picture is now
pub fn picture(link: &Link) -> Picture {
    Picture {
        router_mac: link.gateway_mac.map(|m| mac_text(&m)).unwrap_or_default(),
        server: link
            .lease
            .as_ref()
            .and_then(|l| l.server)
            .map(|s| s.to_string())
            .unwrap_or_default(),
        subnet: link
            .subnet()
            .map(|(a, p)| format!("{a}/{p}"))
            .unwrap_or_default(),
        routers6: link
            .gateway6
            .map(|g| vec![g.to_string()])
            .unwrap_or_default(),
    }
}

pub fn access_point(link: &Link) -> Option<AccessPoint> {
    let ap = link.ap.as_ref()?;
    Some(AccessPoint {
        bssid: mac_text(&ap.bssid),
        strength: strength(&ap.protection),
        mfp: ap.protection.mfp_capable,
    })
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Verdict {
    /// Protection is weaker than it was. `sure` when an honest network cannot look like this: the same access point
    /// asks for less, or one never seen does behind a router never seen.
    Weaker {
        wpa3: bool,
        frames: bool,
        sure: bool,
    },
    /// A new access point, a new router, and a new address server or range, on a home network
    Twin,
    /// A known access point behind a router with another hardware address
    RouterReplaced,
    /// An open network joined by itself where none of its access points was seen
    OpenElsewhere,
    /// Away, the profile's name stands for unrelated places
    ManyPlaces,
}

/// The comparison table, with no side effects
pub fn compare(net: &Network, link: &Link) -> Vec<Verdict> {
    let mut out = Vec::new();
    if net.joins == 0 && net.aps.is_empty() && net.pictures.is_empty() {
        return out;
    }
    let ap = access_point(link);
    let now = picture(link);
    let known_ap = ap.as_ref().is_some_and(|a| net.ap(&a.bssid).is_some());
    let new_router =
        !now.router_mac.is_empty() && !net.pictures.iter().any(|p| p.router_mac == now.router_mac);
    if let Some(ap) = &ap {
        // Only what was asked for before and is not now; a network never seen with protection cannot weaken. A known
        // access point is compared with what it asked for itself: a router asks for more on one band than on another,
        // and a mesh may have an older node. One never seen is compared with the least any of them asked for.
        let scanned = link.ap.as_ref().is_some_and(|a| a.scanned);
        let (strength, mfp) = match net.ap(&ap.bssid) {
            Some(known) => (known.strength, known.mfp),
            None => (
                net.aps.iter().map(|a| a.strength).min().unwrap_or(0),
                !net.aps.is_empty() && net.aps.iter().all(|a| a.mfp),
            ),
        };
        let weaker_key = ap.strength < strength;
        let weaker_frames = scanned && mfp && !ap.mfp;
        if weaker_key || weaker_frames {
            out.push(Verdict::Weaker {
                wpa3: weaker_key && strength == 3,
                frames: weaker_frames,
                // Open or WEP beside protected access points is nothing an honest network offers
                sure: known_ap || new_router || ap.strength <= 1,
            });
        }
    }
    if link.open_auto && ap.is_some() && !known_ap && !net.aps.is_empty() {
        let near = link.seen.iter().any(|b| net.ap(&mac_text(b)).is_some());
        if !near {
            out.push(Verdict::OpenElsewhere);
        }
    }
    if net.many_places || now.router_mac.is_empty() || net.pictures.is_empty() {
        return out;
    }
    let new_server = !now.server.is_empty() && !net.pictures.iter().any(|p| p.server == now.server);
    let new_range = !now.subnet.is_empty() && !net.pictures.iter().any(|p| p.subnet == now.subnet);
    if !new_router {
        return out;
    }
    if known_ap {
        out.push(Verdict::RouterReplaced);
    } else if ap.is_some() && (new_server || new_range) {
        out.push(if link.home {
            Verdict::Twin
        } else {
            Verdict::ManyPlaces
        });
    } else if ap.is_none() && (new_server || new_range) && !link.home {
        out.push(Verdict::ManyPlaces);
    }
    out
}

pub struct Twin;

impl Twin {
    fn check(&self, guard: &mut Guard, link: &Link) {
        let Some(net) = guard.store.networks.get(&link.uuid) else {
            return;
        };
        let learning = net.learning(guard.now);
        let verdicts = compare(net, link);
        let bssid = link
            .ap
            .as_ref()
            .map(|a| mac_text(&a.bssid))
            .unwrap_or_default();
        let allow = Some(format!("{} {bssid}", link.uuid).trim_end().to_string());
        let name = &link.name;
        for v in verdicts {
            let (level, text) = match v {
                Verdict::Weaker { wpa3, frames, sure } => (
                    if sure { Level::Critical } else { Level::Normal },
                    format!(
                        "The network {name} asks for less protection than before ({}): something may be imitating it",
                        match (wpa3, frames) {
                            (true, _) => "WPA3 before, WPA2 or less now",
                            (false, true) => "protected management frames before, none now",
                            _ => "a weaker key method now",
                        }
                    ),
                ),
                Verdict::Twin => (
                    Level::Critical,
                    format!(
                        "A different network is using the name {name}: a new access point, router and address server, \
                         unlike any seen before on this home network"
                    ),
                ),
                Verdict::RouterReplaced => (
                    Level::Normal,
                    format!(
                        "The router of the network {name} may have been replaced: its hardware address is new"
                    ),
                ),
                Verdict::OpenElsewhere => (
                    Level::Normal,
                    format!(
                        "This computer joined the open network {name} by itself in a place where none of its access \
                         points was seen before"
                    ),
                ),
                Verdict::ManyPlaces => {
                    if let Some(n) = guard.store.networks.get_mut(&link.uuid) {
                        n.many_places = true;
                    }
                    continue;
                }
            };
            guard.finding(Finding {
                key: Key::Twin,
                level: if learning { Level::Quiet } else { level },
                tactic: tactic::INITIAL_ACCESS,
                text,
                allow: allow.clone(),
                subject: None,
                about: "",
                uuid: Some(link.uuid.clone()),
            });
        }
    }
}

impl Detector for Twin {
    fn name(&self) -> &'static str {
        "twin"
    }

    fn keys(&self) -> &'static [Key] {
        &[Key::Twin]
    }

    fn needs(&self) -> Needs {
        Needs {
            scan: true,
            neighbours: true,
            ..Needs::default()
        }
    }

    fn event(&mut self, guard: &mut Guard, event: &Event) {
        match event {
            Event::Joined(link) if link.kind.local() => self.check(guard, link),
            Event::Changed { link, old } if link.kind == Kind::Wifi => {
                let bssid = |l: &Link| l.ap.as_ref().map(|a| a.bssid);
                if bssid(link) != bssid(old) {
                    self.check(guard, link);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::tests::{config, wifi};

    fn known(link: &Link) -> Network {
        let mut n = Network {
            name: "Home".into(),
            joins: 10,
            first_seen: 1,
            ..Network::default()
        };
        n.learn_ap(access_point(link).unwrap());
        n.learn_picture(picture(link));
        n
    }

    fn other(mut link: Link, ap: u8, router: u8, server: u8) -> Link {
        link.ap.as_mut().unwrap().bssid[5] = ap;
        link.gateway_mac = Some([0xaa, 0, 0, 0, 0, router]);
        link.lease.as_mut().unwrap().server = Some([10, 0, 0, server].into());
        link
    }

    #[test]
    fn the_table() {
        let home = wifi("u");
        let net = known(&home);
        // The same network
        assert_eq!(compare(&net, &home), vec![]);
        // A mesh or an extender: a new access point, everything behind it the same
        assert_eq!(compare(&net, &other(home.clone(), 9, 1, 1)), vec![]);
        // A replaced router
        assert_eq!(
            compare(&net, &other(home.clone(), 1, 9, 1)),
            vec![Verdict::RouterReplaced]
        );
        // A twin at home
        assert_eq!(
            compare(&net, &other(home.clone(), 9, 9, 9)),
            vec![Verdict::Twin]
        );
        // Away it marks the name as many places instead, and only the protection counts after
        let mut away = other(home.clone(), 9, 9, 9);
        away.home = false;
        assert_eq!(compare(&net, &away), vec![Verdict::ManyPlaces]);
        let mut many = net.clone();
        many.many_places = true;
        assert_eq!(compare(&many, &other(home.clone(), 9, 9, 9)), vec![]);
        // Weaker protection, anywhere, and in a café chain too
        let mut weak = away.clone();
        let p = &mut weak.ap.as_mut().unwrap().protection;
        p.wpa3 = false;
        p.mfp_capable = false;
        assert!(compare(&many, &weak).contains(&Verdict::Weaker {
            wpa3: true,
            frames: true,
            sure: true
        }));
        // Nothing to compare with yet
        assert_eq!(compare(&Network::default(), &home), vec![]);
    }

    #[test]
    fn a_router_that_asks_for_more_on_one_band_is_no_imitation() {
        // WPA3 with protected frames on one band, WPA2 without on the other
        let six = wifi("u");
        let mut five = other(six.clone(), 2, 1, 1);
        let p = &mut five.ap.as_mut().unwrap().protection;
        (p.wpa3, p.mfp_capable) = (false, false);
        let mut net = known(&six);
        // The first time on the other band behind the same router: said, not certain
        assert_eq!(
            compare(&net, &five),
            vec![Verdict::Weaker {
                wpa3: true,
                frames: true,
                sure: false
            }]
        );
        net.learn_ap(access_point(&five).unwrap());
        assert_eq!(compare(&net, &five), vec![]);
        assert_eq!(compare(&net, &six), vec![]);
        // The same access point asking for less than it did itself
        let mut fallen = six.clone();
        fallen.ap.as_mut().unwrap().protection.wpa3 = false;
        assert_eq!(
            compare(&net, &fallen),
            vec![Verdict::Weaker {
                wpa3: true,
                frames: false,
                sure: true
            }]
        );
        // What the access point advertises could not be read: nothing is said about its frames
        let mut unread = six.clone();
        let ap = unread.ap.as_mut().unwrap();
        (ap.scanned, ap.protection.mfp_capable) = (false, false);
        assert_eq!(compare(&net, &unread), vec![]);
    }

    #[test]
    fn an_open_network_somewhere_new() {
        let mut home = wifi("u");
        home.ap.as_mut().unwrap().protection = Protection::default();
        home.open_auto = true;
        home.home = false;
        let net = known(&home);
        let mut new = other(home.clone(), 9, 1, 1);
        assert_eq!(compare(&net, &new), vec![Verdict::OpenElsewhere]);
        // One of its access points is in range: the same place
        new.seen = vec![home.ap.as_ref().unwrap().bssid];
        assert_eq!(compare(&net, &new), vec![]);
        new.seen.clear();
        new.open_auto = false;
        assert_eq!(compare(&net, &new), vec![]);
    }

    #[test]
    fn said_quiet_while_learning_and_allowed_by_access_point() {
        let home = wifi("u");
        let mut g = Guard::seeded(config(&[Key::Twin]));
        let mut net = known(&home);
        net.first_seen = g.now;
        net.joins = 1;
        g.store.networks.insert("u".into(), net.clone());
        let twin = other(home, 9, 9, 9);
        Twin.event(&mut g, &Event::Joined(&twin));
        assert_eq!(g.found.pop().unwrap().level, Level::Quiet);
        net.joins = 9;
        g.store.networks.insert("u".into(), net);
        Twin.event(&mut g, &Event::Joined(&twin));
        let f = g.found.pop().unwrap();
        assert_eq!(
            (f.level, f.allow.as_deref()),
            (Level::Critical, Some("u bb:00:00:00:00:09"))
        );
    }
}
