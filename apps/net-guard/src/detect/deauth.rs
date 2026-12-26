//! N3, pushed off your network (NET_DEAUTH, detect only). On a protected link the kernel drops forged disconnects and
//! reports each; on an unprotected one a forged frame cannot be told from a real one, so the words say "may". Either,
//! followed by a join to an access point not seen before, is critical: the way a twin takes a client over.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use super::{Detector, Needs};
use crate::config::Key;
use crate::event::{Ap, Event, Link};
use crate::guard::{Finding, Guard, Level, tactic};
use crate::netlink::Mlme;
use crate::parse::{Mac, mac_parse};

/// Refused frames on a protected link: this many within this long
pub const REFUSED: usize = 5;
pub const REFUSED_WINDOW: Duration = Duration::from_secs(10);
/// Disconnects from the access point on an unprotected link
pub const FORCED: usize = 3;
pub const FORCED_WINDOW: Duration = Duration::from_secs(60);
/// The signal under which a lost link is expected rather than forced
pub const FAIR_SIGNAL: u8 = 35;
/// How long after either a join to an unknown access point counts as the same attack
pub const CHAIN_WINDOW: Duration = Duration::from_secs(120);
/// The same link is said at most once in this long
const SAID_AGAIN: Duration = Duration::from_secs(600);

#[derive(Default)]
struct Seen {
    refused: VecDeque<Instant>,
    forced: VecDeque<Instant>,
    /// When a threshold was last passed
    pushed: Option<Instant>,
    said: Option<Instant>,
}

#[derive(Default)]
pub struct Deauth {
    links: HashMap<String, Seen>,
}

fn prune(times: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while times
        .front()
        .is_some_and(|&t| now.duration_since(t) > window)
        || times.len() > 64
    {
        times.pop_front();
    }
}

/// The maker's part of an address, without the bit that says it was made up for a second network
fn maker(mac: &Mac) -> [u8; 3] {
    [mac[0] & !0x02, mac[1], mac[2]]
}

/// Whether the link's frames are protected: the access point offers it and NetworkManager takes it up when offered
fn protected(ap: &Ap) -> bool {
    ap.protection.mfp_capable
}

impl Deauth {
    fn count(&mut self, guard: &mut Guard, link: &Link, refused: bool) {
        let now = guard.instant;
        let seen = self.links.entry(link.uuid.clone()).or_default();
        let (times, window, need) = if refused {
            (&mut seen.refused, REFUSED_WINDOW, REFUSED)
        } else {
            (&mut seen.forced, FORCED_WINDOW, FORCED)
        };
        // A frame and the disconnect it makes are one
        if !refused
            && times
                .back()
                .is_some_and(|&t| now.duration_since(t) < Duration::from_secs(1))
        {
            return;
        }
        times.push_back(now);
        prune(times, now, window);
        if times.len() < need {
            return;
        }
        seen.pushed = Some(now);
        if seen
            .said
            .is_some_and(|t| now.duration_since(t) < SAID_AGAIN)
        {
            return;
        }
        seen.said = Some(now);
        let name = &link.name;
        let text = if refused {
            format!(
                "Forged disconnects are being sent at this computer on {name}; its protection held"
            )
        } else {
            format!(
                "Something may be forcing this computer off {name}: the access point ended the link {FORCED} times \
                 within a minute with a fair signal"
            )
        };
        guard.finding(Finding {
            key: Key::Deauth,
            level: Level::Normal,
            tactic: tactic::CREDENTIAL_ACCESS,
            text,
            allow: Some(link.uuid.clone()),
            subject: None,
            about: "",
            uuid: Some(link.uuid.clone()),
        });
    }

    fn joined(&mut self, guard: &mut Guard, link: &Link) {
        if link.known_ap != Some(false) {
            return;
        }
        let Some(seen) = self.links.get_mut(&link.uuid) else {
            return;
        };
        if seen
            .pushed
            .is_none_or(|t| guard.instant.duration_since(t) > CHAIN_WINDOW)
        {
            return;
        }
        seen.pushed = None;
        // Band steering and meshes push a client off to move it, to access points whose addresses are their maker's
        let same_maker = link.ap.as_ref().is_some_and(|ap| {
            guard.store.networks.get(&link.uuid).is_some_and(|n| {
                n.aps
                    .iter()
                    .filter_map(|a| mac_parse(&a.bssid))
                    .any(|b| maker(&b) == maker(&ap.bssid))
            })
        });
        guard.finding(Finding {
            key: Key::Deauth,
            level: if same_maker {
                Level::Normal
            } else {
                Level::Critical
            },
            tactic: tactic::CREDENTIAL_ACCESS,
            text: format!(
                "This computer was pushed off {} and then joined an access point never seen before: it may be a \
                 twin of your network",
                link.name
            ),
            allow: Some(link.uuid.clone()),
            subject: None,
            about: "",
            uuid: Some(link.uuid.clone()),
        });
    }
}

impl Detector for Deauth {
    fn name(&self) -> &'static str {
        "deauth"
    }

    fn keys(&self) -> &'static [Key] {
        &[Key::Deauth]
    }

    fn needs(&self) -> Needs {
        Needs {
            wifi: true,
            scan: true,
            ..Needs::default()
        }
    }

    fn event(&mut self, guard: &mut Guard, event: &Event) {
        match event {
            Event::Wifi { link, event } => {
                let Some(ap) = &link.ap else { return };
                match event {
                    Mlme::Refused { .. } if protected(ap) => self.count(guard, link, true),
                    // From the access point's address, not sent by this machine itself
                    Mlme::Frame { from, .. }
                        if !protected(ap)
                            && *from == ap.bssid
                            && Some(*from) != link.own_mac
                            && ap.strength >= FAIR_SIGNAL =>
                    {
                        self.count(guard, link, false);
                    }
                    Mlme::Disconnect { by_ap: true, .. }
                        if !protected(ap) && ap.strength >= FAIR_SIGNAL =>
                    {
                        self.count(guard, link, false);
                    }
                    _ => {}
                }
            }
            Event::Joined(link) => self.joined(guard, link),
            Event::Changed { link, old } => {
                let bssid = |l: &Link| l.ap.as_ref().map(|a| a.bssid);
                if bssid(link) != bssid(old) {
                    self.joined(guard, link);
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

    fn frame(link: &Link) -> Mlme {
        Mlme::Frame {
            ifindex: 3,
            from: link.ap.as_ref().unwrap().bssid,
            to: [2; 6],
            reason: 7,
        }
    }

    fn open(mut link: Link) -> Link {
        link.ap.as_mut().unwrap().protection.mfp_capable = false;
        link
    }

    fn tick(g: &mut Guard, d: &mut Deauth, link: &Link, event: &Mlme, secs: u64) {
        g.instant += Duration::from_secs(secs);
        d.event(g, &Event::Wifi { link, event });
    }

    #[test]
    fn five_refused_on_a_protected_link() {
        let mut g = Guard::seeded(config(&[Key::Deauth]));
        let mut d = Deauth::default();
        let link = wifi("u");
        for _ in 0..4 {
            tick(&mut g, &mut d, &link, &Mlme::Refused { ifindex: 3 }, 1);
        }
        assert!(g.found.is_empty());
        tick(&mut g, &mut d, &link, &Mlme::Refused { ifindex: 3 }, 1);
        let f = g.found.pop().unwrap();
        assert_eq!(f.level, Level::Normal);
        assert!(f.text.contains("held"));
        // Not again for every frame after
        for _ in 0..20 {
            tick(&mut g, &mut d, &link, &Mlme::Refused { ifindex: 3 }, 1);
        }
        assert!(g.found.is_empty());
    }

    #[test]
    fn slow_ones_and_a_weak_signal_and_our_own_say_nothing() {
        let mut g = Guard::seeded(config(&[Key::Deauth]));
        let mut d = Deauth::default();
        let link = open(wifi("u"));
        for _ in 0..5 {
            tick(&mut g, &mut d, &link, &frame(&link), 40);
        }
        let mut weak = link.clone();
        weak.ap.as_mut().unwrap().strength = 20;
        for _ in 0..5 {
            tick(&mut g, &mut d, &weak, &frame(&weak), 2);
        }
        let ours = Mlme::Frame {
            ifindex: 3,
            from: [2, 0, 0, 0, 0, 1],
            to: [3; 6],
            reason: 3,
        };
        for _ in 0..5 {
            tick(&mut g, &mut d, &link, &ours, 2);
        }
        assert!(g.found.is_empty());
    }

    #[test]
    fn a_push_to_the_same_makers_equipment_is_not_critical() {
        let mut g = Guard::seeded(config(&[Key::Deauth]));
        let mut d = Deauth::default();
        let link = open(wifi("u"));
        let mut net = crate::store::Network::default();
        net.learn_ap(crate::detect::twin::access_point(&link).unwrap());
        g.store.networks.insert("u".into(), net);
        for _ in 0..3 {
            tick(&mut g, &mut d, &link, &frame(&link), 5);
        }
        g.found.clear();
        // Another band of the same box: its address differs in the last byte and the made-up bit
        let mut band = link.clone();
        let bssid = &mut band.ap.as_mut().unwrap().bssid;
        (bssid[0], bssid[5]) = (bssid[0] | 0x02, 9);
        band.known_ap = Some(false);
        d.event(&mut g, &Event::Joined(&band));
        assert_eq!(g.found.pop().unwrap().level, Level::Normal);
    }

    #[test]
    fn three_forced_then_an_unknown_access_point_is_critical() {
        let mut g = Guard::seeded(config(&[Key::Deauth]));
        let mut d = Deauth::default();
        let link = open(wifi("u"));
        for _ in 0..3 {
            tick(&mut g, &mut d, &link, &frame(&link), 5);
            // The disconnect of the same frame counts once
            d.event(
                &mut g,
                &Event::Wifi {
                    link: &link,
                    event: &Mlme::Disconnect {
                        ifindex: 3,
                        by_ap: true,
                        reason: 7,
                    },
                },
            );
        }
        assert_eq!(g.found.pop().unwrap().level, Level::Normal);
        let mut twin = link.clone();
        twin.known_ap = Some(false);
        g.instant += Duration::from_secs(30);
        d.event(&mut g, &Event::Joined(&twin));
        assert_eq!(g.found.pop().unwrap().level, Level::Critical);
        // Once, and not for a known one
        d.event(&mut g, &Event::Joined(&twin));
        twin.known_ap = Some(true);
        d.event(&mut g, &Event::Joined(&twin));
        assert!(g.found.is_empty());
    }
}
