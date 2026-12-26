//! What a detector may do: say what it found (the one `finding()`), set a timer, ask resolved for a name, send a frame,
//! and read or keep what the networks looked like. The event loop carries these out; a detector touches nothing else,
//! which is what lets its rules be tried without a network.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::config::{Config, Key, Mode};
use crate::event::Link;
use crate::parse::Mac;
use crate::store::Store;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Quiet,
    Normal,
    Critical,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Quiet => "quiet",
            Level::Normal => "normal",
            Level::Critical => "critical",
        }
    }
}

/// The ATT&CK tactics the guard's findings belong to
pub mod tactic {
    pub const CREDENTIAL_ACCESS: &str = "Credential Access";
    pub const INITIAL_ACCESS: &str = "Initial Access";
    pub const DEFENSE_IMPAIRMENT: &str = "Defense Impairment";
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub key: Key,
    pub level: Level,
    pub tactic: &'static str,
    /// An English sentence; every name in it already cleaned
    pub text: String,
    /// What `ame security allow KEY ENTRY` would add for it to stop being said
    pub allow: Option<String>,
    /// What an allowlist's glob may match besides, and nothing else reads: a name that was looked up
    pub subject: Option<String>,
    /// What a switch that looks at several things saw, so that a flood of one does not hide another
    pub about: &'static str,
    /// The link it happened on, by its profile's UUID
    pub uuid: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum Action {
    /// A frame on a link
    Send {
        ifindex: u32,
        protocol: u16,
        dst: Mac,
        frame: Vec<u8>,
    },
    /// A lookup through resolved on a link, answered as `Event::Resolved`
    Resolve {
        owner: &'static str,
        ifindex: u32,
        name: String,
        token: u64,
    },
}

/// The DHCP exchanges of this machine's own remembered for each link
const ASKED: usize = 16;

pub struct Guard {
    pub config: Config,
    pub store: Store,
    /// Seconds since the epoch, set by the loop before events are handed out
    pub now: u64,
    pub instant: Instant,
    /// Encrypted DNS is on and not paused, so no network answers lookups
    pub encrypted_dns: bool,
    /// Every link that is up, by profile UUID
    pub links: BTreeMap<String, Link>,
    pub found: Vec<Finding>,
    pub actions: Vec<Action>,
    pub timers: Vec<(Instant, &'static str, u64)>,
    /// The detector being called, which owns the timers it sets
    pub owner: &'static str,
    /// The numbers of the DHCP exchanges this machine started, newest last, by interface
    asked: HashMap<u32, VecDeque<u32>>,
    random: Box<dyn FnMut() -> u64>,
}

/// The kernel's random bytes
fn os_random() -> u64 {
    let mut bytes = [0u8; 8];
    // SAFETY: the buffer and its length
    let n = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
    if n != bytes.len() as isize {
        // Only before the pool is ready, which is long past by the time a network is joined
        return std::time::UNIX_EPOCH
            .elapsed()
            .map_or(0, |d| d.as_nanos() as u64);
    }
    u64::from_ne_bytes(bytes)
}

impl Guard {
    pub fn new(config: Config, store: Store) -> Guard {
        Guard {
            config,
            store,
            now: 0,
            instant: Instant::now(),
            encrypted_dns: false,
            links: BTreeMap::new(),
            found: Vec::new(),
            actions: Vec::new(),
            timers: Vec::new(),
            owner: "",
            asked: HashMap::new(),
            random: Box::new(os_random),
        }
    }

    /// For tests: what `random` answers next, from a counter
    #[cfg(test)]
    pub fn seeded(config: Config) -> Guard {
        let mut guard = Guard::new(config, Store::default());
        let mut n = 0u64;
        guard.random = Box::new(move || {
            n = n.wrapping_add(0x9e37_79b9_7f4a_7c15);
            n
        });
        guard.now = 1_000_000;
        guard
    }

    pub fn finding(&mut self, finding: Finding) {
        if self.config.mode(finding.key) != Mode::Off {
            self.found.push(finding);
        }
    }

    /// This machine asked for an address in the exchange `xid`
    pub fn ask(&mut self, ifindex: u32, xid: u32) {
        let asked = self.asked.entry(ifindex).or_default();
        if asked.contains(&xid) {
            return;
        }
        if asked.len() == ASKED {
            asked.pop_front();
        }
        asked.push_back(xid);
    }

    /// Nothing is known of what was asked on this interface: it is watched from now on, or gone
    pub fn ask_afresh(&mut self, ifindex: u32) {
        self.asked.remove(&ifindex);
    }

    /// Whether an answer in the exchange `xid` is one to this machine. While none of its questions was heard, as after
    /// the guard started in the middle of a lease, any may be.
    pub fn asked(&self, ifindex: u32, xid: u32) -> bool {
        self.asked.get(&ifindex).is_none_or(|a| a.contains(&xid))
    }

    pub fn random(&mut self) -> u64 {
        (self.random)()
    }

    /// Calls the owner back with `token` after `wait`; a timer of the same token is replaced
    pub fn after(&mut self, wait: Duration, token: u64) {
        self.cancel(token);
        self.timers.push((self.instant + wait, self.owner, token));
    }

    pub fn cancel(&mut self, token: u64) {
        let owner = self.owner;
        self.timers.retain(|&(_, o, t)| o != owner || t != token);
    }

    pub fn link(&self, uuid: &str) -> Option<&Link> {
        self.links.get(uuid)
    }

    pub fn link_by_index(&self, ifindex: u32) -> Option<&Link> {
        self.links
            .values()
            .find(|l| l.ifindex == ifindex && l.kind.local())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::event::{Ap, Kind};
    use crate::netlink::Protection;

    /// A Wi-Fi link as a detector's test starts from: at home, 10.0.0.5/24 behind 10.0.0.1
    pub fn wifi(uuid: &str) -> Link {
        let mut link = Link::new(3, uuid);
        link.iface = "wlan0".into();
        link.name = "Home".into();
        link.kind = Kind::Wifi;
        link.home = true;
        link.primary = true;
        link.own_mac = Some(crate::parse::tests::ME);
        link.address = Some(([10, 0, 0, 5].into(), 24));
        link.gateway = Some([10, 0, 0, 1].into());
        link.gateway_mac = Some([0xaa, 0, 0, 0, 0, 1]);
        link.ap = Some(Ap {
            bssid: [0xbb, 0, 0, 0, 0, 1],
            frequency: 5180,
            strength: 80,
            scanned: true,
            protection: Protection {
                privacy: true,
                wpa2: true,
                wpa3: true,
                mfp_capable: true,
                ..Protection::default()
            },
        });
        link.lease = Some(crate::event::Lease {
            server: Some([10, 0, 0, 1].into()),
            routers: vec![[10, 0, 0, 1].into()],
            dns: vec![[10, 0, 0, 1].into()],
            expiry: 2_000_000,
            routes: Vec::new(),
        });
        link.dns = vec![std::net::IpAddr::from([10, 0, 0, 1])];
        link
    }

    pub fn config(keys: &[Key]) -> Config {
        let mut c = Config::default();
        for &k in keys {
            c.set(k, Mode::On);
        }
        c
    }

    #[test]
    fn a_key_that_is_off_says_nothing_and_a_timer_is_one() {
        let mut g = Guard::seeded(config(&[Key::Router]));
        let f = Finding {
            key: Key::Poison,
            level: Level::Critical,
            tactic: tactic::CREDENTIAL_ACCESS,
            text: "x".into(),
            allow: None,
            subject: None,
            about: "",
            uuid: None,
        };
        g.finding(f.clone());
        assert!(g.found.is_empty());
        g.finding(Finding {
            key: Key::Router,
            ..f
        });
        assert_eq!(g.found.len(), 1);
        g.owner = "a";
        g.after(Duration::from_secs(5), 1);
        g.after(Duration::from_secs(9), 1);
        assert_eq!(g.timers.len(), 1);
        g.cancel(1);
        assert!(g.timers.is_empty());
    }
}
