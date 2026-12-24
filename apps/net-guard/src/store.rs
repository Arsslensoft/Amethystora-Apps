//! What each known network looked like, in /var/lib/amethystora/net-guard/networks.json (0600, root): at most 256
//! networks of 64 access points each, written whole and renamed into place. The plain class of the plan: access points,
//! router and address server, range, and the profile's name. `ame security network forget` takes it away.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const NETWORKS: usize = 256;
pub const APS: usize = 64;
pub const PICTURES: usize = 8;
/// Learning ends after this many joins, or this many seconds, whichever comes first
pub const LEARN_JOINS: u32 = 3;
pub const LEARN_SECONDS: u64 = 7 * 86400;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct AccessPoint {
    pub bssid: String,
    /// The strongest it asked for: 0 none, 1 WEP or WPA, 2 WPA2 or OWE, 3 WPA3
    #[serde(default)]
    pub strength: u8,
    #[serde(default)]
    pub mfp: bool,
}

/// The layer 3 of one join
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Picture {
    #[serde(default)]
    pub router_mac: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub subnet: String,
    /// The IPv6 routers' link-local addresses seen advertising
    #[serde(default)]
    pub routers6: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Network {
    pub name: String,
    #[serde(default)]
    pub first_seen: u64,
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub joins: u32,
    #[serde(default)]
    pub aps: Vec<AccessPoint>,
    #[serde(default)]
    pub pictures: Vec<Picture>,
    /// Seen with unrelated pictures, as a café chain's networks are: only the protection is compared
    #[serde(default)]
    pub many_places: bool,
    /// The strongest protection any of its access points asked for
    #[serde(default)]
    pub strength: u8,
    #[serde(default)]
    pub mfp: bool,
}

impl Network {
    pub fn learning(&self, now: u64) -> bool {
        self.joins <= LEARN_JOINS && now.saturating_sub(self.first_seen) < LEARN_SECONDS
    }

    pub fn ap(&self, bssid: &str) -> Option<&AccessPoint> {
        self.aps.iter().find(|a| a.bssid == bssid)
    }

    pub fn learn_ap(&mut self, ap: AccessPoint) {
        self.strength = self.strength.max(ap.strength);
        self.mfp |= ap.mfp;
        match self.aps.iter_mut().find(|a| a.bssid == ap.bssid) {
            Some(a) => *a = ap,
            None => {
                if self.aps.len() == APS {
                    self.aps.remove(0);
                }
                self.aps.push(ap);
            }
        }
    }

    pub fn learn_picture(&mut self, picture: Picture) {
        if let Some(p) = self
            .pictures
            .iter_mut()
            .find(|p| p.router_mac == picture.router_mac && p.subnet == picture.subnet)
        {
            p.server = picture.server;
            for r in picture.routers6 {
                if !p.routers6.contains(&r) && p.routers6.len() < 8 {
                    p.routers6.push(r);
                }
            }
            return;
        }
        if self.pictures.len() == PICTURES {
            self.pictures.remove(0);
        }
        self.pictures.push(picture);
    }
}

#[derive(Serialize, Deserialize, Default)]
struct File {
    #[serde(default)]
    networks: BTreeMap<String, Network>,
}

#[derive(Default)]
pub struct Store {
    pub networks: BTreeMap<String, Network>,
    path: PathBuf,
    saved: String,
}

impl Store {
    /// A missing, older or broken file starts empty rather than failing
    pub fn load(path: &Path) -> Store {
        let text = fs::read_to_string(path).unwrap_or_default();
        let mut networks = serde_json::from_str::<File>(&text)
            .map(|f| f.networks)
            .unwrap_or_default();
        networks.retain(|_, n| {
            n.aps.truncate(APS);
            n.pictures.truncate(PICTURES);
            true
        });
        while networks.len() > NETWORKS {
            drop_oldest(&mut networks);
        }
        Store {
            networks,
            path: path.to_path_buf(),
            saved: text,
        }
    }

    /// The network of a profile, made on its first join; the oldest goes when the table is full
    pub fn network(&mut self, uuid: &str, name: &str, now: u64) -> &mut Network {
        if !self.networks.contains_key(uuid) && self.networks.len() >= NETWORKS {
            drop_oldest(&mut self.networks);
        }
        let n = self
            .networks
            .entry(uuid.to_string())
            .or_insert_with(|| Network {
                first_seen: now,
                ..Network::default()
            });
        n.name = name.to_string();
        n.last_seen = now;
        n
    }

    pub fn forget(&mut self, uuid: &str) {
        self.networks.remove(uuid);
    }

    /// Written only when it changed: a temporary file, synced, renamed
    pub fn save(&mut self) -> std::io::Result<()> {
        let text = serde_json::to_string(&File {
            networks: self.networks.clone(),
        })?;
        if text == self.saved || self.path.as_os_str().is_empty() {
            return Ok(());
        }
        write_private(&self.path, text.as_bytes())?;
        self.saved = text;
        Ok(())
    }
}

/// Writes `bytes` to `path`, 0600, by a temporary file that is synced and renamed over it
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("new");
    let _ = fs::remove_file(&tmp);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, path)
}

fn drop_oldest(networks: &mut BTreeMap<String, Network>) {
    if let Some(key) = networks
        .iter()
        .min_by_key(|(_, n)| n.last_seen)
        .map(|(k, _)| k.clone())
    {
        networks.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("net-guard-store-{}-{name}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn written_private_and_read_back() {
        let d = dir("rw");
        let path = d.join("networks.json");
        let mut s = Store::load(&path);
        s.network("u1", "Home", 100).learn_ap(AccessPoint {
            bssid: "aa".into(),
            strength: 3,
            mfp: true,
        });
        s.save().unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let s = Store::load(&path);
        assert_eq!(s.networks["u1"].strength, 3);
        fs::write(&path, &fs::read(&path).unwrap()[..7]).unwrap();
        assert!(Store::load(&path).networks.is_empty());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn bounded() {
        let mut s = Store::default();
        for i in 0..NETWORKS + 10 {
            s.network(&format!("u{i}"), "n", i as u64);
        }
        assert_eq!(s.networks.len(), NETWORKS);
        assert!(!s.networks.contains_key("u0"));
        let n = s.network("u200", "n", 999);
        for i in 0..APS + 5 {
            n.learn_ap(AccessPoint {
                bssid: i.to_string(),
                ..Default::default()
            });
        }
        assert_eq!(n.aps.len(), APS);
    }

    #[test]
    fn learning_ends_at_three_joins_or_seven_days() {
        let mut n = Network {
            first_seen: 1000,
            joins: 1,
            ..Default::default()
        };
        assert!(n.learning(1000));
        n.joins = 4;
        assert!(!n.learning(1000));
        n.joins = 1;
        assert!(!n.learning(1000 + LEARN_SECONDS));
    }
}
