//! N8, said: a name resolved answered is asked of the open Vault, which alone knows the sites and compares. It answers
//! how alike and for which account, never which site; nothing of the name is kept but a keyed hash, in memory, so that
//! it is asked once. Holding such a lookup before it is sent is `amethystora-lookalike-hold`'s.

use std::collections::{HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Detector, Needs};
use crate::config::{Key, Mode};
use crate::event::Event;
use crate::guard::{Finding, Guard, Level, tactic};

/// The names asked about last
const REMEMBERED: usize = 1024;
/// The Vault answers from memory; past this the lookup is simply not said
const PATIENCE: Duration = Duration::from_millis(200);
const MOST_ANSWER: u64 = 64 * 1024;
const MOST_ALLOWED: u64 = 128 * 1024;

pub struct Lookalike {
    vault: PathBuf,
    /// There only while a vault is open, so that a lookup never starts the Vault's service
    marker: PathBuf,
    /// The names the person allowed, as `amethystora-lookalike-hold` keeps them: they are not said either
    allowed: PathBuf,
    /// Says to one account that one of its sites was imitated
    tell: fn(u32),
    keys: RandomState,
    asked: HashSet<u64>,
    order: VecDeque<u64>,
}

fn tell(uid: u32) {
    crate::output::start_unit(
        "systemctl",
        &format!("amethystora-lookalike-notice@{uid}.service"),
    );
}

impl Default for Lookalike {
    fn default() -> Self {
        Lookalike::new(
            "/run/amethystora/vault.sock".into(),
            "/run/amethystora-vault/open".into(),
            "/var/lib/amethystora/net-guard/lookalike-allowed".into(),
            tell,
        )
    }
}

/// The accounts and how alike, out of the Vault's answer
fn matches(answer: &[u8]) -> Vec<(u32, bool)> {
    let Ok(answer) = serde_json::from_slice::<Value>(answer) else {
        return Vec::new();
    };
    let listed = answer["matches"].as_array().into_iter().flatten().take(64);
    listed
        .filter_map(|one| {
            Some((
                u32::try_from(one["uid"].as_u64()?).ok()?,
                // A site's name in front of another domain is said as the same-looking kind is; only the hold tells them apart
                matches!(one["kind"].as_str()?, "strong" | "front"),
            ))
        })
        .collect()
}

/// Whether the name is among the allowed: a salt on the first line, then SHA-256 of the salt and each name, in hex
fn is_allowed(file: &Path, name: &str) -> bool {
    let mut kept = String::new();
    let Ok(file) = std::fs::File::open(file) else {
        return false;
    };
    if file.take(MOST_ALLOWED).read_to_string(&mut kept).is_err() {
        return false;
    }
    let mut lines = kept.split_whitespace();
    let salt = lines
        .next()
        .filter(|salt| salt.len() == 32 && salt.is_ascii());
    let Some(salt) = salt.and_then(|salt| {
        (0..32)
            .step_by(2)
            .map(|at| u8::from_str_radix(&salt[at..at + 2], 16).ok())
            .collect::<Option<Vec<u8>>>()
    }) else {
        return false;
    };
    let digest = Sha256::new()
        .chain_update(salt)
        .chain_update(name)
        .finalize();
    let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    lines.any(|line| line == digest)
}

impl Lookalike {
    fn new(vault: PathBuf, marker: PathBuf, allowed: PathBuf, tell: fn(u32)) -> Lookalike {
        Lookalike {
            vault,
            marker,
            allowed,
            tell,
            keys: RandomState::new(),
            asked: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Whether this name is new, and remembers it
    fn first_time(&mut self, name: &str) -> bool {
        let hashed = self.keys.hash_one(name);
        if !self.asked.insert(hashed) {
            return false;
        }
        self.order.push_back(hashed);
        if self.order.len() > REMEMBERED
            && let Some(old) = self.order.pop_front()
        {
            self.asked.remove(&old);
        }
        true
    }

    fn ask(&self, name: &str) -> std::io::Result<Vec<(u32, bool)>> {
        let mut stream = UnixStream::connect(&self.vault)?;
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        stream.write_all(
            format!("{}\n", json!({"v": 1, "op": "lookalike", "name": name})).as_bytes(),
        )?;
        let mut answer = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut bounded = stream.take(MOST_ANSWER);
        while !answer.ends_with(b"\n") {
            match bounded.read(&mut chunk)? {
                0 => break,
                n => answer.extend_from_slice(&chunk[..n]),
            }
        }
        Ok(matches(&answer))
    }
}

impl Detector for Lookalike {
    fn name(&self) -> &'static str {
        "lookalike"
    }

    fn keys(&self) -> &'static [Key] {
        &[Key::Lookalike]
    }

    fn needs(&self) -> Needs {
        Needs {
            names: true,
            ..Needs::default()
        }
    }

    fn event(&mut self, guard: &mut Guard, event: &Event) {
        let Event::Dns(answer) = event else { return };
        // Nothing open: the name is not remembered either, so that it is asked once a vault is
        if !self.marker.exists() {
            return;
        }
        let name = answer.name.trim_end_matches('.').to_ascii_lowercase();
        if name.len() > 253 || !name.contains('.') || !self.first_time(&name) {
            return;
        }
        if is_allowed(&self.allowed, &name) {
            return;
        }
        // A vault that does not answer costs the lookup nothing: it has been made
        let Ok(found) = self.ask(&name) else { return };
        for (uid, strong) in found {
            // Quiet in the history, and said to that account alone: who looked a name up is not the administrators' to hear,
            // and the sentence names neither the site nor the name
            guard.finding(Finding {
                key: Key::Lookalike,
                level: Level::Quiet,
                tactic: tactic::INITIAL_ACCESS,
                text: if strong {
                    "A looked-up name imitates a site in an open Vault".into()
                } else {
                    "A looked-up name looks nearly like a site in an open Vault".into()
                },
                allow: None,
                subject: None,
                about: "",
                uuid: None,
            });
            if strong && guard.config.mode(Key::Lookalike) == Mode::On {
                (self.tell)(uid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::DnsAnswer;
    use crate::guard::tests::config;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU32, Ordering};

    static TOLD: AtomicU32 = AtomicU32::new(0);

    fn count(uid: u32) {
        TOLD.fetch_add(uid, Ordering::SeqCst);
    }

    #[test]
    fn a_strong_lookalike_is_said_once_and_names_nothing() {
        let dir = std::env::temp_dir().join(format!("ng-lookalike-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (socket, marker) = (dir.join("vault.sock"), dir.join("open"));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let vault = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            (&stream)
                .write_all(b"{\"ok\":true,\"matches\":[{\"uid\":1000,\"kind\":\"strong\"}]}\n")
                .unwrap();
            line
        });
        let mut detector = Lookalike::new(socket, marker.clone(), dir.join("allowed"), count);
        let mut guard = Guard::seeded(config(&[Key::Lookalike]));
        let seen = DnsAnswer {
            ifindex: 2,
            name: "PayPa1.com.".into(),
            addresses: Vec::new(),
        };
        // No vault open: nothing is asked and nothing remembered
        detector.event(&mut guard, &Event::Dns(&seen));
        assert!(guard.found.is_empty() && detector.asked.is_empty());
        std::fs::write(&marker, b"").unwrap();
        detector.event(&mut guard, &Event::Dns(&seen));
        detector.event(&mut guard, &Event::Dns(&seen));
        assert!(vault.join().unwrap().contains("\"name\":\"paypa1.com\""));
        assert_eq!(guard.found.len(), 1);
        assert!(!guard.found[0].text.to_lowercase().contains("paypa"));
        assert_eq!(TOLD.load(Ordering::SeqCst), 1000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_site_in_front_of_another_domain_is_said_like_the_same_looking() {
        let answer =
            b"{\"matches\":[{\"uid\":7,\"kind\":\"front\"},{\"uid\":8,\"kind\":\"medium\"}]}";
        assert_eq!(matches(answer), [(7, true), (8, false)]);
    }

    #[test]
    fn an_allowed_name_is_not_said() {
        let file = std::env::temp_dir().join(format!("ng-allowed-{}", std::process::id()));
        // As the hold writes it: sha256 of the sixteen bytes 00 to 0f, then `paypa1.com`
        let kept = "000102030405060708090a0b0c0d0e0f\n\
                    8b2e50785f8a8e5e597388d687c7a52c499459f202be4d3a75feb211513e8102\n";
        std::fs::write(&file, kept).unwrap();
        assert!(is_allowed(&file, "paypa1.com"));
        assert!(!is_allowed(&file, "paypa1.net"));
        for broken in ["", "zz\n", "000102030405060708090a0b0c0d0e0z\n"] {
            std::fs::write(&file, broken).unwrap();
            assert!(!is_allowed(&file, "paypa1.com"));
        }
        // Allowed: the Vault is not even asked
        std::fs::write(&file, kept).unwrap();
        let marker = file.with_extension("open");
        std::fs::write(&marker, b"").unwrap();
        let mut detector = Lookalike::new(
            "/nonexistent/vault.sock".into(),
            marker.clone(),
            file.clone(),
            count,
        );
        let mut guard = Guard::seeded(config(&[Key::Lookalike]));
        let seen = DnsAnswer {
            ifindex: 2,
            name: "PayPa1.com.".into(),
            addresses: Vec::new(),
        };
        detector.event(&mut guard, &Event::Dns(&seen));
        assert!(guard.found.is_empty());
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_file(&marker);
    }

    #[test]
    fn a_hostile_answer_is_nothing() {
        for answer in [
            &b""[..],
            b"{",
            b"{\"matches\":7}",
            b"{\"matches\":[{\"uid\":-1,\"kind\":\"strong\"},{\"kind\":1}]}",
        ] {
            assert!(matches(answer).is_empty());
        }
    }

    #[test]
    fn what_was_asked_is_forgotten_in_turn() {
        let mut detector = Lookalike::default();
        for n in 0..REMEMBERED + 10 {
            assert!(detector.first_time(&format!("{n}.example")));
        }
        assert_eq!(detector.asked.len(), REMEMBERED);
        assert!(detector.first_time("0.example") && !detector.first_time("500.example"));
    }
}
