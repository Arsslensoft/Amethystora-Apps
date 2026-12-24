//! What the machine's owner chose, read once at the start from `amethystora-security-config --all`, the one reader of
//! /etc/amethystora/security.conf. A change restarts the guard (the key's APPLIES), so nothing watches the file.

use std::process::Command;

macro_rules! keys {
    ($($variant:ident => $conf:literal, $watch:literal;)*) => {
        /// A switch of the guard's, in security.conf
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Key { $($variant),* }

        impl Key {
            pub const ALL: &'static [Key] = &[$(Key::$variant),*];

            /// Its name in security.conf
            pub fn conf(self) -> &'static str {
                match self { $(Key::$variant => $conf),* }
            }

            /// The watcher's key for what it finds, and the allowlist's feature
            pub fn watcher(self) -> &'static str {
                match self { $(Key::$variant => $watch),* }
            }
        }
    };
}

keys! {
    Twin => "NET_TWIN", "net-twin";
    Deauth => "NET_DEAUTH", "net-deauth";
    Router => "NET_ROUTER", "net-router";
    Poison => "NET_POISON", "net-poison";
    Answers => "NET_ANSWERS", "net-answers";
    Lookalike => "NET_LOOKALIKE", "net-lookalike";
    Routes => "NET_ROUTES", "net-routes";
    Proxy => "NET_PROXY", "net-proxy";
    Trust => "NET_TRUST", "net-trust";
    Checks => "NET_CHECKS", "net-checks";
    ClockJump => "CLOCK_JUMP", "clock-jump";
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Off,
    Record,
    On,
}

/// Where proof of a finding is kept (NET_EVIDENCE)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Evidence {
    #[default]
    Off,
    /// Only on networks not named home
    Away,
    On,
}

/// What a certain finding does (NET_RESPONSE)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Response {
    #[default]
    Ask,
    Away,
    Always,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    modes: [Mode; 11],
    pub evidence: Evidence,
    pub response: Response,
}

impl Config {
    pub fn mode(&self, key: Key) -> Mode {
        self.modes[key as usize]
    }

    pub fn set(&mut self, key: Key, mode: Mode) {
        self.modes[key as usize] = mode;
    }

    pub fn on(&self, key: Key) -> bool {
        self.mode(key) != Mode::Off
    }

    /// Anything the guard is there for: proof alone finds nothing to prove
    pub fn wanted(&self) -> bool {
        Key::ALL.iter().any(|&k| self.on(k))
    }

    /// Reads `KEY=value` lines; what it does not know is left as off or the default, as the config helper does
    pub fn parse(text: &str) -> Config {
        let mut config = Config::default();
        for line in text.lines() {
            let Some((name, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            if let Some(&key) = Key::ALL.iter().find(|k| k.conf() == name) {
                config.set(
                    key,
                    match value {
                        "on" => Mode::On,
                        "record" => Mode::Record,
                        _ => Mode::Off,
                    },
                );
            } else if name == "NET_EVIDENCE" {
                config.evidence = match value {
                    "on" => Evidence::On,
                    "away" => Evidence::Away,
                    _ => Evidence::Off,
                };
            } else if name == "NET_RESPONSE" {
                config.response = match value {
                    "away" => Response::Away,
                    "always" => Response::Always,
                    _ => Response::Ask,
                };
            }
        }
        config
    }

    pub fn read(helper: &str) -> Result<Config, String> {
        let out = Command::new(helper)
            .arg("--all")
            .output()
            .map_err(|e| format!("cannot run the config helper: {e}"))?;
        if !out.status.success() {
            return Err("the config helper failed".into());
        }
        Ok(Config::parse(&String::from_utf8_lossy(&out.stdout)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_read_and_the_rest_is_off() {
        let c = Config::parse(
            "NET_TWIN=on\nNET_ROUTER=record\nNET_POISON=maybe\nNET_EVIDENCE=away\nNET_RESPONSE=always\nWATCHER=off\n",
        );
        assert_eq!(c.mode(Key::Twin), Mode::On);
        assert_eq!(c.mode(Key::Router), Mode::Record);
        assert_eq!(c.mode(Key::Poison), Mode::Off);
        assert_eq!(c.evidence, Evidence::Away);
        assert_eq!(c.response, Response::Always);
        assert!(c.wanted());
        assert!(!Config::parse("WATCHER=on\n").wanted());
        assert_eq!(Config::parse("junk\n\n=\n").response, Response::Ask);
    }
}
