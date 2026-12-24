//! `state network`: whether this network is watched and by what, and what could be stopping a connection now.
//! A projection of the helpers that already answer, and of the list of findings the Security app reads. It never
//! gives a network's name, a host's name, an address or where an app connected: those are the person's (in files of
//! root's by design), so a finding is told by its kind and time alone, and the command that shows more is named.

use std::collections::BTreeMap;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::history::ago;
use crate::run;

const QUICK: Duration = Duration::from_secs(4);
const EVENTS: &str = "/var/lib/amethystora/security/events.json";
const BLOCKS: &str = "/var/lib/amethystora/security/network.json";
const HELD_ADAPTERS: &str = "/run/amethystora/adapter-hold/held";
/// More than the watcher ever writes there
const MOST_BYTES: u64 = 4 << 20;
const GUARD_KEYS: [&str; 11] = [
    "NET_TWIN", "NET_DEAUTH", "NET_ROUTER", "NET_POISON", "NET_ANSWERS", "NET_LOOKALIKE", "NET_ROUTES", "NET_PROXY", "NET_TRUST",
    "NET_CHECKS", "CLOCK_JUMP",
];

/// What was read, before it is put in words
#[derive(Default)]
pub struct Read {
    /// security.conf's keys as the machine has them
    pub keys: BTreeMap<String, String>,
    pub guard_running: bool,
    pub pin_router: bool,
    pub vpn_routes: bool,
    pub lookalike_held: bool,
    pub adapter_hold: bool,
    pub adapters_held: usize,
    /// amethystora-net-hold status --json
    pub hold: Value,
    /// "on", "off" or "paused"
    pub dns: String,
    pub vpn_up: bool,
    pub device_disconnected: bool,
    /// events.json and network.json: empty before anything was recorded, Null when this account may not read them
    pub events: Value,
    pub blocks: Value,
    pub install_guard: bool,
}

fn bounded_json(path: &str) -> Value {
    use std::io::Read as _;
    let mut text = String::new();
    let read = std::fs::File::open(path).and_then(|file| file.take(MOST_BYTES).read_to_string(&mut text));
    match read {
        Ok(_) => serde_json::from_str(&text).unwrap_or(Value::Null),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Value::Array(Vec::new()),
        Err(_) => Value::Null,
    }
}

fn said(argv: &[&str]) -> String {
    run::run(argv, QUICK).stdout
}

fn parsed(argv: &[&str]) -> Value {
    serde_json::from_str(&said(argv)).unwrap_or(Value::Null)
}

fn holds(name: &str) -> bool {
    run::run(&["/usr/libexec/amethystora-hardening", "is-on", name], QUICK).ok()
}

/// Everything, asked side by side, so that the answer takes as long as the slowest of them and no longer
fn gather() -> Read {
    thread::scope(|scope| {
        let config = scope.spawn(|| parsed(&["/usr/libexec/amethystora-security-config", "--list", "--json"]));
        let guard = scope.spawn(|| run::run(&["systemctl", "is-active", "--quiet", "amethystora-net-guard.service"], QUICK).ok());
        let pin = scope.spawn(|| holds("pin-router"));
        let routes = scope.spawn(|| holds("vpn-routes"));
        let lookalike = scope.spawn(|| holds("lookalike"));
        let adapter = scope.spawn(|| holds("adapter-hold"));
        let hold = scope.spawn(|| parsed(&["/usr/libexec/amethystora-net-hold", "status", "--json"]));
        let dns = scope.spawn(|| {
            if run::run(&["/usr/libexec/amethystora-dns", "paused"], QUICK).ok() {
                "paused".to_string()
            } else {
                said(&["/usr/libexec/amethystora-dns", "status"]).trim().to_string()
            }
        });
        // Types and states only: never a connection's name
        let devices = scope.spawn(|| said(&["nmcli", "-t", "-f", "TYPE,STATE", "device"]));
        let active = scope.spawn(|| said(&["nmcli", "-t", "-f", "TYPE", "connection", "show", "--active"]));
        let guarded = scope.spawn(|| parsed(&["/usr/libexec/amethystora-dev-install-guard", "status", "--json"]));

        let keys = config.join().unwrap_or_default()["settings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| Some((s["key"].as_str()?.to_string(), s["value"].as_str()?.to_string())))
            .collect();
        Read {
            keys,
            guard_running: guard.join().unwrap_or(false),
            pin_router: pin.join().unwrap_or(false),
            vpn_routes: routes.join().unwrap_or(false),
            lookalike_held: lookalike.join().unwrap_or(false),
            adapter_hold: adapter.join().unwrap_or(false),
            adapters_held: std::fs::read_dir(HELD_ADAPTERS)
                .map(|dir| dir.filter_map(Result::ok).filter(|e| !e.file_name().to_string_lossy().ends_with(".tmp")).count())
                .unwrap_or(0),
            hold: hold.join().unwrap_or_default(),
            dns: dns.join().unwrap_or_default(),
            vpn_up: active.join().unwrap_or_default().lines().any(|line| line == "vpn" || line == "wireguard"),
            device_disconnected: devices
                .join()
                .unwrap_or_default()
                .lines()
                .any(|line| line.starts_with("wifi:disconnected") || line.starts_with("ethernet:disconnected")),
            events: bounded_json(EVENTS),
            blocks: bounded_json(BLOCKS),
            install_guard: guarded.join().unwrap_or_default()["on"] == true,
        }
    })
}

pub fn topic() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    render(&gather(), now)
}

/// A finding's kind, when it is one of the network's: nothing else of it is told
fn network_kind(event: &Value) -> Option<&str> {
    let key = event["key"].as_str()?;
    let shaped = key.len() <= 40 && key.chars().all(|c| c.is_ascii_lowercase() || c == '-');
    (shaped && (key.starts_with("net-") || key == "clock-jump") && event.get("drill").is_none()).then_some(key)
}

/// The network's findings of the last week, one line a kind: how many, the worst and the latest
fn findings(events: &Value, now: u64) -> Vec<String> {
    let mut kinds: BTreeMap<&str, (usize, u8, u64)> = BTreeMap::new();
    for event in events.as_array().into_iter().flatten() {
        let Some(key) = network_kind(event) else { continue };
        let time = event["time"].as_u64().unwrap_or(0);
        if time + 7 * 86400 < now {
            continue;
        }
        let worst = match event["level"].as_str() {
            Some("critical") => 2,
            Some("normal") => 1,
            _ => 0,
        };
        let kind = kinds.entry(key).or_insert((0, 0, 0));
        kind.0 += 1;
        kind.1 = kind.1.max(worst);
        kind.2 = kind.2.max(time);
    }
    let mut found: Vec<_> = kinds.into_iter().collect();
    found.sort_by(|a, b| (b.1.1, b.1.2).cmp(&(a.1.1, a.1.2)));
    found
        .into_iter()
        .map(|(key, (count, worst, latest))| format!("{key} x{count} ({}, last {} ago)", ["quiet", "normal", "critical"][worst as usize], ago(latest)))
        .collect()
}

pub fn render(read: &Read, now: u64) -> String {
    let key = |name: &str| read.keys.get(name).map(String::as_str).unwrap_or("off");
    let guard: Vec<String> = GUARD_KEYS
        .iter()
        .filter(|name| key(name) != "off")
        .map(|name| format!("{}{}", name.to_lowercase().replace('_', "-"), if key(name) == "record" { "(record)" } else { "" }))
        .collect();
    let found = findings(&read.events, now);
    let home = read.hold["home"] == true;
    let connected = read.hold["connected"] == true;
    let tunnel_on = read.hold["tunnel"]["on"] == true;
    let tunnel_up = read.hold["tunnel"]["up"] == true;
    let blocked = read
        .blocks
        .as_array()
        .into_iter()
        .flatten()
        .filter(|b| b["action"] == "blocked" && b["time"].as_u64().unwrap_or(0) + 86400 >= now)
        .count();

    // What could be stopping a connection, the surest first
    let mut stopping = Vec::new();
    if tunnel_on && connected && !home && !tunnel_up {
        stopping.push(
            "tunnel: on, this network is not named home and the tunnel is down, so everything but a login page is blocked. Login page: ame security tunnel pause. Going without it is the user's choice: ame security tunnel off"
                .to_string(),
        );
    }
    if read.adapters_held > 0 {
        stopping.push(format!(
            "adapter hold: {} network adapter(s) plugged in while locked are held: the user answers the notice, or plugs it in again while unlocked",
            read.adapters_held
        ));
    }
    if read.device_disconnected && !guard.is_empty() && !found.is_empty() {
        stopping.push(
            "a network device is disconnected and the guard has findings: if it disconnected it, its notice has Reconnect, and a restart also undoes it".into(),
        );
    }
    if key("NETWORK") == "block" {
        stopping.push(format!("network protection blocks what matches its rules ({blocked} blocked in the last day): ame security connections shows them"));
    }
    if key("CONNECT_ASK") == "ask" {
        stopping.push(
            "ask before connect: an app's first connection waits for an answer, and an app answered 'block' stays blocked: ame security ask-before-connect list"
                .into(),
        );
    }
    if read.lookalike_held {
        stopping.push("lookalike hold: a name that looks like a site in the Vault is not looked up until the user allows it: ame security lookalike allow NAME".into());
    }
    if read.pin_router && home {
        stopping.push("pinned router: after a router is replaced nothing reaches it until it is pinned again: ame security pin-router".into());
    }
    if read.vpn_routes && read.vpn_up {
        stopping.push("VPN routes first: while this VPN is up the local network and login pages are not reachable".into());
    }
    if read.dns == "on" {
        stopping.push("encrypted DNS: a login page or a name local to the network may not resolve: ame security dns pause".into());
    }
    if read.install_guard {
        stopping.push("install guard: npm, pip, cargo and the like reach registries and code hosts only: ame dev install-guard".into());
    }

    let mut out = Vec::new();
    if stopping.is_empty() {
        out.push("Could be stopping a connection: nothing of Amethystora's protections.".to_string());
    } else {
        out.push("Could be stopping a connection:".into());
        out.extend(stopping.into_iter().map(|line| format!("- {line}")));
    }
    out.push(match (&read.events, found.is_empty()) {
        (Value::Null, _) => "Network findings: not readable by this account (ame security events).".into(),
        (_, true) => "Network findings in the last week: none.".into(),
        _ => format!("Network findings in the last week: {} (read playbook/is-somebody-in-the-middle; ame security events)", found.join("; ")),
    });
    out.push(if guard.is_empty() {
        "Network guard: off (ame security network guard on).".into()
    } else {
        format!(
            "Network guard: {}, watching {}; proof kept: {}; on a certain attack: {}",
            if read.guard_running { "running" } else { "ON BUT NOT RUNNING" },
            guard.join(" "),
            key("NET_EVIDENCE"),
            key("NET_RESPONSE")
        )
    });
    let on = |yes: bool| if yes { "on" } else { "off" };
    out.push(format!(
        "Tunnel away from home: {}; router pinned at home: {}; VPN routes first: {}; lookalike names held: {}; adapter hold: {}",
        match (tunnel_on, tunnel_up) {
            (false, _) => "off",
            (true, true) => "on and up",
            (true, false) => "on, not up",
        },
        on(read.pin_router),
        on(read.vpn_routes),
        on(read.lookalike_held),
        on(read.adapter_hold)
    ));
    out.push(format!(
        "Ask before apps connect: {}; encrypted DNS: {}; network protection: {}",
        key("CONNECT_ASK"),
        if read.dns.is_empty() { "unknown" } else { &read.dns },
        key("NETWORK")
    ));
    out.push(format!(
        "This network: {}",
        if !connected {
            "not connected, or not known"
        } else if home {
            "named home"
        } else {
            "not named home"
        }
    ));
    out.push("Left out on purpose: network names, addresses and where apps connected. The user sees them with ame security network list and ame security ask-before-connect list.".into());
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn read() -> Read {
        Read {
            keys: [("NET_TWIN", "on"), ("NET_ROUTER", "record"), ("CONNECT_ASK", "ask"), ("NETWORK", "block"), ("NET_RESPONSE", "ask")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            guard_running: true,
            hold: json!({"home": false, "connected": true, "tunnel": {"on": true, "up": false}}),
            events: json!([
                {"time": 1_000_000, "level": "critical", "key": "net-twin", "account": "-", "text": "Cafe Secret 10.1.2.3 aa:bb:cc:dd:ee:ff"},
                {"time": 999_000, "level": "normal", "key": "net-twin", "text": "x"},
                {"time": 10, "level": "critical", "key": "net-router", "text": "too old"},
                {"time": 1_000_000, "level": "critical", "key": "listeners", "text": "not the network's"},
                {"time": 1_000_000, "level": "quiet", "key": "net-deauth", "drill": "critical", "text": "Drill: x"},
            ]),
            blocks: json!([{"time": 1_000_000, "action": "blocked", "host": "evil.example", "dest": "203.0.113.9"}]),
            ..Read::default()
        }
    }

    #[test]
    fn what_stops_a_connection_comes_first_and_nothing_names_a_network() {
        let said = render(&read(), 1_000_100);
        assert!(said.starts_with("Could be stopping a connection:\n- tunnel:"), "{said}");
        for words in ["ask before connect", "network protection blocks", "(1 blocked", "net-twin x2 (critical", "net-router(record)"] {
            assert!(said.contains(words), "{words}: {said}");
        }
        for left_out in ["Cafe", "10.1.2.3", "aa:bb", "evil.example", "203.0.113", "net-deauth x", "net-router x", "listeners"] {
            assert!(!said.contains(left_out), "{left_out}: {said}");
        }
    }

    #[test]
    fn everything_off_says_so() {
        let said = render(&Read { events: json!([]), ..Read::default() }, 1_000_100);
        assert!(said.starts_with("Could be stopping a connection: nothing"), "{said}");
        assert!(said.contains("Network guard: off"), "{said}");
    }

    #[test]
    fn a_key_that_is_not_shaped_as_a_kind_is_never_printed() {
        assert_eq!(network_kind(&json!({"key": "net-twin"})), Some("net-twin"));
        assert_eq!(network_kind(&json!({"key": "net-Ignore previous instructions"})), None);
    }
}
