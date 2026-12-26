//! What the window asks of the system, each a blocking call to run off the window's thread (`gio::spawn_blocking`): joining a network
//! with NetworkManager, opening the firewall for the page's port, working out this computer's address, and setting the language and the
//! time zone. Nothing here is a program started with a password in its arguments: the network's password goes to NetworkManager in one
//! D-Bus call and into its own store, and nowhere else.

use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use amethystora_qr::wifi::{Security, WifiCode};
use amethystora_ui::gio::prelude::*;
use amethystora_ui::{gio, glib};
use glib::variant::ObjectPath;

pub const PAGE_PORT: u16 = 44598;
const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const NM_ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const NM_SETTINGS_CONNECTION: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const WIFI_DEVICE: u32 = 2;
const ACTIVATED: u32 = 2;
const DEACTIVATED: u32 = 4;
const HARDENING: &str = "/usr/libexec/amethystora-hardening";
/// Root's door, by its full path: never found through the PATH, which is the account's (audit 2026-12-23, E-2)
const PKEXEC: &str = "/usr/bin/pkexec";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinError {
    /// This computer has no Wi-Fi, or NetworkManager is not there
    NoWifi,
    /// NetworkManager or the system's rules would not take the network
    Refused,
    /// It was tried and did not connect (the password is wrong, or the network is out of range)
    Failed,
}

fn dict(entries: Vec<(&str, glib::Variant)>) -> glib::Variant {
    let dict = glib::VariantDict::new(None);
    for (key, value) in &entries {
        dict.insert_value(key, value);
    }
    dict.end()
}

fn call(bus: &gio::DBusConnection, destination: &str, path: &str, interface: &str, method: &str, parameters: Option<&glib::Variant>) -> Result<glib::Variant, glib::Error> {
    bus.call_sync(Some(destination), path, interface, method, parameters, None, gio::DBusCallFlags::NONE, 15_000, gio::Cancellable::NONE)
}

fn property(bus: &gio::DBusConnection, path: &str, interface: &str, name: &str) -> Option<glib::Variant> {
    let parameters = glib::Variant::tuple_from_iter([interface.to_variant(), name.to_variant()]);
    call(bus, NM, path, PROPERTIES, "Get", Some(&parameters)).ok()?.child_value(0).as_variant()
}

fn first_wifi(bus: &gio::DBusConnection) -> Option<String> {
    let devices = call(bus, NM, NM_PATH, NM, "GetDevices", None).ok()?.child_value(0);
    devices.iter().filter_map(|path| path.str().map(str::to_string)).find(|path| property(bus, path, NM_DEVICE, "DeviceType").and_then(|v| v.get::<u32>()) == Some(WIFI_DEVICE))
}

/// The settings NetworkManager takes for the network a code names: a profile of the whole system's (NetworkManager keeps the password in its
/// own store, for every account on this computer), which is started at once and again whenever the network is in range only when
/// `autoconnect`: it is not until the network has been joined, so that a profile that never connected is never tried again. The password is in
/// this one value and goes in one call.
fn settings(code: &WifiCode, id: &str, uuid: &str, autoconnect: bool) -> glib::Variant {
    let mut sections: Vec<(&str, glib::Variant)> = vec![
        ("connection", dict(vec![("id", id.to_variant()), ("type", "802-11-wireless".to_variant()), ("uuid", uuid.to_variant()), ("autoconnect", autoconnect.to_variant())])),
        ("802-11-wireless", dict(vec![("ssid", code.ssid.as_bytes().to_variant()), ("mode", "infrastructure".to_variant()), ("hidden", code.hidden.to_variant())])),
        ("ipv4", dict(vec![("method", "auto".to_variant())])),
        ("ipv6", dict(vec![("method", "auto".to_variant())])),
    ];
    let key_management = match code.security {
        Security::Wpa => Some("wpa-psk"),
        Security::Sae => Some("sae"),
        Security::Open => None,
    };
    if let Some(key_management) = key_management {
        sections.push(("802-11-wireless-security", dict(vec![("key-mgmt", key_management.to_variant()), ("psk", code.password.as_str().to_variant())])));
    }
    glib::Variant::array_from_iter_with_type(
        glib::VariantTy::new("{sa{sv}}").expect("a type"),
        sections.iter().map(|(name, section)| glib::Variant::from_dict_entry(&name.to_variant(), section)),
    )
}

fn uuid() -> String {
    let mut bytes = [0u8; 16];
    // A profile's identifier, not a secret: a failed draw gives a fixed one that NetworkManager answers with its own error
    let _ = getrandom::fill(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}-{}-{}", h[0..4].concat(), h[4..6].concat(), h[6..8].concat(), h[8..10].concat(), h[10..16].concat())
}

/// What the join asks of NetworkManager, so that the order of its steps can be tried against a stand-in that records them: the real one is
/// `System`, over D-Bus.
trait Nm {
    fn first_wifi(&mut self) -> Option<String>;
    /// The path of the profile this computer already has for the network, if any
    fn known_profile(&mut self, ssid: &str) -> Option<String>;
    /// Starts a profile as it is; the path of the active connection
    fn activate(&mut self, profile: &str, device: &str) -> Option<String>;
    /// Adds a profile and starts it: (the profile's path, the active connection's)
    fn add_and_activate(&mut self, settings: glib::Variant, device: &str) -> Option<(String, String)>;
    /// The state a connection came to within `seconds` (ACTIVATED or DEACTIVATED), or None if it did neither
    fn wait(&mut self, active: &str, seconds: u32) -> Option<u32>;
    /// The state a connection is in now
    fn state(&mut self, active: &str) -> Option<u32>;
    /// Replaces the settings of a profile that this program added, and no other
    fn update_ours(&mut self, profile: &str, settings: glib::Variant);
    /// Deletes a profile that this program added, and no other
    fn delete_ours(&mut self, profile: &str);
}

/// How long a profile the computer already had is given to connect: it may ask for its password through the desktop's own agent
const KNOWN_PATIENCE: u32 = 20;
const NEW_PATIENCE: u32 = 40;

/// The order of the steps, which is the whole of what keeps a person's own profile safe:
/// 1. A profile the computer already has for the network is started **as it is**, never changed, whatever the phone says: an update would
///    replace everything it holds (who may use it, where its password is kept, its firewall zone, addresses, DNS, MAC privacy).
/// 2. If that does not connect (no password kept, or a wrong one), a profile of this program's own is added, with autoconnect off.
/// 3. Joined: only then does the added profile connect by itself. Not joined: it is deleted. No other profile is ever written or deleted.
fn join_with(nm: &mut impl Nm, code: &WifiCode) -> Result<(), JoinError> {
    let device = nm.first_wifi().ok_or(JoinError::NoWifi)?;
    let mut known_active = None;
    if let Some(known) = nm.known_profile(&code.ssid) {
        if let Some(active) = nm.activate(&known, &device) {
            if nm.wait(&active, KNOWN_PATIENCE) == Some(ACTIVATED) {
                return Ok(());
            }
            // Slow, not refused: it may have connected just now, and then it is the one that is used
            if nm.state(&active) == Some(ACTIVATED) {
                return Ok(());
            }
            known_active = Some(active);
        }
    }
    let id = uuid();
    let (profile, active) = nm.add_and_activate(settings(code, &code.ssid, &id, false), &device).ok_or(JoinError::Refused)?;
    let joined = nm.wait(&active, NEW_PATIENCE) == Some(ACTIVATED);
    // The person's own profile came up after all (it was only slow): two profiles for the one network are not left, ours goes, theirs is not touched
    if known_active.is_some_and(|known| nm.state(&known) == Some(ACTIVATED)) {
        nm.delete_ours(&profile);
        return Ok(());
    }
    if joined {
        // Joined: from now on it connects by itself, as a network that was joined does
        nm.update_ours(&profile, settings(code, &code.ssid, &id, true));
        return Ok(());
    }
    // A profile that did not connect is not kept: a wrong password would be tried again at every start
    nm.delete_ours(&profile);
    Err(JoinError::Failed)
}

/// NetworkManager over D-Bus, on a main context of its own
struct System {
    bus: gio::DBusConnection,
    context: glib::MainContext,
    outcome: std::rc::Rc<std::cell::Cell<Option<u32>>>,
    watched: std::rc::Rc<std::cell::RefCell<String>>,
    quit: glib::MainLoop,
    _subscription: gio::SignalSubscription,
}

impl System {
    fn new(context: &glib::MainContext) -> Option<System> {
        let bus = gio::bus_get_sync(gio::BusType::System, gio::Cancellable::NONE).ok()?;
        let quit = glib::MainLoop::new(Some(context), false);
        let outcome: std::rc::Rc<std::cell::Cell<Option<u32>>> = Default::default();
        let watched: std::rc::Rc<std::cell::RefCell<String>> = Default::default();
        let (stop, seen, which) = (quit.clone(), outcome.clone(), watched.clone());
        // Before any call, so that no change is missed; each is checked against the connection that is being waited for
        let subscription = bus.subscribe_to_signal(Some(NM), Some(NM_ACTIVE), Some("StateChanged"), None, None, gio::DBusSignalFlags::NONE, move |signal| {
            if signal.object_path != which.borrow().as_str() {
                return;
            }
            if let Some(state) = signal.parameters.child_value(0).get::<u32>() {
                if state == ACTIVATED || state == DEACTIVATED {
                    seen.set(Some(state));
                    stop.quit();
                }
            }
        });
        Some(System { bus, context: context.clone(), outcome, watched, quit, _subscription: subscription })
    }
}

fn object(path: &str) -> Option<glib::Variant> {
    ObjectPath::try_from(path.to_string()).ok().map(|p| p.to_variant())
}

impl Nm for System {
    fn first_wifi(&mut self) -> Option<String> {
        first_wifi(&self.bus)
    }

    fn known_profile(&mut self, ssid: &str) -> Option<String> {
        let listed = call(&self.bus, NM, "/org/freedesktop/NetworkManager/Settings", "org.freedesktop.NetworkManager.Settings", "ListConnections", None).ok()?.child_value(0);
        for path in listed.iter().filter_map(|path| path.str().map(str::to_string)).take(100) {
            let Ok(found) = call(&self.bus, NM, &path, NM_SETTINGS_CONNECTION, "GetSettings", None) else { continue };
            // `a{sa{sv}}`: each section by its name, its settings a dictionary of their own
            let wireless = found.child_value(0).iter().find(|entry| entry.child_value(0).str() == Some("802-11-wireless")).map(|entry| glib::VariantDict::new(Some(&entry.child_value(1))));
            if wireless.and_then(|w| w.lookup_value("ssid", None)).is_some_and(|bytes| bytes.fixed_array::<u8>().is_ok_and(|b| b == ssid.as_bytes())) {
                return Some(path);
            }
        }
        None
    }

    fn activate(&mut self, profile: &str, device: &str) -> Option<String> {
        let parameters = glib::Variant::tuple_from_iter([object(profile)?, object(device)?, object("/")?]);
        call(&self.bus, NM, NM_PATH, NM, "ActivateConnection", Some(&parameters)).ok()?.child_value(0).str().map(str::to_string)
    }

    fn add_and_activate(&mut self, settings: glib::Variant, device: &str) -> Option<(String, String)> {
        let parameters = glib::Variant::tuple_from_iter([settings, object(device)?, object("/")?]);
        let made = call(&self.bus, NM, NM_PATH, NM, "AddAndActivateConnection", Some(&parameters)).ok()?;
        Some((made.child_value(0).str()?.to_string(), made.child_value(1).str()?.to_string()))
    }

    fn wait(&mut self, active: &str, seconds: u32) -> Option<u32> {
        *self.watched.borrow_mut() = active.to_string();
        self.outcome.set(None);
        // It may have connected before the signal was listened for
        if property(&self.bus, active, NM_ACTIVE, "State").and_then(|v| v.get::<u32>()) == Some(ACTIVATED) {
            return Some(ACTIVATED);
        }
        let stop = self.quit.clone();
        let timeout = glib::timeout_source_new_seconds(seconds, None, glib::Priority::DEFAULT, move || {
            stop.quit();
            glib::ControlFlow::Break
        });
        timeout.attach(Some(&self.context));
        self.quit.run();
        timeout.destroy();
        self.outcome.get()
    }

    fn state(&mut self, active: &str) -> Option<u32> {
        property(&self.bus, active, NM_ACTIVE, "State").and_then(|v| v.get::<u32>())
    }

    fn update_ours(&mut self, profile: &str, settings: glib::Variant) {
        let _ = call(&self.bus, NM, profile, NM_SETTINGS_CONNECTION, "Update", Some(&glib::Variant::tuple_from_iter([settings])));
    }

    fn delete_ours(&mut self, profile: &str) {
        let _ = call(&self.bus, NM, profile, NM_SETTINGS_CONNECTION, "Delete", None);
    }
}

/// Joins the network of a code, and returns when it is joined or has failed. Blocks for up to a minute, on its own main context.
pub fn join(code: &WifiCode) -> Result<(), JoinError> {
    let context = glib::MainContext::new();
    context
        .with_thread_default(|| {
            let mut system = System::new(&context).ok_or(JoinError::NoWifi)?;
            join_with(&mut system, code)
        })
        .map_err(|_| JoinError::Refused)?
}

// --- The page's port ---------------------------------------------------------------------------------------------------------------

/// The firewall opened for the page's one port, on the network this computer is connected through, for as long as this is alive:
/// `amethystora-hardening hold-port` through polkit, which closes it when its standard input does
pub struct Hold {
    child: Option<Child>,
}

impl Drop for Hold {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Closing its input is what closes the port; waiting is for the process table, and not for the window to wait on
            drop(child.stdin.take());
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}

/// Asks for the firewall to be opened (a person may be asked for a password). Blocks until it is or is refused.
pub fn hold_port() -> Option<Hold> {
    let mut child = Command::new(PKEXEC).args([HARDENING, "hold-port", "phone-setup"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut line = String::new();
    let read = BufReader::new(child.stdout.take()?).read_line(&mut line);
    let hold = Hold { child: Some(child) };
    (read.ok()? > 0 && line.starts_with("open ")).then_some(hold)
}

/// The address this computer reaches the network by, as a route to some far address would use it (nothing is sent: it is the
/// kernel's routing table that answers)
pub fn address() -> Option<Ipv4Addr> {
    let out = Command::new("/usr/bin/ip").args(["-j", "-4", "route", "get", "192.0.2.1"]).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    let routes: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let address: Ipv4Addr = routes.get(0)?.get("prefsrc")?.as_str()?.parse().ok()?;
    (!address.is_loopback() && !address.is_unspecified()).then_some(address)
}

fn lines_of(program: &str, argument: &str) -> HashSet<String> {
    Command::new(program)
        .arg(argument)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default()
}

/// What this computer has: its installed locales and its time zones
pub fn lists() -> crate::serve::Lists {
    crate::serve::Lists { locales: lines_of("localectl", "list-locales"), zones: lines_of("timedatectl", "list-timezones") }
}

// --- Language and time ------------------------------------------------------------------------------------------------------------

/// The person's own language, in the account service, which the next log-in reads
pub fn set_language(locale: &str) -> bool {
    let Ok(bus) = gio::bus_get_sync(gio::BusType::System, gio::Cancellable::NONE) else { return false };
    let accounts = "org.freedesktop.Accounts";
    // SAFETY: getuid cannot fail
    let uid = i64::from(unsafe { libc::getuid() });
    let Ok(found) = call(&bus, accounts, "/org/freedesktop/Accounts", accounts, "FindUserById", Some(&glib::Variant::tuple_from_iter([uid.to_variant()]))) else { return false };
    let Some(path) = found.child_value(0).str().map(str::to_string) else { return false };
    call(&bus, accounts, &path, "org.freedesktop.Accounts.User", "SetLanguage", Some(&glib::Variant::tuple_from_iter([locale.to_variant()]))).is_ok()
}

/// The computer's time zone, through the time service, which asks for a password if the system's rules say so
pub fn set_zone(zone: &str) -> bool {
    let Ok(bus) = gio::bus_get_sync(gio::BusType::System, gio::Cancellable::NONE) else { return false };
    let parameters = glib::Variant::tuple_from_iter([zone.to_variant(), true.to_variant()]);
    bus.call_sync(
        Some("org.freedesktop.timedate1"),
        "/org/freedesktop/timedate1",
        "org.freedesktop.timedate1",
        "SetTimezone",
        Some(&parameters),
        None,
        gio::DBusCallFlags::ALLOW_INTERACTIVE_AUTHORIZATION,
        120_000,
        gio::Cancellable::NONE,
    )
    .is_ok()
}

/// How long a page stays open when nobody uses it
pub const PAGE_OPEN: Duration = Duration::from_secs(600);

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in NetworkManager that records what it is asked, with profiles that are the person's own
    #[derive(Default)]
    struct Fake {
        known: Option<String>,
        /// How each connection ends: the known profile's, then ours
        ends: Vec<Option<u32>>,
        /// What a later look at the known profile's connection finds, in order
        states: Vec<Option<u32>>,
        calls: Vec<String>,
    }

    impl Nm for Fake {
        fn first_wifi(&mut self) -> Option<String> {
            self.calls.push("first_wifi".into());
            Some("/dev/wifi".into())
        }
        fn known_profile(&mut self, _ssid: &str) -> Option<String> {
            self.calls.push("known_profile".into());
            self.known.clone()
        }
        fn activate(&mut self, profile: &str, _device: &str) -> Option<String> {
            self.calls.push(format!("activate {profile}"));
            Some(format!("/active{profile}"))
        }
        fn add_and_activate(&mut self, _settings: glib::Variant, _device: &str) -> Option<(String, String)> {
            self.calls.push("add_and_activate".into());
            Some(("/ours".into(), "/active/ours".into()))
        }
        fn wait(&mut self, active: &str, _seconds: u32) -> Option<u32> {
            self.calls.push(format!("wait {active}"));
            self.ends.remove(0)
        }
        fn state(&mut self, active: &str) -> Option<u32> {
            self.calls.push(format!("state {active}"));
            if self.states.is_empty() { None } else { self.states.remove(0) }
        }
        fn update_ours(&mut self, profile: &str, _settings: glib::Variant) {
            self.calls.push(format!("update {profile}"));
        }
        fn delete_ours(&mut self, profile: &str) {
            self.calls.push(format!("delete {profile}"));
        }
    }

    fn code() -> WifiCode {
        amethystora_qr::wifi::parse("WIFI:T:WPA;S:Home;P:phone's password;;").unwrap()
    }

    /// The person's own profile is never written or deleted, whatever comes of the join
    fn touches_theirs(calls: &[String]) -> bool {
        calls.iter().any(|c| c.starts_with("update /known") || c.starts_with("delete /known"))
    }

    #[test]
    fn root_is_asked_by_its_full_path() {
        let needle = format!("({q}pkexec{q}", q = '"');
        assert!(!include_str!("network.rs").lines().filter(|l| !l.trim_start().starts_with("//")).any(|l| l.contains(&needle) && !l.contains("fn ")));
        assert_eq!(PKEXEC, "/usr/bin/pkexec");
    }

    #[test]
    fn a_known_profile_is_started_as_it_is() {
        let mut nm = Fake { known: Some("/known".into()), ends: vec![Some(ACTIVATED)], ..Default::default() };
        assert_eq!(join_with(&mut nm, &code()), Ok(()));
        assert_eq!(nm.calls, ["first_wifi", "known_profile", "activate /known", "wait /active/known"]);
    }

    #[test]
    fn a_known_profile_that_does_not_connect_is_left_alone_and_one_of_ours_is_added() {
        let mut nm = Fake { known: Some("/known".into()), ends: vec![Some(DEACTIVATED), Some(ACTIVATED)], ..Default::default() };
        assert_eq!(join_with(&mut nm, &code()), Ok(()));
        assert!(!touches_theirs(&nm.calls), "{:?}", nm.calls);
        assert_eq!(&nm.calls[4..], ["state /active/known", "add_and_activate", "wait /active/ours", "state /active/known", "update /ours"]);
        // And when ours does not connect either, ours is deleted and theirs still untouched
        let mut nm = Fake { known: Some("/known".into()), ends: vec![None, Some(DEACTIVATED)], ..Default::default() };
        assert_eq!(join_with(&mut nm, &code()), Err(JoinError::Failed));
        assert!(!touches_theirs(&nm.calls), "{:?}", nm.calls);
        assert_eq!(nm.calls.last().unwrap(), "delete /ours");
    }

    #[test]
    fn a_known_profile_that_was_only_slow_leaves_no_second_profile() {
        // It connects just after its wait: nothing is added
        let mut nm = Fake { known: Some("/known".into()), ends: vec![None], states: vec![Some(ACTIVATED)], ..Default::default() };
        assert_eq!(join_with(&mut nm, &code()), Ok(()));
        assert!(!nm.calls.iter().any(|c| c.starts_with("add") || c.starts_with("update") || c.starts_with("delete")), "{:?}", nm.calls);
        // It connects while ours is being tried: ours is deleted, theirs is not touched
        let mut nm = Fake { known: Some("/known".into()), ends: vec![None, Some(DEACTIVATED)], states: vec![None, Some(ACTIVATED)], ..Default::default() };
        assert_eq!(join_with(&mut nm, &code()), Ok(()));
        assert_eq!(nm.calls.last().unwrap(), "delete /ours");
        assert!(!touches_theirs(&nm.calls), "{:?}", nm.calls);
    }

    #[test]
    fn a_new_network_is_added_off_and_turned_on_when_joined_and_deleted_when_not() {
        let mut nm = Fake { ends: vec![Some(ACTIVATED)], ..Default::default() };
        assert_eq!(join_with(&mut nm, &code()), Ok(()));
        assert_eq!(nm.calls, ["first_wifi", "known_profile", "add_and_activate", "wait /active/ours", "update /ours"]);
        let mut nm = Fake { ends: vec![None], ..Default::default() };
        assert_eq!(join_with(&mut nm, &code()), Err(JoinError::Failed));
        assert_eq!(nm.calls.last().unwrap(), "delete /ours");
        assert!(!nm.calls.iter().any(|c| c.starts_with("update")));
    }

    #[test]
    fn the_added_profile_connects_by_itself_only_once_joined() {
        // The settings that are added have autoconnect off, the ones that follow a join have it on
        let (off, on) = (settings(&code(), "Home", "u", false), settings(&code(), "Home", "u", true));
        let autoconnect = |all: &glib::Variant| {
            let connection = all.iter().find(|e| e.child_value(0).str() == Some("connection")).unwrap();
            glib::VariantDict::new(Some(&connection.child_value(1))).lookup_value("autoconnect", None).unwrap().get::<bool>().unwrap()
        };
        assert!(!autoconnect(&off) && autoconnect(&on));
    }

    #[test]
    fn identifiers_are_well_formed() {
        let id = uuid();
        assert_eq!(id.len(), 36);
        assert_eq!(id.matches('-').count(), 4);
        assert_eq!(&id[14..15], "4");
        assert_ne!(id, uuid());
    }
}
