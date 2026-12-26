//! amethystora-net-guard: waits, and says when a network looks like a middleman is at work (plans/dev-security, N1 to
//! N18). One poll over what it listens to, no timer of its own but the canary's, and nothing opened that no switch needs.
//!
//!   amethystora-net-guard                                      run (amethystora-net-guard.service)
//!   amethystora-net-guard react RESPONSE KEY LEVEL WHERE DRILL  the reaction table: nothing, ask or disconnect

mod clean;
mod config;
mod dbus;
mod detect;
mod early;
mod event;
mod evidence;
mod guard;
mod netlink;
mod nm;
mod output;
mod packet;
mod parse;
mod resolved;
mod store;

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant, UNIX_EPOCH};

use config::{Config, Evidence, Key, Response};
use detect::{Detector, Needs};
use event::{Event, Kind, Link};
use guard::{Action, Guard, Level};
use netlink::RouteEvent;
use output::{Output, Paths};
use parse::{Body, Mac};
use store::Store;

const CONFIG_HELPER: &str = "/usr/libexec/amethystora-security-config";
const BUS: &str = "/run/dbus/system_bus_socket";
const MONITOR: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";
/// How long a join waits for the router's hardware address before it is looked at without one
const GATEWAY_WAIT: Duration = Duration::from_secs(5);
/// Changes arrive in a burst: read once after this
const SETTLE: Duration = Duration::from_millis(500);
/// And no more often than this, however often something changes, as while containers come and go
const REFRESH_GAP: Duration = Duration::from_secs(2);
/// After frames or neighbours were read, this long before they are read again: they gather in the kernel, and a busy
/// network costs a few wakeups a second, not one a packet. The first after a quiet moment is read at once, so this is
/// also the longest any message waits.
const BATCH: Duration = Duration::from_millis(250);
/// This many read at once is a network too busy to wait on: the kernel's buffer would fill
const BUSY: usize = 64;
/// And this many at most before the other sources have their turn
const FRAMES: usize = 256;
/// The clock's slow corrections are followed this often
const DRIFT_EVERY: Duration = Duration::from_secs(60);
/// Neighbour entries kept
const NEIGHBOURS: usize = 4096;
/// A handler that does not come back within this is ended, and systemd starts the guard again
const STUCK_SECONDS: u32 = 30;
/// resolved's flag to ask the network and not its cache
const NO_CACHE: u64 = 1 << 12;
const NO_SEARCH: u64 = 1 << 8;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        None => run(),
        Some("react") if args.len() == 6 => react(&args[1..]),
        _ => Err(
            "usage: amethystora-net-guard [react RESPONSE KEY LEVEL home|away drill|real]".into(),
        ),
    };
    if let Err(e) = result {
        eprintln!("net-guard: {e}");
        std::process::exit(1);
    }
}

fn react(args: &[String]) -> Result<(), String> {
    let response = match args[0].as_str() {
        "ask" => Response::Ask,
        "away" => Response::Away,
        "always" => Response::Always,
        _ => return Err("RESPONSE is ask, away or always".into()),
    };
    let key = *Key::ALL
        .iter()
        .find(|k| k.conf() == args[1])
        .ok_or("an unknown KEY")?;
    let level = [Level::Quiet, Level::Normal, Level::Critical]
        .into_iter()
        .find(|l| l.name() == args[2])
        .ok_or("LEVEL is quiet, normal or critical")?;
    let home = args[3] == "home";
    let drill = args[4] == "drill";
    println!(
        "{}",
        match output::react(response, key, level, home, drill) {
            output::Reaction::Nothing => "nothing",
            output::Reaction::Ask => "ask",
            output::Reaction::Disconnect => "disconnect",
        }
    );
    Ok(())
}

/// The clock, watched with a timerfd that the kernel cancels when the clock is set
struct Clock {
    fd: OwnedFd,
    /// Wall time less the time since boot, which only a set clock moves (suspend does not)
    offset: i64,
    synced: bool,
}

fn seconds(clock: libc::clockid_t) -> i64 {
    // SAFETY: a timespec of our own
    unsafe {
        let mut t: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(clock, &mut t);
        t.tv_sec
    }
}

fn offset() -> i64 {
    seconds(libc::CLOCK_REALTIME) - seconds(libc::CLOCK_BOOTTIME)
}

/// Whether the kernel counts the clock as synchronised (chrony keeps this with rtcsync)
fn synced() -> bool {
    // SAFETY: modes 0 reads only
    unsafe {
        let mut t: libc::timex = std::mem::zeroed();
        libc::adjtimex(&mut t) != libc::TIME_ERROR
    }
}

impl Clock {
    fn open() -> io::Result<Clock> {
        // SAFETY: a new descriptor, owned from here on
        let fd = unsafe {
            let fd =
                libc::timerfd_create(libc::CLOCK_REALTIME, libc::TFD_CLOEXEC | libc::TFD_NONBLOCK);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        let clock = Clock {
            fd,
            offset: offset(),
            synced: synced(),
        };
        clock.arm()?;
        Ok(clock)
    }

    /// Set for a time that never comes, so that only the clock being set ends a read
    fn arm(&self) -> io::Result<()> {
        // SAFETY: an itimerspec of our own
        unsafe {
            let mut spec: libc::itimerspec = std::mem::zeroed();
            spec.it_value.tv_sec = seconds(libc::CLOCK_REALTIME) + 100 * 365 * 86400;
            if libc::timerfd_settime(
                self.fd.as_raw_fd(),
                libc::TFD_TIMER_ABSTIME | libc::TFD_TIMER_CANCEL_ON_SET,
                &spec,
                std::ptr::null_mut(),
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// How far the clock moved, when it was set
    fn set(&mut self) -> Option<(i64, bool)> {
        let mut expired = [0u8; 8];
        // SAFETY: eight bytes, as a timerfd reads
        let n = unsafe { libc::read(self.fd.as_raw_fd(), expired.as_mut_ptr().cast(), 8) };
        let cancelled = n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECANCELED);
        if !cancelled {
            return None;
        }
        let new = offset();
        let moved = (new - self.offset, self.synced);
        self.offset = new;
        self.synced |= synced();
        if let Err(e) = self.arm() {
            eprintln!("net-guard: the clock can no longer be watched: {e}");
        }
        Some(moved)
    }
}

/// systemd's notification socket: said once, when everything is open
fn notify_ready() {
    let Ok(path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    let Ok(socket) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    let sent = match path.strip_prefix('@') {
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(name)
                .and_then(|a| socket.send_to_addr(b"READY=1", &a))
        }
        None => socket.send_to(b"READY=1", &path),
    };
    if let Err(e) = sent {
        eprintln!("net-guard: systemd could not be told: {e}");
    }
}

struct Waiting {
    token: u64,
    owner: &'static str,
}

struct Daemon {
    guard: Guard,
    detectors: Vec<Box<dyn Detector>>,
    needs: Needs,
    output: Output,
    ring: evidence::Ring,
    bus: dbus::Connection,
    route: netlink::Socket,
    /// nl80211's family, and its socket for the mlme group while a Wi-Fi link is up
    family: Option<(u16, u32)>,
    mlme: Option<netlink::Socket>,
    clock: Option<Clock>,
    monitor: Option<resolved::Monitor>,
    monitor_path: String,
    /// Frames and neighbours are left to gather until then
    hold_until: Option<Instant>,
    refreshed: Option<Instant>,
    /// When the clock's offset was last read
    drifted: Instant,
    packets: BTreeMap<(u32, u16), packet::Socket>,
    /// What this machine asks its address servers, read only when an answer comes, so that it never wakes the guard
    asked: BTreeMap<u32, packet::Socket>,
    neighbours: HashMap<(u32, IpAddr), (Option<Mac>, u16)>,
    /// Joins waiting for the router's hardware address, and when they stop waiting
    joining: HashMap<String, Instant>,
    /// The managed adapters, and what was heard on them while there was no link to judge it by
    early: early::Early,
    lookups: HashMap<u32, Waiting>,
    refresh_at: Option<Instant>,
    interfaces: HashSet<u32>,
    frame: Vec<u8>,
    datagram: Vec<u8>,
}

/// logind's class of a session, and its seat, a name and an object
fn at_a_seat(class: Option<&dbus::Value>, seat: Option<&dbus::Value>) -> bool {
    let Some(dbus::Value::Struct(seat)) = seat.map(dbus::Value::plain) else {
        return false;
    };
    class
        .and_then(dbus::Value::str)
        .is_some_and(|c| matches!(c, "user" | "user-early" | "user-light"))
        && seat
            .first()
            .and_then(dbus::Value::str)
            .is_some_and(|s| !s.is_empty())
}

fn now() -> u64 {
    UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
}

fn interfaces() -> HashSet<u32> {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return HashSet::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            std::fs::read_to_string(e.path().join("ifindex"))
                .ok()?
                .trim()
                .parse()
                .ok()
        })
        .collect()
}

impl Daemon {
    /// Networks are kept only while a detector compares with them
    fn keeps_pictures(&self) -> bool {
        [Key::Twin, Key::Router, Key::Routes, Key::Deauth]
            .iter()
            .any(|&k| self.guard.config.on(k))
    }

    fn home(&self) -> BTreeSet<String> {
        std::fs::read_to_string(self.output.paths.home_list())
            .unwrap_or_default()
            .lines()
            .take(1024)
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    }

    /// Something changed: read the state soon, but not right after it was read
    fn stale(&mut self) {
        let soon = Instant::now() + SETTLE;
        let at = self.refreshed.map_or(soon, |t| soon.max(t + REFRESH_GAP));
        self.refresh_at.get_or_insert(at);
    }

    /// Hands an event to the detectors, then delivers what they found and does what they asked
    fn emit(&mut self, event: &Event) -> bool {
        detect::dispatch(&mut self.detectors, &mut self.guard, event);
        self.deliver()
    }

    /// Returns whether a critical finding was not allowed, so that the join is not learned
    fn deliver(&mut self) -> bool {
        if self.guard.found.is_empty() && self.guard.actions.is_empty() {
            return false;
        }
        let mut held = false;
        let wall = now();
        for f in std::mem::take(&mut self.guard.found) {
            let link = f
                .uuid
                .as_deref()
                .and_then(|u| self.guard.links.get(u))
                .cloned();
            held |= !self.output.deliver(
                f,
                link.as_ref(),
                &self.guard.config,
                &self.ring,
                wall,
                Instant::now(),
            );
        }
        for action in std::mem::take(&mut self.guard.actions) {
            match action {
                Action::Send {
                    ifindex,
                    protocol,
                    dst,
                    frame,
                } => {
                    if let Some(socket) = self.packets.get(&(ifindex, protocol))
                        && let Err(e) = socket.send(dst, &frame)
                    {
                        eprintln!("net-guard: a frame could not be sent: {e}");
                    }
                }
                Action::Resolve {
                    owner,
                    ifindex,
                    name,
                    token,
                } => {
                    let args = [
                        dbus::Arg::Int32(ifindex as i32),
                        dbus::Arg::Str(&name),
                        dbus::Arg::Int32(libc::AF_UNSPEC),
                        dbus::Arg::Uint64(NO_CACHE | NO_SEARCH),
                    ];
                    let sent = self.bus.send(
                        "org.freedesktop.resolve1",
                        "/org/freedesktop/resolve1",
                        "org.freedesktop.resolve1.Manager",
                        "ResolveHostname",
                        &args,
                    );
                    if let Ok(serial) = sent
                        && self.lookups.len() < 16
                    {
                        self.lookups.insert(serial, Waiting { token, owner });
                    }
                }
            }
        }
        held
    }

    fn learn(&mut self, uuid: &str, joined: bool, held: bool) {
        if !self.keeps_pictures() {
            return;
        }
        let Some(link) = self
            .guard
            .links
            .get(uuid)
            .filter(|l| l.kind.local() && !l.practice)
            .cloned()
        else {
            return;
        };
        let network = self.guard.store.network(uuid, &link.name, now());
        if joined {
            network.joins = network.joins.saturating_add(1);
        }
        if !held {
            if let Some(mut ap) = detect::twin::access_point(&link) {
                // What could not be read this time is not taken to be gone
                if !link.ap.as_ref().is_some_and(|a| a.scanned) {
                    ap.mfp = network.ap(&ap.bssid).is_some_and(|a| a.mfp);
                }
                network.learn_ap(ap);
            }
            let picture = detect::twin::picture(&link);
            if !picture.router_mac.is_empty() {
                network.learn_picture(picture);
            }
        }
        if let Err(e) = self.guard.store.save() {
            eprintln!("net-guard: the networks could not be written: {e}");
        }
    }

    fn joined(&mut self, uuid: &str) {
        self.joining.remove(uuid);
        let Some(link) = self.guard.links.get(uuid).cloned() else {
            return;
        };
        let mut held = self.emit(&Event::Joined(&link));
        for bytes in self.early.take(link.ifindex) {
            let Some(frame) = parse::frame(&bytes) else {
                continue;
            };
            held |= self.emit(&Event::Frame {
                link: &link,
                frame: &frame,
            });
        }
        self.learn(uuid, true, held);
        // What a network sets up as it is joined (a proxy, an authority) is the watcher's to read
        let set_up = [Key::Proxy, Key::Trust, Key::Checks]
            .iter()
            .any(|&k| self.guard.config.on(k));
        if set_up && link.kind.local() && !link.practice {
            self.output.readers(Instant::now());
        }
    }

    /// The protection the access point advertises, which NetworkManager's flags do not say (protected frames)
    fn scan(&mut self, link: &mut Link) {
        let (true, Kind::Wifi, Some((family, _))) = (self.needs.scan, link.kind, self.family)
        else {
            return;
        };
        let Some(ap) = &mut link.ap else { return };
        let found = netlink::Socket::open(libc::NETLINK_GENERIC)
            .and_then(|mut s| s.scan(family, link.ifindex))
            .unwrap_or_default();
        if let Some(bss) = found.iter().find(|b| b.bssid == ap.bssid) {
            ap.protection = bss.protection;
            ap.scanned = true;
        }
    }

    fn gateway_mac(&self, link: &Link) -> Option<Mac> {
        let gateway = IpAddr::V4(link.gateway?);
        let &(mac, state) = self.neighbours.get(&(link.ifindex, gateway))?;
        mac.filter(|_| state & netlink::NUD_VALID != 0)
    }

    fn neighbour(&mut self, ifindex: u32, ip: IpAddr, mac: Option<Mac>, state: u16) {
        if self.neighbours.len() >= NEIGHBOURS && !self.neighbours.contains_key(&(ifindex, ip)) {
            self.neighbours.clear();
        }
        self.neighbours.insert((ifindex, ip), (mac, state));
    }

    /// Reads NetworkManager's state and says what changed since the last time
    fn refresh(&mut self) {
        self.refresh_at = None;
        self.refreshed = Some(Instant::now());
        let home = self.home();
        let links = match nm::read(&mut self.bus, &home) {
            Ok(links) => links,
            Err(e) => {
                eprintln!("net-guard: NetworkManager could not be read: {e}");
                return;
            }
        };
        // Encrypted DNS on and not paused: two files of its command's, so that nothing is started to ask
        if self.needs.names {
            let [on, paused] = self.output.paths.dns();
            self.guard.encrypted_dns = on.exists() && !paused.exists();
        }
        let mut seen: HashSet<String> = HashSet::new();
        let mut arrived = Vec::new();
        let mut changed = Vec::new();
        for mut link in links {
            seen.insert(link.uuid.clone());
            let uuid = link.uuid.clone();
            link.practice = self.output.paths.drill(&link.iface, now());
            match self.guard.links.get(&uuid) {
                None => {
                    self.scan(&mut link);
                    self.meet(&mut link);
                    arrived.push(link);
                }
                Some(old) => {
                    let old = old.clone();
                    link.since = old.since;
                    // The mark goes as the practice network does
                    link.practice |= old.practice;
                    let same_ap =
                        link.ap.as_ref().map(|a| a.bssid) == old.ap.as_ref().map(|a| a.bssid);
                    link.known_ap = old.known_ap;
                    if same_ap {
                        // Signal strength and protection are not changes of the network
                        if let (Some(new), Some(was)) = (&mut link.ap, &old.ap) {
                            new.protection = was.protection;
                            new.scanned = was.scanned;
                        }
                        link.seen.clone_from(&old.seen);
                    } else {
                        self.scan(&mut link);
                        self.meet(&mut link);
                    }
                    link.gateway_mac = if link.gateway == old.gateway {
                        old.gateway_mac
                    } else {
                        self.gateway_mac(&link)
                    };
                    let mut was = old.clone();
                    if let (Some(a), Some(b)) = (&mut was.ap, &link.ap) {
                        a.strength = b.strength;
                    }
                    if was != link {
                        changed.push((link, old));
                    }
                }
            }
        }
        for mut link in arrived {
            let uuid = link.uuid.clone();
            link.gateway_mac = self.gateway_mac(&link);
            let wait = link.kind.local() && link.gateway.is_some() && link.gateway_mac.is_none();
            let (ifindex, practice) = (link.ifindex, link.practice);
            self.guard.links.insert(uuid.clone(), link);
            if wait {
                self.early.watch(ifindex, practice);
                self.joining.insert(uuid, Instant::now() + GATEWAY_WAIT);
            } else {
                self.joined(&uuid);
            }
        }
        for (link, old) in changed {
            let uuid = link.uuid.clone();
            self.guard.links.insert(uuid.clone(), link.clone());
            if !self.joining.contains_key(&uuid) {
                let held = self.emit(&Event::Changed {
                    link: &link,
                    old: &old,
                });
                self.learn(&uuid, false, held);
            }
        }
        let gone: Vec<String> = self
            .guard
            .links
            .keys()
            .filter(|u| !seen.contains(*u))
            .cloned()
            .collect();
        for uuid in gone {
            let Some(link) = self.guard.links.get(&uuid).cloned() else {
                continue;
            };
            self.early.take(link.ifindex);
            if self.joining.remove(&uuid).is_none() {
                self.emit(&Event::Left(&link));
            }
            self.guard.links.remove(&uuid);
        }
        self.watch_adapters();
        self.open_sources();
    }

    /// Before any detector learns of this join: whether its access point is one the network had before
    fn meet(&mut self, link: &mut Link) {
        link.known_ap = link.ap.as_ref().and_then(|ap| {
            let net = self.guard.store.networks.get(&link.uuid)?;
            (!net.aps.is_empty()).then(|| net.ap(&parse::mac_text(&ap.bssid)).is_some())
        });
    }

    /// Proof is of frames: kept for the detectors that see a network, though they read none themselves
    fn frames_wanted(&self) -> bool {
        self.needs.frames
            || self.guard.config.evidence != Evidence::Off
                && (self.needs.wifi || self.needs.neighbours)
    }

    /// Every managed adapter has its sockets open before anything is joined on it
    fn watch_adapters(&mut self) {
        if !self.frames_wanted() {
            return;
        }
        let adapters = match nm::adapters(&mut self.bus) {
            Ok(adapters) => adapters,
            Err(e) => {
                eprintln!("net-guard: the adapters could not be read: {e}");
                return;
            }
        };
        let mut keep: HashSet<u32> = self
            .joining
            .keys()
            .filter_map(|u| self.guard.links.get(u))
            .map(|l| l.ifindex)
            .collect();
        keep.extend(adapters.iter().map(|a| a.ifindex));
        self.early.retain(&keep);
        for a in adapters {
            let practice = self.output.paths.drill(&a.iface, now());
            self.early.watch(a.ifindex, practice);
        }
    }

    /// An adapter's state changed: at once, not after the settle time, which a join is over within
    fn adapter_state(&mut self, path: &str, state: u64) {
        if !self.frames_wanted() {
            return;
        }
        let Some(a) = nm::adapter(&mut self.bus, path) else {
            return;
        };
        if state < nm::MANAGED {
            if self.early.unwatch(a.ifindex) {
                self.open_sources();
            }
            return;
        }
        // A join starts: what was heard before it is not of it
        if state == nm::PREPARE {
            for protocol in [packet::ARP, packet::IPV4, packet::IPV6] {
                if let Err(e) = self.on_frames((a.ifindex, protocol)) {
                    eprintln!("net-guard: a packet socket failed: {e}");
                }
            }
            self.early.take(a.ifindex);
        }
        let practice = self.output.paths.drill(&a.iface, now());
        if self.early.watch(a.ifindex, practice) {
            self.open_sources();
        }
    }

    /// Opens what the links that are up need, and closes the rest
    fn open_sources(&mut self) {
        let frames = self.frames_wanted();
        let mut wanted: BTreeSet<(u32, u16)> = BTreeSet::new();
        if frames {
            let up = self.guard.links.values().filter(|l| l.kind.local());
            for ifindex in up.map(|l| l.ifindex).chain(self.early.interfaces()) {
                for protocol in [packet::ARP, packet::IPV4, packet::IPV6] {
                    wanted.insert((ifindex, protocol));
                }
            }
        } else {
            self.early.clear();
        }
        self.packets.retain(|k, _| wanted.contains(k));
        for key in wanted {
            if let Entry::Vacant(slot) = self.packets.entry(key) {
                match packet::Socket::open(key.0, key.1) {
                    Ok(s) => {
                        slot.insert(s);
                    }
                    Err(e) => eprintln!("net-guard: a packet socket could not be opened: {e}"),
                }
            }
        }
        let packets = &self.packets;
        let judged = self.guard.config.on(Key::Router);
        self.asked
            .retain(|&i, _| judged && packets.contains_key(&(i, packet::IPV4)));
        if judged {
            let new: Vec<u32> = self
                .packets
                .keys()
                .filter(|&&(i, p)| p == packet::IPV4 && !self.asked.contains_key(&i))
                .map(|&(i, _)| i)
                .collect();
            for ifindex in new {
                self.guard.ask_afresh(ifindex);
                match packet::Socket::open_asked(ifindex) {
                    Ok(s) => {
                        self.asked.insert(ifindex, s);
                    }
                    Err(e) => eprintln!("net-guard: a packet socket could not be opened: {e}"),
                }
            }
        }
        // Read now and then though no answer comes, or a long wait for one would fill the socket
        let asked: Vec<u32> = self.asked.keys().copied().collect();
        for ifindex in asked {
            self.read_asked(ifindex);
        }
        if frames && self.packets.is_empty() {
            self.ring.clear();
        }

        let wifi = self.needs.wifi && self.guard.links.values().any(|l| l.kind == Kind::Wifi);
        if !wifi {
            self.mlme = None;
        } else if self.mlme.is_none()
            && let Some((_, group)) = self.family
        {
            match netlink::Socket::open(libc::NETLINK_GENERIC)
                .and_then(|s| s.join(group).map(|()| s))
            {
                Ok(s) => self.mlme = Some(s),
                Err(e) => eprintln!("net-guard: nl80211's messages cannot be read: {e}"),
            }
        }

        if !self.needs.names || self.guard.links.is_empty() {
            self.monitor = None;
        } else if self.monitor.is_none() {
            match resolved::Monitor::connect(&self.monitor_path) {
                Ok(m) => self.monitor = Some(m),
                Err(e) => eprintln!("net-guard: resolved's monitor is not there: {e}"),
            }
        }
    }

    fn forget_removed(&mut self) {
        let uuids: Vec<String> = self.guard.store.networks.keys().cloned().collect();
        for uuid in uuids {
            if nm::exists(&mut self.bus, &uuid) == Some(false) {
                self.guard.store.forget(&uuid);
            }
        }
        if let Err(e) = self.guard.store.save() {
            eprintln!("net-guard: the networks could not be written: {e}");
        }
    }

    /// Whether a new session is a person's at this machine: a scheduled job's and one from the network are sessions too
    fn somebody_sat_down(&mut self, path: &str) -> bool {
        let mut property = |name| {
            let args = [
                dbus::Arg::Str("org.freedesktop.login1.Session"),
                dbus::Arg::Str(name),
            ];
            self.bus
                .call(
                    "org.freedesktop.login1",
                    path,
                    "org.freedesktop.DBus.Properties",
                    "Get",
                    &args,
                    Duration::from_secs(2),
                )
                .ok()?
                .pop()
        };
        path.starts_with("/org/freedesktop/login1/session/")
            && at_a_seat(property("Class").as_ref(), property("Seat").as_ref())
    }

    fn on_bus(&mut self) -> io::Result<()> {
        for msg in self.bus.read_pending()? {
            match msg.kind {
                2 | 3 => {
                    let Some(w) = self.lookups.remove(&msg.reply_serial) else {
                        continue;
                    };
                    let addresses: Vec<IpAddr> = msg
                        .body
                        .first()
                        .filter(|_| msg.kind == 2)
                        .map(dbus::Value::array)
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|a| {
                            let dbus::Value::Struct(s) = a else {
                                return None;
                            };
                            let b = s.get(2)?.bytes()?;
                            match b.len() {
                                4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
                                16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
                                _ => None,
                            }
                        })
                        .collect();
                    let event = Event::Resolved {
                        token: w.token,
                        addresses: &addresses,
                    };
                    for d in self.detectors.iter_mut().filter(|d| d.name() == w.owner) {
                        self.guard.owner = d.name();
                        d.event(&mut self.guard, &event);
                    }
                    self.deliver();
                }
                4 => match msg.member.as_str() {
                    "PropertiesChanged" => {
                        let interface = msg
                            .body
                            .first()
                            .and_then(dbus::Value::str)
                            .unwrap_or_default();
                        let Some(changed) = msg.body.get(1) else {
                            continue;
                        };
                        if nm::worth_reading(interface, changed) {
                            self.stale();
                        }
                        if let Some(state) = nm::device_state(interface, changed) {
                            self.adapter_state(&msg.path, state);
                        }
                    }
                    "ConnectionRemoved" => self.forget_removed(),
                    "NameOwnerChanged" => {
                        self.stale();
                    }
                    // A new login puts back what a disconnect set aside
                    "SessionNew" => {
                        let aside = self.output.paths.run().join("aside");
                        let path = msg.body.get(1).and_then(dbus::Value::str);
                        if std::fs::read_dir(aside).is_ok_and(|mut d| d.next().is_some())
                            && path.is_some_and(|p| self.somebody_sat_down(p))
                        {
                            output::start_unit(
                                &self.output.systemctl,
                                "amethystora-net-guard-apply@restore.service",
                            );
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        Ok(())
    }

    fn on_route(&mut self) -> io::Result<usize> {
        let (mut events, mut read) = (Vec::new(), 0);
        for _ in 0..FRAMES {
            let Some(n) = self.route.recv(&mut self.datagram, true)? else {
                break;
            };
            read += 1;
            events.extend(netlink::route_events(&self.datagram[..n]));
        }
        for event in events {
            match event {
                RouteEvent::Neighbour {
                    ifindex,
                    ip,
                    mac,
                    state,
                } => {
                    self.neighbour(ifindex, ip, mac, state);
                    let Some(link) = self.guard.link_by_index(ifindex).cloned() else {
                        continue;
                    };
                    let gateway = Some(ip) == link.gateway.map(IpAddr::V4)
                        || Some(ip) == link.gateway6.map(IpAddr::V6);
                    if !gateway {
                        continue;
                    }
                    if self.joining.contains_key(&link.uuid) {
                        if let Some(mac) = self.gateway_mac(&link) {
                            if let Some(l) = self.guard.links.get_mut(&link.uuid) {
                                l.gateway_mac = Some(mac);
                            }
                            self.joined(&link.uuid);
                        }
                        continue;
                    }
                    let table: Vec<(IpAddr, Mac)> = self
                        .neighbours
                        .iter()
                        .filter(|((i, _), (_, s))| *i == ifindex && s & netlink::NUD_VALID != 0)
                        .filter_map(|((_, ip), (mac, _))| Some((*ip, (*mac)?)))
                        .collect();
                    self.emit(&Event::Neighbour {
                        link: &link,
                        ip,
                        mac,
                        state,
                        table: &table,
                    });
                }
                RouteEvent::Link { ifindex, name } => {
                    let new = self.interfaces.insert(ifindex);
                    let hardware = !name.is_empty()
                        && !name.contains('/')
                        && std::path::Path::new("/sys/class/net")
                            .join(&name)
                            .join("device")
                            .exists();
                    if new && hardware {
                        self.emit(&Event::Appeared { iface: &name });
                    }
                }
                RouteEvent::LinkGone { ifindex } => {
                    self.interfaces.remove(&ifindex);
                    self.neighbours.retain(|(i, _), _| *i != ifindex);
                }
            }
        }
        Ok(read)
    }

    fn on_wifi(&mut self) -> io::Result<()> {
        let Some((family, _)) = self.family else {
            return Ok(());
        };
        let mut events = Vec::new();
        if let Some(socket) = &self.mlme {
            for _ in 0..64 {
                let Some(n) = socket.recv(&mut self.datagram, true)? else {
                    break;
                };
                events.extend(netlink::mlme_events(&self.datagram[..n], family));
            }
        }
        for event in events {
            let ifindex = match event {
                netlink::Mlme::Frame { ifindex, .. }
                | netlink::Mlme::Refused { ifindex }
                | netlink::Mlme::Disconnect { ifindex, .. } => ifindex,
            };
            let Some(link) = self.guard.link_by_index(ifindex).cloned() else {
                continue;
            };
            self.emit(&Event::Wifi {
                link: &link,
                event: &event,
            });
        }
        Ok(())
    }

    /// What this machine asked its address servers since the last look. An answer is always after its question, so this
    /// before each answer misses none.
    fn read_asked(&mut self, ifindex: u32) {
        let Some(socket) = self.asked.get(&ifindex) else {
            return;
        };
        let mut frame = [0; 2048];
        for _ in 0..FRAMES {
            let Some(n) = socket.recv_asked(&mut frame) else {
                return;
            };
            if let Some(xid) = parse::dhcp_asked(&frame[..n]) {
                self.guard.ask(ifindex, xid);
            }
        }
    }

    fn on_frames(&mut self, key: (u32, u16)) -> io::Result<usize> {
        // The link once for the lot: nothing here changes it
        let link = self
            .guard
            .link_by_index(key.0)
            .filter(|l| !self.joining.contains_key(&l.uuid))
            .cloned();
        let practice = link
            .as_ref()
            .map_or_else(|| self.early.practice(key.0), |l| l.practice);
        let own = link.as_ref().and_then(|l| l.own_mac);
        let kept = self.guard.config.evidence != Evidence::Off && !practice;
        let looked = self
            .detectors
            .iter()
            .any(|d| d.needs().frames && d.wanted(&self.guard.config));
        // A bounded number each turn, so that a flood cannot keep the rest waiting
        for read in 0..FRAMES {
            let Some(socket) = self.packets.get(&key) else {
                return Ok(read);
            };
            let Some(n) = socket.recv(&mut self.frame)? else {
                return Ok(read);
            };
            let Some(frame) = parse::frame(&self.frame[..n]) else {
                continue;
            };
            // A name-service answer is kept only when it was sent to this machine
            if kept && (!matches!(frame.body, Body::Names(_)) || Some(frame.dst) == own) {
                self.ring.push(key.0, &self.frame[..n]);
            }
            if let Body::Dhcp(d) = &frame.body {
                self.read_asked(key.0);
                // While joining, made-up answers would push out those to this machine
                if link.is_none() && !practice && !self.guard.asked(key.0, d.xid) {
                    continue;
                }
            }
            let Some(link) = &link else {
                // Still being joined: what says who is the router is kept until there is a link
                if matches!(frame.body, Body::Arp(_) | Body::Dhcp(_) | Body::Advert(_)) {
                    let arp = matches!(frame.body, Body::Arp(_));
                    self.early.keep(key.0, &self.frame[..n], arp);
                }
                continue;
            };
            if looked {
                self.emit(&Event::Frame {
                    link,
                    frame: &frame,
                });
            }
        }
        Ok(FRAMES)
    }

    fn on_names(&mut self) {
        let Some(monitor) = &mut self.monitor else {
            return;
        };
        match monitor.read() {
            Ok(answers) => {
                for answer in answers {
                    self.emit(&Event::Dns(&answer));
                }
            }
            Err(e) => {
                eprintln!("net-guard: resolved's monitor closed: {e}");
                self.monitor = None;
            }
        }
    }

    fn timers(&mut self) {
        let at = Instant::now();
        let due: Vec<(&'static str, u64)> = {
            let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.guard.timers)
                .into_iter()
                .partition(|t| t.0 <= at);
            self.guard.timers = later;
            due.into_iter()
                .map(|(_, owner, token)| (owner, token))
                .collect()
        };
        for (owner, token) in due {
            for d in self.detectors.iter_mut().filter(|d| d.name() == owner) {
                self.guard.owner = d.name();
                d.timer(&mut self.guard, token);
            }
            self.deliver();
        }
        let waited: Vec<String> = self
            .joining
            .iter()
            .filter(|(_, t)| **t <= at)
            .map(|(u, _)| u.clone())
            .collect();
        for uuid in waited {
            self.joined(&uuid);
        }
        if self.output.watch_due.is_some_and(|due| at >= due) {
            self.output.watch(at, false);
        }
        if self.refresh_at.is_some_and(|t| t <= at) {
            self.refresh();
        }
    }

    /// Milliseconds until something of the guard's own is due, or for ever
    fn timeout(&self) -> i32 {
        let at = Instant::now();
        let next = self
            .guard
            .timers
            .iter()
            .map(|t| t.0)
            .chain(self.joining.values().copied())
            .chain(self.refresh_at)
            .chain(self.output.watch_due)
            .chain(self.hold_until)
            .min();
        next.map_or(-1, |t| {
            i32::try_from(
                t.saturating_duration_since(at)
                    .as_millis()
                    .saturating_add(1),
            )
            .unwrap_or(i32::MAX)
        })
    }

    fn turn(&mut self) -> io::Result<()> {
        #[derive(Clone, Copy)]
        enum Source {
            Bus,
            Route,
            Wifi,
            Clock,
            Names,
            Frames(u32, u16),
        }
        // While frames and neighbours gather, their sockets are not waited on
        if self.hold_until.is_some_and(|t| t <= Instant::now()) {
            self.hold_until = None;
        }
        let holding = self.hold_until.is_some();
        let mut sources: Vec<(RawFd, Source)> = vec![(self.bus.as_raw_fd(), Source::Bus)];
        if !holding {
            sources.push((self.route.as_raw_fd(), Source::Route));
        }
        if let Some(s) = &self.mlme {
            sources.push((s.as_raw_fd(), Source::Wifi));
        }
        if let Some(c) = &self.clock {
            sources.push((c.fd.as_raw_fd(), Source::Clock));
        }
        if let Some(m) = &self.monitor {
            sources.push((m.as_raw_fd(), Source::Names));
        }
        sources.extend(
            self.packets
                .iter()
                .filter(|_| !holding)
                .map(|(&(i, p), s)| (s.as_raw_fd(), Source::Frames(i, p))),
        );
        let mut fds: Vec<libc::pollfd> = sources
            .iter()
            .map(|&(fd, _)| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let timeout = if self.bus.has_pending() {
            0
        } else {
            self.timeout()
        };
        // SAFETY: the descriptors and their count; asleep here, nothing is being handled
        let n = unsafe {
            libc::alarm(0);
            libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout)
        };
        // SAFETY: SIGALRM's default action ends a handler that hangs
        unsafe { libc::alarm(STUCK_SECONDS) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::Interrupted {
                Ok(())
            } else {
                Err(e)
            };
        }
        self.guard.now = now();
        self.guard.instant = Instant::now();
        if let Some(c) = &mut self.clock {
            if let Some((moved, was_synced)) = c.set() {
                self.emit(&Event::ClockSet {
                    seconds: moved,
                    synced: was_synced,
                });
            } else if self.guard.instant.duration_since(self.drifted) >= DRIFT_EVERY {
                // Slow corrections are not jumps
                self.drifted = self.guard.instant;
                c.offset = offset();
                c.synced |= synced();
            }
        }
        if self.bus.has_pending() {
            self.on_bus()?;
        }
        // The most read from any one socket of those that gather
        let mut gathered = 0;
        for (i, &(_, source)) in sources.iter().enumerate() {
            if fds[i].revents == 0 {
                continue;
            }
            let result = match source {
                Source::Bus => self.on_bus().map(|()| 0),
                Source::Route => self.on_route(),
                Source::Wifi => self.on_wifi().map(|()| 0),
                Source::Clock => Ok(0),
                Source::Names => {
                    self.on_names();
                    Ok(0)
                }
                Source::Frames(i, p) => self.on_frames((i, p)),
            };
            match (result, source) {
                (Ok(read), _) => gathered = gathered.max(read),
                // Without the bus there is nothing to watch
                (Err(e), Source::Bus) => return Err(e),
                (Err(e), Source::Frames(i, p)) => {
                    eprintln!("net-guard: a packet socket failed: {e}");
                    self.packets.remove(&(i, p));
                }
                (Err(e), _) => eprintln!("net-guard: a source failed: {e}"),
            }
        }
        if (1..BUSY).contains(&gathered) {
            self.hold_until = Some(Instant::now() + BATCH);
        }
        self.timers();
        Ok(())
    }
}

fn run() -> Result<(), String> {
    // Stand-ins for the tests and the lab's checks; the unit sets none of them
    let env =
        |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_string());
    let config = Config::read(&env("AMETHYSTORA_NET_GUARD_CONFIG", CONFIG_HELPER))?;
    if !config.wanted() {
        return Ok(());
    }
    let paths = Paths::new(&env("AMETHYSTORA_NET_GUARD_ROOT", "/"));
    for dir in [paths.state(), paths.run()] {
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    evidence::prune(&paths.evidence(), std::time::SystemTime::now());

    let detectors = detect::all();
    let needs = detect::needs(&detectors, &config);
    let mut bus = dbus::Connection::connect(&env("AMETHYSTORA_NET_GUARD_BUS", BUS))
        .map_err(|e| format!("the system bus: {e}"))?;
    let mut matches: Vec<String> = nm::MATCHES.iter().map(|s| s.to_string()).collect();
    matches.push(
        "type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.freedesktop.NetworkManager'".into(),
    );
    matches.push("type='signal',sender='org.freedesktop.login1',interface='org.freedesktop.login1.Manager',member='SessionNew'".into());
    for rule in &matches {
        bus.add_match(rule)
            .map_err(|e| format!("the bus refused a match: {e}"))?;
    }

    let mut route =
        netlink::Socket::open(libc::NETLINK_ROUTE).map_err(|e| format!("rtnetlink: {e}"))?;
    if config.on(Key::Routes) {
        route
            .join(netlink::RTNLGRP_LINK)
            .map_err(|e| format!("rtnetlink: {e}"))?;
    }
    let mut neighbours = HashMap::new();
    if needs.neighbours || needs.frames {
        route
            .join(netlink::RTNLGRP_NEIGH)
            .map_err(|e| format!("rtnetlink: {e}"))?;
        for e in route.neighbours().unwrap_or_default() {
            if let RouteEvent::Neighbour {
                ifindex,
                ip,
                mac,
                state,
            } = e
                && neighbours.len() < NEIGHBOURS
            {
                neighbours.insert((ifindex, ip), (mac, state));
            }
        }
    }
    let family = if needs.wifi || needs.scan {
        netlink::Socket::open(libc::NETLINK_GENERIC)
            .and_then(|mut s| s.nl80211_family())
            .ok()
    } else {
        None
    };
    let clock = if needs.clock {
        Some(Clock::open().map_err(|e| format!("the clock: {e}"))?)
    } else {
        None
    };

    let mut guard = Guard::new(config, Store::load(&paths.networks()));
    guard.now = now();
    let output = Output::new(paths, &env("AMETHYSTORA_NET_GUARD_SYSTEMCTL", "systemctl"));
    let mut daemon = Daemon {
        guard,
        detectors,
        needs,
        output,
        ring: evidence::Ring::default(),
        bus,
        route,
        family,
        mlme: None,
        clock,
        monitor: None,
        monitor_path: env("AMETHYSTORA_NET_GUARD_MONITOR", MONITOR),
        hold_until: None,
        refreshed: None,
        drifted: Instant::now(),
        packets: BTreeMap::new(),
        asked: BTreeMap::new(),
        neighbours,
        joining: HashMap::new(),
        early: early::Early::default(),
        lookups: HashMap::new(),
        refresh_at: None,
        interfaces: interfaces(),
        frame: vec![0; 4096],
        datagram: vec![0; 32 * 1024],
    };
    daemon.forget_removed();
    daemon.refresh();
    notify_ready();
    loop {
        daemon.turn().map_err(|e| format!("stopped: {e}"))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dbus::Value;

    #[test]
    fn only_somebody_at_the_machine_is_the_next_login() {
        let text = |s: &str| Value::Variant(Box::new(Value::Str(s.into())));
        let seat = |s: &str| {
            Value::Variant(Box::new(Value::Struct(vec![
                Value::Str(s.into()),
                Value::Str("/org/freedesktop/login1/seat/x".into()),
            ])))
        };
        assert!(at_a_seat(Some(&text("user")), Some(&seat("seat0"))));
        // Over SSH, a scheduled job, the login screen, and one logind says nothing of
        assert!(!at_a_seat(Some(&text("user")), Some(&seat(""))));
        assert!(!at_a_seat(Some(&text("background")), Some(&seat(""))));
        assert!(!at_a_seat(Some(&text("background")), Some(&seat("seat0"))));
        assert!(!at_a_seat(Some(&text("greeter")), Some(&seat("seat0"))));
        assert!(!at_a_seat(None, Some(&seat("seat0"))) && !at_a_seat(Some(&text("user")), None));
    }
}
