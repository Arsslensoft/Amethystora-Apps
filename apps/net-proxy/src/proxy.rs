//! The one way out of a sandbox (plans/done/PLAN-plugins.md, "Blocking what a plugin sends"). A plugin's network namespace
//! has only loopback; what it may reach is an HTTPS proxy on a unix socket the host holds for it, which takes `CONNECT
//! host:443` for the hosts it was granted and nothing else. The proxy cannot read inside HTTPS: what it acts on is the
//! name (said again in the connection's own first word, greeting.rs; resolved here, and refused if any address is the machine's own or a private network's, so that DNS cannot
//! point it at the router), the person's blocks, and how many bytes go out to each host in an hour.
//!
//! TODO(phase 0): the default of 1 MiB an hour counts each connection's TLS handshake as sent; measure it before the
//! number is final.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::greeting::{ALERT, Greeting, Stop};
use crate::{DEFAULT_LIMIT, host_matches, valid_host};

/// Whether an address is one a plugin may never be taken to: this machine's, a private network's, a reserved range
pub fn forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => forbidden_v4(a),
        IpAddr::V6(a) => forbidden_v6(a),
    }
}

fn forbidden_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_multicast()
        || a.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (64..128).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
}

fn forbidden_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    let o = a.octets();
    // Addresses that carry an IPv4 one: judged by the one they carry
    let embedded = |b: [u8; 4]| forbidden_v4(Ipv4Addr::from(b));
    a.is_loopback()
        || a.is_unspecified()
        || a.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        // ::ffff:a.b.c.d and the deprecated ::a.b.c.d
        || (s[..5] == [0; 5] && (s[5] == 0xffff || s[5] == 0) && embedded([o[12], o[13], o[14], o[15]]))
        // NAT64's 64:ff9b::/96 and 6to4's 2002::/16
        || (s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] && embedded([o[12], o[13], o[14], o[15]]))
        || (s[0] == 0x2002 && embedded([o[2], o[3], o[4], o[5]]))
        // The local-use NAT64 prefix 64:ff9b:1::/48 and Teredo's 2001::/32 carry one too, where only their own network knows or
        // scrambled: refused whole
        || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1)
        || (s[0] == 0x2001 && s[1] == 0)
}

/// The programs the proxy starts, each by its full path and with nothing of the caller's environment: the proxy runs outside the
/// sandbox (for an agent, in its runner, with the PATH of the terminal that started it), where a folder of the project may come
/// first (an activated `.venv/bin`, a `node_modules/.bin`) and is the sandbox's to write in. A program found there would run as
/// the account, outside the sandbox, and a library path into the project would do the same (audit 2026-12-23, N-1)
const TIMEOUT: &str = "/usr/bin/timeout";
const IP: &str = "/usr/bin/ip";
const BUSCTL: &str = "/usr/bin/busctl";

/// What one of them prints, given two seconds. `None`: it could not be started, failed, or took longer
fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(TIMEOUT).env_clear().arg("2").arg(program).args(args).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// This machine's own addresses, each with the length of the prefix it is in on its network. `None`: they could not be read
pub type Own = Option<Vec<(IpAddr, u8)>>;
pub type OwnAddresses = Box<dyn Fn() -> Own + Send + Sync>;

/// How long what was read is kept: a burst of connections (an agent's build opens hundreds) then costs one read, not two
/// processes each. For that second after the machine joins a network a new neighbour can still pass, which is accepted
const OWN_KEPT: Duration = Duration::from_secs(1);

/// `ip -o address show`. Anything that cannot be asked or read is `None`, and the connection is then refused
pub fn own_addresses() -> Option<Vec<(IpAddr, u8)>> {
    parse_addresses(&run(IP, &["-o", "address", "show"])?)
}

/// One line an address: `2: eth0    inet 192.0.2.5/24 brd ...`, and for a link with one far end `inet 192.0.2.5 peer 192.0.2.1/32`,
/// where the far end's prefix is on the link too. A line that does not read as one makes the whole answer unreadable, and so does
/// an answer with no address in it: loopback's is always there
fn parse_addresses(text: &str) -> Option<Vec<(IpAddr, u8)>> {
    let prefix = |word: &str| -> Option<(IpAddr, u8)> {
        let (address, length) = word.split_once('/').map_or((word, None), |(address, length)| (address, Some(length)));
        let address: IpAddr = address.parse().ok()?;
        let most = if address.is_ipv4() { 32 } else { 128 };
        let length = length.map_or(Some(most), |length| length.parse().ok())?;
        (length <= most).then_some((address, length))
    };
    let mut found = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let mut words = line.split_whitespace().skip(2);
        if !matches!(words.next(), Some("inet" | "inet6")) {
            return None;
        }
        found.push(prefix(words.next()?)?);
        if words.next() == Some("peer") {
            found.push(prefix(words.next()?)?);
        }
    }
    (!found.is_empty()).then_some(found)
}

/// Whether an address is one of this machine's own, or inside the prefix one of them is in, whatever range that is: a connection
/// from here to the machine's own address never passes the firewall, and a neighbour with a global address (a router's page, a
/// NAS, over IPv6) is the home network all the same. It goes by the machine's own addresses and nothing else, so it does not see
/// every neighbour: an address DHCPv6 gave is a /128 and covers itself alone, and a second network of the home in another prefix
/// or the router's public address are not the machine's. The other way, a machine with a public address in a wide prefix (a
/// campus /16, a provider's /22) is refused that prefix's other hosts, with a reason of its own in `Proxy::refused`.
fn near(ip: IpAddr, own: &[(IpAddr, u8)]) -> bool {
    let within = |ip: IpAddr| {
        own.iter().any(|(address, length)| match (ip, address) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(*length)).unwrap_or(0);
                u32::from(a) & mask == u32::from(*b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(*length)).unwrap_or(0);
                u128::from(a) & mask == u128::from(*b) & mask
            }
            _ => false,
        })
    };
    // An IPv6 address that carries an IPv4 one is that one too: ::ffff:a.b.c.d, NAT64's 64:ff9b::/96 and 6to4's 2002::/16
    let carried = match ip {
        IpAddr::V6(a) => {
            let (s, o) = (a.segments(), a.octets());
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] {
                Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
            } else if s[0] == 0x2002 {
                Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]))
            } else {
                a.to_ipv4_mapped()
            }
        }
        IpAddr::V4(_) => None,
    };
    within(ip) || carried.is_some_and(|v4| within(IpAddr::V4(v4)))
}

/// What the person and the machine allow one plugin to reach, read again whenever it is asked
#[derive(Clone, Debug, Default)]
pub struct Policy {
    pub allowed: Vec<String>,
    /// `network-local=HOST:PORT`: a service on the home network (Home Assistant and the like), only while the route to it is home
    pub local: Vec<(String, u16)>,
    pub blocked_all: bool,
    pub blocked_hosts: Vec<String>,
    pub limits: BTreeMap<String, u64>,
    /// `BLOCK_NETWORK=yes` in plugins.conf: no plugin on the machine reaches the network
    pub machine_off: bool,
    /// No count of what goes out: an AI agent held to a list of hosts sends its work to its maker, however much that is
    pub unlimited: bool,
}

impl Policy {
    /// The allowed entry that covers `host`, if the plugin may reach it at all
    pub fn entry_for(&self, host: &str) -> Option<&String> {
        if self.machine_off || self.blocked_all || self.blocked_hosts.iter().any(|b| host_matches(b, host) || b == host) {
            return None;
        }
        self.allowed.iter().find(|e| host_matches(e, host))
    }

    pub fn allows(&self, host: &str, port: u16) -> bool {
        port == 443 && valid_host(host) && !host.starts_with("*.") && self.entry_for(host).is_some()
    }

    /// A service on the home network the plugin was granted: the host and port exactly, no wildcard
    pub fn allows_local(&self, host: &str, port: u16) -> bool {
        !self.machine_off && !self.blocked_all && !self.blocked_hosts.iter().any(|b| b == host) && self.local.iter().any(|(h, p)| h == host && *p == port)
    }

    pub fn limit_for(&self, host: &str) -> u64 {
        if self.unlimited {
            return u64::MAX;
        }
        self.allowed.iter().filter(|e| host_matches(e, host)).find_map(|e| self.limits.get(e)).copied().unwrap_or(DEFAULT_LIMIT)
    }
}

/// An address of a network of the home's own: private, link-local or a unique-local IPv6 one. The machine itself (loopback) and
/// anything public are never one
pub fn local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_link_local(),
        IpAddr::V6(a) => {
            let s = a.segments();
            (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || a.to_ipv4_mapped().is_some_and(|v4| v4.is_private() || v4.is_link_local())
        }
    }
}

/// Whether the route to an address leaves through an interface in the firewall's `amethystora-home` zone (the networks the person named
/// home): `ip route get`, then firewalld, read-only. Anything that cannot be asked is not home
pub type HomeCheck = Box<dyn Fn(&IpAddr) -> bool + Send + Sync>;

pub fn at_home(ip: &IpAddr) -> bool {
    let Some(route) = run(IP, &["-o", "route", "get", &ip.to_string()]) else { return false };
    let mut words = route.split_whitespace();
    let Some(dev) = words.by_ref().skip_while(|w| *w != "dev").nth(1) else { return false };
    if !dev.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b)) {
        return false;
    }
    run(BUSCTL, &["--system", "call", "org.fedoraproject.FirewallD1", "/org/fedoraproject/FirewallD1", "org.fedoraproject.FirewallD1.zone", "getZoneOfInterface", "s", dev])
        .is_some_and(|out| out.trim() == "s \"amethystora-home\"")
}

/// The host of a plain `METHOD http://host/... HTTP/1.1`, to name in the refusal: no path, no login, no character a name has not
fn plain_host(head: &str) -> Option<String> {
    let mut words = head.lines().next()?.split(' ');
    let rest = words.nth(1)?.strip_prefix("http://")?;
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let good = !host.is_empty() && host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b));
    good.then(|| host.to_ascii_lowercase())
}

/// `CONNECT host:port HTTP/1.1` and its headers, as (host, port). Anything else is no request this proxy answers
pub fn parse_connect(head: &str) -> Option<(String, u16)> {
    let line = head.lines().next()?;
    let mut words = line.split(' ');
    if words.next()? != "CONNECT" {
        return None;
    }
    let target = words.next()?;
    if !words.next()?.starts_with("HTTP/1.") || words.next().is_some() {
        return None;
    }
    let (host, port) = target.rsplit_once(':')?;
    // An address in brackets or a bare one is not a name
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    Some((host, port.parse().ok()?))
}

/// How a host that the list allows is let through
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Way {
    /// As it was sent: its name is seen, there and in the connection's first word, and how much is sent
    Through,
    /// Opened: the guard answers the sandbox itself and reads each request (`Guard::open`)
    Open,
    /// Not for the program that asks, though the host is on the list
    Refused,
}

/// Who holds an agent's network closer than a list of names does: what a program may do at a host, which token goes there, and
/// what is told of a refusal. A plugin's proxy has none
pub trait Guard: Send + Sync {
    /// Whether the forwarder says first which program asks (`shim::listen_named`). Only one the sandbox cannot reach is believed
    fn named(&self) -> bool;
    fn way(&self, host: &str, program: &str) -> Way;
    /// A host was refused: not on the list, or not for that program
    fn refused(&self, host: &str, port: u16, program: &str);
    /// Answers the sandbox in the host's place. `first` leads to the host already, and `dial` leads there again
    fn open(&self, host: &str, program: &str, client: UnixStream, first: TcpStream, dial: &dyn Fn() -> std::io::Result<TcpStream>);
}

/// The longest first line a forwarder says who asks with: a path, and a word
const MAX_WHO: usize = 4400;

type Resolver = Box<dyn Fn(&str, u16) -> std::io::Result<Vec<IpAddr>> + Send + Sync>;
type Dialer = Box<dyn Fn(&[IpAddr], u16) -> std::io::Result<TcpStream> + Send + Sync>;
type Loader = Box<dyn Fn() -> Policy + Send + Sync>;
type Told = Box<dyn Fn(&str) + Send + Sync>;

pub struct Proxy {
    load: Loader,
    resolve: Resolver,
    dial: Dialer,
    /// Told once when a host passes its limit and is blocked
    over_limit: Told,
    sent: Mutex<HashMap<String, (Instant, u64)>>,
    over: Mutex<HashSet<String>>,
    /// Whether an address of the home network is reached through a network named home (network-local)
    home: HomeCheck,
    /// This machine's own addresses and the networks it is on, which no allowed name may lead to
    own: OwnAddresses,
    /// What `own` last said, and when
    own_kept: Mutex<Option<(Instant, Own)>>,
    /// Who holds an agent's network closer than the list
    guard: Option<Arc<dyn Guard>>,
    /// The last few refusals, for a log: a plugin that is refused over and over must not grow the host
    pub refused: Mutex<Vec<String>>,
    active: AtomicUsize,
    /// Connections open at once: more are refused, never queued (16 for a plugin; an agent's builds open many more)
    pub max_connections: AtomicUsize,
}

/// Connections open at once for one plugin: more are refused, never queued, so that threads and descriptors stay within the unit's limits
const MAX_CONNECTIONS: usize = 16;
const MAX_REFUSED: usize = 64;

struct Conn {
    done: AtomicBool,
}

impl Proxy {
    pub fn new(load: Loader, resolve: Resolver, dial: Dialer, over_limit: Told) -> Arc<Proxy> {
        Arc::new(Proxy {
            load,
            resolve,
            dial,
            over_limit,
            sent: Mutex::new(HashMap::new()),
            over: Mutex::new(HashSet::new()),
            home: Box::new(|_| false),
            // Nothing is let through until whoever makes the proxy says how the machine's addresses are read
            own: Box::new(|| None),
            own_kept: Mutex::new(None),
            guard: None,
            refused: Mutex::new(Vec::new()),
            active: AtomicUsize::new(0),
            max_connections: AtomicUsize::new(MAX_CONNECTIONS),
        })
    }

    /// The same, with how it tells that the home network is reached through a network named home
    pub fn with_home(load: Loader, resolve: Resolver, dial: Dialer, over_limit: Told, home: HomeCheck) -> Arc<Proxy> {
        let mut proxy = Arc::into_inner(Proxy::new(load, resolve, dial, over_limit)).expect("just made");
        proxy.home = home;
        Arc::new(proxy)
    }

    /// The real one: the system's resolver (which refuses nothing itself), a connection with a 10 second limit, and this machine's
    /// own addresses as `ip` gives them
    pub fn system(load: Loader, over_limit: Told) -> Arc<Proxy> {
        use std::net::ToSocketAddrs;
        let proxy = Proxy::with_home(
            load,
            Box::new(|host, port| Ok((host, port).to_socket_addrs()?.map(|a| a.ip()).collect())),
            Box::new(|ips, port| {
                let mut last = std::io::Error::other("no address");
                for ip in ips {
                    match TcpStream::connect_timeout(&(*ip, port).into(), Duration::from_secs(10)) {
                        Ok(stream) => return Ok(stream),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }),
            over_limit,
            Box::new(at_home),
        );
        proxy.knowing_itself()
    }

    /// The same proxy, just made, reading this machine's own addresses as `ip` gives them. Without it no host is let through
    pub fn knowing_itself(self: Arc<Self>) -> Arc<Proxy> {
        let mut proxy = Arc::into_inner(self).expect("just made");
        proxy.own = Box::new(own_addresses);
        Arc::new(proxy)
    }

    /// The same proxy, just made, with a guard
    pub fn guarded(self: Arc<Self>, guard: Arc<dyn Guard>) -> Arc<Proxy> {
        let mut proxy = Arc::into_inner(self).expect("just made");
        proxy.guard = Some(guard);
        Arc::new(proxy)
    }

    /// The machine's own addresses, read at most once in `OWN_KEPT`: whoever comes while they are being read waits for that answer
    fn own_now(&self) -> Own {
        let mut kept = self.own_kept.lock().unwrap();
        match &*kept {
            Some((at, answer)) if at.elapsed() < OWN_KEPT => answer.clone(),
            _ => {
                let answer = (self.own)();
                *kept = Some((Instant::now(), answer.clone()));
                answer
            }
        }
    }

    /// Counts what went out to the allowed entry `entry` (a wildcard's hosts share one allowance); true when this passes the hour's limit
    fn count(&self, host: &str, limit: u64, bytes: u64) -> bool {
        let mut sent = self.sent.lock().unwrap();
        let entry = sent.entry(host.to_string()).or_insert((Instant::now(), 0));
        if entry.0.elapsed() >= Duration::from_secs(3600) {
            *entry = (Instant::now(), 0);
        }
        entry.1 += bytes;
        entry.1 > limit
    }

    pub fn bytes_sent(&self) -> BTreeMap<String, u64> {
        self.sent.lock().unwrap().iter().map(|(h, (_, n))| (h.clone(), *n)).collect()
    }

    fn blocked_now(&self, entry: &str, host: &str, port: u16) -> bool {
        let policy = (self.load)();
        self.over.lock().unwrap().contains(entry) || !(policy.allows(host, port) || policy.allows_local(host, port))
    }

    /// Cuts an open connection with `cut` when its host is blocked, passes its limit, or may no longer be reached the way it was
    fn watch(self: &Arc<Self>, conn: &Arc<Conn>, to: (String, String, u16), by: (String, Way), cut: impl Fn() + Send + 'static) -> Option<std::thread::JoinHandle<()>> {
        let (proxy, conn, (entry, host, port), (program, way)) = (self.clone(), conn.clone(), to, by);
        std::thread::Builder::new()
            .spawn(move || {
                while !conn.done.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(250));
                    if proxy.blocked_now(&entry, &host, port) || proxy.guard.as_ref().is_some_and(|guard| guard.way(&host, &program) != way) {
                        cut();
                        break;
                    }
                }
            })
            .ok()
    }

    /// Answers one connection from the sandbox's forwarder, to the end
    pub fn handle(self: &Arc<Self>, mut client: UnixStream) {
        if self.active.fetch_add(1, Ordering::SeqCst) >= self.max_connections.load(Ordering::Relaxed) {
            self.active.fetch_sub(1, Ordering::SeqCst);
            self.note_refused("too many connections".into());
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden
Connection: close

");
            return;
        }
        self.serve_one(client);
        self.active.fetch_sub(1, Ordering::SeqCst);
    }

    fn note_refused(&self, why: String) {
        let mut refused = self.refused.lock().unwrap();
        if refused.len() >= MAX_REFUSED {
            refused.remove(0);
        }
        refused.push(why);
    }

    fn serve_one(self: &Arc<Self>, mut client: UnixStream) {
        let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
        let mut byte = [0u8; 1];
        // Which program asks, said by a forwarder that the sandbox cannot reach
        let mut program = Vec::new();
        while self.guard.as_ref().is_some_and(|guard| guard.named()) {
            match client.read(&mut byte) {
                Ok(1) if byte[0] == b'\n' => break,
                Ok(1) if program.len() < MAX_WHO => program.push(byte[0]),
                _ => return,
            }
        }
        let program = String::from_utf8_lossy(&program).into_owned();
        let mut head = Vec::new();
        while head.len() < 8192 && !head.ends_with(b"\r\n\r\n") {
            match client.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return,
            }
        }
        let refuse = |client: &mut UnixStream, why: String| {
            self.note_refused(why);
            // Every refusal is told the same, so that a plugin learns nothing from which rule it hit
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        };
        let Some((host, port)) = std::str::from_utf8(&head).ok().and_then(parse_connect) else {
            // Plain HTTP is never let through, and the person is told where it was for
            let why = std::str::from_utf8(&head).ok().and_then(plain_host).map(|host| format!("http://{host} is not HTTPS"));
            return refuse(&mut client, why.unwrap_or_else(|| "not a CONNECT".into()));
        };
        let policy = (self.load)();
        // A service of the home network (network-local) is its own entry, host and port, and is counted and limited like any
        let local = !policy.allows(&host, port) && policy.allows_local(&host, port);
        let entry = if local { format!("{host}:{port}") } else { policy.entry_for(&host).cloned().unwrap_or_default() };
        let way = self.guard.as_ref().map(|guard| guard.way(&host, &program)).unwrap_or(Way::Through);
        if !(policy.allows(&host, port) || local) || self.over.lock().unwrap().contains(&entry) || way == Way::Refused {
            if let Some(guard) = &self.guard {
                guard.refused(&host, port, &program);
            }
            return refuse(&mut client, format!("{host}:{port} is not allowed"));
        }
        // Resolved here, once, and the connection goes to what was checked: a host that answers with a private address is refused, and
        // a home service that answers with anything but the home network's, or is not reached through a network named home. So is
        // a host that answers with one of this machine's own addresses or a neighbour's, which a global address is not kept from
        // being (audit 2026-12-23, N-1), and every host when the machine's addresses cannot be read
        let ips = match (self.resolve)(&host, port) {
            Ok(ips) if local && !ips.is_empty() && ips.iter().all(|ip| local_ip(*ip) && (self.home)(ip)) => ips,
            Ok(ips) if !local && !ips.is_empty() && !ips.iter().any(|ip| forbidden_ip(*ip)) => match self.own_now() {
                Some(own) if !ips.iter().any(|ip| near(*ip, &own)) => ips,
                // Said apart in the log, since a real host in the prefix of the machine's public address is refused by this too
                Some(_) => return refuse(&mut client, format!("{host} resolves to this machine or to its own network")),
                None => return refuse(&mut client, format!("{host}: this machine's addresses could not be read, so nothing is let through")),
            },
            _ => return refuse(&mut client, format!("{host} does not resolve where it may")),
        };
        let Ok(upstream) = (self.dial)(&ips, port) else {
            return refuse(&mut client, format!("{host} did not answer"));
        };
        if client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").is_err() {
            return;
        }
        let _ = client.set_read_timeout(None);
        let limit = policy.limit_for(&host);
        let conn = Arc::new(Conn { done: AtomicBool::new(false) });
        if let (Way::Open, Some(guard)) = (&way, &self.guard) {
            let Ok(cut) = client.try_clone() else { return };
            let watch = self.watch(&conn, (entry, host.clone(), port), (program.clone(), way.clone()), move || {
                let _ = cut.shutdown(Shutdown::Both);
            });
            guard.open(&host, &program, client, upstream, &|| (self.dial)(&ips, port));
            conn.done.store(true, Ordering::Relaxed);
            if let Some(watch) = watch {
                let _ = watch.join();
            }
            return;
        }
        let (Ok(client_out), Ok(upstream_in)) = (client.try_clone(), upstream.try_clone()) else { return };
        // Down: the host's answers to the plugin
        let Ok(down) = std::thread::Builder::new().spawn({
            let (mut from, mut to) = (upstream_in, client_out);
            move || {
                let _ = std::io::copy(&mut from, &mut to);
                let _ = to.shutdown(Shutdown::Write);
            }
        }) else { return };
        // Watch: a block, or the limit, cuts what is open at once
        let watch = match (client.try_clone(), upstream.try_clone()) {
            (Ok(client), Ok(upstream)) => self.watch(&conn, (entry.clone(), host.clone(), port), (program, way), move || {
                let _ = client.shutdown(Shutdown::Both);
                let _ = upstream.shutdown(Shutdown::Both);
            }),
            _ => None,
        };
        // Up: what the plugin sends, counted. A service of the home network may speak anything; what goes to a site is TLS, and
        // names the host that was let through
        let mut buffer = [0u8; 16384];
        let mut upstream_out = upstream;
        let mut greeting = (!local).then(|| Greeting::new(&host));
        loop {
            let next = match &mut greeting {
                Some(greeting) => greeting.next(&mut client),
                None => match client.read(&mut buffer) {
                    Ok(0) | Err(_) => Err(Stop::Ended),
                    Ok(n) => Ok(buffer[..n].to_vec()),
                },
            };
            match next {
                Err(Stop::Ended) => break,
                Err(Stop::Refused(why)) => {
                    self.note_refused(why);
                    let _ = client.write_all(ALERT);
                    let _ = client.shutdown(Shutdown::Both);
                    break;
                }
                Ok(bytes) => {
                    if self.count(&entry, limit, bytes.len() as u64) {
                        if self.over.lock().unwrap().insert(entry.clone()) {
                            (self.over_limit)(&entry);
                        }
                        let _ = client.shutdown(Shutdown::Both);
                        let _ = upstream_out.shutdown(Shutdown::Both);
                        break;
                    }
                    if upstream_out.write_all(&bytes).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = upstream_out.shutdown(Shutdown::Both);
        let _ = down.join();
        conn.done.store(true, Ordering::Relaxed);
        if let Some(watch) = watch {
            let _ = watch.join();
        }
    }

    /// Serves a listener until the process ends: one thread for each connection
    pub fn serve(self: &Arc<Self>, listener: UnixListener) {
        for client in listener.incoming().flatten() {
            let proxy = self.clone();
            // A thread that cannot be made refuses the connection by dropping it, and the host goes on
            let _ = std::thread::Builder::new().spawn(move || proxy.handle(client));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::greeting::{hello_message, in_record};
    use std::net::TcpListener;

    /// What a program that speaks TLS sends HOST first
    fn hello(host: &str) -> Vec<u8> {
        in_record(22, &hello_message(&[host]))
    }

    /// ...and then
    fn sealed(bytes: &[u8]) -> Vec<u8> {
        in_record(23, bytes)
    }

    #[test]
    fn address_rules() {
        for bad in [
            "127.0.0.1", "10.0.0.5", "172.16.3.4", "192.168.1.1", "169.254.1.1", "0.0.0.0", "100.64.0.1", "224.0.0.1", "255.255.255.255", "198.18.0.1", "240.0.0.1",
            "::1", "::", "fe80::1", "fc00::1", "fd12::1", "ff02::1", "::ffff:192.168.1.1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002:c0a8:101::1", "2001:db8::1", "fec0::1",
            // Audit 2026-12-23, N-1: the local-use NAT64 prefix and Teredo, whatever they carry
            "64:ff9b:1::808:808", "64:ff9b:1:808:8:800::", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001::1",
        ] {
            assert!(forbidden_ip(bad.parse().unwrap()), "{bad}");
        }
        for good in ["8.8.8.8", "140.82.112.5", "2606:4700::1111", "::ffff:8.8.8.8", "2001:4860:4860::8888", "64:ff9b::808:808", "2001:200::1"] {
            assert!(!forbidden_ip(good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn a_plain_request_names_its_host_and_no_more() {
        assert_eq!(plain_host("GET http://Refused.invalid/a?key=secret HTTP/1.1\r\n\r\n"), Some("refused.invalid".into()));
        assert_eq!(plain_host("GET http://me:word@a.example.com:8080/ HTTP/1.1\r\n\r\n"), Some("a.example.com:8080".into()));
        for bad in ["GET / HTTP/1.1\r\n\r\n", "GET http:/// HTTP/1.1\r\n\r\n", "GET http://a\x1b[31m/ HTTP/1.1\r\n\r\n", "CONNECT a.com:443 HTTP/1.1\r\n\r\n", ""] {
            assert_eq!(plain_host(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_request_and_the_policy() {
        assert_eq!(parse_connect("CONNECT API.github.com.:443 HTTP/1.1\r\nHost: x\r\n\r\n"), Some(("api.github.com".into(), 443)));
        for bad in ["GET / HTTP/1.1\r\n\r\n", "CONNECT a.com:443 SPDY/3\r\n\r\n", "CONNECT a.com HTTP/1.1\r\n\r\n", "CONNECT a.com:x HTTP/1.1\r\n\r\n", "", "CONNECT a.com:443 HTTP/1.1 extra\r\n\r\n"] {
            assert!(parse_connect(bad).is_none(), "{bad:?}");
        }
        let mut p = Policy { allowed: vec!["api.github.com".into(), "*.example.org".into()], ..Policy::default() };
        assert!(p.allows("api.github.com", 443) && p.allows("a.example.org", 443));
        assert!(!p.allows("api.github.com", 22) && !p.allows("github.com", 443) && !p.allows("example.org", 443));
        assert!(!p.allows("192.168.1.1", 443) && !p.allows("localhost", 443));
        p.blocked_hosts.push("api.github.com".into());
        assert!(!p.allows("api.github.com", 443) && p.allows("a.example.org", 443));
        p.blocked_all = true;
        assert!(!p.allows("a.example.org", 443));
        let mut q = Policy { allowed: vec!["a.example.com".into()], machine_off: true, ..Policy::default() };
        assert!(!q.allows("a.example.com", 443));
        q.machine_off = false;
        assert_eq!(q.limit_for("a.example.com"), DEFAULT_LIMIT);
        q.limits.insert("a.example.com".into(), 5);
        assert_eq!(q.limit_for("a.example.com"), 5);
    }

    /// A proxy whose upstream is a local echo server, whatever name is asked, with the resolver saying `answer`
    fn rig(policy: Policy, answer: &'static str) -> (Arc<Proxy>, Arc<Mutex<Vec<String>>>) {
        rig_home(policy, answer, false)
    }

    fn rig_home(policy: Policy, answer: &'static str, home: bool) -> (Arc<Proxy>, Arc<Mutex<Vec<String>>>) {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in echo.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut b = [0u8; 4096];
                    while let Ok(n) = s.read(&mut b) {
                        if n == 0 || s.write_all(&b[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let told = Arc::new(Mutex::new(Vec::new()));
        let t = told.clone();
        let shared = Arc::new(Mutex::new(policy));
        let proxy = Proxy::with_home(
            Box::new(move || shared.lock().unwrap().clone()),
            Box::new(move |_, _| Ok(vec![answer.parse().unwrap()])),
            Box::new(move |_, _| TcpStream::connect(("127.0.0.1", port))),
            Box::new(move |h| t.lock().unwrap().push(h.to_string())),
            Box::new(move |_| home),
        );
        (owning(proxy, Some(Vec::new())), told)
    }

    /// A proxy just made, on a machine whose own addresses are these (none, for the tests that are about something else)
    fn owning(proxy: Arc<Proxy>, own: Option<Vec<(IpAddr, u8)>>) -> Arc<Proxy> {
        let mut proxy = Arc::into_inner(proxy).expect("just made");
        proxy.own = Box::new(move || own.clone());
        Arc::new(proxy)
    }

    fn ask(proxy: &Arc<Proxy>, request: &str) -> (UnixStream, String) {
        let (mine, theirs) = UnixStream::pair().unwrap();
        let p = proxy.clone();
        std::thread::spawn(move || p.handle(theirs));
        (&mine).write_all(request.as_bytes()).unwrap();
        let mut first = Vec::new();
        let mut b = [0u8; 1];
        while !first.ends_with(b"\r\n\r\n") && (&mine).read(&mut b).unwrap_or(0) == 1 {
            first.push(b[0]);
        }
        (mine, String::from_utf8_lossy(&first).into_owned())
    }

    /// A guard that opens one host, refuses another to every program but one, and keeps what it was told
    #[derive(Default)]
    struct Holds {
        named: bool,
        told: Mutex<Vec<String>>,
        shut: AtomicBool,
    }

    impl Guard for Holds {
        fn named(&self) -> bool {
            self.named
        }
        fn way(&self, host: &str, program: &str) -> Way {
            match host {
                "opened.example.com" => Way::Open,
                "git.example.com" if program != "fixed /usr/bin/git" || self.shut.load(Ordering::Relaxed) => Way::Refused,
                _ => Way::Through,
            }
        }
        fn refused(&self, host: &str, port: u16, program: &str) {
            self.told.lock().unwrap().push(format!("{host}:{port} {program}"));
        }
        fn open(&self, host: &str, _program: &str, mut client: UnixStream, mut first: TcpStream, dial: &dyn Fn() -> std::io::Result<TcpStream>) {
            // The host is there, and there again
            for upstream in [&mut first, &mut dial().unwrap()] {
                upstream.write_all(b"x").unwrap();
                upstream.read_exact(&mut [0]).unwrap();
            }
            let _ = client.write_all(format!("opened {host}\r\n\r\n").as_bytes());
        }
    }

    #[test]
    fn a_guard_opens_refuses_and_is_told_who_asked() {
        let (proxy, _) = rig(allowing("*.example.com"), "8.8.8.8");
        let guard = Arc::new(Holds { named: true, ..Holds::default() });
        let proxy = proxy.guarded(guard.clone());
        // Opened: what is said after the 200 is the guard's
        let (mut stream, first) = ask(&proxy, "fixed /usr/bin/curl\nCONNECT opened.example.com:443 HTTP/1.1\r\n\r\n");
        assert!(first.starts_with("HTTP/1.1 200"));
        let mut said = String::new();
        stream.read_to_string(&mut said).unwrap();
        assert_eq!(said, "opened opened.example.com\r\n\r\n");
        // One program alone, and a host that is not on the list at all
        assert!(ask(&proxy, "fixed /usr/bin/curl\nCONNECT git.example.com:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"));
        assert!(ask(&proxy, "own /tmp/x\nCONNECT other.example.org:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"));
        assert_eq!(*guard.told.lock().unwrap(), ["git.example.com:443 fixed /usr/bin/curl", "other.example.org:443 own /tmp/x"]);
        // What may no longer be reached is cut while it is open
        let (mut stream, first) = ask(&proxy, "fixed /usr/bin/git\nCONNECT git.example.com:443 HTTP/1.1\r\n\r\n");
        assert!(first.starts_with("HTTP/1.1 200"));
        let ping = hello("git.example.com");
        stream.write_all(&ping).unwrap();
        stream.read_exact(&mut vec![0; ping.len()]).unwrap();
        guard.shut.store(true, Ordering::Relaxed);
        assert_eq!(stream.read(&mut [0; 4]).unwrap(), 0);
        // With no word of who asks, a program cannot say it itself
        let (proxy, _) = rig(allowing("*.example.com"), "8.8.8.8");
        let proxy = proxy.guarded(Arc::new(Holds::default()));
        assert!(!ask(&proxy, "fixed /usr/bin/git\nCONNECT git.example.com:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 200"));
    }

    fn allowing(host: &str) -> Policy {
        Policy { allowed: vec![host.into()], ..Policy::default() }
    }

    #[test]
    fn refuses_port_22_a_rebinding_host_and_a_stranger() {
        let (proxy, _) = rig(allowing("a.example.com"), "8.8.8.8");
        assert!(ask(&proxy, "CONNECT a.example.com:22 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"));
        assert!(ask(&proxy, "CONNECT b.example.com:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"));
        assert!(ask(&proxy, "CONNECT 192.168.1.1:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"));
        assert!(ask(&proxy, "GET http://a.example.com/ HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"));
        let (rebinding, _) = rig(allowing("a.example.com"), "192.168.1.7");
        assert!(ask(&rebinding, "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"), "DNS pointing at the router");
        let (v6, _) = rig(allowing("a.example.com"), "::ffff:10.0.0.1");
        assert!(ask(&v6, "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"));
    }

    /// What `ip -o address show` prints on a machine with a public IPv4 address, a global IPv6 one and a link with one far end
    const ADDRESSES: &str = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
1: lo    inet6 ::1/128 scope host noprefixroute \\       valid_lft forever preferred_lft forever
2: eno1    inet 140.82.112.5/24 brd 140.82.112.255 scope global dynamic noprefixroute eno1\\       valid_lft 28445sec preferred_lft 28445sec
2: eno1    inet6 2606:4700:10:20::5/64 scope global dynamic mngtmpaddr noprefixroute \\       valid_lft 86393sec preferred_lft 14393sec
2: eno1    inet6 fe80::1/64 scope link noprefixroute \\       valid_lft forever preferred_lft forever
5: ppp0    inet 8.8.4.4 peer 8.8.4.1/32 scope global ppp0\\       valid_lft forever preferred_lft forever
";

    #[test]
    fn reads_the_machines_addresses_as_ip_prints_them_or_nothing_at_all() {
        let read = parse_addresses(ADDRESSES).unwrap();
        let expected: Vec<(IpAddr, u8)> = [("127.0.0.1", 8), ("::1", 128), ("140.82.112.5", 24), ("2606:4700:10:20::5", 64), ("fe80::1", 64), ("8.8.4.4", 32), ("8.8.4.1", 32)].iter().map(|(a, l)| (a.parse().unwrap(), *l)).collect();
        assert_eq!(read, expected);
        assert_eq!(parse_addresses(""), None, "no address at all is not what a machine has: loopback's is always there");
        // One line that does not read and nothing is known: the proxy then refuses, since it cannot tell what is the machine's
        for bad in [
            "2: eno1    link/ether 00:11:22:33:44:55 brd ff:ff:ff:ff:ff:ff",
            "2: eno1    inet 300.1.1.1/24 scope global eno1",
            "2: eno1    inet 1.2.3.4/33 scope global eno1",
            "2: eno1    inet6 ::1/129 scope host",
            "2: eno1    inet 1.2.3.4/ scope global eno1",
            "2: eno1    inet",
            "inet 1.2.3.4/24",
            "5: ppp0    inet 1.2.3.4 peer",
            "5: ppp0    inet 1.2.3.4 peer there/32",
        ] {
            assert_eq!(parse_addresses(&format!("{ADDRESSES}{bad}\n")), None, "{bad}");
        }
    }

    /// `rig`, on a machine whose own addresses are these
    fn rig_own(answer: &'static str, own: Option<Vec<(IpAddr, u8)>>) -> Arc<Proxy> {
        owning(rig(allowing("a.example.com"), answer).0, own)
    }

    /// Audit 2026-12-23, N-1: an allowed name that answers with this machine's own global address, or a neighbour's, is refused as one
    /// that answers with a private address is
    #[test]
    fn refuses_a_name_that_leads_to_the_machine_itself_or_to_a_neighbour_by_a_global_address() {
        let connect = "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n";
        for (answer, what) in [
            ("140.82.112.5", "the machine's own address"),
            ("140.82.112.77", "a neighbour"),
            ("::ffff:140.82.112.77", "a neighbour, as IPv6 carries it"),
            ("2606:4700:10:20::5", "the machine's own IPv6 address"),
            ("2606:4700:10:20:1::9", "a neighbour over IPv6"),
            ("8.8.4.4", "its own end of a link"),
            ("8.8.4.1", "the far end of a link"),
            ("64:ff9b::8c52:7005", "the machine's own address, as NAT64 carries it"),
            ("2002:8c52:704d::1", "a neighbour, as 6to4 carries it"),
        ] {
            let proxy = rig_own(answer, parse_addresses(ADDRESSES));
            assert!(ask(&proxy, connect).1.starts_with("HTTP/1.1 403"), "{what}");
            // With a reason of its own, since a real host beside a public address is refused by this too
            assert_eq!(proxy.refused.lock().unwrap().last().map(String::as_str), Some("a.example.com resolves to this machine or to its own network"), "{what}");
            // The same answer on a machine that is not there is a public host like any other
            let elsewhere = rig_own(answer, Some(vec![("192.168.1.5".parse().unwrap(), 24)]));
            assert!(ask(&elsewhere, connect).1.starts_with("HTTP/1.1 200"), "{what}, from elsewhere");
        }
        for public in ["140.82.113.1", "2606:4700:10:21::1", "8.8.4.2", "8.8.8.8", "64:ff9b::8c52:7105", "2002:8c52:7105::1"] {
            let proxy = rig_own(public, parse_addresses(ADDRESSES));
            assert!(ask(&proxy, connect).1.starts_with("HTTP/1.1 200"), "{public} is neither");
        }
        // What the machine's addresses are could not be read: nothing is let through
        let unknown = rig_own("8.8.8.8", None);
        assert!(ask(&unknown, connect).1.starts_with("HTTP/1.1 403"));
        assert_eq!(unknown.refused.lock().unwrap().last().map(String::as_str), Some("a.example.com: this machine's addresses could not be read, so nothing is let through"));
    }

    /// Review of the audit of 2026-12-23 (N-1): a proxy nobody told how to read the machine's addresses lets nothing through, and
    /// the real one is told. Without the second half, a `system` that forgot would only show as an agent with no network
    #[test]
    fn a_proxy_that_cannot_tell_the_machines_addresses_refuses_and_the_real_one_is_told_how() {
        let bare = Proxy::new(
            Box::new(|| allowing("a.example.com")),
            Box::new(|_, _| Ok(vec!["8.8.8.8".parse().unwrap()])),
            Box::new(|_, _| Err(std::io::Error::other("never reached"))),
            Box::new(|_| {}),
        );
        assert!(ask(&bare, "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"));
        assert!(bare.refused.lock().unwrap().last().unwrap().contains("could not be read"));
        // The real one reads them as `own_addresses` does, here and now, whatever that is in the place the tests run
        let real = Proxy::system(Box::new(Policy::default), Box::new(|_| {}));
        assert_eq!((real.own)(), own_addresses());
        let told = Proxy::new(Box::new(Policy::default), Box::new(|_, _| Ok(Vec::new())), Box::new(|_, _| Err(std::io::Error::other("never reached"))), Box::new(|_| {})).knowing_itself();
        assert_eq!((told.own)(), own_addresses());
        let code = include_str!("proxy.rs").split("#[cfg(test)]").next().unwrap();
        let system = code.split("pub fn system(").nth(1).unwrap().split("\n    }\n").next().unwrap();
        assert!(system.contains("proxy.knowing_itself()"), "{system}");
    }

    /// Review of the audit of 2026-12-23 (N-1): the proxy runs outside the sandbox with its caller's PATH, so every program it
    /// starts is named by its full path and gets an empty environment. `shim.rs` starts the sandboxed command itself, inside the
    /// sandbox, which is no program of this crate's choosing
    #[test]
    fn every_program_is_started_by_its_full_path_with_an_empty_environment() {
        let code = include_str!("proxy.rs").split("#[cfg(test)]").next().unwrap();
        let lines = || code.lines().filter(|line| !line.trim_start().starts_with("//"));
        let started: Vec<&str> = lines().filter(|line| line.contains("Command::new(")).collect();
        assert_eq!(started.len(), 1, "{started:?}");
        assert!(started[0].contains("Command::new(TIMEOUT).env_clear().arg(\"2\").arg(program)"), "{}", started[0]);
        for program in [TIMEOUT, IP, BUSCTL] {
            assert!(program.starts_with("/usr/bin/"), "{program}");
        }
        // ...and `run` is given one of those names and nothing else
        let asked: Vec<&str> = lines().filter(|line| line.contains("run(") && !line.contains("fn run(")).collect();
        assert_eq!(asked.len(), 3, "{asked:?}");
        assert!(asked.iter().all(|line| line.contains("run(IP, &[") || line.contains("run(BUSCTL, &[")), "{asked:?}");
        assert!(!include_str!("lib.rs").contains("Command"));
    }

    /// The machine's addresses are read once for a burst of connections, and again after a second
    #[test]
    fn a_burst_of_connections_reads_the_machines_addresses_once() {
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = reads.clone();
        let mut proxy = Arc::into_inner(rig(allowing("a.example.com"), "8.8.8.8").0).expect("just made");
        proxy.own = Box::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            Some(Vec::new())
        });
        let proxy = Arc::new(proxy);
        for _ in 0..5 {
            assert!(ask(&proxy, "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 200"));
        }
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        // A name that is not allowed, or that answers with a private address, costs no read at all
        assert!(ask(&proxy, "CONNECT b.example.com:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"));
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        std::thread::sleep(OWN_KEPT + Duration::from_millis(100));
        assert!(ask(&proxy, "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 200"));
        assert_eq!(reads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_home_service_only_at_home_and_only_on_the_home_network() {
        let local = Policy { local: vec![("ha.home.arpa".into(), 8123)], ..Policy::default() };
        let (home, _) = rig_home(local.clone(), "192.168.1.20", true);
        let (mut plain, head) = ask(&home, "CONNECT ha.home.arpa:8123 HTTP/1.1\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200"));
        // It is reached by plain HTTP too, as the plugins' guide says
        plain.write_all(b"GET /api/").unwrap();
        plain.read_exact(&mut [0; 9]).unwrap();
        assert!(ask(&home, "CONNECT ha.home.arpa:22 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"), "another port");
        assert!(ask(&home, "CONNECT router.home.arpa:8123 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"), "another host");
        let (away, _) = rig_home(local.clone(), "192.168.1.20", false);
        assert!(ask(&away, "CONNECT ha.home.arpa:8123 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"), "not a network named home");
        let (public, _) = rig_home(local.clone(), "8.8.8.8", true);
        assert!(ask(&public, "CONNECT ha.home.arpa:8123 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"), "a name that leads off the home network");
        let (machine, _) = rig_home(local.clone(), "127.0.0.1", true);
        assert!(ask(&machine, "CONNECT ha.home.arpa:8123 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"), "the machine itself");
        let (blocked, _) = rig_home(Policy { blocked_all: true, ..local }, "192.168.1.20", true);
        assert!(ask(&blocked, "CONNECT ha.home.arpa:8123 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"), "blocked");
    }

    #[test]
    fn carries_bytes_and_counts_them() {
        let (proxy, _) = rig(allowing("a.example.com"), "8.8.8.8");
        let (mut c, head) = ask(&proxy, "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200"));
        let sent = [hello("a.example.com"), sealed(b"hello")].concat();
        c.write_all(&sent).unwrap();
        let mut back = vec![0u8; sent.len()];
        c.read_exact(&mut back).unwrap();
        assert_eq!(back, sent);
        assert_eq!(proxy.bytes_sent()["a.example.com"], sent.len() as u64);
    }

    /// Audit 2026-12-26, A-2: a front that many sites share answers by the name in the connection, so it is held to the one that was
    /// let through. The upstream here sends back all it gets, so what comes back is what left
    #[test]
    fn a_connection_that_names_another_site_sends_it_nothing() {
        for (sent, why) in [
            (hello("b.example.com"), "a.example.com: the connection names b.example.com instead"),
            (in_record(22, &hello_message(&[])), "a.example.com: the connection does not say which site it is for"),
            (b"GET / HTTP/1.1\r\n\r\n".to_vec(), "a.example.com: what was sent is not TLS"),
        ] {
            let (proxy, _) = rig(allowing("*.example.com"), "8.8.8.8");
            let (mut c, head) = ask(&proxy, "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n");
            assert!(head.starts_with("HTTP/1.1 200"));
            c.write_all(&sent).unwrap();
            let mut back = Vec::new();
            let _ = c.read_to_end(&mut back);
            assert_eq!(back, ALERT, "{why}");
            assert_eq!(proxy.refused.lock().unwrap().last().map(String::as_str), Some(why));
            assert!(proxy.bytes_sent().is_empty(), "{why}");
        }
    }

    #[test]
    fn sending_past_the_limit_blocks_the_host_and_cuts_the_connection() {
        let mut policy = allowing("a.example.com");
        policy.limits.insert("a.example.com".into(), 100);
        let (proxy, told) = rig(policy, "8.8.8.8");
        let (mut c, head) = ask(&proxy, "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200"));
        c.write_all(&[hello("a.example.com"), sealed(&[7u8; 4000])].concat()).unwrap();
        // The connection ends: the proxy cut it, and a new one is refused
        let mut sink = Vec::new();
        let _ = c.read_to_end(&mut sink);
        assert_eq!(told.lock().unwrap().as_slice(), ["a.example.com"]);
        assert!(ask(&proxy, "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"));
    }


    #[test]
    fn a_wildcard_shares_one_allowance() {
        let mut policy = allowing("*.example.org");
        policy.limits.insert("*.example.org".into(), 100);
        let (proxy, told) = rig(policy, "8.8.8.8");
        for host in ["a1.example.org", "a2.example.org"] {
            let (mut c, head) = ask(&proxy, &format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n"));
            assert!(head.starts_with("HTTP/1.1 200"), "{host}");
            c.write_all(&hello(host)).unwrap();
            let mut sink = Vec::new();
            let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = c.read_to_end(&mut sink);
        }
        assert_eq!(told.lock().unwrap().as_slice(), ["*.example.org"]);
        assert!(ask(&proxy, "CONNECT a3.example.org:443 HTTP/1.1\r\n\r\n").1.starts_with("HTTP/1.1 403"));
    }

    #[test]
    fn a_block_cuts_a_connection_that_is_open() {
        let shared = Arc::new(Mutex::new(allowing("a.example.com")));
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in echo.incoming().flatten() {
                std::mem::forget(s);
            }
        });
        let load = shared.clone();
        let proxy = owning(
            Proxy::new(
                Box::new(move || load.lock().unwrap().clone()),
                Box::new(|_, _| Ok(vec!["8.8.8.8".parse().unwrap()])),
                Box::new(move |_, _| TcpStream::connect(("127.0.0.1", port))),
                Box::new(|_| {}),
            ),
            Some(Vec::new()),
        );
        let (mut c, head) = ask(&proxy, "CONNECT a.example.com:443 HTTP/1.1\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200"));
        shared.lock().unwrap().blocked_hosts.push("a.example.com".into());
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut b = [0u8; 1];
        // End of file, not a timeout: the proxy shut the connection by itself
        assert_eq!(c.read(&mut b).unwrap_or(0), 0);
    }
}
