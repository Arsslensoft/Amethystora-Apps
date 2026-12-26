//! A filter of the container engine's Docker-compatible API, for `ame dev ci`. The account's podman socket can start a
//! container with the whole home in it, so what runs a repository's workflow never gets that socket: it gets this one, which
//! lets through what running jobs needs and nothing that reaches this computer. Denied unless listed.
//!
//!  - One request a connection, read whole and strictly. What is sent on is built from what was understood: every member of a
//!    body, however deep, every setting of the target and every header is read, checked for its kind and written again, and
//!    nothing else is sent (the engine's JSON ignores the case of names, so an object passed on as it came could say more
//!    than what was looked at). One that is not understood is refused, or left out when it asks for nothing. Only the files
//!    copied into a container pass as they are.
//!  - No image is built: a Dockerfile's `RUN --network=host` puts the build on this computer's network, and neither it nor what
//!    its base image adds can be judged here. Images come from registries.
//!  - No host path into a container: volumes only, named `act-`, `gcl-` or `gitlab-ci-local-`. No privilege, device, added
//!    capability, host or other container's namespace, security option or cgroup of the person's choosing.
//!  - A name of a volume, a container or a network is the repository's own: `.KEY` is put behind it on the way to the engine and
//!    taken away on the way back, so one repository's runs never see what another's left (act names its tool cache the same in
//!    all of them).
//!  - Only containers, commands and networks made through this socket can be worked on. Ports are published on the loopback
//!    address alone.

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use amethystora_dev_names::relay;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};

const MOST_HEAD: usize = 32 * 1024;
const MOST_JSON: usize = 4 * 1024 * 1024;
const MOST_CONNECTIONS: usize = 64;
/// How long a client may take to send its request
const SENDING: Duration = Duration::from_secs(60);
/// A job may be quiet for hours while it builds
const ATTACHED: Duration = Duration::from_secs(6 * 60 * 60);
const PREFIXES: [&str; 3] = ["act-", "gcl-", "gitlab-ci-local-"];

/// One member of a JSON object: what is written again of it, or None for one that must be nothing
type Member<'a> = dyn FnMut(&str, &Value) -> Result<Option<Value>, String> + 'a;
/// A setting of the target as it is written again, or None for one that is not taken
type Check = fn(&str) -> Option<String>;

/// What this run made, the only things it may work on afterwards
#[derive(Default)]
pub struct Made {
    containers: HashSet<String>,
    /// The containers this run created itself, by id: not those a list showed under a runner's name
    created: HashSet<String>,
    execs: HashSet<String>,
    networks: HashSet<String>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Request {
    pub method: String,
    /// Without the /vN.N prefix
    pub path: String,
    pub version: String,
    pub query: Vec<(String, String)>,
    pub registry: Vec<(String, String)>,
    pub upgrade: bool,
    pub length: Option<u64>,
    pub chunked: bool,
    pub expects: bool,
}

#[derive(Debug, PartialEq)]
pub enum Plan {
    /// The request as it is (its body, if any, streamed), and the answer as it is
    Pass,
    /// The body is this; the answer as it is
    Body(Vec<u8>),
    /// The body is this, and the id in the answer is remembered
    Create(Vec<u8>, Kind),
    /// The answer is a list of which only this run's own things are kept
    List(Kind),
    /// A two-way stream once the engine has answered
    Stream(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Container,
    Exec,
    Network,
    Volume,
}

fn refused(why: &str) -> String {
    format!("ame dev ci refuses this: {why}")
}

fn decode(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'+' => b' ',
            b'%' => {
                let hex = [bytes.next()?, bytes.next()?];
                u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16)
                    .ok()
                    .filter(|_| hex.iter().all(u8::is_ascii_hexdigit))?
            }
            other => other,
        });
    }
    String::from_utf8(out).ok()
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The engine's name for a name of this run's
fn keyed(name: &str, key: &str) -> String {
    if own_name(name) {
        format!("{name}.{key}")
    } else {
        name.to_string()
    }
}

/// Puts the repository's key behind every name `judge` let through: these places are all that take one
pub fn scope(request: &mut Request, plan: &mut Plan, key: &str) {
    let mut parts: Vec<String> = request.path.split('/').map(str::to_string).collect();
    if let [_, kind, name, ..] = parts.as_mut_slice()
        && matches!(kind.as_str(), "containers" | "volumes" | "networks")
    {
        *name = keyed(name, key);
    }
    request.path = parts.join("/");
    for (setting, value) in &mut request.query {
        if setting == "name" {
            *value = keyed(value, key);
        }
    }
    let (Plan::Body(bytes) | Plan::Create(bytes, _)) = plan else {
        return;
    };
    let Ok(mut body) = serde_json::from_slice::<Value>(bytes) else {
        return;
    };
    let put = |value: Option<&mut Value>| {
        if let Some(Value::String(name)) = value {
            *name = keyed(name, key);
        }
    };
    match request.path.as_str() {
        "/volumes/create" | "/networks/create" => put(body.get_mut("Name")),
        "/containers/create" => {
            put(body.pointer_mut("/HostConfig/NetworkMode"));
            for bind in body
                .pointer_mut("/HostConfig/Binds")
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
            {
                if let Some((source, rest)) = bind.as_str().and_then(|b| b.split_once(':')) {
                    *bind = format!("{}:{rest}", keyed(source, key)).into();
                }
            }
            for mount in body
                .pointer_mut("/HostConfig/Mounts")
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
            {
                put(mount.get_mut("Source"));
            }
            if let Some(networks) = body
                .pointer_mut("/NetworkingConfig/EndpointsConfig")
                .and_then(Value::as_object_mut)
            {
                *networks = std::mem::take(networks)
                    .into_iter()
                    .map(|(name, settings)| (keyed(&name, key), settings))
                    .collect();
            }
        }
        path if path.starts_with("/networks/") => put(body.get_mut("Container")),
        _ => return,
    }
    *bytes = body.to_string().into_bytes();
}

/// Whether the engine's answer names what was asked for, so that the key is taken out of it
fn names_back(request: &Request) -> bool {
    let parts: Vec<&str> = request.path[1..].split('/').collect();
    matches!(
        (request.method.as_str(), parts.as_slice()),
        (
            "GET",
            ["containers", _, "json"] | ["volumes" | "networks", _]
        ) | ("POST", ["volumes", "create"])
    )
}

fn without_key(body: &[u8], key: &str) -> Vec<u8> {
    String::from_utf8_lossy(body)
        .replace(&format!(".{key}"), "")
        .into_bytes()
}

/// The request's line and headers, ending in the empty line
pub fn head(bytes: &[u8]) -> Option<Request> {
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix("\r\n\r\n")?;
    let mut lines = text.split("\r\n");
    let mut words = lines.next()?.split(' ');
    let (method, target, protocol) = (words.next()?, words.next()?, words.next()?);
    if words.next().is_some()
        || protocol != "HTTP/1.1"
        || !matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "DELETE")
    {
        return None;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if !path.starts_with('/')
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._:@-".contains(&b))
        || path
            .split('/')
            .skip(1)
            .any(|part| matches!(part, "" | "." | ".."))
        || !query.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let mut request = Request {
        method: method.to_string(),
        ..Request::default()
    };
    let first = path[1..].split('/').next()?;
    let versioned = first.strip_prefix('v').is_some_and(|v| {
        v.split_once('.')
            .is_some_and(|(a, b)| a.parse::<u8>().is_ok() && b.parse::<u16>().is_ok())
    });
    if versioned {
        request.version = format!("/{first}");
        request.path = path[first.len() + 1..].to_string();
        if request.path.is_empty() {
            return None;
        }
    } else {
        request.path = path.to_string();
    }
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        request.query.push((decode(key)?, decode(value)?));
    }
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if value.bytes().any(|b| b < 0x20 && b != b'\t') {
            return None;
        }
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                if request.length.is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                request.length = Some(value.parse().ok()?);
            }
            "transfer-encoding" => {
                if request.chunked || !value.eq_ignore_ascii_case("chunked") {
                    return None;
                }
                request.chunked = true;
            }
            "x-registry-auth" => request
                .registry
                .push(("X-Registry-Auth".into(), value.to_string())),
            "x-registry-config" => request
                .registry
                .push(("X-Registry-Config".into(), value.to_string())),
            "upgrade" => request.upgrade = value.eq_ignore_ascii_case("tcp"),
            "expect" => request.expects = value.eq_ignore_ascii_case("100-continue"),
            _ => {}
        }
    }
    (!(request.chunked && request.length.is_some())).then_some(request)
}

/// Nothing: what a setting that was not asked for looks like on the wire
fn zero(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(set) => !set,
        Value::Number(number) => number.as_i64() == Some(0),
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.iter().all(zero),
        Value::Object(map) => map.values().all(zero),
    }
}

fn prefixed(name: &str) -> bool {
    PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// A volume or network name this run may use
fn own_name(name: &str) -> bool {
    prefixed(name)
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// An image as a registry names it, never a transport of the engine's that reads this computer (dir:, oci-archive: and others)
fn image(name: &str) -> bool {
    (1..=256).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/:@-".contains(&b))
        && !name.contains("..")
        && !name.contains(":/")
        && !name.contains(":.")
        && !name
            .split_once(':')
            .is_some_and(|(before, _)| TRANSPORTS.contains(&before))
}

const TRANSPORTS: [&str; 10] = [
    "containers-storage",
    "dir",
    "docker-archive",
    "docker-daemon",
    "oci",
    "oci-archive",
    "ostree",
    "sif",
    "tarball",
    "referenced",
];

fn container_path(path: &str) -> bool {
    path.starts_with('/') && path.len() <= 4096 && !path.contains('\0')
}

/// The members of `value` named in `keep`, checked by `check`; any other member must be nothing
fn only(value: &Value, what: &str, keep: &mut Member<'_>) -> Result<Map<String, Value>, String> {
    let map = value
        .as_object()
        .ok_or_else(|| refused(&format!("{what} is not an object")))?;
    let mut out = Map::new();
    for (key, member) in map {
        match keep(key, member)? {
            Some(checked) => {
                out.insert(key.clone(), checked);
            }
            None if zero(member) => {}
            None => {
                return Err(refused(&format!(
                    "{what} asks for {}",
                    amethystora_dev_names::text::clean(key)
                )));
            }
        }
    }
    Ok(out)
}

// What follows reads one member and writes it again. None is a member that is not of the kind asked for: `only` refuses it
// unless it is nothing.

fn boolean(value: &Value) -> Option<Value> {
    value.as_bool().map(Value::from)
}

fn number(value: &Value, least: i64) -> Option<Value> {
    value.as_i64().filter(|n| *n >= least).map(Value::from)
}

fn text(value: &Value, check: impl Fn(&str) -> bool) -> Option<Value> {
    value.as_str().filter(|t| check(t)).map(Value::from)
}

fn list(value: &Value, check: impl Fn(&str) -> bool) -> Option<Value> {
    value
        .as_array()?
        .iter()
        .map(|item| text(item, &check))
        .collect::<Option<Vec<_>>>()
        .map(Value::from)
}

/// Letters, digits and `others`, at most `most` of them
fn made_of(text: &str, others: &str, most: usize) -> bool {
    text.len() <= most
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || others.as_bytes().contains(&b))
}

fn no_nul(text: &str) -> bool {
    !text.contains('\0')
}

fn user(name: &str) -> bool {
    made_of(name, "._-$:", 256)
}

fn detach(keys: &str) -> bool {
    keys.len() <= 32 && keys.bytes().all(|b| b.is_ascii_graphic())
}

/// A port, or a range of them
fn range(text: &str) -> bool {
    text.split('-').count() <= 2
        && text
            .split('-')
            .all(|p| p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok())
}

/// `80`, `80/tcp`
fn port(text: &str) -> bool {
    let (number, protocol) = text.split_once('/').unwrap_or((text, "tcp"));
    matches!(protocol, "tcp" | "udp" | "sctp") && range(number)
}

/// A command: its words, or one line
fn command(value: &Value) -> Option<Value> {
    list(value, no_nul).or_else(|| text(value, no_nul))
}

/// A terminal's height and width
fn size(value: &Value) -> Option<Value> {
    let both = value.as_array().filter(|a| a.len() == 2)?;
    both.iter()
        .map(|n| number(n, 0))
        .collect::<Option<Vec<_>>>()
        .map(Value::from)
}

/// `NAME=value`: without the = the engine would take the value from its own environment
fn variables(value: &Value) -> Result<Option<Value>, String> {
    let written = list(value, |entry| {
        no_nul(entry)
            && entry
                .split_once('=')
                .is_some_and(|(name, _)| !name.is_empty())
    });
    if written.is_none() && !value.is_null() {
        return Err(refused(
            "a variable without a value, which the engine would take from this computer",
        ));
    }
    Ok(written)
}

/// `{"key": {}}`, the engine's way to write a set
fn set(value: &Value, what: &str, check: fn(&str) -> bool) -> Result<Option<Value>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let map = value
        .as_object()
        .filter(|map| {
            map.iter().all(|(key, member)| {
                check(key) && (member.is_null() || member.as_object().is_some_and(Map::is_empty))
            })
        })
        .ok_or_else(|| refused(what))?;
    Ok(Some(Value::Object(
        map.keys().map(|key| (key.clone(), json!({}))).collect(),
    )))
}

/// Labels, but none the engine or systemd acts on: the unit a label names is restarted by an update, and others add capabilities
fn labels(value: &Value) -> Result<Option<Value>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let map = value.as_object().ok_or_else(|| refused("labels"))?;
    let mut out = Map::new();
    for (key, member) in map {
        if ["io.containers.", "io.podman.", "PODMAN_"]
            .iter()
            .any(|p| key.starts_with(p))
        {
            return Err(refused("a label the engine acts on"));
        }
        out.insert(
            key.clone(),
            text(member, |_| true).ok_or_else(|| refused("labels"))?,
        );
    }
    Ok(Some(Value::Object(out)))
}

/// `volume:/path[:options]` or an unnamed volume `/path`
fn bind(entry: &str) -> bool {
    let parts: Vec<&str> = entry.split(':').collect();
    match parts.as_slice() {
        [destination] => container_path(destination),
        [source, destination] => own_name(source) && container_path(destination),
        [source, destination, options] => {
            own_name(source)
                && container_path(destination)
                && options
                    .split(',')
                    .all(|o| matches!(o, "ro" | "rw" | "z" | "Z" | "nocopy"))
        }
        _ => false,
    }
}

/// Where a mount or a tmpfs goes: the engine reads a mount as one comma separated line, and a `-v` value at its colons
fn target(path: &str) -> bool {
    container_path(path) && !path.contains([':', ',', '"']) && !path.chars().any(char::is_control)
}

fn mount(value: &Value) -> Result<Value, String> {
    let kind = value["Type"].as_str().unwrap_or("");
    if !matches!(kind, "volume" | "tmpfs") {
        return Err(refused("a mount of a folder of this computer"));
    }
    let checked = only(value, "a mount", &mut |key, member| {
        Ok(match key {
            "Type" => text(member, |_| true),
            "Source" => text(member, |s| {
                kind == "volume" && (s.is_empty() || own_name(s))
            }),
            "Target" => text(member, target),
            "ReadOnly" => boolean(member),
            "Consistency" => text(member, |c| {
                matches!(c, "" | "default" | "consistent" | "cached" | "delegated")
            }),
            // Its driver options can bind any folder of this computer into it, and its labels are part of the line
            "VolumeOptions" if member.is_object() => Some(Value::Object(only(
                member,
                "a volume's options",
                &mut |key, member| Ok(boolean(member).filter(|_| key == "NoCopy")),
            )?)),
            "TmpfsOptions" if member.is_object() => Some(Value::Object(only(
                member,
                "a temporary folder's options",
                &mut |key, member| {
                    Ok(number(member, 0).filter(|_| matches!(key, "SizeBytes" | "Mode")))
                },
            )?)),
            _ => None,
        })
    })?;
    if !checked.contains_key("Target") {
        return Err(refused("a mount without a place"));
    }
    Ok(Value::Object(checked))
}

/// `{"/run": "rw,size=64m"}`
fn tmpfs(value: &Value) -> Result<Option<Value>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let option = |o: &str| {
        matches!(o, "" | "rw" | "ro" | "exec" | "noexec" | "nosuid" | "nodev")
            || o.strip_prefix("size=").is_some_and(|n| made_of(n, "%", 20))
            || o.strip_prefix("mode=").is_some_and(|n| made_of(n, "", 4))
    };
    let map = value
        .as_object()
        .filter(|map| {
            map.iter().all(|(path, options)| {
                target(path) && options.as_str().is_some_and(|o| o.split(',').all(option))
            })
        })
        .ok_or_else(|| refused("a temporary folder"))?;
    Ok(Some(Value::Object(map.clone())))
}

fn ulimit(value: &Value) -> Result<Value, String> {
    let checked = only(value, "a limit", &mut |key, member| {
        Ok(match key {
            "Name" => text(member, |n| made_of(n, "", 16)),
            "Soft" | "Hard" => number(member, -1),
            _ => None,
        })
    })?;
    if !checked.contains_key("Name") {
        return Err(refused("a limit without a name"));
    }
    Ok(Value::Object(checked))
}

/// The ports a container publishes, on the loopback address whatever was asked
fn ports(value: &Value) -> Result<Option<Value>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let bad = || refused("a published port");
    let mut out = Map::new();
    for (name, bindings) in value.as_object().ok_or_else(bad)? {
        if !port(name) {
            return Err(bad());
        }
        let bindings = match bindings {
            Value::Null => &[][..],
            other => other.as_array().ok_or_else(bad)?,
        };
        let mut written = Vec::new();
        for binding in bindings {
            let mut one = only(binding, "a published port", &mut |key, member| {
                Ok(match key {
                    "HostIp" => member.is_string().then(|| json!("127.0.0.1")),
                    "HostPort" => text(member, |p| p.is_empty() || range(p)),
                    _ => None,
                })
            })?;
            one.insert("HostIp".into(), "127.0.0.1".into());
            one.entry("HostPort").or_insert_with(|| "".into());
            written.push(Value::Object(one));
        }
        out.insert(name.clone(), written.into());
    }
    Ok(Some(Value::Object(out)))
}

fn network_mode(name: &str, made: &Made) -> bool {
    matches!(name, "" | "default" | "bridge" | "none")
        || own_name(name)
        || made.networks.contains(name)
}

fn host_config(value: &Value, made: &Made) -> Result<Value, String> {
    if value.is_null() {
        return Ok(Value::Null);
    }
    let checked = only(value, "a container", &mut |key, member| {
        Ok(match key {
            "Binds" => {
                let written = list(member, bind);
                if written.is_none() && !member.is_null() {
                    return Err(refused("a folder of this computer in a container"));
                }
                written
            }
            "Mounts" if !member.is_null() => Some(
                member
                    .as_array()
                    .ok_or_else(|| refused("mounts"))?
                    .iter()
                    .map(mount)
                    .collect::<Result<Vec<_>, _>>()?
                    .into(),
            ),
            "NetworkMode" => {
                let written = text(member, |n| network_mode(n, made));
                if written.is_none() && !zero(member) {
                    return Err(refused(
                        "the network of this computer or of another container (ame dev ci uses its own)",
                    ));
                }
                written
            }
            "PidMode" | "UTSMode" | "UsernsMode" | "CgroupnsMode" => {
                text(member, |m| m == "private")
            }
            "IpcMode" => text(member, |m| matches!(m, "private" | "shareable" | "none")),
            "PortBindings" => ports(member)?,
            "ExtraHosts" => list(member, |entry| {
                entry.split_once(':').is_some_and(|(name, address)| {
                    !name.is_empty()
                        && made_of(name, "._-", 253)
                        && address.parse::<IpAddr>().is_ok()
                })
            }),
            "SecurityOpt" => list(member, |o| o == "no-new-privileges"),
            "AutoRemove" | "Init" | "ReadonlyRootfs" | "OomKillDisable" => boolean(member),
            "Memory" | "KernelMemory" | "MemorySwap" | "MemorySwappiness" | "MemoryReservation"
            | "NanoCpus" | "CpuShares" | "CpuPeriod" | "CpuQuota" | "PidsLimit" | "OomScoreAdj"
            | "ShmSize" => number(member, -1),
            "CapDrop" => list(member, |c| made_of(c, "_", 64)),
            "Dns" => list(member, |a| a.parse::<IpAddr>().is_ok()),
            "DnsOptions" => list(member, |o| made_of(o, "-_:.", 64)),
            "DnsSearch" => list(member, |d| made_of(d, "._-", 253)),
            "Tmpfs" => tmpfs(member)?,
            "Ulimits" if !member.is_null() => Some(
                member
                    .as_array()
                    .ok_or_else(|| refused("limits"))?
                    .iter()
                    .map(ulimit)
                    .collect::<Result<Vec<_>, _>>()?
                    .into(),
            ),
            "ConsoleSize" => size(member),
            "RestartPolicy" if member.is_object() => Some(Value::Object(only(
                member,
                "a restart policy",
                &mut |key, member| {
                    Ok(text(member, |n| matches!(n, "" | "no")).filter(|_| key == "Name"))
                },
            )?)),
            // LogConfig among the rest: a log driver writes to a path of this computer, so only one that asks for nothing
            _ => None,
        })
    })?;
    Ok(Value::Object(checked))
}

fn networking(value: &Value, made: &Made) -> Result<Value, String> {
    if zero(value)
        && value["EndpointsConfig"]
            .as_object()
            .is_none_or(Map::is_empty)
    {
        return Ok(Value::Null);
    }
    let endpoints = only(value, "a container's networks", &mut |key, member| {
        if key != "EndpointsConfig" {
            return Ok(None);
        }
        let mut out = Map::new();
        for (name, settings) in member.as_object().ok_or_else(|| refused("networks"))? {
            if !network_mode(name, made) && !own_name(name) {
                return Err(refused("a network this run did not make"));
            }
            out.insert(name.clone(), endpoint(settings)?);
        }
        Ok(Some(Value::Object(out)))
    })?;
    Ok(Value::Object(endpoints))
}

fn endpoint(value: &Value) -> Result<Value, String> {
    if value.is_null() {
        return Ok(json!({}));
    }
    Ok(Value::Object(only(
        value,
        "a network's settings",
        // act names a job's alias after the job, spaces and all
        &mut |key, member| {
            Ok(list(member, |a| {
                a.len() <= 253 && !a.chars().any(char::is_control)
            })
            .filter(|_| key == "Aliases"))
        },
    )?))
}

fn container_create(body: &Value, made: &Made) -> Result<Value, String> {
    let checked = only(body, "a container", &mut |key, member| {
        Ok(match key {
            "Image" => text(member, image),
            "Env" => variables(member)?,
            "HostConfig" => Some(host_config(member, made)?),
            "NetworkingConfig" => Some(networking(member, made)?),
            "Hostname" | "Domainname" => text(member, |n| made_of(n, "._-", 253)),
            "User" => text(member, user),
            "AttachStdin" | "AttachStdout" | "AttachStderr" | "Tty" | "OpenStdin" | "StdinOnce"
            | "NetworkDisabled" | "ArgsEscaped" => boolean(member),
            "Cmd" | "Entrypoint" | "Shell" => command(member),
            "Healthcheck" if member.is_object() => Some(Value::Object(only(
                member,
                "a health check",
                &mut |key, member| {
                    Ok(match key {
                        "Test" => list(member, no_nul),
                        "Interval" | "Timeout" | "StartPeriod" | "StartInterval" | "Retries" => {
                            number(member, 0)
                        }
                        _ => None,
                    })
                },
            )?)),
            // The engine reads each name as a `-v` value: with a colon it is a folder of this computer
            "Volumes" => set(
                member,
                "a volume that is more than a folder of the container",
                |p| container_path(p) && !p.contains(':'),
            )?,
            "ExposedPorts" => set(member, "an exposed port", port)?,
            "WorkingDir" => text(member, |p| p.is_empty() || container_path(p)),
            "Labels" => labels(member)?,
            "StopSignal" => text(member, |s| made_of(s, "+-", 16)),
            "StopTimeout" => number(member, 0),
            _ => None,
        })
    })?;
    if !checked.contains_key("Image") {
        return Err(refused("a container without an image"));
    }
    Ok(Value::Object(checked))
}

fn exec_create(body: &Value) -> Result<Value, String> {
    Ok(Value::Object(only(
        body,
        "a command in a container",
        &mut |key, member| {
            Ok(match key {
                "Env" => variables(member)?,
                "AttachStdin" | "AttachStdout" | "AttachStderr" | "Tty" => boolean(member),
                "DetachKeys" => text(member, detach),
                "Cmd" => command(member),
                "User" => text(member, user),
                "WorkingDir" => text(member, |p| p.is_empty() || container_path(p)),
                "ConsoleSize" => size(member),
                _ => None,
            })
        },
    )?))
}

fn volume_create(body: &Value) -> Result<Value, String> {
    let checked = only(body, "a volume", &mut |key, member| {
        Ok(match key {
            "Name" => text(member, own_name),
            "Driver" => text(member, |d| matches!(d, "" | "local")),
            "Labels" => labels(member)?,
            _ => None,
        })
    })?;
    if !checked.contains_key("Name") {
        return Err(refused("a volume without a name of this run's"));
    }
    Ok(Value::Object(checked))
}

fn network_create(body: &Value) -> Result<Value, String> {
    let checked = only(body, "a network", &mut |key, member| {
        Ok(match key {
            "Name" => text(member, own_name),
            "Driver" => text(member, |d| matches!(d, "" | "bridge")),
            "IPAM" if member.is_object() => {
                only(member, "a network's addresses", &mut |key, member| {
                    Ok(text(member, |d| matches!(d, "" | "default")).filter(|_| key == "Driver"))
                })?;
                Some(json!({"Driver": "default"}))
            }
            "Internal" | "Attachable" | "EnableIPv6" | "CheckDuplicate" => boolean(member),
            "Labels" => labels(member)?,
            _ => None,
        })
    })?;
    if !checked.contains_key("Name") {
        return Err(refused("a network without a name of this run's"));
    }
    Ok(Value::Object(checked))
}

fn network_change(body: &Value, made: &Made) -> Result<Value, String> {
    let checked = only(body, "a network change", &mut |key, member| {
        Ok(match key {
            "Container" => text(member, |c| made.containers.contains(c)),
            "EndpointConfig" => Some(endpoint(member)?),
            "Force" => boolean(member),
            _ => None,
        })
    })?;
    if !checked.contains_key("Container") {
        return Err(refused("a container this run did not make"));
    }
    Ok(Value::Object(checked))
}

/// A setting that is written again as it came, when `$ok` holds
macro_rules! setting {
    ($name:ident, |$value:ident| $ok:expr) => {
        fn $name($value: &str) -> Option<String> {
            ($ok).then(|| $value.to_string())
        }
    };
}

setting!(flag, |v| matches!(
    v,
    "0" | "1" | "true" | "false" | "True" | "False"
));
setting!(count, |v| v.parse::<i64>().is_ok());
setting!(tail, |v| v == "all" || v.parse::<i64>().is_ok());
setting!(time, |v| made_of(v, ".:+-", 40));
setting!(word, |v| made_of(v, "+-", 32));
setting!(keys, |v| detach(v));
setting!(platform, |v| made_of(v, "/._-", 64));
setting!(own, |v| own_name(v));
setting!(reference, |v| image(v));
setting!(place, |v| container_path(v));
setting!(tag, |v| v.strip_prefix("sha256:").is_some_and(|h| h.len()
    == 64
    && h.bytes().all(|b| b.is_ascii_hexdigit()))
    || (made_of(v, "_.-", 128) && !v.starts_with(['.', '-'])));

/// `{"name": ["x"]}` or `{"name": {"x": true}}`, written again
fn filters(value: &str) -> Option<String> {
    let read: Value = serde_json::from_str(value).ok()?;
    let fine = read.as_object()?.values().all(|one| match one {
        Value::Array(items) => items.iter().all(Value::is_string),
        Value::Object(map) => map.values().all(Value::is_boolean),
        _ => false,
    });
    fine.then(|| read.to_string())
}

/// Only the settings listed, each checked and written once; another must be nothing and is left out
fn query(request: &mut Request, keep: &[(&str, Check)]) -> Result<(), String> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (key, value) in std::mem::take(&mut request.query) {
        let written = keep
            .iter()
            .find(|(name, _)| *name == key)
            .and_then(|(_, check)| check(&value));
        match written {
            Some(written) if !out.iter().any(|(k, _)| *k == key) => out.push((key, written)),
            None if matches!(value.as_str(), "" | "0" | "false" | "null" | "{}" | "[]") => {}
            _ => {
                return Err(refused(&format!(
                    "the setting {}",
                    amethystora_dev_names::text::clean(&key)
                )));
            }
        }
    }
    request.query = out;
    Ok(())
}

/// The image a pull asks for. The engine puts the two settings together, and `dir` with `Documents` would read a folder.
fn pulled(request: &Request) -> Result<(), String> {
    let asked = |name: &str| {
        request
            .query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let bad = || refused("an image that does not come from a registry");
    let from = asked("fromImage").ok_or_else(bad)?;
    let whole = match asked("tag").filter(|t| !t.is_empty()) {
        None => from.to_string(),
        Some(digest) if digest.contains(':') => format!("{from}@{digest}"),
        Some(tag) => format!("{from}:{tag}"),
    };
    image(&whole).then_some(()).ok_or_else(bad)
}

fn account(value: &Value) -> Result<Value, String> {
    Ok(Value::Object(only(
        value,
        "a registry's credentials",
        &mut |key, member| {
            Ok(text(member, |_| true).filter(|_| {
                matches!(
                    key,
                    "username"
                        | "password"
                        | "auth"
                        | "email"
                        | "serveraddress"
                        | "identitytoken"
                        | "registrytoken"
                )
            }))
        },
    )?))
}

/// A registry's credentials, read from the headers and written again field by field
fn credentials(headers: Vec<(String, String)>) -> Result<Vec<(String, String)>, String> {
    let bad = || refused("credentials it cannot read");
    let mut out = Vec::new();
    for (name, value) in headers {
        let value = value.trim_end_matches('=');
        let bytes = URL_SAFE_NO_PAD
            .decode(value)
            .or_else(|_| STANDARD_NO_PAD.decode(value))
            .map_err(|_| bad())?;
        let read: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
        if read.is_null() {
            continue;
        }
        let written = if name == "X-Registry-Config" {
            let registries = read.as_object().ok_or_else(bad)?;
            Value::Object(
                registries
                    .iter()
                    .map(|(registry, one)| Ok((registry.clone(), account(one)?)))
                    .collect::<Result<_, String>>()?,
            )
        } else {
            account(&read)?
        };
        out.push((name, URL_SAFE.encode(written.to_string())));
    }
    Ok(out)
}

/// Whether a request needs its whole body before it can be judged
pub fn reads_body(request: &Request) -> bool {
    let path = request.path.as_str();
    request.method == "POST"
        && (matches!(
            path,
            "/containers/create" | "/volumes/create" | "/networks/create"
        ) || path.ends_with("/exec")
            || path.ends_with("/connect")
            || path.ends_with("/disconnect")
            || (path.starts_with("/exec/") && path.ends_with("/start")))
}

/// What is done with a request, or why it is refused. `body` is the whole body where `reads_body` says so.
pub fn judge(request: &mut Request, body: &[u8], made: &Made) -> Result<Plan, String> {
    let method = request.method.clone();
    let path = request.path.clone();
    let parts: Vec<&str> = path[1..].split('/').collect();
    let json = || -> Result<Value, String> {
        serde_json::from_slice(body).map_err(|_| refused("a body that is not JSON"))
    };
    let bytes = |value: Value| value.to_string().into_bytes();
    let has_body = request.chunked || request.length.is_some_and(|n| n > 0);
    // Only a copy into a container carries a body that is streamed through
    let streamed =
        method == "PUT" && parts.len() == 3 && parts[0] == "containers" && parts[2] == "archive";
    if has_body
        && !streamed
        && !reads_body(request)
        && !(method == "POST" && path == "/images/create")
    {
        let empty = body.is_empty() || matches!(body, b"{}" | b"{}\n" | b"null" | b"null\n");
        if !(method == "POST" && parts.first() == Some(&"containers") && empty) {
            return Err(refused("a body where none belongs"));
        }
    }
    let ours = |id: &str| {
        if made.containers.contains(id) {
            Ok(())
        } else {
            Err(refused("a container this run did not make"))
        }
    };
    let network = |id: &str| {
        if made.networks.contains(id) || own_name(id) || id == "bridge" {
            Ok(())
        } else {
            Err(refused("a network this run did not make"))
        }
    };
    // Sent on only where a registry is asked for something, and then written again
    let registry = std::mem::take(&mut request.registry);
    // What is done, and the settings of the target it takes
    let (plan, settings): (Plan, &[(&str, Check)]) = match (method.as_str(), parts.as_slice()) {
        ("GET" | "HEAD", ["_ping"]) | ("GET", ["version" | "info"]) => (Plan::Pass, &[]),
        ("GET", ["images", "json"]) => (
            Plan::Pass,
            &[("all", flag), ("filters", filters), ("digests", flag)],
        ),
        ("GET", ["images", name @ .., "json"]) if !name.is_empty() && image(&name.join("/")) => {
            (Plan::Pass, &[])
        }
        ("POST", ["images", "create"]) => (
            Plan::Body(Vec::new()),
            &[
                ("fromImage", reference),
                ("tag", tag),
                ("platform", platform),
            ],
        ),
        ("DELETE", ["images", name @ ..])
            if !name.is_empty() && prefixed(&name.join("/")) && image(&name.join("/")) =>
        {
            (Plan::Pass, &[("force", flag), ("noprune", flag)])
        }
        ("GET", ["containers", "json"]) => (
            Plan::List(Kind::Container),
            &[
                ("all", flag),
                ("filters", filters),
                ("limit", count),
                ("size", flag),
            ],
        ),
        ("POST", ["containers", "create"]) => (
            Plan::Create(bytes(container_create(&json()?, made)?), Kind::Container),
            &[("name", own), ("platform", platform)],
        ),
        ("GET", ["containers", id, "json"]) => {
            ours(id)?;
            (Plan::Pass, &[("size", flag)])
        }
        ("GET", ["containers", id, "logs"]) => {
            ours(id)?;
            (
                Plan::Pass,
                &[
                    ("follow", flag),
                    ("stdout", flag),
                    ("stderr", flag),
                    ("timestamps", flag),
                    ("details", flag),
                    ("since", time),
                    ("until", time),
                    ("tail", tail),
                ],
            )
        }
        // No `ps` words of the client's: the engine can run them as they are
        ("GET", ["containers", id, "top"]) => {
            ours(id)?;
            (Plan::Pass, &[])
        }
        ("GET" | "HEAD", ["containers", id, "archive"]) => {
            ours(id)?;
            (Plan::Pass, &[("path", place)])
        }
        // The files themselves are data put into the container, and go as they are
        ("PUT", ["containers", id, "archive"]) => {
            ours(id)?;
            (
                Plan::Pass,
                &[
                    ("path", place),
                    ("noOverwriteDirNonDir", flag),
                    ("copyUIDGID", flag),
                ],
            )
        }
        (
            "POST",
            [
                "containers",
                id,
                "start" | "stop" | "kill" | "wait" | "restart" | "resize",
            ],
        ) => {
            ours(id)?;
            (
                Plan::Body(Vec::new()),
                &[
                    ("t", count),
                    ("signal", word),
                    ("condition", word),
                    ("h", count),
                    ("w", count),
                    ("detachKeys", keys),
                ],
            )
        }
        ("POST", ["containers", id, "attach"]) => {
            ours(id)?;
            (
                Plan::Stream(Vec::new()),
                &[
                    ("stream", flag),
                    ("stdin", flag),
                    ("stdout", flag),
                    ("stderr", flag),
                    ("logs", flag),
                    ("detachKeys", keys),
                ],
            )
        }
        ("POST", ["containers", id, "exec"]) => {
            ours(id)?;
            (Plan::Create(bytes(exec_create(&json()?)?), Kind::Exec), &[])
        }
        ("DELETE", ["containers", id]) => {
            ours(id)?;
            (Plan::Pass, &[("v", flag), ("force", flag)])
        }
        ("GET", ["exec", id, "json"]) if made.execs.contains(*id) => (Plan::Pass, &[]),
        ("POST", ["exec", id, "resize"]) if made.execs.contains(*id) => {
            (Plan::Pass, &[("h", count), ("w", count)])
        }
        ("POST", ["exec", id, "start"]) if made.execs.contains(*id) => {
            let asked = json()?;
            let kept = only(&asked, "a command in a container", &mut |key, member| {
                Ok(match key {
                    "Detach" | "Tty" => boolean(member),
                    "ConsoleSize" => size(member),
                    _ => None,
                })
            })?;
            let detached = kept.get("Detach") == Some(&Value::Bool(true));
            let kept = bytes(Value::Object(kept));
            let plan = if detached {
                Plan::Body(kept)
            } else {
                Plan::Stream(kept)
            };
            (plan, &[])
        }
        ("GET", ["volumes"]) => (Plan::List(Kind::Volume), &[("filters", filters)]),
        ("POST", ["volumes", "create"]) => (Plan::Body(bytes(volume_create(&json()?)?)), &[]),
        ("GET" | "DELETE", ["volumes", name]) if own_name(name) => (Plan::Pass, &[("force", flag)]),
        ("GET", ["networks"]) => (Plan::List(Kind::Network), &[("filters", filters)]),
        ("POST", ["networks", "create"]) => (
            Plan::Create(bytes(network_create(&json()?)?), Kind::Network),
            &[],
        ),
        ("GET", ["networks", id]) => {
            network(id)?;
            (Plan::Pass, &[])
        }
        ("DELETE", ["networks", id]) if *id != "bridge" => {
            network(id)?;
            (Plan::Pass, &[])
        }
        ("POST", ["networks", id, "connect" | "disconnect"]) => {
            network(id)?;
            (Plan::Body(bytes(network_change(&json()?, made)?)), &[])
        }
        ("POST", ["build"]) => {
            return Err(refused(
                "building an image, which could reach this computer's network. Use an action or a job with a ready image",
            ));
        }
        _ => return Err(refused(&format!("{method} {path}"))),
    };
    query(request, settings)?;
    if path == "/images/create" {
        pulled(request)?;
        request.registry = credentials(registry)?;
    }
    request.upgrade &= matches!(plan, Plan::Stream(_));
    Ok(plan)
}

/// The head sent to the engine, written from what was checked
fn sent_head(request: &Request, body: Option<usize>) -> Vec<u8> {
    let mut target = format!("{}{}", request.version, request.path);
    if !request.query.is_empty() {
        let pairs: Vec<String> = request
            .query
            .iter()
            .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
            .collect();
        target = format!("{target}?{}", pairs.join("&"));
    }
    let mut head = format!(
        "{} {target} HTTP/1.1\r\nHost: localhost\r\n",
        request.method
    );
    for (name, value) in &request.registry {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    // The kind of what follows is said from what it is, not from what the client called it
    match body {
        Some(0) => {}
        Some(_) => head.push_str("Content-Type: application/json\r\n"),
        None if request.chunked || request.length.is_some_and(|n| n > 0) => {
            head.push_str("Content-Type: application/x-tar\r\n");
        }
        None => {}
    }
    match body {
        Some(length) => head.push_str(&format!("Content-Length: {length}\r\n")),
        None if request.chunked => head.push_str("Transfer-Encoding: chunked\r\n"),
        None => head.push_str(&format!(
            "Content-Length: {}\r\n",
            request.length.unwrap_or(0)
        )),
    }
    head.push_str(if request.upgrade {
        "Connection: Upgrade\r\nUpgrade: tcp\r\n\r\n"
    } else {
        "Connection: close\r\n\r\n"
    });
    head.into_bytes()
}

/// Reads up to the empty line: the head, and what already came after it
fn read_head(stream: &mut UnixStream) -> Option<(Vec<u8>, usize)> {
    let mut got = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    loop {
        let count = stream.read(&mut chunk).ok().filter(|&n| n > 0)?;
        let from = got.len().saturating_sub(3);
        got.extend_from_slice(&chunk[..count]);
        if let Some(at) = got[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let length = from + at + 4;
            return (length <= MOST_HEAD).then_some((got, length));
        }
        if got.len() >= MOST_HEAD {
            return None;
        }
    }
}

fn line(from: &mut impl Read) -> io::Result<String> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    while !out.ends_with(b"\r\n") {
        from.read_exact(&mut byte)?;
        out.push(byte[0]);
        if out.len() > 128 {
            return Err(io::Error::other("chunk line too long"));
        }
    }
    out.truncate(out.len() - 2);
    String::from_utf8(out).map_err(io::Error::other)
}

/// The body of a chunked message, passed to `to` in pieces
pub fn chunks(from: &mut impl Read, to: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let size = line(from)?;
        let size = size.split(';').next().unwrap_or("").trim();
        if size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::other("bad chunk"));
        }
        let mut left = u64::from_str_radix(size, 16).map_err(io::Error::other)?;
        if left == 0 {
            // Trailers are not passed on
            while !line(from)?.is_empty() {}
            return Ok(());
        }
        while left > 0 {
            let take = buffer
                .len()
                .min(usize::try_from(left).unwrap_or(usize::MAX));
            from.read_exact(&mut buffer[..take])?;
            to(&buffer[..take])?;
            left -= take as u64;
        }
        if !line(from)?.is_empty() {
            return Err(io::Error::other("bad chunk end"));
        }
    }
}

/// The whole body of a request, at most MOST_JSON
fn whole(request: &Request, from: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    if request.chunked {
        chunks(from, &mut |piece| {
            if body.len() + piece.len() > MOST_JSON {
                return Err(io::Error::other("too large"));
            }
            body.extend_from_slice(piece);
            Ok(())
        })?;
    } else if let Some(length) = request.length {
        if length > MOST_JSON as u64 {
            return Err(io::Error::other("too large"));
        }
        body.resize(length as usize, 0);
        from.read_exact(&mut body)?;
    }
    Ok(body)
}

fn answer(client: &mut UnixStream, status: &str, message: &str) {
    let body = json!({ "message": message }).to_string();
    let _ = client.write_all(
        format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
            .as_bytes(),
    );
    let _ = client.shutdown(Shutdown::Write);
}

/// The engine's answer head with the connection said closed (unless it becomes a stream), its status, and what came after it
fn answer_head(up: &mut UnixStream) -> io::Result<(Vec<u8>, u16, Vec<u8>, bool)> {
    let (bytes, length) = read_head(up).ok_or_else(|| io::Error::other("no answer"))?;
    let text = std::str::from_utf8(&bytes[..length - 4]).map_err(io::Error::other)?;
    let status: u16 = text
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::other("no status"))?;
    let chunked = text.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let mut head = String::new();
    for line in text.split("\r\n") {
        let lower = line.to_ascii_lowercase();
        if status != 101 && (lower.starts_with("connection:") || lower.starts_with("keep-alive:")) {
            continue;
        }
        head.push_str(line);
        head.push_str("\r\n");
    }
    if status != 101 {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    Ok((head.into_bytes(), status, bytes[length..].to_vec(), chunked))
}

/// Copies the answer until the engine closes, and gives up when the client has gone
fn copy_down(up: &mut UnixStream, client: &mut UnixStream) -> io::Result<()> {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let mut polled = [
            libc::pollfd {
                fd: up.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: client.as_raw_fd(),
                events: libc::POLLRDHUP,
                revents: 0,
            },
        ];
        // SAFETY: the array is two long, as said
        if unsafe { libc::poll(polled.as_mut_ptr(), 2, -1) } < 0 {
            continue;
        }
        if polled[0].revents != 0 {
            let got = up.read(&mut buffer)?;
            if got == 0 {
                return Ok(());
            }
            client.write_all(&buffer[..got])?;
        } else if polled[1].revents != 0 {
            return Ok(());
        }
    }
}

/// The whole answer's body, at most MOST_JSON
fn rest(up: &mut UnixStream, first: Vec<u8>, chunked: bool) -> io::Result<Vec<u8>> {
    let mut all = first;
    up.take((MOST_JSON + 1).saturating_sub(all.len()) as u64)
        .read_to_end(&mut all)?;
    if all.len() > MOST_JSON {
        return Err(io::Error::other("too large"));
    }
    if !chunked {
        return Ok(all);
    }
    let mut body = Vec::new();
    chunks(&mut all.as_slice(), &mut |piece| {
        body.extend_from_slice(piece);
        Ok(())
    })?;
    Ok(body)
}

/// Of a list, only what this run made or may have left behind from an earlier one; those are remembered so that they can be removed
pub fn kept(kind: Kind, body: &[u8], made: &mut Made, key: &str) -> Result<Vec<u8>, String> {
    let suffix = format!(".{key}");
    // The name as this run knows it, when it is one of this repository's
    let known = |name: &str| {
        name.trim_start_matches('/')
            .strip_suffix(&suffix)
            .filter(|name| own_name(name))
            .map(str::to_string)
    };
    let mut listed: Value = serde_json::from_slice(body).map_err(|_| "not JSON".to_string())?;
    let items = if kind == Kind::Volume {
        &mut listed["Volumes"]
    } else {
        &mut listed
    };
    if let Some(items) = items.as_array_mut() {
        items.retain(|item| match kind {
            Kind::Container => {
                let ours = item["Id"]
                    .as_str()
                    .is_some_and(|id| made.containers.contains(id))
                    || item["Names"]
                        .as_array()
                        .is_some_and(|n| n.iter().any(|n| n.as_str().and_then(known).is_some()));
                if ours {
                    made.containers
                        .extend(item["Id"].as_str().map(str::to_string));
                    made.containers.extend(
                        item["Names"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|n| n.as_str().and_then(known)),
                    );
                }
                ours
            }
            _ => {
                let ours = item["Name"].as_str().and_then(known).is_some();
                if ours && kind == Kind::Network {
                    made.networks
                        .extend(item["Id"].as_str().map(str::to_string));
                }
                ours
            }
        });
    }
    Ok(without_key(listed.to_string().as_bytes(), key))
}

pub struct Filter {
    engine: PathBuf,
    /// The repository's, behind the names of its volumes, containers and networks
    key: String,
    pub made: Mutex<Made>,
    open: AtomicUsize,
}

impl Filter {
    pub fn new(engine: PathBuf, key: String) -> Arc<Filter> {
        Arc::new(Filter {
            engine,
            key,
            made: Mutex::default(),
            open: AtomicUsize::new(0),
        })
    }

    fn made(&self) -> std::sync::MutexGuard<'_, Made> {
        self.made
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Removes what is left of the containers this run made: what a job was given, a secret among it, is in the engine's files
    /// for as long as its container is there. False when one may still be there.
    pub fn sweep(&self) -> bool {
        let left: Vec<String> = self.made().created.iter().cloned().collect();
        let mut gone = true;
        for id in left {
            gone &= self.remove(&id).unwrap_or(false);
        }
        gone
    }

    fn remove(&self, id: &str) -> io::Result<bool> {
        let mut up = UnixStream::connect(&self.engine)?;
        up.set_read_timeout(Some(SENDING))?;
        write!(
            up,
            "DELETE /containers/{id}?force=1&v=1 HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n"
        )?;
        let (_, status, _, _) = answer_head(&mut up)?;
        // 404: the program removed it itself
        Ok(matches!(status, 200 | 204 | 404))
    }

    /// Serves one connection: one request, one answer
    pub fn serve(&self, mut client: UnixStream) {
        let _ = client.set_read_timeout(Some(SENDING));
        let Some((bytes, length)) = read_head(&mut client) else {
            return;
        };
        let Some(mut request) = head(&bytes[..length]) else {
            return answer(
                &mut client,
                "400 Bad Request",
                "ame dev ci refuses a request it cannot read strictly",
            );
        };
        if request.expects && client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() {
            return;
        }
        let mut input = io::Cursor::new(bytes[length..].to_vec()).chain(match client.try_clone() {
            Ok(stream) => stream,
            Err(_) => return,
        });
        let body = if reads_body(&request) {
            match whole(&request, &mut input) {
                Ok(body) => body,
                Err(_) => {
                    return answer(
                        &mut client,
                        "413 Payload Too Large",
                        "ame dev ci refuses a request this large",
                    );
                }
            }
        } else {
            Vec::new()
        };
        let plan = judge(&mut request, &body, &self.made());
        let mut plan = match plan {
            Ok(plan) => plan,
            Err(why) => {
                eprintln!("{why}");
                return answer(&mut client, "403 Forbidden", &why);
            }
        };
        // What is made is remembered by the name the client gave it
        let named: Vec<String> = request
            .query
            .iter()
            .filter(|(k, _)| k == "name")
            .map(|(_, v)| v.clone())
            .collect();
        scope(&mut request, &mut plan, &self.key);
        if self
            .send(&request, plan, named, &mut input, &mut client)
            .is_err()
        {
            let _ = client.shutdown(Shutdown::Both);
        }
    }

    fn send(
        &self,
        request: &Request,
        plan: Plan,
        named: Vec<String>,
        input: &mut io::Chain<io::Cursor<Vec<u8>>, UnixStream>,
        client: &mut UnixStream,
    ) -> io::Result<()> {
        let mut up = UnixStream::connect(&self.engine)?;
        match &plan {
            Plan::Body(body) | Plan::Create(body, _) | Plan::Stream(body) => {
                up.write_all(&sent_head(request, Some(body.len())))?;
                up.write_all(body)?;
            }
            Plan::Pass | Plan::List(_) => {
                up.write_all(&sent_head(request, None))?;
                if request.chunked {
                    chunks(input, &mut |piece| {
                        up.write_all(format!("{:x}\r\n", piece.len()).as_bytes())?;
                        up.write_all(piece)?;
                        up.write_all(b"\r\n")
                    })?;
                    up.write_all(b"0\r\n\r\n")?;
                } else if let Some(length) = request.length {
                    io::copy(&mut input.take(length), &mut up)?;
                }
            }
        }
        let (head, status, after, chunked) = answer_head(&mut up)?;
        match plan {
            Plan::Create(_, kind) => {
                let body = rest(&mut up, after, chunked)?;
                if status == 201 {
                    let got: Value = serde_json::from_slice(&body).map_err(io::Error::other)?;
                    if let Some(id) = got["Id"].as_str() {
                        let mut made = self.made();
                        match kind {
                            Kind::Container => {
                                made.created.insert(id.to_string());
                                made.containers.insert(id.to_string());
                                made.containers.extend(named);
                            }
                            Kind::Exec => {
                                made.execs.insert(id.to_string());
                            }
                            Kind::Network => {
                                made.networks.insert(id.to_string());
                            }
                            Kind::Volume => {}
                        }
                    }
                }
                reply(client, &head, &body)
            }
            Plan::List(kind) => {
                let body = rest(&mut up, after, chunked)?;
                let body = if status == 200 {
                    kept(kind, &body, &mut self.made(), &self.key).map_err(io::Error::other)?
                } else {
                    body
                };
                reply(client, &head, &body)
            }
            Plan::Pass | Plan::Body(_) if names_back(request) => {
                let body = rest(&mut up, after, chunked)?;
                reply(client, &head, &without_key(&body, &self.key))
            }
            Plan::Stream(_) if status == 101 || status == 200 => {
                client.write_all(&head)?;
                // What the engine already sent goes to the client, and what the client already sent to the engine
                client.write_all(&after)?;
                let cursor = input.get_ref().0;
                let early = cursor
                    .get_ref()
                    .get(cursor.position() as usize..)
                    .unwrap_or_default()
                    .to_vec();
                client.set_read_timeout(None)?;
                client.set_nonblocking(true)?;
                up.set_nonblocking(true)?;
                relay::relay_lingering(client, &mut up, &early, ATTACHED, ATTACHED)
            }
            _ => {
                client.write_all(&head)?;
                client.write_all(&after)?;
                copy_down(&mut up, client)?;
                client.shutdown(Shutdown::Write)
            }
        }
    }

    /// Accepts until the process ends
    pub fn listen(self: Arc<Filter>, listener: UnixListener) {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            if self.open.load(Ordering::Relaxed) >= MOST_CONNECTIONS {
                continue;
            }
            self.open.fetch_add(1, Ordering::Relaxed);
            let filter = self.clone();
            let spawned = std::thread::Builder::new()
                .stack_size(512 * 1024)
                .spawn(move || {
                    filter.serve(stream);
                    filter.open.fetch_sub(1, Ordering::Relaxed);
                });
            if spawned.is_err() {
                self.open.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

/// An answer whose body was read whole, sent with its length (the engine's own framing headers taken out)
fn reply(client: &mut UnixStream, head: &[u8], body: &[u8]) -> io::Result<()> {
    let text = String::from_utf8_lossy(head);
    let mut out = String::new();
    for line in text.split("\r\n").filter(|l| !l.is_empty()) {
        let lower = line.to_ascii_lowercase();
        if !(lower.starts_with("content-length:") || lower.starts_with("transfer-encoding:")) {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    client.write_all(out.as_bytes())?;
    client.write_all(body)?;
    client.shutdown(Shutdown::Write)
}

#[cfg(test)]
mod tests;
