//! What `amethystora-plugin-root` does, one verb at a time (plans/done/PLAN-plugins.md, Integrity). It is started by pkexec,
//! one polkit action per verb (org.amethystora.plugins.policy), and trusts nothing it is given: the account is pkexec's
//! `PKEXEC_UID`, never an argument; every argument is held to a short set of characters and parsed here, not by a shell;
//! what is granted is checked against the manifest in the frozen files, and never against what the caller says it holds.
//!
//!   prepare                      a tar on standard input, frozen in quarantine/<ticket>; prints the ticket and the digest
//!   inspect TICKET               what was frozen, for a person to read
//!   commit ID DIGEST PERM...     the frozen files into the store, and exactly these permissions granted
//!   commit-updates ID=DIGEST...  updates of plugins already installed, in one approval: each keeps what it was granted (less what the
//!                                new version no longer asks for), and one that asks for anything more refuses the whole batch
//!   commit-dev ID=DIGEST         `ame plugin dev`: the same for one plugin, through an action whose approval polkit keeps five minutes
//!   commit-shipped ID            the image's own plugin, granted what its manifest names
//!   grant ID DIGEST PERM...      more permissions for the files already installed
//!   revoke ID [PERM...]          takes permissions away (all, with none named)
//!   block ID [HOST] / unblock    blocks a host, or all of a plugin's network, and lifts it
//!   remove ID                    the plugin goes
//!   rollback ID                  back to the previous files, with no more permissions than it had

use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::manifest::{Manifest, shipped_refuses, valid_host, valid_id, valid_perm_arg};
use crate::store::{Grant, Store, now};
use crate::tree::{self, MAX_BYTES, MAX_ENTRIES};

/// How long an archive may take to arrive on standard input
pub const ARRIVAL: Duration = Duration::from_secs(60);
const TICKET_LIFE: u64 = 3600;
/// Longer than the five minutes polkit keeps an approval
const DEV_HOLD: u64 = 360;
const MAX_TICKETS: usize = 4;
const QUOTA: u64 = 3 * MAX_BYTES;

pub struct Ctx {
    pub store: Store,
    /// pkexec's PKEXEC_UID: the account that asked
    pub uid: Option<u32>,
    /// The polkit rule `ame security plugin-approval off` writes is in place: what gives more went through with no one asked,
    /// which the history and a notice say
    pub approval_off: bool,
}

/// The rule plugin-approval off writes (amethystora-hardening): yes for what gives a plugin more, for wheel at the machine
pub const APPROVAL_OFF_RULE: &str = "/etc/polkit-1/rules.d/49-amethystora-plugin-approval.rules";

fn id_arg(arg: Option<&String>, system: bool) -> Result<&str, String> {
    let id = arg.map(String::as_str).ok_or("an id is missing")?;
    valid_id(id, system).map_err(|_| format!("{id:?} is not a plugin id"))?;
    Ok(id)
}

fn digest_arg(arg: Option<&String>) -> Result<&str, String> {
    let digest = arg.map(String::as_str).ok_or("a digest is missing")?;
    if tree::valid_digest(digest) { Ok(digest) } else { Err("a digest is 64 lower-case hex digits".into()) }
}

fn perm_args(args: &[String]) -> Result<Vec<String>, String> {
    let mut perms = Vec::new();
    for arg in args {
        if !valid_perm_arg(arg) {
            return Err(format!("{arg:?} has a character a permission never has"));
        }
        perms.push(arg.clone());
    }
    perms.sort();
    perms.dedup();
    Ok(perms)
}

fn ticket_arg(arg: Option<&String>) -> Result<&str, String> {
    let ticket = arg.map(String::as_str).ok_or("a ticket is missing")?;
    if ticket.len() == 32 && ticket.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { Ok(ticket) } else { Err("that is not a ticket".into()) }
}

fn read_manifest(entries: &[tree::Entry], system: bool) -> Result<Manifest, String> {
    let entry = entries.iter().find(|e| e.path == "manifest.json" && !e.dir).ok_or("the plugin has no manifest.json")?;
    Manifest::parse_with(std::str::from_utf8(&entry.data).map_err(|_| "manifest.json is not text")?, system)
}

/// The archive on standard input, no more of it than one plugin may be
fn read_archive(input: impl Read) -> Result<Vec<tree::Entry>, String> {
    // The archive's own headers and padding come on top of its content
    tree::read_tar(input.take(MAX_BYTES + (MAX_ENTRIES as u64 + 4) * 1024))
}

/// Standard input, for as long as an archive may take to arrive: what a caller leaves waiting ends by itself
pub struct Arriving<R> {
    input: R,
    until: Instant,
}

impl<R: Read + AsFd> Arriving<R> {
    pub fn new(input: R, within: Duration) -> Self {
        Arriving { input, until: Instant::now() + within }
    }
}

impl<R: Read + AsFd> Read for Arriving<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let left = self.until.saturating_duration_since(Instant::now()).as_millis();
            let mut fd = libc::pollfd { fd: self.input.as_fd().as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one pollfd, live for the call, of a descriptor this holds
            match unsafe { libc::poll(&mut fd, 1, left.min(i32::MAX as u128) as i32) } {
                0 => return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the plugin did not arrive in time")),
                n if n > 0 => return self.input.read(buffer),
                _ => {
                    let error = std::io::Error::last_os_error();
                    if error.kind() != std::io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
            }
        }
    }
}

struct Ticket {
    dir: PathBuf,
    id: String,
    digest: String,
}

impl Ctx {
    fn uid(&self) -> Result<u32, String> {
        self.uid.filter(|u| *u != 0).ok_or_else(|| "it is started only through pkexec, by an account".to_string())
    }

    /// Tickets of this account that are still within their hour; older ones, of anyone, are cleared first
    fn tickets(&self, uid: u32) -> Vec<(Ticket, u64)> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(self.store.quarantine()).into_iter().flatten().flatten() {
            let dir = entry.path();
            if entry.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            let meta: Option<serde_json::Value> = std::fs::read_to_string(dir.join("meta.json")).ok().and_then(|t| serde_json::from_str(&t).ok());
            let Some(meta) = meta else {
                let _ = std::fs::remove_dir_all(&dir);
                continue;
            };
            if now().saturating_sub(meta["created"].as_u64().unwrap_or(0)) > TICKET_LIFE {
                let _ = std::fs::remove_dir_all(&dir);
                continue;
            }
            if meta["uid"].as_u64() == Some(uid as u64) {
                let (id, digest) = (meta["id"].as_str().unwrap_or("").to_string(), meta["digest"].as_str().unwrap_or("").to_string());
                out.push((Ticket { dir, id, digest }, meta["bytes"].as_u64().unwrap_or(0)));
            }
        }
        out
    }

    pub fn run(&self, args: &[String], stdin: impl Read, out: &mut impl Write) -> Result<(), String> {
        let uid = self.uid()?;
        let rest = args.get(1..).unwrap_or(&[]);
        // The archive first, whole: a caller that sends nothing waits alone, and keeps no verb of any account waiting for the locks
        let sent = if args.first().is_some_and(|verb| verb == "prepare") { Some(read_archive(stdin)?) } else { None };
        // And what is said only once the locks are let go: a caller may leave its own pipes full
        let (mut said, mut warned) = (Vec::new(), None);
        let done = self.locked(uid, args, rest, sent, &mut said, &mut warned);
        if let Some(why) = warned {
            eprintln!("amethystora-plugin-root: {why}");
        }
        done?;
        out.write_all(&said).map_err(|e| e.to_string())
    }

    /// One verb, with both locks held for as long as it runs: it writes to memory alone, never to the caller
    fn locked(&self, uid: u32, args: &[String], rest: &[String], sent: Option<Vec<tree::Entry>>, out: &mut Vec<u8>, warned: &mut Option<String>) -> Result<(), String> {
        // The quarantine first and the account second, always, so that two verbs cannot wait on each other
        let _quarantine = self.store.lock(&self.store.quarantine())?;
        let _account = self.store.lock(&self.store.account_dir(uid))?;
        let done = match args.first().map(String::as_str) {
            Some("prepare") => self.prepare(uid, sent.unwrap_or_default(), out),
            Some("inspect") => self.inspect(uid, ticket_arg(rest.first())?, out),
            Some("commit") => self.commit(uid, id_arg(rest.first(), false)?, digest_arg(rest.get(1))?, perm_args(rest.get(2..).unwrap_or(&[]))?),
            Some("commit-shipped") => self.commit_shipped(uid, id_arg(rest.first(), true)?),
            Some("commit-updates") => self.commit_updates(uid, rest),
            // The author's loop: one plugin, never more than it holds, so that the kept approval cannot widen anything
            Some("commit-dev") if rest.len() == 1 => self.dev_gate(uid, &rest[0]).and_then(|_| self.commit_updates(uid, rest)),
            Some("grant") => self.grant(uid, id_arg(rest.first(), false)?, digest_arg(rest.get(1))?, perm_args(rest.get(2..).unwrap_or(&[]))?),
            Some("revoke") => self.revoke(uid, id_arg(rest.first(), true)?, perm_args(rest.get(1..).unwrap_or(&[]))?),
            Some(verb @ ("block" | "unblock")) => {
                let host = match rest.get(1) {
                    Some(h) if valid_host(h) => Some(h.as_str()),
                    Some(_) => return Err("that is not a host name".into()),
                    None => None,
                };
                self.block(uid, id_arg(rest.first(), true)?, host, verb == "block")
            }
            Some("remove") => self.remove(uid, id_arg(rest.first(), true)?),
            Some("rollback") => self.rollback(uid, id_arg(rest.first(), true)?),
            _ => return Err("usage: amethystora-plugin-root prepare|inspect|commit|commit-updates|commit-shipped|grant|revoke|block|unblock|remove|rollback".into()),
        };
        // Every account's folder is its own to read and nobody else's, also after a verb that failed, and for folders made before this; what could
        // not be closed is said
        if let Err(why) = self.store.seal_all() {
            *warned = Some(why);
        }
        done?;
        writeln!(out, "ok").map_err(|e| e.to_string())
    }

    fn prepare(&self, uid: u32, entries: Vec<tree::Entry>, out: &mut impl Write) -> Result<(), String> {
        let held = self.tickets(uid);
        if held.len() >= MAX_TICKETS || held.iter().map(|(_, b)| b).sum::<u64>() >= QUOTA {
            return Err("this account has plugins waiting that nobody approved: they are cleared after an hour".into());
        }
        let manifest = read_manifest(&entries, false)?;
        let digest = tree::digest(&entries);
        let mut random = [0u8; 16];
        std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut random)).map_err(|e| e.to_string())?;
        let ticket = tree::hex(&random);
        let quarantine = self.store.quarantine();
        std::fs::create_dir_all(&quarantine).map_err(|e| e.to_string())?;
        let dir = quarantine.join(&ticket);
        let made = (|| -> Result<(), String> {
            std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
            set_mode(&dir, 0o700)?;
            std::fs::create_dir(dir.join("tree")).map_err(|e| e.to_string())?;
            tree::write_tree(&dir.join("tree"), &entries)?;
            let bytes: u64 = entries.iter().map(|e| e.data.len() as u64).sum();
            let meta = json!({"uid": uid, "id": manifest.id, "digest": digest, "created": now(), "bytes": bytes});
            std::fs::write(dir.join("meta.json"), meta.to_string()).map_err(|e| e.to_string())
        })();
        if let Err(e) = made {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        writeln!(out, "ticket\t{ticket}\ndigest\t{digest}\nid\t{}", manifest.id).map_err(|e| e.to_string())
    }

    fn ticket(&self, uid: u32, ticket: &str) -> Result<Ticket, String> {
        let dir = self.store.quarantine().join(ticket);
        self.tickets(uid).into_iter().map(|(t, _)| t).find(|t| t.dir == dir).ok_or_else(|| "there is no such plugin waiting for you (an hour passes, or it was approved)".into())
    }

    fn inspect(&self, uid: u32, ticket: &str, out: &mut impl Write) -> Result<(), String> {
        let t = self.ticket(uid, ticket)?;
        self.store.verify(&t.dir.join("tree"), &t.digest)?;
        let entries = tree::read_dir(&t.dir.join("tree"))?;
        let m = read_manifest(&entries, false)?;
        let mut text = format!("id\t{}\ndigest\t{}\nname\t{}\nversion\t{}\nlicense\t{}\n", m.id, t.digest, m.name, m.version, m.license);
        for need in &m.needs {
            text += &format!("perm\t{}\t{}\n", need.perm, need.why);
        }
        // A byte limit a host's entry names, so that an update that raises one is told from one that does not (`ame plugin update --all`)
        for (host, bytes) in &m.limits {
            text += &format!("limit\t{host}\t{bytes}\n");
        }
        for e in entries.iter().filter(|e| !e.dir) {
            text += &format!("file\t{}\t{}\n", e.data.len(), e.path);
        }
        out.write_all(text.as_bytes()).map_err(|e| e.to_string())
    }

    fn commit(&self, uid: u32, id: &str, digest: &str, perms: Vec<String>) -> Result<(), String> {
        self.commit_as(uid, id, digest, perms, self.approval_off)
    }

    /// The approval of `commit-dev` is kept by polkit for the session for five minutes, whatever plugin it names: so the plugin the author is
    /// making is written down (`dev.json`, root's), and while it was last committed less than DEV_HOLD ago no other plugin goes through this
    /// verb. What a program of the account could do with the kept approval is only to update that one plugin, which the author is editing
    fn dev_gate(&self, uid: u32, arg: &str) -> Result<(), String> {
        let id = arg.split_once('=').map(|(id, _)| id).ok_or("each update is ID=DIGEST")?;
        let file = self.store.account_dir(uid).join("dev.json");
        let held: serde_json::Value = std::fs::read_to_string(&file).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        if held["id"].as_str().is_some_and(|other| other != id) && now().saturating_sub(held["at"].as_u64().unwrap_or(0)) < DEV_HOLD {
            return Err(format!("another plugin ({}) was being made a moment ago: update {id} on its own with ame plugin update, or wait a few minutes", held["id"].as_str().unwrap_or("?")));
        }
        let temp = file.with_extension("json.new");
        std::fs::write(&temp, json!({"id": id, "at": now()}).to_string()).and_then(|_| std::fs::rename(&temp, &file)).map_err(|e| e.to_string())
    }

    /// Several updates, one approval (plans/done/PLAN-plugins.md, How a person approves): every one is checked before any is written, so that
    /// the batch is all or nothing as far as the checks go
    fn commit_updates(&self, uid: u32, args: &[String]) -> Result<(), String> {
        if args.is_empty() || args.len() > 32 {
            return Err("a batch is one to thirty-two ID=DIGEST".into());
        }
        let grants = self.store.grants(uid)?;
        let tickets: Vec<Ticket> = self.tickets(uid).into_iter().map(|(t, _)| t).collect();
        let mut plan = Vec::new();
        for arg in args {
            let (id, digest) = arg.split_once('=').ok_or("each update is ID=DIGEST")?;
            valid_id(id, false).map_err(|_| format!("{id:?} is not a plugin id"))?;
            if !tree::valid_digest(digest) {
                return Err("a digest is 64 lower-case hex digits".into());
            }
            let grant = grants.plugins.get(id).filter(|g| !g.shipped).ok_or_else(|| format!("{id} is not installed, so it is not an update"))?;
            let ticket = tickets.iter().find(|t| t.id == id && t.digest == digest).ok_or_else(|| format!("no update of {id} with that digest is waiting for you"))?;
            let manifest = read_manifest(&tree::read_dir(&ticket.dir.join("tree"))?, false)?;
            let asked = manifest.permissions();
            if let Some(more) = asked.iter().find(|p| !grant.perms.contains(*p)) {
                return Err(format!("{id} asks for {more}, which it was not given: update it on its own, so that you read what it asks"));
            }
            let keep: Vec<String> = grant.perms.iter().filter(|p| asked.contains(*p)).cloned().collect();
            // A higher byte limit is more asked for too: it is the one bound on what a granted host is sent, and a host whose entry lost its own
            // limit has the default one
            let new_limit = |h: &str| manifest.limits.iter().find(|(l, _)| l == h).map_or(crate::manifest::DEFAULT_LIMIT, |(_, n)| *n);
            let old_limit = |h: &str| grant.limits.get(h).copied().unwrap_or(crate::manifest::DEFAULT_LIMIT);
            if let Some(host) = keep.iter().filter_map(|p| p.strip_prefix("network=")).find(|h| new_limit(h) > old_limit(h)) {
                return Err(format!("{id} now sends more to {host} than it was allowed: update it on its own, so that you read what it asks"));
            }
            plan.push((id.to_string(), digest.to_string(), keep));
        }
        for (id, digest, keep) in plan {
            // Asked of an administrator every time: the rule plugin-approval off writes is for a commit alone
            self.commit_as(uid, &id, &digest, keep, false)?;
        }
        Ok(())
    }

    fn commit_as(&self, uid: u32, id: &str, digest: &str, perms: Vec<String>, unasked: bool) -> Result<(), String> {
        let ticket = self.tickets(uid).into_iter().map(|(t, _)| t).find(|t| t.id == id && t.digest == digest).ok_or("no plugin with that id and digest is waiting for you")?;
        let frozen = ticket.dir.join("tree");
        // The files are checked again, as they are now, against the digest the person was shown
        let entries = tree::read_dir(&frozen)?;
        if tree::digest(&entries) != digest {
            return Err("the frozen files do not match their digest".into());
        }
        let manifest = read_manifest(&entries, false)?;
        let allowed = manifest.permissions();
        if let Some(p) = perms.iter().find(|p| !allowed.contains(*p)) {
            return Err(format!("{p:?} is not something this plugin asks for"));
        }
        let dest = self.store.store_dir(digest);
        std::fs::create_dir_all(dest.parent().unwrap_or(&dest)).map_err(|e| e.to_string())?;
        // The store is by digest, and the frozen files were just held to it: a folder of that name that no longer is (changed by
        // root, or left half-written) is replaced with them, which repairs it for every account that has it
        if dest.exists() && self.store.verify(&dest, digest).is_err() {
            let aside = dest.with_extension("bad");
            let _ = std::fs::remove_dir_all(&aside);
            std::fs::rename(&dest, &aside).map_err(|e| e.to_string())?;
            let _ = std::fs::remove_dir_all(&aside);
        }
        if !dest.exists() {
            std::fs::rename(&frozen, &dest).map_err(|e| e.to_string())?;
        }
        let mut grants = self.store.grants(uid)?;
        let old = grants.plugins.remove(id).unwrap_or_default();
        let previous = if !old.digest.is_empty() && old.digest != digest && !old.shipped { Some(old.digest.clone()) } else { old.previous.clone() };
        let limits = manifest.limits.iter().filter(|(host, _)| perms.contains(&format!("network={host}"))).cloned().collect();
        // A block survives an update: only the person lifts it
        grants.plugins.insert(
            id.to_string(),
            Grant { digest: digest.into(), previous: previous.clone(), perms: perms.clone(), shipped: false, blocked: old.blocked, blocked_hosts: old.blocked_hosts, limits },
        );
        self.store.write_grants(uid, &grants)?;
        let line = json!({"action": "commit", "id": id, "digest": digest, "previous": previous, "perms": perms});
        if unasked { self.given(uid, line)? } else { self.store.append_history(uid, line)? }
        let _ = std::fs::remove_dir_all(&ticket.dir);
        self.gc();
        Ok(())
    }

    fn commit_shipped(&self, uid: u32, id: &str) -> Result<(), String> {
        let folder = self.store.shipped.join(id);
        let entries = tree::read_dir(&folder)?;
        let manifest = read_manifest(&entries, true)?;
        if manifest.id != id {
            return Err("the folder's name is not the plugin's id".into());
        }
        let perms: Vec<String> = manifest.permissions().into_iter().collect();
        if let Some(p) = perms.iter().find(|p| shipped_refuses(p)) {
            return Err(format!("{p:?}: a plugin of the image may not ask for that"));
        }
        let digest = tree::digest(&entries);
        let mut grants = self.store.grants(uid)?;
        let old = grants.plugins.remove(id).unwrap_or_default();
        // One added already keeps what it was given, less what its manifest no longer names: an image update gives it nothing more, and a revoke
        // of the person's stays. Added afresh (removed, then added) it has the manifest's whole set
        let perms: Vec<String> = if old.shipped { old.perms.iter().filter(|p| perms.contains(*p)).cloned().collect() } else { perms };
        grants.plugins.insert(id.into(), Grant { digest: digest.clone(), perms: perms.clone(), shipped: true, blocked: old.blocked, blocked_hosts: old.blocked_hosts, ..Grant::default() });
        self.store.write_grants(uid, &grants)?;
        self.store.append_history(uid, json!({"action": "commit-shipped", "id": id, "digest": digest, "perms": perms}))
    }

    fn grant(&self, uid: u32, id: &str, digest: &str, perms: Vec<String>) -> Result<(), String> {
        let mut grants = self.store.grants(uid)?;
        let grant = grants.plugins.get_mut(id).ok_or("that plugin is not installed")?;
        if grant.digest != digest || grant.shipped {
            return Err("those are not the files that are installed".into());
        }
        let folder = self.store.store_dir(digest);
        self.store.verify(&folder, digest)?;
        let manifest = read_manifest(&tree::read_dir(&folder)?, false)?;
        let allowed = manifest.permissions();
        if let Some(p) = perms.iter().find(|p| !allowed.contains(*p)) {
            return Err(format!("{p:?} is not something this plugin asks for"));
        }
        grant.perms.extend(perms.iter().cloned());
        grant.perms.sort();
        grant.perms.dedup();
        for (host, limit) in manifest.limits.iter().filter(|(h, _)| perms.contains(&format!("network={h}"))) {
            grant.limits.insert(host.clone(), *limit);
        }
        let all = grant.perms.clone();
        self.store.write_grants(uid, &grants)?;
        self.store.append_history(uid, json!({"action": "grant", "id": id, "digest": digest, "perms": perms, "now": all}))
    }

    fn revoke(&self, uid: u32, id: &str, perms: Vec<String>) -> Result<(), String> {
        let mut grants = self.store.grants(uid)?;
        let grant = grants.plugins.get_mut(id).ok_or("that plugin is not installed")?;
        if let Some(p) = perms.iter().find(|p| !grant.perms.contains(*p)) {
            return Err(format!("{p:?} is not granted"));
        }
        if perms.is_empty() { grant.perms.clear() } else { grant.perms.retain(|p| !perms.contains(p)) }
        self.store.write_grants(uid, &grants)?;
        self.store.append_history(uid, json!({"action": "revoke", "id": id, "perms": perms}))
    }

    fn block(&self, uid: u32, id: &str, host: Option<&str>, on: bool) -> Result<(), String> {
        let mut grants = self.store.grants(uid)?;
        let grant = grants.plugins.get_mut(id).ok_or("that plugin is not installed")?;
        match (host, on) {
            (None, on) => grant.blocked = on,
            (Some(h), true) if !grant.blocked_hosts.iter().any(|b| b == h) => grant.blocked_hosts.push(h.to_string()),
            (Some(h), false) => grant.blocked_hosts.retain(|b| b != h),
            _ => {}
        }
        self.store.write_grants(uid, &grants)?;
        self.store.append_history(uid, json!({"action": if on { "block" } else { "unblock" }, "id": id, "host": host}))
    }

    fn remove(&self, uid: u32, id: &str) -> Result<(), String> {
        let mut grants = self.store.grants(uid)?;
        let old = grants.plugins.remove(id).ok_or("that plugin is not installed")?;
        self.store.write_grants(uid, &grants)?;
        self.store.append_history(uid, json!({"action": "remove", "id": id, "digest": old.digest}))?;
        self.gc();
        Ok(())
    }

    fn rollback(&self, uid: u32, id: &str) -> Result<(), String> {
        let mut grants = self.store.grants(uid)?;
        let grant = grants.plugins.get_mut(id).ok_or("that plugin is not installed")?;
        let previous = grant.previous.clone().ok_or("there is no earlier version")?;
        let folder = self.store.store_dir(&previous);
        self.store.verify(&folder, &previous)?;
        let allowed = read_manifest(&tree::read_dir(&folder)?, false)?.permissions();
        // Going back never gives more than the person approved for the version that was running
        grant.perms.retain(|p| allowed.contains(p));
        let (from, now_perms) = (grant.digest.clone(), grant.perms.clone());
        grant.previous = Some(from.clone());
        grant.digest = previous.clone();
        self.store.write_grants(uid, &grants)?;
        self.store.append_history(uid, json!({"action": "rollback", "id": id, "digest": previous, "from": from, "perms": now_perms}))
    }

    /// The history line of a commit. With plugin-approval off its rule lets a commit through with nobody asked (grant, unblock and
    /// rollback still ask): the line says so, and the account is told, which only notices afterwards (plans/done/PLAN-plugins.md, How a
    /// person approves)
    fn given(&self, uid: u32, mut line: serde_json::Value) -> Result<(), String> {
        if !self.approval_off {
            return self.store.append_history(uid, line);
        }
        line["approval"] = "none".into();
        self.store.append_history(uid, line.clone())?;
        if let Some(name) = crate::audit::account_name(uid) {
            let id = line["id"].as_str().unwrap_or("");
            let what = line["perms"].as_array().map(|p| p.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
            let body = if what.is_empty() {
                format!("Plugin {id} was installed, with no approval asked: plugin-approval is off.")
            } else {
                format!("Plugin {id} was installed and given {what}, with no approval asked: plugin-approval is off.")
            };
            let _ = std::process::Command::new("/usr/libexec/amethystora-notify-users")
                .args(["--security", "--user", &name, "A plugin was given more", &body])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
        }
        Ok(())
    }

    /// Folders of the store that no account's grants name any more
    fn gc(&self) {
        let used = self.store.referenced();
        for entry in std::fs::read_dir(self.store.root.join("store")).into_iter().flatten().flatten() {
            if !used.contains(entry.file_name().to_string_lossy().as_ref()) {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
}

fn set_mode(path: &std::path::Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::Entry;

    fn manifest_with(needs: &str) -> String {
        format!(
            r#"{{"schema":1,"id":"dev.example.t","name":"T","version":"1.0.0","license":"MIT","command":["./run.sh"],"needs":{needs}}}"#
        )
    }

    fn archive(manifest: &str) -> Vec<u8> {
        tree::write_tar(&[
            Entry { path: "manifest.json".into(), dir: false, exec: false, data: manifest.as_bytes().to_vec() },
            Entry { path: "run.sh".into(), dir: false, exec: true, data: b"echo hi\n".to_vec() },
        ])
        .unwrap()
    }

    fn setup(name: &str) -> (Ctx, PathBuf) {
        let dir = std::env::temp_dir().join(format!("plugin-root-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        (Ctx { store: Store { root: dir.clone(), shipped: dir.join("shipped") }, uid: Some(1000), approval_off: false }, dir)
    }

    fn call(ctx: &Ctx, words: &str, stdin: &[u8]) -> Result<String, String> {
        let args: Vec<String> = words.split(' ').filter(|w| !w.is_empty()).map(str::to_string).collect();
        let mut out = Vec::new();
        ctx.run(&args, stdin, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    fn field(output: &str, name: &str) -> String {
        output.lines().find_map(|l| l.strip_prefix(&format!("{name}\t"))).unwrap().to_string()
    }

    #[test]
    fn a_batch_of_updates_keeps_its_grants_and_refuses_one_that_asks_for_more() {
        let (ctx, dir) = setup("batch");
        let needs = r#"{"notify":{"why":"Says"}}"#;
        let out = call(&ctx, "prepare", &archive(&manifest_with(needs))).unwrap();
        call(&ctx, &format!("commit dev.example.t {} notify", field(&out, "digest")), b"").unwrap();
        // The same permissions in a new version: one approval, and the grant is kept
        let v2 = call(&ctx, "prepare", &archive(&manifest_with(needs).replace("1.0.0", "1.1.0"))).unwrap();
        let digest2 = field(&v2, "digest");
        call(&ctx, &format!("commit-updates dev.example.t={digest2}"), b"").unwrap();
        let grant = &ctx.store.grants(1000).unwrap().plugins["dev.example.t"];
        assert_eq!((grant.digest.as_str(), grant.perms.clone()), (digest2.as_str(), vec!["notify".to_string()]));
        // A version that asks for more is never in a batch
        let more = r#"{"notify":{"why":"Says"},"open":{"why":"Opens"}}"#;
        let v3 = call(&ctx, "prepare", &archive(&manifest_with(more).replace("1.0.0", "1.2.0"))).unwrap();
        assert!(call(&ctx, &format!("commit-updates dev.example.t={}", field(&v3, "digest")), b"").is_err());
        assert_eq!(ctx.store.grants(1000).unwrap().plugins["dev.example.t"].digest, digest2);
        // `dev` is the same check for one plugin
        assert!(call(&ctx, &format!("commit-dev dev.example.t={}", field(&v3, "digest")), b"").is_err());
        assert!(call(&ctx, &format!("commit-dev dev.example.t={digest2} dev.example.t={digest2}"), b"").is_err(), "one at a time");
        // Nor what is not installed, nor a shape that is not ID=DIGEST
        assert!(call(&ctx, &format!("commit-updates dev.example.other={digest2}"), b"").is_err());
        assert!(call(&ctx, "commit-updates dev.example.t", b"").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_update_that_raises_a_byte_limit_asks_for_more() {
        let (ctx, dir) = setup("limit");
        let net = |limit: Option<u64>, version: &str| {
            let l = limit.map(|n| format!(r#","limit":{n}"#)).unwrap_or_default();
            manifest_with(&format!(r#"{{"network":[{{"host":"api.example.com","why":"Reads"{l}}}]}}"#)).replace("1.0.0", version)
        };
        let first = call(&ctx, "prepare", &archive(&net(Some(2 << 20), "1.0.0"))).unwrap();
        call(&ctx, &format!("commit dev.example.t {} network=api.example.com", field(&first, "digest")), b"").unwrap();
        let again = call(&ctx, "prepare", &archive(&net(Some(2 << 20), "1.0.1"))).unwrap();
        assert!(call(&ctx, &format!("inspect {}", field(&again, "ticket")), b"").unwrap().contains("limit\tapi.example.com\t2097152"));
        // The same limit, a lower one and none (the default is lower than 2 MiB) pass; a higher one never does in a batch
        for (limit, version, passes) in [(Some(2u64 << 20), "1.1.0", true), (Some(1 << 20), "1.2.0", true), (None, "1.3.0", true), (Some(8 << 20), "1.4.0", false)] {
            let out = call(&ctx, "prepare", &archive(&net(limit, version))).unwrap();
            let r = call(&ctx, &format!("commit-updates dev.example.t={}", field(&out, "digest")), b"");
            assert_eq!(r.is_ok(), passes, "{limit:?}");
        }
        assert_eq!(ctx.store.grants(1000).unwrap().plugins["dev.example.t"].limits.get("api.example.com"), None, "the default's last passing version kept none");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_update_that_drops_a_lower_limit_asks_for_more() {
        let (ctx, dir) = setup("lower");
        let net = |limit: Option<u64>, version: &str| {
            let l = limit.map(|n| format!(r#","limit":{n}"#)).unwrap_or_default();
            manifest_with(&format!(r#"{{"network":[{{"host":"api.example.com","why":"Reads"{l}}}]}}"#)).replace("1.0.0", version)
        };
        let first = call(&ctx, "prepare", &archive(&net(Some(1000), "1.0.0"))).unwrap();
        call(&ctx, &format!("commit dev.example.t {} network=api.example.com", field(&first, "digest")), b"").unwrap();
        // No limit of its own is the default, which is more than 1000 bytes an hour; a lower one is not
        for (limit, version, passes) in [(Some(500u64), "1.1.0", true), (None, "1.2.0", false)] {
            let out = call(&ctx, "prepare", &archive(&net(limit, version))).unwrap();
            let digest = field(&out, "digest");
            assert_eq!(call(&ctx, &format!("commit-updates dev.example.t={digest}"), b"").is_ok(), passes, "{limit:?}");
            if !passes {
                assert!(call(&ctx, &format!("commit-dev dev.example.t={digest}"), b"").is_err(), "dev is the same check");
            }
        }
        assert_eq!(ctx.store.grants(1000).unwrap().plugins["dev.example.t"].limits["api.example.com"], 500);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn commit_dev_goes_to_the_plugin_being_made_and_no_other() {
        let (ctx, dir) = setup("dev");
        let needs = r#"{"notify":{"why":"Says"}}"#;
        let install = |id: &str| {
            let m = manifest_with(needs).replace("dev.example.t", id);
            let out = call(&ctx, "prepare", &archive(&m)).unwrap();
            call(&ctx, &format!("commit {id} {} notify", field(&out, "digest")), b"").unwrap();
            m
        };
        let (a, b) = (install("dev.example.a"), install("dev.example.b"));
        let update = |id: &str, m: &str, v: &str| {
            let out = call(&ctx, "prepare", &archive(&m.replace("1.0.0", v))).unwrap();
            call(&ctx, &format!("commit-dev {id}={}", field(&out, "digest")), b"")
        };
        assert!(update("dev.example.a", &a, "1.1.0").is_ok());
        assert!(update("dev.example.a", &a, "1.2.0").is_ok(), "the plugin being made goes on");
        // Within the time polkit keeps the approval, another plugin does not go through it
        assert!(update("dev.example.b", &b, "1.1.0").unwrap_err().contains("another plugin"));
        // The note is root's and says which; an update on its own (commit-updates) is not held by it
        let out = call(&ctx, "prepare", &archive(&b.replace("1.0.0", "1.3.0"))).unwrap();
        assert!(call(&ctx, &format!("commit-updates dev.example.b={}", field(&out, "digest")), b"").is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prepare_inspect_commit_and_the_rest() {
        let (ctx, dir) = setup("flow");
        let needs = r#"{"notify":{"why":"Says"},"network":[{"host":"api.example.com","why":"Reads","limit":2097152}]}"#;
        let out = call(&ctx, "prepare", &archive(&manifest_with(needs))).unwrap();
        let (ticket, digest) = (field(&out, "ticket"), field(&out, "digest"));
        let seen = call(&ctx, &format!("inspect {ticket}"), b"").unwrap();
        assert!(seen.contains("perm\tnotify\tSays") && seen.contains("file\t8\trun.sh"));
        // Not what the manifest names, a character it never has, a digest that differs
        assert!(call(&ctx, &format!("commit dev.example.t {digest} files=~/x:ro"), b"").is_err());
        assert!(call(&ctx, &format!("commit dev.example.t {digest} notify;open"), b"").is_err());
        assert!(call(&ctx, &format!("commit dev.example.t {} notify", "0".repeat(64)), b"").is_err());
        // Another account cannot take it
        let other = Ctx { store: ctx.store.clone(), uid: Some(1001), approval_off: false };
        assert!(call(&other, &format!("commit dev.example.t {digest} notify"), b"").is_err());
        assert!(call(&other, &format!("inspect {ticket}"), b"").is_err());
        call(&ctx, &format!("commit dev.example.t {digest} notify network=api.example.com"), b"").unwrap();
        let grants = ctx.store.grants(1000).unwrap();
        let grant = &grants.plugins["dev.example.t"];
        assert_eq!(grant.perms, ["network=api.example.com", "notify"]);
        assert_eq!(grant.limits["api.example.com"], 2097152);
        assert!(ctx.store.store_dir(&digest).join("run.sh").exists());
        // Its folder changed in the store: adding the same files again puts them back
        std::fs::write(ctx.store.store_dir(&digest).join("run.sh"), "echo changed\n").unwrap();
        assert!(ctx.store.verify(&ctx.store.store_dir(&digest), &digest).is_err());
        let again = call(&ctx, "prepare", &archive(&manifest_with(needs))).unwrap();
        call(&ctx, &format!("commit dev.example.t {} notify network=api.example.com", field(&again, "digest")), b"").unwrap();
        assert!(ctx.store.verify(&ctx.store.store_dir(&digest), &digest).is_ok());
        assert!(ctx.store.grants(1001).unwrap().plugins.is_empty());
        // Blocks, revokes and removal
        call(&ctx, "block dev.example.t api.example.com", b"").unwrap();
        call(&ctx, "block dev.example.t", b"").unwrap();
        let grant = &ctx.store.grants(1000).unwrap().plugins["dev.example.t"];
        assert!(grant.blocked && grant.blocked_hosts == ["api.example.com"]);
        call(&ctx, "revoke dev.example.t notify", b"").unwrap();
        assert!(call(&ctx, "revoke dev.example.t notify", b"").is_err());
        call(&ctx, &format!("grant dev.example.t {digest} notify"), b"").unwrap();
        assert!(call(&ctx, &format!("grant dev.example.t {digest} window"), b"").is_err());
        call(&ctx, "unblock dev.example.t", b"").unwrap();
        // An update keeps the block on the host, and the old files for a rollback
        let v2 = manifest_with(needs).replace("1.0.0", "1.1.0");
        let out = call(&ctx, "prepare", &archive(&v2)).unwrap();
        let digest2 = field(&out, "digest");
        call(&ctx, &format!("commit dev.example.t {digest2} notify"), b"").unwrap();
        let grant = &ctx.store.grants(1000).unwrap().plugins["dev.example.t"];
        assert_eq!(grant.previous.as_deref(), Some(digest.as_str()));
        assert_eq!(grant.blocked_hosts, ["api.example.com"]);
        call(&ctx, "rollback dev.example.t", b"").unwrap();
        assert_eq!(ctx.store.grants(1000).unwrap().plugins["dev.example.t"].digest, digest);
        assert!(ctx.store.history(1000).len() >= 8);
        // Each line names the grants.json it left, which the watcher's audit holds the file to
        assert_eq!(ctx.store.history(1000).last().unwrap()["grants"].as_str(), ctx.store.grants_hash(1000).as_deref());
        assert!(crate::audit::store(&ctx.store, unsafe { libc::getuid() }).0.iter().all(|f| !f.id.starts_with("plugin-grants-changed")));
        assert!(ctx.store.history(1000).iter().all(|l| l.get("approval").is_none()));
        // With plugin-approval off, what gives more says nobody was asked; what takes away does not
        let unasked = Ctx { store: ctx.store.clone(), uid: Some(1000), approval_off: true };
        call(&unasked, "unblock dev.example.t api.example.com", b"").unwrap();
        let out = call(&unasked, "prepare", &archive(&v2)).unwrap();
        call(&unasked, &format!("commit dev.example.t {} notify", field(&out, "digest")), b"").unwrap();
        let history = ctx.store.history(1000);
        assert!(history[history.len() - 2].get("approval").is_none());
        assert_eq!(history[history.len() - 1]["approval"], "none");
        call(&ctx, "remove dev.example.t", b"").unwrap();
        assert!(ctx.store.grants(1000).unwrap().plugins.is_empty());
        assert!(!ctx.store.store_dir(&digest).exists(), "an unreferenced folder is cleared");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_prepare_that_sends_nothing_keeps_nobody_waiting() {
        let (ctx, dir) = setup("stall");
        let out = call(&ctx, "prepare", &archive(&manifest_with(r#"{"notify":{"why":"Says"}}"#))).unwrap();
        call(&ctx, &format!("commit dev.example.t {} notify", field(&out, "digest")), b"").unwrap();
        let (silent, end) = std::os::unix::net::UnixStream::pair().unwrap();
        let other = Ctx { store: ctx.store.clone(), uid: Some(1001), approval_off: false };
        let waiting = std::thread::spawn(move || other.run(&["prepare".into()], silent, &mut Vec::new()));
        // Long enough for it to be reading
        std::thread::sleep(Duration::from_millis(200));
        assert!(!waiting.is_finished());
        let (done, heard) = std::sync::mpsc::channel();
        let store = ctx.store.clone();
        std::thread::spawn(move || {
            let ctx = Ctx { store, uid: Some(1000), approval_off: false };
            let _ = done.send(call(&ctx, "revoke dev.example.t notify", b"").is_ok());
        });
        assert_eq!(heard.recv_timeout(Duration::from_secs(10)), Ok(true), "a revoke waited for another account's prepare");
        drop(end);
        assert!(waiting.join().unwrap().is_err(), "an empty archive is no plugin");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Review of the audit of 2026-12-26 (N-4): the same through standard output, a pipe that is full and never read
    #[test]
    fn a_caller_that_reads_nothing_keeps_nobody_waiting() {
        struct Full(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
        impl Write for Full {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.send(());
                let _ = self.1.recv();
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (ctx, dir) = setup("full");
        let sent = archive(&manifest_with(r#"{"notify":{"why":"Says"}}"#));
        let out = call(&ctx, "prepare", &sent).unwrap();
        call(&ctx, &format!("commit dev.example.t {} notify", field(&out, "digest")), b"").unwrap();
        let ((writing, written), (read, reading)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel());
        let other = Ctx { store: ctx.store.clone(), uid: Some(1001), approval_off: false };
        let waiting = std::thread::spawn(move || other.run(&["prepare".into()], &sent[..], &mut Full(writing, reading)));
        written.recv_timeout(Duration::from_secs(10)).unwrap();
        let (done, heard) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(call(&ctx, "revoke dev.example.t notify", b"").is_ok());
        });
        assert_eq!(heard.recv_timeout(Duration::from_secs(10)), Ok(true), "a revoke waited for another account's reader");
        drop(read);
        assert!(waiting.join().unwrap().is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_archive_has_a_time_to_arrive() {
        let (silent, mut end) = std::os::unix::net::UnixStream::pair().unwrap();
        end.write_all(b"ab").unwrap();
        let mut arriving = Arriving::new(silent, Duration::from_millis(50));
        let mut text = [0u8; 8];
        assert_eq!(arriving.read(&mut text).unwrap(), 2);
        assert_eq!(arriving.read(&mut text).unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn refuses_what_it_must() {
        let (ctx, dir) = setup("refuse");
        let none = Ctx { store: ctx.store.clone(), uid: None, approval_off: false };
        assert!(call(&none, "prepare", &archive(&manifest_with("{}"))).is_err(), "no pkexec");
        let root = Ctx { store: ctx.store.clone(), uid: Some(0), approval_off: false };
        assert!(call(&root, "prepare", &archive(&manifest_with("{}"))).is_err());
        assert!(call(&ctx, "frobnicate", b"").is_err());
        assert!(call(&ctx, "commit amethystora.x 00", b"").is_err());
        assert!(call(&ctx, "inspect ../../etc", b"").is_err());
        // An archive with a link, and one without a manifest
        let mut raw = archive(&manifest_with("{}"));
        raw[156] = b'2';
        assert!(call(&ctx, "prepare", &raw).is_err());
        let bare = tree::write_tar(&[Entry { path: "run.sh".into(), dir: false, exec: true, data: vec![] }]).unwrap();
        assert!(call(&ctx, "prepare", &bare).is_err());
        // A manifest that asks for a thing no plugin may
        assert!(call(&ctx, "prepare", &archive(&manifest_with(r#"{"root":{"why":"x"}}"#))).is_err());
        // The quarantine's quota
        for _ in 0..MAX_TICKETS {
            call(&ctx, "prepare", &archive(&manifest_with("{}"))).unwrap();
        }
        assert!(call(&ctx, "prepare", &archive(&manifest_with("{}"))).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_shipped_plugin_gets_its_manifest_and_never_a_reach_outside() {
        let (ctx, dir) = setup("shipped");
        let make = |id: &str, needs: &str| {
            let folder = ctx.store.shipped.join(id);
            let _ = std::fs::remove_dir_all(&folder);
            std::fs::create_dir_all(&folder).unwrap();
            let manifest = manifest_with(needs).replace("dev.example.t", id);
            tree::write_tree(&folder, &[Entry { path: "manifest.json".into(), dir: false, exec: false, data: manifest.into_bytes() }]).unwrap();
        };
        make("amethystora.clock", r#"{"state":{"names":["clock"],"why":"The time"}}"#);
        make("amethystora.leaky", r#"{"network":[{"host":"a.example.com","why":"x"}]}"#);
        call(&ctx, "commit-shipped amethystora.clock", b"").unwrap();
        let grants = ctx.store.grants(1000).unwrap();
        assert!(grants.plugins["amethystora.clock"].shipped && grants.plugins["amethystora.clock"].perms == ["state=clock"]);
        assert!(call(&ctx, "commit-shipped amethystora.leaky", b"").is_err());
        assert!(call(&ctx, "commit-shipped amethystora.missing", b"").is_err());
        // An image update changes its files and its manifest: it still loads, and it has nothing it was not given, nor what the person took back
        let granted = ctx.store.grants(1000).unwrap().plugins.remove("amethystora.clock").unwrap();
        assert!(ctx.store.verify_grant("amethystora.clock", &granted).is_ok());
        make("amethystora.clock", r#"{"state":{"names":["clock","disk"],"why":"The time"},"notify":{"why":"Says"}}"#);
        assert!(ctx.store.verify_grant("amethystora.clock", &granted).is_ok(), "an image update does not stop it");
        call(&ctx, "commit-shipped amethystora.clock", b"").unwrap();
        let grants = ctx.store.grants(1000).unwrap();
        assert_eq!(grants.plugins["amethystora.clock"].perms, ["state=clock"], "the new permissions are not given with the update");
        assert_ne!(grants.plugins["amethystora.clock"].digest, granted.digest);
        call(&ctx, "revoke amethystora.clock", b"").unwrap();
        call(&ctx, "commit-shipped amethystora.clock", b"").unwrap();
        assert!(ctx.store.grants(1000).unwrap().plugins["amethystora.clock"].perms.is_empty(), "a revoke is not undone");
        // Added afresh it has the manifest's whole set
        call(&ctx, "remove amethystora.clock", b"").unwrap();
        call(&ctx, "commit-shipped amethystora.clock", b"").unwrap();
        assert_eq!(ctx.store.grants(1000).unwrap().plugins["amethystora.clock"].perms, ["notify", "state=clock", "state=disk"]);
        // What a plugin of the image never has stops it
        let mut bad = granted;
        bad.perms.push("network=a.example.com".into());
        assert!(ctx.store.verify_grant("amethystora.clock", &bad).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
