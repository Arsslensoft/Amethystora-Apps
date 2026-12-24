//! Security reports (docs/security-reports.md of kemlock-core; `apps/vault-core/src/reports`). The findings are worked out here, in the
//! service, because only here are the passwords: the window is told which items and what is the matter with them, never a password, and
//! a program of the account that asks needs the person's approval, since which logins are weak, reused or in a breach is something of
//! the vault's that no program may learn without it (`password-reused` answers only about what a program could already read).
//!
//! A report also names the vault's keys and certificates that expire (`expired` and `expiring`): a key by the `expiresOn` a Kemlock client
//! gave it, a certificate by the day its `not_after` falls on. A dismissal of those is written into the item, as a login's is.
//!
//! Only the first vault is reported: it is the one with sync, and a hidden vault is in no report. The reports' settings are one item of
//! it (`settings`, which sync carries, and which is not listed). What this computer decided about Pwned Passwords is not in the vault at
//! all but in a file of the account's state folder beside its vaults, named by the vault's id: `vault-backup` and a restore carry a
//! vault's items to another computer, and a yes must not go with them.
//!
//! The network is the network service's, as for sync: Pwned Passwords by k-anonymity (five digits of a hash, padded) to the one public
//! origin it needs, and the Kemlock Server's own routes (contract section 9) for the email lookup, through the same login a run uses.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use amethystora_vault_core::items::{Account, Password, KIND_ACCOUNT, KIND_PASSWORD, KIND_SETTINGS};
use amethystora_vault_core::kemlock::sync::api::{KemApi, ReportAnswer};
use amethystora_vault_core::kemlock::sync::engine;
use amethystora_vault_core::protocol::{valid_id, Approval, Refusal, KIND_CERTIFICATE, KIND_KEY};
use amethystora_vault_core::reports::domain::Psl;
use amethystora_vault_core::reports::settings::{self, Confirmation, ReportSettings};
use amethystora_vault_core::reports::{self, data, map, pwned, Dated, Finding, Kind, ReportResult};
use amethystora_vault_core::store::{make_folder, read_bounded, write_atomic, Store, Trouble};
use amethystora_vault_core::vaults::account_folder;
use amethystora_vault_core::sync::api::{Expired, Http, NetFailure, Problem, Request as HttpRequest};
use amethystora_vault_core::sync::map as sync_map;
use amethystora_vault_core::sync::merge::{self, Connection};

use super::{extra_of, flag, must_be_open, now_ms, number, optional_text, text};
use crate::outside::{say, Action};
use crate::peer::Peer;
use crate::service::{Next, Service};
use crate::sync::{apply_kept, is_metered, keep_news, load_connection, Cancel, NetHttp};

/// The most logins one dismissal names
const MOST_IDS: usize = 2000;
/// How long Pwned Passwords may take for one report: what it has answered by then counts, the rest is said not to have been checked
const PWNED_TIME: Duration = Duration::from_secs(4 * 60);
/// How long one of the Kemlock Server's routes may take
const SERVER_TIME: Duration = Duration::from_secs(90);
/// How long what the server offers (`config`) is kept: the Security page asks on every view
const CONFIG_KEPT: Duration = Duration::from_secs(5 * 60);
/// The least time between two of an account's asks of the server that need no approval, so that no program makes the service hold the
/// account's login and spend its tokens without end: `config` when nothing is kept, and a code to prove
const CONFIG_GAP: Duration = Duration::from_secs(10);
const PROOF_GAP: Duration = Duration::from_secs(3);

// --- What the first vault holds -------------------------------------------------------------------------------------------------

/// What the reports read from the first vault, and what this computer decided
struct Held {
    vault: String,
    logins: Vec<Password>,
    accounts: Vec<Account>,
    /// The keys and certificates that expire
    dated: Vec<Dated>,
    settings: ReportSettings,
    confirmation: Confirmation,
    /// Where the settings item of a server account's is, and the account's address, when a Kemlock Server is connected
    email: Option<String>,
}

fn settings_id(vault: &str, connection: Option<&Connection>) -> String {
    connection.map_or_else(|| settings::local_item_id(vault), |connection| settings::item_id(&connection.user_id))
}

/// The settings as the vault holds them: the account's item and, from before a server was connected, the vault's own, merged
fn read_settings(store: &mut Store, connection: Option<&Connection>) -> ReportSettings {
    let vault = store.id().to_string();
    let active = settings_id(&vault, connection);
    let mut found = ReportSettings::defaults(&active);
    for id in [active.clone(), settings::local_item_id(&vault)] {
        if store.entry(KIND_SETTINGS, &id).is_some()
            && let Ok(value) = store.get(KIND_SETTINGS, &id)
        {
            found = found.merge(&ReportSettings::from_json(&value));
        }
    }
    found.id = active;
    found
}

/// Where this computer's yes for a vault is kept: the account's state folder, which a backup of the vault's items does not hold
fn confirmation_file(state: &Path, uid: u32, vault: &str) -> Option<PathBuf> {
    valid_id(vault).then(|| account_folder(state, uid).join("report-local").join(vault))
}

/// This computer's answer, as the settings as they are now make it count (`settings::confirmation_from_json`)
fn read_confirmation(state: &Path, uid: u32, vault: &str, settings: &ReportSettings) -> Confirmation {
    let Some(file) = confirmation_file(state, uid, vault) else { return Confirmation::NotAsked };
    read_bounded(&file, 1024).ok().and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()).map_or(Confirmation::NotAsked, |stored| settings::confirmation_from_json(&stored, settings))
}

fn gather(service: &mut Service, uid: u32) -> Result<Held, Next> {
    let state = service.config.state.clone();
    let Some(store) = service.first_open(uid) else { return Err(Next::refuse(Refusal::Closed)) };
    let connection = load_connection(store);
    let settings = read_settings(store, connection.as_ref());
    let confirmation = read_confirmation(&state, uid, store.id(), &settings);
    let ids_of = |store: &Store, kind: &str| -> Vec<String> { store.entries().filter(|entry| entry.kind == kind).map(|entry| entry.id.clone()).collect() };
    let mut logins = Vec::new();
    for id in ids_of(store, KIND_PASSWORD) {
        if let Ok(value) = store.get(KIND_PASSWORD, &id)
            && let Ok(password) = serde_json::from_value::<Password>(value)
        {
            logins.push(password);
        }
    }
    // The report reads of an authenticator account only its issuer, its label and whether it is in the trash, which its entry's `meta`
    // holds in the clear: the secret is never opened for it
    let accounts = store
        .entries()
        .filter(|entry| entry.kind == KIND_ACCOUNT)
        .map(|entry| {
            let text = |name: &str| entry.meta.get(name).and_then(Value::as_str).unwrap_or("").to_string();
            Account { id: entry.id.clone(), issuer: text("issuer"), label: text("label"), deleted_at: entry.meta.get("deletedAt").and_then(Value::as_i64), ..Account::default() }
        })
        .collect();
    let dated = dated_items(store);
    Ok(Held { vault: store.id().to_string(), logins, accounts, dated, settings, confirmation, email: connection.map(|connection| connection.email.clone()) })
}

/// The keys and certificates of the vault that have an expiry, as the report reads them (`map::dated_item`). An AES key, a certificate
/// without an end or one a renewal replaced has none, and is not opened; the others are opened here, in the service, for their date and
/// their dismissals, and nothing of what they hold leaves it.
fn dated_items(store: &mut Store) -> Vec<Dated> {
    let wanted: Vec<(String, String, Value)> = store
        .entries()
        .filter(|entry| match entry.kind.as_str() {
            KIND_KEY => entry.meta.get("type").and_then(Value::as_str) != Some("aes-256"),
            KIND_CERTIFICATE => map::certificate_expires_on(&entry.meta).is_some(),
            _ => false,
        })
        .map(|entry| (entry.kind.clone(), entry.id.clone(), entry.meta.clone()))
        .collect();
    let mut dated = Vec::new();
    for (kind, id, meta) in wanted {
        if let Ok(value) = store.get(&kind, &id)
            && let Some(item) = map::dated_item(&kind, &id, &meta, &value)
        {
            dated.push(item);
        }
    }
    dated
}

/// A switch the synced settings turned off takes this computer's yes with it (contract section 7): it no longer counts, and the stored
/// answer is deleted, since it is no longer needed for correctness
fn settle(service: &mut Service, uid: u32, held: &mut Held) -> Result<(), Next> {
    if !held.settings.leak_check.value {
        forget_confirmation(service, uid, &held.vault);
        held.confirmation = Confirmation::NotAsked;
    }
    Ok(())
}

fn forget_confirmation(service: &Service, uid: u32, vault: &str) {
    if let Some(file) = confirmation_file(&service.config.state, uid, vault) {
        let _ = std::fs::remove_file(file);
    }
}

/// The answer written with the stamp it is for, the synced `leakCheck.changedAt` of `settings`, which must be the settings as already
/// written: turning the check on writes the synced value first and confirms with the new settings, so that the stamps match
fn write_confirmation(service: &mut Service, uid: u32, vault: &str, confirmation: Confirmation, settings: &ReportSettings) -> Result<(), Next> {
    if confirmation == Confirmation::NotAsked {
        forget_confirmation(service, uid, vault);
        return Ok(());
    }
    let file = confirmation_file(&service.config.state, uid, vault).ok_or_else(|| Next::refuse(Refusal::BadRequest))?;
    let bytes = serde_json::to_vec(&settings::confirmation_json(confirmation, settings)).map_err(|_| Next::refuse(Refusal::Failed))?;
    let written = file.parent().map_or(Err(std::io::ErrorKind::NotFound.into()), make_folder).and_then(|()| write_atomic(&file, &bytes));
    written.map_err(|_| Next::trouble(Trouble::Disk))
}

/// The settings written under the id they have, and the vault's own item from before a server was connected taken away once the
/// account's holds what it held
fn write_settings(service: &mut Service, uid: u32, vault: &str, settings: &ReportSettings) -> Result<(), Next> {
    let value = settings.to_json();
    let id = settings.id.clone();
    let local = settings::local_item_id(vault);
    let extra = extra_of("settings", &Value::Null, &value);
    service
        .write_in(uid, vault, KIND_SETTINGS, &id, extra, |store| {
            store.put(KIND_SETTINGS, &id, "settings", &json!({}), Approval::Never, &value)?;
            if local != id && store.entry(KIND_SETTINGS, &local).is_some() {
                store.remove(KIND_SETTINGS, &local)?;
            }
            Ok(())
        })
        .map_err(Next::trouble)?;
    service.touch(uid);
    Ok(())
}

fn keep_password(service: &mut Service, uid: u32, vault: &str, password: &Password) -> Result<(), Next> {
    let value = serde_json::to_value(password).map_err(|_| Next::refuse(Refusal::Failed))?;
    let name = sync_map::name_of(KIND_PASSWORD, &value);
    let meta = sync_map::meta_of(KIND_PASSWORD, &value);
    let approval = service.store_of(uid, vault).map_err(Next::refuse)?.entry(KIND_PASSWORD, &password.id).map_or(Approval::WhileOpen, |entry| entry.approval);
    let extra = extra_of(&name, &meta, &value);
    service.write_in(uid, vault, KIND_PASSWORD, &password.id, extra, |store| store.put(KIND_PASSWORD, &password.id, &name, &meta, approval, &value).map(|_| ())).map_err(Next::trouble)
}

fn settings_json(settings: &ReportSettings) -> Value {
    json!({"leakCheck": settings.leak_check.value, "listRefresh": settings.list_refresh.value, "oldPasswordDays": settings.old_password_days.value})
}

// --- The report ---------------------------------------------------------------------------------------------------------------

/// What a run of the report made, off the loop
struct Ran {
    result: ReportResult,
    /// `off`, `not-confirmed`, `metered`, `checked` or `partial`
    pwned: &'static str,
    net: Option<&'static str>,
}

/// The ranges of Pwned Passwords for these prefixes, as far as they were asked for before something stopped (and what stopped it)
fn fetch_ranges(net: &Path, prefixes: &BTreeSet<String>, cancel: Arc<Cancel>) -> (HashMap<String, HashMap<String, u64>>, Option<NetFailure>) {
    let mut ranges = HashMap::new();
    let until = Instant::now() + PWNED_TIME;
    let mut http = match NetHttp::open_origins(net, &[pwned::ORIGIN.to_string()], cancel, until) {
        Ok(http) => http,
        Err(failure) => return (ranges, Some(failure)),
    };
    for prefix in prefixes {
        let request = HttpRequest {
            method: "GET",
            url: pwned::range_url(prefix),
            headers: vec![("Add-Padding", "true".to_string()), ("Accept", "text/plain".to_string()), ("User-Agent", amethystora_vault_core::sync::USER_AGENT.to_string())],
            body: Zeroizing::new(Vec::new()),
        };
        match http.call(request) {
            Ok(reply) if reply.status == 200 => {
                ranges.insert(prefix.clone(), pwned::parse_range(&String::from_utf8_lossy(&reply.body)));
            }
            Ok(_) => return (ranges, Some(NetFailure::Unreachable)),
            Err(failure) => return (ranges, Some(failure)),
        }
    }
    (ranges, None)
}

/// The report of the first vault. A person's approval is asked each time, as for any use of every password at once.
pub fn run(service: &mut Service, peer: &Rc<Peer>, body: &Value) -> Result<Next, Refusal> {
    let uid = peer.uid;
    must_be_open(service, uid)?;
    // Set to run on a connection that counts what it carries too
    let force = flag(body, "force")?.unwrap_or(false);
    Ok(Next::approve(Action::Use, say::REPORT_CHECK, "", move |service, peer| start(service, peer.uid, force)))
}

fn start(service: &mut Service, uid: u32, force: bool) -> Next {
    let closes = service.closes_so_far(uid);
    let mut held = match gather(service, uid) {
        Ok(held) => held,
        Err(next) => return next,
    };
    if let Err(next) = settle(service, uid, &mut held) {
        return next;
    }
    service.touch(uid);
    let state = match (held.settings.leak_check.value, held.confirmation) {
        (false, _) => "off",
        (true, Confirmation::Confirmed) => "on",
        (true, _) => "not-confirmed",
    };
    let now = now_ms();
    let input = map::report_input(&held.logins, &held.accounts, std::mem::take(&mut held.dated), &held.settings, HashMap::new(), data::bundled().clone(), now, Psl::shared());
    let settings = settings_json(&held.settings);
    let (net, helper) = (service.sync.net.clone(), service.sync.metered.clone());
    let want_pwned = state == "on";
    // A lock stops the run at once (the hub holds this cancel), and what it made is then not given to anyone
    let cancel = service.sync.watch(uid);
    let own = cancel.clone();
    let job = move || -> Ran {
        let mut input = input;
        let (mut checked, mut net_word) = (state, None);
        if want_pwned {
            if !force && is_metered(&helper) {
                checked = "metered";
            } else {
                let prefixes: BTreeSet<String> = input.logins.iter().filter_map(|login| login.password.as_ref()).filter(|password| !password.is_empty()).map(|password| pwned::split_hash(password.as_str()).0).collect();
                let (ranges, failure) = fetch_ranges(&net, &prefixes, cancel);
                input.pwned = pwned::counts(input.logins.iter().filter_map(|login| login.password.as_ref()).filter(|password| !password.is_empty()).map(|password| password.as_str()), &ranges);
                checked = if failure.is_none() { "checked" } else { "partial" };
                net_word = failure.map(NetFailure::name);
            }
        }
        let result = reports::report(&input);
        Ran { result, pwned: checked, net: net_word }
    };
    Next::slow(job, move |service, _, ran: Ran| {
        service.sync.unwatch(uid, &own);
        if service.closes_so_far(uid) != closes {
            return Next::refuse(Refusal::Closed);
        }
        let report = serde_json::to_value(&ran.result).unwrap_or(Value::Null);
        Next::Answer(json!({"ok": true, "report": report, "pwned": ran.pwned, "net": ran.net, "settings": settings, "now": now}))
    })
}

// --- Dismissing ---------------------------------------------------------------------------------------------------------------

fn ids_of(body: &Value) -> Result<Vec<String>, Refusal> {
    let list = body.get("ids").and_then(Value::as_array).ok_or(Refusal::BadRequest)?;
    if list.is_empty() || list.len() > MOST_IDS {
        return Err(Refusal::BadRequest);
    }
    list.iter().map(|id| id.as_str().filter(|id| valid_id(id)).map(str::to_string).ok_or(Refusal::BadRequest)).collect()
}

/// Whether `text` is a `YYYY-MM-DD` day, as the breach list spells one (a day the calendar has is not asked of it)
fn is_day(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 10 && bytes.iter().enumerate().all(|(at, byte)| if at == 4 || at == 7 { *byte == b'-' } else { byte.is_ascii_digit() }) && reports::day_start_ms(text).is_some()
}

/// Whether `context` is what a finding of `kind` has (contract section 6): the day of the newest breach for a compromised site, and the
/// UTC day an item expires, a day the calendar has, for an expired or expiring one, `YYYY-MM-DD`; nothing for the others (a reuse group's
/// own is made of the ids, and none else's is compared)
fn context_fits(kind: Kind, context: &str) -> bool {
    match kind {
        Kind::CompromisedSite => is_day(context),
        Kind::Expired | Kind::Expiring => reports::expiry::expires_at_of_date(context).is_some(),
        _ => context.is_empty(),
    }
}

/// A dismissal of a finding on the logins it names, or its being taken back: `kind`, `ids` and, for a breach, the `context` (its day)
fn change(service: &mut Service, peer: &Rc<Peer>, body: &Value, restoring: bool) -> Result<Next, Refusal> {
    let uid = peer.uid;
    must_be_open(service, uid)?;
    let kind = Kind::from_name(text(body, "kind")?).ok_or(Refusal::BadRequest)?;
    let ids = ids_of(body)?;
    let context = optional_text(body, "context")?.unwrap_or("").to_string();
    if !context_fits(kind, &context) {
        return Err(Refusal::BadRequest);
    }
    Ok(Next::approve(Action::Use, say::REPORT_CHANGE, "", move |service, peer| apply_change(service, peer.uid, kind, ids, context, restoring)))
}

fn apply_change(service: &mut Service, uid: u32, kind: Kind, ids: Vec<String>, context: String, restoring: bool) -> Next {
    let Some(vault) = service.first_open(uid).map(|store| store.id().to_string()) else { return Next::refuse(Refusal::Closed) };
    let finding = Finding::new(kind, ids.clone(), context, json!({}));
    let now = now_ms();
    let mut changed = 0;
    for id in &ids {
        // What expires is a key or a certificate, and its dismissal goes in its value, as a login's goes in its own
        let done = if matches!(kind, Kind::Expired | Kind::Expiring) { change_dated(service, uid, &vault, id, &finding, now, restoring) } else { change_login(service, uid, &vault, id, &finding, now, restoring) };
        match done {
            Ok(true) => changed += 1,
            Ok(false) => {}
            Err(next) => return next,
        }
    }
    service.touch(uid);
    Next::Answer(json!({"ok": true, "changed": changed}))
}

/// One login's dismissal, or its being taken back: whether the login was there to change
fn change_login(service: &mut Service, uid: u32, vault: &str, id: &str, finding: &Finding, now: i64, restoring: bool) -> Result<bool, Next> {
    let read = service.store_of(uid, vault).map_err(Next::refuse).and_then(|store| store.get(KIND_PASSWORD, id).map_err(Next::trouble));
    let Ok(value) = read else { return Ok(false) };
    let Ok(mut password) = serde_json::from_value::<Password>(value) else { return Ok(false) };
    if restoring {
        map::restore(&mut password, finding, now);
    } else {
        map::dismiss(&mut password, finding, now);
    }
    keep_password(service, uid, vault, &password)?;
    Ok(true)
}

/// One key's or certificate's dismissal of `expired` or `expiring`, or its being taken back: whether there was one to change
fn change_dated(service: &mut Service, uid: u32, vault: &str, id: &str, finding: &Finding, now: i64, restoring: bool) -> Result<bool, Next> {
    let found = service.store_of(uid, vault).ok().and_then(|store| [KIND_KEY, KIND_CERTIFICATE].into_iter().find_map(|kind| store.entry(kind, id).cloned().map(|entry| (kind, entry))));
    let Some((kind, entry)) = found else { return Ok(false) };
    let read = service.store_of(uid, vault).map_err(Next::refuse).and_then(|store| store.get(kind, id).map_err(Next::trouble));
    let Ok(mut value) = read else { return Ok(false) };
    if restoring {
        if !map::restore_dated(&mut value, finding) {
            return Ok(false);
        }
    } else {
        map::dismiss_dated(&mut value, finding, now);
    }
    let extra = extra_of(&entry.name, &entry.meta, &value);
    service.write_in(uid, vault, kind, id, extra, |store| store.put(kind, id, &entry.name, &entry.meta, entry.approval, &value).map(|_| ())).map_err(Next::trouble)?;
    Ok(true)
}

pub fn dismiss(service: &mut Service, peer: &Rc<Peer>, body: &Value) -> Result<Next, Refusal> {
    change(service, peer, body, false)
}

pub fn restore(service: &mut Service, peer: &Rc<Peer>, body: &Value) -> Result<Next, Refusal> {
    change(service, peer, body, true)
}

/// Switch to https: a login's `http://` address is made `https://`, with the rest of it as it was. It asks as changing the item does.
pub fn https(service: &mut Service, peer: &Rc<Peer>, body: &Value) -> Result<Next, Refusal> {
    let uid = peer.uid;
    must_be_open(service, uid)?;
    let id = text(body, "id")?;
    if !valid_id(id) {
        return Err(Refusal::BadRequest);
    }
    let id = id.to_string();
    let id_there = id.clone();
    Ok(service.with_approval(uid, KIND_PASSWORD, &id_there, Action::Use, say::CHANGE_ITEM, false, move |service, vault| {
        let read = service.store_of(uid, vault).map_err(Next::refuse).and_then(|store| store.get(KIND_PASSWORD, &id).map_err(Next::trouble));
        let Ok(value) = read else { return Next::refuse(Refusal::Refused) };
        let Ok(mut password) = serde_json::from_value::<Password>(value) else { return Next::refuse(Refusal::Refused) };
        let address = password.address.trim().to_string();
        let lower = address.to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("http://").map(|_| &address["http://".len()..]) else { return Next::refuse(Refusal::BadRequest) };
        password.address = format!("https://{rest}");
        password.updated_at = Some(now_ms());
        match keep_password(service, uid, vault, &password) {
            Ok(()) => {
                service.touch(uid);
                Next::Answer(json!({"ok": true, "address": password.address}))
            }
            Err(next) => next,
        }
    }))
}

// --- The settings ---------------------------------------------------------------------------------------------------------------

/// The settings and whether this computer confirmed the Pwned Passwords check, and with `set` (`leakCheck`, `listRefresh`,
/// `oldPasswordDays`, and `confirm`: `confirmed`, `declined` or `not-asked`) a change of them, which asks. Reading them asks nothing: they
/// say no more than the page does.
pub fn settings_op(service: &mut Service, peer: &Rc<Peer>, body: &Value) -> Result<Next, Refusal> {
    let uid = peer.uid;
    must_be_open(service, uid)?;
    let Some(set) = body.get("set").filter(|set| !set.is_null()) else {
        let mut held = match gather_settings(service, uid) {
            Ok(held) => held,
            Err(next) => return Ok(next),
        };
        if let Err(next) = settle(service, uid, &mut held) {
            return Ok(next);
        }
        return Ok(Next::Answer(json!({"ok": true, "settings": settings_json(&held.settings), "confirmation": held.confirmation.name(), "connected": held.email.is_some(), "email": held.email})));
    };
    let leak_check = flag(set, "leakCheck")?;
    let list_refresh = flag(set, "listRefresh")?;
    let days = number(set, "oldPasswordDays", 0..=36_500)?;
    let confirm = match optional_text(set, "confirm")? {
        Some(word) => Some(Confirmation::from_name(word).ok_or(Refusal::BadRequest)?),
        None => None,
    };
    // This computer's yes to Pwned Passwords sends something off the computer on every report, so it is asked in words that say what
    // and where, and not as a change of settings
    let words = if confirm == Some(Confirmation::Confirmed) { say::REPORT_CONFIRM } else { say::REPORT_CHANGE };
    Ok(Next::approve(Action::Use, words, "", move |service, peer| {
        let uid = peer.uid;
        let mut held = match gather_settings(service, uid) {
            Ok(held) => held,
            Err(next) => return next,
        };
        let now = now_ms();
        let mut settings = held.settings.clone();
        if let Some(value) = leak_check {
            settings = settings.with_leak_check(value, now);
        }
        if let Some(value) = list_refresh {
            settings = settings.with_list_refresh(value, now);
        }
        if let Some(value) = days {
            settings = settings.with_old_password_days(value as i64, now);
        }
        if settings != held.settings
            && let Err(next) = write_settings(service, uid, &held.vault, &settings)
        {
            return next;
        }
        held.settings = settings;
        // The synced value is written (above), and only then this computer's answer, stamped with the new settings. A switch turned
        // off ends this computer's yes; a yes or a no the person gave is kept
        let wanted = if !held.settings.leak_check.value { Some(Confirmation::NotAsked) } else { confirm };
        if let Some(confirmation) = wanted.filter(|confirmation| *confirmation != held.confirmation || *confirmation == Confirmation::NotAsked) {
            if let Err(next) = write_confirmation(service, uid, &held.vault, confirmation, &held.settings) {
                return next;
            }
            held.confirmation = confirmation;
        }
        Next::Answer(json!({"ok": true, "settings": settings_json(&held.settings), "confirmation": held.confirmation.name()}))
    }))
}

/// `gather` without reading every login: only what the settings page needs
fn gather_settings(service: &mut Service, uid: u32) -> Result<Held, Next> {
    let state = service.config.state.clone();
    let Some(store) = service.first_open(uid) else { return Err(Next::refuse(Refusal::Closed)) };
    let connection = load_connection(store);
    let settings = read_settings(store, connection.as_ref());
    let confirmation = read_confirmation(&state, uid, store.id(), &settings);
    Ok(Held { vault: store.id().to_string(), logins: Vec::new(), accounts: Vec::new(), dated: Vec::new(), settings, confirmation, email: connection.map(|connection| connection.email.clone()) })
}

// --- Data breach by email, through the Kemlock Server ----------------------------------------------------------------------------

/// What an address must look like to be sent: one `@` with something either side, no space or control character, at most 254
fn valid_email(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.len() >= 3 && trimmed.len() <= 254 && trimmed.matches('@').count() == 1 && !trimmed.starts_with('@') && !trimmed.ends_with('@') && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// What the loop remembers of each account's calls to the server, for the ones that ask nothing of the person
#[derive(Default)]
struct Gate {
    /// What the server offers, for the connection (its address and account) it was asked of, and when it was kept
    config: Option<(String, Instant, Value)>,
    /// When each kind of call was last let through
    last: HashMap<&'static str, Instant>,
}

thread_local! {
    /// The service's loop is one thread, and so is this
    static GATES: RefCell<HashMap<u32, Gate>> = RefCell::new(HashMap::new());
}

fn cached_config(uid: u32, key: &str) -> Option<Value> {
    GATES.with_borrow(|gates| gates.get(&uid).and_then(|gate| gate.config.as_ref()).filter(|(held, at, _)| held == key && at.elapsed() < CONFIG_KEPT).map(|(_, _, answer)| answer.clone()))
}

fn keep_config(uid: u32, key: String, answer: Value) {
    GATES.with_borrow_mut(|gates| gates.entry(uid).or_default().config = Some((key, Instant::now(), answer)));
}

/// How long to wait before `what` may be asked again, if it was asked less than `gap` ago; else it is let through, and noted
fn wait_for(uid: u32, what: &'static str, gap: Duration) -> Option<Duration> {
    GATES.with_borrow_mut(|gates| {
        let gate = gates.entry(uid).or_default();
        let now = Instant::now();
        if let Some(wait) = gate.last.get(what).and_then(|at| gap.checked_sub(now.duration_since(*at))).filter(|wait| !wait.is_zero()) {
            return Some(wait);
        }
        gate.last.insert(what, now);
        None
    })
}

/// The answer a call gets from the server, as the window reads it (`status`, `slug`, `retry_after`, `body`; `net` when it was not reached)
fn answered(result: Result<ReportAnswer, Problem>) -> Value {
    match result {
        Ok(answer) => json!({"ok": true, "status": answer.status, "slug": answer.slug, "retry_after": answer.retry_after, "body": answer.json}),
        Err(problem) => json!({"ok": true, "net": problem.name()}),
    }
}

/// What a call too soon after the last of its kind is told: a 429 of this service's own, which the window reads as the server's
fn slow_down(wait: Duration) -> Value {
    json!({"ok": true, "status": 429, "slug": "slow-down", "retry_after": wait.as_secs().max(1).to_string(), "body": Value::Null})
}

/// How a call is held back: what it is called, the least time between two of them, and whether the server's answer is kept
#[derive(Clone, Copy)]
struct Hold {
    what: &'static str,
    gap: Duration,
    keep: bool,
}

/// One of the Kemlock Server's reports routes, over the account's login: never while a sync is running (two logins at once would use the
/// refresh token twice, which a server takes for a theft). A call that asks nothing of the person has a `Hold`.
fn server_call(service: &mut Service, uid: u32, hold: Option<Hold>, route: impl FnMut(&mut KemApi<'_>) -> Result<ReportAnswer, Expired> + Send + 'static) -> Next {
    let persists = service.sync.persists.clone();
    let Some(store) = service.first_open(uid) else { return Next::refuse(Refusal::Closed) };
    let Some(mut connection) = load_connection(store) else { return Next::Answer(json!({"ok": true, "net": "not-connected"})) };
    let key = format!("{}|{}", connection.address, connection.user_id);
    if let Some(hold) = hold {
        if hold.keep && let Some(answer) = cached_config(uid, &key) {
            return Next::Answer(answer);
        }
        if let Some(wait) = wait_for(uid, hold.what, hold.gap) {
            return Next::Answer(slow_down(wait));
        }
    }
    // A refresh token a run could not keep is the session's only live one: the spent one in the connection would end it
    apply_kept(&persists, uid, store, &mut connection);
    let Some(busy) = service.sync.take_busy(uid) else { return Next::refuse(Refusal::Failed) };
    let net = service.sync.net.clone();
    let closes = service.closes_so_far(uid);
    let access = service.sync.take_access(uid);
    let persist = service.sync.persists.persister(uid, closes, connection.kemlock.device_id.clone());
    let cancel = service.sync.start_running(uid);
    let own = cancel.clone();
    service.touch(uid);
    // The thread and what follows it on the loop both hold the account's busy flag, as a run's do: a sync run cannot start between them
    let held = busy.clone();
    let job = move || {
        let _held = held;
        let mut http = match NetHttp::open(&net, &connection.server(), connection.ca.as_deref(), connection.pin.as_deref(), cancel, Instant::now() + SERVER_TIME) {
            Ok(http) => http,
            Err(failure) => return engine::Called { result: Err(Problem::Net(failure)), access, refresh: None },
        };
        engine::call_once(&mut http, &connection, access, merge::now_ms(), &*persist, route)
    };
    Next::slow(job, move |service, _, called: engine::Called<ReportAnswer>| {
        let _busy = busy;
        service.sync.finish_call(uid, &own);
        // After a lock the access token is not given back: the lock removed the account's entry, and this would make a new one. A
        // refresh token the connection could not take is the persister's, and kept in memory until a run writes it.
        if service.closes_so_far(uid) == closes {
            service.sync.give_access(uid, called.access);
            keep_news(service, uid, called.refresh.as_ref());
        }
        let answer = answered(called.result);
        if hold.is_some_and(|hold| hold.keep) && answer["status"] == json!(200) && service.closes_so_far(uid) == closes {
            keep_config(uid, key, answer.clone());
        }
        Next::Answer(answer)
    })
}

/// `action`: `config` (what the server offers: asks nothing), `lookup` (`email`: asks, and sends the address to the server, which asks
/// Have I Been Pwned), `proof-start` (the server emails a code to the account's address: asks) and `proof-finish` (`code`). The server's
/// own status and words come back as they are: `status`, `slug`, `retry_after` and `body`, or `net` when it was not reached.
pub fn email_op(service: &mut Service, peer: &Rc<Peer>, body: &Value) -> Result<Next, Refusal> {
    let uid = peer.uid;
    must_be_open(service, uid)?;
    match text(body, "action")? {
        "config" => Ok(server_call(service, uid, Some(Hold { what: "config", gap: CONFIG_GAP, keep: true }), |api| api.report_call("GET", "/reports/config", None))),
        "lookup" => {
            let email = text(body, "email")?.trim().to_string();
            if !valid_email(&email) {
                return Err(Refusal::BadRequest);
            }
            let shown = email.clone();
            Ok(Next::approve(Action::Use, say::REPORT_EMAIL, &shown, move |service, peer| {
                server_call(service, peer.uid, None, move |api| api.report_call("POST", "/reports/breached-account", Some(&json!({"email": email}))))
            }))
        }
        "proof-start" => {
            let shown = match gather_settings(service, uid) {
                Ok(held) => held.email.unwrap_or_default(),
                Err(next) => return Ok(next),
            };
            Ok(Next::approve(Action::Use, say::REPORT_PROOF, &shown, move |service, peer| server_call(service, peer.uid, None, |api| api.report_call("POST", "/reports/email-proof/start", None))))
        }
        "proof-finish" => {
            let code = text(body, "code")?.trim().to_string();
            if code.is_empty() || code.len() > 32 || code.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(Refusal::BadRequest);
            }
            Ok(server_call(service, uid, Some(Hold { what: "proof-finish", gap: PROOF_GAP, keep: false }), move |api| api.report_call("POST", "/reports/email-proof/finish", Some(&json!({"code": code})))))
        }
        _ => Err(Refusal::BadRequest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_computers_yes_is_a_file_beside_the_vaults_and_never_a_path_a_program_names() {
        let state = std::env::temp_dir().join(format!("avs-report-local-{}", amethystora_vault_core::seal::random_hex(4)));
        assert_eq!(read_confirmation(&state, 1000, "v1", &ReportSettings::defaults("x")), Confirmation::NotAsked);
        let file = confirmation_file(&state, 1000, "v1").unwrap();
        // Outside `vaults/`, which is all that a backup of the vault's items reads
        assert_eq!(file, state.join("1000").join("report-local").join("v1"));
        make_folder(file.parent().unwrap()).unwrap();
        // The answer counts while its stamp is the setting's change time and the switch is on
        let on = ReportSettings::defaults("x").with_leak_check(true, 40);
        write_atomic(&file, br#"{"choice":"confirmed","stamp":40}"#).unwrap();
        assert_eq!(read_confirmation(&state, 1000, "v1", &on), Confirmation::Confirmed);
        assert_eq!(read_confirmation(&state, 1001, "v1", &on), Confirmation::NotAsked);
        assert_eq!(read_confirmation(&state, 1000, "v1", &on.clone().with_leak_check(false, 50).with_leak_check(true, 60)), Confirmation::NotAsked);
        // An older build's unstamped word is no answer
        write_atomic(&file, br#"{"leakCheck":"confirmed"}"#).unwrap();
        assert_eq!(read_confirmation(&state, 1000, "v1", &on), Confirmation::NotAsked);
        assert!(confirmation_file(&state, 1000, "../account").is_none());
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn a_call_that_asks_nothing_is_held_back_and_what_the_server_offers_is_kept() {
        // Two asks of one kind in a row: the second waits, and another account or another kind does not
        assert!(wait_for(7001, "proof-finish", Duration::from_secs(60)).is_none());
        let wait = wait_for(7001, "proof-finish", Duration::from_secs(60)).unwrap();
        assert!(wait > Duration::from_secs(50));
        assert!(wait_for(7002, "proof-finish", Duration::from_secs(60)).is_none());
        assert!(wait_for(7001, "config", Duration::from_secs(60)).is_none());
        assert_eq!(slow_down(wait)["status"], json!(429));
        // The offer is kept for the connection it came from, and for no other
        assert!(cached_config(7003, "https://a|u1").is_none());
        keep_config(7003, "https://a|u1".to_string(), json!({"ok": true, "status": 200}));
        assert_eq!(cached_config(7003, "https://a|u1"), Some(json!({"ok": true, "status": 200})));
        assert!(cached_config(7003, "https://b|u1").is_none());
    }

    #[test]
    fn a_dismissals_context_is_a_day_for_a_breach_or_an_expiry_and_nothing_for_the_rest() {
        assert!(context_fits(Kind::CompromisedSite, "2024-02-29"));
        for bad in ["", "2024-2-29", "2024-13-01", "20240229", "2024-02-290", "2024-02-0x", " 2024-02-2"] {
            assert!(!context_fits(Kind::CompromisedSite, bad), "{bad:?}");
        }
        // An expiry is a day the calendar has: the finding's own context never is anything else
        for kind in [Kind::Expired, Kind::Expiring] {
            assert!(context_fits(kind, "2024-02-29") && context_fits(kind, "2026-12-31"));
            for bad in ["", "2023-02-29", "2026-04-31", "2024-13-01", "2024-00-10", "20240229", "2024-02-290", "2024-02-0x", " 2024-02-2", "2024/02/29"] {
                assert!(!context_fits(kind, bad), "{kind:?} {bad:?}");
            }
        }
        for kind in [Kind::Exposed, Kind::Reused, Kind::Weak, Kind::Unsecured, Kind::NoTwoStep, Kind::Old, Kind::HistoryReused, Kind::PasskeyAvailable, Kind::MissingFields] {
            assert!(context_fits(kind, ""), "{kind:?}");
            assert!(!context_fits(kind, "2024-02-29") && !context_fits(kind, "x"), "{kind:?}");
        }
    }
}
