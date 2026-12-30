//! Logins a safe room offers (Amethystora-Apps' `safe-room`): read there out of another password manager's export, held here in memory for
//! the person who opened the room, and kept only once they say so on their own screen.
//!
//! The room's account may send an offer and nothing else (`Service::request`): it can list, read and change nothing. Whom it is for is
//! in a file only root writes, never in what the room says. The file itself is never parsed here, only finished logins, and each is
//! held to the same bounds as one a person types.

use std::collections::HashSet;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use amethystora_vault_core::items::{json_size, new_id, Password, KIND_PASSWORD, MAX_ITEM, MAX_NAME, MAX_NOTE, MAX_SECRET_CHARS, MAX_TAGS};
use amethystora_vault_core::protocol::{valid_name, Approval, Refusal};
use amethystora_vault_core::store::{NewItem, MAX_ITEMS};
use amethystora_vault_core::sync::map as sync_map;

use super::{extra_of, flag, flat, give_back, meta_fits, must_be_open, now_ms, number, refuse_with, vault_of};
use crate::outside::{say, Action};
use crate::peer::Peer;
use crate::service::{Next, Service};

/// How long an offer waits for its person, from when the last of it came
pub const LIFE: Duration = Duration::from_secs(10 * 60);
/// Written at once, so that the loop is held for only so long
const MOST_AT_ONCE: usize = 256;
const MOST_PARTS: u64 = 256;
/// Names given in one answer, which has a largest size: the window shows how many there are, and these
const MOST_SHOWN: usize = 200;
/// Everything one offer holds
const MOST_BYTES: usize = 16 * 1024 * 1024;

/// The safe room, as this computer has it
#[derive(Default)]
pub struct Door {
    /// The room's own account, or none on an image without one
    pub uid: Option<u32>,
    /// Whose room is open: a file root writes
    pub person: PathBuf,
}

impl Door {
    pub fn of_this_computer() -> Door {
        // SAFETY: a constant name, and one field read at once; nothing else of this process asks for an account yet
        let uid = unsafe {
            let entry = libc::getpwnam(c"amethystora-safe-room".as_ptr());
            if entry.is_null() { None } else { Some((*entry).pw_uid) }
        };
        Door { uid: uid.filter(|uid| *uid != 0), person: "/run/amethystora-safe-room/person".into() }
    }

    fn person_now(&self) -> Option<u32> {
        std::fs::read_to_string(&self.person).ok()?.trim().parse().ok()
    }
}

/// What a room is sending, until its last part
#[derive(Default)]
struct Coming {
    logins: Vec<Password>,
    /// Those that could not be taken as they were sent
    unfit: u64,
    bytes: usize,
    parts: u64,
}

pub struct Offer {
    /// Whole, and waiting for the person
    logins: Vec<Password>,
    unfit: u64,
    bytes: usize,
    coming: Option<Coming>,
    /// When the last of what waits came. A question is about what was there when it was asked, so this names it too.
    began: Instant,
    /// The vault the person said yes to, and how often it had closed by then: a yes ends with the vault it was for
    accepted: Option<(String, u64)>,
    added: u64,
    same: u64,
}

impl Offer {
    fn empty() -> Offer {
        Offer { logins: Vec::new(), unfit: 0, bytes: 0, coming: None, began: Instant::now(), accepted: None, added: 0, same: 0 }
    }

    /// What has come joins what waits, which a second file from a room must not push out. The same login twice is one.
    fn join(&mut self, coming: Coming) {
        let mut known: HashSet<[u8; 32]> = self.logins.iter().map(fingerprint).collect();
        self.logins.extend(coming.logins.into_iter().filter(|login| known.insert(fingerprint(login))));
        self.unfit += coming.unfit;
        self.bytes += coming.bytes;
        self.began = Instant::now();
        // A yes was for what was there then
        self.accepted = None;
        (self.added, self.same) = (0, 0);
    }

    pub fn ends(&self) -> Instant {
        self.began + LIFE
    }
}

/// A login from the room, bounded as the window's form bounds one, with only the fields an export can fill
fn taken(value: &Value) -> Option<Password> {
    let sent: Password = serde_json::from_value(value.clone()).ok()?;
    let fits = !sent.password.is_empty()
        && sent.password.as_str().chars().count() <= MAX_SECRET_CHARS
        && valid_name(&sent.title)
        && sent.username.len() <= MAX_NAME
        && sent.address.len() <= MAX_NAME
        && !sent.username.chars().chain(sent.address.chars()).any(char::is_control)
        && sent.note.as_ref().is_none_or(|note| note.as_str().len() <= MAX_NOTE)
        && sent.tags.as_ref().is_none_or(|tags| tags.len() <= MAX_TAGS && tags.iter().all(|tag| valid_name(tag)));
    fits.then(|| Password { title: sent.title, username: sent.username, address: sent.address, password: sent.password, note: sent.note, tags: sent.tags, source: Some("csv".into()), ..Password::default() })
}

fn fingerprint(login: &Password) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in [login.address.as_str(), &login.username, login.password.as_str()] {
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part.as_bytes());
    }
    hash.finalize().into()
}

/// The room's one operation: a part of an offer. The first starts sending again; what waits already stays until the last has come, and then too.
pub fn put(service: &mut Service, body: &Value) -> Result<Next, Refusal> {
    let person = service.room.person_now().filter(|uid| service.has_session(*uid)).ok_or(Refusal::Refused)?;
    let part = number(body, "part", 0..=MOST_PARTS)?.ok_or(Refusal::BadRequest)?;
    let last = flag(body, "last")?.unwrap_or(false);
    let logins = body.get("logins").and_then(Value::as_array).filter(|list| list.len() <= MAX_ITEMS).ok_or(Refusal::BadRequest)?;
    let offer = service.offers.entry(person).or_insert_with(Offer::empty);
    if part == 0 {
        offer.coming = Some(Coming::default());
    }
    let coming = offer.coming.as_mut().filter(|coming| coming.parts == part).ok_or(Refusal::Refused)?;
    coming.parts += 1;
    for value in logins {
        let size = json_size(value);
        if offer.logins.len() + coming.logins.len() >= MAX_ITEMS || offer.bytes + coming.bytes + size > MOST_BYTES {
            // What waits already is not lost for it
            offer.coming = None;
            if offer.logins.is_empty() {
                service.offers.remove(&person);
            }
            give_back();
            return Err(Refusal::TooLarge);
        }
        match taken(value).filter(|_| size <= MAX_ITEM) {
            Some(login) => {
                coming.bytes += size;
                coming.logins.push(login);
            }
            None => coming.unfit += 1,
        }
    }
    let answer = if last {
        let unfit = coming.unfit;
        if let Some(coming) = offer.coming.take() && !coming.logins.is_empty() {
            offer.join(coming);
        }
        json!({"ok": true, "held": offer.logins.len(), "unfit": unfit})
    } else {
        json!({"ok": true, "held": coming.logins.len(), "unfit": coming.unfit})
    };
    if last && offer.logins.is_empty() {
        service.offers.remove(&person);
    }
    Ok(Next::Answer(answer))
}

fn waiting(service: &Service, uid: u32) -> Option<&Offer> {
    service.offers.get(&uid).filter(|offer| !offer.logins.is_empty())
}

/// How many wait for this account
pub fn count(service: &Service, uid: u32) -> usize {
    waiting(service, uid).map_or(0, |offer| offer.logins.len())
}

/// How many wait, which any program of the account may know, and with the vault open the names, as `list` gives a login's
pub fn show(service: &mut Service, peer: &Rc<Peer>, body: &Value) -> Result<Next, Refusal> {
    let uid = peer.uid;
    let names = flag(body, "names")?.unwrap_or(false);
    if names {
        must_be_open(service, uid)?;
    }
    let Some(offer) = waiting(service, uid) else { return Ok(Next::Answer(json!({"ok": true, "count": 0}))) };
    let mut answer = json!({"ok": true, "count": offer.logins.len(), "unfit": offer.unfit, "seconds_left": offer.ends().saturating_duration_since(Instant::now()).as_secs()});
    if names {
        answer["logins"] = offer.logins.iter().take(MOST_SHOWN).map(|login| json!([login.title, login.username, login.address])).collect();
    }
    Ok(Next::Answer(answer))
}

/// Not wanted: wiped, and nobody is asked, since nothing of the vault's goes
pub fn drop(service: &mut Service, peer: &Rc<Peer>, _: &Value) -> Result<Next, Refusal> {
    service.offers.remove(&peer.uid);
    give_back();
    Ok(Next::ok())
}

/// The first time asks the person, for all of them at once. Each call then writes some, until `left` is 0.
pub fn take(service: &mut Service, peer: &Rc<Peer>, body: &Value) -> Result<Next, Refusal> {
    let uid = peer.uid;
    must_be_open(service, uid)?;
    let vault = vault_of(body)?;
    let several = service.open_stores(uid).count() > 1;
    let store = service.open_store(uid, vault.as_deref())?;
    let (target, name) = (store.id().to_string(), store.meta.name.clone());
    let closes = service.closes_so_far(uid);
    // Not a no: the window says so, or its button would do nothing
    let Some(offer) = waiting(service, uid) else { return Ok(refuse_with("offer-gone", None)) };
    if offer.accepted.as_ref().is_some_and(|(accepted, then)| *accepted == target && *then == closes) {
        return Ok(flat(some(service, uid, &target)));
    }
    let (count, began) = (offer.logins.len().to_string(), offer.began);
    // With one vault open there is nothing to tell apart
    let (sentence, name) = if several { (say::TAKE_OFFER_INTO, name) } else { (say::TAKE_OFFER, String::new()) };
    Ok(Next::approve_with(Action::Use, sentence, &count, &name, move |service, peer| {
        // The offer the question was about, not one that came while it was up
        if waiting(service, peer.uid).is_none_or(|offer| offer.began != began) {
            return refuse_with("offer-gone", None);
        }
        flat(leave_out_same(service, peer.uid, &target).and_then(|()| some(service, peer.uid, &target)))
    }))
}

/// Logins the vault holds already, address, username and password alike, are not added twice. Compared only after the yes: before it,
/// the answer would tell a program whether a password it guessed is in the vault.
fn leave_out_same(service: &mut Service, uid: u32, target: &str) -> Result<(), Next> {
    let closes = service.closes_so_far(uid);
    let store = service.store_of(uid, target).map_err(Next::refuse)?;
    let ids: Vec<String> = store.entries().filter(|entry| entry.kind == KIND_PASSWORD).map(|entry| entry.id.clone()).collect();
    let places = MAX_ITEMS.saturating_sub(store.entries().count());
    let mut known: HashSet<[u8; 32]> = ids.iter().filter_map(|id| serde_json::from_value::<Password>(store.get(KIND_PASSWORD, id).ok()?).ok()).filter(|login| login.deleted_at.is_none()).map(|login| fingerprint(&login)).collect();
    let offer = service.offers.get_mut(&uid).ok_or_else(|| Next::refuse(Refusal::Refused))?;
    let before = offer.logins.len();
    offer.logins.retain(|login| known.insert(fingerprint(login)));
    offer.same = (before - offer.logins.len()) as u64;
    // All of them or none, rather than as many as there is room for and then a failure
    if offer.logins.len() > places {
        return Err(Next::refuse(Refusal::TooLarge));
    }
    offer.accepted = Some((target.to_string(), closes));
    Ok(())
}

fn some(service: &mut Service, uid: u32, target: &str) -> Result<Next, Next> {
    let gone = || Next::refuse(Refusal::Refused);
    let failed = || Next::refuse(Refusal::Failed);
    let offer = service.offers.get(&uid).ok_or_else(gone)?;
    let now = now_ms();
    let mut written = Vec::new();
    for login in offer.logins.iter().take(MOST_AT_ONCE) {
        let id = new_id().map_err(|_| failed())?;
        let login = Password { id: id.clone(), added_at: now, updated_at: Some(now), ..login.clone() };
        let mut meta = json!({"username": login.username, "address": login.address, "note": login.note.is_some(), "tags": login.tags.clone().unwrap_or_default()});
        if !meta_fits(&meta) {
            // Tags are in the login itself too
            meta["tags"] = json!([]);
        }
        let value = serde_json::to_value(&login).map_err(|_| failed())?;
        written.push((id, sync_map::name_of(KIND_PASSWORD, &value), meta, value));
    }
    let touched: Vec<(&str, &str)> = written.iter().map(|(id, ..)| (KIND_PASSWORD, id.as_str())).collect();
    let extra = written.iter().map(|(_, name, meta, value)| extra_of(name, meta, value)).sum();
    service
        .write_many_in(uid, target, &touched, extra, |store| store.put_many(written.iter().map(|(id, name, meta, value)| NewItem { kind: KIND_PASSWORD, id, name, meta, approval: Approval::WhileOpen, value })))
        .map_err(Next::trouble)?;
    let offer = service.offers.get_mut(&uid).ok_or_else(gone)?;
    offer.logins.drain(..written.len());
    offer.added += written.len() as u64;
    let left = offer.logins.len();
    offer.bytes = if left == 0 { 0 } else { offer.bytes };
    let answer = Next::Answer(json!({"ok": true, "added": offer.added, "same": offer.same, "left": left, "vault": target}));
    if left == 0 && offer.coming.is_none() {
        service.offers.remove(&uid);
        give_back();
    }
    Ok(answer)
}
