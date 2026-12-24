//! What a Login of the old server becomes in the vault: a password item, and, when it holds an authenticator code, an authenticator
//! account of its own. Cards, identities, notes, SSH keys and an organization's items are counted and left alone, and what is in the
//! trash there is not brought.

use serde::Serialize;
use serde_json::Value;

use super::cipher::{self, Content, Foreign, LOGIN};
use super::crypto::SymKey;
use crate::items::{Account, KIND_ACCOUNT, KIND_PASSWORD, OtpKind, Password, Secret};
use crate::otpauth;
use crate::protocol::Approval;
use crate::seal;
use crate::sync::map::{self, Local};
use crate::sync::merge::Write;

/// What a read found, by what became of each cipher
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// Logins the vault takes
    pub logins: usize,
    /// Cards, identities, notes, SSH keys, newer types and empty Logins
    pub left_alone: usize,
    /// An organization's: never read, never shown as the person's
    pub organization: usize,
    /// Items that were in the old server's trash
    pub trashed: usize,
    /// Items that did not read: damaged, a field that does not open, a format this client does not know
    pub unreadable: usize,
}

/// The items to add, and what became of the rest
pub struct Moved {
    pub writes: Vec<Write>,
    pub counts: Counts,
}

fn fresh() -> String {
    crate::items::new_id().unwrap_or_else(|_| seal::random_hex(16))
}

fn new_write(kind: &str, id: &str, value: Value) -> Write {
    Write { kind: kind.to_string(), id: id.to_string(), name: map::name_of(kind, &value), meta: map::meta_of(kind, &value), approval: Approval::WhileOpen, value }
}

/// A password item from a Login. An address no checksum proves is for showing, never for filling, until the person confirms it.
fn password_of(content: &Content, now_ms: i64, id: &str, uri_unproven: bool) -> Password {
    let mut password = Password { id: id.to_string(), added_at: now_ms, ..Password::default() };
    password.title = content.name.clone();
    password.username = content.username.clone().unwrap_or_default();
    password.address = content.uri.clone().unwrap_or_default();
    password.note = content.notes.clone().map(Secret::new);
    password.set_password(Secret::new(content.password.clone().unwrap_or_default()), now_ms);
    password.updated_at = Some(now_ms);
    // The reports count a login that came in by a move as imported (contract section 2): older breaches are the person's to see
    password.source = Some("vaultwarden".to_string());
    if uri_unproven && !password.address.is_empty() {
        password.unknown.0.insert("addressUnproven".into(), Value::Bool(true));
    }
    password
}

/// An authenticator account from a Login's `totp`: a link, Steam's form, or a bare base32 secret
fn account_of(content: &Content, now_ms: i64, id: &str) -> Option<Account> {
    let text = content.totp.as_deref()?;
    let mut account = match otpauth::read_link(text) {
        Some(mut account) => {
            if account.issuer.is_empty() && account.label.is_empty() {
                account.issuer = content.name.clone();
            }
            account
        }
        None => {
            let secret = crate::otp::canonical_secret(&crate::otp::normalize_typed(text))?;
            if secret.is_empty() || crate::otp::base32_decode(secret.as_str()).is_none() {
                return None;
            }
            Account { kind: Some(OtpKind::Totp), issuer: content.name.clone(), secret, ..Account::default() }
        }
    };
    account.id = id.to_string();
    account.added_at = now_ms;
    account.updated_at = Some(now_ms);
    Some(account)
}

/// The ciphers of a `/sync`, opened under the user key, as items to add. Nothing is written anywhere: this makes only values.
pub fn convert(ciphers: &[Value], user: &SymKey, now_ms: i64) -> Moved {
    let mut moved = Moved { writes: Vec::new(), counts: Counts::default() };
    for raw in ciphers {
        match cipher::sort(raw) {
            Ok(LOGIN) => {}
            Ok(_) | Err(Foreign::OtherType) | Err(Foreign::Withheld) => {
                moved.counts.left_alone += 1;
                continue;
            }
            Err(Foreign::Organization) => {
                moved.counts.organization += 1;
                continue;
            }
            Err(_) => {
                moved.counts.unreadable += 1;
                continue;
            }
        }
        let Ok(opened) = cipher::open_login(raw, user) else {
            moved.counts.unreadable += 1;
            continue;
        };
        if opened.deleted {
            moved.counts.trashed += 1;
            continue;
        }
        let content = &opened.content;
        // A Login with nothing in it is not an item to bring in
        if content.password.is_none() && content.username.is_none() && content.uri.is_none() && content.totp.is_none() && content.notes.is_none() {
            moved.counts.left_alone += 1;
            continue;
        }
        let written = moved.writes.len();
        let has_login = content.password.is_some() || content.username.is_some() || content.uri.is_some() || content.totp.is_none() || content.notes.is_some();
        if has_login {
            let id = fresh();
            moved.writes.push(new_write(KIND_PASSWORD, &id, serde_json::to_value(password_of(content, now_ms, &id, opened.uri_unproven)).unwrap_or_default()));
        }
        let id = fresh();
        if let Some(account) = account_of(content, now_ms, &id) {
            moved.writes.push(new_write(KIND_ACCOUNT, &id, serde_json::to_value(account).unwrap_or_default()));
        }
        // Nothing written for it is an item that could not be brought in, not one that was
        if moved.writes.len() == written {
            moved.counts.unreadable += 1;
        } else {
            moved.counts.logins += 1;
        }
    }
    moved
}

/// Whether the vault holds this item already, as the person's own: a password with the same title, user name, address and secret,
/// or an authenticator account with the same secret and issuer. A second move, or a vault that was filled by hand, adds nothing twice.
pub fn already_there(write: &Write, locals: &[Local]) -> bool {
    let same_kind = locals.iter().filter(|local| local.kind == write.kind && !map::deleted(local));
    match write.kind.as_str() {
        KIND_PASSWORD => {
            let Some(new) = serde_json::from_value::<Password>(write.value.clone()).ok() else { return false };
            same_kind.filter_map(map::password).any(|old| old.title == new.title && old.username == new.username && old.address == new.address && old.password.as_str() == new.password.as_str())
        }
        KIND_ACCOUNT => {
            let Some(new) = serde_json::from_value::<Account>(write.value.clone()).ok() else { return false };
            same_kind.filter_map(map::account).any(|old| old.secret.as_str() == new.secret.as_str() && old.issuer == new.issuer)
        }
        _ => false,
    }
}
