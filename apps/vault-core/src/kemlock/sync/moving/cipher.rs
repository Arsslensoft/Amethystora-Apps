//! One cipher of the old server's `/sync`, read: whether this client may read it at all, and what a Login holds once opened. Nothing
//! here makes or changes a cipher: the move only reads.

use serde_json::Value;

use super::crypto::{self, SymKey, Unreadable};
use super::json;
use crate::sync::api::is_uuid;

pub const LOGIN: u8 = 1;

/// Why a cipher is left alone: counted, never read for anything
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Foreign {
    Organization,
    /// A type this client does not know, or a card or an identity, which the vault has no kind for
    OtherType,
    Withheld,
    Damaged,
    /// A key or field that is not type 2
    OldFormat,
    /// A sealed blob of the newer format
    Sealed,
    /// More than any cipher of a person's is, or nested deeper
    TooBig,
}

/// The most a cipher's JSON may be, counting its strings and what holds them, and how deep it may nest. An honest cipher is a few KB
/// (ten thousand characters of notes are about fourteen).
const MOST_RAW: usize = 32 * 1024;
const MOST_DEPTH: usize = 16;

fn too_big(raw: &Value) -> bool {
    let mut size = 0usize;
    let mut stack: Vec<(&Value, usize)> = vec![(raw, 1)];
    while let Some((value, depth)) = stack.pop() {
        if depth > MOST_DEPTH {
            return true;
        }
        match value {
            Value::String(text) => size += text.len() + 2,
            Value::Array(items) => {
                size += 2 + items.len();
                stack.extend(items.iter().map(|item| (item, depth + 1)));
            }
            Value::Object(object) => {
                for (name, item) in object {
                    size += name.len() + 4;
                    stack.push((item, depth + 1));
                }
            }
            _ => size += 8,
        }
        if size > MOST_RAW {
            return true;
        }
    }
    false
}

/// The cipher's type if it is one this client may look at: a Login, a note or an SSH key item (the last two are counted and left
/// alone by the move)
pub fn sort(raw: &Value) -> Result<u8, Foreign> {
    if json::some(raw, "organizationId").is_some() {
        return Err(Foreign::Organization);
    }
    if json::some(raw, "partialData").is_some() {
        return Err(Foreign::Withheld);
    }
    if too_big(raw) {
        return Err(Foreign::TooBig);
    }
    if blob(raw) {
        return Err(Foreign::Sealed);
    }
    let kind = json::number(raw, "type").and_then(|n| u8::try_from(n).ok()).ok_or(Foreign::Damaged)?;
    if !(1..=5).contains(&kind) {
        return Err(Foreign::OtherType);
    }
    if json::text(raw, "id").is_none_or(|id| !is_uuid(id)) || json::text(raw, "name").is_none() {
        return Err(Foreign::Damaged);
    }
    if !every_string_is_type2(raw) {
        return Err(Foreign::OldFormat);
    }
    // Cards and identities have no kind in the vault
    if kind == 3 || kind == 4 {
        return Err(Foreign::OtherType);
    }
    Ok(kind)
}

/// A `data` that is a sealed blob of the newer format
fn blob(raw: &Value) -> bool {
    let Some(data) = json::some(raw, "data") else { return false };
    let parsed = match data {
        Value::String(text) => serde_json::from_str::<Value>(text).ok(),
        other => Some(other.clone()),
    };
    parsed.is_some_and(|data| json::get(&data, "format_version").is_some())
}

/// The EncStrings this client reads: each must be type 2, or the whole cipher is left alone
fn encrypted_strings(raw: &Value) -> Vec<&str> {
    let mut found = Vec::new();
    fn take<'a>(found: &mut Vec<&'a str>, value: Option<&'a Value>) {
        if let Some(Value::String(text)) = value {
            found.push(text.as_str());
        }
    }
    let mut take = |value| take(&mut found, value);
    for name in ["key", "name", "notes"] {
        take(json::get(raw, name));
    }
    if let Some(login) = json::some(raw, "login") {
        for name in ["username", "password", "totp"] {
            take(json::get(login, name));
        }
        for uri in json::get(login, "uris").and_then(Value::as_array).into_iter().flatten() {
            take(json::get(uri, "uri"));
            take(json::get(uri, "uriChecksum"));
        }
    }
    if let Some(ssh) = json::some(raw, "sshKey") {
        for name in ["privateKey", "publicKey", "keyFingerprint"] {
            take(json::get(ssh, name));
        }
    }
    for field in json::get(raw, "fields").and_then(Value::as_array).into_iter().flatten() {
        take(json::get(field, "name"));
        take(json::get(field, "value"));
    }
    for old in json::get(raw, "passwordHistory").and_then(Value::as_array).into_iter().flatten() {
        take(json::get(old, "password"));
    }
    found
}

fn every_string_is_type2(raw: &Value) -> bool {
    encrypted_strings(raw).iter().all(|text| text.starts_with("2."))
}

/// A sign of the newer encryption on a personal cipher: a blob, or a type 7 key or field
pub fn newer_encryption(raw: &Value) -> bool {
    if json::some(raw, "organizationId").is_some() {
        return false;
    }
    blob(raw) || encrypted_strings(raw).iter().any(|text| text.starts_with("7."))
}

/// What a Login holds that the vault takes, opened
#[derive(Clone, Default, PartialEq)]
pub struct Content {
    pub name: String,
    pub notes: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    /// The first URI, which the vault's one address is
    pub uri: Option<String>,
}

impl std::fmt::Debug for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Content(a login)")
    }
}

/// A Login, opened
pub struct Opened {
    pub content: Content,
    pub deleted: bool,
    /// The first URI had no checksum to prove it, on an item without its own key: display text, never a fill match
    pub uri_unproven: bool,
}

/// The key a cipher's fields are under: its own, exactly 64 bytes, or the user key on an item without one
pub fn key_of(raw: &Value, user: &SymKey) -> Result<SymKey, Unreadable> {
    match json::some(raw, "key") {
        Some(Value::String(wrapped)) => crypto::open_key(wrapped, user),
        Some(_) => Err(Unreadable),
        None => Ok(user.clone()),
    }
}

fn open_optional(raw: &Value, name: &str, key: &SymKey) -> Result<Option<String>, Unreadable> {
    match json::some(raw, name) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(crypto::open_text(text, key)?.to_string())),
        Some(_) => Err(Unreadable),
    }
}

/// Opens a Login. A field that does not open makes the whole item unreadable: never a blank that would be taken for the person's.
/// A URI whose checksum is wrong is tampering; on an item with its own key a missing one is too.
pub fn open_login(raw: &Value, user: &SymKey) -> Result<Opened, Unreadable> {
    if sort(raw).map_err(|_| Unreadable)? != LOGIN {
        return Err(Unreadable);
    }
    let key = key_of(raw, user)?;
    let has_key = json::some(raw, "key").is_some();
    let mut content = Content { name: open_optional(raw, "name", &key)?.ok_or(Unreadable)?, notes: open_optional(raw, "notes", &key)?, ..Content::default() };
    let mut uri_unproven = false;
    let login = json::some(raw, "login").ok_or(Unreadable)?;
    content.username = open_optional(login, "username", &key)?;
    content.password = open_optional(login, "password", &key)?;
    content.totp = open_optional(login, "totp", &key)?;
    for (at, uri) in json::get(login, "uris").and_then(Value::as_array).into_iter().flatten().enumerate() {
        let Some(text) = open_optional(uri, "uri", &key)? else { continue };
        match open_optional(uri, "uriChecksum", &key)? {
            Some(sum) if crypto::uri_checksum(&text).as_bytes() == sum.as_bytes() => {}
            Some(_) => return Err(Unreadable),
            None if has_key => return Err(Unreadable),
            None if at == 0 => uri_unproven = true,
            None => {}
        }
        if at == 0 {
            content.uri = Some(text);
        }
    }
    Ok(Opened { content, deleted: json::some(raw, "deletedDate").is_some(), uri_unproven })
}
