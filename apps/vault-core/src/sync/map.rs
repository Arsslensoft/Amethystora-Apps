//! What a vault item is as a sync sees it: a value with its kind, id, name and meta (`Local`), the digest that tells a change on this
//! side, and what the list shows of an item without its secret.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::items::{Account, BackupService, OtpKind, Password, Secret, KIND_ACCOUNT, KIND_BACKUP_CODES, KIND_PASSWORD};
use crate::otpauth;
use crate::protocol::Approval;
use crate::seal;

/// A vault item as a run sees it
#[derive(Clone)]
pub struct Local {
    pub kind: String,
    pub id: String,
    pub name: String,
    pub meta: Value,
    pub approval: Approval,
    pub value: Value,
}

impl std::fmt::Debug for Local {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Local({}.{})", self.kind, self.id)
    }
}

/// Overwrites what a copy of an item holds, where it stands: a run's copies are not left for the allocator to free
pub fn wipe(local: &mut Local) {
    use zeroize::Zeroize;
    fn value(at: &mut Value) {
        match at {
            Value::String(text) => text.zeroize(),
            Value::Array(items) => items.iter_mut().for_each(value),
            Value::Object(object) => object.values_mut().for_each(value),
            _ => {}
        }
    }
    local.name.zeroize();
    value(&mut local.value);
    value(&mut local.meta);
}

/// Whether an item is in the vault's trash: kept, marked, and not synced as alive
pub fn deleted(local: &Local) -> bool {
    local.value.get("deletedAt").is_some_and(|at| !at.is_null())
}

/// What an item's content was at the last sync, to tell a change on this side
pub fn hash(local: &Local) -> String {
    let projection = match local.kind.as_str() {
        KIND_PASSWORD => password(local).map(|p| json!([p.title, p.username, p.address, p.password.as_str(), p.note.as_ref().map(Secret::as_str)])),
        KIND_ACCOUNT => account(local).and_then(|a| totp_text(&a)).map(|totp| json!([totp.as_str()])),
        KIND_BACKUP_CODES => codes(local).map(|c| json!([c.service_name, codes_text(&c).as_str()])),
        _ => Some(json!([local.name, local.meta, local.value])),
    };
    let text = Zeroizing::new(serde_json::to_vec(&projection.unwrap_or(Value::Null)).unwrap_or_default());
    seal::hex(&Sha256::digest(&text))
}

pub fn password(local: &Local) -> Option<Password> {
    serde_json::from_value(local.value.clone()).ok()
}

pub fn account(local: &Local) -> Option<Account> {
    serde_json::from_value(local.value.clone()).ok()
}

pub fn codes(local: &Local) -> Option<BackupService> {
    serde_json::from_value(local.value.clone()).ok()
}

/// What goes in an authenticator code's text: the `otpauth://` form, and Steam's own form
pub fn totp_text(account: &Account) -> Option<Secret> {
    match account.otp_kind() {
        OtpKind::Steam => Some(Secret::new(format!("steam://{}", account.secret.as_str()))),
        _ => otpauth::write_link(account),
    }
}

/// Backup codes as a note's text: one code a line, `[x] ` before a used one, then a blank line and the note
pub fn codes_text(service: &BackupService) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::new());
    for code in &service.codes {
        text.push_str(if code.used { "[x] " } else { "[ ] " });
        text.push_str(code.code.as_str());
        text.push('\n');
    }
    if let Some(note) = &service.note {
        text.push('\n');
        text.push_str(note.as_str());
    }
    let length = text.trim_end_matches('\n').len();
    text.truncate(length);
    text
}

/// Why an item has no form on the server
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmapped {
    Unreadable,
}

/// What the list shows of an item sync wrote: the fields `ops.md` gives each kind, and no secret
pub fn meta_of(kind: &str, value: &Value) -> Value {
    let mut meta = meta_without_trash(kind, value);
    // A tombstone says so in what `list` shows: the window does not have to read the value to tell it from an item
    if let (Some(at), Some(object)) = (value.get("deletedAt").filter(|at| !at.is_null()), meta.as_object_mut()) {
        object.insert("deletedAt".into(), at.clone());
    }
    meta
}

fn meta_without_trash(kind: &str, value: &Value) -> Value {
    match kind {
        KIND_PASSWORD => {
            let password: Option<Password> = serde_json::from_value(value.clone()).ok();
            password.map_or(Value::Null, |p| json!({"username": p.username, "address": p.address}))
        }
        KIND_ACCOUNT => {
            let Some(a) = serde_json::from_value::<Account>(value.clone()).ok() else { return Value::Null };
            let mut meta = json!({"type": a.otp_kind(), "issuer": a.issuer, "label": a.label, "algorithm": a.algorithm, "digits": a.digits, "period": a.period, "has_note": a.note.is_some(), "added_at": a.added_at});
            if let Some(counter) = a.counter {
                meta["counter"] = json!(counter);
            }
            for (name, value) in [("pinned", json!(a.pinned)), ("tags", json!(a.tags)), ("order", json!(a.order)), ("no_backup_codes", json!(a.no_backup_codes))] {
                if !value.is_null() {
                    meta[name] = value;
                }
            }
            meta
        }
        KIND_BACKUP_CODES => {
            let Some(c) = serde_json::from_value::<BackupService>(value.clone()).ok() else { return Value::Null };
            let used = c.codes.iter().filter(|code| code.used).count();
            let mut meta = json!({"service": c.service_name, "total": c.codes.len(), "used": used, "left": c.codes.len() - used, "low": crate::codes::is_low(&c), "has_note": c.note.is_some(), "added_at": c.added_at});
            for (name, value) in [("account", json!(c.account)), ("tags", json!(c.tags)), ("order", json!(c.order))] {
                if !value.is_null() {
                    meta[name] = value;
                }
            }
            meta
        }
        _ => Value::Null,
    }
}

/// The name the list shows
pub fn name_of(kind: &str, value: &Value) -> String {
    let name = match kind {
        KIND_PASSWORD => value.get("title").and_then(Value::as_str).unwrap_or("").to_string(),
        KIND_ACCOUNT => {
            let issuer = value.get("issuer").and_then(Value::as_str).unwrap_or("");
            let label = value.get("label").and_then(Value::as_str).unwrap_or("");
            if issuer.is_empty() { label.to_string() } else { issuer.to_string() }
        }
        KIND_BACKUP_CODES => value.get("serviceName").and_then(Value::as_str).unwrap_or("").to_string(),
        _ => String::new(),
    };
    let name: String = name.chars().filter(|c| !c.is_control()).take(256).collect();
    if name.trim().is_empty() { "-".to_string() } else { name }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::items::BackupCode;

    #[test]
    fn a_steam_code_has_its_own_form() {
        let steam = Account { kind: Some(OtpKind::Steam), issuer: "Steam".into(), secret: Secret::new("JBSWY3DPEHPK3PXP"), ..Account::default() };
        assert_eq!(totp_text(&steam).unwrap().as_str(), "steam://JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn backup_codes_are_one_code_a_line() {
        let mut service = BackupService { service_name: "Example".into(), note: Some(Secret::new("printed in 2026")), ..BackupService::default() };
        service.codes = vec![BackupCode::new("1111-2222"), BackupCode::new("3333-4444")];
        service.codes[1].mark_used(5);
        assert_eq!(codes_text(&service).as_str(), "[ ] 1111-2222\n[x] 3333-4444\n\nprinted in 2026");
    }
}
