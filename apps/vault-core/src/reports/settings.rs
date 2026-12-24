//! The reports' synced settings (contract section 7): one item of the kind `settings` an account, sealed like any item, that the
//! Kemlock apps, the web vault and this Vault read and merge alike. Per field, the later `changedAt` wins; on a tie, the value that
//! sends less over the network wins (`false` over `true`, the smaller number of days). Fields this version does not know are kept.
//!
//! What is not synced is the per-device confirmation of the Pwned Passwords check: it stays in this computer's own state, outside the
//! vault (so that a backup does not carry it either), and no device checks on another's say-so.

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::cmp_units;

/// The kind of the item, on the vault's side and on the server's
pub const KIND: &str = "settings";
/// What an earlier build kept this computer's Pwned Passwords confirmation in: an item of the first vault, which `vault-backup` and a
/// restore carried to another computer. Nothing reads or writes it now (the confirmation is a file of the service's state folder, beside
/// the vaults, named by the vault's id); the kind stays so that a list never shows one an earlier build left
pub const KIND_LOCAL: &str = "report-local";
pub const LOCAL_ID: &str = "device";
pub const DEFAULT_OLD_PASSWORD_DAYS: i64 = 365;

/// The id of an account's one settings item: the first 16 bytes of `SHA-256("kemlock-settings-v1|" + userId)`, as a version 8
/// UUID, so that two devices writing it first make one item and not two
pub fn item_id(user_id: &str) -> String {
    let digest = Sha256::digest(format!("kemlock-settings-v1|{user_id}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

/// The id with no server account: of this vault alone
pub fn local_item_id(vault_id: &str) -> String {
    item_id(&format!("local:{vault_id}"))
}

/// One setting: its value, when it was last changed, and what else its object holds
#[derive(Clone, Debug, PartialEq)]
pub struct Setting<T> {
    pub value: T,
    pub changed_at: i64,
    pub extra: Map<String, Value>,
}

impl<T> Setting<T> {
    fn new(value: T) -> Setting<T> {
        Setting { value, changed_at: 0, extra: Map::new() }
    }
}

/// The items' own spelling of a setting, in the order kemlock-core writes it, for comparing two of them
fn spelled(value: &Value, changed_at: i64, extra: &Map<String, Value>) -> String {
    let mut text = format!("{{\"value\":{value},\"changedAt\":{changed_at}");
    for (name, item) in extra {
        text.push_str(&format!(",{}:{item}", Value::String(name.clone())));
    }
    text.push('}');
    text
}

impl Setting<bool> {
    fn json(&self) -> Value {
        setting_json(json!(self.value), self.changed_at, &self.extra)
    }
    fn spelled(&self) -> String {
        spelled(&json!(self.value), self.changed_at, &self.extra)
    }
}

impl Setting<i64> {
    fn json(&self) -> Value {
        setting_json(json!(self.value), self.changed_at, &self.extra)
    }
    fn spelled(&self) -> String {
        spelled(&json!(self.value), self.changed_at, &self.extra)
    }
}

fn setting_json(value: Value, changed_at: i64, extra: &Map<String, Value>) -> Value {
    let mut object = Map::new();
    object.insert("value".into(), value);
    object.insert("changedAt".into(), json!(changed_at));
    for (name, item) in extra {
        object.insert(name.clone(), item.clone());
    }
    Value::Object(object)
}

fn extra_of(object: &Map<String, Value>, known: &[&str]) -> Map<String, Value> {
    object.iter().filter(|(name, _)| !known.contains(&name.as_str())).map(|(name, value)| (name.clone(), value.clone())).collect()
}

fn whole(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_f64().filter(|f| f.is_finite() && f.fract() == 0.0).map(|f| f as i64))
}

fn flag(value: Option<&Value>) -> Setting<bool> {
    match value.and_then(Value::as_object) {
        Some(object) if object.get("value").is_some_and(Value::is_boolean) => Setting {
            value: object["value"].as_bool().unwrap_or(false),
            changed_at: object.get("changedAt").and_then(whole).unwrap_or(0),
            extra: extra_of(object, &["value", "changedAt"]),
        },
        _ => Setting::new(false),
    }
}

fn days(value: Option<&Value>) -> Setting<i64> {
    match value.and_then(Value::as_object) {
        Some(object) if object.get("value").and_then(whole).is_some_and(|days| days >= 0) => Setting {
            value: object.get("value").and_then(whole).unwrap_or(DEFAULT_OLD_PASSWORD_DAYS),
            changed_at: object.get("changedAt").and_then(whole).unwrap_or(0),
            extra: extra_of(object, &["value", "changedAt"]),
        },
        _ => Setting::new(DEFAULT_OLD_PASSWORD_DAYS),
    }
}

/// The reports' settings: nothing is written until the person changes one, so a missing item is every field at its default
#[derive(Clone, Debug, PartialEq)]
pub struct ReportSettings {
    pub id: String,
    pub leak_check: Setting<bool>,
    pub list_refresh: Setting<bool>,
    pub old_password_days: Setting<i64>,
    pub extra: Map<String, Value>,
}

const KNOWN: [&str; 4] = ["id", "leakCheck", "listRefresh", "oldPasswordDays"];

impl ReportSettings {
    pub fn defaults(id: &str) -> ReportSettings {
        ReportSettings {
            id: id.to_string(),
            leak_check: Setting::new(false),
            list_refresh: Setting::new(false),
            old_password_days: Setting::new(DEFAULT_OLD_PASSWORD_DAYS),
            extra: Map::new(),
        }
    }

    /// An item's plaintext, or the defaults for what does not read
    pub fn from_json(value: &Value) -> ReportSettings {
        let Some(object) = value.as_object() else { return ReportSettings::defaults("") };
        ReportSettings {
            id: object.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
            leak_check: flag(object.get("leakCheck")),
            list_refresh: flag(object.get("listRefresh")),
            old_password_days: days(object.get("oldPasswordDays")),
            extra: extra_of(object, &KNOWN),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut object = Map::new();
        object.insert("id".into(), json!(self.id));
        object.insert("leakCheck".into(), self.leak_check.json());
        object.insert("listRefresh".into(), self.list_refresh.json());
        object.insert("oldPasswordDays".into(), self.old_password_days.json());
        for (name, item) in &self.extra {
            object.insert(name.clone(), item.clone());
        }
        Value::Object(object)
    }

    /// When any field last changed
    pub fn changed_at(&self) -> i64 {
        self.leak_check.changed_at.max(self.list_refresh.changed_at).max(self.old_password_days.changed_at)
    }

    /// With `leakCheck` set at `now`, if it is not that already
    pub fn with_leak_check(mut self, value: bool, now: i64) -> ReportSettings {
        if self.leak_check.value != value {
            self.leak_check.value = value;
            self.leak_check.changed_at = now;
        }
        self
    }

    pub fn with_list_refresh(mut self, value: bool, now: i64) -> ReportSettings {
        if self.list_refresh.value != value {
            self.list_refresh.value = value;
            self.list_refresh.changed_at = now;
        }
        self
    }

    pub fn with_old_password_days(mut self, value: i64, now: i64) -> ReportSettings {
        let value = value.max(0);
        if self.old_password_days.value != value {
            self.old_password_days.value = value;
            self.old_password_days.changed_at = now;
        }
        self
    }

    fn later_than(&self, other: &ReportSettings) -> bool {
        if self.changed_at() != other.changed_at() {
            return self.changed_at() > other.changed_at();
        }
        cmp_units(&self.to_json().to_string(), &other.to_json().to_string()) != std::cmp::Ordering::Less
    }

    /// Two copies as one, field by field
    pub fn merge(&self, other: &ReportSettings) -> ReportSettings {
        let (later, earlier) = if self.later_than(other) { (self, other) } else { (other, self) };
        let mut extra = earlier.extra.clone();
        extra.extend(later.extra.clone());
        ReportSettings {
            id: later.id.clone(),
            leak_check: pick(&self.leak_check, &other.leak_check, Setting::<bool>::spelled, |a, b| !*a && *b),
            list_refresh: pick(&self.list_refresh, &other.list_refresh, Setting::<bool>::spelled, |a, b| !*a && *b),
            old_password_days: pick(&self.old_password_days, &other.old_password_days, Setting::<i64>::spelled, |a, b| a < b),
            extra,
        }
    }
}

/// The later change wins; on a tie, the value that sends less; on a tie of that, the larger spelling
fn pick<T: Clone>(a: &Setting<T>, b: &Setting<T>, spelling: fn(&Setting<T>) -> String, sends_less: fn(&T, &T) -> bool) -> Setting<T> {
    if a.changed_at != b.changed_at {
        return if a.changed_at > b.changed_at { a.clone() } else { b.clone() };
    }
    if sends_less(&a.value, &b.value) {
        return a.clone();
    }
    if sends_less(&b.value, &a.value) {
        return b.clone();
    }
    if cmp_units(&spelling(a), &spelling(b)) != std::cmp::Ordering::Less { a.clone() } else { b.clone() }
}

/// What this computer alone decided (never synced): the Pwned Passwords check confirmed or declined here, and the dismissals of
/// findings on items the person may not change
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Confirmation {
    #[default]
    NotAsked,
    Confirmed,
    Declined,
}

impl Confirmation {
    pub fn name(self) -> &'static str {
        match self {
            Confirmation::NotAsked => "not-asked",
            Confirmation::Confirmed => "confirmed",
            Confirmation::Declined => "declined",
        }
    }

    pub fn from_name(name: &str) -> Option<Confirmation> {
        match name {
            "not-asked" => Some(Confirmation::NotAsked),
            "confirmed" => Some(Confirmation::Confirmed),
            "declined" => Some(Confirmation::Declined),
            _ => None,
        }
    }
}

/// What this computer stores of its answer (contract section 7): `{"choice": "confirmed" | "declined", "stamp": n}`, where `stamp` is
/// the synced `leakCheck.changedAt` at the moment of the answer
pub fn confirmation_json(confirmation: Confirmation, settings: &ReportSettings) -> Value {
    json!({"choice": confirmation.name(), "stamp": settings.leak_check.changed_at})
}

/// The answer a stored value is, given the settings as they are now: it counts only while its stamp is the current `leakCheck.changedAt`
/// and the switch is on, so that another device's turning the check off and on again asks this one again. A value that is not that JSON
/// (an older build stored `{"leakCheck": "confirmed"}`), has no whole `stamp` or has another `choice` is no answer.
pub fn confirmation_from_json(stored: &Value, settings: &ReportSettings) -> Confirmation {
    let choice = match stored.get("choice").and_then(Value::as_str) {
        Some("confirmed") => Confirmation::Confirmed,
        Some("declined") => Confirmation::Declined,
        _ => return Confirmation::NotAsked,
    };
    match stored.get("stamp").and_then(Value::as_i64) {
        Some(stamp) if settings.leak_check.value && stamp == settings.leak_check.changed_at => choice,
        _ => Confirmation::NotAsked,
    }
}

/// Whether the Pwned Passwords check may run now: the synced switch is on, and this device said yes. A switch turned off clears
/// the device's yes, which the caller writes (`Confirmation::NotAsked`).
pub fn leak_check_runs(settings: &ReportSettings, confirmation: Confirmation) -> bool {
    settings.leak_check.value && confirmation == Confirmation::Confirmed
}
