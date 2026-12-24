//! The Vault's items as a report's input, and a dismissal as a change to an item. The input is made from the logins the service holds
//! (never from what a program sent), so the passwords stay in the service and only the findings, which name items and say nothing of
//! a password beyond its strength, leave it.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value, json};

use super::domain::{Psl, registrable_of_address};
use super::expiry::{expires_at_of_date, utc_date_of};
use super::settings::ReportSettings;
use super::{cmp_units, Dated, Dismissal, Finding, InputSettings, Kind, ReportData, ReportInput, ReportLogin, Uri};
use crate::items::{Account, Password, Secret};
use crate::protocol::{KIND_CERTIFICATE, KIND_KEY};

/// The entries of a `healthIgnore` that read: an entry that does not is left out
pub fn dismissals_from(entries: Option<&Map<String, Value>>) -> BTreeMap<String, Dismissal> {
    let mut found = BTreeMap::new();
    for (kind, value) in entries.into_iter().flatten() {
        let Some(at) = value.get("at").and_then(whole) else { continue };
        let context = value.get("context").and_then(Value::as_str).unwrap_or("").to_string();
        found.insert(kind.clone(), Dismissal { at, context });
    }
    found
}

/// The entries a login's `healthIgnore` holds that read
pub fn dismissals_of(password: &Password) -> BTreeMap<String, Dismissal> {
    dismissals_from(password.health_ignore.as_ref())
}

fn whole(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_f64().filter(|f| f.is_finite()).map(|f| f.round() as i64))
}

/// What a dismissal of `finding` at `now` writes: the finding's context, and for a reuse group the ids it was made for
pub fn dismissal_for(finding: &Finding, now: i64) -> Dismissal {
    Dismissal { at: now, context: if finding.kind == Kind::Reused { finding.item_ids.join(",") } else { finding.context.clone() } }
}

/// A dated item's `healthIgnore` entry written (`expired` and `expiring`, contract section 6) into its value, where `healthIgnore` is the
/// Kemlock item's own key, so that sync carries it as it carries a login's. The value is a key's or a certificate's.
pub fn dismiss_dated(value: &mut Value, finding: &Finding, now: i64) {
    let entry = dismissal_for(finding, now);
    let Some(object) = value.as_object_mut() else { return };
    let entries = object.entry("healthIgnore").or_insert_with(|| json!({}));
    if let Some(entries) = entries.as_object_mut() {
        entries.insert(finding.kind.name().to_string(), json!({"at": entry.at, "context": entry.context}));
    }
}

/// Takes the dismissal of `finding`'s kind off a dated item's value, and says whether there was one. An empty map stays, not none, so that
/// sync takes the key off the server's copy too.
pub fn restore_dated(value: &mut Value, finding: &Finding) -> bool {
    value.get_mut("healthIgnore").and_then(Value::as_object_mut).is_some_and(|entries| entries.remove(finding.kind.name()).is_some())
}

/// Dismisses `finding` on a login it names: its `healthIgnore` entry, and for `noTwoStep` the older `codeWarning: false` as well, so
/// that a client that does not read `healthIgnore` honours it
pub fn dismiss(password: &mut Password, finding: &Finding, now: i64) {
    let entry = dismissal_for(finding, now);
    let entries = password.health_ignore.get_or_insert_with(Default::default);
    entries.insert(finding.kind.name().to_string(), json!({"at": entry.at, "context": entry.context}));
    if finding.kind == Kind::NoTwoStep {
        password.code_warning = Some(false);
    }
    password.updated_at = Some(now);
}

/// Takes the dismissal of `finding`'s kind back. The older `codeWarning: false` goes to `true`, which is what the Kemlock apps read as
/// no dismissal.
pub fn restore(password: &mut Password, finding: &Finding, now: i64) {
    let mut changed = false;
    if let Some(entries) = password.health_ignore.as_mut() {
        // An empty map, not none, when the last goes: sync then takes the key off the server's copy too
        changed = entries.remove(finding.kind.name()).is_some();
    }
    if finding.kind == Kind::NoTwoStep && password.code_warning == Some(false) {
        password.code_warning = Some(true);
        changed = true;
    }
    if changed {
        password.updated_at = Some(now);
    }
}

/// Whether an authenticator account is this login's: the Vault has no two-way link, so a login has a code when it names one
/// (`accountId`, the Kemlock app's link) or an account's issuer is exactly the login's registrable domain or its first label
/// (`github.com` or `github` for a login at `github.com`), without regard to case. **A heuristic**: a login whose code has another
/// name is reported as having none, and can be dismissed; one that only looks alike ("Mail" and "Gmail", a label that starts with the
/// login's title) is not taken for a link. An account in the trash is none.
fn has_code(password: &Password, domains: &[String], accounts: &[Account]) -> bool {
    if password.account_id.as_deref().is_some_and(|id| !id.is_empty()) {
        return true;
    }
    let mut names: Vec<String> = Vec::new();
    for domain in domains {
        names.push(domain.clone());
        names.push(domain.split('.').next().unwrap_or("").to_string());
    }
    names.retain(|name| name.chars().count() >= 3);
    accounts.iter().filter(|account| account.deleted_at.is_none()).any(|account| {
        let issuer = account.issuer.trim().to_lowercase();
        !issuer.is_empty() && names.contains(&issuer)
    })
}

/// A login of the vault as the engine reads it
pub fn report_login(password: &Password, accounts: &[Account], psl: &Psl) -> ReportLogin {
    let uris = if password.address.trim().is_empty() { Vec::new() } else { vec![Uri { uri: password.address.clone(), match_kind: None }] };
    let mut domains: Vec<String> = registrable_of_address(psl, &password.address).into_iter().collect();
    // Ascending by UTF-16 code unit, which is the contract's order (and not UTF-8 bytes', which differ above the basic plane)
    domains.sort_by(|a, b| cmp_units(a, b));
    domains.dedup();
    let mut health_ignore = dismissals_of(password);
    // The older dismissal of "no one-time code linked" counts, from when nobody wrote a time down
    if password.code_warning == Some(false) && !health_ignore.contains_key("noTwoStep") {
        health_ignore.insert("noTwoStep".to_string(), Dismissal { at: 0, context: String::new() });
    }
    // What the password dates from: its own key, else when the newest of its old passwords stopped being the one in use
    let changed = password.password_changed_at.or_else(|| password.history.first().map(|old| old.changed_at)).filter(|at| *at > 0);
    ReportLogin {
        id: password.id.clone(),
        name: password.title.clone(),
        username: password.username.clone(),
        password: Some(password.password.clone()).filter(|secret: &Secret| !secret.is_empty()),
        hidden_password: false,
        uris,
        has_code: has_code(password, &domains, accounts),
        domains,
        password_changed_at: changed,
        added_at: Some(password.added_at).filter(|at| *at > 0),
        imported: password.source.as_deref().is_some_and(|source| source != "autofill"),
        linked_passkey_ids: Vec::new(),
        // The five the login keeps, as the report's `historyReused` reads them
        previous_passwords: password.history.iter().map(|old| old.password.clone()).collect(),
        // The Vault does not pin a login
        pinned: false,
        health_ignore,
        // The Vault has no item it may not change, so no dismissal of this computer's own
        local_ignore: BTreeMap::new(),
    }
}

/// A key or a certificate of the vault as the report's `expiring` list has it, or none when it has no expiry (contract sections 2 and 11).
/// `meta` and `value` are those of the item, `kind` is `key` or `certificate`.
///
/// Both are `sshKey`, the contract's type for every key that is not a PGP key (the Vault holds no PGP key, no card and no identity): a
/// key's expiry is the `expiresOn` a Kemlock client set (a `YYYY-MM-DD`, the last UTC day it is valid), and a certificate's is its `not_after`, to the
/// second, and the UTC day that falls on is what it is synced as `expiresOn` and the context of its findings (none for one a renewal replaced). An AES key is a note to the Kemlock apps, with no expiry.
pub fn dated_item(kind: &str, id: &str, meta: &Value, value: &Value) -> Option<Dated> {
    let expires_at = match kind {
        KIND_KEY if value.get("type").and_then(Value::as_str) != Some("aes-256") => expires_at_of_date(value.get("expiresOn")?.as_str()?)?,
        KIND_CERTIFICATE => certificate_expires_at(meta)?,
        _ => return None,
    };
    Some(Dated { id: id.to_string(), kind: "sshKey".to_string(), expires_at, pinned: false, health_ignore: dismissals_from(value.get("healthIgnore").and_then(Value::as_object)), local_ignore: BTreeMap::new() })
}

/// When a certificate ends, in epoch milliseconds: its own `not_after` (seconds, from the item's `meta`), to the second, so that one that
/// has ended is expired at once and not at the end of its day. None for one that a renewal replaced (`renewed_by`): its successor is the
/// one to watch, as the newer of two passports is.
pub fn certificate_expires_at(meta: &Value) -> Option<i64> {
    if meta.get("renewed_by").is_some_and(|by| !by.is_null()) {
        return None;
    }
    meta.get("not_after")?.as_i64().filter(|at| *at > 0)?.checked_mul(1000)
}

/// The `expiresOn` of a certificate: the UTC day of its `not_after`, which is also the `context` of its findings
pub fn certificate_expires_on(meta: &Value) -> Option<String> {
    certificate_expires_at(meta).map(utc_date_of)
}

/// What a report needs, from the logins and codes of the first vault, and its keys and certificates with an expiry (`dated`, from
/// `dated_item`). Trashed logins are not reported. (The Vault has no spaces, so there is no read-only item that would keep a dismissal on
/// this computer alone.)
#[allow(clippy::too_many_arguments)]
pub fn report_input(logins: &[Password], accounts: &[Account], dated: Vec<Dated>, settings: &ReportSettings, pwned: HashMap<String, u64>, data: ReportData, now: i64, psl: &Psl) -> ReportInput {
    let mut input = ReportInput::default();
    input.now = now;
    input.expiring = dated;
    input.settings = InputSettings { old_password_days: settings.old_password_days.value };
    input.logins = logins.iter().filter(|password| password.deleted_at.is_none()).map(|password| report_login(password, accounts, psl)).collect();
    input.pwned = pwned;
    input.data = data;
    // The Vault can't see the person's passkeys (they live in a Kemlock app or a browser), so it can't say that none is held: with the
    // list of sites that offer one left out, `passkeyAvailable` never fires here, rather than for every login on a site in the list
    input.data.passkey_sites.clear();
    input
}
