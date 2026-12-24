//! Move from Vaultwarden: the one-way, read-only move of a person's Logins from an old Vaultwarden server into the vault. The person gives
//! the old server's address, the account's email and master password (and a second step's code, or a new device's, when the server asks);
//! this signs in, reads `/api/sync`, opens each Login here with the account's key and hands back items for the vault to add. After that the
//! vault's items are the vault's own, and a Kemlock connection sends them like any other.
//!
//! It reads and never writes: the only requests are the prelogin, the password login with its second step, the two calls that send a
//! code, and `GET /api/sync`. Nothing is created, changed, trashed or deleted on the old server, and neither the password nor the account's
//! key is kept: they are in this call's stack and gone with it. Nothing here opens a socket or a file.

pub mod api;
pub mod cipher;
pub mod crypto;
#[cfg(any(test, feature = "fake-server"))]
pub mod fake;
pub mod items;
mod json;
#[cfg(test)]
mod tests;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::sync::address::Server;
use crate::sync::api::{Http, KdfProblem, Problem};
use crypto::{Kdf, SymKey};
use items::Moved;

/// How the master key is made. The service has Argon2 made in a child of its own, whose memory goes with it; a test makes it here.
pub type Derive<'a> = dyn Fn(&[u8], &str, &Kdf) -> Result<Zeroizing<[u8; 32]>, KdfProblem> + 'a;

/// What the person gave for one move
pub struct Ask<'a> {
    pub server: &'a Server,
    pub email: &'a str,
    pub password: &'a [u8],
    /// The number the person was shown and agreed to: the rounds of a PBKDF2 under 600,000, or the MiB of a large Argon2
    pub confirmed: Option<u32>,
    /// A second step: its provider number (0 an authenticator app, 1 an email's code) and the code
    pub two_factor: Option<(u8, &'a str)>,
    /// A new device's code
    pub new_device: Option<&'a str>,
    /// What the server knows this device by: any UUID, made for the move
    pub device: &'a str,
}

/// What the password gives, once the server's settings are checked and the person's confirmations are in
struct Prepared {
    kdf: Kdf,
    stretched: SymKey,
    hash: Zeroizing<String>,
}

/// Prelogin, the bounds, the person's confirmation of a low PBKDF2 or a large Argon2, and the KDF. Slow: off the loop.
fn prepare(http: &mut dyn Http, derive: &Derive<'_>, ask: &Ask<'_>) -> Result<Prepared, Problem> {
    let kdf = api::prelogin(http, ask.server, ask.email)?;
    if kdf.check().map_err(Problem::Kdf)? && ask.confirmed != Some(kdf.iterations) {
        return Err(Problem::KdfConfirm(kdf.iterations));
    }
    let memory = kdf.memory.unwrap_or(0);
    if kdf.kind == 1 && memory > crypto::bounds::ARGON2_CONFIRM_ABOVE_MIB && ask.confirmed != Some(memory) {
        return Err(Problem::KdfMemoryConfirm(memory));
    }
    let master = derive(ask.password, ask.email, &kdf).map_err(Problem::Kdf)?;
    let stretched = crypto::stretch(&master);
    let hash = crypto::master_hash(&master, ask.password);
    Ok(Prepared { kdf, stretched, hash })
}

/// Asks the old server to send the email code of a second step, or a new device's code again
pub fn send_code(http: &mut dyn Http, derive: &Derive<'_>, ask: &Ask<'_>, device_code: bool) -> Result<(), Problem> {
    let prepared = prepare(http, derive, ask)?;
    if device_code {
        api::resend_device_code(http, ask.server, ask.email, &prepared.hash)
    } else {
        api::send_email_code(http, ask.server, ask.email, &prepared.hash, ask.device)
    }
}

/// What `/sync` says of the account, before any cipher is read: the same account and key, and none of the newer encryption's signs
fn check_sync(sync: &Value, access: &str, email: &str, protected_key: &str) -> Result<(), Problem> {
    let profile = json::some(sync, "profile").ok_or(Problem::BadResponse)?;
    let id = json::text(profile, "id").filter(|id| crate::sync::api::is_uuid(id)).ok_or(Problem::BadResponse)?;
    if api::token_subject(access).is_some_and(|subject| !subject.eq_ignore_ascii_case(id)) {
        return Err(Problem::IdentityChanged);
    }
    if json::text(profile, "email").is_none_or(|text| crypto::normalize_email(text) != crypto::normalize_email(email)) {
        return Err(Problem::IdentityChanged);
    }
    if json::text(profile, "privateKey").is_some_and(|key| key.starts_with("7.")) {
        return Err(Problem::NewerEncryption);
    }
    for keys in [json::some(profile, "accountKeys"), json::some(sync, "accountKeys")].into_iter().flatten() {
        if json::some(keys, "signatureKeyPair").is_some() || json::some(keys, "securityState").is_some() {
            return Err(Problem::NewerEncryption);
        }
    }
    let decryption = json::some(sync, "userDecryption");
    if decryption.is_some_and(|d| json::some(d, "v2UpgradeToken").is_some()) {
        return Err(Problem::NewerEncryption);
    }
    match json::text(profile, "key") {
        Some(key) if key == protected_key => {}
        Some(key) if key.starts_with("7.") => return Err(Problem::NewerEncryption),
        _ => return Err(Problem::KeysChanged),
    }
    if let Some(unlock) = decryption.and_then(|d| json::some(d, "masterPasswordUnlock")) {
        for name in ["masterKeyEncryptedUserKey", "masterKeyWrappedUserKey"] {
            if json::text(unlock, name).is_some_and(|key| key != protected_key) {
                return Err(Problem::KeysChanged);
            }
        }
        if !crypto::salt_is_ours(json::text(unlock, "salt"), email) {
            return Err(Problem::SaltChanged);
        }
    }
    let ciphers = json::get(sync, "ciphers").and_then(Value::as_array).ok_or(Problem::BadResponse)?;
    if ciphers.iter().any(cipher::newer_encryption) {
        return Err(Problem::NewerEncryption);
    }
    Ok(())
}

/// Signs in to the old server, reads its `/sync`, and opens what the vault takes. The password hash goes to the server once, as at any login
/// there; the account's key is opened here and dropped when this returns.
pub fn read(http: &mut dyn Http, derive: &Derive<'_>, ask: &Ask<'_>, now_ms: i64) -> Result<Moved, Problem> {
    let prepared = prepare(http, derive, ask)?;
    let extra = api::Extra { two_factor: ask.two_factor, new_device: ask.new_device };
    let token = api::token(http, ask.server, ask.email, ask.device, &prepared.hash, &extra, &prepared.kdf)?;
    let user = api::unwrap_user_key(&token.protected_key, &prepared.stretched)?;
    let sync = api::sync(http, ask.server, &token.access)?;
    check_sync(&sync, &token.access, ask.email, &token.protected_key)?;
    let ciphers = json::get(&sync, "ciphers").and_then(Value::as_array).ok_or(Problem::BadResponse)?;
    Ok(items::convert(ciphers, &user, now_ms))
}
