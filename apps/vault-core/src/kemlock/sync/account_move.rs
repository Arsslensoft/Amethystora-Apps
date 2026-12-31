//! An account's move to the stronger sign-in (`opaque2-pq-spec.md` 4.10): after a password sign-in the server may grant it,
//! and the device registers a new password record for the same password, proves it opens the root key, and commits it. It is
//! done by itself and shows nothing: at the first thing that isn't as it should be, all of it is dropped and the account stays
//! as it was. The password, the root key, the Secret Key and the settings of the password's derivation stay as they are.

use serde_json::{Value, json};

use crate::kemlock::conv::{Uuid, b64_encode};
use crate::kemlock::keys::{password_wrap_key, unwrap_root_key, wrap_root_key};
use crate::kemlock::kx1::Kx1PublicKey;
use crate::kemlock::opaque2;
use crate::kemlock::{Key, RootKey, Secret, SecretKey};
use crate::sync::api::{Expired, NetFailure, Problem};

use super::api::{Answer, KemApi, Tokens, bytes_of};

/// What the password sign-in that was granted a move leaves for it: the key its record is bound with, and the server's key of
/// the active epoch, which the server's identity signed
#[derive(Clone)]
pub struct Material {
    pub move_key: Secret<64>,
    pub epoch: u32,
    pub server: Kx1PublicKey,
}

/// The account that moves
pub struct Moving<'a> {
    /// Trimmed and in lower case
    pub credential: &'a str,
    /// The password's input: the auth secret, or the master key of an account with no Secret Key
    pub password: &'a Key,
    pub master: &'a Key,
    pub secret_key: Option<&'a SecretKey>,
    pub root: &'a RootKey,
    pub id: &'a Uuid,
    pub key_version: u32,
}

/// Moves the account. True once the server holds the new record. A token that ran out is renewed once, which spends the refresh
/// token: `tokens` then holds the new ones.
pub fn run(api: &mut KemApi<'_>, tokens: &mut Tokens, grant: &str, material: &Material, account: &Moving<'_>) -> bool {
    moved(api, tokens, grant, material, account).is_some()
}

fn moved(api: &mut KemApi<'_>, tokens: &mut Tokens, grant: &str, material: &Material, account: &Moving<'_>) -> Option<()> {
    let Material { move_key, epoch, server } = material;
    let mut renewed = false;
    api.access = Some(tokens.access.clone());

    let (registration, request) = opaque2::registration_start(account.password, *epoch, account.credential, server).ok()?;
    let started = step(api, tokens, &mut renewed, "start", &json!({"grant": grant, "request": b64_encode(&request)})).ok()?;
    let started = started.json().ok()?;
    if started.get("epoch").and_then(Value::as_u64) != Some(u64::from(*epoch)) {
        return None;
    }
    let ticket = started.get("ticket").and_then(Value::as_str).filter(|ticket| ticket.len() <= 8192)?;
    let registered = opaque2::registration_finish(registration, account.password, server, &bytes_of(&started, "response").ok()?).ok()?;

    let wrap = password_wrap_key(account.master, account.secret_key, registered.export_key.as_bytes());
    let wrapped = wrap_root_key(account.root, &wrap, account.id, account.key_version, account.secret_key);
    // The record is tried before the server is asked to keep it
    let (trial, login_request) = opaque2::login_start(account.password, *epoch, account.credential, server).ok()?;
    let mac = opaque2::record_mac(move_key, *epoch, account.key_version, &registered.record, &wrapped);
    let prove = json!({"ticket": ticket, "upload": b64_encode(&registered.record), "wrappedRootKey": b64_encode(&wrapped), "keyVersion": account.key_version, "loginRequest": b64_encode(&login_request), "recordMac": b64_encode(mac.as_bytes())});
    let proved = step(api, tokens, &mut renewed, "prove", &prove).ok()?.json().ok()?;
    let pending = proved.get("pending").and_then(Value::as_str).filter(|pending| pending.len() <= 16 * 1024)?;
    let logged = opaque2::login_finish(&trial, account.password, server, &bytes_of(&proved, "loginResponse").ok()?).ok()?;
    let wrap = password_wrap_key(account.master, account.secret_key, logged.export_key.as_bytes());
    let opened = unwrap_root_key(&wrapped, &wrap, account.id, account.key_version, account.secret_key).ok()?;
    if opened != *account.root {
        return None;
    }

    let commit = json!({"pending": pending, "finalization": b64_encode(&logged.finalization)});
    match step(api, tokens, &mut renewed, "commit", &commit) {
        Ok(_) => Some(()),
        // No answer: the same commit once more, which the server takes
        Err(Some(Problem::Net(failure))) if failure != NetFailure::Cancelled => step(api, tokens, &mut renewed, "commit", &commit).ok().map(|_| ()),
        Err(_) => None,
    }
}

/// One step: a successful answer, or the problem when there was no answer
fn step(api: &mut KemApi<'_>, tokens: &mut Tokens, renewed: &mut bool, name: &'static str, body: &Value) -> Result<Answer, Option<Problem>> {
    loop {
        return match api.move_step(name, body) {
            Ok(answer) if answer.ok() => Ok(answer),
            Ok(_) => Err(None),
            Err(Expired::Token) if !*renewed => {
                *renewed = true;
                let fresh = api.refresh(&tokens.refresh).map_err(|_| None)?;
                api.access = Some(fresh.access.clone());
                *tokens = fresh;
                continue;
            }
            Err(Expired::Token) => Err(None),
            Err(Expired::Problem(problem)) => Err(Some(problem)),
        };
    }
}
