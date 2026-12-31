//! Signing in to Kemlock Server (`spec-protocol.md` 2, `opaque2-pq-spec.md` 4): Argon2id, then `opaque1` or `opaque2` on a
//! server that offers both at once, the second steps a desktop can do headlessly, and the account's keys opened and checked at
//! the end. What a connection keeps comes out as a `KemlockState`.
//!
//! What is remembered of a server (`Memory`) is the caller's to keep, and is updated whatever the sign-in comes to. Nothing else
//! is kept here: a failure leaves nothing behind, and the master password is never an argument past `derive`.

use std::cell::RefCell;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::kemlock::bundle;
use crate::kemlock::conv::{Uuid, b64_decode, b64_encode};
use crate::kemlock::device_proof::SecondKey;
use crate::kemlock::keys::{auth_secret, password_wrap_key, unwrap_root_key};
use crate::kemlock::kx1::Kx1PublicKey;
use crate::kemlock::master::{Confirm, KdfParams};
use crate::kemlock::sig2::Sig2PublicKey;
use crate::kemlock::{Key, RootKey, Secret, SecretKey, opaque, opaque2};
use crate::sync::address::Server;
use crate::sync::api::{self, Expired, Http, KdfProblem, NetFailure, Problem};

use super::account::{self, Account};
use super::account_move::{self, Material, Moving};
use super::api::{Identity, KemApi, SignInFinished, SignInStarted, SignedIn, Tokens, read_config, same_domain};
use super::dpop::DpopKey;
use super::second;
use super::state::KemlockState;
use super::{CLIENT_FEATURES, DEVICE_KIND, DEVICE_NAME, word};

/// Argon2id, made where the service wants it made (a child of its own): the typed password, the account's salt and the settings
pub type Derive<'a> = dyn Fn(&str, &[u8], &KdfParams) -> Result<Key, Problem> + 'a;

/// What this vault remembers of a server and of an account on it, with nothing secret in it. It outlives the connection:
/// nothing takes any of it away but the person (`opaque2-pq-spec.md` 4.5 and 4.11)
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memory {
    /// The server's identity key (base64url), kept for its address
    pub identity: Option<String>,
    /// This account signed in with the stronger sign-in: the older one is not asked for again
    pub strong: bool,
    /// The account's signing keys were of the stronger kind: older ones are not accepted again
    pub sig2: bool,
    /// The newest keys seen of each account, by its id (`crypto.md`, "Going back to older keys")
    pub keys: BTreeMap<String, KeyMark>,
    /// The person chose to go on with older keys: what the server hands out now replaces what is remembered
    #[serde(skip)]
    pub older_keys_accepted: bool,
}

/// The keys of an account as they were seen: their version, and the fingerprint of their bundle in hex
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMark {
    pub version: u32,
    pub fingerprint: String,
}

impl KeyMark {
    pub fn of(version: u32, public_bundle: &[u8]) -> KeyMark {
        KeyMark { version, fingerprint: crate::seal::hex(&bundle::fingerprint(public_bundle)) }
    }
}

impl Memory {
    /// Holds the keys of an opened account against the newest seen, then keeps them as the newest. Older ones, or other ones
    /// under the same version, are refused unless the person chose to go on. The first ones seen are taken as they are
    fn see_keys(&mut self, account: &str, version: u32, public_bundle: &[u8], sig2: bool) -> Result<(), Problem> {
        let served = KeyMark::of(version, public_bundle);
        let older = self.keys.get(account).is_some_and(|newest| version < newest.version || (version == newest.version && served.fingerprint != newest.fingerprint));
        if (older || (self.sig2 && !sig2)) && !self.older_keys_accepted {
            return Err(Problem::Kemlock(word::KEYS_OLDER));
        }
        self.sig2 = sig2;
        self.keys.insert(account.to_string(), served);
        Ok(())
    }
}

/// A second step the person gave: `totp` or `recovery` and its code, or, for a login that kept what it needed
/// (`finish_pending`), `email` or `webauthn` (the key's answer, `second::key_answer`)
pub struct Second<'a> {
    pub method: &'a str,
    pub code: &'a str,
}

pub struct Attempt<'a> {
    pub server: &'a Server,
    /// Trimmed and in lower case
    pub email: &'a str,
    pub password: &'a str,
    /// The account's Secret Key, typed or kept from an earlier sign-in; none for an account without one. This client decides
    /// by it alone what it sends, never by what the server says of the account
    pub secret_key: Option<&'a SecretKey>,
    /// What the person agreed to be made of a key under Kemlock's defaults or over 256 MiB: `confirm_token` of the settings
    pub confirmed: Option<u32>,
    pub second: Option<Second<'a>>,
    /// Start a second step that has to be asked of the server first (the email's code, a security key's request), and
    /// keep what the login holds until the person gives its answer
    pub start: Option<Start>,
    /// The settings of an earlier sign-in to this account: asking for less is refused
    pub pinned: Option<KdfParams>,
    /// The device id an earlier sign-in was given
    pub device_id: Option<&'a str>,
    pub dpop: &'a DpopKey,
    /// What is remembered of this server and account, updated as the sign-in learns it
    pub memory: &'a RefCell<Memory>,
}

/// A second step that starts with a request of the server
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    Email,
    Webauthn,
}

/// What the person confirms for these settings: a heavy key by its memory, a weak one by memory and passes together
pub fn confirm_token(confirm: Confirm) -> u32 {
    match confirm {
        Confirm::Heavy { memory_mib } => memory_mib,
        Confirm::Weak { memory_mib, iterations } => (memory_mib << 8 | iterations & 0xff) | 0x8000_0000,
    }
}

pub struct Connected {
    pub state: KemlockState,
    pub root: RootKey,
    pub tokens: Tokens,
    /// The server's DPoP nonce and the clock skew this sign-in learned, for the first run to start from
    pub nonce: Option<String>,
    pub skew: i64,
    /// What to remember of the server and account from now on
    pub memory: Memory,
}

/// What the password exchange of a sign-in left, for the account's keys to be opened with once the tokens are there
#[derive(Clone)]
pub struct Proven {
    export: Secret<64>,
    /// The protocol that signed in, 1 or 2, and the epoch of the second
    protocol: u8,
    epoch: u32,
    /// Every epoch's key the server showed, signed by its identity: what a password re-check is made to
    keys: Vec<(u32, Kx1PublicKey)>,
    /// What a move of the account needs, after a password sign-in that proved the server
    material: Option<Material>,
    move_grant: Option<String>,
}

/// What a login holds while the person types the email's code: five minutes' worth, in memory only
pub struct Pending {
    pub dpop_hex: Zeroizing<String>,
    /// The second device key made with it
    pub second_hex: Zeroizing<String>,
    pub challenge: String,
    pub email: String,
    pub master: Key,
    pub secret_key: Option<SecretKey>,
    pub proven: Proven,
    pub params: KdfParams,
    pub salt: Vec<u8>,
    pub device: Value,
    pub born: i64,
    /// A security key's `clientDataJSON`, which its answer is read with
    pub client_data: Option<Vec<u8>>,
    pub memory: Memory,
}

pub enum Step {
    Connected(Box<Connected>),
    /// The email's code was sent
    EmailSent(Box<Pending>),
    /// A security key's request was made: what the person is asked to do
    Prompt(Box<Pending>, Prompt),
}

/// What the person does for a second step that was started
pub enum Prompt {
    /// A security key signs: `second::KeyRequest::ask`
    Key(Value),
}

fn kdf_problem(params: &KdfParams) -> Problem {
    let weak = params.memory_kib < crate::kemlock::master::MIN_MEMORY_KIB || params.iterations < crate::kemlock::master::MIN_ITERATIONS || params.parallelism < 1;
    Problem::Kdf(if weak { KdfProblem::TooWeak } else { KdfProblem::TooStrong })
}

/// The settings and salt a prelogin answered, held to the bounds and, when there is one, the pin
fn read_prelogin(body: &Value, pinned: Option<&KdfParams>) -> Result<(KdfParams, Vec<u8>), Problem> {
    let kdf = body.get("kdf").ok_or(Problem::BadResponse)?;
    let number = |name: &str| kdf.get(name).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
    let params = KdfParams { memory_kib: number("memoryKib").ok_or(Problem::BadResponse)?, iterations: number("iterations").ok_or(Problem::BadResponse)?, parallelism: number("parallelism").ok_or(Problem::BadResponse)? };
    let salt = kdf.get("salt").and_then(Value::as_str).and_then(|salt| b64_decode(salt).ok()).ok_or(Problem::BadResponse)?;
    if params.check().is_err() {
        return Err(kdf_problem(&params));
    }
    if !(crate::kemlock::master::SALT_MIN..=crate::kemlock::master::SALT_MAX).contains(&salt.len()) {
        return Err(Problem::BadResponse);
    }
    if pinned.is_some_and(|pinned| params.below(pinned)) {
        return Err(Problem::Kdf(KdfProblem::BelowPin));
    }
    Ok((params, salt))
}

fn device_of(attempt: &Attempt<'_>) -> Value {
    let mut device = json!({"name": DEVICE_NAME, "kind": DEVICE_KIND});
    if let Some(id) = attempt.device_id.filter(|id| api::is_uuid(id)) {
        device["id"] = json!(id);
    }
    device
}

/// `opaque1`'s two rounds over the auth secret, on its own routes. `Ok(None)` is a server proof that did not verify: a wrong
/// password or Secret Key, or a server that is not the one registered with: the caller cannot tell which.
fn opaque_login(api: &mut KemApi<'_>, email: &str, auth: &Key, device: &Value) -> Result<Option<(opaque::LoggedIn, SignedIn)>, Problem> {
    let (state, ke1) = opaque::login_start(auth).map_err(|_| Problem::BadResponse)?;
    let (ke2, login_state) = api.opaque_start(email, &ke1)?;
    let logged = match opaque::login_finish(state, auth, &ke2) {
        Ok(logged) => logged,
        Err(crate::kemlock::Error::Unopened) => return Ok(None),
        Err(_) => return Err(Problem::BadResponse),
    };
    let signed = api.opaque_finish(email, &login_state, &logged.ke3, device)?;
    Ok(Some((logged, signed)))
}

/// A password that did not fit: said another way on a vault that had signed in the stronger way, where the server may have been
/// restored from a backup
fn wrong_password(memory: &RefCell<Memory>) -> Problem {
    Problem::Kemlock(if memory.borrow().strong { word::WRONG_PASSWORD_PINNED } else { word::WRONG_PASSWORD_OR_SERVER })
}

/// What a combined prelogin offers, once all of it checks out (`opaque2-pq-spec.md` 4.3): nothing is sent before it does
struct Offer {
    identity: Vec<u8>,
    /// Newest, the active one, first
    keys: Vec<(u32, Kx1PublicKey)>,
}

fn member(body: &Value, name: &str) -> Option<Vec<u8>> {
    body.get(name).and_then(Value::as_str).filter(|text| text.len() <= 16 * 1024).and_then(|text| b64_decode(text).ok())
}

fn epoch_of(body: &Value, name: &str) -> Option<u32> {
    body.get(name).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).filter(|n| *n > 0)
}

fn read_offer(prelogin: &Value, memory: &Memory) -> Result<Offer, Problem> {
    let entries = prelogin.get("serverKeys").and_then(Value::as_array).filter(|keys| (1..=8).contains(&keys.len())).ok_or(Problem::BadResponse)?;
    let mut keys: Vec<(u32, Kx1PublicKey)> = Vec::with_capacity(entries.len());
    let mut signatures = Vec::with_capacity(entries.len());
    for entry in entries {
        let epoch = epoch_of(entry, "epoch").ok_or(Problem::BadResponse)?;
        if keys.last().is_some_and(|(before, _)| *before <= epoch) {
            return Err(Problem::BadResponse);
        }
        let public = member(entry, "kx1Public").and_then(|bytes| Kx1PublicKey::from_bytes(&bytes).ok()).ok_or(Problem::BadResponse)?;
        keys.push((epoch, public));
        signatures.push(member(entry, "signature").ok_or(Problem::BadResponse)?);
    }
    if epoch_of(prelogin, "opaqueEpoch") != Some(keys[0].0) {
        return Err(Problem::BadResponse);
    }
    let identity = member(prelogin, "serverIdentityPublic").ok_or(Problem::BadResponse)?;
    let verifier = Sig2PublicKey::from_bytes(&identity).map_err(|_| Problem::BadResponse)?;
    if memory.identity.as_ref().is_some_and(|remembered| *remembered != b64_encode(&identity)) {
        return Err(Problem::Kemlock(word::SERVER_CHANGED));
    }
    for ((epoch, public), signature) in keys.iter().zip(&signatures) {
        opaque2::verify_server_key(&verifier, *epoch, public.as_bytes(), signature).map_err(|_| Problem::BadResponse)?;
    }
    Ok(Offer { identity, keys })
}

/// One epoch's request as the sign-in's `attempts` carry it: `u32be(epoch) ‖ nonce ‖ ct_s ‖ ephemeral key ‖ sealed element`
fn attempt_of(epoch: u32, request: &[u8]) -> Value {
    let part = |from: usize, to: usize| b64_encode(&request[from..to]);
    json!({"epoch": epoch, "clientNonce": part(4, 36), "ctS": part(36, 1636), "ephCPk": part(1636, 3236), "sealedOprfReq": part(3236, 3296)})
}

/// The exchange that fit: which protocol, its epoch, and what it gave
struct Fit {
    protocol: u8,
    epoch: u32,
    finalization: Vec<u8>,
    export: Secret<64>,
    session: Secret<64>,
}

/// The sign-in with either protocol (`opaque2-pq-spec.md` 4.4 to 4.7): every epoch's `opaque2` request and, unless this vault
/// stopped using it, `opaque1`'s, in one message; then the last message of the one that fit. The server proves itself with its
/// identity before any token is used.
fn password_exchange(api: &mut KemApi<'_>, attempt: &Attempt<'_>, auth: &Key, device: &Value, first: Value) -> Result<(Proven, SignedIn), Problem> {
    let credential = opaque::credential_identifier(attempt.email);
    let memory = attempt.memory;
    let mut prelogin = first;
    let (mut keys_changed, mut started_over, mut no_route) = (false, false, false);
    loop {
        if prelogin.get("signIn").and_then(Value::as_u64) != Some(2) {
            return older_server(api, attempt, auth, device, &prelogin);
        }
        let offer = read_offer(&prelogin, &memory.borrow())?;
        let pinned = memory.borrow().strong;
        let mut one = if pinned { None } else { Some(opaque::login_start(auth).map_err(|_| Problem::BadResponse)?) };
        let mut states = Vec::with_capacity(offer.keys.len());
        let mut attempts = Vec::with_capacity(offer.keys.len());
        for (epoch, server) in &offer.keys {
            let (state, request) = opaque2::login_start(auth, *epoch, &credential, server).map_err(|_| Problem::BadResponse)?;
            attempts.push(attempt_of(*epoch, &request));
            states.push(state);
        }
        let started = api.sign_in_start(attempt.email, one.as_ref().map(|(_, ke1)| ke1.as_slice()), &attempts)?;
        let (login_state, response_one, answers) = match started {
            SignInStarted::Answered { login_state, opaque1, answers } => (login_state, opaque1, answers),
            SignInStarted::KeysChanged => {
                if keys_changed {
                    return Err(Problem::Kemlock(word::SIGN_IN_KEYS_CHANGED));
                }
                keys_changed = true;
                prelogin = api.prelogin(attempt.email)?;
                continue;
            }
            SignInStarted::NoSuchRoute => {
                if no_route {
                    return older_server(api, attempt, auth, device, &prelogin);
                }
                no_route = true;
                prelogin = api.prelogin(attempt.email)?;
                continue;
            }
        };

        // Newest `opaque2` first, then `opaque1`: the first that finishes is the account's
        let mut fit = None;
        for ((state, (epoch, server)), answer) in states.iter().zip(&offer.keys).zip(&answers) {
            if answer.epoch != *epoch {
                return Err(Problem::BadResponse);
            }
            match opaque2::login_finish(state, auth, server, &answer.response) {
                Ok(logged) => {
                    fit = Some(Fit { protocol: 2, epoch: *epoch, finalization: logged.finalization, export: logged.export_key, session: logged.session_key });
                    break;
                }
                Err(crate::kemlock::Error::Unopened) => {}
                Err(_) => return Err(Problem::BadResponse),
            }
        }
        if fit.is_none()
            && let (Some((state, _)), Some(response)) = (one.take(), response_one)
        {
            match opaque::login_finish(state, auth, &response) {
                Ok(logged) => fit = Some(Fit { protocol: 1, epoch: 0, finalization: logged.ke3, export: logged.export_key, session: logged.session_key }),
                Err(crate::kemlock::Error::Unopened) => {}
                Err(_) => return Err(Problem::BadResponse),
            }
        }
        let Some(fit) = fit else { return Err(wrong_password(memory)) };

        let mac = opaque2::device_mac(&fit.session, &attempt.dpop.thumbprint());
        let mut body = json!({"email": attempt.email, "loginState": login_state, "protocol": fit.protocol, "finalization": b64_encode(&fit.finalization), "deviceMac": b64_encode(mac.as_bytes()), "device": device});
        if fit.protocol == 2 {
            body["epoch"] = json!(fit.epoch);
        }
        let (signed, identity, move_grant) = match api.sign_in_finish(&body) {
            Ok(SignInFinished::Answered { signed, identity, move_grant }) => (signed, identity, move_grant),
            // The password had proved right before this was sent, so the account changed since: another device moved it, or
            // replaced its password. Once more from the start
            Ok(SignInFinished::Refused) if !started_over => {
                started_over = true;
                prelogin = api.prelogin(attempt.email)?;
                continue;
            }
            Ok(SignInFinished::Refused) => return Err(wrong_password(memory)),
            // The login state may have run out, or been spent by a finish whose answer was lost: once more from the start
            Ok(SignInFinished::StateGone) if !started_over => {
                started_over = true;
                prelogin = api.prelogin(attempt.email)?;
                continue;
            }
            Ok(SignInFinished::StateGone) => return Err(Problem::ServerRefused),
            Err(Problem::Net(failure)) if !started_over && failure != NetFailure::Cancelled => {
                started_over = true;
                prelogin = api.prelogin(attempt.email)?;
                continue;
            }
            Err(problem) => return Err(problem),
        };
        check_server(api, attempt, &offer, &fit, &identity, &signed)?;
        let material = Material { move_key: opaque2::move_key(&fit.session), epoch: offer.keys[0].0, server: offer.keys[0].1.clone() };
        let proven = Proven { export: fit.export, protocol: fit.protocol, epoch: fit.epoch, keys: offer.keys, material: Some(material), move_grant };
        return Ok((proven, signed));
    }
}

/// The server's identity, before any token or second step is used: the key it advertised, proved under this sign-in's session
/// key. Anything else is another server: the session it just made is ended and nothing is remembered.
fn check_server(api: &mut KemApi<'_>, attempt: &Attempt<'_>, offer: &Offer, fit: &Fit, identity: &Identity, signed: &SignedIn) -> Result<(), Problem> {
    let proved = identity.public_key == offer.identity && opaque2::verify_identity(&fit.session, fit.protocol, &identity.public_key, &identity.mac).is_ok();
    if !proved {
        // Only a session of a device this sign-in made: an earlier device is not signed out on such an answer's word
        if let SignedIn::Tokens(tokens) = signed
            && attempt.device_id.is_none()
        {
            api.access = Some(tokens.access.clone());
            let _ = api.sign_out(&tokens.device_id);
        }
        return Err(Problem::Kemlock(word::SERVER_CHANGED));
    }
    let mut memory = attempt.memory.borrow_mut();
    memory.identity.get_or_insert_with(|| b64_encode(&identity.public_key));
    // At once, though a second step may be owed: from here on this account is not asked for the older sign-in
    if fit.protocol == 2 {
        memory.strong = true;
    }
    Ok(())
}

/// A server without the combined sign-in (`opaque2-pq-spec.md` 4.11). A vault that never signed in the stronger way uses
/// `opaque1` as before and remembers nothing. One that did uses `opaque2` to the server's active key, only if the identity is the
/// remembered one and signed that key, and never `opaque1`.
fn older_server(api: &mut KemApi<'_>, attempt: &Attempt<'_>, auth: &Key, device: &Value, prelogin: &Value) -> Result<(Proven, SignedIn), Problem> {
    let memory = attempt.memory.borrow().clone();
    if !memory.strong {
        // A wrong password, or a server that is not the one registered with: the caller cannot tell which
        let Some((logged, signed)) = opaque_login(api, attempt.email, auth, device)? else { return Err(Problem::Kemlock(word::WRONG_PASSWORD_OR_SERVER)) };
        let proven = Proven { export: logged.export_key, protocol: 1, epoch: 0, keys: Vec::new(), material: None, move_grant: None };
        return Ok((proven, signed));
    }
    let downgrade = || Problem::Kemlock(word::SIGN_IN_DOWNGRADE);
    let identity = member(prelogin, "serverIdentityPublic").filter(|identity| memory.identity.as_deref() == Some(b64_encode(identity).as_str())).ok_or_else(downgrade)?;
    let verifier = Sig2PublicKey::from_bytes(&identity).map_err(|_| downgrade())?;
    let epoch = epoch_of(prelogin, "opaqueEpoch").ok_or_else(downgrade)?;
    let public = member(prelogin, "serverKx1Public").ok_or_else(downgrade)?;
    let signature = member(prelogin, "serverKx1Sig").ok_or_else(downgrade)?;
    opaque2::verify_server_key(&verifier, epoch, &public, &signature).map_err(|_| downgrade())?;
    let server = Kx1PublicKey::from_bytes(&public).map_err(|_| downgrade())?;
    let (state, request) = opaque2::login_start(auth, epoch, &opaque::credential_identifier(attempt.email), &server).map_err(|_| Problem::BadResponse)?;
    let (response, login_state) = api.login2_start(attempt.email, &request)?;
    let logged = match opaque2::login_finish(&state, auth, &server, &response) {
        Ok(logged) => logged,
        Err(crate::kemlock::Error::Unopened) => return Err(wrong_password(attempt.memory)),
        Err(_) => return Err(Problem::BadResponse),
    };
    let signed = match api.login2_finish(attempt.email, &login_state, &logged.finalization, device) {
        Err(Problem::CannotOpen) => return Err(wrong_password(attempt.memory)),
        signed => signed?,
    };
    let proven = Proven { export: logged.export_key, protocol: 2, epoch, keys: vec![(epoch, server)], material: None, move_grant: None };
    Ok((proven, signed))
}

/// The export key of the account's password record as it is now, when the account changed protocol or epoch since this sign-in
/// began (`opaque2-pq-spec.md` 4.9): one more password exchange, finished here and never sent
fn recheck(api: &mut KemApi<'_>, attempt: &Attempt<'_>, auth: &Key, protocol: u8, epoch: Option<u32>, keys: &[(u32, Kx1PublicKey)]) -> Result<Secret<64>, Problem> {
    let again = || Problem::LoginExpired;
    match protocol {
        1 => {
            if attempt.memory.borrow().strong {
                return Err(Problem::Kemlock(word::SIGN_IN_DOWNGRADE));
            }
            let (state, ke1) = opaque::login_start(auth).map_err(|_| Problem::BadResponse)?;
            let (ke2, _) = api.opaque_start(attempt.email, &ke1)?;
            Ok(opaque::login_finish(state, auth, &ke2).map_err(|_| again())?.export_key)
        }
        2 => {
            let (epoch, server) = keys.iter().find(|(have, _)| Some(*have) == epoch).ok_or_else(again)?;
            let (state, request) = opaque2::login_start(auth, *epoch, &opaque::credential_identifier(attempt.email), server).map_err(|_| Problem::BadResponse)?;
            let (response, _) = api.login2_start(attempt.email, &request)?;
            Ok(opaque2::login_finish(&state, auth, server, &response).map_err(|_| again())?.export_key)
        }
        _ => Err(Problem::BadResponse),
    }
}

/// The methods an account asks for as the numbers the window's second step knows (`second`): every one this client does in the
/// server's order, and the recovery code (8) last, which the server takes whatever the account has
pub fn providers_of(methods: &[String]) -> Vec<u8> {
    second::offered(methods).providers
}

pub use second::method_of;

/// What an account's second step asks of the person: the methods this client does, and, if the server names others, those
fn two_factor_of(methods: &[String]) -> Problem {
    let second::Offered { providers, unsupported } = second::offered(methods);
    if unsupported.is_empty() { Problem::TwoFactor(providers) } else { Problem::TwoFactorSome { providers, unsupported } }
}

/// Signs in. A step that needs the person (a second step, a confirmation) is a `Problem` that says so; the same attempt is made
/// again with what they gave.
pub fn sign_in(http: &mut dyn Http, attempt: &Attempt<'_>, derive: &Derive<'_>) -> Result<Step, Problem> {
    let mut api = KemApi::new(http, attempt.server, attempt.dpop);
    // A new DPoP key, so a new second key: both are kept with the tokens, in one record
    api.second = Some(SecondKey::generate());
    let config = read_config(&api.config()?).ok_or(Problem::Kemlock(word::NOT_KEMLOCK))?;
    if !["opaque", "dpop", "sync"].iter().all(|feature| config.has(feature)) {
        return Err(Problem::Kemlock(word::SERVER_TOO_OLD));
    }
    if !config.domain.is_empty() && !same_domain(&attempt.server.address, &config.domain) {
        return Err(Problem::Kemlock(word::DOMAIN_DIFFERS));
    }
    let methods = api.methods(attempt.email)?;
    if methods.get("methods").and_then(Value::as_array).is_some_and(|methods| !methods.iter().any(|m| m.as_str() == Some("password"))) {
        return Err(Problem::Kemlock(word::SSO_ONLY));
    }
    let prelogin = api.prelogin(attempt.email)?;
    let (params, salt) = read_prelogin(&prelogin, attempt.pinned.as_ref())?;
    if let Some(confirm) = params.confirm()
        && attempt.confirmed != Some(confirm_token(confirm))
    {
        return Err(match confirm {
            Confirm::Heavy { memory_mib } => Problem::KdfMemoryConfirm(memory_mib),
            Confirm::Weak { memory_mib, iterations } => Problem::KdfWeakConfirm { memory: memory_mib, iterations },
        });
    }
    let master = derive(attempt.password, &salt, &params)?;
    let mut device = device_of(attempt);
    if config.has("client-features") {
        device["clientFeatures"] = json!(CLIENT_FEATURES);
    }
    let auth = auth_secret(&master, attempt.secret_key, &salt);
    let (proven, signed) = password_exchange(&mut api, attempt, &auth, &device, prelogin)?;
    with_signed(&mut api, attempt, master, proven, params, salt, device, signed)
}

/// After the password: the tokens, through the second step if one is owed, and the account's keys
#[allow(clippy::too_many_arguments)]
fn with_signed(api: &mut KemApi<'_>, attempt: &Attempt<'_>, master: Key, proven: Proven, params: KdfParams, salt: Vec<u8>, device: Value, signed: SignedIn) -> Result<Step, Problem> {
    let tokens = match signed {
        SignedIn::Tokens(tokens) => tokens,
        SignedIn::SecondStep { challenge, methods } => match (&attempt.second, attempt.start) {
            (Some(second), _) => api.second_step(second.method, &challenge, second.code)?,
            (None, Some(start)) => {
                let (prompt, client_data) = match start {
                    Start::Email => {
                        api.email_send(&challenge)?;
                        (None, None)
                    }
                    Start::Webauthn => {
                        let request = second::key_request(&api.key_options(&challenge)?, &attempt.server.address)?;
                        (Some(Prompt::Key(request.ask())), Some(request.client_data))
                    }
                };
                let pending = Box::new(Pending {
                    second_hex: api.second.as_ref().ok_or(Problem::BadResponse)?.to_hex(),
                    dpop_hex: attempt.dpop.to_hex(),
                    challenge,
                    email: attempt.email.to_string(),
                    master,
                    secret_key: attempt.secret_key.cloned(),
                    proven,
                    params,
                    salt,
                    device,
                    born: super::api::unix_now(),
                    client_data,
                    memory: attempt.memory.borrow().clone(),
                });
                return Ok(match prompt {
                    None => Step::EmailSent(pending),
                    Some(prompt) => Step::Prompt(pending, prompt),
                });
            }
            (None, None) => return Err(two_factor_of(&methods)),
        },
    };
    finish(api, attempt, master, proven, params, salt, tokens)
}

/// The email's code, for a login that kept what it needed
pub fn finish_email(http: &mut dyn Http, server: &Server, pending: Pending, code: &str) -> Result<Step, Problem> {
    finish_pending(http, server, pending, Second { method: "email", code })
}

/// The answer to a second step that was started (`Attempt::start`): the email's code, or a security key's answer
/// (`second::key_answer`)
pub fn finish_pending(http: &mut dyn Http, server: &Server, pending: Pending, answer: Second<'_>) -> Result<Step, Problem> {
    const LIFE: i64 = 5 * 60;
    if super::api::unix_now() - pending.born > LIFE {
        return Err(Problem::LoginExpired);
    }
    let dpop = DpopKey::from_hex(&pending.dpop_hex).ok_or(Problem::BadResponse)?;
    let mut api = KemApi::new(http, server, &dpop);
    api.second = Some(SecondKey::from_hex(&pending.second_hex).ok_or(Problem::BadResponse)?);
    // The nonce is the server's to hand out again by the first refusal
    api.config()?;
    let tokens = match answer.method {
        "email" => api.second_step("email", &pending.challenge, answer.code)?,
        "webauthn" => {
            let client_data = pending.client_data.as_deref().ok_or(Problem::Unsupported)?;
            let credential = second::key_credential(client_data, answer.code).ok_or(Problem::Kemlock(word::SECOND_STEP_REFUSED))?;
            api.key_step(&pending.challenge, &credential)?
        }
        _ => return Err(Problem::Unsupported),
    };
    let memory = RefCell::new(pending.memory.clone());
    let attempt = Attempt { server, email: &pending.email, password: "", secret_key: pending.secret_key.as_ref(), confirmed: None, second: None, start: None, pinned: None, device_id: None, dpop: &dpop, memory: &memory };
    finish(&mut api, &attempt, pending.master.clone(), pending.proven.clone(), pending.params, pending.salt.clone(), tokens)
}

#[allow(clippy::too_many_arguments)]
fn finish(api: &mut KemApi<'_>, attempt: &Attempt<'_>, master: Key, proven: Proven, params: KdfParams, salt: Vec<u8>, mut tokens: Tokens) -> Result<Step, Problem> {
    api.access = Some(tokens.access.clone());
    let keys = api.account_keys().map_err(|expired| match expired {
        Expired::Token => Problem::LoginExpired,
        Expired::Problem(problem) => problem,
    })?;
    let text = |name: &str| keys.get(name).and_then(Value::as_str).and_then(|text| b64_decode(text).ok()).ok_or(Problem::BadResponse);
    let key_version = keys.get("keyVersion").and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok()).filter(|v| *v > 0).ok_or(Problem::BadResponse)?;
    let (wrapped, bundle, signature, sealed) = (text("wrappedRootKey")?, text("publicBundle")?, text("bundleSignature")?, text("sealedPrivateKeys")?);
    let account_id = Uuid::parse(&tokens.user_id).map_err(|_| Problem::BadResponse)?;
    let auth = auth_secret(&master, attempt.secret_key, &salt);
    // The account may have moved since the password was proved, with another export key for its wrap
    let now = keys.get("authProtocolVersion").and_then(Value::as_u64).and_then(|n| u8::try_from(n).ok());
    let epoch = epoch_of(&keys, "opaqueEpoch");
    let changed = now.filter(|now| *now != proven.protocol || (*now == 2 && epoch != Some(proven.epoch)));
    let export = match changed {
        Some(protocol) => recheck(api, attempt, &auth, protocol, epoch, &proven.keys)?,
        None => proven.export.clone(),
    };
    let wrap = password_wrap_key(&master, attempt.secret_key, export.as_bytes());
    // After a re-check a wrap that does not open is asked for again, never called damage
    let root = unwrap_root_key(&wrapped, &wrap, &account_id, key_version, attempt.secret_key).map_err(|_| if changed.is_some() { Problem::LoginExpired } else { Problem::CannotOpen })?;
    let Account { sig_public, .. } = account::open(&root, &account_id, key_version, &bundle, &signature, &sealed)?;
    attempt.memory.borrow_mut().see_keys(&account_id.to_string(), key_version, &bundle, sig_public.kind() == 2)?;

    // The move to the stronger sign-in, when the password sign-in that proved the server was granted it
    let grant = tokens.move_grant.take().or_else(|| proven.move_grant.clone());
    if let (Some(grant), Some(material)) = (grant, &proven.material) {
        let credential = opaque::credential_identifier(attempt.email);
        let moving = Moving { credential: &credential, password: &auth, master: &master, secret_key: attempt.secret_key, root: &root, id: &account_id, key_version };
        if account_move::run(api, &mut tokens, &grant, material, &moving) {
            attempt.memory.borrow_mut().strong = true;
        }
    }

    let state = KemlockState {
        dpop_key: attempt.dpop.to_hex().to_string(),
        second_key: api.second.as_ref().map(|second| second.to_hex().to_string()),
        second_hash: api.proved.clone(),
        secret_key: attempt.secret_key.cloned(),
        device_id: tokens.device_id.clone(),
        key_version,
        kdf_memory_kib: params.memory_kib,
        kdf_iterations: params.iterations,
        kdf_parallelism: params.parallelism,
        public_bundle: b64_encode(&bundle),
        bundle_signature: b64_encode(&signature),
        sealed_private_keys: b64_encode(&sealed),
        ..KemlockState::default()
    };
    let memory = attempt.memory.borrow().clone();
    Ok(Step::Connected(Box::new(Connected { state, root, tokens, nonce: api.nonce.clone(), skew: api.skew, memory })))
}

/// A new access token from the refresh token, which is spent by it
pub fn refresh(api: &mut KemApi<'_>, refresh_token: &str) -> Result<Tokens, Problem> {
    api.refresh(refresh_token)
}
