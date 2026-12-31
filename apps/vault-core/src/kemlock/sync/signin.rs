//! Signing in to Kemlock Server (`spec-protocol.md` 2): Argon2id and OPAQUE, the second steps a desktop can do headlessly, and the
//! account's keys opened and checked at the end. What a connection keeps comes out as a `KemlockState`.
//!
//! Nothing is kept here: a failure leaves nothing behind, and the master password is never an argument past `derive`.

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::kemlock::conv::{Uuid, b64_decode, b64_encode};
use crate::kemlock::keys::{auth_secret, password_wrap_key, unwrap_root_key};
use crate::kemlock::master::{Confirm, KdfParams};
use crate::kemlock::opaque;
use crate::kemlock::{Key, RootKey, Secret, SecretKey};
use crate::sync::address::Server;
use crate::sync::api::{self, Expired, Http, KdfProblem, Problem};

use super::account::{self, Account};
use super::api::{KemApi, SignedIn, Tokens, read_config, same_domain};
use super::dpop::DpopKey;
use super::second;
use super::state::KemlockState;
use super::{DEVICE_KIND, DEVICE_NAME, word};

/// Argon2id, made where the service wants it made (a child of its own): the typed password, the account's salt and the settings
pub type Derive<'a> = dyn Fn(&str, &[u8], &KdfParams) -> Result<Key, Problem> + 'a;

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
}

/// What a login holds while the person types the email's code: five minutes' worth, in memory only
pub struct Pending {
    pub dpop_hex: Zeroizing<String>,
    pub challenge: String,
    pub master: Key,
    pub secret_key: Option<SecretKey>,
    pub export: Secret<64>,
    pub params: KdfParams,
    pub salt: Vec<u8>,
    pub device: Value,
    pub born: i64,
    /// A security key's `clientDataJSON`, which its answer is read with
    pub client_data: Option<Vec<u8>>,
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

/// OPAQUE's two rounds over the auth secret. `Ok(None)` is a server proof that did not verify: a wrong password or Secret Key, or a
/// server that is not the one registered with: the caller cannot tell which.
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
    let (params, salt) = read_prelogin(&api.prelogin(attempt.email)?, attempt.pinned.as_ref())?;
    if let Some(confirm) = params.confirm()
        && attempt.confirmed != Some(confirm_token(confirm))
    {
        return Err(match confirm {
            Confirm::Heavy { memory_mib } => Problem::KdfMemoryConfirm(memory_mib),
            Confirm::Weak { memory_mib, iterations } => Problem::KdfWeakConfirm { memory: memory_mib, iterations },
        });
    }
    let master = derive(attempt.password, &salt, &params)?;
    let device = device_of(attempt);
    let auth = auth_secret(&master, attempt.secret_key, &salt);
    // A wrong password, or a server that is not the one registered with: the caller cannot tell which
    let Some((logged, signed)) = opaque_login(&mut api, attempt.email, &auth, &device)? else { return Err(Problem::Kemlock(word::WRONG_PASSWORD_OR_SERVER)) };
    with_signed(&mut api, attempt, master, logged.export_key, params, salt, device, signed)
}

/// After OPAQUE: the tokens, through the second step if one is owed, and the account's keys
#[allow(clippy::too_many_arguments)]
fn with_signed(api: &mut KemApi<'_>, attempt: &Attempt<'_>, master: Key, export: Secret<64>, params: KdfParams, salt: Vec<u8>, device: Value, signed: SignedIn) -> Result<Step, Problem> {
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
                    dpop_hex: attempt.dpop.to_hex(),
                    challenge,
                    master,
                    secret_key: attempt.secret_key.cloned(),
                    export,
                    params,
                    salt,
                    device,
                    born: super::api::unix_now(),
                    client_data,
                });
                return Ok(match prompt {
                    None => Step::EmailSent(pending),
                    Some(prompt) => Step::Prompt(pending, prompt),
                });
            }
            (None, None) => return Err(two_factor_of(&methods)),
        },
    };
    finish(api, attempt, master, export, params, salt, tokens)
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
    let attempt = Attempt { server, email: "", password: "", secret_key: pending.secret_key.as_ref(), confirmed: None, second: None, start: None, pinned: None, device_id: None, dpop: &dpop };
    finish(&mut api, &attempt, pending.master.clone(), pending.export.clone(), pending.params, pending.salt.clone(), tokens)
}

#[allow(clippy::too_many_arguments)]
fn finish(api: &mut KemApi<'_>, attempt: &Attempt<'_>, master: Key, export: Secret<64>, params: KdfParams, salt: Vec<u8>, tokens: Tokens) -> Result<Step, Problem> {
    api.access = Some(tokens.access.clone());
    let keys = api.account_keys().map_err(|expired| match expired {
        Expired::Token => Problem::LoginExpired,
        Expired::Problem(problem) => problem,
    })?;
    let text = |name: &str| keys.get(name).and_then(Value::as_str).and_then(|text| b64_decode(text).ok()).ok_or(Problem::BadResponse);
    let key_version = keys.get("keyVersion").and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok()).filter(|v| *v > 0).ok_or(Problem::BadResponse)?;
    let (wrapped, bundle, signature, sealed) = (text("wrappedRootKey")?, text("publicBundle")?, text("bundleSignature")?, text("sealedPrivateKeys")?);
    let account_id = Uuid::parse(&tokens.user_id).map_err(|_| Problem::BadResponse)?;
    let wrap = password_wrap_key(&master, attempt.secret_key, export.as_bytes());
    let root = unwrap_root_key(&wrapped, &wrap, &account_id, key_version, attempt.secret_key).map_err(|_| Problem::CannotOpen)?;
    let Account { .. } = account::open(&root, &account_id, key_version, &bundle, &signature, &sealed)?;
    let state = KemlockState {
        dpop_key: attempt.dpop.to_hex().to_string(),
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
    let _ = salt;
    Ok(Step::Connected(Box::new(Connected { state, root, tokens, nonce: api.nonce.clone(), skew: api.skew })))
}

/// A new access token from the refresh token, which is spent by it
pub fn refresh(api: &mut KemApi<'_>, refresh_token: &str) -> Result<Tokens, Problem> {
    api.refresh(refresh_token)
}
