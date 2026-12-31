//! Sync with Kemlock Server's own API, the service's side (plans/vault-kemlock). The protocol is `vault-core/src/kemlock/sync`; this
//! file is what the service adds to it: the Argon2id of a sign-in made in a child of its own, discovery, the connection built from a
//! sign-in, and the refresh token kept before it is used.
//!
//! Everything else is `sync.rs`'s: the hub that says when a run starts, the thread it runs on, the slices its result is put in
//! place in. A Kemlock run is the same `Outcome`, with a little more for the connection to keep (`News`).

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use amethystora_vault_core::kemlock::conv::b64_encode;
use amethystora_vault_core::kemlock::master::KdfParams;
use amethystora_vault_core::kemlock::sync::api::KemApi;
use amethystora_vault_core::kemlock::sync::dpop::DpopKey;
use amethystora_vault_core::kemlock::sync::signin::{self, Attempt as SignIn, Connected, Memory, Pending, Prompt, Second, Start, Step};
use amethystora_vault_core::kemlock::{Key, SecretKey};
use amethystora_vault_core::sync::address::Server;
use amethystora_vault_core::sync::api::{Http, KdfProblem, Problem};
use amethystora_vault_core::sync::merge::{Access, Connection};

use crate::service::Service;
use crate::sync::{KDF_CHILD, load_connection, save_connection};

/// Sign-in's Argon2id is made by a child of this program, whose memory goes with it
pub fn derive_in(exe: &Path, password: &str, salt: &[u8], params: &KdfParams) -> Result<Key, Problem> {
    params.check().map_err(|_| Problem::Kdf(KdfProblem::TooStrong))?;
    let request = Zeroizing::new(json!({"kemlock": true, "password": base64::engine::general_purpose::STANDARD.encode(password.as_bytes()), "salt": b64_encode(salt), "memory_kib": params.memory_kib, "iterations": params.iterations, "parallelism": params.parallelism}).to_string());
    let unknown = || Problem::Kdf(KdfProblem::Unknown);
    let mut child = Command::new(exe).arg(KDF_CHILD).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_| unknown())?;
    let sent = child.stdin.take().is_some_and(|mut stdin| stdin.write_all(request.as_bytes()).is_ok());
    let mut answer = Zeroizing::new(Vec::new());
    let read = child.stdout.take().is_some_and(|stdout| stdout.take(256).read_to_end(&mut answer).is_ok());
    let status = child.wait().map_err(|_| unknown())?;
    if !(sent && read && status.success()) {
        return Err(unknown());
    }
    let bytes = Zeroizing::new(amethystora_vault_core::seal::unhex(std::str::from_utf8(&answer).map_err(|_| unknown())?.trim()).ok_or_else(unknown)?);
    Key::from_slice(&bytes).ok_or_else(unknown)
}

/// The child's side for a Kemlock key: one request, the key in hex on standard output
pub fn kdf_child(request: &Value) -> ExitCode {
    let b64 = |name: &str| request.get(name).and_then(Value::as_str).and_then(|text| base64::engine::general_purpose::STANDARD.decode(text).ok());
    let password = b64("password").map(Zeroizing::new).and_then(|bytes| String::from_utf8(bytes.to_vec()).ok()).map(Zeroizing::new);
    let salt = request.get("salt").and_then(Value::as_str).and_then(|salt| amethystora_vault_core::kemlock::conv::b64_decode(salt).ok());
    let number = |name: &str| request.get(name).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
    let (Some(password), Some(salt), Some(memory_kib), Some(iterations), Some(parallelism)) = (password, salt, number("memory_kib"), number("iterations"), number("parallelism")) else { return ExitCode::FAILURE };
    match amethystora_vault_core::kemlock::master::master_key(&password, &salt, &KdfParams { memory_kib, iterations, parallelism }) {
        Ok(key) => {
            let hex = Zeroizing::new(amethystora_vault_core::seal::hex(key.as_bytes()));
            if std::io::stdout().write_all(hex.as_bytes()).is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(_) => ExitCode::FAILURE,
    }
}

// --- Keeping the refresh token before it is used --------------------------------------------------------------------------------

/// A new refresh token a run's thread has, waiting for the loop to write it into the connection: the old one is spent, and a run
/// cut short between receiving the new and keeping it would leave the connection with a token the server takes as a theft
pub struct PersistRequest {
    uid: u32,
    closes: u64,
    refresh: Zeroizing<String>,
    ack: SyncSender<bool>,
}

#[derive(Default, Clone)]
pub struct Persists {
    pub queue: Arc<Mutex<VecDeque<PersistRequest>>>,
    pub wake: Arc<Mutex<Option<Arc<OwnedFd>>>>,
    /// The newest refresh token each account's connection could not take (the vault closed, or another opened, before the loop wrote it),
    /// with the device it belongs to: the server spent the old one, so this one is all there is of the session. It stays in memory until the
    /// vault is open and a run writes it into the connection, and is never written anywhere else.
    kept: Arc<Mutex<HashMap<u32, (String, Zeroizing<String>)>>>,
}

impl Persists {
    /// What a run's thread calls with each new refresh token: true once the connection holds it. It waits, within reason, for the
    /// loop, which is woken through the same pipe a finished job uses.
    pub fn persister(&self, uid: u32, closes: u64, device: String) -> Box<dyn Fn(&str) -> bool + Send> {
        let (queue, wake, held) = (self.queue.clone(), self.wake.clone(), self.clone());
        Box::new(move |refresh: &str| {
            let (ack, answer) = sync_channel(1);
            let sent = queue.lock().is_ok_and(|mut waiting| {
                waiting.push_back(PersistRequest { uid, closes, refresh: Zeroizing::new(refresh.to_string()), ack });
                true
            });
            if sent && let Ok(wake) = wake.lock() && let Some(fd) = wake.as_ref() {
                // SAFETY: one byte from a live buffer, to the loop's own pipe, which this holds a reference to
                unsafe { libc::write(fd.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
            }
            let kept = sent && answer.recv_timeout(Duration::from_secs(60)).unwrap_or(false);
            // The run stops when the connection did not take it, and the next one starts from it
            if kept {
                held.forget(uid);
            } else {
                held.keep(uid, &device, refresh);
            }
            kept
        })
    }

    pub(crate) fn keep(&self, uid: u32, device: &str, refresh: &str) {
        if let Ok(mut kept) = self.kept.lock() {
            kept.insert(uid, (device.to_string(), Zeroizing::new(refresh.to_string())));
        }
    }

    pub(crate) fn forget(&self, uid: u32) {
        if let Ok(mut kept) = self.kept.lock() {
            kept.remove(&uid);
        }
    }

    pub(crate) fn kept_for(&self, uid: u32) -> Option<(String, Zeroizing<String>)> {
        self.kept.lock().ok().and_then(|kept| kept.get(&uid).cloned())
    }
}

/// The loop's side: each waiting token is written into the connection of the vault that is still the one it was made for
pub fn serve_persists(service: &mut Service) {
    let requests: Vec<PersistRequest> = service.sync.persists.queue.lock().map(|mut queue| queue.drain(..).collect()).unwrap_or_default();
    for request in requests {
        let kept = service.closes_so_far(request.uid) == request.closes
            && service.first_open(request.uid).is_some_and(|store| match load_connection(store) {
                Some(mut connection) => {
                    connection.refresh = Some(request.refresh.to_string());
                    save_connection(store, &connection).is_ok()
                }
                _ => false,
            });
        let _ = request.ack.send(kept);
    }
}

// --- Connecting ----------------------------------------------------------------------------------------------------------------

pub struct KemAttempt<'a> {
    pub server: &'a Server,
    pub email: &'a str,
    pub password: &'a str,
    /// Typed now, or kept by the connection that is signed in to again
    pub secret_key: Option<&'a SecretKey>,
    pub confirmed: Option<u32>,
    pub second: Option<(&'static str, &'a str)>,
    /// A second step that starts with a request of the server: the email's code, a security key's request
    pub start: Option<Start>,
    pub pinned: Option<KdfParams>,
    pub device_id: Option<&'a str>,
    /// What a login kept while the email's code was typed
    pub pending: Option<Box<Pending>>,
    /// What the vault remembers of this server and account, updated as the sign-in learns it
    pub memory: &'a RefCell<Memory>,
}

pub enum KemStep {
    Connected(Box<Connected>),
    Email(Box<Pending>),
    /// A security key's request was made
    Prompt(Box<Pending>, Prompt),
    Problem(Problem),
}

/// The Kemlock sign-in, with Argon2id derived by the child
pub fn connect(http: &mut dyn Http, attempt: KemAttempt<'_>, exe: &Path) -> KemStep {
    let derive = |password: &str, salt: &[u8], params: &KdfParams| derive_in(exe, password, salt, params);
    let result = match (attempt.pending, &attempt.second) {
        (Some(pending), Some((method @ ("email" | "webauthn"), code))) => signin::finish_pending(http, attempt.server, *pending, Second { method, code }),
        // What a security key answers belongs to the request that was made for it: with none kept (the five minutes ran out, or
        // another connection asked), there is nothing to answer to
        (None, Some(("webauthn", _))) => Err(Problem::LoginExpired),
        (_, _) => {
            let dpop = DpopKey::generate();
            let sign = SignIn {
                server: attempt.server,
                email: attempt.email,
                password: attempt.password,
                secret_key: attempt.secret_key,
                confirmed: attempt.confirmed,
                second: attempt.second.map(|(method, code)| Second { method, code }),
                start: attempt.start,
                pinned: attempt.pinned,
                device_id: attempt.device_id,
                dpop: &dpop,
                memory: attempt.memory,
            };
            signin::sign_in(http, &sign, &derive)
        }
    };
    match result {
        Ok(Step::Connected(connected)) => KemStep::Connected(connected),
        Ok(Step::EmailSent(pending)) => KemStep::Email(pending),
        Ok(Step::Prompt(pending, prompt)) => KemStep::Prompt(pending, prompt),
        Err(problem) => KemStep::Problem(problem),
    }
}

/// The connection a sign-in makes, and the token it holds: its root key, its refresh token, and `kemlock` for the rest
pub fn connection_from(connected: Connected, server: &Server, email: &str, device: String, now_ms: i64) -> (Connection, Access) {
    let Connected { mut state, root, tokens, .. } = connected;
    let user_id = tokens.user_id.clone();
    let access = Access { token: tokens.access.clone(), until_ms: now_ms + (tokens.expires_in.min(600) - 30) * 1000 };
    state.cursor = None;
    let connection = Connection {
        address: server.address.clone(),
        email: email.to_string(),
        user_id,
        user_key: amethystora_vault_core::seal::hex(root.as_bytes()),
        device,
        refresh: Some(tokens.refresh.to_string()),
        ca: None,
        pin: None,
        choices: Default::default(),
        kinds: Default::default(),
        last_success_ms: None,
        last: None,
        waiting_since_ms: None,
        recent: Vec::new(),
        kemlock: state,
    };
    (connection, access)
}

/// What a Kemlock connection carries over an earlier one of the same account: what the person chose, the private CA, and where the sync
/// stood
pub fn carry_over(connection: &mut Connection, old: &Connection) {
    connection.choices = old.choices.clone();
    connection.kinds = old.kinds.clone();
    connection.ca = old.ca.clone();
    connection.pin = old.pin.clone();
    connection.kemlock.cursor = old.kemlock.cursor.clone();
    connection.kemlock.manifest_counter = old.kemlock.manifest_counter;
    connection.kemlock.manifest_sha256 = old.kemlock.manifest_sha256.clone();
    connection.kemlock.held = old.kemlock.held.clone();
}

/// Signs this device out on the server, best effort: whatever it answers, the connection ends
pub fn sign_out(http: &mut dyn Http, connection: &Connection) {
    let state = &connection.kemlock;
    let Some(key) = DpopKey::from_hex(&state.dpop_key) else { return };
    let server = connection.server();
    let mut api = KemApi::new(http, &server, &key);
    api.second = state.second().ok().flatten();
    let Some(refresh) = connection.refresh.as_deref() else { return };
    let Ok(tokens) = api.refresh(refresh) else { return };
    api.access = Some(tokens.access);
    let _ = api.sign_out(&state.device_id);
}
