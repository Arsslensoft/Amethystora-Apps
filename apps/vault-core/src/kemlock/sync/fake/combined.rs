//! What the fake server does when it has the sign-in with either protocol (`opaque2-pq-spec.md` section 4): an identity key, a
//! `kx1` key for each epoch, the combined sign-in, `opaque2`'s own routes and the account's move. Off unless a test calls
//! `combine`, so the fake is otherwise a server from before it.

use std::collections::{HashMap, HashSet};

use opaque_ke::{CredentialFinalization, CredentialRequest, ServerLogin, ServerLoginParameters};
use serde_json::{Value, json};

use crate::kemlock::conv::b64_encode;
use crate::kemlock::keys::{auth_secret, password_wrap_key, wrap_root_key};
use crate::kemlock::opaque::{self, Kernel, Suite};
use crate::kemlock::opaque2::{self, server as half};
use crate::kemlock::sig2::{CONTEXT_SERVER_KEY, Sig2PrivateKey};
use crate::kemlock::{Secret, SecretKey};
use crate::sync::api::Request;

use super::{Challenge, FakeKemlock, R, Reply, body_of, bytes, derive, text};

/// The server's side of the combined sign-in
pub struct Combined {
    identity: Sig2PrivateKey,
    /// Each epoch and its key, newest (the active one) first
    epochs: Vec<(u32, half::Setup)>,
    /// Whether a password sign-in to an account on `opaque1` is granted a move
    pub moves: bool,
    /// The server is back at a version from before the combined sign-in: its records and keys stay
    pub rolled_back: bool,
    logins: HashMap<String, Both>,
    grants: HashMap<String, Grant>,
    tickets: HashMap<String, Grant>,
    pendings: HashMap<String, Pending>,
    done: HashSet<String>,
    /// Challenges of a second step whose tokens come with a move's grant
    granted_after: HashMap<String, Secret<64>>,
}

struct Both {
    email: String,
    jkt: String,
    one: Option<ServerLogin<Suite>>,
    two: Vec<(u32, half::Started)>,
}

struct Grant {
    account: usize,
    session: Secret<64>,
}

struct Pending {
    account: usize,
    record: Vec<u8>,
    epoch: u32,
    wrapped: Vec<u8>,
    trial: half::Started,
}

fn random_token() -> String {
    b64_encode(&crate::seal::random_array::<18>())
}

impl FakeKemlock {
    /// Gives the server the combined sign-in: an identity key and the first epoch's `kx1` key
    pub fn combine(&mut self) {
        self.combined = Some(Combined {
            identity: Sig2PrivateKey::generate(),
            epochs: vec![(1, half::Setup::new())],
            moves: false,
            rolled_back: false,
            logins: HashMap::new(),
            grants: HashMap::new(),
            tickets: HashMap::new(),
            pendings: HashMap::new(),
            done: HashSet::new(),
            granted_after: HashMap::new(),
        });
    }

    pub fn combined_mut(&mut self) -> &mut Combined {
        self.combined.as_mut().expect("the server has the combined sign-in")
    }

    /// A newer epoch, now the active one
    pub fn new_epoch(&mut self) {
        let combined = self.combined_mut();
        let epoch = combined.epochs[0].0 + 1;
        combined.epochs.insert(0, (epoch, half::Setup::new()));
    }

    /// The server is set up again: another identity key
    pub fn new_identity(&mut self) {
        self.combined_mut().identity = Sig2PrivateKey::generate();
    }

    /// The identity's public key, as a device remembers it
    pub fn identity_public(&self) -> String {
        b64_encode(self.combined.as_ref().expect("combined").identity.public_key().as_bytes())
    }

    /// Moves the account to `opaque2` under the active epoch, as another device would have: the record and the wrap
    pub fn move_to_opaque2(&mut self, email: &str, secret_key: Option<&SecretKey>) {
        let at = self.index(email);
        let account = &self.accounts[at];
        let master = derive(&account.password, &account.salt, &account.kdf).expect("the stand-in derives");
        let password = auth_secret(&master, secret_key, &account.salt);
        let credential = account.email.clone();
        let combined = self.combined.as_ref().expect("combined");
        let (epoch, setup) = &combined.epochs[0];
        let server = setup.kx1.public_key();
        let (state, request) = opaque2::registration_start(&password, *epoch, &credential, &server).expect("registration starts");
        let response = setup.registration(&credential, &request).expect("the server answers");
        let registered = opaque2::registration_finish(state, &password, &server, &response).expect("registration finishes");
        let epoch = *epoch;
        let account = &mut self.accounts[at];
        let wrap = password_wrap_key(&master, secret_key, registered.export_key.as_bytes());
        let wrapped = wrap_root_key(account.root.as_ref().expect("a root key"), &wrap, &account.id, account.key_version, secret_key);
        account.wrap_before = Some(std::mem::replace(&mut account.wrapped_root_key, wrapped));
        account.record2 = Some((epoch, registered.record));
    }

    /// The server restored from a backup taken before the account moved
    pub fn restore_before_move(&mut self, email: &str) {
        let account = self.account_mut(email);
        account.record2 = None;
        if let Some(wrap) = account.wrap_before.take() {
            account.wrapped_root_key = wrap;
        }
    }

    pub(super) fn combined_prelogin(&self, body: &mut Value, email: &str) {
        let Some(combined) = &self.combined else { return };
        let account = self.find(email).map(|at| &self.accounts[at]);
        let signed = |epoch: u32, setup: &half::Setup| {
            let public = setup.kx1.public_key();
            let signature = combined.identity.sign(CONTEXT_SERVER_KEY, &opaque2::server_key_message(epoch, public.as_bytes())).expect("signs");
            (b64_encode(public.as_bytes()), b64_encode(&signature))
        };
        let (active, setup) = &combined.epochs[0];
        let epoch = account.and_then(|a| a.record2.as_ref().map(|(epoch, _)| *epoch)).unwrap_or(*active);
        let (public, signature) = signed(*active, setup);
        body["secretKeyVersion"] = json!(0);
        body["authProtocolVersion"] = json!(if account.is_some_and(|a| a.record2.is_some()) { 2 } else { 1 });
        body["opaqueEpoch"] = json!(if combined.rolled_back { epoch } else { *active });
        body["oprfSuite"] = json!(1);
        body["serverIdentityPublic"] = json!(b64_encode(combined.identity.public_key().as_bytes()));
        body["serverKx1Public"] = json!(public);
        body["serverKx1Sig"] = json!(signature);
        if !combined.rolled_back {
            body["signIn"] = json!(2);
            body["serverKeys"] = combined.epochs.iter().map(|(epoch, setup)| {
                let (public, signature) = signed(*epoch, setup);
                json!({"epoch": epoch, "kx1Public": public, "signature": signature})
            }).collect();
        }
    }

    /// The routes under `/kem/v2`
    pub(super) fn route_v2(&mut self, request: &Request, path: &str, kem: &[&str]) -> R<Reply> {
        let Some(combined) = &self.combined else { return Err(Reply::problem(404, "not-found", "no such route")) };
        let rolled_back = combined.rolled_back;
        match (request.method, kem) {
            ("POST", ["auth", "sign-in", "start"]) if !rolled_back => self.both_start(request, path),
            ("POST", ["auth", "sign-in", "finish"]) if !rolled_back => self.both_finish(request, path),
            ("POST", ["auth", "login", "start"]) => self.login2_start(request, path),
            ("POST", ["auth", "login", "finish"]) => self.login2_finish(request, path),
            ("POST", ["account", "sign-in", "start"]) if !rolled_back => self.move_start(request, path),
            ("POST", ["account", "sign-in", "prove"]) if !rolled_back => self.move_prove(request, path),
            ("POST", ["account", "sign-in", "commit"]) if !rolled_back => self.move_commit(request, path),
            _ => Err(Reply::problem(404, "not-found", "no such route")),
        }
    }

    /// The login request of one attempt against the account's record, when it is of that epoch
    fn answer_attempt(&self, email: &str, epoch: u32, wire: &[u8]) -> R<(Vec<u8>, half::Started)> {
        let combined = self.combined.as_ref().expect("combined");
        let setup = combined.epochs.iter().find(|(have, _)| *have == epoch).map(|(_, setup)| setup).ok_or_else(|| Reply::bad("no such epoch"))?;
        let credential = opaque::credential_identifier(email);
        let record = self.find(email).and_then(|at| self.accounts[at].record2.as_ref()).filter(|(have, _)| *have == epoch).map(|(_, record)| record.as_slice());
        setup.login(&credential, record, wire).map_err(|_| Reply::bad("not an opaque2 request"))
    }

    fn both_start(&mut self, request: &Request, path: &str) -> R<Reply> {
        let jkt = self.proof(request, path, None)?;
        let body = body_of(request, &["email", "opaque1Request", "attempts"])?;
        let email = opaque::credential_identifier(text(&body, "email")?);
        let attempts = body.get("attempts").and_then(Value::as_array).ok_or_else(|| Reply::bad("`attempts` is missing"))?.clone();
        let offered: HashSet<u32> = self.combined.as_ref().expect("combined").epochs.iter().map(|(epoch, _)| *epoch).collect();
        let asked: HashSet<u32> = attempts.iter().filter_map(|a| a.get("epoch").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok())).collect();
        if asked != offered || attempts.len() != offered.len() || self.take_attack(|a| matches!(a, super::Attack::SignInKeysChanged)).is_some() {
            return Err(Reply::problem(409, "sign-in-keys-changed", "try again"));
        }
        let mut answers = Vec::new();
        let mut two = Vec::new();
        for attempt in &attempts {
            let map = attempt.as_object().ok_or_else(|| Reply::bad("an attempt is an object"))?;
            let epoch = map.get("epoch").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).expect("checked above");
            let mut wire = epoch.to_be_bytes().to_vec();
            for name in ["clientNonce", "ctS", "ephCPk", "sealedOprfReq"] {
                wire.extend(bytes(map, name)?);
            }
            let (response, started) = self.answer_attempt(&email, epoch, &wire)?;
            let part = |from: usize, to: usize| b64_encode(&response[from..to]);
            answers.push(json!({"epoch": epoch, "serverNonce": part(0, 32), "ctE": part(32, 1632), "ctC": part(1632, 3232), "sealedOprfAndEnvelope": part(3232, 3544), "serverMac": part(3544, 3608)}));
            two.push((epoch, started));
        }
        let mut one_state = None;
        let mut one_response = None;
        if body.contains_key("opaque1Request") {
            let ke1 = CredentialRequest::deserialize(&bytes(&body, "opaque1Request")?).map_err(|_| Reply::bad("not an OPAQUE request"))?;
            let record = self.find(&email).filter(|at| self.accounts[*at].record2.is_none()).and_then(|at| self.accounts[at].record.clone());
            let params = ServerLoginParameters { context: Some(opaque::CONTEXT), identifiers: Default::default() };
            let started = ServerLogin::start(&mut Kernel, &self.setup, record, ke1, email.as_bytes(), params).map_err(|_| Reply::bad("OPAQUE did not start"))?;
            one_response = Some(b64_encode(&started.message.serialize()));
            one_state = Some(started.state);
        }
        let token = random_token();
        self.combined_mut().logins.insert(token.clone(), Both { email, jkt, one: one_state, two });
        let mut reply = json!({"loginState": token, "answers": answers});
        if let Some(response) = one_response {
            reply["opaque1Response"] = json!(response);
        }
        Ok(Reply::json(200, reply))
    }

    fn identity_of(&self, session: &Secret<64>, protocol: u8, bad: bool) -> Value {
        let combined = self.combined.as_ref().expect("combined");
        let public = combined.identity.public_key();
        let name: &[u8] = if protocol == 2 { b"kemlock/v2/opaque2/identity" } else { b"kemlock/v2/opaque1/identity" };
        let mut mac = <hmac::Hmac<sha2::Sha512> as hmac::KeyInit>::new_from_slice(session.as_bytes()).expect("a key");
        hmac::Mac::update(&mut mac, name);
        hmac::Mac::update(&mut mac, public.as_bytes());
        let mut tag = hmac::Mac::finalize(mac).into_bytes().to_vec();
        if bad {
            tag[0] ^= 1;
        }
        json!({"publicKey": b64_encode(public.as_bytes()), "mac": b64_encode(&tag)})
    }

    fn both_finish(&mut self, request: &Request, path: &str) -> R<Reply> {
        let jkt = self.proof(request, path, None)?;
        let body = body_of(request, &["email", "loginState", "protocol", "epoch", "finalization", "deviceMac", "device"])?;
        let state = text(&body, "loginState")?.to_string();
        if self.take_attack(|a| matches!(a, super::Attack::FinishRefused)).is_some() {
            return Err(Reply::problem(401, "unauthorized", "the account changed"));
        }
        if self.take_attack(|a| matches!(a, super::Attack::LoginStateGone)).is_some() {
            return Err(Reply::bad("the login state was already used"));
        }
        let Some(login) = self.combined_mut().logins.remove(&state) else { return Err(Reply::bad("the login state was already used")) };
        if login.jkt != jkt || text(&body, "email")?.to_lowercase() != login.email {
            return Err(Reply::bad("the login state is not good"));
        }
        let wrong = || Reply::problem(401, "unauthorized", "wrong password");
        let protocol = body.get("protocol").and_then(Value::as_u64).ok_or_else(|| Reply::bad("`protocol` is missing"))?;
        let finalization = bytes(&body, "finalization")?;
        let session = match protocol {
            2 => {
                let epoch = body.get("epoch").and_then(Value::as_u64).ok_or_else(|| Reply::bad("`epoch` is missing"))?;
                let (_, started) = login.two.into_iter().find(|(have, _)| u64::from(*have) == epoch).ok_or_else(|| Reply::bad("not an offered epoch"))?;
                if !started.finish(&finalization) {
                    return Err(wrong());
                }
                started.session_key
            }
            1 => {
                if body.contains_key("epoch") {
                    return Err(Reply::bad("`epoch` goes with protocol 2"));
                }
                let one = login.one.ok_or_else(|| Reply::bad("no opaque1 request was made"))?;
                let ke3 = CredentialFinalization::deserialize(&finalization).map_err(|_| Reply::bad("not an OPAQUE finalization"))?;
                let params = ServerLoginParameters { context: Some(opaque::CONTEXT), identifiers: Default::default() };
                let finished = one.finish(ke3, params).map_err(|_| wrong())?;
                Secret::build(|out| out.copy_from_slice(&finished.session_key))
            }
            _ => return Err(Reply::bad("protocol is 1 or 2")),
        };
        let at = self.find(&login.email).ok_or_else(wrong)?;
        if bytes(&body, "deviceMac")? != opaque2::device_mac(&session, &jkt).as_bytes() {
            return Err(wrong());
        }
        let device = self.device_of(at, body.get("device").unwrap_or(&Value::Null))?;
        let bad_mac = self.take_attack(|a| matches!(a, super::Attack::ForeignIdentity)).is_some();
        let identity = self.identity_of(&session, protocol as u8, bad_mac);
        let movable = self.combined.as_ref().expect("combined").moves && self.accounts[at].record2.is_none();
        if self.accounts[at].second_step() {
            let challenge = random_token();
            let born = self.now();
            self.challenges.insert(challenge.clone(), Challenge { account: at, jkt, born, device });
            if movable {
                self.combined_mut().granted_after.insert(challenge.clone(), session);
            }
            let methods = self.accounts[at].methods();
            return Ok(Reply::json(200, json!({"status": "two_factor_required", "tokens": null, "challenge": challenge, "methods": methods, "identity": identity})));
        }
        let tokens = self.issue(at, &jkt, &device);
        let mut reply = json!({"status": "signed_in", "tokens": tokens, "identity": identity});
        if movable {
            reply["moveGrant"] = json!(self.grant(at, session));
        }
        if self.take_attack(|a| matches!(a, super::Attack::NoIdentity)).is_some()
            && let Some(members) = reply.as_object_mut()
        {
            members.remove("identity");
        }
        Ok(Reply::json(200, reply))
    }

    fn grant(&mut self, account: usize, session: Secret<64>) -> String {
        let grant = random_token();
        self.combined_mut().grants.insert(grant.clone(), Grant { account, session });
        grant
    }

    /// The tokens of a second step, with the grant its sign-in earned
    pub(super) fn after_step(&mut self, account: usize, challenge: &str, mut tokens: Value) -> Value {
        let session = self.combined.as_mut().and_then(|combined| combined.granted_after.remove(challenge));
        if let Some(session) = session {
            tokens["moveGrant"] = json!(self.grant(account, session));
        }
        tokens
    }

    fn login2_start(&mut self, request: &Request, path: &str) -> R<Reply> {
        let jkt = self.proof(request, path, None)?;
        let body = body_of(request, &["email", "epoch", "clientNonce", "ctS", "ephCPk", "sealedOprfReq"])?;
        let email = opaque::credential_identifier(text(&body, "email")?);
        let epoch = body.get("epoch").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).ok_or_else(|| Reply::bad("`epoch` is missing"))?;
        let mut wire = epoch.to_be_bytes().to_vec();
        for name in ["clientNonce", "ctS", "ephCPk", "sealedOprfReq"] {
            wire.extend(bytes(&body, name)?);
        }
        let (response, started) = self.answer_attempt(&email, epoch, &wire)?;
        let token = random_token();
        self.combined_mut().logins.insert(token.clone(), Both { email, jkt, one: None, two: vec![(epoch, started)] });
        Ok(Reply::json(200, json!({"loginState": token, "response": b64_encode(&response)})))
    }

    fn login2_finish(&mut self, request: &Request, path: &str) -> R<Reply> {
        let jkt = self.proof(request, path, None)?;
        let body = body_of(request, &["email", "loginState", "finalization", "device"])?;
        let state = text(&body, "loginState")?.to_string();
        let Some(login) = self.combined_mut().logins.remove(&state) else { return Err(Reply::bad("the login state was already used")) };
        if login.jkt != jkt {
            return Err(Reply::bad("the login state is not good"));
        }
        let finalization = bytes(&body, "finalization")?;
        let wrong = || Reply::problem(401, "unauthorized", "wrong password");
        if !login.two.into_iter().any(|(_, started)| started.finish(&finalization)) {
            return Err(wrong());
        }
        let at = self.find(&login.email).ok_or_else(wrong)?;
        let device = self.device_of(at, body.get("device").unwrap_or(&Value::Null))?;
        let tokens = self.issue(at, &jkt, &device);
        Ok(Reply::json(200, json!({"status": "signed_in", "tokens": tokens})))
    }

    fn move_start(&mut self, request: &Request, path: &str) -> R<Reply> {
        let (account, _) = self.authenticate(request, path)?;
        let body = body_of(request, &["grant", "request"])?;
        let grant = text(&body, "grant")?.to_string();
        let Some(grant) = self.combined_mut().grants.remove(&grant).filter(|grant| grant.account == account) else { return Err(Reply::bad("the move can't go on")) };
        let registration = bytes(&body, "request")?;
        let credential = self.accounts[account].email.clone();
        let ticket = random_token();
        let combined = self.combined_mut();
        let (epoch, setup) = &combined.epochs[0];
        let response = setup.registration(&credential, &registration).map_err(|_| Reply::bad("not a registration request"))?;
        let epoch = *epoch;
        combined.tickets.insert(ticket.clone(), grant);
        Ok(Reply::json(200, json!({"epoch": epoch, "response": b64_encode(&response), "ticket": ticket})))
    }

    fn move_prove(&mut self, request: &Request, path: &str) -> R<Reply> {
        let (account, _) = self.authenticate(request, path)?;
        let body = body_of(request, &["ticket", "upload", "wrappedRootKey", "keyVersion", "loginRequest", "recordMac"])?;
        let ticket = text(&body, "ticket")?.to_string();
        let Some(grant) = self.combined_mut().tickets.remove(&ticket).filter(|grant| grant.account == account) else { return Err(Reply::bad("the move can't go on")) };
        let (record, wrapped) = (bytes(&body, "upload")?, bytes(&body, "wrappedRootKey")?);
        let version = body.get("keyVersion").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).ok_or_else(|| Reply::bad("`keyVersion` is missing"))?;
        let login = bytes(&body, "loginRequest")?;
        let credential = self.accounts[account].email.clone();
        if version != self.accounts[account].key_version {
            return Err(Reply::problem(409, "account-changed", "the keys changed"));
        }
        let combined = self.combined.as_ref().expect("combined");
        let (epoch, setup) = &combined.epochs[0];
        let mac = opaque2::record_mac(&opaque2::move_key(&grant.session), *epoch, version, &record, &wrapped);
        if bytes(&body, "recordMac")? != mac.as_bytes() {
            return Err(Reply::bad("the record's MAC is not good"));
        }
        let (response, trial) = setup.login(&credential, Some(&record), &login).map_err(|_| Reply::bad("not an opaque2 request"))?;
        let epoch = *epoch;
        let pending = random_token();
        self.combined_mut().pendings.insert(pending.clone(), Pending { account, record, epoch, wrapped, trial });
        Ok(Reply::json(200, json!({"pending": pending, "loginResponse": b64_encode(&response)})))
    }

    fn move_commit(&mut self, request: &Request, path: &str) -> R<Reply> {
        let (account, _) = self.authenticate(request, path)?;
        let body = body_of(request, &["pending", "finalization"])?;
        let pending = text(&body, "pending")?.to_string();
        let finalization = bytes(&body, "finalization")?;
        if self.combined_mut().done.contains(&pending) {
            return Ok(Reply::empty(204));
        }
        if self.take_attack(|a| matches!(a, super::Attack::MovedAtCommit)).is_some() {
            let email = self.accounts[account].email.clone();
            self.move_to_opaque2(&email, None);
        }
        let Some(held) = self.combined_mut().pendings.remove(&pending).filter(|held| held.account == account) else { return Err(Reply::bad("the move can't go on")) };
        if !held.trial.finish(&finalization) {
            return Err(Reply::problem(401, "unauthorized", "wrong password"));
        }
        // A move only goes up: from the older sign-in, or to a newer epoch
        if self.accounts[account].record2.as_ref().is_some_and(|(epoch, _)| *epoch >= held.epoch) {
            return Err(Reply::problem(409, "account-changed", "the account moved"));
        }
        let account = &mut self.accounts[account];
        account.wrap_before = Some(std::mem::replace(&mut account.wrapped_root_key, held.wrapped));
        account.record2 = Some((held.epoch, held.record));
        self.combined_mut().done.insert(pending);
        Ok(Reply::empty(204))
    }
}
