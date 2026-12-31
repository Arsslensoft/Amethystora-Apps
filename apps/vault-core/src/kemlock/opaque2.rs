//! `opaque2`, the stronger password sign-in (`opaque2-pq-spec.md` section 4): the client's half. The password is blinded with
//! the ristretto255 OPRF of RFC 9497 and travels inside a `kx1` (ML-KEM-1024 and X25519) exchange with the server, and both
//! sides prove themselves over three `kx1` secrets. Also the sign-in's proofs made with a session key: the server's identity,
//! the device's key and the account's move.
//!
//! The password input is what the caller derived: the auth secret of an account with a Secret Key, else the master key. The
//! credential identifier is the email, trimmed and lower-cased (`opaque::credential_identifier`).

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use sha3::{Digest, Sha3_256};
use voprf::{EvaluationElement, OprfClient, Ristretto255};
use zeroize::Zeroizing;

use super::aead;
use super::conv::{lp, put_lp};
use super::kx1::{self, Kx1PrivateKey, Kx1PublicKey};
use super::opaque::Kernel;
use super::sig2::{CONTEXT_SERVER_KEY, Sig2PublicKey};
use super::{Error, Key, Result, Secret};

pub const REGISTRATION_REQUEST: usize = 1664;
pub const REGISTRATION_RESPONSE: usize = 60;
pub const RECORD: usize = 1854;
pub const LOGIN_REQUEST: usize = 3296;
pub const LOGIN_RESPONSE: usize = 3608;
pub const FINALIZATION: usize = 64;
/// A nonce of a sign-in, and of the envelope's mask
const NONCE: usize = 32;
const ELEMENT: usize = 32;
/// The sealed blinded element: nonce, element, tag
#[cfg(test)]
const SEALED_ELEMENT: usize = aead::NONCE + ELEMENT + aead::TAG;
/// The envelope: the client's `kx1` private key, the server key's hash and the export key, sealed
const ENVELOPE: usize = aead::NONCE + kx1::PRIVATE_KEY + 32 + 64 + aead::TAG;
const MASKED_ENVELOPE: usize = NONCE + ENVELOPE;
const SEALED_ANSWER: usize = aead::NONCE + ELEMENT + MASKED_ENVELOPE + aead::TAG;

const SIGN_IN_DEVICE: &[u8] = b"kemlock/v2/sign-in/device";
const MOVE_KEY: &[u8] = b"kemlock/v2/account-move/key";
const MOVE_RECORD: &[u8] = b"kemlock/v2/account-move/record";

/// `"kemlock/v2/opaque2/<name>"`
fn label(name: &str) -> Vec<u8> {
    [b"kemlock/v2/opaque2/".as_slice(), name.as_bytes()].concat()
}

fn kdf<const N: usize>(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Secret<N> {
    aead::hkdf_sha512(ikm, salt, info)
}

fn mac_of(key: &[u8], parts: &[&[u8]]) -> Hmac<Sha512> {
    let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
    for part in parts {
        mac.update(part);
    }
    mac
}

fn tag_of(key: &[u8], parts: &[&[u8]]) -> Secret<64> {
    let tag = mac_of(key, parts).finalize().into_bytes();
    Secret::build(|out| out.copy_from_slice(&tag))
}

/// `L(name) ‖ u32be(epoch) ‖ lp(credential) ‖ rest`: the data a message is bound to
fn bound(name: &str, epoch: u32, credential: &str, rest: &[&[u8]]) -> Vec<u8> {
    let mut aad = label(name);
    aad.extend_from_slice(&epoch.to_be_bytes());
    put_lp(&mut aad, credential.as_bytes());
    for part in rest {
        aad.extend_from_slice(part);
    }
    aad
}

// --- The server's keys --------------------------------------------------------------------------------------------------------

/// What the server's identity signs for one epoch's `kx1` key
pub fn server_key_message(epoch: u32, kx1_public: &[u8]) -> Vec<u8> {
    let mut message = label("server-key");
    message.extend_from_slice(&epoch.to_be_bytes());
    message.extend_from_slice(kx1_public);
    message
}

/// Whether `identity` signed `kx1_public` for `epoch`
pub fn verify_server_key(identity: &Sig2PublicKey, epoch: u32, kx1_public: &[u8], signature: &[u8]) -> Result<()> {
    identity.verify(CONTEXT_SERVER_KEY, &server_key_message(epoch, kx1_public), signature)
}

// --- The OPRF -----------------------------------------------------------------------------------------------------------------

struct Blinded {
    oprf: OprfClient<Ristretto255>,
    element: [u8; ELEMENT],
}

fn blind(password: &Key) -> Result<Blinded> {
    let blinded = OprfClient::<Ristretto255>::blind(password.as_bytes(), &mut Kernel).map_err(|_| Error::Unopened)?;
    let element = <[u8; ELEMENT]>::try_from(blinded.message.serialize().as_slice()).map_err(|_| Error::Unopened)?;
    Ok(Blinded { oprf: blinded.state, element })
}

/// `randomized_pwd`: what the OPRF's output and the password make. An element the server sent back unchanged is refused.
fn randomize(blinded: &Blinded, password: &Key, evaluated: &[u8]) -> Result<Key> {
    if evaluated == blinded.element {
        return Err(Error::Unopened);
    }
    let evaluated = EvaluationElement::<Ristretto255>::deserialize(evaluated).map_err(|_| Error::Unopened)?;
    let output = blinded.oprf.finalize(password.as_bytes(), &evaluated).map_err(|_| Error::Unopened)?;
    let mut ikm = Zeroizing::new(Vec::with_capacity(64 + 32));
    ikm.extend_from_slice(output.as_slice());
    ikm.extend_from_slice(password.as_bytes());
    Ok(kdf(&ikm, None, &label("envelope-key")))
}

fn export_key_of(randomized: &Key) -> Secret<64> {
    kdf(randomized.as_bytes(), None, &label("export-key"))
}

fn masking_key_of(randomized: &Key) -> Key {
    kdf(randomized.as_bytes(), None, &label("masking-key"))
}

fn envelope_aad(credential: &str) -> Vec<u8> {
    let mut aad = label("envelope");
    aad.extend_from_slice(&lp(credential.as_bytes()));
    aad
}

fn server_key_hash(kx1_public: &Kx1PublicKey) -> [u8; 32] {
    Sha3_256::digest(kx1_public.as_bytes()).into()
}

// --- Registration --------------------------------------------------------------------------------------------------------------

/// Registration after its first message
pub struct RegistrationState {
    epoch: u32,
    credential: String,
    k_reg: Key,
    ct_s: Vec<u8>,
    blinded: Blinded,
}

/// What registration gives: the record to send, and the export key
pub struct Registered {
    pub record: Vec<u8>,
    pub export_key: Secret<64>,
}

/// The registration request (1664 bytes) to the server key of `epoch`
pub fn registration_start(password: &Key, epoch: u32, credential: &str, server: &Kx1PublicKey) -> Result<(RegistrationState, Vec<u8>)> {
    let (ct_s, ss_s) = server.encapsulate()?;
    let k_reg: Key = kdf(ss_s.as_bytes(), None, &label("reg-ch"));
    let blinded = blind(password)?;
    let sealed = aead::seal(k_reg.as_bytes(), &blinded.element, &bound("reg-req", epoch, credential, &[&ct_s]));
    let mut request = Vec::with_capacity(REGISTRATION_REQUEST);
    request.extend_from_slice(&epoch.to_be_bytes());
    request.extend_from_slice(&ct_s);
    request.extend_from_slice(&sealed);
    Ok((RegistrationState { epoch, credential: credential.to_string(), k_reg, ct_s, blinded }, request))
}

/// Finishes registration with the server's answer (60 bytes): the record (1854 bytes) and the export key
pub fn registration_finish(state: RegistrationState, password: &Key, server: &Kx1PublicKey, response: &[u8]) -> Result<Registered> {
    if response.len() != REGISTRATION_RESPONSE {
        return Err(Error::Malformed("an opaque2 registration answer is 60 bytes"));
    }
    let aad = bound("reg-resp", state.epoch, &state.credential, &[&state.ct_s]);
    let evaluated = aead::open(state.k_reg.as_bytes(), response, &aad)?;
    let randomized = randomize(&state.blinded, password, &evaluated)?;
    let client = Kx1PrivateKey::generate();
    let envelope = aead::seal(randomized.as_bytes(), &envelope_plain(&client, server, &export_key_of(&randomized)), &envelope_aad(&state.credential));
    Ok(Registered { record: record_of(&client, &masking_key_of(&randomized), &envelope), export_key: export_key_of(&randomized) })
}

fn envelope_plain(client: &Kx1PrivateKey, server: &Kx1PublicKey, export_key: &Secret<64>) -> Zeroizing<Vec<u8>> {
    let mut plain = Zeroizing::new(Vec::with_capacity(kx1::PRIVATE_KEY + 32 + 64));
    plain.extend_from_slice(client.as_bytes());
    plain.extend_from_slice(&server_key_hash(server));
    plain.extend_from_slice(export_key.as_bytes());
    plain
}

/// `u8(2) ‖ u8(1) ‖ client kx1 public key ‖ masking key ‖ envelope`
fn record_of(client: &Kx1PrivateKey, masking_key: &Key, envelope: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(RECORD);
    record.extend_from_slice(&[2, 1]);
    record.extend_from_slice(client.public_key().as_bytes());
    record.extend_from_slice(masking_key.as_bytes());
    record.extend_from_slice(envelope);
    record
}

// --- Sign-in -------------------------------------------------------------------------------------------------------------------

/// A sign-in after its first message
pub struct LoginState {
    epoch: u32,
    credential: String,
    client_nonce: [u8; NONCE],
    ct_s: Vec<u8>,
    ss_s: Key,
    ephemeral: Kx1PrivateKey,
    ephemeral_public: Vec<u8>,
    blinded: Blinded,
}

/// What a sign-in gives: the finalization to send, the export key and the session key
pub struct LoggedIn {
    pub finalization: Vec<u8>,
    pub export_key: Secret<64>,
    pub session_key: Secret<64>,
}

/// The login request (3296 bytes): `u32be(epoch) ‖ client nonce ‖ ct_s ‖ ephemeral public key ‖ sealed blinded element`
pub fn login_start(password: &Key, epoch: u32, credential: &str, server: &Kx1PublicKey) -> Result<(LoginState, Vec<u8>)> {
    let client_nonce: [u8; NONCE] = crate::seal::random_array();
    let (ct_s, ss_s) = server.encapsulate()?;
    let ephemeral = Kx1PrivateKey::generate();
    let ephemeral_public = ephemeral.public_key().as_bytes().to_vec();
    let blinded = blind(password)?;
    let k_ch1 = first_key(&ss_s, &client_nonce);
    let aad = bound("ch1-req", epoch, credential, &[&ct_s, &ephemeral_public]);
    let sealed = aead::seal(k_ch1.as_bytes(), &blinded.element, &aad);
    let mut request = Vec::with_capacity(LOGIN_REQUEST);
    request.extend_from_slice(&epoch.to_be_bytes());
    request.extend_from_slice(&client_nonce);
    request.extend_from_slice(&ct_s);
    request.extend_from_slice(&ephemeral_public);
    request.extend_from_slice(&sealed);
    let state = LoginState { epoch, credential: credential.to_string(), client_nonce, ct_s, ss_s, ephemeral, ephemeral_public, blinded };
    Ok((state, request))
}

fn first_key(ss_s: &Key, client_nonce: &[u8]) -> Key {
    kdf(ss_s.as_bytes(), None, &[label("ch1").as_slice(), client_nonce].concat())
}

/// Finishes a sign-in with the server's answer (3608 bytes): accepted only when the envelope opens, the hash in it is that of
/// `server`, and the server's MAC verifies. A wrong password, a server that does not hold the record and a changed message all
/// fail the same way, as `Unopened`.
pub fn login_finish(state: &LoginState, password: &Key, server: &Kx1PublicKey, response: &[u8]) -> Result<LoggedIn> {
    if response.len() != LOGIN_RESPONSE {
        return Err(Error::Malformed("an opaque2 login answer is 3608 bytes"));
    }
    let (server_nonce, rest) = response.split_at(NONCE);
    let (ct_e, rest) = rest.split_at(kx1::CIPHERTEXT);
    let (ct_c, rest) = rest.split_at(kx1::CIPHERTEXT);
    let (sealed, server_mac) = rest.split_at(SEALED_ANSWER);
    let ss_e = state.ephemeral.decapsulate(ct_e)?;
    let mut both = Zeroizing::new(state.ss_s.as_bytes().to_vec());
    both.extend_from_slice(ss_e.as_bytes());
    let k_ch2: Key = kdf(&both, None, &[label("ch2").as_slice(), server_nonce].concat());
    let mut aad = label("ch2-resp");
    aad.extend_from_slice(&state.epoch.to_be_bytes());
    for part in [&state.client_nonce[..], server_nonce, &state.ct_s, ct_e, ct_c] {
        aad.extend_from_slice(part);
    }
    let opened = aead::open(k_ch2.as_bytes(), sealed, &aad)?;
    if opened.len() != ELEMENT + MASKED_ENVELOPE {
        return Err(Error::Malformed("an opaque2 login answer's content"));
    }
    let (evaluated, masked) = opened.split_at(ELEMENT);
    let randomized = randomize(&state.blinded, password, evaluated)?;
    let (mask_nonce, hidden) = masked.split_at(NONCE);
    let pad: Secret<ENVELOPE> = kdf(masking_key_of(&randomized).as_bytes(), Some(mask_nonce), &label("credential-pad"));
    let envelope: Vec<u8> = hidden.iter().zip(pad.as_bytes()).map(|(a, b)| a ^ b).collect();
    let plain = aead::open(randomized.as_bytes(), &envelope, &envelope_aad(&state.credential))?;
    if plain.len() != kx1::PRIVATE_KEY + 32 + 64 || plain[kx1::PRIVATE_KEY..kx1::PRIVATE_KEY + 32] != server_key_hash(server) {
        return Err(Error::Unopened);
    }
    let client = Kx1PrivateKey::from_bytes(&plain[..kx1::PRIVATE_KEY])?;
    let ss_c = client.decapsulate(ct_c)?;
    let mut transcript = Sha3_256::new();
    transcript.update(label("tr2"));
    transcript.update(lp(state.credential.as_bytes()));
    transcript.update(state.epoch.to_be_bytes());
    for part in [&state.client_nonce[..], server_nonce, server.as_bytes(), &state.ct_s, &state.ephemeral_public, ct_e, ct_c, masked] {
        transcript.update(part);
    }
    let transcript: [u8; 32] = transcript.finalize().into();
    let mut ikm = both;
    ikm.extend_from_slice(ss_c.as_bytes());
    let server_key: Secret<64> = kdf(&ikm, Some(&transcript), &label("s-mac"));
    mac_of(server_key.as_bytes(), &[&transcript]).verify_slice(server_mac).map_err(|_| Error::Unopened)?;
    let client_key: Secret<64> = kdf(&ikm, Some(&transcript), &label("c-mac"));
    let finalization = tag_of(client_key.as_bytes(), &[&transcript, server_mac]).as_bytes().to_vec();
    Ok(LoggedIn { finalization, export_key: export_key_of(&randomized), session_key: kdf(&ikm, Some(&transcript), &label("session")) })
}

// --- What a session key proves -------------------------------------------------------------------------------------------------

/// The device's proof that it took part with this DPoP key: a MAC of its thumbprint under the session key
pub fn device_mac(session_key: &Secret<64>, thumbprint: &str) -> Secret<64> {
    tag_of(session_key.as_bytes(), &[SIGN_IN_DEVICE, thumbprint.as_bytes()])
}

/// Whether the server's identity key came from the holder of the session key: `protocol` is the one that signed in
pub fn verify_identity(session_key: &Secret<64>, protocol: u8, public_key: &[u8], mac: &[u8]) -> Result<()> {
    let name: &[u8] = if protocol == 2 { b"kemlock/v2/opaque2/identity" } else { b"kemlock/v2/opaque1/identity" };
    mac_of(session_key.as_bytes(), &[name, public_key]).verify_slice(mac).map_err(|_| Error::Unopened)
}

/// The key an account's move is bound with
pub fn move_key(session_key: &Secret<64>) -> Secret<64> {
    tag_of(session_key.as_bytes(), &[MOVE_KEY])
}

/// The MAC of the record a move uploads and the wrap of the root key beside it
pub fn record_mac(move_key: &Secret<64>, epoch: u32, key_version: u32, record: &[u8], wrapped_root_key: &[u8]) -> Secret<64> {
    tag_of(move_key.as_bytes(), &[MOVE_RECORD, &epoch.to_be_bytes(), &key_version.to_be_bytes(), &lp(record), &lp(wrapped_root_key)])
}

// --- What only the tests need --------------------------------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod known {
    //! States and records rebuilt from a vector's values
    use super::*;

    /// The state a login had, from the request it sent and the values the vector holds beside it
    pub(crate) fn login_state(credential: &str, request: &[u8], oprf_client_state: &[u8], ss_s: &[u8], ephemeral: &[u8]) -> (LoginState, Vec<u8>) {
        let epoch = u32::from_be_bytes(request[..4].try_into().expect("4 bytes"));
        let client_nonce: [u8; NONCE] = request[4..36].try_into().expect("32 bytes");
        let ct_s = request[36..36 + kx1::CIPHERTEXT].to_vec();
        let ephemeral = Kx1PrivateKey::from_bytes(ephemeral).expect("a private key");
        let ephemeral_public = ephemeral.public_key().as_bytes().to_vec();
        let oprf = OprfClient::<Ristretto255>::deserialize(oprf_client_state).expect("a blind");
        let ss_s = Key::from_slice(ss_s).expect("32 bytes");
        let k_ch1 = first_key(&ss_s, &client_nonce);
        let aad = bound("ch1-req", epoch, credential, &[&ct_s, &ephemeral_public]);
        let sealed = &request[request.len() - SEALED_ELEMENT..];
        let element: [u8; ELEMENT] = aead::open(k_ch1.as_bytes(), sealed, &aad).expect("the request opens")[..].try_into().expect("32 bytes");
        // The request made again from the state, under the vector's nonce
        let mut again = request[..request.len() - SEALED_ELEMENT].to_vec();
        again.extend_from_slice(&aead::seal_with_nonce(k_ch1.as_bytes(), sealed[..aead::NONCE].try_into().expect("12 bytes"), &element, &aad));
        let blinded = Blinded { oprf, element };
        (LoginState { epoch, credential: credential.to_string(), client_nonce, ct_s, ss_s, ephemeral, ephemeral_public, blinded }, again)
    }

    pub(crate) fn blinded_of(state: &LoginState) -> [u8; ELEMENT] {
        state.blinded.element
    }

    /// The record a registration answer leads to, with the client key and envelope nonce a vector's record has
    pub(crate) fn record_like(password: &Key, credential: &str, server: &Kx1PublicKey, request: &[u8], oprf_client_state: &[u8], k_reg: &[u8], response: &[u8], record: &[u8]) -> (Vec<u8>, Secret<64>) {
        let epoch = u32::from_be_bytes(request[..4].try_into().expect("4 bytes"));
        let ct_s = &request[4..4 + kx1::CIPHERTEXT];
        let k_reg = Key::from_slice(k_reg).expect("32 bytes");
        let element = aead::open(k_reg.as_bytes(), &request[4 + kx1::CIPHERTEXT..], &bound("reg-req", epoch, credential, &[ct_s])).expect("the request opens");
        let blinded = Blinded { oprf: OprfClient::<Ristretto255>::deserialize(oprf_client_state).expect("a blind"), element: element[..].try_into().expect("32 bytes") };
        let evaluated = aead::open(k_reg.as_bytes(), response, &bound("reg-resp", epoch, credential, &[ct_s])).expect("the answer opens");
        let randomized = randomize(&blinded, password, &evaluated).expect("an element");
        let envelope = &record[record.len() - ENVELOPE..];
        let plain = aead::open(randomized.as_bytes(), envelope, &envelope_aad(credential)).expect("the envelope opens");
        let client = Kx1PrivateKey::from_bytes(&plain[..kx1::PRIVATE_KEY]).expect("a private key");
        let export_key = export_key_of(&randomized);
        let again = aead::seal_with_nonce(randomized.as_bytes(), envelope[..aead::NONCE].try_into().expect("12 bytes"), &envelope_plain(&client, server, &export_key), &envelope_aad(credential));
        (record_of(&client, &masking_key_of(&randomized), &again), export_key)
    }
}

// --- The server's half, for the fake server of the tests -----------------------------------------------------------------------

#[cfg(any(test, feature = "fake-server"))]
pub(crate) mod server {
    use voprf::{BlindedElement, OprfServer};

    use super::*;

    /// A server's keys for one epoch
    pub(crate) struct Setup {
        pub kx1: Kx1PrivateKey,
        seed: [u8; 32],
    }

    /// A login the server is in the middle of
    pub(crate) struct Started {
        expected: Vec<u8>,
        pub session_key: Secret<64>,
    }

    impl Started {
        pub(crate) fn finish(&self, finalization: &[u8]) -> bool {
            self.expected == finalization
        }
    }

    impl Setup {
        pub(crate) fn new() -> Setup {
            Setup { kx1: Kx1PrivateKey::generate(), seed: crate::seal::random_array() }
        }

        fn evaluate(&self, credential: &str, element: &[u8]) -> Result<Vec<u8>> {
            let oprf = OprfServer::<Ristretto255>::new_from_seed(&self.seed, credential.as_bytes()).map_err(|_| Error::Unopened)?;
            let element = BlindedElement::<Ristretto255>::deserialize(element).map_err(|_| Error::Unopened)?;
            Ok(oprf.blind_evaluate(&element).serialize().to_vec())
        }

        pub(crate) fn registration(&self, credential: &str, request: &[u8]) -> Result<Vec<u8>> {
            if request.len() != REGISTRATION_REQUEST {
                return Err(Error::Malformed("an opaque2 registration request is 1664 bytes"));
            }
            let epoch = u32::from_be_bytes(request[..4].try_into().expect("4 bytes"));
            let ct_s = &request[4..4 + kx1::CIPHERTEXT];
            let ss_s = self.kx1.decapsulate(ct_s)?;
            let k_reg: Key = kdf(ss_s.as_bytes(), None, &label("reg-ch"));
            let element = aead::open(k_reg.as_bytes(), &request[4 + kx1::CIPHERTEXT..], &bound("reg-req", epoch, credential, &[ct_s]))?;
            let evaluated = self.evaluate(credential, &element)?;
            Ok(aead::seal(k_reg.as_bytes(), &evaluated, &bound("reg-resp", epoch, credential, &[ct_s])))
        }

        /// The answer to a login request against a record; with no record, against one made up, as the real server answers an
        /// address it does not know
        pub(crate) fn login(&self, credential: &str, record: Option<&[u8]>, request: &[u8]) -> Result<(Vec<u8>, Started)> {
            if request.len() != LOGIN_REQUEST {
                return Err(Error::Malformed("an opaque2 login request is 3296 bytes"));
            }
            let made_up;
            let record = match record {
                Some(record) => record,
                None => {
                    let mut envelope = vec![0u8; ENVELOPE];
                    crate::seal::random(&mut envelope);
                    made_up = record_of(&Kx1PrivateKey::generate(), &Key::random(), &envelope);
                    &made_up
                }
            };
            let client = Kx1PublicKey::from_bytes(&record[2..2 + kx1::PUBLIC_KEY])?;
            let masking_key = Key::from_slice(&record[2 + kx1::PUBLIC_KEY..2 + kx1::PUBLIC_KEY + 32]).expect("32 bytes");
            let envelope = &record[2 + kx1::PUBLIC_KEY + 32..];
            let epoch = u32::from_be_bytes(request[..4].try_into().expect("4 bytes"));
            let client_nonce = &request[4..36];
            let (ct_s, rest) = request[36..].split_at(kx1::CIPHERTEXT);
            let (ephemeral_public, sealed) = rest.split_at(kx1::PUBLIC_KEY);
            let ss_s = self.kx1.decapsulate(ct_s)?;
            let k_ch1 = first_key(&ss_s, client_nonce);
            let element = aead::open(k_ch1.as_bytes(), sealed, &bound("ch1-req", epoch, credential, &[ct_s, ephemeral_public]))?;
            let mut inside = self.evaluate(credential, &element)?;
            let mask_nonce: [u8; NONCE] = crate::seal::random_array();
            let pad: Secret<ENVELOPE> = kdf(masking_key.as_bytes(), Some(&mask_nonce), &label("credential-pad"));
            let mut masked = mask_nonce.to_vec();
            masked.extend(envelope.iter().zip(pad.as_bytes()).map(|(a, b)| a ^ b));
            inside.extend_from_slice(&masked);
            let (ct_e, ss_e) = Kx1PublicKey::from_bytes(ephemeral_public)?.encapsulate()?;
            let (ct_c, ss_c) = client.encapsulate()?;
            let server_nonce: [u8; NONCE] = crate::seal::random_array();
            let mut both = ss_s.as_bytes().to_vec();
            both.extend_from_slice(ss_e.as_bytes());
            let k_ch2: Key = kdf(&both, None, &[label("ch2").as_slice(), &server_nonce].concat());
            let mut aad = label("ch2-resp");
            aad.extend_from_slice(&epoch.to_be_bytes());
            for part in [client_nonce, &server_nonce[..], ct_s, &ct_e, &ct_c] {
                aad.extend_from_slice(part);
            }
            let sealed_answer = aead::seal(k_ch2.as_bytes(), &inside, &aad);
            let mut transcript = Sha3_256::new();
            transcript.update(label("tr2"));
            transcript.update(lp(credential.as_bytes()));
            transcript.update(epoch.to_be_bytes());
            let server_public = self.kx1.public_key();
            for part in [client_nonce, &server_nonce[..], server_public.as_bytes(), ct_s, ephemeral_public, &ct_e, &ct_c, &masked] {
                transcript.update(part);
            }
            let transcript: [u8; 32] = transcript.finalize().into();
            both.extend_from_slice(ss_c.as_bytes());
            let server_key: Secret<64> = kdf(&both, Some(&transcript), &label("s-mac"));
            let server_mac = tag_of(server_key.as_bytes(), &[&transcript]).as_bytes().to_vec();
            let client_key: Secret<64> = kdf(&both, Some(&transcript), &label("c-mac"));
            let expected = tag_of(client_key.as_bytes(), &[&transcript, &server_mac]).as_bytes().to_vec();
            let mut response = Vec::with_capacity(LOGIN_RESPONSE);
            for part in [&server_nonce[..], &ct_e, &ct_c, &sealed_answer, &server_mac] {
                response.extend_from_slice(part);
            }
            Ok((response, Started { expected, session_key: kdf(&both, Some(&transcript), &label("session")) }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass() -> Key {
        Key::random()
    }

    fn registered(server: &server::Setup, password: &Key, credential: &str) -> Vec<u8> {
        let public = server.kx1.public_key();
        let (state, request) = registration_start(password, 1, credential, &public).unwrap();
        assert_eq!(request.len(), REGISTRATION_REQUEST);
        let response = server.registration(credential, &request).unwrap();
        assert_eq!(response.len(), REGISTRATION_RESPONSE);
        let registered = registration_finish(state, password, &public, &response).unwrap();
        assert_eq!(registered.record.len(), RECORD);
        registered.record
    }

    #[test]
    fn a_registered_password_signs_in_and_another_does_not() {
        let server = server::Setup::new();
        let public = server.kx1.public_key();
        let password = pass();
        let record = registered(&server, &password, "a@example.com");
        let (state, request) = login_start(&password, 1, "a@example.com", &public).unwrap();
        assert_eq!(request.len(), LOGIN_REQUEST);
        let (response, started) = server.login("a@example.com", Some(&record), &request).unwrap();
        assert_eq!(response.len(), LOGIN_RESPONSE);
        let logged = login_finish(&state, &password, &public, &response).unwrap();
        assert!(started.finish(&logged.finalization));
        assert_eq!(logged.session_key, started.session_key);
        // Another password, another server key, a changed byte of any part, and an address with no record
        let other = pass();
        let (state, request) = login_start(&other, 1, "a@example.com", &public).unwrap();
        let (response, _) = server.login("a@example.com", Some(&record), &request).unwrap();
        assert!(login_finish(&state, &other, &public, &response).is_err());
        let (state, request) = login_start(&password, 1, "a@example.com", &public).unwrap();
        let (response, _) = server.login("a@example.com", Some(&record), &request).unwrap();
        assert!(login_finish(&state, &password, &Kx1PrivateKey::generate().public_key(), &response).is_err());
        for at in [0, 40, 1700, 3300, response.len() - 1] {
            let mut changed = response.clone();
            changed[at] ^= 1;
            assert!(login_finish(&state, &password, &public, &changed).is_err(), "byte {at}");
        }
        assert!(login_finish(&state, &password, &public, &response[1..]).is_err());
        let (state, request) = login_start(&password, 1, "b@example.com", &public).unwrap();
        let (response, _) = server.login("b@example.com", None, &request).unwrap();
        assert!(login_finish(&state, &password, &public, &response).is_err());
    }
}
