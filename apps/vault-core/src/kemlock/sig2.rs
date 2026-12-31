//! `sig2`, the stronger hybrid signing key (`crypto.md`, "`sig2`"): ML-DSA-87 and Ed25519, and a signature passes only when
//! both verify over the same message `m' = "kemlock/v2/sig2" ‖ lp(context) ‖ lp(message)`. Also the account's signing key of
//! either kind, `sig1` or `sig2`, which its bundle names.
//!
//! - public key: ML-DSA-87 public key (2592) ‖ Ed25519 public key (32), 2624 bytes
//! - private key: ML-DSA-87 seed ξ (32) ‖ Ed25519 seed (32), 64 bytes
//! - signature: ML-DSA-87 signature over `m'` with an empty context (4627) ‖ Ed25519 signature (64), 4691 bytes

use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use ml_dsa::{KeyExport, MlDsa87};
use zeroize::Zeroizing;

use super::conv::put_lp;
use super::sig1::{self, Kernel, Sig1PrivateKey, Sig1PublicKey};
use super::{Error, Result};

pub const PUBLIC_KEY: usize = 2624;
pub const PRIVATE_KEY: usize = 64;
pub const SIGNATURE: usize = 4691;
const MLDSA_PK: usize = 2592;
const MLDSA_SIG: usize = 4627;
const LABEL: &[u8] = b"kemlock/v2/sig2";

/// The context a server signs its sign-in keys under
pub const CONTEXT_SERVER_KEY: &str = "opaque2-server-key";

type MlSigningKey = ml_dsa::SigningKey<MlDsa87>;
type MlVerifyingKey = ml_dsa::VerifyingKey<MlDsa87>;
type MlSignature = ml_dsa::Signature<MlDsa87>;

/// `m'`: the label, then the context and the message each behind its length
fn signed_message(context: &str, message: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(LABEL.len() + 8 + context.len() + message.len());
    m.extend_from_slice(LABEL);
    put_lp(&mut m, context.as_bytes());
    put_lp(&mut m, message);
    m
}

/// A signing public key: 2624 bytes, both halves checked to be points and keys of their kind
#[derive(Clone, PartialEq, Eq)]
pub struct Sig2PublicKey(Box<[u8; PUBLIC_KEY]>);

impl Sig2PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Sig2PublicKey> {
        let bytes: &[u8; PUBLIC_KEY] = bytes.try_into().map_err(|_| Error::Malformed("a sig2 public key is 2624 bytes"))?;
        let ed = <[u8; 32]>::try_from(&bytes[MLDSA_PK..]).expect("32 bytes");
        let ed = EdVerifyingKey::from_bytes(&ed).map_err(|_| Error::Malformed("an Ed25519 public key"))?;
        if ed.is_weak() {
            return Err(Error::Malformed("an Ed25519 public key"));
        }
        Ok(Sig2PublicKey(Box::new(*bytes)))
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY] {
        &self.0
    }

    /// Passes only when the ML-DSA signature and the Ed25519 signature both verify. Which one failed is never said.
    pub fn verify(&self, context: &str, message: &[u8], signature: &[u8]) -> Result<()> {
        let signature: &[u8; SIGNATURE] = signature.try_into().map_err(|_| Error::Malformed("a sig2 signature is 4691 bytes"))?;
        let m = signed_message(context, message);
        let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(&self.0[..MLDSA_PK]).map_err(|_| Error::Unopened);
        let ml_sig = MlSignature::try_from(&signature[..MLDSA_SIG]).map_err(|_| Error::Unopened);
        let ed_pk = <[u8; 32]>::try_from(&self.0[MLDSA_PK..]).expect("32 bytes");
        let ed_pk = EdVerifyingKey::from_bytes(&ed_pk).map_err(|_| Error::Unopened);
        let ed_bytes = <[u8; 64]>::try_from(&signature[MLDSA_SIG..]).expect("64 bytes");
        let ed_sig = EdSignature::from_bytes(&ed_bytes);
        // Both halves always run, so that the time says nothing about which failed
        let ml_ok = match (encoded, ml_sig) {
            (Ok(encoded), Ok(sig)) => MlVerifyingKey::decode(&encoded).verify_with_context(&m, &[], &sig),
            _ => false,
        };
        let ed_ok = match ed_pk {
            Ok(pk) => pk.verify_strict(&m, &ed_sig).is_ok(),
            Err(_) => false,
        };
        if ml_ok & ed_ok { Ok(()) } else { Err(Error::Unopened) }
    }
}

impl std::fmt::Debug for Sig2PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sig2PublicKey(..)")
    }
}

/// A signing private key: the two seeds, wiped on drop
#[derive(Clone)]
pub struct Sig2PrivateKey(Zeroizing<[u8; PRIVATE_KEY]>);

impl Sig2PrivateKey {
    pub fn generate() -> Sig2PrivateKey {
        let mut bytes = Zeroizing::new([0u8; PRIVATE_KEY]);
        crate::seal::random(&mut bytes[..]);
        Sig2PrivateKey(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Sig2PrivateKey> {
        let bytes: &[u8; PRIVATE_KEY] = bytes.try_into().map_err(|_| Error::Malformed("a sig2 private key is 64 bytes"))?;
        let mut key = Zeroizing::new([0u8; PRIVATE_KEY]);
        key.copy_from_slice(bytes);
        Ok(Sig2PrivateKey(key))
    }

    pub fn as_bytes(&self) -> &[u8; PRIVATE_KEY] {
        &self.0
    }

    fn ml_key(&self) -> MlSigningKey {
        let mut xi = Zeroizing::new(ml_dsa::Seed::default());
        xi.copy_from_slice(&self.0[..32]);
        MlSigningKey::from_seed(&xi)
    }

    fn ed_key(&self) -> EdSigningKey {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&self.0[32..]);
        EdSigningKey::from_bytes(&seed)
    }

    pub fn public_key(&self) -> Sig2PublicKey {
        let mut out = Vec::with_capacity(PUBLIC_KEY);
        out.extend_from_slice(ml_dsa::Keypair::verifying_key(&self.ml_key()).to_bytes().as_slice());
        out.extend_from_slice(self.ed_key().verifying_key().as_bytes());
        Sig2PublicKey(out.into_boxed_slice().try_into().expect("a whole public key"))
    }

    /// A signature under `context`, with ML-DSA hedged by fresh randomness
    pub fn sign(&self, context: &str, message: &[u8]) -> Result<Vec<u8>> {
        let m = signed_message(context, message);
        let ml = self.ml_key().expanded_key().sign_randomized(&m, &[], &mut Kernel).map_err(|_| Error::Unopened)?;
        Ok(self.join(&m, &ml))
    }

    /// With ML-DSA deterministic: the vectors' signatures are
    #[cfg(test)]
    pub(crate) fn sign_deterministic(&self, context: &str, message: &[u8]) -> Result<Vec<u8>> {
        let m = signed_message(context, message);
        let ml = self.ml_key().expanded_key().sign_deterministic(&m, &[]).map_err(|_| Error::Unopened)?;
        Ok(self.join(&m, &ml))
    }

    fn join(&self, m: &[u8], ml: &MlSignature) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE);
        out.extend_from_slice(ml.encode().as_slice());
        out.extend_from_slice(&self.ed_key().sign(m).to_bytes());
        out
    }
}

impl std::fmt::Debug for Sig2PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[key]")
    }
}

/// The account's signing key, of the kind its bundle names
#[derive(Clone, Debug)]
pub enum AccountSigner {
    Sig1(Sig1PrivateKey),
    Sig2(Sig2PrivateKey),
}

/// The account's public signing key, of the kind its bundle names
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountVerifier {
    Sig1(Sig1PublicKey),
    Sig2(Sig2PublicKey),
}

/// What signs what a vault writes: an account's key of either kind, or one of the two
pub trait Signs {
    fn signature(&self, context: &str, message: &[u8]) -> Result<Vec<u8>>;
}

/// What checks what was signed
pub trait Verifies {
    fn check(&self, context: &str, message: &[u8], signature: &[u8]) -> Result<()>;
}

impl Signs for Sig1PrivateKey {
    fn signature(&self, context: &str, message: &[u8]) -> Result<Vec<u8>> {
        self.sign(context, message)
    }
}

impl Signs for Sig2PrivateKey {
    fn signature(&self, context: &str, message: &[u8]) -> Result<Vec<u8>> {
        self.sign(context, message)
    }
}

impl Verifies for Sig1PublicKey {
    fn check(&self, context: &str, message: &[u8], signature: &[u8]) -> Result<()> {
        self.verify(context, message, signature)
    }
}

impl Verifies for Sig2PublicKey {
    fn check(&self, context: &str, message: &[u8], signature: &[u8]) -> Result<()> {
        self.verify(context, message, signature)
    }
}

impl Signs for AccountSigner {
    fn signature(&self, context: &str, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            AccountSigner::Sig1(key) => key.sign(context, message),
            AccountSigner::Sig2(key) => key.sign(context, message),
        }
    }
}

impl Verifies for AccountVerifier {
    fn check(&self, context: &str, message: &[u8], signature: &[u8]) -> Result<()> {
        match self {
            AccountVerifier::Sig1(key) => key.verify(context, message, signature),
            AccountVerifier::Sig2(key) => key.verify(context, message, signature),
        }
    }
}

impl AccountSigner {
    /// The kind byte the sealed private keys start with
    pub fn kind(&self) -> u8 {
        match self {
            AccountSigner::Sig1(_) => 1,
            AccountSigner::Sig2(_) => 2,
        }
    }

    pub fn from_kind(kind: u8, bytes: &[u8]) -> Result<AccountSigner> {
        match kind {
            1 => Ok(AccountSigner::Sig1(Sig1PrivateKey::from_bytes(bytes)?)),
            2 => Ok(AccountSigner::Sig2(Sig2PrivateKey::from_bytes(bytes)?)),
            _ => Err(Error::Malformed("a signing key is of kind 1 or 2")),
        }
    }

    pub fn as_bytes(&self) -> &[u8; sig1::PRIVATE_KEY] {
        match self {
            AccountSigner::Sig1(key) => key.as_bytes(),
            AccountSigner::Sig2(key) => key.as_bytes(),
        }
    }

    pub fn public_key(&self) -> AccountVerifier {
        match self {
            AccountSigner::Sig1(key) => AccountVerifier::Sig1(key.public_key()),
            AccountSigner::Sig2(key) => AccountVerifier::Sig2(key.public_key()),
        }
    }
}

impl AccountVerifier {
    pub fn kind(&self) -> u8 {
        match self {
            AccountVerifier::Sig1(_) => 1,
            AccountVerifier::Sig2(_) => 2,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            AccountVerifier::Sig1(key) => key.as_bytes(),
            AccountVerifier::Sig2(key) => key.as_bytes(),
        }
    }
}
