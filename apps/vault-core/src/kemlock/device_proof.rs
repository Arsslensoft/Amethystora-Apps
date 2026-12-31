//! The second device key (`crypto.md`, "Device proofs"): ML-DSA-87 beside the DPoP key, which a quantum computer could work
//! out from any proof made with it. It signs, with the DPoP proof, wherever that key alone would start or renew a session.
//! One is made for each DPoP key, kept as long as it and deleted with it.

use ml_dsa::{KeyExport, MlDsa87};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use super::Secret;
use super::sig1::Kernel;

/// The purpose of a proof that ends a step of a sign-in: the subject is the login state or the challenge
pub const PURPOSE_SIGN_IN: u8 = 1;
/// Of a refresh: the subject is the refresh token's 32 bytes
pub const PURPOSE_REFRESH: u8 = 2;
/// The raw public key, and a signature
pub const PUBLIC_KEY: usize = 2592;
pub const SIGNATURE: usize = 4627;
const LABEL: &[u8] = b"kemlock/v1/device-proof";

type MlSigningKey = ml_dsa::SigningKey<MlDsa87>;

/// `"kemlock/v1/device-proof" ‖ u8(purpose) ‖ SHA3-256(proof) ‖ SHA3-256(subject)`, where `proof` is the value of the request's
/// `DPoP` header and `subject` the bytes the request carries in base64url
pub fn message(purpose: u8, proof: &str, subject: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(LABEL.len() + 1 + 64);
    out.extend_from_slice(LABEL);
    out.push(purpose);
    out.extend_from_slice(&Sha3_256::digest(proof.as_bytes()));
    out.extend_from_slice(&Sha3_256::digest(subject));
    out
}

/// What a server keeps of the public key
pub fn key_hash(public_key: &[u8]) -> [u8; 32] {
    Sha3_256::digest(public_key).into()
}

/// The private key: its 32-byte seed, wiped on drop and never printed
#[derive(Clone)]
pub struct SecondKey(Secret<32>);

impl SecondKey {
    pub fn generate() -> SecondKey {
        SecondKey(Secret::random())
    }

    /// The seed as the connection keeps it, or none for anything that is not one
    pub fn from_hex(text: &str) -> Option<SecondKey> {
        let bytes = Zeroizing::new(crate::seal::unhex(text)?);
        Secret::from_slice(&bytes).map(SecondKey)
    }

    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(crate::seal::hex(self.0.as_bytes()))
    }

    fn signing_key(&self) -> MlSigningKey {
        let mut xi = Zeroizing::new(ml_dsa::Seed::default());
        xi.copy_from_slice(self.0.as_bytes());
        MlSigningKey::from_seed(&xi)
    }

    pub fn public_key(&self) -> Vec<u8> {
        ml_dsa::Keypair::verifying_key(&self.signing_key()).to_bytes().as_slice().to_vec()
    }

    /// The proof that goes with a request whose `DPoP` header is `proof`: ML-DSA-87, pure, with an empty context
    pub fn sign(&self, purpose: u8, proof: &str, subject: &[u8]) -> Option<Vec<u8>> {
        let signature = self.signing_key().expanded_key().sign_randomized(&message(purpose, proof, subject), &[], &mut Kernel).ok()?;
        Some(signature.encode().as_slice().to_vec())
    }
}

impl std::fmt::Debug for SecondKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[key]")
    }
}

/// Whether a signature is this key's over that message: what a server checks, for the tests' one
#[cfg(any(test, feature = "fake-server"))]
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(encoded), Ok(signature)) = (ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(public_key), ml_dsa::Signature::<MlDsa87>::try_from(signature)) else { return false };
    ml_dsa::VerifyingKey::<MlDsa87>::decode(&encoded).verify_with_context(message, &[], &signature)
}
