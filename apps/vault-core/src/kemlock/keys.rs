//! The account's keys (`crypto.md`, "Account keys"): the root key, the Kemlock user key and its labelled children, the
//! password wrap of the root key, and the account's sealed private keys.
//!
//! An account may have a Secret Key (`secret_key`), a second secret beside the master password. It changes three things, each
//! by the key's kind: the OPAQUE password, the wrap key of the root key and the label of the wrap's aad. With none (version 0)
//! they are what they were: the master key, and the `v1` wrap.

use zeroize::Zeroizing;

use super::aead::{self, hkdf, hkdf_salted, hkdf_sha512};
use super::conv::Uuid;
use super::kx1::{self, Kx1PrivateKey};
use super::secret_key::SecretKey;
use super::sig1::{self, Sig1PrivateKey};
use super::sig2::{AccountSigner, Sig2PrivateKey};
use super::{Error, Key, Result, RootKey};

pub const LABEL_USER: &str = "kemlock/v1/user";
pub const LABEL_PASSWORD_WRAP: &str = "kemlock/v1/password-wrap";
const LABEL_ROOT_WRAP: &str = "kemlock/v1/root-wrap";
/// The labels of an account with an `sk1` Secret Key (`v2`) and with an `sk2` one (`v3`)
const LABEL_AUTH_V2: &str = "kemlock/v2/2skd-auth";
const LABEL_PASSWORD_WRAP_V2: &str = "kemlock/v2/password-wrap";
const LABEL_ROOT_WRAP_V2: &str = "kemlock/v2/root-wrap";
const LABEL_AUTH_V3: &str = "kemlock/v3/2skd-auth";
const LABEL_PASSWORD_WRAP_V3: &str = "kemlock/v3/password-wrap";
const LABEL_ROOT_WRAP_V3: &str = "kemlock/v3/root-wrap";
const LABEL_PRIVATE_KEYS: &str = "kemlock/v1/private-keys";

/// The children of the user key, each under its own label
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Child {
    /// Wraps the item keys of the owner
    ItemWrap,
    /// Seals the account's exchange and signing private keys
    PrivateKeys,
    /// Reserved for the signed manifest's MAC-less parts
    Manifest,
}

impl Child {
    pub fn label(self) -> &'static str {
        match self {
            Child::ItemWrap => "kemlock/v1/item-wrap",
            Child::PrivateKeys => LABEL_PRIVATE_KEYS,
            Child::Manifest => "kemlock/v1/manifest",
        }
    }
}

/// `HKDF(ikm = root, salt = absent, info = "kemlock/v1/user", L = 32)`
pub fn user_key(root: &RootKey) -> Key {
    hkdf(root.as_bytes(), LABEL_USER.as_bytes())
}

/// `HKDF(ikm = user key, salt = absent, info = label, L = 32)`
pub fn child_key(user: &Key, child: Child) -> Key {
    hkdf(user.as_bytes(), child.label().as_bytes())
}

/// The OPAQUE password, at every sign-in. With no Secret Key it is the password key itself (the Argon2id master key); with one,
/// `HKDF(ikm = password key ‖ secret key, salt = the KDF salt, info = the version's "2skd-auth", L = 32)`, SHA-256 for `sk1`
/// and SHA-512 for `sk2`.
pub fn auth_secret(password_key: &Key, secret_key: Option<&SecretKey>, salt: &[u8]) -> Key {
    let Some(secret_key) = secret_key else { return password_key.clone() };
    let ikm = two_secrets(password_key, secret_key, &[]);
    match secret_key {
        SecretKey::V1(_) => hkdf_salted(&ikm, salt, LABEL_AUTH_V2.as_bytes()),
        SecretKey::V2(_) => hkdf_sha512(&ikm, Some(salt), LABEL_AUTH_V3.as_bytes()),
    }
}

/// The wrap key of the root key: `HKDF(ikm = password key ‖ secret key ‖ OPAQUE export key, salt = absent, info = the version's
/// "password-wrap", L = 32)`, with no secret key in it for an account that has none. None of the parts alone opens the wrap.
pub fn password_wrap_key(password_key: &Key, secret_key: Option<&SecretKey>, export_key: &[u8; 64]) -> Key {
    match secret_key {
        None => {
            let mut ikm = Zeroizing::new(Vec::with_capacity(96));
            ikm.extend_from_slice(password_key.as_bytes());
            ikm.extend_from_slice(export_key);
            hkdf(&ikm, LABEL_PASSWORD_WRAP.as_bytes())
        }
        Some(key @ SecretKey::V1(_)) => hkdf(&two_secrets(password_key, key, export_key), LABEL_PASSWORD_WRAP_V2.as_bytes()),
        Some(key @ SecretKey::V2(_)) => hkdf_sha512(&two_secrets(password_key, key, export_key), None, LABEL_PASSWORD_WRAP_V3.as_bytes()),
    }
}

/// `password key (32) ‖ secret key (16 or 32) ‖ rest`, in memory that is wiped and never moves
fn two_secrets(password_key: &Key, secret_key: &SecretKey, rest: &[u8]) -> Zeroizing<Vec<u8>> {
    let secret = secret_key.as_bytes();
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + secret.len() + rest.len()));
    ikm.extend_from_slice(password_key.as_bytes());
    ikm.extend_from_slice(secret);
    ikm.extend_from_slice(rest);
    ikm
}

/// `the version's "root-wrap" ‖ account id (16) ‖ u32be(key version)`
pub fn root_wrap_aad(account: &Uuid, key_version: u32, secret_key: Option<&SecretKey>) -> Vec<u8> {
    let label = match secret_key {
        None => LABEL_ROOT_WRAP,
        Some(SecretKey::V1(_)) => LABEL_ROOT_WRAP_V2,
        Some(SecretKey::V2(_)) => LABEL_ROOT_WRAP_V3,
    };
    let mut aad = label.as_bytes().to_vec();
    aad.extend_from_slice(account.as_bytes());
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad
}

/// The wrapped root key's length: nonce, 64 bytes, tag
pub const WRAPPED_ROOT_KEY: usize = aead::NONCE + 64 + aead::TAG;

/// Wraps the root key under the password wrap key: `nonce(12) ‖ ciphertext(64) ‖ tag(16)`. The Secret Key is the one the wrap key
/// was made with: its kind names the aad.
pub fn wrap_root_key(root: &RootKey, wrap_key: &Key, account: &Uuid, key_version: u32, secret_key: Option<&SecretKey>) -> Vec<u8> {
    aead::seal(wrap_key.as_bytes(), root.as_bytes(), &root_wrap_aad(account, key_version, secret_key))
}

/// With the nonce given: for the vectors
#[cfg(test)]
pub(crate) fn wrap_root_key_with_nonce(root: &RootKey, wrap_key: &Key, nonce: &[u8; 12], account: &Uuid, key_version: u32, secret_key: Option<&SecretKey>) -> Vec<u8> {
    aead::seal_with_nonce(wrap_key.as_bytes(), nonce, root.as_bytes(), &root_wrap_aad(account, key_version, secret_key))
}

pub fn unwrap_root_key(wrapped: &[u8], wrap_key: &Key, account: &Uuid, key_version: u32, secret_key: Option<&SecretKey>) -> Result<RootKey> {
    if wrapped.len() != WRAPPED_ROOT_KEY {
        return Err(Error::Malformed("a wrapped root key is 92 bytes"));
    }
    let plain = aead::open(wrap_key.as_bytes(), wrapped, &root_wrap_aad(account, key_version, secret_key))?;
    RootKey::from_slice(&plain).ok_or(Error::Unopened)
}

/// The account's two private keys
#[derive(Clone, Debug)]
pub struct PrivateKeys {
    pub kx1: Kx1PrivateKey,
    pub signing: AccountSigner,
}

/// `u8(kind) ‖ kx1 private key (96) ‖ signing private key (64)`: kind 1 is `sig1`, 2 is `sig2`
const PRIVATE_KEYS_PLAIN: usize = 1 + kx1::PRIVATE_KEY + sig1::PRIVATE_KEY;
/// The sealed private keys' length: nonce, 161 bytes, tag
pub const SEALED_PRIVATE_KEYS: usize = aead::NONCE + PRIVATE_KEYS_PLAIN + aead::TAG;

impl PrivateKeys {
    /// Keys as most accounts have them today, with a `sig1` signing key
    pub fn generate() -> PrivateKeys {
        PrivateKeys { kx1: Kx1PrivateKey::generate(), signing: AccountSigner::Sig1(Sig1PrivateKey::generate()) }
    }

    /// Keys with a `sig2` signing key
    pub fn generate_sig2() -> PrivateKeys {
        PrivateKeys { kx1: Kx1PrivateKey::generate(), signing: AccountSigner::Sig2(Sig2PrivateKey::generate()) }
    }

    /// Sealed under the user key's `private-keys` child; the aad is
    /// `"kemlock/v1/private-keys" ‖ account id (16) ‖ u32be(key version)`, the key version being the bundle's
    pub fn seal(&self, user: &Key, account: &Uuid, key_version: u32) -> Vec<u8> {
        aead::seal(child_key(user, Child::PrivateKeys).as_bytes(), &self.plain(), &private_keys_aad(account, key_version))
    }

    #[cfg(test)]
    pub(crate) fn seal_with_nonce(&self, user: &Key, nonce: &[u8; 12], account: &Uuid, key_version: u32) -> Vec<u8> {
        aead::seal_with_nonce(child_key(user, Child::PrivateKeys).as_bytes(), nonce, &self.plain(), &private_keys_aad(account, key_version))
    }

    fn plain(&self) -> Zeroizing<Vec<u8>> {
        let mut plain = Zeroizing::new(Vec::with_capacity(PRIVATE_KEYS_PLAIN));
        plain.push(self.signing.kind());
        plain.extend_from_slice(self.kx1.as_bytes());
        plain.extend_from_slice(self.signing.as_bytes());
        plain
    }

    pub fn open(sealed: &[u8], user: &Key, account: &Uuid, key_version: u32) -> Result<PrivateKeys> {
        if sealed.len() != SEALED_PRIVATE_KEYS {
            return Err(Error::Malformed("sealed private keys are 189 bytes"));
        }
        let plain = aead::open(child_key(user, Child::PrivateKeys).as_bytes(), sealed, &private_keys_aad(account, key_version))?;
        if plain.len() != PRIVATE_KEYS_PLAIN {
            return Err(Error::Malformed("an unknown private keys version"));
        }
        Ok(PrivateKeys {
            kx1: Kx1PrivateKey::from_bytes(&plain[1..1 + kx1::PRIVATE_KEY])?,
            signing: AccountSigner::from_kind(plain[0], &plain[1 + kx1::PRIVATE_KEY..])?,
        })
    }
}

fn private_keys_aad(account: &Uuid, key_version: u32) -> Vec<u8> {
    let mut aad = LABEL_PRIVATE_KEYS.as_bytes().to_vec();
    aad.extend_from_slice(account.as_bytes());
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad
}
