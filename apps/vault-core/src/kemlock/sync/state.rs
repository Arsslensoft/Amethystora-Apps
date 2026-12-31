//! What a Kemlock connection keeps beside the fields every connection has (`sync::merge::Connection`): its DPoP key, its device, the
//! account's keys as the server holds them, the no-downgrade record, and where the sync cursor and the signed manifest stand. It lives
//! in the connection's item, which is service-only and sealed in the vault.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::kemlock::secret_key::{self, SecretKey};

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct KemlockState {
    /// The device's DPoP key (an Ed25519 seed, in hex): the tokens are bound to it
    pub dpop_key: String,
    /// The account's Secret Key, for an account that has one: kept as its text, used again when the person signs in again, and
    /// never sent. A run does not need it
    #[serde(default, with = "secret_key::kept")]
    pub secret_key: Option<SecretKey>,
    pub device_id: String,
    /// The key version of the account's bundle and of every item this client writes
    pub key_version: u32,
    /// The settings of the last good sign-in: a later prelogin asking for less is refused
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    /// What `GET /account/keys` gave, as the server sends it (base64url): the signed bundle, and the private keys sealed under the root
    pub public_bundle: String,
    pub bundle_signature: String,
    pub sealed_private_keys: String,
    /// The sync cursor, stored only once a run has finished writing
    #[serde(default)]
    pub cursor: Option<String>,
    /// The highest signed manifest this client verified: its counter and the SHA-256 of its bytes
    #[serde(default)]
    pub manifest_counter: u64,
    #[serde(default)]
    pub manifest_sha256: Option<String>,
    /// Items the signed manifest did not list, and since when (ms)
    #[serde(default)]
    pub held: BTreeMap<String, i64>,
}

impl KemlockState {
    pub fn params(&self) -> crate::kemlock::master::KdfParams {
        crate::kemlock::master::KdfParams { memory_kib: self.kdf_memory_kib, iterations: self.kdf_iterations, parallelism: self.kdf_parallelism }
    }
}

/// What a run of this back end learned that the connection keeps: put there by the service once the run's items are in place
#[derive(Clone, Debug, Default)]
pub struct News {
    /// The sync cursor to store: only when the run finished writing, so that one that died repeats from the old one
    pub cursor: Option<String>,
    pub manifest_counter: Option<u64>,
    pub manifest_sha256: Option<String>,
    pub held: Option<BTreeMap<String, i64>>,
}

impl KemlockState {
    pub fn apply(&mut self, news: News) {
        if news.cursor.is_some() {
            self.cursor = news.cursor;
        }
        // The highest counter seen never goes back: it is what a server rolling the manifest back is held to
        if let Some(counter) = news.manifest_counter.filter(|counter| *counter >= self.manifest_counter) {
            self.manifest_counter = counter;
            self.manifest_sha256 = news.manifest_sha256;
        }
        if let Some(held) = news.held {
            self.held = held;
        }
    }
}
