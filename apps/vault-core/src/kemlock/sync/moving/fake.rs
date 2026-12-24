//! An old Vaultwarden server of our own, for tests of the move: honest by default, and hostile where a test says. It answers prelogin, the
//! token endpoint (with a second step and a new device's code when told to), the two calls that send a code, and `GET /api/sync`, and
//! it refuses anything else: the move writes nothing, and a test says so by looking at what the server saw. Built only for tests
//! (`fake-server`); nothing shipped has it.

use std::collections::HashMap;

use base64::Engine;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::crypto::{self, EncString, Kdf, SymKey};
use crate::sync::api::{Http, NetFailure, Request, Response};

pub const USER_ID: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
pub const EMAIL: &str = "person@example.test";
pub const PASSWORD: &str = "a master password for tests";
pub const BASE: &str = "https://vault.example.test";

/// One request as it reached the server
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub url: String,
    pub body: String,
}

pub struct Fake {
    pub kdf: Kdf,
    pub user: SymKey,
    pub protected: String,
    pub hash: String,
    pub ciphers: Vec<Value>,
    pub seen: Vec<Seen>,
    /// The second step the account has: its provider number and the code it takes
    pub two_factor: Option<(u8, &'static str)>,
    /// The code a new device is asked for, if the server asks for one
    pub new_device: Option<&'static str>,
    /// Changes what the sync says before it goes
    pub hook: Option<Box<dyn FnMut(&mut Value) + Send>>,
    /// Where this server says it is: requests to any other address are refused
    pub base: String,
}

fn uuid(n: usize) -> String {
    format!("{:08x}-0000-4000-8000-{:012x}", n, n)
}

impl Default for Fake {
    fn default() -> Fake {
        Fake::new(Kdf { kind: 0, iterations: 600_000, memory: None, parallelism: None })
    }
}

impl Fake {
    pub fn new(kdf: Kdf) -> Fake {
        // Settings the client refuses to compute (a hostile server's) get a stand-in: no login is ever made with them
        let master = crypto::master_key(PASSWORD.as_bytes(), EMAIL, &kdf).unwrap_or_else(|_| Zeroizing::new([0u8; 32]));
        let stretched = crypto::stretch(&master);
        let user = SymKey::random();
        let protected = EncString::seal(&stretched, user.bytes()).text();
        let hash = crypto::master_hash(&master, PASSWORD.as_bytes()).to_string();
        Fake { kdf, user, protected, hash, ciphers: Vec::new(), seen: Vec::new(), two_factor: None, new_device: None, hook: None, base: BASE.to_string() }
    }

    fn enc(&self, key: &SymKey, text: &str) -> String {
        EncString::seal(key, text.as_bytes()).text()
    }

    /// A Login as an app makes it: every field under the user key, the first address with its checksum. Its id is the next free one.
    pub fn add_login(&mut self, name: &str, username: &str, password: &str, uri: &str, totp: Option<&str>, notes: Option<&str>) -> String {
        let id = uuid(self.ciphers.len() + 1000);
        let key = self.user.clone();
        let optional = |text: Option<&str>| text.map_or(Value::Null, |text| json!(EncString::seal(&key, text.as_bytes()).text()));
        let uris = if uri.is_empty() { Value::Null } else { json!([{"uri": self.enc(&key, uri), "uriChecksum": self.enc(&key, &crypto::uri_checksum(uri)), "match": null}]) };
        let cipher = json!({
            "object": "cipherDetails", "id": id, "type": 1, "organizationId": null, "folderId": null, "key": null,
            "name": self.enc(&key, name), "notes": optional(notes),
            "login": {"username": optional(Some(username).filter(|text| !text.is_empty())), "password": optional(Some(password).filter(|text| !text.is_empty())), "totp": optional(totp), "uris": uris},
            "fields": null, "passwordHistory": null, "attachments": null,
            "revisionDate": "2026-01-01T00:00:00.0000000Z", "deletedDate": null,
        });
        self.ciphers.push(cipher);
        id
    }

    /// Something that is not a Login: a secure note (type 2), a card (3), an identity (4) or an SSH key item (5)
    pub fn add_other(&mut self, kind: u8, name: &str) -> String {
        let id = uuid(self.ciphers.len() + 1000);
        let key = self.user.clone();
        let cipher = json!({
            "object": "cipherDetails", "id": id, "type": kind, "organizationId": null, "key": null, "name": self.enc(&key, name), "notes": null,
            "fields": null, "passwordHistory": null, "attachments": null, "revisionDate": "2026-01-01T00:00:00.0000000Z", "deletedDate": null,
        });
        self.ciphers.push(cipher);
        id
    }

    pub fn find_mut(&mut self, id: &str) -> Option<&mut Value> {
        self.ciphers.iter_mut().find(|raw| raw["id"] == json!(id))
    }

    pub fn access(&self) -> String {
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json!({"sub": USER_ID}).to_string());
        format!("header.{claims}.signature")
    }

    fn prelogin(&self) -> Value {
        json!({"kdf": self.kdf.kind, "kdfIterations": self.kdf.iterations, "kdfMemory": self.kdf.memory, "kdfParallelism": self.kdf.parallelism,
               "kdfSettings": {"kdfType": self.kdf.kind, "iterations": self.kdf.iterations, "memory": self.kdf.memory, "parallelism": self.kdf.parallelism}, "salt": null})
    }

    fn token(&mut self, form: &HashMap<String, String>) -> (u16, Value) {
        let ok = form.get("grant_type").map(String::as_str) == Some("password") && form.get("password") == Some(&self.hash) && form.get("username").map(String::as_str) == Some(EMAIL);
        if !ok {
            return (400, json!({"error": "invalid_grant", "error_description": "invalid_username_or_password", "ErrorModel": {"Message": "Username or password is incorrect. Try again."}}));
        }
        if let Some((provider, code)) = self.two_factor
            && (form.get("twoFactorToken").map(String::as_str) != Some(code) || form.get("twoFactorProvider") != Some(&provider.to_string()))
        {
            return (400, json!({"error": "invalid_grant", "TwoFactorProviders": [provider.to_string()], "TwoFactorProviders2": {provider.to_string(): null}}));
        }
        if let Some(code) = self.new_device
            && form.get("newDeviceOtp").map(String::as_str) != Some(code)
        {
            return (400, json!({"error": "device_error", "ErrorModel": {"Message": "new device verification required"}}));
        }
        let mut answer = json!({"access_token": self.access(), "token_type": "Bearer", "expires_in": 7200, "scope": "api"});
        answer["Key"] = json!(self.protected);
        answer["PrivateKey"] = json!("2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        answer["Kdf"] = json!(self.kdf.kind);
        answer["KdfIterations"] = json!(self.kdf.iterations);
        answer["KdfMemory"] = json!(self.kdf.memory);
        answer["KdfParallelism"] = json!(self.kdf.parallelism);
        answer["UserDecryptionOptions"] = json!({"HasMasterPassword": true, "MasterPasswordUnlock": {"Kdf": {"KdfType": self.kdf.kind, "Iterations": self.kdf.iterations, "Memory": self.kdf.memory, "Parallelism": self.kdf.parallelism}, "MasterKeyEncryptedUserKey": self.protected, "Salt": EMAIL}});
        (200, answer)
    }

    fn sync(&self) -> Value {
        json!({
            "object": "sync",
            "profile": {"id": USER_ID, "email": EMAIL, "key": self.protected, "privateKey": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "securityStamp": "x", "organizations": []},
            "folders": [],
            "collections": [],
            "ciphers": self.ciphers,
            "userDecryption": {"masterPasswordUnlock": {"kdf": {"kdfType": self.kdf.kind, "iterations": self.kdf.iterations, "memory": self.kdf.memory, "parallelism": self.kdf.parallelism}, "masterKeyEncryptedUserKey": self.protected, "salt": EMAIL}},
        })
    }

    /// Every request that was not a read of the account: nothing the move sends may change the old server
    pub fn writes(&self) -> Vec<&Seen> {
        self.seen
            .iter()
            .filter(|seen| {
                !(seen.method == "GET"
                    || seen.url.ends_with("/identity/accounts/prelogin/password")
                    || seen.url.ends_with("/identity/connect/token")
                    || seen.url.ends_with("/api/two-factor/send-email-login")
                    || seen.url.ends_with("/api/accounts/resend-new-device-otp"))
            })
            .collect()
    }
}

impl Http for Fake {
    fn call(&mut self, request: Request) -> Result<Response, NetFailure> {
        let body_text = String::from_utf8_lossy(&request.body).to_string();
        self.seen.push(Seen { method: request.method.to_string(), url: request.url.clone(), body: body_text.clone() });
        let Some(path) = request.url.clone().strip_prefix(self.base.as_str()).map(str::to_string) else { return Err(NetFailure::NotAllowed) };
        let path = path.split('?').next().unwrap_or("").to_string();
        let (status, mut answer) = match (request.method, path.as_str()) {
            ("POST", "/identity/accounts/prelogin/password") => (200, self.prelogin()),
            ("POST", "/identity/connect/token") => {
                let form: HashMap<String, String> = body_text.split('&').filter_map(|pair| pair.split_once('=')).map(|(k, v)| (decode(k), decode(v))).collect();
                self.token(&form)
            }
            ("GET", "/api/sync") => {
                let authorized = request.headers.iter().any(|(name, value)| name.eq_ignore_ascii_case("authorization") && *value == format!("Bearer {}", self.access()));
                if authorized { (200, self.sync()) } else { (401, json!({})) }
            }
            ("POST", "/api/two-factor/send-email-login") | ("POST", "/api/accounts/resend-new-device-otp") => (200, Value::Null),
            _ => (404, json!({})),
        };
        if path == "/api/sync"
            && let Some(hook) = self.hook.as_mut()
        {
            hook(&mut answer);
        }
        let body = if answer.is_null() { Vec::new() } else { serde_json::to_vec(&answer).unwrap_or_default() };
        Ok(Response { status, body: Zeroizing::new(body), headers: Vec::new() })
    }
}

fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%'
            && at + 2 < bytes.len()
            && let Ok(byte) = u8::from_str_radix(std::str::from_utf8(&bytes[at + 1..at + 3]).unwrap_or(""), 16)
        {
            out.push(byte);
            at += 3;
            continue;
        }
        out.push(bytes[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}
