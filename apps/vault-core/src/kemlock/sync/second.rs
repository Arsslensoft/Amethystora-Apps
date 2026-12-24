//! The second steps of a Kemlock sign-in, as the Vault knows them: which of the server's method names it can do and in what order a
//! person is offered them, how a choice is read, and the one that needs more than a code: a security key or passkey (the assertion
//! the key signs and the credential the server reads it as). Nothing here talks to the network or to a key: the service asks the server, and a terminal asks the key.
//!
//! The numbers are the provider numbers the service's socket speaks: 0 an authenticator app, 1 an email's code, 7 a security key or
//! passkey, 8 the recovery code. A YubiKey's one-time codes and Duo are not done: a Kemlock account's `yubikey` and `duo` are unsupported
//! names, and a YubiKey is used as a security key instead.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::kemlock::conv::{b64_decode, b64_encode};
use crate::sync::address::split_url;
use crate::sync::api::{self, Problem};

use super::word;

pub const TOTP: u8 = 0;
pub const EMAIL: u8 = 1;
pub const WEBAUTHN: u8 = 7;
pub const RECOVERY: u8 = 8;

/// The provider number of a method name a Kemlock Server uses, if this client does it (a YubiKey's OTP is not done: the YubiKey is a
/// security key)
pub fn provider_of(name: &str) -> Option<u8> {
    match name {
        "totp" => Some(TOTP),
        "email" => Some(EMAIL),
        "webauthn" => Some(WEBAUTHN),
        "recovery" => Some(RECOVERY),
        _ => None,
    }
}

/// The server's name of a provider number
pub fn method_of(provider: u8) -> Option<&'static str> {
    match provider {
        TOTP => Some("totp"),
        EMAIL => Some("email"),
        WEBAUTHN => Some("webauthn"),
        RECOVERY => Some("recovery"),
        _ => None,
    }
}

/// What an account's list of methods comes to for this client
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offered {
    /// Each method this client does, in the server's order, and the recovery code last: the server takes it whatever the account has
    pub providers: Vec<u8>,
    /// The names the server listed that this client does not know, cleaned: said to the person, never taken for anything else
    pub unsupported: Vec<String>,
}

pub fn offered(methods: &[String]) -> Offered {
    let mut providers: Vec<u8> = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();
    for method in methods {
        match provider_of(method) {
            Some(provider) => {
                if provider != RECOVERY && !providers.contains(&provider) {
                    providers.push(provider);
                }
            }
            None => {
                let name = api::clean(method);
                if !name.is_empty() && !unsupported.contains(&name) && unsupported.len() < 8 {
                    unsupported.push(name);
                }
            }
        }
    }
    providers.push(RECOVERY);
    Offered { providers, unsupported }
}

/// What a typed choice stands for among the providers on offer. The position in the list (1 is the first) and the names are taken;
/// an empty answer is the first method that is not the recovery code, and never the recovery code itself, which turns the account's
/// second steps off and so has to be named.
pub fn choose(typed: &str, providers: &[u8]) -> Option<u8> {
    let typed = typed.trim().to_lowercase();
    let picked = if typed.is_empty() {
        providers.iter().copied().find(|provider| *provider != RECOVERY)
    } else if let Ok(position) = typed.parse::<usize>() {
        position.checked_sub(1).and_then(|at| providers.get(at)).copied()
    } else {
        match typed.as_str() {
            "authenticator" | "app" | "totp" => Some(TOTP),
            "email" | "mail" => Some(EMAIL),
            "key" | "security" | "security-key" | "passkey" | "webauthn" | "fido" | "fido2" => Some(WEBAUTHN),
            "recovery" => Some(RECOVERY),
            _ => None,
        }
    };
    picked.filter(|provider| providers.contains(provider))
}

// --- A security key or passkey -------------------------------------------------------------------------------------------------

/// What a security key is asked to sign, made from the server's options and nothing else: the person's own server is the only one it
/// is asked for
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRequest {
    pub rp_id: String,
    /// The `clientDataJSON` the key's signature covers: `webauthn.get`, the server's challenge and its origin
    pub client_data: Vec<u8>,
    /// The ids of the credentials the account's keys hold, which the key is asked for one after another
    pub credentials: Vec<Vec<u8>>,
}

impl KeyRequest {
    /// What goes to the key as the client data hash
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(&self.client_data).into()
    }

    /// What the terminal that holds the key is told, in standard base64 as `fido2-assert` takes it
    pub fn ask(&self) -> Value {
        json!({
            "rp_id": self.rp_id,
            "challenge_hash": B64.encode(self.hash()),
            "credentials": self.credentials.iter().map(|id| B64.encode(id)).collect::<Vec<_>>(),
        })
    }
}

/// The origin an answer says it was made for: the scheme, host and the port unless it is the scheme's own (what a browser's
/// `location.origin` is, and the one the server allows)
pub fn origin_of(address: &str) -> Option<String> {
    let (scheme, host, port, _) = split_url(address)?;
    let default = if scheme == "https" { 443 } else { 80 };
    Some(if port == default { format!("{scheme}://{host}") } else { format!("{scheme}://{host}:{port}") })
}

fn host_of(address: &str) -> Option<String> {
    split_url(address).map(|(_, host, _, _)| host)
}

/// The key's request from the options `webauthn/options` answered. The relying party has to be the server's own host (or a domain
/// above it, as a browser allows): a server that names another site would be asking the key for a signature for that one.
pub fn key_request(options: &Value, address: &str) -> Result<KeyRequest, Problem> {
    let refused = || Problem::Kemlock(word::KEY_REQUEST_REFUSED);
    let host = host_of(address).ok_or_else(refused)?;
    let rp_id = match options.get("rpId") {
        None | Some(Value::Null) => host.clone(),
        Some(Value::String(rp)) => rp.to_ascii_lowercase(),
        Some(_) => return Err(refused()),
    };
    if rp_id.is_empty() || !(host == rp_id || host.ends_with(&format!(".{rp_id}"))) {
        return Err(refused());
    }
    let challenge = options.get("challenge").and_then(Value::as_str).and_then(|text| b64_decode(text).ok()).filter(|bytes| (16..=128).contains(&bytes.len())).ok_or(Problem::BadResponse)?;
    let mut credentials: Vec<Vec<u8>> = Vec::new();
    for entry in options.get("allowCredentials").and_then(Value::as_array).into_iter().flatten().take(32) {
        if entry.get("type").and_then(Value::as_str).is_some_and(|kind| kind != "public-key") {
            continue;
        }
        let id = entry.get("id").and_then(Value::as_str).and_then(|text| b64_decode(text).ok()).filter(|id| (1..=1024).contains(&id.len())).ok_or(Problem::BadResponse)?;
        credentials.push(id);
    }
    if credentials.is_empty() {
        return Err(Problem::BadResponse);
    }
    let origin = origin_of(address).ok_or_else(refused)?;
    let client_data = serde_json::to_vec(&json!({"type": "webauthn.get", "challenge": b64_encode(&challenge), "origin": origin, "crossOrigin": false})).map_err(|_| Problem::BadResponse)?;
    Ok(KeyRequest { rp_id, client_data, credentials })
}

/// The authenticator data and the signature out of what `fido2-assert -G` printed: the client data hash, the relying party id, the
/// authenticator data (CBOR-encoded: a byte string around it) and the signature, a line each
pub fn read_assertion(lines: &[String]) -> Option<(Vec<u8>, Vec<u8>)> {
    let blob = |line: Option<&String>| B64.decode(line?.trim()).ok().filter(|bytes| !bytes.is_empty() && bytes.len() <= 4096);
    let wrapped = blob(lines.get(2))?;
    let signature = blob(lines.get(3))?;
    let data = unwrap_bytes(&wrapped).unwrap_or(wrapped);
    if data.len() < 37 {
        return None;
    }
    Some((data, signature))
}

/// The bytes inside a CBOR byte string that is the whole of `item`
fn unwrap_bytes(item: &[u8]) -> Option<Vec<u8>> {
    let (&head, rest) = item.split_first()?;
    let (length, body) = match head {
        0x40..=0x57 => (usize::from(head - 0x40), rest),
        0x58 => (usize::from(*rest.first()?), rest.get(1..)?),
        0x59 => (usize::from(u16::from_be_bytes([*rest.first()?, *rest.get(1)?])), rest.get(2..)?),
        _ => return None,
    };
    (body.len() == length).then(|| body.to_vec())
}

/// What a terminal says the key answered, as the service takes it: the credential's id, the authenticator data and the signature,
/// each in standard base64
pub fn key_answer(credential_id: &[u8], authenticator_data: &[u8], signature: &[u8]) -> String {
    json!({"id": B64.encode(credential_id), "authenticator_data": B64.encode(authenticator_data), "signature": B64.encode(signature)}).to_string()
}

/// The `PublicKeyCredential` JSON the server reads, from the terminal's answer and the client data this login kept
pub fn key_credential(client_data: &[u8], answer: &str) -> Option<Value> {
    let answer: Value = serde_json::from_str(answer).ok()?;
    let part = |name: &str| answer.get(name).and_then(Value::as_str).and_then(|text| B64.decode(text).ok()).filter(|bytes| !bytes.is_empty() && bytes.len() <= 4096);
    let (id, data, signature) = (part("id")?, part("authenticator_data")?, part("signature")?);
    Some(json!({
        "id": b64_encode(&id),
        "rawId": b64_encode(&id),
        "type": "public-key",
        "response": {"clientDataJSON": b64_encode(client_data), "authenticatorData": b64_encode(&data), "signature": b64_encode(&signature)},
        "clientExtensionResults": {},
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn every_method_the_server_names_is_a_provider_and_the_recovery_code_is_last() {
        let all = offered(&names(&["totp", "email", "webauthn"]));
        assert_eq!(all.providers, vec![TOTP, EMAIL, WEBAUTHN, RECOVERY]);
        assert!(all.unsupported.is_empty());
        // The server's order is kept, and a name twice or the recovery code listed early changes nothing
        assert_eq!(offered(&names(&["recovery", "webauthn", "webauthn", "totp"])).providers, vec![WEBAUTHN, TOTP, RECOVERY]);
        for provider in [TOTP, EMAIL, WEBAUTHN, RECOVERY] {
            assert_eq!(provider_of(method_of(provider).unwrap()), Some(provider));
        }
    }

    #[test]
    fn a_yubikeys_otp_and_duo_are_not_done_and_are_named_as_unsupported() {
        let only = offered(&names(&["yubikey", "duo", "webauthn"]));
        assert_eq!(only.providers, vec![WEBAUTHN, RECOVERY]);
        assert_eq!(only.unsupported, vec!["yubikey".to_string(), "duo".to_string()]);
        assert_eq!(provider_of("yubikey"), None);
        assert_eq!(provider_of("duo"), None);
        assert_eq!(method_of(3), None);
    }

    #[test]
    fn a_method_the_vault_does_not_know_is_listed_as_unsupported_and_never_taken_for_the_recovery_code() {
        let only = offered(&names(&["carrier-pigeon", "totp", "carrier-pigeon", "bad\u{202e}name"]));
        assert_eq!(only.providers, vec![TOTP, RECOVERY]);
        assert_eq!(only.unsupported, vec!["carrier-pigeon".to_string(), "badname".to_string()]);
        // Nothing known at all: the recovery code is still only on offer, and has to be named
        let nothing = offered(&names(&["carrier-pigeon"]));
        assert_eq!(nothing.providers, vec![RECOVERY]);
        assert_eq!(choose("", &nothing.providers), None);
        assert_eq!(choose("recovery", &nothing.providers), Some(RECOVERY));
    }

    #[test]
    fn the_chooser_never_defaults_to_the_recovery_code_when_another_method_exists() {
        let providers = [EMAIL, WEBAUTHN, RECOVERY];
        assert_eq!(choose("", &providers), Some(EMAIL));
        assert_eq!(choose("  ", &providers), Some(EMAIL));
        assert_eq!(choose("2", &providers), Some(WEBAUTHN));
        assert_eq!(choose("3", &providers), Some(RECOVERY));
        assert_eq!(choose("Security-Key", &providers), Some(WEBAUTHN));
        assert_eq!(choose("passkey", &providers), Some(WEBAUTHN));
        assert_eq!(choose("recovery", &providers), Some(RECOVERY));
        // What the account does not have, a position past the list and a word of nobody's are no choice
        assert_eq!(choose("duo", &providers), None);
        assert_eq!(choose("4", &providers), None);
        assert_eq!(choose("0", &providers), None);
        assert_eq!(choose("pigeon", &providers), None);
        assert_eq!(choose("app", &[TOTP, RECOVERY]), Some(TOTP));
        assert_eq!(choose("yubikey", &[TOTP, RECOVERY]), None);
        assert_eq!(choose("", &[RECOVERY, TOTP]), Some(TOTP));
    }

    fn options() -> Value {
        json!({
            "challenge": b64_encode(&[7u8; 32]),
            "timeout": 60000,
            "rpId": "vault.example.org",
            "allowCredentials": [{"type": "public-key", "id": b64_encode(&[1u8; 20]), "transports": ["usb"]}, {"type": "public-key", "id": b64_encode(&[2u8; 20])}],
            "userVerification": "discouraged",
            "extensions": {"appid": "https://vault.example.org/app-id.json"},
        })
    }

    #[test]
    fn a_key_is_asked_to_sign_webauthn_get_for_the_servers_challenge_and_origin() {
        let request = key_request(&options(), "https://vault.example.org").unwrap();
        assert_eq!(request.rp_id, "vault.example.org");
        assert_eq!(request.credentials, vec![vec![1u8; 20], vec![2u8; 20]]);
        let client: Value = serde_json::from_slice(&request.client_data).unwrap();
        assert_eq!(client, json!({"type": "webauthn.get", "challenge": b64_encode(&[7u8; 32]), "origin": "https://vault.example.org", "crossOrigin": false}));
        assert_eq!(request.hash().as_slice(), Sha256::digest(&request.client_data).as_slice());
        let ask = request.ask();
        assert_eq!(ask["rp_id"], json!("vault.example.org"));
        assert_eq!(ask["challenge_hash"], json!(B64.encode(request.hash())));
        assert_eq!(ask["credentials"], json!([B64.encode([1u8; 20]), B64.encode([2u8; 20])]));
    }

    #[test]
    fn the_origin_keeps_a_port_that_is_not_the_schemes_own_and_drops_the_path() {
        assert_eq!(origin_of("https://Vault.Example.org:443/sub").as_deref(), Some("https://vault.example.org"));
        assert_eq!(origin_of("https://vault.example.org:8443").as_deref(), Some("https://vault.example.org:8443"));
        assert_eq!(origin_of("http://127.0.0.1:18299").as_deref(), Some("http://127.0.0.1:18299"));
        assert_eq!(origin_of("not a url"), None);
    }

    #[test]
    fn a_server_that_names_another_site_is_not_asked_for_that_sites_signature() {
        let mut other = options();
        other["rpId"] = json!("github.com");
        assert_eq!(key_request(&other, "https://vault.example.org").err(), Some(Problem::Kemlock(word::KEY_REQUEST_REFUSED)));
        // The domain above the server's host is the browser's rule too; a longer name or a sibling is not
        let mut above = options();
        above["rpId"] = json!("example.org");
        assert!(key_request(&above, "https://vault.example.org").is_ok());
        above["rpId"] = json!("xample.org");
        assert!(key_request(&above, "https://vault.example.org").is_err());
        above["rpId"] = json!("sub.vault.example.org");
        assert!(key_request(&above, "https://vault.example.org").is_err());
        // Left out, it is the host
        let mut bare = options();
        bare.as_object_mut().unwrap().remove("rpId");
        assert_eq!(key_request(&bare, "https://vault.example.org").unwrap().rp_id, "vault.example.org");
    }

    #[test]
    fn options_that_are_not_what_the_protocol_says_are_a_bad_answer() {
        for broken in [
            json!({"rpId": "vault.example.org", "allowCredentials": [{"type": "public-key", "id": "AQID"}]}),
            json!({"challenge": "AQID", "rpId": "vault.example.org", "allowCredentials": [{"type": "public-key", "id": "AQID"}]}),
            json!({"challenge": b64_encode(&[7u8; 32]), "rpId": "vault.example.org", "allowCredentials": []}),
            json!({"challenge": b64_encode(&[7u8; 32]), "rpId": "vault.example.org"}),
            json!({"challenge": b64_encode(&[7u8; 32]), "rpId": "vault.example.org", "allowCredentials": [{"type": "public-key", "id": "***"}]}),
        ] {
            assert_eq!(key_request(&broken, "https://vault.example.org").err(), Some(Problem::BadResponse), "{broken}");
        }
    }

    #[test]
    fn what_fido2_assert_prints_is_read_with_its_cbor_wrapper_off() {
        let data: Vec<u8> = (0..37u8).collect();
        let mut wrapped = vec![0x58, 37];
        wrapped.extend_from_slice(&data);
        let lines = vec![B64.encode([9u8; 32]), "vault.example.org".to_string(), B64.encode(&wrapped), B64.encode([5u8; 70]), String::new()];
        assert_eq!(read_assertion(&lines), Some((data.clone(), vec![5u8; 70])));
        // Raw authenticator data is taken as it is, and a line missing or not base64 is nothing
        let raw = vec![lines[0].clone(), lines[1].clone(), B64.encode(&data), lines[3].clone()];
        assert_eq!(read_assertion(&raw), Some((data, vec![5u8; 70])));
        assert_eq!(read_assertion(&lines[..3]), None);
        assert_eq!(read_assertion(&[String::new(), String::new(), "***".into(), "AAAA".into()]), None);
        // A long byte string, with its two-byte length
        let long: Vec<u8> = (0..300u32).map(|n| n as u8).collect();
        let mut wrapped = vec![0x59, 0x01, 0x2c];
        wrapped.extend_from_slice(&long);
        assert_eq!(read_assertion(&[String::new(), String::new(), B64.encode(&wrapped), B64.encode([1u8])]).map(|(data, _)| data), Some(long));
    }

    #[test]
    fn the_credential_the_server_reads_is_a_public_key_credential_made_of_the_keys_answer() {
        let request = key_request(&options(), "https://vault.example.org").unwrap();
        let answer = key_answer(&[1u8; 20], &[3u8; 37], &[4u8; 71]);
        let credential = key_credential(&request.client_data, &answer).unwrap();
        assert_eq!(
            credential,
            json!({
                "id": b64_encode(&[1u8; 20]),
                "rawId": b64_encode(&[1u8; 20]),
                "type": "public-key",
                "response": {"clientDataJSON": b64_encode(&request.client_data), "authenticatorData": b64_encode(&[3u8; 37]), "signature": b64_encode(&[4u8; 71])},
                "clientExtensionResults": {},
            })
        );
        assert_eq!(key_credential(&request.client_data, "not json"), None);
        assert_eq!(key_credential(&request.client_data, &json!({"id": "AQID"}).to_string()), None);
    }
}
