//! The Secret Key (`crypto.md`, "The Secret Key"): a second secret beside the master password, made on a device and kept by the
//! person. What is derived from it is in `keys` (`auth_secret`, `password_wrap_key`, `root_wrap_aad`).
//!
//! ```text
//! payload = secret key ‖ SHA-256(check label ‖ secret key)[0..2]
//! sk1     = "KL1-" ‖ the Crockford base32 of the payload (16 + 2 bytes) in groups of 6, 6, 6, 6 and 5
//! sk2     = "KL2-" ‖ the Crockford base32 of the payload (32 + 2 bytes) in 11 groups of 5
//! ```
//!
//! Nothing here prints a key or what was typed for one: `Debug` says `[key]` and an error says only what kind of mistake it was.

use serde::{Deserialize, Deserializer, Serializer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{Error, Result, Secret};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHECK_V1: &[u8] = b"kemlock/v2/sk-check";
const CHECK_V2: &[u8] = b"kemlock/v3/sk-check";
const PREFIX: usize = 3;
/// The symbols of the longer key: 34 bytes are 272 bits, 55 symbols of 5
const LONGEST_BODY: usize = 55;

/// A Secret Key of either kind. `V1` is the older 16 bytes (`KL1-…`), which nothing new makes; `V2` is 32 bytes (`KL2-…`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretKey {
    V1(Secret<16>),
    V2(Secret<32>),
}

impl SecretKey {
    /// Reads a typed or scanned key. Spaces, line ends and `-` are dropped, any case is taken, and `I` and `L` read as `1` and
    /// `O` as `0` after the prefix. The check bytes must fit, so a mistyped key is refused here, before anything is sent.
    pub fn parse(text: &str) -> Result<SecretKey> {
        let unknown = || Error::Malformed("not a Secret Key");
        // Never longer than the longest key, so that it never moves and leaves a copy behind
        let mut clean = Zeroizing::new(Vec::with_capacity(PREFIX + LONGEST_BODY));
        for byte in text.bytes() {
            match byte {
                b' ' | b'-' | b'\t' | b'\r' | b'\n' => continue,
                _ if clean.len() == PREFIX + LONGEST_BODY => return Err(unknown()),
                _ => clean.push(byte.to_ascii_uppercase()),
            }
        }
        match clean.split_at_checked(PREFIX) {
            Some((b"KL1", body)) => decode::<16>(body, CHECK_V1).map(SecretKey::V1),
            Some((b"KL2", body)) => decode::<32>(body, CHECK_V2).map(SecretKey::V2),
            _ => Err(unknown()),
        }
    }

    /// The key's own bytes, for the derivations
    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            SecretKey::V1(key) => key.as_bytes(),
            SecretKey::V2(key) => key.as_bytes(),
        }
    }

    /// The text form, as the Recovery Kit shows it: what the connection keeps, inside the sealed vault
    pub(crate) fn to_text(&self) -> Zeroizing<String> {
        let (prefix, check, group) = match self {
            SecretKey::V1(_) => ("KL1", CHECK_V1, 6),
            SecretKey::V2(_) => ("KL2", CHECK_V2, 5),
        };
        let secret = self.as_bytes();
        let mut payload = Zeroizing::new(Vec::with_capacity(secret.len() + 2));
        payload.extend_from_slice(secret);
        payload.extend_from_slice(&check_of(check, secret));
        // "KL2" and 11 groups of 5 with their dashes are 69 characters
        let mut text = Zeroizing::new(String::with_capacity(69));
        text.push_str(prefix);
        for symbol in 0..(payload.len() * 8).div_ceil(5) {
            if symbol % group == 0 {
                text.push('-');
            }
            let mut value = 0u8;
            for bit in symbol * 5..symbol * 5 + 5 {
                value = value << 1 | payload.get(bit / 8).map_or(0, |byte| (*byte >> (7 - bit % 8)) & 1);
            }
            text.push(char::from(ALPHABET[usize::from(value)]));
        }
        text
    }
}

fn check_of(label: &[u8], secret: &[u8]) -> [u8; 2] {
    let mut hash = Sha256::new();
    hash.update(label);
    hash.update(secret);
    let digest = hash.finalize();
    [digest[0], digest[1]]
}

/// The symbols after the prefix, decoded and held to their length, their zero padding bits and their check
fn decode<const N: usize>(body: &[u8], check: &[u8]) -> Result<Secret<N>> {
    let unknown = || Error::Malformed("not a Secret Key");
    if body.len() != ((N + 2) * 8).div_ceil(5) {
        return Err(unknown());
    }
    let mut payload = Zeroizing::new(Vec::with_capacity(N + 2));
    let (mut bits, mut held) = (0u32, 0u32);
    for &symbol in body {
        let symbol = match symbol {
            b'I' | b'L' => b'1',
            b'O' => b'0',
            other => other,
        };
        let value = ALPHABET.iter().position(|known| *known == symbol).ok_or_else(unknown)?;
        bits = bits << 5 | value as u32;
        held += 5;
        if held >= 8 {
            held -= 8;
            payload.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    // What is left over is padding, which is zero
    if bits != 0 || payload.len() != N + 2 {
        return Err(unknown());
    }
    if !crate::seal::same(&check_of(check, &payload[..N]), &payload[N..]) {
        return Err(Error::Malformed("a Secret Key's check does not fit: it was mistyped"));
    }
    Secret::from_slice(&payload[..N]).ok_or_else(unknown)
}

/// How the connection keeps it (`#[serde(with = "secret_key::kept")]`): the text form, in the item that is sealed in the vault
/// with the account's other secrets. Not an `impl Serialize`, so that no other structure can write a key out by holding one.
pub(crate) mod kept {
    use super::*;

    pub fn serialize<S: Serializer>(key: &Option<SecretKey>, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match key {
            Some(key) => serializer.serialize_some(key.to_text().as_str()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Option<SecretKey>, D::Error> {
        let Some(text) = Option::<String>::deserialize(deserializer)?.map(Zeroizing::new) else { return Ok(None) };
        SecretKey::parse(&text).map(Some).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> [SecretKey; 2] {
        [SecretKey::V1(Secret::random()), SecretKey::V2(Secret::random())]
    }

    #[test]
    fn a_key_reads_back_from_its_text() {
        for key in keys() {
            let text = key.to_text();
            assert_eq!(text.len(), if matches!(key, SecretKey::V1(_)) { 37 } else { 69 });
            assert_eq!(SecretKey::parse(&text).unwrap(), key);
            assert_eq!(SecretKey::parse(&text.to_lowercase().replace('-', " ")).unwrap(), key);
        }
    }

    #[test]
    fn what_is_not_a_key_is_refused_without_being_repeated() {
        for key in keys() {
            let text = key.to_text().to_string();
            // One symbol changed: the last but one, which is all payload
            let mut mistyped = text.clone().into_bytes();
            let at = mistyped.len() - 2;
            mistyped[at] = if mistyped[at] == b'2' { b'3' } else { b'2' };
            let mistyped = String::from_utf8(mistyped).unwrap();
            let other_prefix = text.replacen("KL", "KX", 1);
            for wrong in [mistyped.as_str(), &other_prefix, &text[..text.len() - 1], &format!("{text}0"), &format!("{text}é"), "", "KL2", "a master password", &"K".repeat(10_000)] {
                let error = SecretKey::parse(wrong).unwrap_err();
                assert!(matches!(error, Error::Malformed(_)), "{error:?}");
                // Not the key's first group, which every one of these that came from the key carries
                assert!(!format!("{error} {error:?}").contains(&text[4..9]));
            }
        }
    }

    #[test]
    fn debug_shows_no_key() {
        for key in keys() {
            let shown = format!("{key:?}");
            assert!(shown == "V1([key])" || shown == "V2([key])", "{shown}");
        }
    }
}
