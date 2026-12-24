//! A Wi-Fi share code: the text a phone shows as a QR code under Wi-Fi, Share, in the common format
//! `WIFI:T:<WPA|SAE|nopass>;S:<name>;P:<password>;H:<true|false>;;`, where a backslash escapes `\ ; , : "`.
//!
//! What is read here came from a picture of something held up to a camera, so it is believed no further than it is checked: a name of
//! one to thirty-two bytes with no control character, a password of the length the kind of network allows, no kind this program cannot
//! join (WEP, enterprise networks), and nothing longer than a share code ever is.

use zeroize::Zeroizing;

const MOST: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    /// WPA or WPA2 with a password
    Wpa,
    /// WPA3 with a password
    Sae,
    Open,
}

#[derive(Clone)]
pub struct WifiCode {
    pub ssid: String,
    pub security: Security,
    pub password: Zeroizing<String>,
    pub hidden: bool,
}

impl std::fmt::Debug for WifiCode {
    /// Never the password: a log of a code says which network and nothing of the secret
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WifiCode").field("ssid", &self.ssid).field("security", &self.security).field("hidden", &self.hidden).finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Some other code: not a Wi-Fi share
    NotWifi,
    /// A Wi-Fi code of a kind this cannot join (WEP, an enterprise network)
    Unsupported,
    /// A Wi-Fi code that is not well made: no name, a name or password that is the wrong length or holds what it cannot
    Malformed,
}

/// The fields of a code, each a letter and its unescaped value, in order. `None` when a backslash ends the text or the code is too long.
/// The values are wiped when they are dropped, and are made at their full size at once so that growing leaves no copy behind: the
/// password is in memory that is wiped from the picture's text to the end of the join.
fn fields(body: &str) -> Option<Vec<(char, Zeroizing<String>)>> {
    let fresh = || Zeroizing::new(String::with_capacity(body.len()));
    let mut out = Vec::new();
    let (mut key, mut value, mut in_value, mut escaped) = (String::new(), fresh(), false, false);
    for c in body.chars() {
        if escaped {
            escaped = false;
            if in_value { value.push(c) } else { key.push(c) }
        } else if c == '\\' {
            escaped = true;
        } else if c == ';' {
            if in_value || !key.is_empty() {
                let mut letters = key.chars();
                if let (Some(letter), None) = (letters.next(), letters.next()) {
                    out.push((letter, std::mem::replace(&mut value, fresh())));
                }
            }
            key.clear();
            value.clear();
            in_value = false;
        } else if c == ':' && !in_value {
            in_value = true;
        } else if in_value {
            value.push(c);
        } else {
            key.push(c);
        }
    }
    if escaped || in_value || !key.is_empty() {
        // A last field with no `;` after it is not a code that was made by anything careful
        return None;
    }
    Some(out)
}

/// A value that was quoted so that it would not be taken for hexadecimal, without its quotes
fn unquoted(value: &str) -> &str {
    value.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')).unwrap_or(value)
}

fn printable(text: &str) -> bool {
    text.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// What a code says, or why it is not one to join
pub fn parse(text: &str) -> Result<WifiCode, Refused> {
    let text = text.trim();
    let Some(body) = text.strip_prefix("WIFI:").or_else(|| text.strip_prefix("wifi:")) else { return Err(Refused::NotWifi) };
    if text.len() > MOST {
        return Err(Refused::Malformed);
    }
    let fields = fields(body).ok_or(Refused::Malformed)?;
    let (mut kind, mut ssid, mut password, mut hidden): (Option<Zeroizing<String>>, Option<String>, Option<Zeroizing<String>>, bool) = (None, None, None, false);
    for (letter, value) in fields {
        match letter {
            'T' => kind = Some(value),
            'S' => ssid = Some(unquoted(&value).to_string()),
            'P' => password = Some(Zeroizing::new(unquoted(&value).to_string())),
            'H' => hidden = value.eq_ignore_ascii_case("true"),
            // An enterprise network: an identity, an EAP method
            'E' | 'I' | 'A' => return Err(Refused::Unsupported),
            _ => {}
        }
    }
    let ssid = ssid.ok_or(Refused::Malformed)?;
    if ssid.is_empty() || ssid.len() > 32 || ssid.chars().any(char::is_control) {
        return Err(Refused::Malformed);
    }
    let password = password.unwrap_or_default();
    let kind = kind.unwrap_or_default();
    let security = match kind.to_ascii_uppercase().as_str() {
        "WPA" | "WPA2" | "WPA/WPA2" | "WPA-PSK" | "WPA2-PSK" => Security::Wpa,
        "SAE" | "WPA3" | "WPA3-SAE" => Security::Sae,
        "NOPASS" | "NONE" => Security::Open,
        "" if password.is_empty() => Security::Open,
        "" => Security::Wpa,
        // WEP is broken, and a network that asks for an identity needs more than this has
        _ => return Err(Refused::Unsupported),
    };
    match security {
        Security::Open if !password.is_empty() => return Err(Refused::Malformed),
        Security::Wpa => {
            let hex = password.len() == 64 && password.bytes().all(|b| b.is_ascii_hexdigit());
            if !hex && !(printable(&password) && (8..=63).contains(&password.len())) {
                return Err(Refused::Malformed);
            }
        }
        Security::Sae if !(printable(&password) && (8..=128).contains(&password.len())) => return Err(Refused::Malformed),
        _ => {}
    }
    Ok(WifiCode { ssid, security, password, hidden })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_code() {
        let code = parse("WIFI:T:WPA;S:Home;P:correct horse;H:false;;").unwrap();
        assert_eq!((code.ssid.as_str(), code.security, &**code.password, code.hidden), ("Home", Security::Wpa, "correct horse", false));
    }

    #[test]
    fn escapes_quotes_and_hidden() {
        let code = parse(r#"WIFI:S:a\;b\:c\\d;T:WPA2;P:"12345678";H:TRUE;;"#).unwrap();
        assert_eq!(code.ssid, r"a;b:c\d");
        assert_eq!(&**code.password, "12345678");
        assert!(code.hidden);
        // A password with a colon in it is whole
        assert_eq!(&*parse("WIFI:T:WPA;S:x;P:pass:word1;;").unwrap().password, "pass:word1");
    }

    #[test]
    fn the_kinds() {
        assert_eq!(parse("WIFI:T:nopass;S:Cafe;;").unwrap().security, Security::Open);
        assert_eq!(parse("WIFI:S:Cafe;;").unwrap().security, Security::Open);
        assert_eq!(parse("WIFI:T:SAE;S:x;P:longenough;;").unwrap().security, Security::Sae);
        assert_eq!(parse("WIFI:S:x;P:longenough;;").unwrap().security, Security::Wpa);
        assert_eq!(parse("WIFI:T:WEP;S:x;P:12345;;").unwrap_err(), Refused::Unsupported);
        assert_eq!(parse("WIFI:T:WPA2-EAP;S:x;E:PEAP;I:me;;").unwrap_err(), Refused::Unsupported);
        assert_eq!(parse("WIFI:T:WPA;S:x;P:longenough;E:TTLS;;").unwrap_err(), Refused::Unsupported);
    }

    #[test]
    fn what_is_not_one() {
        for text in ["https://example.org/", "", "otpauth://totp/x?secret=ABC", "WIFIX:S:a;;", "BEGIN:VCARD"] {
            assert_eq!(parse(text).unwrap_err(), Refused::NotWifi, "{text}");
        }
    }

    #[test]
    fn what_is_not_well_made() {
        let long_name = format!("WIFI:T:nopass;S:{};;", "a".repeat(33));
        let long_code = format!("WIFI:T:WPA;S:x;P:{};;", "a".repeat(600));
        for text in [
            "WIFI:T:WPA;P:longenough;;",
            "WIFI:T:WPA;S:;P:longenough;;",
            "WIFI:T:WPA;S:x;P:short;;",
            "WIFI:T:WPA;S:x;P:ünïcödé-password;;",
            "WIFI:T:WPA;S:x\u{7};P:longenough;;",
            "WIFI:T:nopass;S:x;P:oops;;",
            "WIFI:T:WPA;S:x;P:longenough",
            "WIFI:T:WPA;S:x;P:longenough\\",
            long_name.as_str(),
            long_code.as_str(),
        ] {
            assert_eq!(parse(text).unwrap_err(), Refused::Malformed, "{text}");
        }
    }

    #[test]
    fn a_long_hex_key_is_a_key() {
        let key = "ab".repeat(32);
        assert!(parse(&format!("WIFI:T:WPA;S:x;P:{key};;")).is_ok());
        assert!(parse(&format!("WIFI:T:WPA;S:x;P:{}z;;", "ab".repeat(31) + "a")).is_err());
    }

    #[test]
    fn nothing_of_the_password_is_printed() {
        let code = parse("WIFI:T:WPA;S:Home;P:hunter2hunter2;;").unwrap();
        assert!(!format!("{code:?}").contains("hunter2"));
    }

    #[test]
    fn garbage_never_panics() {
        let pieces = ["WIFI:", "T:", "S:", "P:", "H:", ";", ";;", "\\", "\"", ":", "WPA", "x", "\u{0}", "é", "E:"];
        let mut seed = 12345u32;
        for _ in 0..3000 {
            let mut text = String::new();
            for _ in 0..12 {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                text.push_str(pieces[(seed >> 16) as usize % pieces.len()]);
            }
            let _ = parse(&text);
            let _ = parse(&format!("WIFI:{text}"));
        }
    }
}
