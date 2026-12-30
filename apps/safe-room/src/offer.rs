//! Hands the logins to the Vault's service, in parts it takes. The room's account may do this and nothing else there.

use std::path::Path;
use std::time::Duration;

use amethystora_vault_client::{exchange, SOCKET};
use amethystora_vault_core::items::{json_size, Password};
use serde_json::{json, Value};

/// Well under what one request may be
const PART: usize = 384 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    /// Than one vault holds, with those that wait there already
    TooMany,
    Other,
}

pub struct Sent {
    pub held: u32,
    pub unfit: u64,
}

fn as_sent(login: &Password) -> Value {
    json!({"title": login.title, "username": login.username, "address": login.address, "password": login.password, "note": login.note, "tags": login.tags})
}

/// Parts of a size, each login whole in one
fn parts(logins: &[Password]) -> Vec<Vec<Value>> {
    let mut parts = vec![Vec::new()];
    let mut size = 0;
    for login in logins {
        let value = as_sent(login);
        let more = json_size(&value) + 1;
        if size + more > PART && size > 0 {
            parts.push(Vec::new());
            size = 0;
        }
        size += more;
        if let Some(part) = parts.last_mut() {
            part.push(value);
        }
    }
    parts
}

pub fn send(logins: &[Password]) -> Result<Sent, Failed> {
    let parts = parts(logins);
    let last = parts.len() - 1;
    let mut sent = Sent { held: 0, unfit: 0 };
    for (at, part) in parts.into_iter().enumerate() {
        let request = json!({"v": 1, "op": "offer-put", "part": at, "last": at == last, "logins": part});
        let answer = exchange(Path::new(SOCKET), &request, Duration::from_secs(20)).map_err(|_| Failed::Other)?;
        if answer["ok"] != json!(true) {
            return Err(if answer["why"] == json!("too-large") { Failed::TooMany } else { Failed::Other });
        }
        sent = Sent { held: answer["held"].as_u64().and_then(|held| u32::try_from(held).ok()).unwrap_or(0), unfit: answer["unfit"].as_u64().unwrap_or(0) };
    }
    if sent.held == 0 { Err(Failed::Other) } else { Ok(sent) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use amethystora_vault_core::items::Secret;

    #[test]
    fn parts_hold_every_login_once_and_none_is_too_large() {
        let login = |at: usize| Password { title: at.to_string(), password: Secret::new("x"), note: Some(Secret::new("n".repeat(60_000))), ..Password::default() };
        let logins: Vec<Password> = (0..20).map(login).collect();
        let parts = parts(&logins);
        assert!(parts.len() > 1 && parts.iter().all(|part| Value::from(part.clone()).to_string().len() <= PART + 2));
        let titles: Vec<String> = parts.iter().flatten().map(|value| value["title"].as_str().unwrap().to_string()).collect();
        assert_eq!(titles, (0..20).map(|at| at.to_string()).collect::<Vec<_>>());
    }
}
