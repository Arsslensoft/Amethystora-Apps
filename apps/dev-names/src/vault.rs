//! The two things the names ask of the Vault: a certificate for them, and its key, to be kept in memory. Both ask the person.

use std::path::Path;
use std::time::Duration;

use amethystora_vault_client::{Refusal, exchange};
use base64::Engine;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::names::Cert;
use crate::text::tr;

/// How long a person may take to answer
const A_PERSON: Duration = Duration::from_secs(300);
const TITLE: &str = "Local names (ame dev names)";

/// What to say when the Vault said no
pub fn said(why: Refusal) -> String {
    match why {
        Refusal::Closed => tr("The vault is closed. Open it with: ame vault open"),
        Refusal::NotSetUp => {
            tr("There is no vault on this account yet. Set one up with: ame vault setup")
        }
        Refusal::Refused => {
            tr("The vault did not give it: you said no, or this may not be asked here.")
        }
        _ => tr("The vault could not do that. Try again in a moment."),
    }
}

fn ask(socket: &Path, request: &Value) -> Result<Value, Refusal> {
    let answer = exchange(socket, request, A_PERSON)?;
    if answer["ok"] == json!(true) {
        Ok(answer)
    } else {
        Err(Refusal::from_name(
            answer["why"].as_str().unwrap_or("failed"),
        ))
    }
}

/// A new certificate of the machine's local CA naming `hosts`
pub fn issue(socket: &Path, hosts: &[String]) -> Result<Cert, Refusal> {
    let answer = ask(
        socket,
        &json!({"v": 1, "op": "cert-new", "title": TITLE, "profile": "local-tls", "hosts": hosts}),
    )?;
    Ok(Cert {
        id: answer["id"].as_str().ok_or(Refusal::Failed)?.to_string(),
        hosts: hosts.to_vec(),
        not_after: answer["description"]["not_after"]
            .as_i64()
            .ok_or(Refusal::Failed)?,
    })
}

/// The certificate's private key and its chain, both PEM. The key comes plain, for this process alone, which keeps it in memory.
pub fn key(socket: &Path, id: &str) -> Result<(Zeroizing<Vec<u8>>, String), Refusal> {
    let answer = ask(
        socket,
        &json!({"v": 1, "op": "cert-key", "id": id, "plain": true}),
    )?;
    let key = base64::engine::general_purpose::STANDARD
        .decode(answer["key"].as_str().ok_or(Refusal::Failed)?)
        .map(Zeroizing::new)
        .map_err(|_| Refusal::Failed)?;
    Ok((
        key,
        answer["pem"].as_str().ok_or(Refusal::Failed)?.to_string(),
    ))
}
