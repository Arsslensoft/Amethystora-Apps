//! The protected files' record and trusted programs, as the SSH agent has its own (`ssh.rs`): every request for one since the vault
//! opened, for the window's File access page, and the commands a person let use one without being asked.
//!
//! What a trust lets through is more than the agent's: a signature leaves the key where it is, and a file goes to whoever gets it. It is
//! matched by name all the same, since nothing else is known here of another account's process, and any program of the account can call
//! itself anything. So it is one file's, it is always asked for, and it holds for `ame vault run` alone: what reads a file to give it back, or
//! outside a command, asks as the file says. A file set to ask every time and one trusted command is still held closer than one set to
//! `While open`, which after a yes any program gets until the vault closes.

use std::rc::Rc;

use amethystora_vault_core::protocol::{Approval, Refusal};
use amethystora_vault_core::store::{MOST_CHAIN, MOST_LINK, MOST_TRUSTED};
use serde_json::{json, Value};

use super::keys::chain_of;
use super::{item_id, must_be_open, refuse_with, vault_of};
use crate::outside::{say, Action};
use crate::peer::{clean, shown, Peer};
use crate::protect::KIND;
use crate::service::{Next, Service};
use crate::ssh::{covers, now, starts_others, Access, How, Outcome};

/// What a request was for: a command of `ame vault run`...
pub const RUN: &str = "run";
/// ...what it left in the file, sealed back...
const SAVE: &str = "save";
/// ...or anything else that reads the file
const READ: &str = "read";

/// How `ame vault run` itself shows in a chain, from the program that asks to the terminal's shell: it says nothing of who wants the file
const OURS: &[&str] = &["amethystora-vault-cli", "vault", "just", "ame"];

pub fn is_file(purpose: &str) -> bool {
    purpose == RUN || purpose == SAVE || purpose == READ
}

/// The command, then what started it. `command` is the command line's own word, as every name here is a program's own.
fn asked_by(command: Option<&str>, names: Vec<String>) -> Vec<String> {
    let command = command.map(|command| clean(command, MOST_LINK)).filter(|command| !command.is_empty());
    let mut chain: Vec<String> = match command {
        Some(command) => std::iter::once(command).chain(names.into_iter().skip_while(|name| OURS.contains(&name.as_str()))).collect(),
        None => names,
    };
    chain.truncate(MOST_CHAIN);
    chain
}

fn answered(next: &Next) -> Outcome {
    if matches!(next, Next::Answer(answer) if answer["ok"] == json!(true)) { Outcome::Allowed } else { Outcome::Refused }
}

/// One request for a file: recorded, let through by a trust, or asked as the file says
struct Asking {
    vault: String,
    id: String,
    name: String,
    approval: Approval,
    program: Vec<String>,
    purpose: &'static str,
    trusted: bool,
}

/// `go` is the work itself, once a trust has let it through; `ask` is the same as any item's, with its question if the setting has one
fn recorded(service: &mut Service, uid: u32, asking: Asking, go: impl FnOnce(&mut Service) -> Next + 'static, ask: impl FnOnce(&mut Service) -> Next) -> Next {
    let Asking { vault, id, name, approval, program, purpose, trusted } = asking;
    let how = match approval {
        _ if trusted => How::Trusted,
        Approval::Never => How::NeverAsks,
        _ => How::Remembered,
    };
    let shown = shown(&program);
    let seq = service.note_access(uid, Access { seq: 0, at: now(), vault, id, key: name, program, purpose, detail: String::new(), forwarded: false, outcome: Outcome::Pending, how });
    if trusted {
        let go = move |service: &mut Service| {
            let next = go(service);
            service.settle_access(uid, seq, answered(&next));
            next
        };
        // As the agent's: unasked only while the screen is unlocked, or behind the lock when the person keeps the vault open there
        if service.open_when_locked(uid) {
            return go(service);
        }
        return Next::WhenUnlocked {
            then: Box::new(move |service, _, unlocked| {
                if unlocked {
                    go(service)
                } else {
                    service.settle_access(uid, seq, Outcome::Refused);
                    Next::refuse(Refusal::Closed)
                }
            }),
        };
    }
    match ask(service) {
        Next::Approve { mut ask, then } => {
            service.asked_access(uid, seq);
            ask.program = Some(shown);
            Next::Approve {
                ask,
                then: Box::new(move |service, peer, yes| {
                    let next = then(service, peer, yes);
                    service.settle_access(uid, seq, if yes { answered(&next) } else { Outcome::Refused });
                    next
                }),
            }
        }
        next => {
            service.settle_access(uid, seq, answered(&next));
            next
        }
    }
}

fn trusts(service: &Service, uid: u32, vault: &str, id: &str, program: &[String]) -> bool {
    program.first().is_some_and(|command| !starts_others(command)) && service.trusted(uid, vault, id).iter().any(|trust| covers(trust, program))
}

/// `get` of a protected file, which is recorded, whatever comes of it
pub fn get(service: &mut Service, peer: &Rc<Peer>, id: String, command: Option<String>) -> Next {
    let uid = peer.uid;
    // Closed, not set up or no such file: said as for any item, and there is nothing to record
    let Ok((vault, approval, name)) = service.locate(uid, KIND, &id, None) else { return service.get(uid, KIND.to_string(), id) };
    let program = asked_by(command.as_deref(), peer.names(MOST_CHAIN + OURS.len()));
    let trusted = command.is_some() && trusts(service, uid, &vault, &id, &program);
    let asking = Asking { vault: vault.clone(), id: id.clone(), name, approval, program, purpose: if command.is_some() { RUN } else { READ }, trusted };
    let held = id.clone();
    recorded(service, uid, asking, move |service| service.hand_over(uid, &vault, KIND, &held), move |service| service.get(uid, KIND.to_string(), id))
}

/// What a command left in its protected file, to seal in its place
pub struct Left {
    pub id: String,
    pub name: String,
    pub meta: Value,
    pub approval: Option<Approval>,
    pub value: Value,
    pub vault: Option<String>,
    pub command: String,
}

/// `put` of what a run left in its file. A trusted command's goes in unasked, or its next renewal of a login would wait for a person: into
/// that file alone, under the name and at the path it has, with its setting left as it is. Anything else is a change to ask about.
pub fn put(service: &mut Service, peer: &Rc<Peer>, left: Left) -> Next {
    let uid = peer.uid;
    let Left { id, name, meta, approval, value, vault, command } = left;
    let Ok((held_in, setting, held_name)) = service.locate(uid, KIND, &id, vault.as_deref()) else {
        return service.put(uid, KIND.to_string(), Some(id), name, meta, approval, value, vault.as_deref(), false);
    };
    let program = asked_by(Some(&command), peer.names(MOST_CHAIN + OURS.len()));
    let same = approval.is_none() && name == held_name && service.store_of(uid, &held_in).ok().and_then(|store| store.entry(KIND, &id)).is_some_and(|entry| entry.meta["path"] == meta["path"]);
    // By the command's own name: what seals a shared run may outlive what started it, and its chain then ends sooner
    let trusted = same && !starts_others(&program[0]) && service.trusted(uid, &held_in, &id).iter().any(|trust| trust[0] == program[0]);
    let asking = Asking { vault: held_in.clone(), id: id.clone(), name: held_name, approval: setting, program, purpose: SAVE, trusted };
    if trusted {
        let go = move |service: &mut Service| service.put(uid, KIND.to_string(), Some(id), name, meta, None, value, Some(&held_in), true);
        return recorded(service, uid, asking, go, |_| Next::refuse(Refusal::Refused));
    }
    recorded(service, uid, asking, |_| Next::refuse(Refusal::Refused), move |service| service.put(uid, KIND.to_string(), Some(id), name, meta, approval, value, vault.as_deref(), false))
}

/// What asked for the protected files of what is open, and which programs each trusts. Reads no secret and asks nothing, as `list`.
pub fn access(service: &mut Service, peer: &Rc<Peer>, _: &Value) -> Result<Next, Refusal> {
    must_be_open(service, peer.uid)?;
    Ok(Next::Answer(json!({"ok": true, "events": service.accesses(peer.uid, true), "trust": service.all_trust(peer.uid, KIND)})))
}

/// Lets commands that call themselves this use the file without a prompt. It loosens the file, so it always asks, whatever the file's
/// setting, and the sentence names them. Never one that only starts others: a trust of `bash` would be one of everything.
pub fn trust(service: &mut Service, peer: &Rc<Peer>, body: &Value) -> Result<Next, Refusal> {
    let uid = peer.uid;
    must_be_open(service, uid)?;
    let chain = chain_of(body)?;
    if starts_others(&chain[0]) {
        return Err(Refusal::BadRequest);
    }
    let id = item_id(body)?;
    let (vault, _, name) = service.locate(uid, KIND, &id, vault_of(body)?.as_deref())?;
    if service.trusted(uid, &vault, &id).contains(&chain) {
        return Ok(Next::ok());
    }
    if service.trusted(uid, &vault, &id).len() >= MOST_TRUSTED {
        return Ok(refuse_with("too-many", None));
    }
    let names = shown(&chain);
    Ok(Next::approve_with(Action::Use, say::TRUST_FILE, &name, &names, move |service, peer| match service.change_trust(peer.uid, &vault, &id, &chain, true) {
        Ok(()) => Next::ok(),
        Err(trouble) => Next::trouble(trouble),
    }))
}

/// Takes a program's trust away: the file asks it again, so nothing is asked
pub fn untrust(service: &mut Service, peer: &Rc<Peer>, body: &Value) -> Result<Next, Refusal> {
    let uid = peer.uid;
    must_be_open(service, uid)?;
    let (chain, id) = (chain_of(body)?, item_id(body)?);
    let (vault, _, _) = service.locate(uid, KIND, &id, vault_of(body)?.as_deref())?;
    Ok(match service.change_trust(uid, &vault, &id, &chain, false) {
        Ok(()) => Next::ok(),
        Err(trouble) => Next::trouble(trouble),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn a_run_is_the_commands_and_not_the_vaults_own() {
        assert_eq!(asked_by(Some("aws"), names(&["amethystora-vault-cli", "vault", "just", "bash", "code"])), names(&["aws", "bash", "code"]));
        assert_eq!(asked_by(Some("claude"), names(&["amethystora-vault-cli", "just", "amethystora-agent", "bash"])), names(&["claude", "amethystora-agent", "bash"]));
        // Only from the front: a program of that name further up is somebody else's
        assert_eq!(asked_by(Some("aws"), names(&["amethystora-vault-cli", "make", "just"])), names(&["aws", "make", "just"]));
        // With no command it is whoever read it, and a name keeps no arrow
        assert_eq!(asked_by(None, names(&["amethystora-vault-cli", "bash"])), names(&["amethystora-vault-cli", "bash"]));
        assert_eq!(asked_by(Some("aws ← x"), Vec::new()), names(&["aws x"]));
        assert_eq!(asked_by(Some("a"), names(&["b", "c", "d", "e"])).len(), MOST_CHAIN);
    }

    #[test]
    fn a_shell_is_never_a_command_to_trust() {
        assert!(starts_others("bash") && starts_others("env") && !starts_others("aws"));
    }
}
