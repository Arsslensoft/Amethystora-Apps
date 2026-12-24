//! `lookalike {name}`: whether a name this computer looks up is like a site one of the open vaults has a login for, without
//! being it (`plans/dev-security`, N8). Asked by the network guard and by its hold, which run as root, and by the Vault's own
//! account; nobody else, or a program could ask name after name and learn which sites a person uses.
//!
//! The answer says only which accounts and how alike: never a site. The name asked is compared and dropped: nothing of
//! it is kept or logged, and asking is not using the vault, so it keeps none open.

use std::collections::HashMap;
use std::path::Path;

use serde_json::{json, Value};

use amethystora_vault_core::items::{Password, KIND_PASSWORD};
use amethystora_vault_core::lookalike::{hosts, Sites};
use amethystora_vault_core::protocol::{self, Refusal, Request};
use amethystora_vault_core::reports::domain::Psl;
use amethystora_vault_core::store::Store;

use crate::service::Next;

/// Who may ask: root, and the account the service runs as
pub fn may_ask(uid: u32) -> bool {
    // SAFETY: getuid has no arguments and cannot fail
    uid == 0 || uid == unsafe { libc::getuid() }
}

/// Whether a line is that question
pub(crate) fn asks(line: &[u8]) -> bool {
    matches!(protocol::parse(line), Ok(Request::Plug { op, .. }) if op == "lookalike")
}

/// An account's sites as last made: from which vaults, at which of their generations
struct Made {
    from: Vec<(String, u64)>,
    sites: Sites,
}

/// The sites of each account's open vaults, in memory alone and gone when they close
#[derive(Default)]
pub struct Cache(HashMap<u32, Made>);

impl Cache {
    pub(crate) fn forget(&mut self, uid: u32) {
        self.0.remove(&uid);
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    pub(crate) fn answer<'a>(&mut self, open: impl Iterator<Item = (u32, &'a mut Vec<Store>)>, body: &Value) -> Next {
        let Some(name) = body.get("name").and_then(Value::as_str).filter(|name| name.len() <= 254) else {
            return Next::refuse(Refusal::BadRequest);
        };
        let psl = Psl::shared();
        let mut matches = Vec::new();
        for (uid, vaults) in open {
            // A hidden vault is left out: a warning about one of its sites would say that it is there
            let from: Vec<(String, u64)> =
                vaults.iter().filter(|store| !store.meta.hidden).map(|store| (store.id().to_string(), store.generation())).collect();
            if self.0.get(&uid).is_none_or(|made| made.from != from) {
                let sites = read(vaults, psl);
                self.0.insert(uid, Made { from, sites });
            }
            if let Some(kind) = self.0.get(&uid).and_then(|made| made.sites.check(name, psl)) {
                matches.push(json!({"uid": uid, "kind": kind.name()}));
            }
        }
        Next::Answer(json!({"ok": true, "matches": matches}))
    }
}

fn read(vaults: &mut [Store], psl: &Psl) -> Sites {
    let mut found = Vec::new();
    for store in vaults.iter_mut().filter(|store| !store.meta.hidden) {
        let ids: Vec<String> = store.entries().filter(|entry| entry.kind == KIND_PASSWORD).map(|entry| entry.id.clone()).collect();
        for id in ids {
            // The password is wiped as the login drops
            let Some(login) = store.get(KIND_PASSWORD, &id).ok().and_then(|value| serde_json::from_value::<Password>(value).ok()) else {
                continue;
            };
            found.extend(hosts(&login));
        }
    }
    Sites::new(found.iter().map(String::as_str), psl)
}

/// The file that says some vault is open, which the guard looks for before it connects: a lookup never starts the service
pub(crate) fn mark(marker: &Path, open: bool) {
    if open {
        let _ = std::fs::write(marker, b"");
    } else {
        let _ = std::fs::remove_file(marker);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_the_vaults_own_account_alone_ask() {
        // SAFETY: as in may_ask
        let own = unsafe { libc::getuid() };
        assert!(may_ask(0) && may_ask(own));
        assert!(!may_ask(own.wrapping_add(1).max(1)));
    }
}
