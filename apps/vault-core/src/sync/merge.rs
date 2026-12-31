//! What a sync keeps and hands back, whatever the run (plans/done/PLAN-vault.md): the connection, the links to the server's items, what a
//! run decided (`Outcome`, in groups of writes each with what the vault's items must still be for it to apply, so that an edit made
//! while the run talked to the server is never overwritten) and what it counted (`Report`). The run itself is
//! `crate::kemlock::sync::engine`'s.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::protocol::Approval;
use crate::seal;

use super::address::Server;
use super::api::Problem;
use super::kinds;

/// The item the connection is kept in, and the kind of the items that hold the links: both of the first vault, and service-only.
/// The links (the server's last JSON of each item, a few KB) are in sixteen items, by the first digit of the item's id, so that a
/// run writes the shards that changed and a thousand links are not a thousand files.
pub const KIND_CONNECTION: &str = "sync-account";
pub const CONNECTION_ID: &str = "account";
pub const KIND_LINK: &str = "sync-links";
pub const SHARDS: &str = "0123456789abcdef";

/// Which of the sixteen items holds this item's link
pub fn shard_of(item: &str) -> char {
    item.chars().next().map(|c| c.to_ascii_lowercase()).filter(|c| SHARDS.contains(*c)).unwrap_or('0')
}

/// And the same over this many days: a server that empties a vault a few items a run is as much a server emptying it
pub const WINDOW_DAYS: u64 = 7;
const WINDOW_MS: i64 = WINDOW_DAYS as i64 * 24 * 3600 * 1000;
/// What a report keeps of the items it refused: the count is kept whole
const MOST_REFUSED: usize = 20;

/// One connected account, kept as an item of the vault. The account's root key is here, so that opening the vault opens sync: whoever
/// opens the vault can reach the whole account.
#[derive(Clone, Serialize, Deserialize)]
pub struct Connection {
    pub address: String,
    pub email: String,
    pub user_id: String,
    /// The account's root key, in hex
    pub user_key: String,
    pub device: String,
    /// The refresh token
    #[serde(default)]
    pub refresh: Option<String>,
    /// A private CA trusted for this connection alone, as PEM, with the SHA-256 the person saw
    #[serde(default)]
    pub ca: Option<String>,
    #[serde(default)]
    pub pin: Option<String>,
    /// `kind.id` -> `on` or `off`; absent is the kind's default
    #[serde(default)]
    pub choices: BTreeMap<String, String>,
    /// `kind` -> `on` or `off`: what the person said for a whole kind, which each item without a choice of its own follows
    #[serde(default)]
    pub kinds: BTreeMap<String, String>,
    #[serde(default)]
    pub last_success_ms: Option<i64>,
    #[serde(default)]
    pub last: Option<Value>,
    /// Since when a run its timer started has waited for a connection that does not count data (at most a week)
    #[serde(default)]
    pub waiting_since_ms: Option<i64>,
    /// What went from the server or came from it over the last days, run by run (when, how many): a server that empties or fills
    /// the vault a few items at a time is stopped by the sum, which no one run shows
    #[serde(default)]
    pub recent: Vec<(i64, u32)>,
    /// What the Kemlock API's connection keeps: its DPoP key, device, the account's keys as the server holds them, the no-downgrade record,
    /// the sync cursor and the signed manifest
    pub kemlock: crate::kemlock::sync::state::KemlockState,
}

impl Drop for Connection {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.user_key.zeroize();
        if let Some(refresh) = &mut self.refresh {
            refresh.zeroize();
        }
        self.kemlock.dpop_key.zeroize();
        if let Some(second) = &mut self.kemlock.second_key {
            second.zeroize();
        }
    }
}

impl Connection {
    pub fn server(&self) -> Server {
        Server { address: self.address.clone() }
    }

    /// What the person chose for a kind: `on` or `off`. Every kind syncs by default but keys, certificates and files, which go only once
    /// chosen: connecting says yes to the account, not to sending a private key
    pub fn kind_choice(&self, kind: &str) -> &str {
        match self.kinds.get(kind).map(String::as_str) {
            Some("on") => "on",
            // `sealed` was a choice of the removed sync of Bitwarden: it reads as off, never as on
            Some("off" | "sealed") => "off",
            _ if !kinds::OFF_BY_DEFAULT.contains(&kind) => "on",
            _ => kinds::default_choice(kind),
        }
    }

    /// What the person chose for an item, which wins, or what its kind does: `on` or `off`
    pub fn choice(&self, kind: &str, id: &str) -> &str {
        match self.choices.get(&format!("{kind}.{id}")).map(String::as_str) {
            Some("on") => "on",
            // `sealed` was a choice of the removed sync of Bitwarden: it reads as off, never as on
            Some("off" | "sealed") => "off",
            _ => self.kind_choice(kind),
        }
    }

    /// What an item does, as `choice` says, but an item no kind covers (`kinds::by_item_only`) is off until its own word says otherwise
    pub fn choice_of(&self, kind: &str, id: &str, meta: &Value) -> &str {
        if kinds::by_item_only(kind, meta) && !self.choices.contains_key(&format!("{kind}.{id}")) { "off" } else { self.choice(kind, id) }
    }

    /// The same for an item that is not on the server yet: one set to ask every time goes only if it was chosen, itself or by saying so
    /// for its whole kind (the approval of that says it), since a person who set it so did not mean a copy to go by itself. One that is
    /// on the server already goes on as it was.
    pub fn choice_for_new(&self, kind: &str, id: &str, approval: Approval) -> &str {
        if approval == Approval::Ask && !self.choices.contains_key(&format!("{kind}.{id}")) && !self.kinds.contains_key(kind) { "off" } else { self.choice(kind, id) }
    }

    /// What has gone from the server or come from it in the window's days, before this run
    pub fn recent_total(&self, now_ms: i64) -> usize {
        self.recent.iter().filter(|(at, _)| *at > now_ms - WINDOW_MS && *at <= now_ms + WINDOW_MS).map(|(_, count)| *count as usize).sum()
    }

    /// What a run that was applied adds to the window; a person's acceptance empties it, since they have said what is gone is gone
    pub fn record(&mut self, churn: u32, accepted: bool, now_ms: i64) {
        self.recent.retain(|(at, _)| *at > now_ms - WINDOW_MS && *at <= now_ms + WINDOW_MS);
        if accepted {
            self.recent.clear();
        } else if churn > 0 {
            self.recent.push((now_ms, churn));
            // A window of days holds as many runs as a machine makes, and no more is kept than the sum needs
            if self.recent.len() > 200 {
                let (old, rest) = self.recent.split_at(self.recent.len() - 199);
                let folded: u32 = old.iter().map(|(_, count)| *count).fold(0, u32::saturating_add);
                let at = old.last().map_or(now_ms, |(at, _)| *at);
                self.recent = std::iter::once((at, folded)).chain(rest.iter().copied()).collect();
            }
        }
    }
}

/// An item the vault knows: the server's last JSON of it, and the vault items it carries with what each was then
#[derive(Clone, Serialize, Deserialize)]
pub struct Link {
    pub cipher: String,
    pub revision: String,
    pub raw: Value,
    #[serde(default)]
    pub deleted: bool,
    /// This client made the item: only such an item is ever sent to the trash because of a change here
    #[serde(default)]
    pub made: bool,
    pub parts: Vec<PartRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartRef {
    pub kind: String,
    pub id: String,
    pub hash: String,
}

/// A token from a login, kept in memory only
pub struct Access {
    pub token: Zeroizing<String>,
    pub until_ms: i64,
}

/// A vault item to write
pub struct Write {
    pub kind: String,
    pub id: String,
    pub name: String,
    pub meta: Value,
    pub approval: Approval,
    pub value: Value,
}

impl std::fmt::Debug for Write {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Write({}.{})", self.kind, self.id)
    }
}

/// What a vault item must still be for a group to apply: its hash at the start of the run, or absent
#[derive(Debug, PartialEq, Eq)]
pub struct Basis {
    pub kind: String,
    pub id: String,
    pub hash: Option<String>,
}

/// Writes that go together, with the item's link after them (None: no longer linked)
pub struct Group {
    pub cipher: String,
    pub link: Option<Link>,
    pub writes: Vec<Write>,
    pub basis: Vec<Basis>,
}

#[derive(Default, Serialize)]
pub struct Report {
    pub sent: usize,
    pub received: usize,
    pub created_there: usize,
    pub created_here: usize,
    pub trashed_there: usize,
    pub trashed_here: usize,
    pub conflicts: usize,
    /// Items of a kind this client does not take: left alone
    pub left_alone: usize,
    /// Items with something wrong, each with a stable word: the first few, since the count is what matters and a server may send any
    /// number. This goes into the connection's item, and a long list in it would lose the connection.
    pub refused: Vec<Value>,
    pub refused_total: usize,
}

impl Report {
    pub fn refuse(&mut self, what: &str, why: &str) {
        self.refused_total += 1;
        if self.refused.len() < MOST_REFUSED {
            self.refused.push(json!({"item": what, "why": why}));
        }
    }
}

pub struct Outcome {
    pub problem: Option<Problem>,
    pub access: Option<Access>,
    pub refresh: Option<Zeroizing<String>>,
    pub groups: Vec<Group>,
    pub report: Report,
    /// What this run took off the server's side or put on it, for the window's sum (0 for a person's own acceptance and for the first
    /// pull of an account)
    pub churn: u32,
    /// A person accepted what had gone: the window starts again
    pub accepted: bool,
    /// What a run keeps in the connection besides (`kemlock::sync`)
    pub kemlock: Option<crate::kemlock::sync::state::News>,
}

/// The identifier a server knows this device by: a random UUID, made once for an account and kept, since a server counts a new one as a
/// new device
pub fn new_device_id() -> String {
    let mut bytes = [0u8; 16];
    seal::random(&mut bytes);
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex = seal::hex(&bytes);
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|since| since.as_millis() as i64).unwrap_or(0)
}
