//! What every connection to a server shares: a request and its response, `Http` (which in the service is the network service's socket
//! and in a test a fake server), why nothing came back, and the problems a sign-in or a run stops with, each a stable word for the
//! socket and a person's sentence in the window or recipe.

use serde_json::{json, Value};
use zeroize::Zeroizing;

/// The largest response a run reads: a sync of some thousands of items, and nothing near a machine's memory
pub const MOST_BODY: usize = 32 * 1024 * 1024;

pub struct Request {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    /// The form or JSON, which may hold the master password hash or a token
    pub body: Zeroizing<Vec<u8>>,
}

pub struct Response {
    pub status: u16,
    pub body: Zeroizing<Vec<u8>>,
    /// The few headers the network service passes on (`DPoP-Nonce`, `Date`, `ETag` and `Retry-After`), names in lower case
    pub headers: Vec<(String, String)>,
}

/// Why nothing came back. The network service's words, as a fixed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetFailure {
    Unreachable,
    /// TLS refused: a certificate nobody here trusts, or the wrong host
    Untrusted,
    Timeout,
    TooLarge,
    /// A host or scheme the connection may not reach
    NotAllowed,
    /// The vault closed, or the run took longer than a run may: nothing more was asked
    Cancelled,
}

impl NetFailure {
    pub fn name(self) -> &'static str {
        match self {
            NetFailure::Unreachable => "unreachable",
            NetFailure::Untrusted => "untrusted",
            NetFailure::Timeout => "timeout",
            NetFailure::TooLarge => "too-large",
            NetFailure::NotAllowed => "not-allowed",
            NetFailure::Cancelled => "cancelled",
        }
    }

    pub fn from_name(name: &str) -> NetFailure {
        match name {
            "untrusted" => NetFailure::Untrusted,
            "timeout" => NetFailure::Timeout,
            "too-large" => NetFailure::TooLarge,
            "not-allowed" => NetFailure::NotAllowed,
            "cancelled" => NetFailure::Cancelled,
            _ => NetFailure::Unreachable,
        }
    }
}

pub trait Http {
    fn call(&mut self, request: Request) -> Result<Response, NetFailure>;
}

/// What stopped a login or a run, as a stable word for the socket and a person's sentence in the window or recipe
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    Net(NetFailure),
    /// 5xx: the vault goes on, and tries at the next interval
    ServerDown,
    RateLimited,
    /// 403 or not JSON: refused before the application read it
    ServerRefused,
    /// The server's own message, cleaned: shown as data, never as a sentence of ours
    ServerSaid(String),
    /// The second steps this client offers, of those the account has
    TwoFactor(Vec<u8>),
    /// A Kemlock Server's second steps: the providers this client does, and the names of the methods it does not know (cleaned), which
    /// the person is told about and which are never taken for another method
    TwoFactorSome { providers: Vec<u8>, unsupported: Vec<String> },
    /// Only second steps this client does not offer
    TwoFactorUnoffered,
    NewDevice,
    Kdf(KdfProblem),
    /// PBKDF2 under 600,000 (the old server's): the number, for the person to confirm
    KdfConfirm(u32),
    /// Argon2 asking for more memory than a machine is asked for lightly (MiB): the person confirms before it is spent
    KdfMemoryConfirm(u32),
    /// An Argon2id key under Kemlock's own defaults (64 MiB, 3 passes): the memory in MiB and the passes, for the person to confirm
    KdfWeakConfirm { memory: u32, iterations: u32 },
    SaltChanged,
    /// SSO, Key Connector, trusted devices, no master password, an organization's rules
    Unsupported,
    PasswordReset,
    /// The old server's newer encryption: nothing is read
    NewerEncryption,
    /// The user key did not open: a wrong password, or a key the server changed
    CannotOpen,
    /// No key or no private key
    NoKey,
    /// The account's key is not the one connected: changed elsewhere, reconnect
    KeysChanged,
    /// Another account answered
    IdentityChanged,
    /// The refresh token is no longer good: a login has to be made again
    LoginExpired,
    ClientVersion,
    /// Not what the protocol says a response is
    BadResponse,
    /// Many items gone or trashed on the server, at once or over the days a window keeps: a person has to say so first
    ManyGone(usize),
    /// Many items arriving from the server in the same way
    ManyNew(usize),
    /// An item of the vault did not read: nothing is sent to the server while that is so, since an item that is not there
    /// reads as removed
    LocalUnreadable(usize),
    /// The links of a shard did not read: starting over would put every item of the shard on the server again
    LinksUnreadable,
    /// Kemlock's API stopped a login or a run, in a fixed word of `kemlock::sync::word` (also its `name`)
    Kemlock(&'static str),
}

impl Problem {
    pub fn name(&self) -> &'static str {
        match self {
            Problem::Net(failure) => failure.name(),
            Problem::ServerDown => "server-down",
            Problem::RateLimited => "rate-limited",
            Problem::ServerRefused => "server-refused",
            Problem::ServerSaid(_) => "server-said",
            Problem::TwoFactor(_) | Problem::TwoFactorSome { .. } => "two-factor",
            Problem::TwoFactorUnoffered => "two-factor-unoffered",
            Problem::NewDevice => "new-device",
            Problem::Kdf(problem) => problem.name(),
            Problem::KdfConfirm(_) => "kdf-confirm",
            Problem::KdfMemoryConfirm(_) => "kdf-memory-confirm",
            Problem::KdfWeakConfirm { .. } => "kdf-weak-confirm",
            Problem::SaltChanged => "salt-changed",
            Problem::Unsupported => "unsupported",
            Problem::PasswordReset => "password-reset",
            Problem::NewerEncryption => "newer-encryption",
            Problem::CannotOpen => "cannot-open",
            Problem::NoKey => "no-key",
            Problem::KeysChanged => "keys-changed",
            Problem::IdentityChanged => "identity-changed",
            Problem::LoginExpired => "login-expired",
            Problem::ClientVersion => "client-version",
            Problem::BadResponse => "bad-response",
            Problem::ManyGone(_) => "many-gone",
            Problem::ManyNew(_) => "many-new",
            Problem::LocalUnreadable(_) => "local-unreadable",
            Problem::LinksUnreadable => "links-unreadable",
            Problem::Kemlock(word) => word,
        }
    }

    /// A problem that the next interval may not have: everything else waits for a person
    pub fn passes(&self) -> bool {
        matches!(self, Problem::Net(_) | Problem::ServerDown | Problem::RateLimited)
    }

    /// What goes on the socket beside `problem`
    pub fn detail(&self) -> Value {
        match self {
            Problem::ServerSaid(message) => json!({"message": message}),
            Problem::TwoFactor(providers) => json!({"providers": providers}),
            Problem::TwoFactorSome { providers, unsupported } => json!({"providers": providers, "unsupported": unsupported}),
            Problem::KdfConfirm(iterations) => json!({"iterations": iterations}),
            Problem::KdfMemoryConfirm(memory) => json!({"memory": memory}),
            Problem::KdfWeakConfirm { memory, iterations } => json!({"memory": memory, "iterations": iterations}),
            Problem::ManyGone(count) | Problem::ManyNew(count) | Problem::LocalUnreadable(count) => json!({"count": count, "days": super::merge::WINDOW_DAYS}),
            _ => json!({}),
        }
    }
}

/// An API call that failed: the token ran out (a new one once, then a login), or anything else
#[derive(Debug, PartialEq, Eq)]
pub enum Expired {
    Token,
    Problem(Problem),
}

impl From<Problem> for Expired {
    fn from(problem: Problem) -> Expired {
        Expired::Problem(problem)
    }
}

/// A server's text, fit to show as data: one line, no control or direction characters, cut short
pub fn clean(text: &str) -> String {
    let bidi = |c: char| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{61c}');
    let one: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).filter(|c| !bidi(*c)).take(200).collect();
    one.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A server id that goes into a URL: a UUID, nothing else (a `..` or a `/` would reach another endpoint)
pub fn is_uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Why a key derivation's settings are not computed
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfProblem {
    /// A KDF this client does not know
    Unknown,
    /// Less work than the floor: cheap to attack offline
    TooWeak,
    /// More than a machine should spend: a server could use up its memory or an hour of its processor
    TooStrong,
    /// Less than the last login used, or another KDF: a server lowering the work
    BelowPin,
}

impl KdfProblem {
    pub fn name(self) -> &'static str {
        match self {
            KdfProblem::Unknown => "kdf-unknown",
            KdfProblem::TooWeak => "kdf-too-weak",
            KdfProblem::TooStrong => "kdf-too-strong",
            KdfProblem::BelowPin => "kdf-lowered",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_text_is_data() {
        assert_eq!(clean("Bad\npassword\u{202e}  <b>x</b>"), "Bad password <b>x</b>");
        assert_eq!(clean(&"x".repeat(500)).len(), 200);
    }

    #[test]
    fn only_a_uuid_reaches_a_path() {
        assert!(is_uuid("3f2504e0-4f89-11d3-9a0c-0305e82c3301"));
        assert!(!is_uuid("../accounts/delete-account-00000000000"));
        assert!(!is_uuid("3f2504e0-4f89-11d3-9a0c-0305e82c330/"));
    }
}
