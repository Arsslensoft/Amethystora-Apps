//! What the vault's sync keeps in one place, whatever server it goes to: a server's address (`address`), a request, a response and the
//! words a sign-in or a run stops with (`api`), the connection and the links the vault keeps (`merge`), what each vault item is as a sync
//! sees it (`map`, `plain`), and the questions that need libcrypto (`convert`). The one back end is Kemlock Server's own API
//! (`crate::kemlock::sync`).
//!
//! Nothing here touches a socket or a file. The service gives a run what it needs (the account, the vault's items, an `Http` that
//! reaches the network service) and writes back what the run says.

pub mod address;
pub mod api;
pub mod convert;
pub mod map;
pub mod merge;
pub mod plain;

/// What the person sees in the account's list of devices and in any login email: what this is, honestly
pub const DEVICE_NAME: &str = "Amethystora Vault";
pub const USER_AGENT: &str = concat!("AmethystoraVault/", env!("CARGO_PKG_VERSION"));

/// What a person may decide an item does in sync, and the kinds that never go at all, whatever anyone says. A kind has one choice,
/// `off` or `on`, and an item may have a choice of its own, which wins. There is no sealed choice: one an earlier version stored reads
/// as `on`.
pub mod kinds {
    pub const PASSWORD: &str = crate::items::KIND_PASSWORD;
    pub const ACCOUNT: &str = crate::items::KIND_ACCOUNT;
    pub const BACKUP_CODES: &str = crate::items::KIND_BACKUP_CODES;
    pub const KEY: &str = crate::protocol::KIND_KEY;
    pub const CERTIFICATE: &str = crate::protocol::KIND_CERTIFICATE;
    pub const PROTECTED: &str = "protected";

    /// Synced, plain, unless the person says not to
    pub const ON_BY_DEFAULT: &[&str] = &[PASSWORD, ACCOUNT, BACKUP_CODES];
    /// Off until the person chooses
    pub const OFF_BY_DEFAULT: &[&str] = &[KEY, CERTIFICATE, PROTECTED];
    /// Every kind that can go, in the order the window shows them, with the word a person types for each
    pub const ALL: &[(&str, &str)] = &[("passwords", PASSWORD), ("codes", ACCOUNT), ("backup-codes", BACKUP_CODES), ("keys", KEY), ("certificates", CERTIFICATE), ("files", PROTECTED)];

    pub fn may_sync(kind: &str) -> bool {
        // The reports' settings go with the connection and have no switch of their own: they hold no secret of the vault
        ON_BY_DEFAULT.contains(&kind) || OFF_BY_DEFAULT.contains(&kind) || kind == crate::items::KIND_SETTINGS
    }

    /// An item no kind covers: it goes by its own word alone. The identity of this machine (its device certificate, whose issue asked an
    /// administrator) is one: the switch for all certificates is not what lets its private key leave the vault.
    pub fn by_item_only(kind: &str, meta: &serde_json::Value) -> bool {
        kind == CERTIFICATE && meta.get("profile").and_then(serde_json::Value::as_str) == Some("device-identity")
    }

    /// What a kind is called where a person reads it, in the plural
    pub fn plural(kind: &str) -> &'static str {
        match kind {
            PASSWORD => "passwords",
            ACCOUNT => "authenticator codes",
            BACKUP_CODES => "recovery codes",
            KEY => "keys",
            CERTIFICATE => "certificates",
            _ => "protected files",
        }
    }

    /// The kind a person's word names (`keys`), or the kind itself
    pub fn of_word(word: &str) -> Option<&'static str> {
        ALL.iter().find(|(name, kind)| *name == word || *kind == word).map(|(_, kind)| *kind)
    }

    /// What a kind does until it is chosen
    pub fn default_choice(kind: &str) -> &'static str {
        if ON_BY_DEFAULT.contains(&kind) { "on" } else { "off" }
    }
}
