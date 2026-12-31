//! Sync with a Kemlock Server, and Move from Vaultwarden. Connecting asks for a password (and, where the account has a second step, a
//! code) and says what it costs, so it is `ame vault sync connect` in a terminal, where the questions of the sign-in are asked (a weak
//! key, a second step, a recovery code), and so is accepting what the service stopped to ask about (`ame vault sync now accept`), and
//! the move of an old Vaultwarden server's items into the vault (`ame vault sync move`). Hidden vaults are never offered it. The page
//! shows what `sync-status` answers: `connected`, and then `address`, `email`, `linked`, `running`, `last_success_ms`, `kinds` and
//! `problem`, which is `{name, detail}`. Without a connection, or while the service has not answered, it says "Not connected".

use std::rc::Rc;

use amethystora_ui::adw::prelude::*;
use amethystora_ui::{glib, gtk, i18n, t, ui};
use serde_json::{json, Value};

use super::{Page, Vault, Width};
use crate::list;
use crate::widgets::{self, btn, say};

pub struct SyncPage {
    vault: Rc<Vault>,
    root: gtk::ScrolledWindow,
    head_chip: gtk::Label,
    server: gtk::Box,
    conflicts: gtk::Box,
    columns: gtk::Box,
    /// The row of each kind with its choice, which is drawn again by every reload
    kinds: gtk::Box,
    /// What the page was last drawn from: read again the same (a choice that came back as it was), it is left as it is,
    /// with an address being typed in it
    drawn: amethystora_ui::keep::Drawn,
    /// The service said, once, that the vault's old sync was removed: shown until the page is left
    legacy_removed: std::cell::Cell<bool>,
    me: std::cell::RefCell<std::rc::Weak<SyncPage>>,
}

/// The kinds the page lists, by the words the service knows them by
fn kind_names() -> [(&'static str, String); 6] {
    [
        ("passwords", t!("Passwords")),
        ("codes", t!("Authenticator codes")),
        ("backup-codes", t!("Recovery codes")),
        ("keys", t!("Keys")),
        ("certificates", t!("Certificates")),
        ("files", t!("Protected files")),
    ]
}

fn kind_row(name: &str, state: &str, tone: &str) -> gtk::Box {
    let row = ui::hbox(8, &["sync-kind"]);
    let words = ui::line(name, &[]);
    words.set_hexpand(true);
    row.append(&words);
    row.append(&widgets::chip(state, tone));
    row
}

/// What turning a kind On does
fn goes_note() -> String {
    t!("On: the Kemlock apps and web vault on your other devices open it as the item it is. The server's encryption is all that protects it. A file goes as the item's own file, up to 16 MiB.")
}

/// What each kind does before a server is connected: On for the three that go by themselves, Off until chosen for the rest
fn idle_state(word: &str) -> (String, &'static str) {
    if matches!(word, "passwords" | "codes" | "backup-codes") { (t!("On"), "ok") } else { (t!("Off"), "") }
}

/// Whether the service takes this address: the same check it makes (https, or http to this computer)
fn usable_address(typed: &str) -> bool {
    amethystora_vault_core::sync::address::Server::from_address(typed).is_ok()
}

/// The command the Connect button runs: the address
fn connect_command(address: &str) -> Vec<String> {
    ["ame", "vault", "sync", "connect", address].iter().map(|word| word.to_string()).collect()
}

/// The command the Move button runs: the address of the old Vaultwarden server
fn move_command(address: &str) -> Vec<String> {
    ["ame", "vault", "sync", "move", address].iter().map(|word| word.to_string()).collect()
}

/// What the last run stopped on, in words, and whether the person can accept it (`ame vault sync now accept`)
fn problem_words(name: &str, count: u64) -> (String, bool) {
    match name {
        "many-gone" => (t!("{count, plural, one {# item has gone from the server, or been put in its trash.} other {# items have gone from the server, or been put in its trash.}} If you removed them there, accept it.", count = count), true),
        "many-new" => (t!("{count, plural, one {# item has come from the server.} other {# items have come from the server.}} If you added them there, accept it.", count = count), true),
        "unreachable" | "timeout" | "server-down" => (t!("The server did not answer. The vault goes on, and tries again later."), false),
        "untrusted" => (t!("The server's certificate is not trusted."), false),
        "rate-limited" => (t!("The server asks for fewer tries. Wait a while."), false),
        "login-expired" | "keys-changed" | "cannot-open" | "identity-changed" | "session-ended" => (t!("The login has to be proved again. Disconnect, and connect again."), false),
        "not-kemlock" => (t!("The server did not answer like a Kemlock Server."), false),
        "server-too-old" => (t!("This Kemlock Server is too old for the vault: it lacks what signing in needs."), false),
        "domain-differs" => (t!("The server is set up under another address than the one given, so it would refuse every request. Connect again with the address it was set up with."), false),
        "device-proof-refused" => (t!("The server refused this computer's second key. Disconnect, and connect again."), false),
        "signature-required" => (t!("The server takes only signed changes, and refused one of the vault's. Ask whoever runs the server."), false),
        "dpop-refused" | "dpop-nonce" => (t!("The server refused the vault's proof of who is asking. Check this computer's clock, and that the address is the one the server is set up under."), false),
        "sso-only" => (t!("This account signs in with single sign-on, which the vault does not do."), false),
        "account-refused" => (t!("The server refused this account: it may be disabled, or being deleted."), false),
        "wrong-password-or-server" => (t!("The master password is wrong, or this is not the server the account was set up on."), false),
        "second-step-refused" => (t!("The second step was refused. The code may be wrong or already used."), false),
        "second-step-unavailable" => (t!("The server would not start that second step. The account may not have it set up, or the service behind it may be down."), false),
        "key-request-refused" => (t!("The server asked the security key to sign for another site than itself, so nothing was sent to the key."), false),
        "keys-invalid" => (t!("The account's keys on the server do not check out. Nothing was kept."), false),
        "manifest-invalid" | "item-missing" | "item-rolled-back" | "item-resurrected" => (t!("What the server holds does not match what it signed before. Nothing was changed."), false),
        "manifest-rolled-back" => (t!("The server's signed list of items is older than one the vault saw. A server giving an old copy back is what that is, so nothing was changed."), false),
        "items-unlisted" => (t!("Items that no signed list names have waited for a day. If they are yours, accept them."), true),
        "files-bucket" => (t!("This server keeps files in a storage bucket, which the vault does not use."), false),
        "bad-answer" => (t!("The server answered in a way the protocol does not allow."), false),
        "siblings" => (t!("This vault was changed on two servers at once. Open it in the Kemlock app to settle it."), false),
        "kdf-lowered" | "kdf-too-weak" => (t!("The server asks for less work to make the key than it did. Nothing was sent."), false),
        "local-unreadable" => (t!("Some items of the vault did not read, so nothing is sent. Restore the vault from a backup."), false),
        _ => (t!("The last sync stopped. `ame vault sync status` says why."), false),
    }
}

impl SyncPage {
    pub fn new(vault: &Rc<Vault>) -> Rc<dyn Page> {
        let page = ui::vbox(18, &["page"]);
        let head = ui::hbox(12, &["page-head"]);
        let title = widgets::h1(&t!("Sync"));
        title.set_hexpand(true);
        head.append(&title);
        let head_chip = widgets::chip(&t!("Not connected"), "");
        head.append(&head_chip);
        page.append(&head);
        let columns = ui::hbox(16, &[]);
        let server = widgets::card();
        server.set_hexpand(true);
        columns.append(&server);
        let goes = widgets::card();
        goes.set_hexpand(true);
        goes.append(&widgets::h2(&t!("What goes there")));
        let kinds = ui::vbox(8, &[]);
        goes.append(&kinds);
        goes.append(&widgets::p(&goes_note(), &["soft", "small"]));
        columns.append(&goes);
        page.append(&columns);
        page.append(&Self::move_card(vault));
        let conflicts = ui::vbox(0, &[]);
        page.append(&conflicts);
        page.append(&widgets::p(&t!("The server sees only encrypted items, but it can try to trick an app. Use a server you trust, and keep your most sensitive items Off."), &["soft", "small"]));
        let root = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).hexpand(true).vexpand(true).child(&page).build();
        let this = Rc::new(SyncPage { vault: vault.clone(), root, head_chip, server, conflicts, columns, kinds, drawn: Default::default(), legacy_removed: Default::default(), me: std::cell::RefCell::new(std::rc::Weak::new()) });
        this.me.replace(Rc::downgrade(&this));
        this.idle_kinds();
        this
    }

    /// Move from Vaultwarden: the old server's address, and the terminal where the move is asked. It is there with or without a connection,
    /// and is not drawn again by a reload, so an address being typed in it stays.
    fn move_card(vault: &Rc<Vault>) -> gtk::Box {
        let card = widgets::card();
        card.append(&widgets::h2(&t!("Move from Vaultwarden")));
        card.append(&widgets::p(&t!("Reads the items of an old Vaultwarden server and adds them to this vault. Nothing is changed on that server, and what you type here is not kept. The account's email and master password are asked in a terminal."), &["soft", "small"]));
        let address = widgets::entry("", "https://");
        address.set_direction(gtk::TextDirection::Ltr);
        card.append(&widgets::field(&t!("Address of the old Vaultwarden server"), &address, &[]));
        let error = widgets::problem();
        card.append(&error);
        let vault = vault.clone();
        let button = btn(&t!("Move from Vaultwarden"), Some("down"), &["small"], move || {
            let typed = address.text().trim().to_string();
            if !usable_address(&typed) {
                say(&error, &t!("That is not an address the vault can use. It starts with https://, or with http:// for this computer."));
                return;
            }
            say(&error, "");
            let command = move_command(&typed);
            vault.in_terminal(&command.iter().map(String::as_str).collect::<Vec<_>>());
        });
        button.set_halign(gtk::Align::Start);
        card.append(&button);
        card
    }

    /// Before a server is connected: what each kind will do once one is
    fn idle_kinds(&self) {
        ui::clear(&self.kinds);
        for (word, name) in kind_names() {
            let (state, tone) = idle_state(word);
            self.kinds.append(&kind_row(&name, &state, tone));
        }
    }

    /// With a server: one row a kind, Off and On side by side, one click each. Each change is asked of the person by the
    /// service, once, and covers what is added later.
    fn connected_kinds(&self, status: &Value) {
        ui::clear(&self.kinds);
        for (word, name) in kind_names() {
            let row = ui::hbox(8, &["sync-kind"]);
            let words = ui::line(&name, &[]);
            words.set_hexpand(true);
            row.append(&words);
            let current = status["kinds"][word].as_str().unwrap_or("off").to_string();
            let (vault, page) = (self.vault.clone(), self.me.borrow().clone());
            row.append(&widgets::seg(&[("off", t!("Off")), ("on", t!("On"))], &current, move |value| {
                let (vault, page, value) = (vault.clone(), page.clone(), value.to_string());
                glib::spawn_future_local(async move {
                    if let Err(trouble) = vault.call(json!({"op": "sync-kind", "kind": word, "choice": value})).await {
                        vault.say(&trouble.words());
                    }
                    // The choice clicked shows already: drawn again whatever comes back, so that one refused is put back
                    if let Some(page) = page.upgrade() {
                        page.drawn.forget();
                    }
                    vault.reload_current();
                });
            }));
            self.kinds.append(&row);
        }
    }

    fn not_connected(&self) {
        self.idle_kinds();
        let server = &self.server;
        ui::clear(server);
        server.append(&widgets::h2(&t!("Your server")));
        let address = widgets::entry("", "https://");
        address.set_direction(gtk::TextDirection::Ltr);
        server.append(&widgets::field(&t!("Address"), &address, &[]));
        server.append(&widgets::p(&t!("Whoever opens this vault can reach that whole account, so a dedicated account is best. Its address is named under what this computer sends. The login happens in a terminal, where the Secret Key of an account that has one, and a second step, are asked too."), &["soft", "small"]));
        let error = widgets::problem();
        server.append(&error);
        if self.legacy_removed.get() {
            server.append(&widgets::p(&t!("The old sync of this vault was removed. Every item is still here. To bring items over from an old Vaultwarden server, use Move from Vaultwarden."), &["soft", "small"]));
        }
        let vault = self.vault.clone();
        let connect = btn(&t!("Connect"), Some("refresh"), &["primary"], move || {
            let typed = address.text().trim().to_string();
            if !usable_address(&typed) {
                say(&error, &t!("That is not an address the vault can use. It starts with https://, or with http:// for this computer."));
                return;
            }
            say(&error, "");
            let command = connect_command(&typed);
            vault.in_terminal(&command.iter().map(String::as_str).collect::<Vec<_>>());
        });
        connect.set_halign(gtk::Align::Start);
        server.append(&connect);
    }

    fn connected(&self, status: &Value) {
        let server = &self.server;
        ui::clear(server);
        server.append(&widgets::h2(&t!("Your server")));
        let pairs = widgets::Pairs::new();
        pairs.add(&t!("Address"), status["address"].as_str().unwrap_or(""), true);
        pairs.add(&t!("Account"), status["email"].as_str().unwrap_or(""), true);
        if let Some(linked) = status["linked"].as_u64() {
            pairs.add(&t!("Items kept in step"), &i18n::number(linked as f64), false);
        }
        if status["running"] == json!(true) {
            pairs.add(&t!("Now"), &t!("Syncing…"), false);
        } else if let Some(last) = status["last_success_ms"].as_i64().filter(|last| *last > 0) {
            pairs.add(&t!("Last sync"), &list::long_date(last), false);
        } else {
            pairs.add(&t!("Last sync"), &t!("Not yet"), false);
        }
        server.append(&pairs.grid);
        let row = ui::hbox(8, &[]);
        let (now, off) = (self.vault.clone(), self.vault.clone());
        row.append(&btn(&t!("Sync now"), Some("refresh"), &["primary"], move || now.in_terminal(&["ame", "vault", "sync", "now"])));
        row.append(&btn(&t!("Disconnect"), None, &["danger"], move || off.in_terminal(&["ame", "vault", "sync", "off"])));
        server.append(&row);
        ui::clear(&self.conflicts);
        // What the last run did to items changed in both places: both were kept
        let report = &status["last"]["report"];
        let conflicts = report["conflicts"].as_u64().unwrap_or(0);
        // What the server was not sent, and so is on this computer only: said, never left to be found missing
        let refused = report["refused_total"].as_u64().unwrap_or(0);
        let problem = &status["problem"];
        if conflicts == 0 && refused == 0 && !problem.is_object() {
            return;
        }
        let card = widgets::card();
        card.append(&widgets::h2(&t!("Needs a look")));
        if conflicts > 0 {
            card.append(&ui::label(&t!("{count, plural, one {# item changed here and on the server. Both are kept.} other {# items changed here and on the server. Both are kept.}}", count = conflicts), &[]));
        }
        if refused > 0 {
            card.append(&ui::label(&t!("{count, plural, one {# item did not go to the server, and stays on this computer only. Its page says why.} other {# items did not go to the server, and stay on this computer only. Each one's page says why.}}", count = refused), &[]));
        }
        if let Some(name) = problem["name"].as_str() {
            let count = problem["detail"]["count"].as_u64().unwrap_or(0);
            let (words, accept) = problem_words(name, count);
            let said = ui::label(&words, &[]);
            said.set_hexpand(true);
            card.append(&said);
            // The service stopped to ask the person, and a person is who answers: in a terminal, where it is asked
            if accept {
                let vault = self.vault.clone();
                let button = btn(&t!("Accept it"), Some("check"), &["primary", "small"], move || vault.in_terminal(&["ame", "vault", "sync", "now", "accept"]));
                button.set_halign(gtk::Align::Start);
                card.append(&button);
            }
        }
        self.conflicts.append(&card);
    }
}

impl Page for SyncPage {
    fn widget(&self) -> gtk::Widget {
        self.root.clone().upcast()
    }

    fn reload(&self) {
        let (vault, weak) = (self.vault.clone(), self.me.borrow().clone());
        vault.clone().spawn(async move |_| {
            let status = vault.call(json!({"op": "sync-status"})).await;
            let Some(page) = weak.upgrade() else { return };
            let connected = status.as_ref().ok().filter(|status| status["connected"] == json!(true));
            // Said once by the service: kept, and drawn now
            if status.as_ref().is_ok_and(|status| status.0["note"] == json!("legacy-removed")) {
                page.legacy_removed.set(true);
                page.drawn.forget();
            }
            if !page.drawn.changed(&connected.map(|status| &status.0)) {
                return;
            }
            // Drawn again where it was scrolled to, with the focus on the same choice
            let kept = amethystora_ui::keep::keep(&page.root, &page.root);
            match connected {
                Some(status) => {
                    page.head_chip.set_label(&t!("Connected"));
                    page.head_chip.add_css_class("ok");
                    page.connected(status);
                    page.connected_kinds(status);
                }
                None => {
                    page.head_chip.set_label(&t!("Not connected"));
                    page.head_chip.remove_css_class("ok");
                    page.not_connected();
                }
            }
            kept.restore();
        });
    }

    fn width(&self, width: Width) {
        self.columns.set_orientation(if width == Width::Full { gtk::Orientation::Horizontal } else { gtk::Orientation::Vertical });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_on_does_is_said() {
        assert!(goes_note().contains("Kemlock") && !goes_note().contains("Vaultwarden"));
    }

    #[test]
    fn before_a_server_every_kind_has_a_state() {
        assert_eq!(idle_state("passwords").1, "ok");
        assert_eq!(idle_state("files").1, "");
        for (word, _) in kind_names() {
            assert!(!idle_state(word).0.is_empty());
        }
        // The page lists exactly the kinds the service has
        let service: Vec<&str> = amethystora_vault_core::sync::kinds::ALL.iter().map(|(word, _)| *word).collect();
        let page: Vec<&str> = kind_names().iter().map(|(word, _)| *word).collect();
        assert_eq!(service, page);
    }

    #[test]
    fn the_commands_carry_the_address_and_nothing_else() {
        assert_eq!(connect_command("https://v.example"), ["ame", "vault", "sync", "connect", "https://v.example"]);
        assert_eq!(move_command("https://v.example"), ["ame", "vault", "sync", "move", "https://v.example"]);
    }

    #[test]
    fn every_word_the_service_stops_on_has_a_sentence_of_its_own() {
        let generic = problem_words("no-such-word", 0).0;
        for name in [
            "not-kemlock", "server-too-old", "domain-differs", "session-ended", "dpop-refused", "dpop-nonce", "sso-only", "account-refused", "wrong-password-or-server",
            "keys-invalid", "keys-changed", "manifest-invalid", "manifest-rolled-back", "item-missing", "item-rolled-back", "item-resurrected", "items-unlisted",
            "files-bucket", "second-step-refused", "second-step-unavailable", "key-request-refused", "bad-answer", "siblings", "device-proof-refused", "signature-required",
        ] {
            assert_ne!(problem_words(name, 0).0, generic, "{name}");
        }
        // What the person can accept is only what the service stops to ask about
        assert!(problem_words("items-unlisted", 0).1 && problem_words("many-gone", 2).1 && !problem_words("session-ended", 0).1);
    }
}
