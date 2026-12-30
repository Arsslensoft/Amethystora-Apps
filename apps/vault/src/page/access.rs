//! SSH access: every request to sign with one of the vault's SSH keys since the vault opened, newest first, as the service kept it
//! (`ssh-access`, in memory only, gone at closing). Each says which key, which program asked and what started it, what it was for,
//! and how it ended. A login from this computer has "Allow program" beside it, which trusts that program with that key
//! (`ssh-trust`, which the service always asks about); the key's own view lists and removes what it trusts.
//!
//! File access is the same page for the protected files (`file-access`, `file-trust`): who asked for one, and a command let use it unasked.

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use amethystora_ui::adw::prelude::*;
use amethystora_ui::{adw, glib, gtk, i18n, keep, t, ui};
use serde_json::{json, Value};

use super::{Page, Section, Vault};
use crate::icons::icon;
use crate::widgets::{self, btn};

/// Whose requests: the SSH keys', or the protected files'
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Of {
    Keys,
    Files,
}

impl Of {
    fn op(self, what: &str) -> String {
        format!("{}-{what}", if self == Of::Keys { "ssh" } else { "file" })
    }
}

pub struct Access {
    of: Of,
    vault: Rc<Vault>,
    root: gtk::ScrolledWindow,
    list: gtk::Box,
    /// What the list was last drawn from: read again each time the window comes back, the same is left as it is
    drawn: keep::Drawn,
    me: RefCell<Weak<Access>>,
}

/// What a request was for, in words
fn purpose_words(event: &Value) -> String {
    if event["forwarded"] == json!(true) {
        return t!("A login from another computer, over a forwarded connection");
    }
    match event["purpose"].as_str().unwrap_or("") {
        "run" => t!("For a command run through the vault"),
        "save" => t!("Keeping what a command changed in it"),
        "read" => t!("Read outside a command, such as to give it back"),
        "login" => t!("A login to a server"),
        "message" => t!("Signing a message for {namespace}, such as a commit", namespace = widgets::clean(event["detail"].as_str().unwrap_or(""))),
        _ => t!("Signing something that is not a login"),
    }
}

/// How it ended, and its tone
fn outcome_words(event: &Value) -> (String, &'static str) {
    match (event["outcome"].as_str().unwrap_or(""), event["how"].as_str().unwrap_or("")) {
        ("allowed", "asked") => (t!("Allowed by you"), "ok"),
        ("allowed", "remembered") => (t!("Allowed, you said yes earlier"), "ok"),
        ("allowed", "never-asks") if ["run", "save", "read"].contains(&event["purpose"].as_str().unwrap_or("")) => (t!("Allowed, the file never asks"), "warn"),
        ("allowed", "never-asks") => (t!("Allowed, the key never asks"), "warn"),
        ("allowed", "trusted") => (t!("Allowed, a trusted program"), "accent"),
        ("refused", _) => (t!("Refused"), "bad"),
        _ => (t!("No answer"), ""),
    }
}

impl Access {
    pub fn new(vault: &Rc<Vault>, of: Of) -> Rc<dyn Page> {
        let (title, about, warning) = match of {
            Of::Keys => (
                t!("SSH access"),
                t!("Each time a program asked to sign with one of your SSH keys since the vault opened. Closing the vault clears this list."),
                t!(
                    "A program's name is only what it calls itself, and any program of this account can call itself anything. Allow only programs you start yourself. A trusted program logs in to servers with that key without asking you while the vault is open and your screen is unlocked. Signing commits or messages, and connections forwarded from another computer, always ask."
                ),
            ),
            Of::Files => (
                t!("File access"),
                t!("Each time something asked for one of your protected files since the vault opened. Closing the vault clears this list."),
                t!(
                    "A program's name is only what it calls itself, and any program of this account can call itself anything. Allow only commands you run yourself. A trusted command gets everything in that file, and changes it, without asking you while the vault is open and your screen is unlocked."
                ),
            ),
        };
        let page = ui::vbox(18, &["page"]);
        let head = ui::vbox(4, &["page-head"]);
        head.append(&widgets::h1(&title));
        head.append(&widgets::p(&about, &["soft"]));
        page.append(&head);
        page.append(&widgets::callout(&warning));
        let list = ui::vbox(8, &[]);
        page.append(&list);
        let root = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).hexpand(true).vexpand(true).child(&page).build();
        let this = Rc::new(Access { of, vault: vault.clone(), root, list, drawn: keep::Drawn::default(), me: RefCell::new(Weak::new()) });
        this.me.replace(Rc::downgrade(&this));
        this
    }

    fn render(&self, answer: &Value) {
        let events = answer["events"].as_array().cloned().unwrap_or_default();
        if !self.drawn.changed(&events) {
            return;
        }
        // Drawn again where it was scrolled to, with the focus where it was
        let kept = keep::keep(&self.root, &self.list);
        ui::clear(&self.list);
        if events.is_empty() {
            let card = widgets::card();
            let none = match self.of {
                Of::Keys => t!("Nothing has asked to use an SSH key since the vault opened."),
                Of::Files => t!("Nothing has asked for a protected file since the vault opened."),
            };
            card.append(&widgets::p(&none, &["soft"]));
            self.list.append(&card);
        }
        for event in events {
            self.list.append(&self.row(&event));
        }
        kept.restore();
    }

    fn row(&self, event: &Value) -> gtk::Box {
        let row = ui::hbox(12, &["vault-row"]);
        let of = self.of;
        let mark = icon(if of == Of::Keys { "key" } else { "lock" }, 18);
        mark.add_css_class("accent-text");
        mark.set_valign(gtk::Align::Start);
        row.append(&mark);
        let words = ui::vbox(2, &[]);
        words.set_hexpand(true);
        let program = widgets::clean(event["shown"].as_str().unwrap_or(""));
        let key = widgets::clean(event["key"].as_str().unwrap_or(""));
        words.append(&widgets::data(&t!("{program} asked for “{key}”", program = program.clone(), key = key.clone()), &["item-title"]));
        let at = event["at"].as_f64().unwrap_or(0.0);
        words.append(&ui::label(&t!("{purpose}, {when}", purpose = purpose_words(event), when = i18n::date(at, i18n::DateStyle::MediumShort)), &["soft", "small"]));
        if event["forwarded"] == json!(true)
            && let Some(host) = event["detail"].as_str()
        {
            words.append(&ui::label(&t!("Host key {fingerprint}", fingerprint = widgets::clean(host)), &["soft", "small", "mono"]));
        }
        let (outcome, tone) = outcome_words(event);
        let chips = ui::wrap(6, 6, &[]);
        chips.append(&widgets::chip(&outcome, tone));
        words.append(&chips);
        row.append(&words);

        if event["trusted"] == json!(true) {
            let trusted = widgets::chip(&t!("Trusted"), "accent");
            trusted.set_valign(gtk::Align::Center);
            row.append(&trusted);
        } else if event["trustable"] == json!(true) {
            let suggested = event["suggested"].clone();
            let shown = suggested.as_array().into_iter().flatten().filter_map(Value::as_str).map(widgets::clean).collect::<Vec<_>>().join(" ← ");
            let (id, vault_id) = (event["id"].clone(), event["vault"].clone());
            let page = self.me.borrow().clone();
            let allow = btn(&t!("Allow program"), Some("check"), &["small"], move || {
                let Some(page) = page.upgrade() else { return };
                let (suggested, shown, key, id, vault_id) = (suggested.clone(), shown.clone(), key.clone(), id.clone(), vault_id.clone());
                glib::spawn_future_local(async move {
                    let means = match of {
                        Of::Keys => t!("Programs calling themselves {program} will log in to servers with this key without asking you, while the vault is open. Any program of this account could call itself that. You can take it back in the key's own view.", program = shown.clone()),
                        Of::Files => t!("Commands calling themselves {program} will get everything in this file, and change it, without asking you, while the vault is open. Any program of this account could call itself that. You can take it back in the file's details.", program = shown.clone()),
                    };
                    let sure = page
                        .vault
                        .confirm(
                            &t!("Trust {program} with “{key}”?", program = shown, key = key.clone()),
                            &means,
                            &t!("Allow program"),
                            false,
                        )
                        .await;
                    if !sure {
                        return;
                    }
                    match page.vault.call(json!({"op": of.op("trust"), "id": id, "vault": vault_id, "program": suggested})).await {
                        Ok(_) => {
                            page.vault.say(&t!("Trusted."));
                            page.reload();
                        }
                        Err(trouble) => page.vault.say(&trouble.words()),
                    }
                });
            });
            let suggested = event["suggested"].as_array().into_iter().flatten().filter_map(Value::as_str).map(widgets::clean).collect::<Vec<_>>().join(" ← ");
            allow.set_tooltip_text(Some(&match of {
                Of::Keys => t!("Let {program} log in with this key without asking", program = suggested),
                Of::Files => t!("Let {program} use this file without asking", program = suggested),
            }));
            allow.set_valign(gtk::Align::Center);
            row.append(&allow);
        }
        let vault = self.vault.clone();
        let id = event["id"].as_str().unwrap_or("").to_string();
        let (words, section) = match of {
            Of::Keys => (t!("Key"), Section::Keys),
            Of::Files => (t!("File"), Section::Protected),
        };
        let open = btn(&words, None, &["small", "quiet"], move || {
            vault.go(section);
            vault.select_in(section, &id);
        });
        open.set_valign(gtk::Align::Center);
        row.append(&open);
        row
    }
}

impl Page for Access {
    fn widget(&self) -> gtk::Widget {
        self.root.clone().upcast()
    }

    fn reload(&self) {
        let (vault, weak, of) = (self.vault.clone(), self.me.borrow().clone(), self.of);
        vault.clone().spawn(async move |_| {
            let Ok(answer) = vault.call(json!({"op": of.op("access")})).await else { return };
            if let Some(page) = weak.upgrade() {
                page.render(&answer);
            }
        });
    }

    /// Coming back to the window is when a new request is likely to be there: read again then, never on a timer
    fn focus(&self, active: bool) {
        if active {
            self.reload();
        }
    }
}

/// The programs an SSH key lets log in, or a protected file lets use it, without asking (`ssh-access`'s and `file-access`'s `trust`), each
/// with a way to take it back, which asks nothing. Programs are trusted from the SSH access and File access pages, where what asked is listed.
pub fn trust_card(vault: &Rc<Vault>, of: Of, id: &str, in_vault: &str) -> gtk::Box {
    let card = widgets::card();
    card.append(&widgets::h2(&t!("Trusted programs")));
    card.append(&widgets::p(
        &match of {
            Of::Keys => t!("These log in to servers with this key without asking you, while the vault is open and your screen is unlocked. A name is only what a program calls itself. Signing commits or messages, and forwarded connections, always ask."),
            Of::Files => t!("These get this file without asking you, while the vault is open and your screen is unlocked. A name is only what a program calls itself. With “Ask every time” above, everything else asks you each time."),
        },
        &["soft", "small"],
    ));
    let rows = ui::vbox(6, &[]);
    card.append(&rows);
    let access_vault = vault.clone();
    let see = btn(&t!("See what asked"), Some("shield"), &["small"], move || access_vault.go(if of == Of::Keys { Section::Access } else { Section::FileAccess }));
    see.set_halign(gtk::Align::Start);
    // A file's details are a sheet over the window, which would stay in front of the list
    see.connect_clicked(|see| {
        if let Some(sheet) = see.ancestor(adw::Dialog::static_type()).and_downcast::<adw::Dialog>() {
            sheet.close();
        }
    });
    card.append(&see);
    fill_trust(vault, of, &rows, id.to_string(), in_vault.to_string());
    card
}

fn fill_trust(vault: &Rc<Vault>, of: Of, rows: &gtk::Box, id: String, in_vault: String) {
    let (vault, rows) = (vault.clone(), rows.clone());
    vault.clone().spawn(async move |_| {
        let Ok(answer) = vault.call(json!({"op": of.op("access")})).await else { return };
        ui::clear(&rows);
        let found = answer["trust"].as_array().into_iter().flatten().find(|trust| trust["id"] == json!(id) && trust["vault"] == json!(in_vault)).cloned();
        let programs = found.map(|trust| trust["programs"].as_array().cloned().unwrap_or_default()).unwrap_or_default();
        if programs.is_empty() {
            rows.append(&widgets::p(&t!("None. Every program is asked as the setting above says."), &["soft", "small"]));
            return;
        }
        for program in programs {
            let line = ui::hbox(8, &[]);
            let name = widgets::data(&widgets::clean(program["shown"].as_str().unwrap_or("")), &["mono"]);
            name.set_hexpand(true);
            line.append(&name);
            let (here, list, key, held, chain) = (vault.clone(), rows.clone(), id.clone(), in_vault.clone(), program["program"].clone());
            line.append(&btn(&t!("Remove"), Some("trash"), &["small"], move || {
                let (vault, rows, id, in_vault, chain) = (here.clone(), list.clone(), key.clone(), held.clone(), chain.clone());
                glib::spawn_future_local(async move {
                    match vault.call(json!({"op": of.op("untrust"), "id": id, "vault": in_vault, "program": chain})).await {
                        Ok(_) => fill_trust(&vault, of, &rows, id, in_vault),
                        Err(trouble) => vault.say(&trouble.words()),
                    }
                });
            }));
            rows.append(&line);
        }
    });
}
