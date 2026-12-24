//! SSH access: every request to sign with one of the vault's SSH keys since the vault opened, newest first, as the service kept it
//! (`ssh-access`, in memory only, gone at closing). Each says which key, which program asked and what started it, what it was for,
//! and how it ended. A login from this computer has "Allow program" beside it, which trusts that program with that key
//! (`ssh-trust`, which the service always asks about); the key's own view lists and removes what it trusts.

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use amethystora_ui::adw::prelude::*;
use amethystora_ui::{glib, gtk, i18n, keep, t, ui};
use serde_json::{json, Value};

use super::{Page, Section, Vault};
use crate::icons::icon;
use crate::widgets::{self, btn};

pub struct Access {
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
        ("allowed", "never-asks") => (t!("Allowed, the key never asks"), "warn"),
        ("allowed", "trusted") => (t!("Allowed, a trusted program"), "accent"),
        ("refused", _) => (t!("Refused"), "bad"),
        _ => (t!("No answer"), ""),
    }
}

impl Access {
    pub fn new(vault: &Rc<Vault>) -> Rc<dyn Page> {
        let page = ui::vbox(18, &["page"]);
        let head = ui::vbox(4, &["page-head"]);
        head.append(&widgets::h1(&t!("SSH access")));
        head.append(&widgets::p(&t!("Each time a program asked to sign with one of your SSH keys since the vault opened. Closing the vault clears this list."), &["soft"]));
        page.append(&head);
        page.append(&widgets::callout(&t!(
            "A program's name is only what it calls itself, and any program of this account can call itself anything. Allow only programs you start yourself. A trusted program logs in to servers with that key without asking you while the vault is open and your screen is unlocked. Signing commits or messages, and connections forwarded from another computer, always ask."
        )));
        let list = ui::vbox(8, &[]);
        page.append(&list);
        let root = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).hexpand(true).vexpand(true).child(&page).build();
        let this = Rc::new(Access { vault: vault.clone(), root, list, drawn: keep::Drawn::default(), me: RefCell::new(Weak::new()) });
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
            card.append(&widgets::p(&t!("Nothing has asked to use an SSH key since the vault opened."), &["soft"]));
            self.list.append(&card);
        }
        for event in events {
            self.list.append(&self.row(&event));
        }
        kept.restore();
    }

    fn row(&self, event: &Value) -> gtk::Box {
        let row = ui::hbox(12, &["vault-row"]);
        let mark = icon("key", 18);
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
                    let sure = page
                        .vault
                        .confirm(
                            &t!("Trust {program} with “{key}”?", program = shown.clone(), key = key.clone()),
                            &t!("Programs calling themselves {program} will log in to servers with this key without asking you, while the vault is open. Any program of this account could call itself that. You can take it back in the key's own view.", program = shown),
                            &t!("Allow program"),
                            false,
                        )
                        .await;
                    if !sure {
                        return;
                    }
                    match page.vault.call(json!({"op": "ssh-trust", "id": id, "vault": vault_id, "program": suggested})).await {
                        Ok(_) => {
                            page.vault.say(&t!("Trusted."));
                            page.reload();
                        }
                        Err(trouble) => page.vault.say(&trouble.words()),
                    }
                });
            });
            allow.set_tooltip_text(Some(&t!("Let {program} log in with this key without asking", program = event["suggested"].as_array().into_iter().flatten().filter_map(Value::as_str).map(widgets::clean).collect::<Vec<_>>().join(" ← "))));
            allow.set_valign(gtk::Align::Center);
            row.append(&allow);
        }
        let vault = self.vault.clone();
        let id = event["id"].as_str().unwrap_or("").to_string();
        let open = btn(&t!("Key"), None, &["small", "quiet"], move || {
            vault.go(Section::Keys);
            vault.select_in(Section::Keys, &id);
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
        let (vault, weak) = (self.vault.clone(), self.me.borrow().clone());
        vault.clone().spawn(async move |_| {
            let Ok(answer) = vault.call(json!({"op": "ssh-access"})).await else { return };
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
