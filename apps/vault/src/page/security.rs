//! Security: what is wrong with the vault's logins, worked out by the service on this computer (`report-run`, which asks the person
//! each time, since which passwords are weak, used twice or in a breach is something no program may learn for nothing) and shown here
//! with the numbers and the items. The window never holds a password: the service answers with the findings, which name logins.
//!
//! The reports are kemlock-core's contract, the same in every Kemlock client. This page lists its kinds: passwords found in a breach
//! (Pwned Passwords, by k-anonymity, only when turned on and confirmed on this computer), sites breached since the password was set,
//! passwords used twice, weak, old or used before by another login, sites with an http address, sites that offer a code or a passkey where
//! none is kept, logins with no password or website, and keys and certificates that expire, with a score for the lot. A finding can be
//! dismissed, and taken back; a password finding links to the site's change-password page, which is opened and never asked first. Below
//! are the settings (the Pwned Passwords switch and how old a password may be are synced with the account, this computer's yes is not),
//! and, when a Kemlock Server is connected, whether an email address is in a data breach, which the server asks Have I Been Pwned.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};

use amethystora_ui::adw::prelude::*;
use amethystora_ui::{gtk, process, t, ui};
use amethystora_vault_core::reports::links::links_of_address;
use serde_json::{json, Value};

use super::{Page, Vault};
use crate::widgets::{self, btn, say};

/// The kinds this page lists, in the order the contract sorts them (by severity, then as its table has them)
const KINDS: [&str; 12] = ["exposed", "compromisedSite", "reused", "weak", "unsecured", "noTwoStep", "old", "expired", "historyReused", "passkeyAvailable", "expiring", "missingFields"];

/// The findings that are about a password, which "Change on site" and "Open site" are for (plan 13)
const PASSWORD_KINDS: [&str; 5] = ["exposed", "compromisedSite", "reused", "weak", "old"];

/// What a password may be left unchanged for, in days, as the page offers it: 0 is off
const OLD_AFTER: [i64; 5] = [90, 180, 365, 730, 0];

/// Only an address that starts with https:// is ever opened from here
fn safe_link(url: &str) -> bool {
    url.starts_with("https://") && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn heading(kind: &str) -> String {
    match kind {
        "exposed" => t!("Passwords found in a data breach"),
        "compromisedSite" => t!("Sites breached since the password was set"),
        "reused" => t!("Passwords used more than once"),
        "weak" => t!("Weak passwords"),
        "unsecured" => t!("Sites with an http address"),
        "noTwoStep" => t!("Sites that offer two-step codes"),
        "old" => t!("Old passwords"),
        "expired" => t!("Expired keys and certificates"),
        "historyReused" => t!("Passwords another login used before"),
        "passkeyAvailable" => t!("Sites that offer passkeys"),
        "expiring" => t!("Keys and certificates that expire soon"),
        "missingFields" => t!("Logins with no password or website"),
        _ => kind.to_string(),
    }
}

fn explanation(kind: &str) -> String {
    match kind {
        "exposed" => t!("These passwords are in lists of passwords that leaked. Change them on the site, and use a new one each time."),
        "compromisedSite" => t!("The site was breached after you set the password, and what leaked included passwords. Change it."),
        "reused" => t!("One password opens several accounts, so one leak opens them all."),
        "weak" => t!("A guess, helped by the name and the site, could find these quickly."),
        "unsecured" => t!("The address starts with http://, which anyone on the way can read. Switch it to https:// if the site has it."),
        "noTwoStep" => t!("The site can ask for a code at sign-in, and no code is kept with this login."),
        "old" => t!("You set these passwords a long time ago. Change them on the site."),
        "expired" => t!("These ended. Replace them before something that relies on them fails."),
        "historyReused" => t!("The password of this login is one that another login used before. Change it, so that a leak of the old one does not open this account."),
        "passkeyAvailable" => t!("The site lets you sign in with a passkey, and the vault holds none for it."),
        "expiring" => t!("These end soon. Renew them before they stop working."),
        "missingFields" => t!("A login with no password or no website cannot be filled in or checked."),
        _ => String::new(),
    }
}

/// How serious a kind is, as the contract has it: the word, and the chip's tone
fn severity(kind: &str) -> (String, &'static str) {
    match kind {
        "exposed" | "compromisedSite" => (t!("Critical"), "bad"),
        "reused" | "weak" | "unsecured" => (t!("High"), "warn"),
        "noTwoStep" | "old" | "expired" => (t!("Medium"), "warn"),
        _ => (t!("Info"), "accent"),
    }
}

/// The tone of a score: 80 and over is good
fn score_tone(score: i64) -> &'static str {
    match score {
        80.. => "ok",
        50..=79 => "warn",
        _ => "bad",
    }
}

/// How long ago a password was set, or when an item ends, in words
fn days_words(kind: &str, detail: &Value, context: &str) -> String {
    match kind {
        "old" => t!("{count, plural, one {Set # day ago} other {Set # days ago}}", count = detail["days"].as_u64().unwrap_or(0)),
        "expired" => t!("Ended {date}", date = context),
        "expiring" => match detail["days"].as_u64().unwrap_or(0) {
            0 => t!("Ends today, {date}", date = context),
            days => format!("{}, {context}", t!("{count, plural, one {Ends in # day} other {Ends in # days}}", count = days)),
        },
        _ => String::new(),
    }
}

/// What the service says of the Pwned Passwords check this time, in words
fn pwned_words(state: &str, net: Option<&str>) -> Option<String> {
    match state {
        "checked" => Some(t!("Passwords were checked against Pwned Passwords. Only the first five characters of each one's hash left this computer.")),
        "partial" => Some(if net.is_some() { t!("Some passwords could not be checked against Pwned Passwords: the connection stopped. The ones found are listed.") } else { t!("Some passwords could not be checked against Pwned Passwords.") }),
        "metered" => Some(t!("Pwned Passwords was not asked: this connection counts what it carries.")),
        "not-confirmed" => Some(t!("The Pwned Passwords check is on for your account, and this computer has not said yes to it yet. Turn it on below.")),
        _ => None,
    }
}

/// A finding's id as `kind:id,id@context`: its kind, its logins and its context
fn parse_id(id: &str) -> Option<(String, Vec<String>, String)> {
    let (kind, rest) = id.split_once(':')?;
    let (ids, context) = rest.split_once('@').unwrap_or((rest, ""));
    Some((kind.to_string(), ids.split(',').map(str::to_string).collect(), context.to_string()))
}

pub struct SecurityPage {
    vault: Rc<Vault>,
    root: gtk::ScrolledWindow,
    note: gtk::Label,
    results: gtk::Box,
    settings: gtk::Box,
    email: gtk::Box,
    /// The last report the service made, and what the logins are called: kept so that a dismissal redraws without asking again
    report: RefCell<Option<Value>>,
    names: RefCell<HashMap<String, (String, String)>>,
    /// A finding was dismissed here since the report was made: its score is not the one of what is shown
    stale: Cell<bool>,
    running: Cell<bool>,
    me: RefCell<Weak<SecurityPage>>,
}

impl SecurityPage {
    pub fn new(vault: &Rc<Vault>) -> Rc<dyn Page> {
        let page = ui::vbox(18, &["page"]);
        let head = ui::hbox(12, &["page-head"]);
        let title = widgets::h1(&t!("Security"));
        title.set_hexpand(true);
        head.append(&title);
        page.append(&head);
        page.append(&widgets::p(&t!("Works out what is wrong with your passwords on this computer. Nothing is sent anywhere unless you turn it on below, and a password never leaves the vault."), &["soft", "small"]));
        let note = widgets::p("", &["soft", "small"]);
        let results = ui::vbox(14, &[]);
        let settings = widgets::card();
        let email = widgets::card();
        let root = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).hexpand(true).vexpand(true).child(&page).build();
        let this = Rc::new(SecurityPage { vault: vault.clone(), root, note, results, settings, email, report: RefCell::new(None), names: RefCell::new(HashMap::new()), stale: Cell::new(false), running: Cell::new(false), me: RefCell::new(Weak::new()) });
        this.me.replace(Rc::downgrade(&this));
        let weak = Rc::downgrade(&this);
        let run = btn(&t!("Check passwords"), Some("check"), &["primary"], move || {
            if let Some(page) = weak.upgrade() {
                page.run();
            }
        });
        run.set_halign(gtk::Align::Start);
        page.append(&run);
        page.append(&this.note);
        page.append(&this.results);
        page.append(&this.settings);
        page.append(&this.email);
        let attribution = ui::vbox(2, &[]);
        for (words, url) in amethystora_vault_core::reports::data::ATTRIBUTION {
            let row = ui::hbox(8, &[]);
            row.append(&widgets::p(&attribution_words(words), &["soft", "small"]));
            if safe_link(url) {
                row.append(&widgets::link(url, move || process::open_uri(None, url)));
            }
            attribution.append(&row);
        }
        page.append(&attribution);
        this.show_nothing_yet();
        this
    }

    fn show_nothing_yet(&self) {
        ui::clear(&self.results);
        self.results.append(&widgets::p(&t!("Press Check passwords. The vault asks you first, since the answer says which of your passwords are weak, used twice or leaked."), &["soft"]));
    }

    /// Asks the service for the report, which asks the person
    fn run(&self) {
        if self.running.replace(true) {
            return;
        }
        self.note.set_label(&t!("Checking…"));
        let (vault, weak) = (self.vault.clone(), self.me.borrow().clone());
        vault.clone().spawn(async move |_| {
            let names = names_of(&vault).await;
            let answer = vault.call(json!({"op": "report-run"})).await;
            let Some(page) = weak.upgrade() else { return };
            page.running.set(false);
            match answer {
                Ok(answer) => {
                    *page.names.borrow_mut() = names;
                    page.stale.set(false);
                    let note = pwned_words(answer["pwned"].as_str().unwrap_or("off"), answer["net"].as_str()).unwrap_or_default();
                    page.note.set_label(&note);
                    *page.report.borrow_mut() = Some(answer["report"].clone());
                    page.draw();
                }
                Err(trouble) => {
                    page.note.set_label("");
                    vault.say(&trouble.words());
                }
            }
        });
    }

    /// The logins' names, from the list, which holds no secret
    fn name_of(&self, id: &str) -> (String, String) {
        self.names.borrow().get(id).cloned().unwrap_or_else(|| (t!("A login that is no longer here"), String::new()))
    }

    fn draw(&self) {
        ui::clear(&self.results);
        let report = self.report.borrow().clone();
        let Some(report) = report else { return self.show_nothing_yet() };
        let findings = report["findings"].as_array().cloned().unwrap_or_default();
        let dismissed: Vec<String> = report["dismissed"].as_array().into_iter().flatten().filter_map(|id| id.as_str().map(str::to_string)).collect();
        self.results.append(&self.score_card(&report));
        if findings.is_empty() {
            self.results.append(&widgets::p(&t!("Nothing was found. Check again after you add or change logins."), &["soft"]));
        }
        for kind in KINDS {
            let of_kind: Vec<&Value> = findings.iter().filter(|finding| finding["kind"] == json!(kind)).collect();
            if of_kind.is_empty() {
                continue;
            }
            let card = widgets::card();
            let head = ui::hbox(8, &[]);
            let title = widgets::h2(&heading(kind));
            title.set_hexpand(true);
            head.append(&title);
            let (word, tone) = severity(kind);
            head.append(&widgets::chip(&word, tone));
            head.append(&widgets::chip(&of_kind.len().to_string(), tone));
            card.append(&head);
            card.append(&widgets::p(&explanation(kind), &["soft", "small"]));
            for finding in of_kind {
                card.append(&self.finding_row(finding));
            }
            self.results.append(&card);
        }
        if !dismissed.is_empty() {
            let card = widgets::card();
            card.append(&widgets::h2(&t!("{count, plural, one {# finding dismissed} other {# findings dismissed}}", count = dismissed.len())));
            for id in dismissed {
                let Some((kind, ids, context)) = parse_id(&id) else { continue };
                let row = ui::hbox(8, &[]);
                let names: Vec<String> = ids.iter().map(|id| self.name_of(id).0).collect();
                let words = widgets::data(&format!("{}: {}", heading(&kind), names.join(", ")), &[]);
                words.set_hexpand(true);
                row.append(&words);
                let (weak, kind_there) = (self.me.borrow().clone(), kind.clone());
                row.append(&widgets::btn(&t!("Take back"), None, &["small"], move || {
                    if let Some(page) = weak.upgrade() {
                        page.change("report-restore", &kind_there, &ids, &context);
                    }
                }));
                card.append(&row);
            }
            self.results.append(&card);
        }
    }

    /// The score, from 0 to 100, or that there is none yet (a vault with no logins)
    fn score_card(&self, report: &Value) -> gtk::Box {
        let card = widgets::card();
        let head = ui::hbox(8, &[]);
        let title = widgets::h2(&t!("Security score"));
        title.set_hexpand(true);
        head.append(&title);
        let score = report["score"].as_i64();
        match score {
            Some(score) => head.append(&widgets::chip(&t!("{score} of 100", score = score), score_tone(score))),
            None => head.append(&widgets::chip(&t!("No score yet"), "")),
        }
        card.append(&head);
        let words = if score.is_some() {
            t!("How serious the findings are and how many logins and items the vault has make the score. Dismissed findings do not count.")
        } else {
            t!("A score needs at least one login.")
        };
        card.append(&widgets::p(&words, &["soft", "small"]));
        if self.stale.get() {
            card.append(&widgets::p(&t!("Check again to update the score."), &["soft", "small"]));
        }
        card
    }

    fn finding_row(&self, finding: &Value) -> gtk::Box {
        let kind = finding["kind"].as_str().unwrap_or("").to_string();
        let ids: Vec<String> = finding["itemIds"].as_array().into_iter().flatten().filter_map(|id| id.as_str().map(str::to_string)).collect();
        let context = finding["context"].as_str().unwrap_or("").to_string();
        let row = ui::hbox(10, &["finding"]);
        let mut links: Option<gtk::Box> = None;
        let words = ui::vbox(2, &[]);
        words.set_hexpand(true);
        let titles: Vec<String> = ids.iter().map(|id| self.name_of(id).0).collect();
        words.append(&widgets::data(&titles.join(", "), &[]));
        let detail = &finding["detail"];
        let sub = match kind.as_str() {
            "exposed" => t!("{count, plural, one {Seen once in leaks} other {Seen # times in leaks}}", count = detail["count"].as_u64().unwrap_or(0)),
            "compromisedSite" => t!("Breached {date}: {names}", date = detail["breachDate"].as_str().unwrap_or(""), names = detail["breaches"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")),
            "reused" => t!("{count, plural, one {Used on # login} other {Used on # logins}}", count = detail["size"].as_u64().unwrap_or(0)),
            "weak" => t!("Strength {score} of 4", score = detail["score"].as_u64().unwrap_or(0)),
            "unsecured" => detail["uris"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(", "),
            "noTwoStep" | "passkeyAvailable" => detail["domain"].as_str().unwrap_or("").to_string(),
            "old" | "expired" | "expiring" => days_words(&kind, detail, &context),
            "historyReused" => {
                let others: Vec<String> = detail["with"].as_array().into_iter().flatten().filter_map(Value::as_str).map(|id| self.name_of(id).0).collect();
                t!("Another login used it before: {names}", names = others.join(", "))
            }
            "missingFields" => match (detail["password"] == json!(true), detail["website"] == json!(true)) {
                (true, true) => t!("No password and no website"),
                (true, false) => t!("No password"),
                _ => t!("No website"),
            },
            _ => String::new(),
        };
        if !sub.is_empty() {
            words.append(&widgets::data(&sub, &["soft", "small"]));
        }
        // A password finding goes to the site's own change-password page, which is opened and never asked for first. A group of logins gets a
        // line each, since each has its own site; one whose host is not a public name has none.
        if PASSWORD_KINDS.contains(&kind.as_str()) {
            let own = ids.len() == 1;
            for id in &ids {
                let Some((change, site)) = links_of_address(&self.name_of(id).1).filter(|(change, site)| safe_link(change) && safe_link(site)) else { continue };
                let line = ui::hbox(8, &[]);
                if !own {
                    let name = widgets::data(&self.name_of(id).0, &["small"]);
                    name.set_hexpand(true);
                    line.append(&name);
                }
                line.append(&widgets::link(&t!("Change on site"), move || process::open_uri(None, &change)));
                line.append(&widgets::link(&t!("Open site"), move || process::open_uri(None, &site)));
                if own {
                    links = Some(line);
                } else {
                    words.append(&line);
                }
            }
        }
        row.append(&words);
        if let Some(links) = links {
            row.append(&links);
        }
        if kind == "noTwoStep"
            && let Some(url) = detail["documentation"].as_str().filter(|url| safe_link(url))
        {
            let url = url.to_string();
            row.append(&widgets::link(&t!("How to turn it on"), move || process::open_uri(None, &url)));
        }
        if kind == "unsecured" && ids.len() == 1 {
            let (weak, id) = (self.me.borrow().clone(), ids[0].clone());
            row.append(&widgets::btn(&t!("Switch to https"), None, &["small"], move || {
                if let Some(page) = weak.upgrade() {
                    page.to_https(&id);
                }
            }));
        }
        let weak = self.me.borrow().clone();
        row.append(&widgets::btn(&t!("Dismiss"), None, &["small"], move || {
            if let Some(page) = weak.upgrade() {
                page.change("report-dismiss", &kind, &ids, &context);
            }
        }));
        row
    }

    /// A dismissal, or taking one back: the service asks the person. A dismissal is moved in the report kept here; taking one back needs
    /// a new check, since the finding it was is not known any more.
    fn change(&self, op: &'static str, kind: &str, ids: &[String], context: &str) {
        let (vault, weak) = (self.vault.clone(), self.me.borrow().clone());
        let request = json!({"op": op, "kind": kind, "ids": ids, "context": context});
        let finding_id = format!("{kind}:{}{}", ids.join(","), if context.is_empty() { String::new() } else { format!("@{context}") });
        vault.clone().spawn(async move |_| {
            let answer = vault.call(request).await;
            let Some(page) = weak.upgrade() else { return };
            match answer {
                Ok(_) => {
                    if op == "report-dismiss" {
                        page.stale.set(true);
                        if let Some(report) = page.report.borrow_mut().as_mut() {
                            if let Some(list) = report["findings"].as_array_mut() {
                                list.retain(|finding| finding["id"] != json!(finding_id));
                            }
                            if let Some(list) = report["dismissed"].as_array_mut() {
                                list.push(json!(finding_id));
                            }
                        }
                    } else {
                        *page.report.borrow_mut() = None;
                        page.note.set_label(&t!("Taken back. Check again to see it."));
                    }
                    page.draw();
                }
                Err(trouble) => vault.say(&trouble.words()),
            }
        });
    }

    fn to_https(&self, id: &str) {
        let (vault, weak, id) = (self.vault.clone(), self.me.borrow().clone(), id.to_string());
        vault.clone().spawn(async move |_| {
            match vault.call(json!({"op": "report-https", "id": id})).await {
                Ok(_) => {
                    vault.say(&t!("The address now starts with https://. Check again to see the result."));
                    if let Some(page) = weak.upgrade() {
                        *page.report.borrow_mut() = None;
                        page.draw();
                    }
                }
                Err(trouble) => vault.say(&trouble.words()),
            }
        });
    }

    // --- The settings -----------------------------------------------------------------------------------------------------

    fn draw_settings(&self, answer: &Value) {
        let card = &self.settings;
        ui::clear(card);
        card.append(&widgets::h2(&t!("Pwned Passwords")));
        card.append(&widgets::p(&t!("Asks Pwned Passwords, run by Have I Been Pwned, whether a password is in a leak. Only the first five characters of the password's hash are sent, with padding, so the service learns nothing about the password. The switch is kept with your account, so it is the same on your other devices; each computer still asks you once."), &["soft", "small"]));
        let on = answer["settings"]["leakCheck"] == json!(true);
        let confirmation = answer["confirmation"].as_str().unwrap_or("not-asked").to_string();
        let (vault, weak) = (self.vault.clone(), self.me.borrow().clone());
        let check = widgets::check(&t!("Check passwords against Pwned Passwords"), on, {
            let (vault, weak) = (vault.clone(), weak.clone());
            move |now_on| {
                let (vault, weak) = (vault.clone(), weak.clone());
                vault.clone().spawn(async move |_| {
                    let set = if now_on {
                        let body = t!("Each check sends the first five characters of every password's hash to api.pwnedpasswords.com, through the vault's network service. Nobody can tell which password they came from.");
                        if !vault.confirm(&t!("Check passwords against Pwned Passwords?"), &body, &t!("Turn it on"), false).await {
                            if let Some(page) = weak.upgrade() {
                                page.reload();
                            }
                            return;
                        }
                        json!({"leakCheck": true, "confirm": "confirmed"})
                    } else {
                        json!({"leakCheck": false})
                    };
                    if let Err(trouble) = vault.call(json!({"op": "report-settings", "set": set})).await {
                        vault.say(&trouble.words());
                    }
                    if let Some(page) = weak.upgrade() {
                        page.reload();
                    }
                });
            }
        });
        card.append(&check);
        if on && confirmation != "confirmed" {
            card.append(&widgets::p(&if confirmation == "declined" { t!("You said no to this on this computer.") } else { t!("This computer has not said yes to it yet.") }, &["soft", "small"]));
            let allow = btn(&t!("Allow on this computer"), Some("check"), &["small"], move || {
                let (vault, weak) = (vault.clone(), weak.clone());
                vault.clone().spawn(async move |_| {
                    let body = t!("Each check sends the first five characters of every password's hash to api.pwnedpasswords.com, through the vault's network service. Nobody can tell which password they came from.");
                    let yes = vault.confirm(&t!("Check passwords against Pwned Passwords?"), &body, &t!("Allow"), false).await;
                    let confirm = if yes { "confirmed" } else { "declined" };
                    if let Err(trouble) = vault.call(json!({"op": "report-settings", "set": {"confirm": confirm}})).await {
                        vault.say(&trouble.words());
                    }
                    if let Some(page) = weak.upgrade() {
                        page.reload();
                    }
                });
            });
            allow.set_halign(gtk::Align::Start);
            card.append(&allow);
        }
        self.draw_old_after(card, answer["settings"]["oldPasswordDays"].as_i64().unwrap_or(365));
    }

    /// How long a password may stay as it is before it is listed as old: the choice is synced with the account, and 0 is off
    fn draw_old_after(&self, card: &gtk::Box, days: i64) {
        card.append(&widgets::h2(&t!("Old passwords")));
        card.append(&widgets::p(&t!("A password you set longer ago than this is listed as old. The choice is kept with your account, so it is the same on your other devices."), &["soft", "small"]));
        // What another device chose, if it is none of the offered, is offered as well, before Off
        let mut options = OLD_AFTER.to_vec();
        if !options.contains(&days) {
            options.insert(options.len() - 1, days);
        }
        let labels: Vec<String> = options.iter().map(|days| old_after_words(*days)).collect();
        let choice = gtk::DropDown::from_strings(&labels.iter().map(String::as_str).collect::<Vec<_>>());
        choice.set_selected(options.iter().position(|offered| *offered == days).unwrap_or(2) as u32);
        let (vault, weak) = (self.vault.clone(), self.me.borrow().clone());
        choice.connect_selected_notify(move |choice| {
            let Some(days) = options.get(choice.selected() as usize).copied() else { return };
            let (vault, weak) = (vault.clone(), weak.clone());
            vault.clone().spawn(async move |_| {
                if let Err(trouble) = vault.call(json!({"op": "report-settings", "set": {"oldPasswordDays": days}})).await {
                    vault.say(&trouble.words());
                }
                if let Some(page) = weak.upgrade() {
                    page.reload();
                }
            });
        });
        card.append(&widgets::field(&t!("Call a password old after"), &choice, &[]));
    }

    // --- Data breach by email, through the Kemlock Server --------------------------------------------------------------------

    fn draw_email(&self, account: &str, config: Option<&Value>) {
        let card = &self.email;
        ui::clear(card);
        card.append(&widgets::h2(&t!("Data breach by email")));
        let Some(config) = config else {
            card.append(&widgets::p(&t!("The Kemlock Server did not answer, so this cannot be checked now."), &["soft", "small"]));
            return;
        };
        let breached = &config["breachedAccount"];
        if breached["enabled"] != json!(true) {
            card.append(&widgets::p(&t!("The server this vault syncs with has not turned this on. Its administrator decides, and needs a Have I Been Pwned key."), &["soft", "small"]));
            return;
        }
        card.append(&widgets::p(&t!("Asks, through your Kemlock Server, whether an email address is in a data breach. The server asks Have I Been Pwned and does not keep the address."), &["soft", "small"]));
        let address = widgets::entry(account, "name@example.org");
        address.set_direction(gtk::TextDirection::Ltr);
        address.set_editable(breached["vaultEmails"] == json!(true));
        card.append(&widgets::field(&t!("Email address"), &address, &[]));
        let problem = widgets::problem();
        let found = ui::vbox(6, &[]);
        let need_proof = breached["proofRequired"] == json!(true) && breached["proven"] != json!(true);
        if need_proof {
            card.append(&widgets::p(&t!("The server wants proof that the address is yours first. It sends a code to it."), &["soft", "small"]));
            let code = widgets::entry("", &t!("Code"));
            code.set_direction(gtk::TextDirection::Ltr);
            card.append(&widgets::field(&t!("Code from the email"), &code, &[]));
            let row = ui::hbox(8, &[]);
            let (vault, weak, shown) = (self.vault.clone(), self.me.borrow().clone(), problem.clone());
            row.append(&btn(&t!("Send a code"), None, &["small"], move || {
                let (vault, shown) = (vault.clone(), shown.clone());
                vault.clone().spawn(async move |_| match vault.call(json!({"op": "report-email", "action": "proof-start"})).await {
                    Ok(answer) => say(&shown, &proof_words(&answer, false)),
                    Err(trouble) => say(&shown, &trouble.words()),
                });
            }));
            let (vault, shown) = (self.vault.clone(), problem.clone());
            row.append(&btn(&t!("Verify"), Some("check"), &["small", "primary"], move || {
                let (vault, weak, shown, typed) = (vault.clone(), weak.clone(), shown.clone(), code.text().trim().to_string());
                vault.clone().spawn(async move |_| match vault.call(json!({"op": "report-email", "action": "proof-finish", "code": typed})).await {
                    Ok(answer) if answer["status"].as_u64().is_some_and(|status| (200..300).contains(&status)) => {
                        if let Some(page) = weak.upgrade() {
                            page.reload();
                        }
                    }
                    Ok(answer) => say(&shown, &proof_words(&answer, true)),
                    Err(trouble) => say(&shown, &trouble.words()),
                });
            }));
            card.append(&row);
        } else {
            let (vault, shown, list) = (self.vault.clone(), problem.clone(), found.clone());
            let button = btn(&t!("Check this address"), Some("check"), &["primary", "small"], move || {
                let email = address.text().trim().to_string();
                if !email.contains('@') {
                    say(&shown, &t!("That is not an email address."));
                    return;
                }
                say(&shown, "");
                let (vault, shown, list) = (vault.clone(), shown.clone(), list.clone());
                vault.clone().spawn(async move |_| match vault.call(json!({"op": "report-email", "action": "lookup", "email": email})).await {
                    Ok(answer) => show_breaches(&answer, &shown, &list),
                    Err(trouble) => say(&shown, &trouble.words()),
                });
            });
            button.set_halign(gtk::Align::Start);
            card.append(&button);
        }
        card.append(&problem);
        card.append(&found);
    }
}

fn attribution_words(words: &str) -> String {
    match words {
        "Breach data: Have I Been Pwned (CC BY 4.0)" => t!("Breach data: Have I Been Pwned (CC BY 4.0)"),
        _ => t!("Data sourced from 2FA Directory by 2factorauth"),
    }
}

/// What the server said to a code, in words
fn proof_words(answer: &Value, finishing: bool) -> String {
    let status = answer["status"].as_u64().unwrap_or(0);
    match (status, answer["slug"].as_str()) {
        (200..=299, _) => t!("A code was sent to your account's address."),
        (_, Some("no-mail")) => t!("This server cannot send email, so it cannot prove an address."),
        (429, _) => t!("Too many tries. Wait a while."),
        _ if finishing => t!("That code was not accepted."),
        _ => server_words(answer),
    }
}

/// What the server's refusal of the lookup means
fn server_words(answer: &Value) -> String {
    if answer["net"].is_string() {
        return t!("The Kemlock Server did not answer.");
    }
    match (answer["status"].as_u64().unwrap_or(0), answer["slug"].as_str()) {
        (_, Some("breach-lookup-off")) => t!("The server's administrator has not turned this on."),
        (_, Some("email-not-allowed")) => t!("This server only looks up the address of your account."),
        (_, Some("email-proof-required")) => t!("Prove that this address is yours first."),
        (_, Some("breach-lookup-unavailable")) | (502, _) => t!("Have I Been Pwned could not be reached from the server. Try again later."),
        (429, _) => match answer["retry_after"].as_str().and_then(|seconds| seconds.parse::<u64>().ok()) {
            Some(seconds) => t!("Too many lookups. Try again in {seconds, plural, one {# second} other {# seconds}}.", seconds = seconds),
            None => t!("Too many lookups. Try again later."),
        },
        (400, _) => t!("The server cannot look that address up."),
        _ => t!("The server did not give an answer the vault can use."),
    }
}

fn show_breaches(answer: &Value, problem: &gtk::Label, list: &gtk::Box) {
    ui::clear(list);
    let status = answer["status"].as_u64().unwrap_or(0);
    if status != 200 {
        say(problem, &server_words(answer));
        return;
    }
    let breaches = answer["body"]["breaches"].as_array().cloned().unwrap_or_default();
    if breaches.is_empty() {
        list.append(&widgets::p(&t!("This address is in no breach Have I Been Pwned knows."), &[]));
        return;
    }
    list.append(&widgets::p(&t!("{count, plural, one {This address is in # breach.} other {This address is in # breaches.}}", count = breaches.len()), &[]));
    for breach in breaches {
        let title = breach["title"].as_str().or_else(|| breach["name"].as_str()).unwrap_or("");
        let classes: Vec<&str> = breach["dataClasses"].as_array().into_iter().flatten().filter_map(Value::as_str).take(6).collect();
        let line = format!("{} ({}), {}", title, breach["breachDate"].as_str().unwrap_or(""), classes.join(", "));
        list.append(&widgets::data(&line, &["small"]));
    }
}

/// What a password may stay as it is for, in words
fn old_after_words(days: i64) -> String {
    match days {
        90 => t!("3 months"),
        180 => t!("6 months"),
        365 => t!("1 year"),
        730 => t!("2 years"),
        0 => t!("Off"),
        other => t!("{count, plural, one {# day} other {# days}}", count = other),
    }
}

/// The names of the vault's logins, keys and certificates, and the logins' addresses, by id, from the lists (which have no secret)
async fn names_of(vault: &Rc<Vault>) -> HashMap<String, (String, String)> {
    let mut names = HashMap::new();
    for kind in ["password", "key", "certificate"] {
        if let Ok(answer) = vault.call(json!({"op": "list", "kind": kind})).await {
            for item in answer["items"].as_array().into_iter().flatten() {
                if let Some(id) = item["id"].as_str() {
                    names.insert(id.to_string(), (item["name"].as_str().unwrap_or("").to_string(), item["meta"]["address"].as_str().unwrap_or("").to_string()));
                }
            }
        }
    }
    names
}

impl Page for SecurityPage {
    fn widget(&self) -> gtk::Widget {
        self.root.clone().upcast()
    }

    fn reload(&self) {
        let (vault, weak) = (self.vault.clone(), self.me.borrow().clone());
        vault.clone().spawn(async move |_| {
            let settings = vault.call(json!({"op": "report-settings"})).await;
            let Some(page) = weak.upgrade() else { return };
            let Ok(settings) = settings else { return };
            page.draw_settings(&settings);
            if settings["connected"] != json!(true) {
                ui::clear(&page.email);
                return;
            }
            let account = settings["email"].as_str().unwrap_or("").to_string();
            let config = vault.call(json!({"op": "report-email", "action": "config"})).await;
            let Some(page) = weak.upgrade() else { return };
            let config = config.ok().filter(|answer| answer["status"].as_u64() == Some(200)).map(|answer| answer["body"].clone());
            page.draw_email(&account, config.as_ref());
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use amethystora_vault_core::reports::Kind;

    #[test]
    fn the_page_lists_every_kind_the_engine_has_in_the_order_it_sorts_them() {
        assert_eq!(KINDS.to_vec(), Kind::ALL.iter().map(|kind| kind.name()).collect::<Vec<_>>());
        let severities: Vec<_> = Kind::ALL.iter().map(|kind| kind.severity()).collect();
        assert!(severities.windows(2).all(|pair| pair[0] <= pair[1]));
        assert!(PASSWORD_KINDS.iter().all(|kind| KINDS.contains(kind)));
    }

    #[test]
    fn a_findings_id_gives_its_items_and_its_context() {
        assert_eq!(parse_id("expired:k1@2026-12-31"), Some(("expired".to_string(), vec!["k1".to_string()], "2026-12-31".to_string())));
        assert_eq!(parse_id("reused:l1,l2"), Some(("reused".to_string(), vec!["l1".to_string(), "l2".to_string()], String::new())));
        assert_eq!(parse_id("nothing"), None);
    }

    #[test]
    fn a_score_is_good_from_80_and_bad_below_50() {
        assert_eq!([100, 80, 79, 50, 49, 0, -3].map(score_tone), ["ok", "ok", "warn", "warn", "bad", "bad", "bad"]);
        // The choices of how old a password may get: a few months to two years, and off
        assert!(OLD_AFTER.iter().all(|days| *days >= 0) && OLD_AFTER.contains(&365) && OLD_AFTER.last() == Some(&0));
    }
}
