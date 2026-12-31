//! Logins a safe room read out of another password manager's export, waiting for the person's yes (`plugs/offer.rs` in the service).
//! What is shown first is the names and the sites, since a file can be made to look like the person's own; a password of them is never
//! sent here.

use std::cell::Cell;
use std::rc::Rc;

use amethystora_ui::adw::prelude::*;
use amethystora_ui::{glib, gtk, t};
use serde_json::json;

use super::Vault;
use crate::rpc::Trouble;
use crate::widgets::{self, btn, say};

/// Shown while the vault is open and nothing else is in the way: the offer is gone in ten minutes, so it does not wait to be found
pub fn look(vault: &Rc<Vault>) {
    if widgets::any_sheet() || vault.status.borrow()["offered"].as_u64().unwrap_or(0) == 0 {
        return;
    }
    vault.spawn(async |vault| {
        let Ok(answer) = vault.call(json!({"op": "offer-show", "names": true})).await else { return };
        let count = answer["count"].as_u64().unwrap_or(0);
        if count > 0 && !widgets::any_sheet() && vault.is_open() {
            let names: Vec<[String; 3]> = answer["logins"].as_array().into_iter().flatten().map(|login| [0, 1, 2].map(|at| widgets::clean(login[at].as_str().unwrap_or("")))).collect();
            show(&vault, count, &names);
        }
    });
}

/// One login in a line. The site comes first: it is what a sign-in goes to, whatever the title says, and a long line is cut at its end.
fn row([title, user, address]: &[String; 3]) -> String {
    let site = site(address);
    let named = [title.as_str(), user.as_str()].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(": ");
    match (site.is_empty(), named.is_empty()) {
        (true, _) => named,
        (false, true) => site,
        (false, false) => format!("{site} · {named}"),
    }
}

/// The site of an address as a browser would take it: nothing before an `@`, which is a name and not a site. What has no site in it is
/// shown as it is.
fn site(address: &str) -> String {
    let rest = address.trim().split_once("://").map_or(address.trim(), |(_, rest)| rest);
    // A browser takes a backslash for a slash
    let host = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("");
    if host.is_empty() { address.trim().to_string() } else { host.to_string() }
}

fn show(vault: &Rc<Vault>, count: u64, names: &[[String; 3]]) {
    let sheet = widgets::sheet(&t!("From your safe room"), 540);
    sheet.body.append(&widgets::p(&t!("{count, plural, one {# login was read} other {# logins were read}} from the export you made there. Is this what you brought?", count = count), &[]));
    let list = gtk::StringList::new(&[]);
    for login in names {
        list.append(&row(login));
    }
    let shown = names.len() as u64;
    if count > shown {
        list.append(&t!("and {count, plural, one {# more} other {# more}}", count = count - shown));
    }
    let factory = gtk::SignalListItemFactory::new();
    factory.connect_setup(|_, item| {
        if let Some(item) = item.downcast_ref::<gtk::ListItem>() {
            item.set_child(Some(&widgets::data("", &["preview-row"])));
        }
    });
    factory.connect_bind(|_, item| {
        let Some(item) = item.downcast_ref::<gtk::ListItem>() else { return };
        let words = item.item().and_downcast::<gtk::StringObject>().map(|object| object.string().to_string()).unwrap_or_default();
        if let Some(label) = item.child().and_downcast::<gtk::Label>() {
            label.set_label(&words);
        }
    });
    // Tab goes on to the buttons, not through two hundred names
    let view = gtk::ListView::builder().model(&gtk::NoSelection::new(Some(list))).factory(&factory).tab_behavior(gtk::ListTabBehavior::Item).css_classes(["preview"]).build();
    sheet.body.append(&gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).height_request(240).child(&view).build());
    let target = vault.target();
    if let Some(field) = target.field() {
        sheet.body.append(&field);
    }
    sheet.body.append(&widgets::p(&t!("Logins you have here already are not added twice. Unless you add them, they are wiped within ten minutes."), &["soft", "small"]));
    let error = widgets::problem();
    sheet.body.append(&error);
    let progress = widgets::p("", &["soft", "small"]);
    progress.set_visible(false);
    sheet.body.append(&progress);

    let (dropping, dialog) = (vault.clone(), sheet.dialog.clone());
    let refuse = btn(&t!("Wipe them"), None, &[], move || {
        let dialog = dialog.clone();
        dropping.spawn(async move |vault| {
            if vault.confirm(&t!("Wipe these logins?"), &t!("The room they came from is gone, so you would have to export them again."), &t!("Wipe them"), true).await {
                let _ = vault.call(json!({"op": "offer-drop"})).await;
                dialog.close();
            }
        });
    });
    let (adding, dialog, failing) = (vault.clone(), sheet.dialog.clone(), error.clone());
    let busy = Rc::new(Cell::new(false));
    let add = btn(&t!("Add them"), None, &["primary"], move || {
        if busy.replace(true) {
            return;
        }
        let (vault, dialog, failing, target) = (adding.clone(), dialog.clone(), failing.clone(), target.clone());
        let (busy, progress) = (busy.clone(), progress.clone());
        glib::spawn_future_local(async move {
            let (mut added, mut same);
            // Asked once, and then a few hundred at a time
            loop {
                let mut request = json!({"op": "offer-take"});
                target.name(&mut request);
                match vault.call(request).await {
                    Ok(answer) => {
                        (added, same) = (answer["added"].as_u64().unwrap_or(0), answer["same"].as_u64().unwrap_or(0));
                        let left = answer["left"].as_u64().unwrap_or(0);
                        if left == 0 {
                            break;
                        }
                        progress.set_label(&t!("Adding them, {left, plural, one {# is} other {# are}} left…", left = left));
                        progress.set_visible(true);
                    }
                    // The person said no to the prompt: the sheet stays, and says nothing they did not just do
                    Err(Trouble::Refused { wait: 0, problem: None }) => {
                        busy.set(false);
                        return;
                    }
                    Err(trouble) => {
                        busy.set(false);
                        progress.set_visible(false);
                        say(&failing, &trouble.words());
                        return;
                    }
                }
            }
            dialog.close();
            vault.say(&t!("{added, plural, one {# login was added} other {# logins were added}}, {same, plural, one {# was here already} other {# were here already}}.", added = added, same = same));
            vault.count_items();
            vault.reload_current();
        });
    });
    sheet.pin(&widgets::actions(&[refuse.upcast(), add.upcast()]));
    sheet.dialog.present(Some(&vault.shell.window));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_says_where_a_login_goes_whatever_it_is_called() {
        let login = |parts: [&str; 3]| row(&parts.map(String::from));
        assert_eq!(login(["My bank", "ann", "https://bank.example.evil.test/bank.example"]), "bank.example.evil.test · My bank: ann");
        assert_eq!(login(["My bank", "", "https://bank.example@evil.test/"]), "evil.test · My bank");
        assert_eq!(login(["My bank", "", "https://evil.test\\@bank.example/"]), "evil.test · My bank");
        assert_eq!(login(["Router", "admin", ""]), "Router: admin");
        assert_eq!(login(["", "", "androidapp://com.example"]), "com.example");
        assert_eq!(login(["x", "", "https:///path"]), "https:///path · x");
    }
}
