//! The panel inside the room, beside the browser (`amethystora-safe-room --inside`, which the room's session starts). It shows the
//! person's own mark, the steps, the files in the room and what can be done with them, and it says it is alive every second: the
//! service ends a room whose panel says nothing, or in which nobody has touched anything for five minutes.
//!
//! Nothing here can reach the person's files or their vault. A file leaves the room encrypted, by way of the service, and logins are
//! offered to the Vault, which keeps them only once the person says so on their own screen.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::time::{Duration, Instant};

use amethystora_safe_room_service::room::AWAY;
use amethystora_safe_room_service::wire::{FromRoom, Mark, MAX_FILE, SEVEN_ZIP};
use amethystora_ui::adw::prelude::*;
use amethystora_ui::app::{self, App, Shell, Spec};
use amethystora_ui::{adw, gio, glib, gtk, i18n, keep, t, ui};
use amethystora_vault_core::generate;
use amethystora_vault_core::store::MAX_ITEMS;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::browser;
use crate::files::{self, Held};
use crate::link::{ask, ok};
use crate::managers::{self, Manager};
use crate::offer;
use crate::read::{self, Export, Left, Problem, What};

/// How long before the room closes for want of anybody it says so
const WARNING: Duration = Duration::from_secs(60);
const PICTURES: [&str; 24] = ["🦊", "🐢", "🐙", "🦉", "🐝", "🦋", "🐳", "🦔", "🌵", "🍄", "🌻", "🍋", "🍓", "🥕", "🧀", "🍩", "⛵", "🚲", "🎈", "🔔", "🎸", "🧩", "🏔", "🌙"];
const PICTURES_SHOWN: usize = 6;
/// Files named in the question before closing
const NAMED: usize = 5;

pub fn main() -> glib::ExitCode {
    app::run(Spec { name: "safe-room", id: "org.amethystora.SafeRoom", css: include_str!("safe-room.css"), width: 420, height: 720, min_width: 320, min_height: 400 }, Panel::new)
}

/// A file as it was when it was read, and what that gave
type WasRead = (Held, Result<Arc<Export>, Problem>);

struct Panel {
    me: Weak<Panel>,
    shell: Rc<Shell>,
    home: PathBuf,
    folder: PathBuf,
    mark: gtk::Box,
    stage: gtk::Box,
    list: gtk::Box,
    /// The card of each file, and a print of what it was drawn from: one that says the same is left alone, focus and all
    cards: RefCell<HashMap<String, (u64, gtk::Box)>>,
    nothing: gtk::Label,
    onward: gtk::Label,
    warnings: gtk::Box,
    warned: RefCell<Vec<String>>,
    /// What left the room, which stays in sight, and what is happening now
    left: gtk::Box,
    result: gtk::Box,
    reopen: gtk::Button,
    away: gtk::Label,
    close: gtk::Button,
    manager: Cell<Option<&'static Manager>>,
    /// What is listed, and what each file was read as
    held: RefCell<Vec<Held>>,
    more: Cell<usize>,
    read: RefCell<HashMap<String, WasRead>>,
    reading: Cell<bool>,
    busy: Cell<bool>,
    /// The one that came from the desktop, where any program could have made it
    brought: Cell<Option<&'static str>>,
    /// The files that left the room whole, encrypted or to the Vault, as they were then
    kept: RefCell<Vec<Held>>,
    /// The last time the compositor said how long nobody has touched anything
    heard: Cell<Instant>,
    beating: Cell<bool>,
    browsing: Cell<bool>,
}

impl App for Panel {}

fn paragraph(text: &str, classes: &[&str]) -> gtk::Label {
    ui::label(text, classes)
}

fn heading(text: &str) -> gtk::Label {
    let label = ui::label(text, &["room-heading"]);
    label.set_accessible_role(gtk::AccessibleRole::Heading);
    label
}

/// A name from outside, as text for one line, whatever is in it
fn clean(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).collect()
}

fn named(name: &str) -> gtk::Label {
    let label = ui::line(&clean(name), &["room-file"]);
    label.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
    label.set_hexpand(true);
    label
}

pub fn problem_words(problem: Problem) -> String {
    match problem {
        Problem::TooLarge => t!("Too large to read as an export."),
        Problem::NotCsv => t!("Not a CSV file."),
        Problem::NotLogins => t!("A CSV file, but its first line names no columns of logins. Keeper writes none: for a file of Keeper's, choose Keeper when you open a room."),
        Problem::Zip => t!("Files packed into one."),
    }
}

/// What the logins do not have in them, a kind a line, with the first names of each
fn left_words(left: &Left) -> Vec<String> {
    left.groups
        .iter()
        .map(|(what, group)| {
            let count = group.count;
            let words = match what {
                What::Card => t!("{count, plural, one {# payment card} other {# payment cards}}", count = count),
                What::Identity => t!("{count, plural, one {# identity} other {# identities}}", count = count),
                What::Note => t!("{count, plural, one {# secure note} other {# secure notes}}", count = count),
                What::Passkey => t!("{count, plural, one {# passkey} other {# passkeys}}", count = count),
                What::Code => t!("{count, plural, one {The one-time codes of # login} other {The one-time codes of # logins}}", count = count),
                What::Hidden => t!("{count, plural, one {Extra fields of # login} other {Extra fields of # logins}}, which may be secret", count = count),
                What::Unread => t!("{count, plural, one {What # login has} other {What # logins have}} in {columns}", count = count, columns = i18n::list(&left.columns.iter().map(|name| format!("“{name}”")).collect::<Vec<_>>())),
                What::Other => t!("{count, plural, one {# entry} other {# entries}} with no password, too long for the Vault, or not in the file's own columns", count = count),
            };
            let mut names: Vec<String> = group.names.clone();
            if names.is_empty() {
                return words;
            }
            if count > names.len() {
                names.push(t!("{count, plural, one {# more} other {# more}}", count = count - names.len()));
            }
            format!("{words}: {}", i18n::list(&names))
        })
        .collect()
}

/// The file the person brought in, copied from the descriptor to the room's folder, and the name it has there
fn bring_in(folder: &Path) -> Option<&'static str> {
    let (_, came) = ask(&FromRoom::File {}, None, &[]);
    let mut bytes = Zeroizing::new(Vec::new());
    fs::File::from(came?).take(MAX_FILE + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MAX_FILE).then_some(())?;
    let name = if bytes.starts_with(&SEVEN_ZIP) { "brought-in.7z" } else if bytes.starts_with(b"PK") { "brought-in.zip" } else { "brought-in.csv" };
    // Never over a file a page saved under this name
    fs::OpenOptions::new().write(true).create_new(true).open(folder.join(name)).and_then(|mut file| file.write_all(&bytes)).ok()?;
    Some(name)
}

fn status(words: &str, class: &str) -> gtk::Label {
    let label = paragraph(words, &["room-result", class]);
    label.set_accessible_role(gtk::AccessibleRole::Status);
    label
}

impl Panel {
    fn new(shell: Rc<Shell>) -> Rc<Panel> {
        let window = &shell.window;
        window.set_title(Some(&t!("Safe room")));
        window.set_decorated(false);
        window.add_css_class("room");
        // There is one way out, and it wipes the room
        window.connect_close_request(|_| glib::Propagation::Stop);

        let mark = ui::hbox(12, &["room-mark"]);
        mark.set_visible(false);
        let stage = ui::vbox(16, &["room-stage"]);
        let page_of = ui::vbox(0, &[]);
        let scroller = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).child(&page_of).build();
        let away = ui::label("", &["room-away"]);
        away.set_visible(false);
        away.set_accessible_role(gtk::AccessibleRole::Alert);

        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
        let panel = Rc::new_cyclic(|me: &Weak<Panel>| {
            let press = |act: fn(&Panel)| {
                let me = me.clone();
                move || {
                    if let Some(panel) = me.upgrade() {
                        act(&panel);
                    }
                }
            };
            Panel {
                close: crate::button(&t!("Close the room"), &["room-close"], press(Panel::ask_to_close)),
                reopen: crate::button(&t!("Open the browser again"), &[], press(Panel::browse)),
                me: me.clone(),
                folder: home.join("Files"),
                home,
                mark: mark.clone(),
                stage,
                list: ui::vbox(8, &[]),
                cards: RefCell::default(),
                nothing: paragraph(&t!("Nothing yet."), &["room-small"]),
                onward: paragraph(&t!("To use a file in another password manager, open the tab “Safe room” in the browser, choose that manager there and pick the file in its import page."), &["room-small"]),
                warnings: ui::vbox(8, &[]),
                warned: RefCell::default(),
                left: ui::vbox(8, &[]),
                result: ui::vbox(8, &[]),
                away: away.clone(),
                manager: Cell::default(),
                held: RefCell::default(),
                more: Cell::default(),
                read: RefCell::default(),
                reading: Cell::default(),
                busy: Cell::default(),
                brought: Cell::default(),
                kept: RefCell::default(),
                heard: Cell::new(Instant::now()),
                beating: Cell::default(),
                browsing: Cell::default(),
                shell: shell.clone(),
            }
        });
        // The warnings are above whatever the stage shows, from the first moment to the last
        panel.warnings.add_css_class("room-warnings");
        panel.warnings.set_visible(false);
        page_of.append(&panel.warnings);
        page_of.append(&panel.stage);
        panel.reopen.set_visible(false);
        let page = ui::vbox(0, &[]);
        page.append(&mark);
        page.append(&scroller);
        let foot = ui::vbox(10, &["room-foot"]);
        foot.append(&away);
        foot.append(&panel.close);
        page.append(&foot);
        window.set_content(Some(&page));

        let weak = Rc::downgrade(&panel);
        glib::timeout_add_seconds_local(1, move || {
            let Some(panel) = weak.upgrade() else { return glib::ControlFlow::Break };
            panel.beat();
            panel.look();
            glib::ControlFlow::Continue
        });
        panel.spawn(Panel::begin);
        panel
    }

    fn spawn<F: Future<Output = ()> + 'static>(&self, make: impl FnOnce(Rc<Panel>) -> F) {
        if let Some(panel) = self.me.upgrade() {
            glib::spawn_future_local(make(panel));
        }
    }

    // --- Alive ---------------------------------------------------------------------------------------------------------------

    /// From the window's own thread, so that a panel that no longer answers the person no longer answers for the room
    fn beat(&self) {
        if self.beating.replace(true) {
            return;
        }
        self.spawn(async |panel| {
            let idle = panel.idle().await;
            let left = AWAY.saturating_sub(idle);
            panel.away.set_visible(left <= WARNING);
            if left <= WARNING {
                panel.away.set_label(&t!("Nobody seems to be here. The room closes in {seconds, plural, one {# second} other {# seconds}}: move the mouse to keep it.", seconds = left.as_secs()));
            }
            let answer = gio::spawn_blocking(move || ask(&FromRoom::Alive { idle: idle.as_millis() as u64 }, None, &[]).0).await.unwrap_or(Value::Null);
            panel.warn(&answer["warnings"]);
            panel.beating.set(false);
        });
    }

    /// Said in the room as well as before it: here is where a password is typed
    fn warn(&self, warnings: &Value) {
        let Some(warnings) = warnings.as_array() else { return };
        let words: Vec<String> = warnings.iter().filter_map(|warning| crate::warning_words(warning.as_str()?)).collect();
        if *self.warned.borrow() == words {
            return;
        }
        ui::clear(&self.warnings);
        for line in &words {
            let label = paragraph(line, &["room-warning"]);
            label.set_accessible_role(gtk::AccessibleRole::Alert);
            self.warnings.append(&label);
        }
        self.warnings.set_visible(!words.is_empty());
        self.warned.replace(words);
    }

    /// How long nobody has touched anything. While the compositor does not say, nobody is taken to have.
    async fn idle(&self) -> Duration {
        let answer = match gio::bus_get_future(gio::BusType::Session).await {
            Ok(bus) => bus.call_future(Some("org.gnome.Mutter.IdleMonitor"), "/org/gnome/Mutter/IdleMonitor/Core", "org.gnome.Mutter.IdleMonitor", "GetIdletime", None, None, gio::DBusCallFlags::NONE, 2000).await.ok(),
            Err(_) => None,
        };
        match answer.and_then(|answer| answer.get::<(u64,)>()) {
            Some((idle,)) => {
                let idle = Duration::from_millis(idle);
                self.heard.set(Instant::now().checked_sub(idle).unwrap_or_else(Instant::now));
                idle
            }
            None => self.heard.get().elapsed(),
        }
    }

    // --- The beginning -------------------------------------------------------------------------------------------------------

    async fn begin(self: Rc<Self>) {
        let folder = self.folder.clone();
        let hello = gio::spawn_blocking(move || {
            let _ = fs::create_dir_all(&folder);
            ask(&FromRoom::Hello {}, None, &[]).0
        })
        .await
        .unwrap_or(Value::Null);
        if !ok(&hello) {
            self.stage.append(&paragraph(&t!("This is not a safe room. Open one from your desktop."), &[]));
            return;
        }
        self.manager.set(hello["manager"].as_str().and_then(managers::of));
        match serde_json::from_value::<Mark>(hello["mark"].clone()) {
            Ok(mark) => {
                self.show_mark(&mark);
                self.go();
            }
            Err(_) => self.choose_mark(),
        }
        self.warn(&hello["warnings"]);
        if hello["file"] == json!(true) {
            // By itself: the file's own disk may be slow, or a network's
            let folder = self.folder.clone();
            let name = gio::spawn_blocking(move || bring_in(&folder)).await.ok().flatten();
            self.brought.set(name);
            if name.is_some() {
                self.draw();
            } else {
                self.say(&t!("The file you brought could not be copied into the room."), "bad");
            }
        }
    }

    /// The first time: what the person will know the real room by, since a program on the desktop could draw this panel but not this
    fn choose_mark(&self) {
        self.stage.append(&heading(&t!("First, pick a picture and a word")));
        self.stage.append(&paragraph(&t!("The real safe room always shows them here. A program that only pretends to be the room cannot know them: if they are missing or wrong, type nothing."), &[]));
        let pictures = ui::wrap(8, 8, &["room-pictures"]);
        let chosen: Rc<RefCell<String>> = Rc::default();
        let mut group: Option<gtk::ToggleButton> = None;
        let from = glib::random_int_range(0, PICTURES.len() as i32) as usize;
        for at in 0..PICTURES_SHOWN {
            // Five apart, so that the six are not neighbours of one kind
            let picture = PICTURES[(from + at * 5) % PICTURES.len()];
            let button = gtk::ToggleButton::builder().label(picture).css_classes(["room-picture"]).build();
            let picked = chosen.clone();
            button.connect_toggled(move |button| {
                if button.is_active() {
                    picked.replace(picture.to_string());
                }
            });
            match &group {
                Some(first) => button.set_group(Some(first)),
                None => {
                    button.set_active(true);
                    group = Some(button.clone());
                }
            }
            pictures.append(&button);
        }
        self.stage.append(&pictures);
        let word = gtk::Entry::builder().text(generate::words(generate::MIN_WORDS, '-').ok().and_then(|words| words.password.as_str().split('-').next().map(str::to_string)).unwrap_or_default()).max_length(40).css_classes(["input"]).build();
        let name = ui::label(&t!("Your word: keep this one or type your own. Not a password."), &["room-small"]);
        word.update_relation(&[gtk::accessible::Relation::LabelledBy(&[name.upcast_ref()])]);
        self.stage.append(&name);
        self.stage.append(&word);
        let error = ui::label("", &["room-warning"]);
        error.set_visible(false);
        self.stage.append(&error);
        let me = self.me.clone();
        let typed = word.clone();
        let keep = move || {
            let Some(panel) = me.upgrade() else { return };
            let mark = Mark { picture: chosen.borrow().clone(), word: typed.text().trim().to_string() };
            let error = error.clone();
            glib::spawn_future_local(async move {
                let request = FromRoom::Mark { picture: mark.picture.clone(), word: mark.word.clone() };
                let kept = mark.fits() && gio::spawn_blocking(move || ok(&ask(&request, None, &[]).0)).await.unwrap_or(false);
                if kept {
                    panel.show_mark(&mark);
                    ui::clear(&panel.stage);
                    panel.go();
                } else {
                    error.set_label(&t!("That word could not be kept. Try another, of at most 40 letters."));
                    error.set_visible(true);
                }
            });
        };
        let remember = crate::button(&t!("Remember these"), &["primary"], keep);
        self.stage.append(&remember);
        // The keyboard starts here, and Enter keeps what is shown: the room's other button closes it
        word.set_activates_default(true);
        let ready = move |word: &gtk::Entry| {
            if let Some(window) = word.root().and_downcast::<gtk::Window>() {
                window.set_default_widget(Some(&remember));
            }
            // Once the page is laid out: until then the window still gives the focus to the first thing in it
            let word = word.clone();
            glib::idle_add_local_once(move || {
                word.grab_focus();
            });
        };
        // The window may be on the screen before the service has answered, or after
        if word.is_mapped() {
            ready(&word);
        } else {
            word.connect_map(ready);
        }
    }

    fn show_mark(&self, mark: &Mark) {
        ui::clear(&self.mark);
        self.mark.append(&ui::line(&mark.picture, &["room-mark-picture"]));
        let words = ui::vbox(0, &[]);
        words.append(&named(&mark.word));
        words.append(&ui::label(&t!("Your picture and your word: this is the real room."), &["room-small"]));
        self.mark.append(&words);
        self.mark.set_visible(true);
    }

    /// The room as it is used
    fn go(&self) {
        let steps = ui::vbox(6, &[]);
        for (at, step) in managers::steps(self.manager.get()).into_iter().enumerate() {
            let row = ui::hbox(10, &[]);
            let number = ui::line(&(at + 1).to_string(), &["room-number"]);
            number.set_valign(gtk::Align::Start);
            row.append(&number);
            let words = paragraph(&step, &[]);
            words.set_hexpand(true);
            row.append(&words);
            steps.append(&row);
        }
        self.stage.append(&steps);
        self.stage.append(&self.reopen);
        self.stage.append(&heading(&t!("Files in this room")));
        for one in [&self.nothing, &self.onward] {
            self.list.append(one);
        }
        self.onward.set_visible(false);
        self.stage.append(&self.list);
        self.stage.append(&self.left);
        self.stage.append(&self.result);
        self.stage.append(&paragraph(&t!("Nothing in this room is written to a disk, and no other program can read it. When you close it, all of it is gone."), &["room-small"]));
        // A file may have been read while the picture and the word were chosen
        self.draw();
        // The page has the keyboard, not a button GTK picks by what is drawn already: the Enter that kept the word presses none if it
        // comes twice, and the first Tab goes to the first of them.
        self.stage.set_focusable(true);
        self.stage.grab_focus();
        self.browse();
    }

    fn browse(&self) {
        if self.browsing.replace(true) {
            return;
        }
        self.reopen.set_visible(false);
        self.spawn(async |panel| {
            let (home, folder, manager) = (panel.home.clone(), panel.folder.clone(), panel.manager.get());
            let profile = gio::spawn_blocking(move || browser::prepare(&home, &folder, manager)).await;
            if let Ok(Ok(profile)) = profile
                && let Ok(firefox) = gio::Subprocess::newv(&[browser::FIREFOX.as_ref(), "--new-instance".as_ref(), "--profile".as_ref(), profile.as_os_str()], gio::SubprocessFlags::STDOUT_SILENCE | gio::SubprocessFlags::STDERR_SILENCE)
            {
                let _ = firefox.wait_future().await;
            }
            panel.browsing.set(false);
            panel.reopen.set_visible(true);
        });
    }

    // --- Files ---------------------------------------------------------------------------------------------------------------

    /// Every second: what is in the folder now, and a file that has stopped changing is read, whatever another one is doing
    fn look(&self) {
        let (now, more) = files::held(&self.folder);
        let before = self.held.replace(now);
        self.more.set(more);
        self.read.borrow_mut().retain(|_, (held, _)| self.held.borrow().contains(held));
        if before != *self.held.borrow() {
            self.draw();
        }
        if self.reading.get() {
            return;
        }
        let next = self.held.borrow().iter().find(|held| !held.partial() && held.size > 0 && before.contains(held) && !self.read.borrow().contains_key(&held.name)).cloned();
        let Some(held) = next else { return };
        self.reading.set(true);
        let (path, also, keeper) = (self.folder.join(&held.name), t!("Also:"), self.manager.get().is_some_and(|manager| manager.id == "keeper"));
        self.spawn(async move |panel| {
            let size = held.size;
            let read = gio::spawn_blocking(move || {
                if size > read::MAX_BYTES as u64 && !path.extension().is_some_and(|kind| kind.eq_ignore_ascii_case("zip")) {
                    return Err(Problem::TooLarge);
                }
                let mut bytes = Zeroizing::new(Vec::new());
                fs::File::open(path).and_then(|file| file.take(read::MAX_BYTES as u64 + 1).read_to_end(&mut bytes)).map_err(|_| Problem::NotCsv)?;
                read::export(&bytes, &also, keeper).map(Arc::new)
            })
            .await
            .unwrap_or(Err(Problem::NotCsv));
            panel.read.borrow_mut().insert(held.name.clone(), (held, read));
            panel.reading.set(false);
            panel.draw();
        });
    }

    /// A card for each file, in order. Only one that says something else than before is drawn again.
    fn draw(&self) {
        let held = self.held.borrow();
        let mut cards = self.cards.borrow_mut();
        cards.retain(|name, (_, card)| {
            let stays = held.iter().any(|file| file.name == *name);
            if !stays {
                self.list.remove(card);
            }
            stays
        });
        let mut above: Option<gtk::Box> = None;
        for file in held.iter() {
            let read = self.read.borrow().get(&file.name).map(|(_, read)| read.clone());
            let about = match &read {
                _ if file.partial() => t!("Not finished, or cancelled. What it holds goes with the room."),
                None if file.size == 0 => t!("Empty."),
                None => t!("Reading…"),
                Some(Ok(export)) => t!("{count, plural, =0 {No login in it} one {# login} other {# logins}}", count = export.logins.len()),
                Some(Err(problem)) => problem_words(*problem),
            };
            let about = if self.brought.get() == Some(file.name.as_str()) { format!("{} {about}", t!("Brought in from your desktop.")) } else { about };
            let left = match &read {
                Some(Ok(export)) => left_words(&export.left),
                _ => Vec::new(),
            };
            let print = keep::fingerprint(&(&about, &left, file.partial(), file.size == 0));
            let (last, card) = cards.entry(file.name.clone()).or_insert_with(|| {
                let card = ui::vbox(8, &["room-card"]);
                self.list.append(&card);
                (0, card)
            });
            if *last != print {
                *last = print;
                let in_use = gtk::prelude::GtkWindowExt::focus(&self.shell.window).is_some_and(|one| one.is_ancestor(card));
                ui::clear(card);
                self.fill(card, file, &about, &left, read.as_ref());
                if in_use {
                    self.stage.grab_focus();
                }
            }
            self.list.reorder_child_after(card, above.as_ref());
            above = Some(card.clone());
        }
        self.nothing.set_visible(held.is_empty());
        self.list.reorder_child_after(&self.onward, above.as_ref());
        let more = self.more.get();
        let onward = t!("To use a file in another password manager, open the tab “Safe room” in the browser, choose that manager there and pick the file in its import page.");
        self.onward.set_label(&if more > 0 { format!("{}\n{onward}", t!("{count, plural, one {# more file is} other {# more files are}} here and not shown.", count = more)) } else { onward });
        self.onward.set_visible(held.iter().any(|file| !file.partial()));
    }

    fn fill(&self, card: &gtk::Box, file: &Held, about: &str, left: &[String], read: Option<&Result<Arc<Export>, Problem>>) {
        card.append(&named(&file.name));
        card.append(&paragraph(about, &["room-small"]));
        if !left.is_empty() {
            card.append(&paragraph(&t!("These stay out of the Vault. Keep your old account until you have moved them yourself:"), &["room-small"]));
            for line in left {
                card.append(&paragraph(&format!("• {line}"), &["room-small"]));
            }
        }
        if file.partial() || file.size == 0 {
            return;
        }
        let buttons = ui::wrap(8, 8, &[]);
        let packer = Path::new(files::PROGRAM).exists();
        match read {
            // More than it holds, so it would refuse them all
            Some(Ok(export)) if export.logins.len() > MAX_ITEMS => {
                card.append(&paragraph(&t!("A vault holds {most} entries at most, so these cannot go there together. Save the file encrypted, or export a part of it.", most = MAX_ITEMS), &["room-warning"]));
            }
            Some(Ok(export)) if !export.logins.is_empty() => {
                let (me, export, file) = (self.me.clone(), export.clone(), file.clone());
                buttons.append(&crate::button(&t!("Send to the Vault"), &["primary"], move || {
                    if let Some(panel) = me.upgrade() {
                        panel.offer(export.clone(), file.clone());
                    }
                }));
            }
            Some(Err(Problem::Zip)) if packer => {
                let (me, name) = (self.me.clone(), file.name.clone());
                buttons.append(&crate::button(&t!("Unpack the tables in it"), &["primary"], move || {
                    if let Some(panel) = me.upgrade() {
                        panel.unpack(name.clone());
                    }
                }));
            }
            _ => {}
        }
        if packer {
            let (me, file) = (self.me.clone(), file.clone());
            buttons.append(&crate::button(&t!("Save encrypted…"), &[], move || {
                if let Some(panel) = me.upgrade() {
                    panel.ask_to_save(file.clone());
                }
            }));
        }
        card.append(&buttons);
    }

    fn unpack(&self, name: String) {
        if self.busy.replace(true) {
            return;
        }
        self.say(&t!("Unpacking…"), "plain");
        let folder = self.folder.clone();
        self.spawn(async move |panel| {
            let before = files::held(&panel.folder).0.len();
            let done = gio::spawn_blocking(move || files::unpacked(&folder, &name)).await.unwrap_or(false);
            panel.busy.set(false);
            ui::clear(&panel.result);
            if !done || files::held(&panel.folder).0.len() == before {
                panel.say(&t!("No CSV file came out of it."), "bad");
            }
        });
    }

    fn say(&self, words: &str, class: &str) {
        ui::clear(&self.result);
        self.result.append(&status(words, class));
    }

    fn say_kept(&self, words: &str) {
        ui::clear(&self.result);
        self.left.append(&status(words, "good"));
        if let Some(manager) = self.manager.get() {
            self.result.append(&paragraph(&t!("Before you close the room, sign out of {name}, so that this sign-in ends too.", name = manager.name), &["room-small"]));
        }
    }

    fn offer(&self, export: Arc<Export>, file: Held) {
        if self.busy.replace(true) {
            return;
        }
        self.say(&t!("Sending…"), "plain");
        self.spawn(async move |panel| {
            let whole = export.left.nothing();
            let sent = gio::spawn_blocking(move || {
                let sent = offer::send(&export.logins)?;
                ask(&FromRoom::Offered { count: sent.held }, None, &[]);
                Ok(sent)
            })
            .await
            .unwrap_or(Err(offer::Failed::Other));
            panel.busy.set(false);
            match sent {
                Ok(sent) => {
                    // With something of it left out, closing still asks
                    if whole && sent.unfit == 0 {
                        panel.kept.borrow_mut().push(file);
                    }
                    panel.say_kept(&t!("{count, plural, one {# login is waiting} other {# logins are waiting}} in your Vault. Close the room and accept them there within ten minutes, or they are gone.", count = sent.held));
                    if sent.unfit > 0 {
                        panel.result.append(&paragraph(&t!("{count, plural, one {# login} other {# logins}} did not fit in the Vault and stayed out.", count = sent.unfit), &["room-warning"]));
                    }
                }
                Err(offer::Failed::TooMany) => panel.say(&t!("With those already waiting there, they are more than a vault holds. Accept the others first, or save this file encrypted."), "bad"),
                Err(offer::Failed::Other) => panel.say(&t!("The Vault did not take them. The file is still here: try again, or save it encrypted."), "bad"),
            }
        });
    }

    fn ask_to_save(&self, file: Held) {
        if self.busy.get() {
            return;
        }
        let Ok(words) = generate::words(6, '-') else { return };
        let words = words.password;
        let dialog = adw::AlertDialog::new(Some(&t!("Write these six words down")), Some(&t!("With the dashes between them they are the file's password, which is kept nowhere. Without it nobody can read the file, you included.")));
        let shown = ui::label(words.as_str(), &["room-words"]);
        shown.set_direction(gtk::TextDirection::Ltr);
        dialog.set_extra_child(Some(&shown));
        dialog.add_responses(&[("cancel", &t!("Cancel")), ("save", &t!("Written down, save it"))]);
        dialog.set_close_response("cancel");
        dialog.set_response_appearance("save", adw::ResponseAppearance::Suggested);
        let me = self.me.clone();
        dialog.connect_response(Some("save"), move |_, _| {
            if let Some(panel) = me.upgrade() {
                panel.save(file.clone(), Zeroizing::new(words.as_str().to_string()));
            }
        });
        dialog.present(Some(&self.shell.window));
    }

    fn save(&self, file: Held, password: Zeroizing<String>) {
        if self.busy.replace(true) {
            return;
        }
        self.say(&t!("Encrypting…"), "plain");
        let (folder, name) = (self.folder.clone(), file.name.clone());
        self.spawn(async move |panel| {
            let answer = gio::spawn_blocking(move || {
                let bytes = files::encrypted(&folder, &name, &password)?;
                Some(ask(&FromRoom::Save { size: bytes.len() as u64 }, None, &bytes).0)
            })
            .await
            .ok()
            .flatten()
            .unwrap_or(Value::Null);
            panel.busy.set(false);
            match answer["name"].as_str().filter(|_| ok(&answer)) {
                Some(path) => {
                    panel.kept.borrow_mut().push(file);
                    let name = path.rsplit('/').next().unwrap_or(path);
                    panel.say_kept(&t!("Saved in your Downloads as {name}. The six words open it.", name = name));
                }
                None if answer["why"] == json!("too-often") => panel.say(&t!("No more files can be saved from this room."), "bad"),
                None => panel.say(&t!("It could not be saved. The file is still here."), "bad"),
            }
        });
    }

    // --- The end -------------------------------------------------------------------------------------------------------------

    fn ask_to_close(&self) {
        // Every file, one that is still coming too, that has not left the room as it is now
        let mut names: Vec<String> = self.held.borrow().iter().filter(|file| file.size > 0 && !self.kept.borrow().contains(file)).map(|file| clean(&file.name)).collect();
        let (busy, more) = (self.busy.get(), self.more.get() + names.len().saturating_sub(NAMED));
        if names.is_empty() && !busy && more == 0 {
            self.leave();
            return;
        }
        names.truncate(NAMED);
        if more > 0 {
            names.push(t!("{count, plural, one {# more} other {# more}}", count = more));
        }
        let words = if busy {
            t!("Something is still being sent or saved. Closing now stops it and wipes the room, and nothing can bring it back.")
        } else {
            t!("Not saved, or not all of it sent to the Vault: {names}. Closing wipes the room, and nothing can bring it back.", names = i18n::list(&names))
        };
        let dialog = adw::AlertDialog::new(Some(&t!("Close the room?")), Some(&words));
        dialog.add_responses(&[("stay", &t!("Stay")), ("close", &t!("Wipe and close"))]);
        dialog.set_close_response("stay");
        dialog.set_response_appearance("close", adw::ResponseAppearance::Destructive);
        let me = self.me.clone();
        dialog.connect_response(Some("close"), move |_, _| {
            if let Some(panel) = me.upgrade() {
                panel.leave();
            }
        });
        dialog.present(Some(&self.shell.window));
    }

    fn leave(&self) {
        self.close.set_sensitive(false);
        self.spawn(async |panel| {
            let went = gio::spawn_blocking(|| ok(&ask(&FromRoom::Close {}, None, &[]).0)).await.unwrap_or(false);
            // The screen goes before this is seen; if it does not, it can be pressed again
            if !went {
                panel.close.set_sensitive(true);
            }
        });
    }
}
