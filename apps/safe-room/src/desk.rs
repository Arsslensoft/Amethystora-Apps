//! The page on the person's own desktop: what a safe room is for, what it cannot do, and opening one. Once it has closed, it says how it
//! ended, takes the person to what is waiting in the Vault, and offers to delete the file they brought in.

use std::cell::{Cell, RefCell};
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::rc::{Rc, Weak};
use std::time::Duration;

use amethystora_safe_room_service::wire::{self, FromPerson, Look};
use amethystora_ui::adw::prelude::*;
use amethystora_ui::app::{self, App, Shell, Spec};
use amethystora_ui::{adw, gio, glib, gtk, process, t, ui};
use serde_json::{json, Value};

use crate::link::{ask, ok};
use crate::managers::MANAGERS;

/// How often the page asks whether the room has closed, while one is open
const ASK_AGAIN: Duration = Duration::from_secs(2);

pub fn main() -> glib::ExitCode {
    app::run(Spec { name: "safe-room", id: "org.amethystora.SafeRoom", css: include_str!("safe-room.css"), width: 620, height: 720, min_width: 360, min_height: 420 }, Desk::new)
}

/// A file to bring in, as it was when it was chosen
struct Brought {
    path: PathBuf,
    /// The file itself and not what has its name later: its device, its number, its size and when it was written
    what: (u64, u64, u64, i64, i64),
    file: OwnedFd,
}

fn what_is(about: &fs::Metadata) -> (u64, u64, u64, i64, i64) {
    (about.dev(), about.ino(), about.len(), about.mtime(), about.mtime_nsec())
}

impl Brought {
    fn open(path: PathBuf) -> Option<Brought> {
        // No link followed: the file that is brought in is the one that is deleted afterwards
        let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path).ok()?;
        let what = what_is(&file.metadata().ok()?);
        let file = OwnedFd::from(file);
        wire::may_enter(&file).then_some(Brought { path, what, file })
    }

    fn name(&self) -> String {
        self.path.file_name().map(|name| name.to_string_lossy().chars().filter(|c| !c.is_control()).collect()).unwrap_or_default()
    }

    /// Only if it is still that file
    fn delete(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|about| what_is(&about) == self.what) && fs::remove_file(&self.path).is_ok()
    }
}

struct Desk {
    me: Weak<Desk>,
    shell: Rc<Shell>,
    choice: gtk::DropDown,
    brought: RefCell<Option<Brought>>,
    file: gtk::Label,
    drop: gtk::Button,
    warnings: gtk::Box,
    warned: Cell<bool>,
    open: gtk::Button,
    result: gtk::Box,
    /// The number of the last room this window knows of
    seen: Cell<Option<u64>>,
    waiting: Cell<bool>,
}

fn paragraph(text: &str, classes: &[&str]) -> gtk::Label {
    ui::label(text, classes)
}

fn refusal_words(why: &str) -> String {
    match why {
        "not-at-the-screen" => t!("A safe room opens only for the person at this computer's own screen, while it is not locked."),
        "busy" => t!("A safe room is open already, or is still being cleaned up."),
        "too-often" => t!("Three rooms were opened in ten minutes. Wait a little before the next one."),
        "memory" => t!("There is not enough free memory for a safe room. Close some apps and try again."),
        "file" => t!("The file you chose could not be read in time. Copy it to a disk of this computer and choose that one."),
        "gone" => t!("The safe room's service did not answer."),
        _ => t!("The safe room could not be opened. Nothing was left behind."),
    }
}

/// The person's keyboards, language and text size, for the room to be like their desktop
fn look() -> Look {
    let settings = |schema: &str| gio::SettingsSchemaSource::default()?.lookup(schema, true).map(|_| gio::Settings::new(schema));
    let mut look = Look { language: std::env::var("LANG").unwrap_or_default(), text_scale: 1.0, ..Look::default() };
    if let Some(input) = settings("org.gnome.desktop.input-sources") {
        // The one in use first, as GNOME keeps them in the order they were last used
        for key in ["mru-sources", "sources"] {
            for (kind, layout) in input.value(key).get::<Vec<(String, String)>>().unwrap_or_default() {
                if kind == "xkb" && !look.layouts.contains(&layout) {
                    look.layouts.push(layout);
                }
            }
        }
        look.options = input.strv("xkb-options").iter().map(ToString::to_string).collect();
    }
    if let Some(interface) = settings("org.gnome.desktop.interface") {
        look.text_scale = interface.double("text-scaling-factor");
    }
    if let Some(access) = settings("org.gnome.desktop.a11y.interface") {
        look.high_contrast = access.boolean("high-contrast");
    }
    look
}

impl App for Desk {
    /// `amethystora-safe-room [MANAGER]`
    fn open(&self, args: &[String]) {
        if let Some(at) = args.first().and_then(|id| MANAGERS.iter().position(|manager| manager.id == *id)) {
            self.choice.set_selected(at as u32);
        }
        self.look_again();
    }

    fn focus(&self) {
        self.look_again();
    }
}

impl Desk {
    fn new(shell: Rc<Shell>) -> Rc<Desk> {
        let window = &shell.window;
        window.set_title(Some(&t!("Safe room")));
        let mut names: Vec<&str> = MANAGERS.iter().map(|manager| manager.name).collect();
        let (other, browser) = (t!("Another password manager"), t!("Nothing: I just need a browser"));
        names.extend([other.as_str(), browser.as_str()]);
        let choice = gtk::DropDown::from_strings(&names);
        let desk = Rc::new_cyclic(|me: &Weak<Desk>| {
            let press = |act: fn(&Desk)| {
                let me = me.clone();
                move || {
                    if let Some(desk) = me.upgrade() {
                        act(&desk);
                    }
                }
            };
            Desk {
                me: me.clone(),
                choice,
                brought: RefCell::default(),
                file: ui::label("", &["room-small"]),
                drop: crate::button(&t!("Leave it out"), &[], press(|desk| desk.bring(None))),
                warnings: ui::vbox(8, &[]),
                warned: Cell::default(),
                open: crate::button(&t!("Open the safe room"), &["primary"], press(Desk::enter)),
                result: ui::vbox(8, &[]),
                seen: Cell::default(),
                waiting: Cell::default(),
                shell: shell.clone(),
            }
        });

        let page = ui::vbox(18, &["desk"]);
        let title = ui::label(&t!("Safe room"), &["desk-title"]);
        title.set_accessible_role(gtk::AccessibleRole::Heading);
        page.append(&title);
        page.append(&desk.result);
        page.append(&paragraph(&t!("A browser on a screen of its own, for files no other program should read: like the export of every password you have, on the way to a new password manager. Your own programs cannot look inside it. When you close it, all of it is wiped."), &[]));

        let moving = ui::vbox(6, &[]);
        let question = ui::label(&t!("What are you moving from?"), &["room-heading"]);
        desk.choice.update_relation(&[gtk::accessible::Relation::LabelledBy(&[question.upcast_ref()])]);
        moving.append(&question);
        moving.append(&desk.choice);
        page.append(&moving);

        let bringing = ui::vbox(6, &[]);
        bringing.append(&ui::label(&t!("Is the export a file here already?"), &["room-heading"]));
        bringing.append(&paragraph(&t!("Some managers export only from their app. Bring that file in to read it there, and delete it here afterwards. Programs may have read it in the meantime."), &["room-small"]));
        bringing.append(&desk.file);
        let row = ui::hbox(8, &[]);
        let me = desk.me.clone();
        row.append(&crate::button(&t!("Choose a file…"), &[], move || {
            if let Some(desk) = me.upgrade() {
                desk.choose();
            }
        }));
        row.append(&desk.drop);
        bringing.append(&row);
        page.append(&bringing);

        page.append(&desk.warnings);
        desk.open.set_halign(gtk::Align::Start);
        page.append(&desk.open);

        let limits = ui::vbox(8, &[]);
        for line in [
            t!("Your screen changes to the room and comes back when you close it. Your apps keep running behind it."),
            t!("The first time, you pick a picture and a word. The real room always shows them: without them, type no password."),
            t!("It does not protect you from a program that already runs as root, from a camera, a microphone or a device on your keyboard's cable, or from the password manager itself."),
            t!("The network guard does not ask before the room's browser connects, and Firefox itself fetches its lists of dangerous sites and bad certificates from Google and Mozilla."),
            t!("The room closes by itself after five minutes in which nobody touches anything, and when the computer sleeps."),
        ] {
            limits.append(&paragraph(&line, &["room-small"]));
        }
        page.append(&gtk::Expander::builder().label(t!("What it does, and what it does not")).child(&limits).build());

        let view = adw::ToolbarView::new();
        view.add_top_bar(&adw::HeaderBar::new());
        view.set_content(Some(&gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).child(&ui::limit_center(&page, 560)).build()));
        window.set_content(Some(&view));
        desk.bring(None);
        desk
    }

    fn spawn<F: Future<Output = ()> + 'static>(&self, make: impl FnOnce(Rc<Desk>) -> F) {
        if let Some(desk) = self.me.upgrade() {
            glib::spawn_future_local(make(desk));
        }
    }

    // --- A file to bring in --------------------------------------------------------------------------------------------------

    fn bring(&self, brought: Option<Brought>) {
        self.file.set_label(&brought.as_ref().map(|brought| t!("{name} goes in with you.", name = brought.name())).unwrap_or_default());
        self.file.set_visible(brought.is_some());
        self.drop.set_visible(brought.is_some());
        self.brought.replace(brought);
    }

    fn choose(&self) {
        self.spawn(async |desk| {
            let dialog = gtk::FileDialog::builder().title(t!("Bring a file into the safe room")).modal(true).build();
            let Ok(file) = dialog.open_future(Some(&desk.shell.window)).await else { return };
            match file.path().and_then(Brought::open) {
                Some(brought) => desk.bring(Some(brought)),
                None => {
                    desk.bring(None);
                    desk.file.set_label(&t!("That file cannot be brought in: it has to be a file of your own, of at most 64 MB."));
                    desk.file.set_visible(true);
                }
            }
        });
    }

    // --- The room ------------------------------------------------------------------------------------------------------------

    fn enter(&self) {
        self.open.set_sensitive(false);
        let manager = MANAGERS.get(self.choice.selected() as usize).map_or("", |manager| manager.id).to_string();
        let file = self.brought.borrow().as_ref().and_then(|brought| brought.file.try_clone().ok());
        let request = FromPerson::Open { manager, look: look(), anyway: self.warned.get() };
        self.spawn(async move |desk| {
            let answer = gio::spawn_blocking(move || ask(&request, file.as_ref(), &[]).0).await.unwrap_or(Value::Null);
            desk.open.set_sensitive(true);
            if ok(&answer) {
                ui::clear(&desk.result);
                desk.wait();
            } else if answer["why"] == json!("warnings") {
                desk.warn(&answer["warnings"]);
            } else {
                desk.say(&refusal_words(answer["why"].as_str().unwrap_or("")), "bad");
            }
        });
    }

    fn warn(&self, warnings: &Value) {
        ui::clear(&self.warnings);
        let lines: Vec<String> = warnings.as_array().into_iter().flatten().filter_map(|warning| crate::warning_words(warning.as_str()?)).collect();
        for line in &lines {
            let label = paragraph(line, &["room-warning"]);
            label.set_accessible_role(gtk::AccessibleRole::Alert);
            self.warnings.append(&label);
        }
        self.warned.set(!lines.is_empty());
        if let Some(words) = ui::button_words(&self.open) {
            words.set_label(&if lines.is_empty() { t!("Open the safe room") } else { t!("Open it anyway") });
        }
    }

    /// While a room is open this window is behind it, and asks until it has gone
    fn wait(&self) {
        if self.waiting.replace(true) {
            return;
        }
        let me = self.me.clone();
        glib::timeout_add_local(ASK_AGAIN, move || {
            let Some(desk) = me.upgrade() else { return glib::ControlFlow::Break };
            desk.look_again();
            if desk.waiting.get() { glib::ControlFlow::Continue } else { glib::ControlFlow::Break }
        });
    }

    fn look_again(&self) {
        self.spawn(async |desk| {
            let status = gio::spawn_blocking(|| ask(&FromPerson::Status {}, None, &[]).0).await.unwrap_or(Value::Null);
            if !ok(&status) {
                return;
            }
            if status["busy"] == json!(true) {
                desk.wait();
                return;
            }
            desk.waiting.set(false);
            if status["warnings"].as_array().is_some_and(|warnings| warnings.is_empty() == desk.warned.get()) {
                desk.warn(&status["warnings"]);
            }
            let last = &status["last"];
            let number = last["number"].as_u64();
            // What ended before this window was opened is told too, since a room may outlive the window it was opened from
            if number.is_some() && desk.seen.replace(number) != number {
                desk.ended(last);
            }
        });
    }

    fn say(&self, words: &str, class: &str) {
        ui::clear(&self.result);
        let label = paragraph(words, &["room-result", class]);
        label.set_accessible_role(gtk::AccessibleRole::Status);
        self.result.append(&label);
    }

    fn ended(&self, last: &Value) {
        let (words, class) = match last["why"].as_str().unwrap_or("") {
            "closed" => (t!("The room is closed, and what was in it is wiped."), "good"),
            "away" => (t!("Nobody was there for five minutes, so the room closed itself and your screen was locked. What was in it is wiped."), "plain"),
            "stuck" => (t!("The room stopped answering, so it was closed and your screen was locked. What was in it is wiped."), "bad"),
            "typed" => (t!("A program on your computer made a keyboard or mouse while the room was open, so the room was closed at once. If you did not start such a program, do not open another room until you know which it was."), "bad"),
            "failed" => (t!("The room could not be opened safely, so it was closed at once."), "bad"),
            _ => (t!("The room ended, and what was in it is wiped."), "plain"),
        };
        self.say(&words, class);
        for name in last["saved"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            self.result.append(&paragraph(&t!("{name} is in your Downloads, encrypted with the words you wrote down.", name = name), &["room-small"]));
        }
        let offered = last["offered"].as_u64().unwrap_or(0);
        if offered > 0 {
            self.result.append(&paragraph(&t!("{count, plural, one {# login waits} other {# logins wait}} in your Vault for you to accept, for ten minutes from when you sent them.", count = offered), &[]));
            let open = crate::button(&t!("Open the Vault"), &["primary"], || process::launch("/usr/bin/amethystora-vault", &["passwords"]));
            open.set_halign(gtk::Align::Start);
            self.result.append(&open);
        }
        if let Some(brought) = self.brought.take() {
            self.bring(None);
            self.after(brought);
        }
    }

    fn after(&self, brought: Brought) {
        let card = ui::vbox(8, &["room-card"]);
        card.append(&paragraph(&t!("{name} is still on your disk, where any program can read it.", name = brought.name()), &[]));
        let me = self.me.clone();
        let (said, brought) = (card.clone(), Rc::new(brought));
        let button = crate::button(&t!("Delete it"), &["danger"], move || {
            let words = if brought.delete() { t!("{name} is deleted. Copies in a backup or a synced folder are not.", name = brought.name()) } else { t!("{name} has changed or moved since, so it was not deleted.", name = brought.name()) };
            ui::clear(&said);
            said.append(&paragraph(&words, &[]));
            if let Some(desk) = me.upgrade() {
                desk.shell.window.queue_draw();
            }
        });
        button.set_halign(gtk::Align::Start);
        card.append(&button);
        self.result.append(&card);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_file_that_was_brought_is_deleted() {
        let folder = std::env::temp_dir().join(format!("safe-room-desk-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join("export.csv");
        fs::write(&path, "a").unwrap();
        let brought = Brought::open(path.clone()).unwrap();
        // Another file under the same name since
        fs::write(folder.join("new"), "b").unwrap();
        fs::rename(folder.join("new"), &path).unwrap();
        assert!(!brought.delete() && path.exists());
        assert!(Brought::open(path.clone()).unwrap().delete() && !path.exists());
        std::os::unix::fs::symlink("/etc/hostname", &path).unwrap();
        assert!(Brought::open(path).is_none() && Brought::open(folder.clone()).is_none());
        fs::remove_dir_all(folder).unwrap();
    }
}
