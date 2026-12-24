//! Keeps the desktop answering when a program takes all of the memory, and answers the rescue key.
//!
//! Two things wake it, and nothing else:
//! - the kernel, once the desktop's own programs (session.slice) spent a quarter of two seconds waiting for memory. If hardly any
//!   is left and they still wait a second later, the program that takes the most is paused: its processes stop where they are,
//!   and a notification offers Resume and Force quit;
//! - Ctrl+Alt+Shift+Esc, which systemd-logind reads from the keyboard itself, so that it works while the desktop hangs. The
//!   first press pauses what holds the computer up, the second ends a paused program that keeps the memory, and a desktop that
//!   still does not answer goes back to the login screen (policy::step). At a locked screen, where anybody can press it, it
//!   only pauses. SIGUSR1 is the same as a press, for `ame system freeze-guard now` over SSH; SIGUSR2 resumes everything.
//!
//! It runs as the account, in the desktop's own slice, whose memory is kept from being swapped out. What is paused is written
//! to $XDG_RUNTIME_DIR/amethystora/freeze-guard first, and resumed when this program stops, however it does (the unit runs it
//! again as `amethystora-freeze-guard thaw`): a paused process does not even hear that it is asked to end.

mod cgroup;
mod policy;
mod text;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use gio::prelude::*;
use glib::variant::{ObjectPath, ToVariant};

use cgroup::{Kind, Reading, Tree};
use policy::{Short, Step};
use text::{tr, trf};

/// A quarter of two seconds, at which a desktop draws a few frames a second (measured in a virtual machine filled to the
/// brink). An account may only ask for whole multiples of two seconds
const TRIGGER: &[u8] = b"some 500000 2000000\0";
/// How long the programs are looked at before one is chosen
const LOOK: Duration = Duration::from_millis(1000);
/// How long the desktop has to answer before it counts as hanging
const ANSWER_MS: i32 = 5000;
/// Longer than the notification service, which only passes on to the desktop, waits for it (25 s)
const NOTIFY_MS: i32 = 30_000;
/// Between two tries to say that a program is paused
const AGAIN: Duration = Duration::from_secs(3);
/// The login service answers late on a computer that hardly moves, and nothing is done about a key without its answer
const LOGIN_MS: i32 = 10_000;
/// A press this long after the last one is a first press again
const IN_A_ROW: Duration = Duration::from_secs(30);
/// The login service says a key held down again and again, at the keyboard's own pace, or late and all at once
const HELD_DOWN: Duration = Duration::from_millis(1500);
/// How long nothing is paused by itself after a program was paused or resumed: pausing gives no memory back, so the desktop
/// still waits while it is read back in, and a person who resumes a program wants a moment to save
const RECOVER: Duration = Duration::from_secs(10);
/// The most programs paused without being asked
const MOST: usize = 4;

const LOGIN: &str = "org.freedesktop.login1";
/// The caller's own session, or its account's graphical one
const SESSION: &str = "/org/freedesktop/login1/session/auto";
const NOTIFY: &str = "org.freedesktop.Notifications";
const NOTIFY_PATH: &str = "/org/freedesktop/Notifications";

struct Paused {
    unit: String,
    summary: String,
    body: String,
    /// 0 until it is shown
    notification: Cell<u32>,
    /// Says when its last process ends, whoever ended it
    _events: Option<gio::FileMonitor>,
}

/// What the login service says of the account's session on the screen
#[derive(Default)]
struct Session {
    id: String,
    seat: String,
    active: bool,
    locked: bool,
    idle: bool,
}

struct Guard {
    tree: Tree,
    system: gio::DBusConnection,
    session: gio::DBusConnection,
    list: PathBuf,
    paused: RefCell<Vec<Paused>>,
    busy: Cell<bool>,
    /// A press that came while the programs were looked at without one, and whether it may end anything
    waiting: Cell<Option<bool>>,
    pressing: Cell<bool>,
    presses: Cell<u32>,
    last_press: Cell<Option<Instant>>,
    last_key: Cell<Option<Instant>>,
    last_change: Cell<Option<Instant>>,
    /// The last one in the log that is not to be paused, said once
    named: RefCell<String>,
    /// The notification that is not about a paused program, replaced by the next one
    said: Cell<u32>,
}

/// MemAvailable and MemTotal, in kB
fn meminfo() -> (u64, u64) {
    let text = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let field = |name| text.lines().find_map(|l| l.strip_prefix(name)?.split_whitespace().next()?.parse().ok()).unwrap_or(0);
    (field("MemAvailable:"), field("MemTotal:"))
}

/// What a person calls a program: its launcher's name, else its largest process's. Of another account only that it is one
fn name_of(tree: &Tree, unit: &str) -> String {
    if unit.starts_with('/') && unit.ends_with(".slice") && unit.contains("/user.slice/") {
        return tr("Another account");
    }
    let launcher = policy::app_id(unit).and_then(|id| {
        let file = glib::KeyFile::new();
        file.load_from_data_dirs(format!("applications/{id}.desktop"), glib::KeyFileFlags::NONE).ok()?;
        file.locale_string("Desktop Entry", "Name", None).ok().map(String::from)
    });
    let name = launcher.or_else(|| tree.largest_process(unit)).unwrap_or_else(|| tr("A program"));
    // A process names itself
    name.chars().filter(|c| !c.is_control()).take(60).collect()
}

impl Guard {
    // --- What is paused ---------------------------------------------------------------------------------------

    fn write_list(&self, more: Option<&str>) -> std::io::Result<()> {
        let paused = self.paused.borrow();
        let units: Vec<&str> = paused.iter().map(|p| p.unit.as_str()).chain(more).collect();
        if units.is_empty() {
            return fs::remove_file(&self.list);
        }
        fs::write(&self.list, units.join("\n") + "\n")
    }

    fn pause(self: &Rc<Self>, program: &Reading, short: Short) {
        let unit = program.unit.clone();
        // On the list first: one that is paused and on no list would stay so after a crash
        if let Err(error) = self.write_list(Some(&unit)).and_then(|()| self.tree.pause(&unit)) {
            eprintln!("{unit} could not be paused: {error}");
            let _ = self.write_list(None);
            return;
        }
        self.last_change.set(Some(Instant::now()));
        // Only now: the launcher's file may have to come from a disk that hardly answers
        let name = name_of(&self.tree, &unit);
        println!("paused {unit} ({name}, {}), short of {short:?}", policy::size(program.memory));
        let weak = Rc::downgrade(self);
        let gone = unit.clone();
        let events = gio::File::for_path(self.tree.events(&unit)).monitor_file(gio::FileMonitorFlags::NONE, gio::Cancellable::NONE).ok();
        if let Some(monitor) = &events {
            monitor.connect_changed(move |_, _, _, _| {
                if let Some(guard) = weak.upgrade().filter(|guard| !guard.tree.is_alive(&gone)) {
                    guard.forget(&gone);
                }
            });
        }
        let what = match short {
            Short::Memory => trf("It held {size} of memory, and the computer had almost stopped answering.", &[("size", &policy::size(program.memory))]),
            Short::Disk => tr("It kept the disk so busy that the computer had almost stopped answering."),
            Short::Processor => tr("It kept the processor so busy that the computer had almost stopped answering."),
        };
        let body = format!("{what} {}", tr("Resume lets it go on where it was. Force quit gives back what it holds, without saving."));
        let summary = trf("{name} is paused", &[("name", &name)]);
        self.paused.borrow_mut().push(Paused { unit: unit.clone(), summary, body, notification: Cell::new(0), _events: events });
        glib::spawn_future_local(self.clone().announce(unit));
        // All of this may have taken long, with the repeats of a key still held waiting to be heard
        self.last_key.set(Some(Instant::now()));
    }

    /// Says that a program is paused, until it is shown or no longer so: without its buttons it would stay paused
    async fn announce(self: Rc<Self>, unit: String) {
        loop {
            let words = self.paused.borrow().iter().find(|p| p.unit == unit).map(|p| (p.summary.clone(), p.body.clone()));
            let Some((summary, body)) = words else { return };
            // Asked first: one that is sent to a desktop that hangs comes up later, with buttons nobody listens to
            if self.desktop_answers().await {
                let id = self.notify(0, &summary, &body, &["resume", &tr("Resume"), "quit", &tr("Force quit")]).await;
                if id != 0 {
                    let taken = self.paused.borrow().iter().find(|p| p.unit == unit && p.notification.get() == 0).map(|p| p.notification.set(id));
                    if taken.is_none() {
                        self.close(id);
                    }
                    return;
                }
            }
            glib::timeout_future(AGAIN).await;
        }
    }

    /// The notification service is gone, and the buttons of what it showed with it
    fn announce_again(self: &Rc<Self>) {
        for paused in self.paused.borrow().iter().filter(|p| p.notification.replace(0) != 0) {
            glib::spawn_future_local(self.clone().announce(paused.unit.clone()));
        }
    }

    /// Off the list, and its notification with it
    fn forget(&self, unit: &str) {
        let Some(at) = self.paused.borrow().iter().position(|p| p.unit == unit) else { return };
        let gone = self.paused.borrow_mut().remove(at);
        self.close(gone.notification.get());
        let _ = self.write_list(None);
    }

    fn resume(&self, unit: &str) {
        println!("resumed {unit}");
        let _ = self.tree.resume(unit);
        self.last_change.set(Some(Instant::now()));
        self.forget(unit);
    }

    fn quit(&self, unit: &str) {
        println!("ended {unit}");
        if let Err(error) = self.tree.end(unit) {
            eprintln!("{unit} could not be ended: {error}");
        }
        // Whatever is left of it must not stay paused
        self.resume(unit);
    }

    fn resume_all(&self) {
        // Taken first: resuming one takes it off the list
        let units: Vec<String> = self.paused.borrow().iter().map(|p| p.unit.clone()).collect();
        units.iter().for_each(|unit| self.resume(unit));
    }

    // --- Notifications ----------------------------------------------------------------------------------------

    async fn notify(&self, replaces: u32, summary: &str, body: &str, actions: &[&str]) -> u32 {
        // One about a paused program stays until it is answered
        let (urgency, timeout) = if actions.is_empty() { (1u8, -1i32) } else { (2u8, 0i32) };
        // Resident: a click beside the buttons would close every one of them, and closing one resumes its program
        let hints = HashMap::from([("urgency", urgency.to_variant()), ("resident", (!actions.is_empty()).to_variant())]);
        let words = ("Amethystora", replaces, "dialog-warning-symbolic", summary, body, actions, hints, timeout);
        match self.session.call_future(Some(NOTIFY), NOTIFY_PATH, NOTIFY, "Notify", Some(&words.to_variant()), None, gio::DBusCallFlags::NONE, NOTIFY_MS).await {
            Ok(reply) => reply.child_value(0).get().unwrap_or(0),
            Err(error) => {
                eprintln!("could not say \"{summary}\": {error}");
                0
            }
        }
    }

    async fn say(&self, summary: &str, body: &str) {
        self.said.set(self.notify(self.said.get(), summary, body, &[]).await);
    }

    fn close(&self, id: u32) {
        if id != 0 {
            self.session.call(Some(NOTIFY), NOTIFY_PATH, NOTIFY, "CloseNotification", Some(&(id,).to_variant()), None, gio::DBusCallFlags::NONE, -1, gio::Cancellable::NONE, |_| {});
        }
    }

    /// A button, or the notification closed by hand, which is a no to pausing it
    fn answered(&self, signal: &str, words: &glib::Variant) {
        let id = words.child_value(0).get::<u32>().unwrap_or(0);
        let Some(unit) = self.paused.borrow().iter().find(|p| id != 0 && p.notification.get() == id).map(|p| p.unit.clone()) else { return };
        if signal == "ActionInvoked" && words.child_value(1).str() == Some("quit") {
            self.quit(&unit);
        } else {
            self.resume(&unit);
        }
    }

    // --- What the login service knows -------------------------------------------------------------------------

    async fn login(&self, wait_ms: i32) -> Option<Session> {
        let words = ("org.freedesktop.login1.Session",).to_variant();
        let reply = self.system.call_future(Some(LOGIN), SESSION, "org.freedesktop.DBus.Properties", "GetAll", Some(&words), None, gio::DBusCallFlags::NONE, wait_ms).await;
        let known = glib::VariantDict::new(Some(&reply.ok()?.child_value(0)));
        let is = |name| known.lookup::<bool>(name).ok().flatten();
        let (seat, _) = known.lookup::<(String, ObjectPath)>("Seat").ok()??;
        // One that is not said to be unlocked counts as locked
        let locked = is("LockedHint") != Some(false);
        Some(Session { id: known.lookup("Id").ok()??, seat, active: is("Active")?, locked, idle: is("IdleHint") == Some(true) })
    }

    /// Whether GNOME Shell's main loop still turns: only an answer that does not come says it does not. Not a Ping: GDBus answers
    /// that from a thread of its own, which goes on while the desktop hangs
    async fn desktop_answers(&self) -> bool {
        let words = ("org.gnome.Shell", "ShellVersion").to_variant();
        let flags = gio::DBusCallFlags::NO_AUTO_START;
        self.session.call_future(Some("org.gnome.Shell"), "/org/gnome/Shell", "org.freedesktop.DBus.Properties", "Get", Some(&words), None, flags, ANSWER_MS)
            .await
            .map_or_else(|error| !error.matches(gio::IOErrorEnum::TimedOut), |_| true)
    }

    async fn end_session(&self) {
        println!("the desktop does not answer: ending the session");
        let Some(session) = self.login(LOGIN_MS).await else {
            eprintln!("the session could not be found");
            return;
        };
        if let Err(error) = self.system.call_future(Some(LOGIN), "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "TerminateSession", Some(&(session.id,).to_variant()), None, gio::DBusCallFlags::NONE, LOGIN_MS).await {
            eprintln!("the session could not be ended: {error}");
        }
        // Paused programs do not hear that they are asked to end; before it they would hold the computer up again
        self.resume_all();
    }

    // --- What wakes it ----------------------------------------------------------------------------------------

    /// What the desktop waits for, and the program that takes the most of it
    async fn look(&self) -> (Option<Short>, Option<Reading>) {
        let (start, waited, before) = (Instant::now(), self.tree.waited(), self.tree.programs());
        glib::timeout_future(LOOK).await;
        let (seconds, short) = (start.elapsed().as_secs_f64(), policy::short(waited, self.tree.waited(), start.elapsed().as_secs_f64()));
        let after = self.tree.programs();
        let culprit = short.and_then(|short| policy::culprit(&before, &after, seconds, short, meminfo().1 * 1024).cloned());
        (short, culprit)
    }

    /// The kernel says the desktop waits for memory
    async fn relieve(self: Rc<Self>) {
        let (available, total) = meminfo();
        let recovering = self.last_change.get().is_some_and(|last| last.elapsed() < RECOVER);
        if self.busy.get() || recovering || self.paused.borrow().len() >= MOST || !policy::low_memory(available, total) {
            return;
        }
        self.busy.set(true);
        // Work left running overnight is not paused for a locked screen nobody looks at. Whoever comes back to it has to type a
        // password there
        let away = self.login(1000).await.is_some_and(|session| session.locked && session.idle);
        if !away && let (Some(Short::Memory), Some(program)) = self.look().await {
            if program.kind == Kind::App {
                self.pause(&program, Short::Memory);
                // A key pressed meanwhile asked for no more than this
                if self.waiting.take().is_some() {
                    self.presses.set(1);
                    self.last_press.set(Some(Instant::now()));
                }
            } else if self.named.replace(program.unit.clone()) != program.unit {
                println!("{} holds {} of memory, and is not to be paused", program.unit, policy::size(program.memory));
            }
        }
        self.busy.set(false);
        if let Some(may_end) = self.waiting.take() {
            self.press(may_end).await;
        }
    }

    /// Ctrl+Alt+Shift+Esc on a seat
    async fn key(self: Rc<Self>, seat: String) {
        let now = Instant::now();
        if self.last_key.replace(Some(now)).is_some_and(|last| now - last < HELD_DOWN) {
            return;
        }
        match self.login(LOGIN_MS).await {
            Some(session) if session.active && session.seat == seat => self.press(!session.locked).await,
            Some(_) => println!("the rescue key on {seat} was another session's"),
            // It may be another account's: better pressed again than answered by the wrong one
            None => eprintln!("the rescue key on {seat} was left alone: the login service does not say whose it is"),
        }
    }

    /// The rescue key. `may_end`: whether it may end a program or the session
    async fn press(self: Rc<Self>, may_end: bool) {
        if self.busy.replace(true) {
            // One that comes while the last is worked on was pressed before anything could be seen of it
            if !self.pressing.get() {
                self.waiting.set(Some(may_end));
            }
            return;
        }
        self.pressing.set(true);
        let row = if self.last_press.get().is_some_and(|last| last.elapsed() < IN_A_ROW) { self.presses.get() + 1 } else { 1 };
        // Asked at once, and waited for only when what the programs do does not settle it
        let answers = glib::spawn_future_local({
            let guard = self.clone();
            async move { guard.desktop_answers().await }
        });
        let (short, culprit) = self.look().await;
        let paused: Vec<Reading> = self.paused.borrow().iter().map(|p| self.tree.read(p.unit.clone(), Kind::App)).collect();
        let holder = policy::holder(&paused, culprit.as_ref(), meminfo().1 * 1024).filter(|_| short == Some(Short::Memory));
        let step = match policy::step(row, short.is_some(), false, holder.is_some(), may_end) {
            settled @ (Step::Pause | Step::ForceQuit) => settled,
            _ => policy::step(row, short.is_some(), answers.await.unwrap_or(false), holder.is_some(), may_end),
        };
        println!("rescue key, press {row}: short of {short:?}, {step:?}");
        // Presses at a locked screen do not count for whoever unlocks it
        self.presses.set(if step == Step::Fine || !may_end { 0 } else { row });
        self.last_press.set(Some(Instant::now()));
        self.last_key.set(Some(Instant::now()));
        self.pressing.set(false);
        self.busy.set(false);
        match (step, short, culprit) {
            // Pausing an app would not help
            (Step::Pause, _, Some(program)) if program.kind != Kind::App => {
                let name = name_of(&self.tree, &program.unit);
                let place = [("place", program.unit.rsplit('/').next().unwrap_or_default())];
                let why = if program.kind == Kind::Ours {
                    trf("It is not an app that can be paused ({place}), so nothing was paused. You can stop it in a terminal.", &place)
                } else {
                    trf("It is not one of your apps ({place}), so nothing was paused. An administrator can stop it.", &place)
                };
                self.say(&trf("{name} holds up the computer", &[("name", &name)]), &why).await;
            }
            (Step::Pause, Some(short), Some(program)) => self.pause(&program, short),
            (Step::Pause, ..) => self.say(&tr("The computer is busy"), &tr("No single program holds it up, so nothing was paused.")).await,
            (Step::ForceQuit, ..) => holder.iter().for_each(|program| self.quit(&program.unit)),
            (Step::EndSession, ..) => self.end_session().await,
            (Step::Fine, ..) => self.say(&tr("The computer is answering"), &tr("Nothing holds it up, so nothing was paused. Super+Ctrl+Shift+Esc lists your apps, to force quit one.")).await,
            (Step::Wait, ..) => {}
        }
    }
}

/// Resumes what a guard that is gone left paused
fn thaw(tree: &Tree, list: &Path) {
    for unit in fs::read_to_string(list).unwrap_or_default().lines().filter(|unit| !unit.starts_with('/') && !unit.split('/').any(|part| part == "..")) {
        let _ = tree.resume(unit);
    }
    let _ = fs::remove_file(list);
}

/// Asks the kernel to say when the desktop waits for memory; the file stays open for as long as that is wanted
fn watch_pressure(tree: &Tree) -> std::io::Result<fs::File> {
    let mut file = fs::OpenOptions::new().read(true).write(true).custom_flags(libc::O_NONBLOCK).open(tree.session_pressure())?;
    file.write_all(TRIGGER)?;
    Ok(file)
}

fn main() -> glib::ExitCode {
    // SAFETY: setlocale with an empty string reads the environment; nothing else is running yet
    unsafe {
        libc::setlocale(libc::LC_ALL, c"".as_ptr());
    }
    let main_loop = glib::MainLoop::new(None, false);
    let Some(tree) = Tree::own() else {
        eprintln!("amethystora-freeze-guard runs in a session (amethystora-freeze-guard.service)");
        return glib::ExitCode::from(78);
    };
    let folder = glib::user_runtime_dir().join("amethystora");
    let _ = fs::create_dir_all(&folder);
    let list = folder.join("freeze-guard");
    thaw(&tree, &list);
    // What the unit runs once the guard stopped, whatever stopped it (ExecStopPost)
    if std::env::args().nth(1).as_deref() == Some("thaw") {
        return glib::ExitCode::SUCCESS;
    }
    let bus = |kind| gio::bus_get_sync(kind, gio::Cancellable::NONE);
    let (system, session) = match (bus(gio::BusType::System), bus(gio::BusType::Session)) {
        (Ok(system), Ok(session)) => (system, session),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("no bus: {error}");
            return glib::ExitCode::FAILURE;
        }
    };
    let pressure = watch_pressure(&tree);
    let guard = Rc::new(Guard { tree, system, session, list, paused: RefCell::default(), busy: Cell::default(), waiting: Cell::default(), pressing: Cell::default(), presses: Cell::default(), last_press: Cell::default(), last_key: Cell::default(), last_change: Cell::default(), named: RefCell::default(), said: Cell::default() });

    match &pressure {
        Ok(file) => {
            let guard = guard.clone();
            glib_unix::unix_fd_add_local(file.as_raw_fd(), glib::IOCondition::PRI, move |_, condition| {
                // Without this it would be woken for good
                if condition.intersects(glib::IOCondition::ERR | glib::IOCondition::HUP | glib::IOCondition::NVAL) {
                    eprintln!("the kernel no longer says when the desktop waits for memory");
                    return glib::ControlFlow::Break;
                }
                glib::spawn_future_local(guard.clone().relieve());
                glib::ControlFlow::Continue
            });
        }
        // The key still works
        Err(error) => eprintln!("the kernel does not say when the desktop waits for memory: {error}"),
    }
    let mut subscriptions = Vec::new();
    #[allow(deprecated)] // as the phone link's: the stream form would need the program to poll it
    {
        let on = guard.clone();
        subscriptions.push(guard.system.signal_subscribe(Some(LOGIN), Some("org.freedesktop.login1.Manager"), Some("SecureAttentionKey"), Some("/org/freedesktop/login1"), None, gio::DBusSignalFlags::NONE, move |_, _, _, _, _, words| {
            if let Some(seat) = words.child_value(0).get() {
                glib::spawn_future_local(on.clone().key(seat));
            }
        }));
        let on = guard.clone();
        subscriptions.push(guard.session.signal_subscribe(Some("org.freedesktop.DBus"), Some("org.freedesktop.DBus"), Some("NameOwnerChanged"), Some("/org/freedesktop/DBus"), Some(NOTIFY), gio::DBusSignalFlags::NONE, move |_, _, _, _, _, words| {
            // Gone, or another in its place
            if words.child_value(1).str() != Some("") {
                on.announce_again();
            }
        }));
        for signal in ["ActionInvoked", "NotificationClosed"] {
            let on = guard.clone();
            subscriptions.push(guard.session.signal_subscribe(Some(NOTIFY), Some(NOTIFY), Some(signal), Some(NOTIFY_PATH), None, gio::DBusSignalFlags::NONE, move |_, _, _, _, signal, words| on.answered(signal, words)));
        }
    }
    let on = guard.clone();
    glib_unix::unix_signal_add_local(libc::SIGUSR1, move || {
        glib::spawn_future_local(on.clone().press(true));
        glib::ControlFlow::Continue
    });
    let on = guard.clone();
    glib_unix::unix_signal_add_local(libc::SIGUSR2, move || {
        on.resume_all();
        glib::ControlFlow::Continue
    });
    for signal in [libc::SIGTERM, libc::SIGINT] {
        let quit = main_loop.clone();
        glib_unix::unix_signal_add_local(signal, move || {
            quit.quit();
            glib::ControlFlow::Continue
        });
    }
    main_loop.run();
    guard.resume_all();
    // Else the notifications just closed would stay, with buttons nobody listens to
    let _ = guard.session.flush_sync(gio::Cancellable::NONE);
    drop(subscriptions);
    glib::ExitCode::SUCCESS
}
