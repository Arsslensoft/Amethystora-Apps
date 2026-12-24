//! Set up with your phone (R9-14, plans/ui-ideas/r8-r9/spec-movein.md): the phone's own Wi-Fi share code, held to the camera, joins its
//! network; then a page this computer serves for a few minutes on that network takes the phone's language and time zone.
//!
//! Nothing runs until the window is opened, and it all ends with it: the camera's helper, the page's server and the firewall's rule are
//! each dropped when the window closes (or the page's ten minutes are up). The network's password goes from the code to NetworkManager
//! in one call and into its own store; it is shown nowhere, written nowhere and never put on a command line. Nothing leaves this
//! computer to any server: the phone reaches the page on the local network, with a token that is made for the one session.

mod network;
mod qrdraw;
pub mod serve;

use std::cell::{Cell, RefCell};
use std::net::TcpListener;
use std::rc::{Rc, Weak};

use amethystora_qr::wifi::{self, Refused, Security, WifiCode};
use amethystora_qr::{Camera, Seen};
use amethystora_ui::adw::prelude::*;
use amethystora_ui::app::{self, App, Shell, Spec};
use amethystora_ui::{frame, gdk, gio, glib, gtk, t, ui};

/// The name this program is started as, which the camera's helper is started under too
const NAME: &str = "amethystora-phone-setup";

pub fn main() -> glib::ExitCode {
    // The camera's helper is this program again: it asks the portal and becomes the camera's pipeline, and no window opens
    if let Some(code) = amethystora_qr::helper("amethystora_phone_setup") {
        return code;
    }
    app::run(Spec { name: "phone-setup", id: "org.amethystora.PhoneSetup", css: include_str!("phone-setup.css"), width: 700, height: 680, min_width: 520, min_height: 560 }, Setup::new)
}

/// What the page's server tells the window, from its own thread
enum Event {
    Chosen(serve::Chosen),
    Ended,
}

thread_local! {
    static HEARD: RefCell<Option<Rc<dyn Fn(Event)>>> = const { RefCell::new(None) };
}

fn tell(event: Event) {
    glib::MainContext::default().invoke(move || {
        let heard = HEARD.with(|heard| heard.borrow().clone());
        if let Some(heard) = heard {
            heard(event);
        }
    });
}

pub struct Setup {
    me: Weak<Setup>,
    shell: Rc<Shell>,
    stack: gtk::Stack,
    preview: gtk::Picture,
    wifi_said: gtk::Label,
    wifi_buttons: gtk::Box,
    language: gtk::Box,
    done_said: gtk::Label,
    camera: RefCell<Option<Camera>>,
    pending: RefCell<Option<WifiCode>>,
    hold: RefCell<Option<network::Hold>>,
    server: RefCell<Option<serve::Server>>,
    chosen: RefCell<Option<serve::Chosen>>,
    /// Which time the page was opened, so that a timer of an earlier one closes nothing
    page: Cell<u32>,
}

impl App for Setup {
    fn open(&self, _args: &[String]) {
        self.shell.window.present();
    }
}

fn page(title: &str) -> gtk::Box {
    let column = ui::vbox(14, &["page"]);
    column.append(&ui::label(title, &["h1"]));
    column
}

impl Setup {
    fn new(shell: Rc<Shell>) -> Rc<Setup> {
        shell.window.set_title(Some(&t!("Set up with your phone")));
        let stack = gtk::Stack::new();

        let wifi_page = page(&t!("Wi-Fi from your phone"));
        wifi_page.append(&ui::label(&t!("On your phone, open the Wi-Fi network you are on and choose Share: it shows a code. Hold it up to this computer's camera. Nothing you type, and no app on the phone."), &["lead"]));
        let preview = gtk::Picture::builder().content_fit(gtk::ContentFit::Contain).hexpand(true).vexpand(true).build();
        preview.add_css_class("preview");
        preview.update_property(&[gtk::accessible::Property::Label(&t!("What the camera sees"))]);
        wifi_page.append(&preview);
        let wifi_said = ui::label("", &["note"]);
        wifi_said.set_selectable(false);
        wifi_page.append(&wifi_said);
        let wifi_buttons = ui::hbox(8, &[]);
        wifi_page.append(&wifi_buttons);
        stack.add_named(&wifi_page, Some("wifi"));

        let language = page(&t!("Language and time"));
        stack.add_named(&language, Some("language"));

        let done = page(&t!("Done"));
        let done_said = ui::label("", &["lead"]);
        done.append(&done_said);
        stack.add_named(&done, Some("done"));

        let top = ui::hbox(0, &["topbar"]);
        let filler = ui::hbox(0, &[]);
        filler.set_hexpand(true);
        top.append(&filler);
        top.append(&frame::controls());
        let main = ui::vbox(0, &["main"]);
        main.append(&top);
        main.append(&stack);
        shell.window.set_content(Some(&main));

        let this = Rc::new_cyclic(|me: &Weak<Setup>| Setup {
            me: me.clone(),
            shell: shell.clone(),
            stack,
            preview,
            wifi_said,
            wifi_buttons,
            language: language.clone(),
            done_said,
            camera: RefCell::new(None),
            pending: RefCell::new(None),
            hold: RefCell::new(None),
            server: RefCell::new(None),
            chosen: RefCell::new(None),
            page: Cell::new(0),
        });
        let me = this.me.clone();
        shell.window.connect_close_request(move |_| {
            if let Some(this) = me.upgrade() {
                this.stop();
            }
            glib::Propagation::Proceed
        });
        this.look_again();
        this
    }

    /// Everything that runs for the window is put away: the camera, the page and the firewall's rule
    fn stop(&self) {
        self.camera.take();
        self.server.take();
        self.hold.take();
        self.pending.take();
        HEARD.with(|heard| heard.borrow_mut().take());
        self.page.set(self.page.get().wrapping_add(1));
    }

    fn say(&self, text: &str, problem: bool) {
        if self.wifi_said.text() != text {
            self.wifi_said.set_text(text);
        }
        if problem {
            self.wifi_said.add_css_class("problem");
        } else {
            self.wifi_said.remove_css_class("problem");
        }
    }

    fn buttons(&self, buttons: Vec<gtk::Button>) {
        ui::clear(&self.wifi_buttons);
        for button in buttons {
            self.wifi_buttons.append(&button);
        }
    }

    // --- Wi-Fi -------------------------------------------------------------------------------------------------------------------------

    /// The camera, and the page asking for the code
    fn look_again(&self) {
        self.pending.take();
        self.stack.set_visible_child_name("wifi");
        self.say(&t!("Waiting for the code…"), false);
        let me = self.me.clone();
        self.buttons(vec![ui::button(&t!("Skip: this computer is on a network already"), None, &["quiet"], move || {
            if let Some(this) = me.upgrade() {
                this.camera.take();
                this.show_language();
            }
        })]);
        if self.camera.borrow().is_some() {
            return;
        }
        let me = self.me.clone();
        let started = amethystora_qr::helper_command(NAME, "--portal-camera").and_then(|command| {
            amethystora_qr::camera(command, move |seen| {
                if let Some(this) = me.upgrade() {
                    this.seen(seen);
                }
            })
        });
        match started {
            Some(camera) => *self.camera.borrow_mut() = Some(camera),
            None => self.say(&t!("The camera could not be started."), true),
        }
    }

    fn seen(&self, seen: Seen) {
        match seen {
            Seen::Frame(frame) => {
                let bytes = glib::Bytes::from_owned(frame.grey);
                let texture = gdk::MemoryTexture::new(amethystora_qr::CAMERA_WIDTH as i32, amethystora_qr::CAMERA_HEIGHT as i32, gdk::MemoryFormat::G8, &bytes, amethystora_qr::CAMERA_WIDTH);
                self.preview.set_paintable(Some(&texture));
            }
            Seen::Code(text) => match wifi::parse(&text) {
                Ok(code) => {
                    self.camera.take();
                    self.confirm(code);
                }
                Err(Refused::NotWifi) => self.say(&t!("That is not a Wi-Fi code. On the phone, open the network and choose Share."), false),
                Err(Refused::Unsupported) => self.say(&t!("That network is one this cannot join (it needs a login of its own, or uses an old kind of protection)."), true),
                Err(Refused::Malformed) => self.say(&t!("That Wi-Fi code is not complete. Try the phone's Share again."), true),
            },
            Seen::Stopped => {
                self.camera.take();
                self.say(&t!("The camera stopped, or this computer has none."), true);
                let me = self.me.clone();
                self.buttons(vec![
                    ui::button(&t!("Try again"), None, &["primary"], move || {
                        if let Some(this) = me.upgrade() {
                            this.look_again();
                        }
                    }),
                    self.skip_button(),
                ]);
            }
        }
    }

    fn skip_button(&self) -> gtk::Button {
        let me = self.me.clone();
        ui::button(&t!("Skip: this computer is on a network already"), None, &["quiet"], move || {
            if let Some(this) = me.upgrade() {
                this.show_language();
            }
        })
    }

    /// A code was read: the network is named, and nothing is joined until the person says
    fn confirm(&self, code: WifiCode) {
        let open = code.security == Security::Open;
        let mut text = t!("Join “{name}”?", name = code.ssid.as_str());
        if open {
            text.push(' ');
            text.push_str(&t!("It has no password, so what you do on it can be seen by others."));
        }
        self.say(&text, false);
        *self.pending.borrow_mut() = Some(code);
        let (me, other) = (self.me.clone(), self.me.clone());
        self.buttons(vec![
            ui::button(&t!("Join"), None, &["primary"], move || {
                if let Some(this) = me.upgrade() {
                    this.join();
                }
            }),
            ui::button(&t!("Look again"), None, &["quiet"], move || {
                if let Some(this) = other.upgrade() {
                    this.look_again();
                }
            }),
        ]);
    }

    fn join(&self) {
        let Some(code) = self.pending.take() else { return };
        self.say(&t!("Joining “{name}”…", name = code.ssid.as_str()), false);
        self.buttons(Vec::new());
        let me = self.me.clone();
        // The program stays until the join is over, even if its window is closed: a profile made for a network that did not connect is
        // deleted by the join itself, which must be let finish
        let hold = self.shell.app.hold();
        glib::spawn_future_local(async move {
            let _hold = hold;
            let result = gio::spawn_blocking(move || network::join(&code)).await.unwrap_or(Err(network::JoinError::Failed));
            let Some(this) = me.upgrade() else { return };
            match result {
                Ok(()) => this.show_language(),
                Err(error) => {
                    let text = match error {
                        network::JoinError::NoWifi => t!("This computer has no Wi-Fi to join with."),
                        network::JoinError::Refused => t!("The system would not add that network: it asks for an administrator for that."),
                        network::JoinError::Failed => t!("It did not connect: the password may be wrong, or the network out of range."),
                    };
                    this.say(&text, true);
                    let again = this.me.clone();
                    this.buttons(vec![ui::button(&t!("Try again"), None, &["primary"], move || {
                        if let Some(this) = again.upgrade() {
                            this.look_again();
                        }
                    })]);
                }
            }
        });
    }

    // --- The page ----------------------------------------------------------------------------------------------------------------------

    fn language_page(&self, parts: Vec<gtk::Widget>) {
        // The title stays; the rest is what the page has to say now
        while let Some(last) = self.language.last_child() {
            if self.language.first_child().is_some_and(|first| first == last) {
                break;
            }
            self.language.remove(&last);
        }
        for part in parts {
            self.language.append(&part);
        }
    }

    fn show_language(&self) {
        self.camera.take();
        self.stack.set_visible_child_name("language");
        self.server.take();
        self.hold.take();
        self.chosen.take();
        self.language_page(vec![ui::label(&t!("Getting this computer ready. You may be asked for your password, to let the phone in on this network for a few minutes."), &["lead"]).upcast()]);
        let me = self.me.clone();
        glib::spawn_future_local(async move {
            let prepared = gio::spawn_blocking(prepare).await.ok().flatten();
            let Some(this) = me.upgrade() else { return };
            match prepared {
                Some(prepared) => this.serving(prepared),
                None => this.problem(&t!("The page could not be opened. Is this computer on a network, and was the password right?")),
            }
        });
    }

    fn problem(&self, text: &str) {
        let me = self.me.clone();
        self.language_page(vec![
            ui::label(text, &["problem"]).upcast(),
            ui::button(&t!("Try again"), None, &["primary"], move || {
                if let Some(this) = me.upgrade() {
                    this.show_language();
                }
            })
            .upcast(),
        ]);
    }

    fn serving(&self, prepared: Prepared) {
        let Prepared { hold, listener, token, lists, address } = prepared;
        let url = format!("http://{address}:{}/{token}/", network::PAGE_PORT);
        let me = self.me.clone();
        let on_chosen = move |chosen| tell(Event::Chosen(chosen));
        let Some(server) = serve::serve(listener, serve::State::new(token, lists), on_chosen, || tell(Event::Ended)) else {
            return self.problem(&t!("The page could not be opened."));
        };
        *self.hold.borrow_mut() = Some(hold);
        *self.server.borrow_mut() = Some(server);
        HEARD.with(|heard| {
            heard.replace(Some(Rc::new(move |event| {
                if let Some(this) = me.upgrade() {
                    this.heard(event);
                }
            })));
        });
        // The page is open for ten minutes at most, and a timer of an earlier page closes nothing
        let (open, me) = (self.page.get().wrapping_add(1), self.me.clone());
        self.page.set(open);
        glib::timeout_add_seconds_local_once(network::PAGE_OPEN.as_secs() as u32, move || {
            if let Some(this) = me.upgrade() {
                if this.page.get() == open && this.server.borrow().is_some() {
                    this.server.take();
                    this.hold.take();
                    this.problem(&t!("The page was closed after ten minutes."));
                }
            }
        });
        let area = gtk::DrawingArea::builder().content_width(264).content_height(264).halign(gtk::Align::Center).build();
        area.add_css_class("code-box");
        area.update_property(&[gtk::accessible::Property::Label(&t!("A code for the phone's camera"))]);
        let modules: Rc<RefCell<Option<qrdraw::Modules>>> = Rc::default();
        let drawn = modules.clone();
        area.set_draw_func(move |_, cr, width, height| {
            cr.set_source_rgb(1.0, 1.0, 1.0);
            let _ = cr.paint();
            let Some(modules) = &*drawn.borrow() else { return };
            let cell = (f64::from(width.min(height)) / modules.side() as f64).floor().max(1.0);
            let (left, top) = ((f64::from(width) - cell * modules.side() as f64) / 2.0, (f64::from(height) - cell * modules.side() as f64) / 2.0);
            cr.set_source_rgb(0.0, 0.0, 0.0);
            for row in 0..modules.side() {
                for column in 0..modules.side() {
                    if modules.dark(column, row) {
                        cr.rectangle(left + column as f64 * cell, top + row as f64 * cell, cell, cell);
                    }
                }
            }
            let _ = cr.fill();
        });
        let (me, close) = (self.me.clone(), self.me.clone());
        let address_label = ui::label(&url, &["big"]);
        address_label.set_selectable(true);
        self.language_page(vec![
            ui::label(&t!("On the phone, scan this with the camera: a page on this computer takes the phone's language and time zone, over your own network, and closes by itself. Use it on a network you trust: the page's address travels unencrypted."), &["lead"]).upcast(),
            area.clone().upcast(),
            ui::label(&t!("Or type this into the phone's browser:"), &["note"]).upcast(),
            address_label.upcast(),
            ui::button(&t!("Close the page"), None, &["quiet"], move || {
                if let Some(this) = close.upgrade() {
                    this.server.take();
                    this.hold.take();
                    this.finish(&t!("The page is closed. Nothing was changed."));
                }
            })
            .upcast(),
        ]);
        glib::spawn_future_local(async move {
            let encoded = gio::spawn_blocking(move || qrdraw::Modules::encode(&url)).await.ok().flatten();
            if me.upgrade().is_some() {
                *modules.borrow_mut() = encoded;
                area.queue_draw();
            }
        });
    }

    /// The phone answered, or the page ended
    fn heard(&self, event: Event) {
        match event {
            Event::Chosen(chosen) => {
                // The page is done: nothing else is let in
                self.server.take();
                self.hold.take();
                let mut said = vec![t!("From {address}", address = chosen.from.to_string())];
                if let Some(locale) = &chosen.locale {
                    said.push(t!("Language: {language}", language = locale.as_str()));
                }
                if let Some(zone) = &chosen.zone {
                    said.push(t!("Time zone: {zone}", zone = zone.as_str()));
                }
                *self.chosen.borrow_mut() = Some(chosen);
                let (me, other) = (self.me.clone(), self.me.clone());
                self.language_page(vec![
                    ui::label(&t!("Your phone sent:"), &["lead"]).upcast(),
                    ui::label(&said.join("\n"), &["big"]).upcast(),
                    ui::button(&t!("Use these"), None, &["primary"], move || {
                        if let Some(this) = me.upgrade() {
                            this.apply();
                        }
                    })
                    .upcast(),
                    ui::button(&t!("Not now"), None, &["quiet"], move || {
                        if let Some(this) = other.upgrade() {
                            this.finish(&t!("Nothing was changed."));
                        }
                    })
                    .upcast(),
                ]);
            }
            Event::Ended => {
                if self.chosen.borrow().is_none() && self.server.borrow().is_some() {
                    self.server.take();
                    self.hold.take();
                    self.problem(&t!("The page was closed after too many wrong requests."));
                }
            }
        }
    }

    fn apply(&self) {
        let Some(chosen) = self.chosen.take() else { return };
        self.language_page(vec![ui::label(&t!("Setting them…"), &["lead"]).upcast()]);
        let me = self.me.clone();
        glib::spawn_future_local(async move {
            let done = gio::spawn_blocking(move || {
                (chosen.locale.as_deref().map(|l| (l.to_string(), network::set_language(l))), chosen.zone.as_deref().map(|z| (z.to_string(), network::set_zone(z))))
            })
            .await
            .unwrap_or((None, None));
            let Some(this) = me.upgrade() else { return };
            let mut said = Vec::new();
            match done.0 {
                Some((locale, true)) => said.push(t!("Language set to {language}. It takes effect the next time you log in.", language = locale)),
                Some((_, false)) => said.push(t!("The language could not be set.")),
                None => {}
            }
            match done.1 {
                Some((zone, true)) => said.push(t!("Time zone set to {zone}.", zone = zone)),
                Some((_, false)) => said.push(t!("The time zone could not be set.")),
                None => {}
            }
            this.finish(&said.join("\n"));
        });
    }

    fn finish(&self, text: &str) {
        self.done_said.set_text(text);
        self.stack.set_visible_child_name("done");
    }
}

/// What the page needs, made off the window's thread
struct Prepared {
    hold: network::Hold,
    listener: TcpListener,
    token: String,
    lists: serve::Lists,
    address: std::net::Ipv4Addr,
}

fn prepare() -> Option<Prepared> {
    let address = network::address()?;
    // The firewall opens for this one port, after a password if the system asks; then the page listens on the one address, never on all
    let hold = network::hold_port()?;
    let listener = TcpListener::bind((address, network::PAGE_PORT)).ok()?;
    Some(Prepared { hold, listener, token: serve::token()?, lists: network::lists(), address })
}
