//! Safe room (`amethystora-plans/everybody/PLAN-safe-room.md`): a browser under an account and on a screen of its own, for files no other
//! program of the person's may read. One program with two faces: the page on the desktop that opens the room, and the panel inside it.

mod browser;
mod desk;
mod files;
mod link;
mod managers;
mod offer;
mod panel;
mod read;

use amethystora_ui::adw::prelude::*;
use amethystora_ui::{glib, gtk, t, ui};

pub fn main() -> glib::ExitCode {
    if std::env::args().nth(1).as_deref() != Some("--inside") {
        // It holds no secret, and the file chooser's portal has to be able to look at it
        return desk::main();
    }
    // SAFETY: a plain call before any thread exists. The browser runs under the same account and may not read this one's memory, and
    // none of it goes to a core file. The room's unit sees to those of the programs started here, which a limit of 0 would not.
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) };
    panel::main()
}

/// What the service cannot keep from the person's other programs
fn warning_words(warning: &str) -> Option<String> {
    match warning {
        "input-group" => Some(t!("Your account is in the group “input”, so every program you run can read all keyboards, in the room too.")),
        "docker-group" => Some(t!("Your account is in the group “docker”, so every program you run can act as root, and root can read the room.")),
        "virtual-keyboard" => Some(t!("A program has made a keyboard or mouse of its own, as programs that change keys do. It could type in the room, and read what you type.")),
        "keyboard-channel" => Some(t!("A program on your desktop may still read a keyboard here, since it could not be connected again. Unplug the keyboard and plug it back in before you type a password.")),
        "security-key" => Some(t!("A program on your desktop may still reach your security key, since it could not be connected again. Unplug the key and plug it back in before you use it.")),
        "new-keyboard" => Some(t!("A keyboard or mouse was connected while this room was open. If that was not you, type nothing more and close the room.")),
        _ => None,
    }
}

/// A button of ours, its words in the middle however wide it is
fn button(text: &str, classes: &[&str], on_click: impl Fn() + 'static) -> gtk::Button {
    let button = ui::button(text, None, classes, on_click);
    button.add_css_class("btn");
    if let Some(content) = button.child() {
        content.set_halign(gtk::Align::Center);
    }
    button
}
