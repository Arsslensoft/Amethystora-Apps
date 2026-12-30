//! The room's browser: Firefox with a profile made for this room, in memory. What it opens is written in the profile and not on its
//! command line, which every account can read.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use amethystora_ui::{i18n, t};

use crate::managers::{Manager, MANAGERS};

pub const FIREFOX: &str = "/usr/bin/firefox";
/// The settings that are the same for every room
const SETTINGS: &str = "/usr/share/amethystora/safe-room/user.js";

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The page with every manager, opened beside the one chosen
fn start_page() -> String {
    let mut page = format!(
        "<!doctype html><html lang=\"{language}\" dir=\"{direction}\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>{title}</title>\
         <style>:root{{color-scheme:light dark}}body{{font:16px/1.6 system-ui,sans-serif;max-width:36em;margin:3em auto;padding:0 1em}}li{{margin:.4em 0}}</style></head><body><h1>{title}</h1><p>{text}</p><ul>",
        title = escaped(&t!("Safe room")),
        language = escaped(&i18n::with(|i18n| i18n.lang.clone())),
        direction = if i18n::is_rtl_now() { "rtl" } else { "ltr" },
        text = escaped(&t!("Open the password manager you are moving from, or the one you are moving to.")),
    );
    for manager in MANAGERS {
        page.push_str(&format!("<li><a href=\"{}\" rel=\"noreferrer\">{}</a></li>", manager.address, escaped(manager.name)));
    }
    page.push_str("</ul></body></html>");
    page
}

/// Makes the profile, and gives its folder
pub fn prepare(home: &Path, files: &Path, manager: Option<&Manager>) -> io::Result<PathBuf> {
    let profile = home.join("profile");
    fs::create_dir_all(&profile)?;
    let start = home.join("start.html");
    fs::write(&start, start_page())?;
    let start = format!("file://{}", start.display());
    let opened = manager.map_or(start.clone(), |manager| format!("{}|{start}", manager.address));
    let mut settings = fs::read_to_string(SETTINGS).unwrap_or_default();
    for (name, value) in [("browser.startup.homepage", opened), ("browser.download.dir", files.display().to_string())] {
        settings.push_str(&format!("user_pref({}, {});\n", serde_json::to_string(name)?, serde_json::to_string(&value)?));
    }
    fs::write(profile.join("user.js"), settings)?;
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_opens_the_manager_and_the_page_with_the_others() {
        let home = std::env::temp_dir().join(format!("safe-room-browser-{}", std::process::id()));
        let profile = prepare(&home, &home.join("Files"), crate::managers::of("nordpass")).unwrap();
        let settings = fs::read_to_string(profile.join("user.js")).unwrap();
        assert!(settings.contains(&format!("user_pref(\"browser.startup.homepage\", \"https://app.nordpass.com/|file://{}/start.html\");", home.display())), "{settings}");
        let page = fs::read_to_string(home.join("start.html")).unwrap();
        assert!(MANAGERS.iter().all(|manager| page.contains(manager.address)));
        fs::remove_dir_all(&home).unwrap();
    }
}
