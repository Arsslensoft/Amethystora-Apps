//! Words: the program's own sentences through gettext (text domain `amethystora`, the catalogs of the shell programs), the
//! English being the key. A phone's name and a folder's files are somebody else's text: `clean` before it is shown.

use std::ffi::{CStr, CString, c_char};

unsafe extern "C" {
    fn dgettext(domain: *const c_char, msgid: *const c_char) -> *const c_char;
}

pub fn tr(msgid: &str) -> String {
    let (Ok(domain), Ok(id)) = (CString::new("amethystora"), CString::new(msgid)) else {
        return msgid.to_string();
    };
    // SAFETY: both are NUL-terminated; dgettext returns the msgid itself or a string of the catalog, which lives as long as the program
    unsafe {
        CStr::from_ptr(dgettext(domain.as_ptr(), id.as_ptr()))
            .to_string_lossy()
            .into_owned()
    }
}

/// `tr` with `{name}` placeholders filled in, each value put in once as it is
pub fn trf(msgid: &str, values: &[(&str, &str)]) -> String {
    let mut out = tr(msgid);
    for (name, value) in values {
        out = out.replacen(&format!("{{{name}}}"), value, 1);
    }
    out
}

/// Somebody else's text as a terminal can show it: no control character, no mark that turns text round, at most 60 characters
pub fn clean(text: &str) -> String {
    let text: String = text
        .chars()
        .filter(|c| !c.is_control() && !matches!(*c as u32, 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0xfeff))
        .take(60)
        .collect();
    if text.trim().is_empty() {
        "?".to_string()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn somebody_elses_text_is_made_plain() {
        assert_eq!(super::clean("Sam\u{1b}[31m\u{202e}phone\n"), "Sam[31mphone");
        assert_eq!(super::clean("\u{9b}"), "?");
    }
}
