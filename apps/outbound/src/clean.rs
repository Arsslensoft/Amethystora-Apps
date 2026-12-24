//! Text somebody else wrote (an app's name, a program's path, a host name), made safe to store and show: the rules of
//! amethystora-security-text, without starting a program for every connection.

/// One line of at most `most` characters: no control characters, no marks that turn text around or hide in it
pub fn text(value: &str, most: usize) -> String {
    let line: String = value
        .chars()
        .map(|c| if c.is_whitespace() || matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}') { ' ' } else { c })
        .filter(|&c| !c.is_control() && !matches!(c, '\u{61c}' | '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'))
        .collect();
    let line = line.split(' ').filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
    if line.chars().count() <= most {
        return line;
    }
    let mut cut: String = line.chars().take(most.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

/// A name as DNS writes it, lower-cased, or None for anything else (which is then shown as its address)
pub fn host(value: &str) -> Option<String> {
    let name = value.strip_suffix('.').unwrap_or(value);
    let fits = !name.is_empty() && name.len() <= 253 && !name.starts_with(['-', '.']) && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    fits.then(|| name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_that_acts_or_hides_survives() {
        assert_eq!(text("a\x1b[31mb\nc\u{202e}d\u{200b}e\u{9b}f\u{2028}g", 60), "a[31mb cdef g");
        assert_eq!(text(&"x".repeat(500), 10), format!("{}…", "x".repeat(9)));
        assert_eq!(text("  Firefox  \t Web ", 60), "Firefox Web");
    }

    #[test]
    fn a_host_is_a_dns_name_or_nothing() {
        assert_eq!(host("Example.ORG.").as_deref(), Some("example.org"));
        for bad in ["", ".", "-x", "a b", "a\n", "пример.рф", "<b>", &"a".repeat(254)] {
            assert_eq!(host(bad), None, "{bad}");
        }
    }
}
