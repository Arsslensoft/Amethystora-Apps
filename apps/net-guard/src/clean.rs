//! Makes a network's name, a host name or anything else somebody else wrote safe to keep, say or show, the way
//! amethystora-security-text does: no control character (C1 too), no mark that turns text around, one line, cut short.

/// One line of at most `max` characters
pub fn clean(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    for c in text.chars() {
        let c = match c {
            '\t' | '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}' => ' ',
            c if c.is_control() => continue,
            '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{61c}' => continue,
            // A link in a notice, which GNOME makes of scheme:// and the like, is nothing a network should write
            '\\' => '/',
            c => c,
        };
        if count == max {
            out.push('…');
            break;
        }
        out.push(c);
        count += 1;
    }
    out
}

/// A network's name from the bytes the air carries (an SSID is any 32 bytes)
pub fn name(bytes: &[u8]) -> String {
    clean(&String::from_utf8_lossy(&bytes[..bytes.len().min(64)]), 32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_that_acts_survives() {
        assert_eq!(clean("a\x1b[31mb\x07c\u{9b}d", 99), "a[31mbcd");
        assert_eq!(clean("x\ny\tz\u{2028}w", 99), "x y z w");
        assert_eq!(clean("abc\u{202e}fdp.exe\u{2066}", 99), "abcfdp.exe");
        assert_eq!(clean("a\\x1b", 99), "a/x1b");
        assert_eq!(clean("abcdef", 3), "abc…");
        assert_eq!(name(&[0xff, b'a', 0, b'b']), "\u{fffd}ab");
        assert_eq!(name(&[b'a'; 200]).chars().count(), 33);
    }
}
