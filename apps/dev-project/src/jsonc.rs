//! JSON with comments and trailing commas, as devcontainer.json is written: what is not JSON is taken out, outside strings only.

use serde_json::Value;

pub fn parse(text: &str) -> Option<Value> {
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    let bytes = text.strip_prefix('\u{feff}').unwrap_or(text).as_bytes();
    let (mut i, mut string) = (0, false);
    // Where in `out` a comma is, when only space and comments have followed it
    let mut comma: Option<usize> = None;
    while i < bytes.len() {
        let byte = bytes[i];
        if string {
            out.push(byte);
            if byte == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1]);
                i += 1;
            } else if byte == b'"' {
                string = false;
            }
        } else if byte == b'/' && bytes.get(i + 1) == Some(&b'/') {
            // A carriage return ends it too, as it does for the reference program: what follows one would be hidden here and read there
            while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                i += 1;
            }
            continue;
        } else if byte == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = bytes[i + 2..].windows(2).position(|w| w == b"*/")?;
            i += end + 4;
            out.push(b' ');
            continue;
        } else {
            if matches!(byte, b'}' | b']')
                && let Some(at) = comma
            {
                out[at] = b' ';
            }
            if !byte.is_ascii_whitespace() {
                comma = (byte == b',').then_some(out.len());
            }
            string = byte == b'"';
            out.push(byte);
        }
        i += 1;
    }
    serde_json::from_slice(&out).ok()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn comments_and_trailing_commas() {
        let text = "// a\n{ \"a\": \"//not /*a*/ comment, ]\", /* b */ \"b\": [1, 2, // c\n ], }";
        assert_eq!(
            super::parse(text),
            Some(json!({"a": "//not /*a*/ comment, ]", "b": [1, 2]}))
        );
        assert_eq!(
            super::parse("{\"a\":\"\\\"//\"}"),
            Some(json!({"a": "\"//"}))
        );
        assert_eq!(
            super::parse("{\"a\": 1, // b\r\"c\": 2,\r\n}"),
            Some(json!({"a": 1, "c": 2}))
        );
        assert_eq!(super::parse("{ /* open"), None);
        assert_eq!(super::parse("{,}x"), None);
    }
}
