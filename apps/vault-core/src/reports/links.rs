//! The small pure helpers around a report (contract section 4): the addresses of "Change on site" and "Open site" (plan 13), and which
//! compromised-site findings a refreshed breach list added. A port of kemlock-core's `report_links.dart`.

use super::{Finding, Kind};

/// The last labels of a host that name no public site
const PRIVATE_SUFFIXES: [&str; 7] = ["local", "localhost", "internal", "localdomain", "lan", "arpa", "invalid"];

/// A label of 1 to 63 letters, digits and hyphens, with no hyphen first or last
fn is_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let inner = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    (1..=63).contains(&bytes.len()) && inner(&bytes[0]) && inner(&bytes[bytes.len() - 1]) && bytes.iter().all(|byte| inner(byte) || *byte == b'-')
}

/// All digits, or `0x` and hexadecimal digits: the last label of an IPv4 address in any form a browser reads
fn is_numeric(label: &str) -> bool {
    (!label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit())) || label.strip_prefix("0x").is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
}

/// `host` as a public hostname, lower case without a final dot, or none when it is not one (section 4, "Change-password links").
///
/// A public hostname has at least two labels of 1 to 63 letters, digits and hyphens (a hyphen never first or last), is at most 253
/// characters, and does not end in a number (an IPv4 address in any form a browser reads) or in `local`, `localhost`, `internal`,
/// `localdomain`, `lan`, `arpa` or `invalid`. So userinfo, a port, a path, an IPv6 or any IP literal, a single label and every non-ASCII
/// character make it none: a client passes an international name as its punycode.
pub fn public_hostname(host: &str) -> Option<String> {
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    // Lower-cases `A` to `Z` and nothing else
    let name = name.to_ascii_lowercase();
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 || !labels.iter().all(|label| is_label(label)) {
        return None;
    }
    let last = labels[labels.len() - 1];
    if is_numeric(last) || PRIVATE_SUFFIXES.contains(&last) {
        return None;
    }
    Some(name)
}

/// `https://<host>/.well-known/change-password`, the page "Change on site" opens, or none when `host` is not a public hostname. Nothing
/// asks the address first, and a client opens it without a referrer.
pub fn change_password_url(host: &str) -> Option<String> {
    public_hostname(host).map(|name| format!("https://{name}/.well-known/change-password"))
}

/// `https://<host>/`, the page "Open site" opens, or none when `host` is not a public hostname
pub fn site_url(host: &str) -> Option<String> {
    public_hostname(host).map(|name| format!("https://{name}/"))
}

/// The two addresses of a login's own address (`https://www.example.org/login`, or a bare host): "Change on site" and "Open site", or
/// none when its host is no public hostname. The host is what the Vault matches a login by (`host_of`: its punycode, without `www.`).
pub fn links_of_address(address: &str) -> Option<(String, String)> {
    let host = crate::kemlock::sync::items::host_of(address)?;
    Some((change_password_url(&host)?, site_url(&host)?))
}

/// The `compromisedSite` findings of `after` that `before` did not have, in the order of `after`: a login that a refreshed breach list
/// newly hits, or one a newer breach moved to a new id (a finding's id carries the breach date). Both are findings of one vault, without
/// the dismissed ones, from the reports made before and after the refresh.
///
/// A client that has no earlier report keeps the ids and notifies nothing. The notification says no names, only how many.
pub fn new_compromised_sites(before: &[Finding], after: &[Finding]) -> Vec<Finding> {
    let seen: std::collections::HashSet<&str> = before.iter().filter(|finding| finding.kind == Kind::CompromisedSite).map(|finding| finding.id.as_str()).collect();
    after.iter().filter(|finding| finding.kind == Kind::CompromisedSite && !seen.contains(finding.id.as_str())).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_public_hostname_is_lower_case_with_no_final_dot() {
        assert_eq!(public_hostname("Example.COM"), Some("example.com".into()));
        assert_eq!(public_hostname("example.com."), Some("example.com".into()));
        assert_eq!(public_hostname("a.b-c.example.co.uk"), Some("a.b-c.example.co.uk".into()));
        assert_eq!(public_hostname("xn--bcher-kva.example"), Some("xn--bcher-kva.example".into()));
        assert!(public_hostname(&format!("{}.com", "a".repeat(63))).is_some());
    }

    #[test]
    fn what_is_no_public_hostname_is_refused() {
        let too_long = format!("{}.com", "a".repeat(64));
        let too_many = format!("{}.com", vec!["a".repeat(60); 5].join("."));
        let refused = [
            "", ".", "intranet", "localhost", "example.local", "example.localhost", "host.internal", "host.localdomain", "router.lan", "1.0.0.127.in-addr.arpa", "a.invalid",
            "127.0.0.1", "10.1", "192.168.1.5", "0x7f.1", "0x7f.0x1", "1.2.3.4.", "user@example.com", "example.com:8080", "example.com/login", "example.com?x", "example.com#x",
            "example.com\\x", "[::1]", "[2001:db8::1]", "exa mple.com", "exa_mple.com", "-example.com", "example-.com", "example..com", ".example.com", "example.com..", "bücher.example",
            "example.com%2f", too_long.as_str(), too_many.as_str(),
        ];
        for host in refused {
            assert_eq!(public_hostname(host), None, "{host:?}");
        }
    }

    #[test]
    fn the_two_addresses_are_https_and_never_asked_for() {
        assert_eq!(change_password_url("Example.com."), Some("https://example.com/.well-known/change-password".into()));
        assert_eq!(site_url("example.com"), Some("https://example.com/".into()));
        assert_eq!(change_password_url("127.0.0.1"), None);
        assert_eq!(site_url("localhost"), None);
    }

    #[test]
    fn a_logins_address_gives_its_host_in_punycode_without_www() {
        let (change, site) = links_of_address("https://www.Example.org/login?next=1").unwrap();
        assert_eq!((change.as_str(), site.as_str()), ("https://example.org/.well-known/change-password", "https://example.org/"));
        assert_eq!(links_of_address("mail.example.org").unwrap().1, "https://mail.example.org/");
        assert_eq!(links_of_address("https://bücher.example/").unwrap().1, "https://xn--bcher-kva.example/");
        for none in ["", "http://192.168.0.1/", "http://localhost:3000", "https://[::1]/", "https://intranet/", "https://user@nas.local/", "two words"] {
            assert_eq!(links_of_address(none), None, "{none:?}");
        }
    }

    #[test]
    fn a_backslash_ends_the_host_as_it_does_in_a_browser() {
        // The browser goes to bank.example, so "Change on site" must not go to the host after the `@`
        for address in ["https://bank.example\\@evil.example/", "https://bank.example\\evil.example", "bank.example\\@evil.example"] {
            let (change, site) = links_of_address(address).unwrap_or_else(|| panic!("{address}"));
            assert_eq!((change.as_str(), site.as_str()), ("https://bank.example/.well-known/change-password", "https://bank.example/"), "{address}");
        }
        // And one that starts with it has no host
        assert_eq!(links_of_address("https://\\evil.example/"), None);
    }

    fn compromised(id: &str, date: &str) -> Finding {
        Finding::new(Kind::CompromisedSite, vec![id.into()], date.into(), json!({}))
    }

    #[test]
    fn a_new_breach_or_a_newly_hit_login_is_new() {
        let before = vec![compromised("l1", "2023-01-01"), Finding::new(Kind::Weak, vec!["l9".into()], String::new(), json!({}))];
        let after = vec![compromised("l1", "2023-01-01"), compromised("l1", "2024-05-05"), compromised("l2", "2022-02-02"), Finding::new(Kind::Weak, vec!["l8".into()], String::new(), json!({}))];
        let found = new_compromised_sites(&before, &after);
        assert_eq!(found.iter().map(|finding| finding.id.as_str()).collect::<Vec<_>>(), ["compromisedSite:l1@2024-05-05", "compromisedSite:l2@2022-02-02"]);
        assert!(new_compromised_sites(&after, &after).is_empty());
    }
}
