//! Whether a looked-up name looks like a site a person has a login for, without being it (`plans/dev-security`, N8).
//!
//! It runs inside the Vault service and answers only how alike, never which: neither the list of sites nor a looked-up name
//! leaves, is written or is logged. The shape of the rules is Chromium's for its own lookalike warning: plain edit distance is
//! too noisy against anything but the sites a person uses, which is what a Vault holds.

use std::collections::HashSet;

use unicode_security::skeleton;

use crate::items::Password;
use crate::kemlock::sync::items::host_of;
use crate::reports::domain::Psl;

/// How alike a name is to a site
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// One edit away, or the site's name beside a word such as `login`
    Medium,
    /// The site's whole name as the front of another domain. Said, and never held: anyone can put any site's name in front
    /// of a domain of their own, and a refusal would tell them that there is a login for it.
    Front,
    /// The same to the eye
    Strong,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Medium => "medium",
            Kind::Front => "front",
            Kind::Strong => "strong",
        }
    }
}

/// Words a lookalike puts beside a site's name
const WORDS: [&str; 12] =
    ["login", "secure", "account", "accounts", "verify", "signin", "support", "auth", "update", "security", "billing", "confirm"];
/// A name a label shorter than this is one edit from too many others to say anything
const EDIT_LABEL: usize = 5;
/// Sites taken from one vault at most: an account's vaults hold a few thousand items each
pub const MOST_SITES: usize = 20_000;
/// Endings no public site is under
const LOCAL: [&str; 5] = [".local", ".lan", ".home", ".internal", ".arpa"];

struct Site {
    /// The host the login fills on
    host: String,
    /// Its registrable domain
    registrable: String,
    /// What the eye sees of the registrable domain
    seen: String,
    /// The label left of the public suffix, decoded, and the suffix
    label: Vec<char>,
    suffix: String,
}

/// The sites of the open vaults, made once for all the names compared with them
#[derive(Default)]
pub struct Sites {
    sites: Vec<Site>,
    /// Every registrable domain among them: a name under one is the site itself
    own: HashSet<String>,
}

impl Sites {
    pub fn new<'a>(hosts: impl IntoIterator<Item = &'a str>, psl: &Psl) -> Sites {
        let mut all = Sites::default();
        let mut added = HashSet::new();
        for host in hosts.into_iter().take(MOST_SITES) {
            if !added.insert(host.to_string()) || !comparable(host) {
                continue;
            }
            let registrable = psl.registrable(host);
            all.own.insert(registrable.clone());
            let shown = unicode(&registrable);
            let (label, suffix) = split(&shown);
            all.sites.push(Site { host: host.to_string(), seen: seen(&shown), label: label.chars().collect(), suffix: suffix.to_string(), registrable });
        }
        all
    }

    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
    }

    /// How alike `name` is to any site, or none: a name under one of the sites' own domains is that site
    pub fn check(&self, name: &str, psl: &Psl) -> Option<Kind> {
        let name = name.trim_end_matches('.').to_lowercase();
        if name.len() > 253 || !comparable(&name) {
            return None;
        }
        let registrable = psl.registrable(&name);
        // Under one of the sites' own domains, whether or not the machine has a suffix list to say which that is
        let own = self.own.contains(&registrable) || name.match_indices('.').any(|(at, _)| self.own.contains(&name[at + 1..]));
        let shown = unicode(&registrable);
        let eye = seen(&shown);
        let (label, suffix) = split(&shown);
        let label: Vec<char> = label.chars().collect();
        // Every site is looked at, whatever was found already and whether or not the name is one of them: how long the
        // answer takes says nothing about what was found
        let mut found = None;
        for site in &self.sites {
            let same = site.seen == eye;
            let front = fronts(&name, &registrable, site);
            let near = (site.suffix == suffix && one_edit(&site.label, &label)) | beside_a_word(&site.label, &label);
            found = found.max(if same {
                Some(Kind::Strong)
            } else if front {
                Some(Kind::Front)
            } else {
                near.then_some(Kind::Medium)
            });
        }
        found.filter(|_| !own)
    }
}

/// The hosts a login fills on
pub fn hosts(login: &Password) -> Vec<String> {
    let mut out: Vec<String> = host_of(&login.address).into_iter().collect();
    let listed = |key: &str| login.unknown.0.get(key).and_then(serde_json::Value::as_array).into_iter().flatten().take(64);
    out.extend(listed("websites").filter_map(|one| host_of(one.as_str()?)));
    out.extend(listed("uris").filter_map(|one| host_of(one.get("uri")?.as_str()?)));
    out.sort();
    out.dedup();
    out
}

/// A public name of two labels or more: not an address, not a name of the local network
fn comparable(host: &str) -> bool {
    let mut labels = host.rsplit('.');
    let last = labels.next().unwrap_or("");
    labels.next().is_some()
        && !last.is_empty()
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !host.contains([':', '/', '['])
        && !host.chars().any(|c| c.is_whitespace() || c.is_control())
        && !LOCAL.iter().any(|ending| host.ends_with(ending))
}

/// The site's whole name in front of another's: `bank.example.evil.tld`. The other's own domain has to come after it
/// whole, or `name.example.au` would be said of a person who has `name.example`.
fn fronts(name: &str, registrable: &str, site: &Site) -> bool {
    [&site.host, &site.registrable].into_iter().any(|front| {
        name.strip_prefix(front.as_str())
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(|rest| rest == registrable || rest.strip_suffix(registrable).is_some_and(|before| before.ends_with('.')))
    })
}

/// What the eye takes a name for: Unicode's confusables (TR39), and the pairs a narrow font makes one of
fn seen(name: &str) -> String {
    let drawn: String = skeleton(&name.to_lowercase().replace('0', "o")).collect();
    drawn.to_lowercase().replace("rn", "m").replace("vv", "w").replace("cl", "d")
}

/// The label left of the public suffix, and the rest
fn split(registrable: &str) -> (&str, &str) {
    registrable.split_once('.').unwrap_or((registrable, ""))
}

/// One letter put in, left out or changed, or two beside each other swapped. Not a number at the end (`name2`), and not
/// the first letter alone, which makes another word far more often than it deceives.
fn one_edit(site: &[char], name: &[char]) -> bool {
    if site.len() < EDIT_LABEL || name.len().abs_diff(site.len()) > 1 || site == name {
        return false;
    }
    let same = site.iter().zip(name).take_while(|(a, b)| a == b).count();
    if site.len() == name.len() {
        if same == 0 && site[1..] == name[1..] {
            return false;
        }
        let digit_at_end = same + 1 == site.len() && site[same].is_ascii_digit() && name[same].is_ascii_digit();
        let changed = site[same + 1..] == name[same + 1..];
        let swapped = same + 1 < site.len() && site[same] == name[same + 1] && site[same + 1] == name[same] && site[same + 2..] == name[same + 2..];
        (changed && !digit_at_end) || swapped
    } else {
        let (long, short) = if site.len() > name.len() { (site, name) } else { (name, site) };
        if long[same + 1..] != short[same..] {
            return false;
        }
        // A digit added or left out at the end
        !(same == short.len() && long[same].is_ascii_digit())
    }
}

/// `name-login`, `secure-name`
fn beside_a_word(site: &[char], name: &[char]) -> bool {
    if site.len() < 4 || name.len() <= site.len() + 1 {
        return false;
    }
    let after = |word: &[char]| word.first() == Some(&'-') && WORDS.contains(&word[1..].iter().collect::<String>().as_str());
    let before = |word: &[char]| word.last() == Some(&'-') && WORDS.contains(&word[..word.len() - 1].iter().collect::<String>().as_str());
    (name.starts_with(site) && after(&name[site.len()..])) || (name.ends_with(site) && before(&name[..name.len() - site.len()]))
}

/// A name with its `xn--` labels read, so that what is compared is what a browser would show
fn unicode(name: &str) -> String {
    name.split('.').map(|label| label.strip_prefix("xn--").and_then(punycode).unwrap_or_else(|| label.to_string())).collect::<Vec<_>>().join(".")
}

/// RFC 3492's decoding of one label, or none when it is not one
fn punycode(encoded: &str) -> Option<String> {
    if encoded.len() > 63 || !encoded.is_ascii() {
        return None;
    }
    let (basic, extended) = encoded.rsplit_once('-').unwrap_or(("", encoded));
    let mut out: Vec<char> = basic.chars().collect();
    let (mut point, mut index, mut bias) = (128u32, 0u32, 72u32);
    let mut digits = extended.bytes().peekable();
    while digits.peek().is_some() {
        let start = index;
        let mut weight = 1u32;
        let mut base = 36u32;
        loop {
            let digit = match digits.next()? {
                c @ b'a'..=b'z' => u32::from(c - b'a'),
                c @ b'A'..=b'Z' => u32::from(c - b'A'),
                c @ b'0'..=b'9' => u32::from(c - b'0') + 26,
                _ => return None,
            };
            index = index.checked_add(digit.checked_mul(weight)?)?;
            let threshold = base.saturating_sub(bias).clamp(1, 26);
            if digit < threshold {
                break;
            }
            weight = weight.checked_mul(36 - threshold)?;
            base += 36;
        }
        let length = out.len() as u32 + 1;
        let mut delta = (index - start) / if start == 0 { 700 } else { 2 };
        delta += delta / length;
        let mut shifted = 0;
        while delta > 455 {
            delta /= 35;
            shifted += 36;
        }
        bias = shifted + 36 * delta / (delta + 38);
        point = point.checked_add(index / length)?;
        index %= length;
        out.insert(index as usize, char::from_u32(point)?);
        index += 1;
    }
    Some(out.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITES: [&str; 6] = ["paypal.com", "mybank.co.uk", "amazon.com", "accounts.larkspur.example", "github.com", "xn--bcher-kva.example"];

    fn check(name: &str) -> Option<Kind> {
        let psl = Psl::built_in();
        Sites::new(SITES, &psl).check(name, &psl)
    }

    #[test]
    fn a_site_and_what_is_under_it_is_the_site() {
        for name in ["paypal.com", "www.paypal.com", "api.github.com.", "PayPal.com", "mybank.co.uk", "login.mybank.co.uk", "mail.larkspur.example"] {
            assert_eq!(check(name), None, "{name}");
        }
    }

    #[test]
    fn the_same_to_the_eye_is_strong() {
        // A digit for a letter, two letters for one, and Cyrillic's а and о
        for name in ["paypa1.com", "amaz0n.com", "arnazon.com", "rnybank.co.uk", "xn--pypal-4ve.com"] {
            assert_eq!(check(name), Some(Kind::Strong), "{name}");
        }
    }

    #[test]
    fn a_site_in_front_of_another_name_is_its_own_kind() {
        // Never "strong", which is held: whoever owns the domain behind could ask after any site this way
        assert_eq!(check("paypal.com.evil.example"), Some(Kind::Front));
        assert_eq!(check("mybank.co.uk.signin.attacker.net"), Some(Kind::Front));
        assert_eq!(check("accounts.larkspur.example.cdn.example"), Some(Kind::Front));
        // One of the sites in front of another of them is that other one
        assert_eq!(check("paypal.com.github.com"), None);
        // A country's own address of the same name is not one
        let psl = Psl::parse("au\ncom.au\ncom\n");
        assert_eq!(Sites::new(["shop.com"], &psl).check("shop.com.au", &psl), None);
    }

    #[test]
    fn one_edit_or_a_word_beside_is_medium() {
        for name in ["paypall.com", "papyal.com", "githb.com", "amazom.com", "paypal-login.com", "secure-github.net", "amazon-verify.org"] {
            assert_eq!(check(name), Some(Kind::Medium), "{name}");
        }
    }

    #[test]
    fn what_is_only_nearby_says_nothing() {
        for name in [
            "example.org",
            "gitlab.com",
            "amazon2.com",
            "daypal.com",
            "paypal.org2",
            "paypaltools.com",
            "github-pages.io",
            "printer.local",
            "192.168.1.1",
            "localhost",
            "wpad",
            "paypa.net",
        ] {
            assert_eq!(check(name), None, "{name}");
        }
    }

    #[test]
    fn names_no_one_should_send_are_nothing() {
        for name in ["", ".", "a b.com", "paypal.com/\u{0}", &"a.".repeat(200), "xn--\u{e9}.com", "xn--999999999.com"] {
            let _ = check(name);
        }
        assert_eq!(punycode("bcher-kva").as_deref(), Some("b\u{fc}cher"));
        assert_eq!(punycode("!!"), None);
        assert_eq!(punycode("99999999999999999999999"), None);
    }

    #[test]
    fn a_login_gives_every_host_it_fills() {
        let login: Password = serde_json::from_value(serde_json::json!({
            "address": "https://www.paypal.com/signin", "password": "x",
            "websites": ["github.com", "not a host", 7], "uris": [{"uri": "https://mail.larkspur.example/login"}, {"match": 1}]
        }))
        .unwrap();
        assert_eq!(hosts(&login), ["github.com", "mail.larkspur.example", "paypal.com"]);
    }
}
