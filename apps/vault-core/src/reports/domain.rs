//! Registrable domains (eTLD+1), which the reports group sites by: `example.co.uk` for `www.example.co.uk`. The engine never parses a
//! public suffix itself (contract section 2): the client does, here.
//!
//! The Public Suffix List is read from the system's copy when there is one (`/usr/share/publicsuffix/public_suffix_list.dat`, the
//! package `publicsuffix-list`; the `.dafsa` beside it is a binary form this does not read). **Without it a host stands for itself**,
//! as in kemlock-core (`SiteMatcher`: no list, no guess): `www.` is dropped by the host's own rules (`host_of`), and nothing more, so
//! that two sites are never made one by a suffix this program only thinks it knows. A short list of the commonly used suffixes
//! (`built_in`) is for the tests alone. A login's sites and 2FA Directory's keys go through `registrable` of the same list, so that they
//! meet; a breach row's domain is compared as it is, exactly as kemlock-core does.

use std::collections::HashSet;
use std::sync::OnceLock;

/// Where the system keeps the list, if it keeps it as text
pub const SYSTEM_LIST: &str = "/usr/share/publicsuffix/public_suffix_list.dat";

/// Labels of government domains, which share their suffix between services and often are suffixes themselves (`service.gov.uk`):
/// a host with one of them after its first label stays as it is, as kemlock-core's `registrableDomain` has it
const GOVERNMENT_LABELS: [&str; 9] = ["gov", "gouv", "govt", "gob", "gv", "go", "state", "admin", "mil"];

/// The suffixes the short list holds: what the tests need, a multi-label one of each shape
const BUILT_IN: &str = "co.uk com.au github.io";

/// A Public Suffix List: the rules, the wildcards (`*.ck` is held as `ck`) and the exceptions (`!www.ck` is held as `www.ck`)
#[derive(Default)]
pub struct Psl {
    exact: HashSet<String>,
    wildcard: HashSet<String>,
    exception: HashSet<String>,
}

impl Psl {
    /// A list in the format of publicsuffix.org's `public_suffix_list.dat`: one rule a line, `//` for a comment
    pub fn parse(text: &str) -> Psl {
        let mut list = Psl::default();
        for line in text.lines() {
            let rule = line.split_whitespace().next().unwrap_or("");
            if rule.is_empty() || rule.starts_with("//") {
                continue;
            }
            let rule = rule.to_lowercase();
            if let Some(rest) = rule.strip_prefix("*.") {
                list.wildcard.insert(rest.to_string());
            } else if let Some(rest) = rule.strip_prefix('!') {
                list.exception.insert(rest.to_string());
            } else {
                list.exact.insert(rule);
            }
        }
        list
    }

    /// A short list, for the tests: a host under a suffix it lacks is taken to be under its last label alone. The program never uses it.
    pub fn built_in() -> Psl {
        let mut list = Psl::default();
        list.exact.extend(BUILT_IN.split_whitespace().map(str::to_string));
        list
    }

    /// The list the system has if it parses to something, else none (`Psl::default()`), for which a host stands for itself
    pub fn load() -> Psl {
        match std::fs::read_to_string(SYSTEM_LIST) {
            Ok(text) if text.len() < 8 * 1024 * 1024 => {
                let list = Psl::parse(&text);
                if list.exact.len() > 1000 { list } else { Psl::default() }
            }
            _ => Psl::default(),
        }
    }

    /// Whether there are no rules at all: no list was found
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wildcard.is_empty() && self.exception.is_empty()
    }

    /// The list, loaded once
    pub fn shared() -> &'static Psl {
        static LIST: OnceLock<Psl> = OnceLock::new();
        LIST.get_or_init(Psl::load)
    }

    /// How many labels of `labels` (a host's, first to last) are its public suffix
    fn suffix_labels(&self, labels: &[&str]) -> usize {
        for at in 0..labels.len() {
            let candidate = labels[at..].join(".");
            if self.exception.contains(&candidate) {
                return labels.len() - at - 1;
            }
            if self.exact.contains(&candidate) {
                return labels.len() - at;
            }
            if at + 1 < labels.len() && self.wildcard.contains(&labels[at + 1..].join(".")) {
                return labels.len() - at;
            }
        }
        // The default rule: the last label alone
        1
    }

    /// The registrable domain of a host (lower case, as `host_of` makes it): the suffix and one label more. An address, a host with
    /// fewer than three labels that is not under a longer suffix, a government host and a host that is itself a suffix stay as they are,
    /// and so does every host when there is no list.
    pub fn registrable(&self, host: &str) -> String {
        let lower = host.trim().to_lowercase();
        if self.is_empty() || lower.starts_with('[') || is_ipv4(&lower) {
            return lower;
        }
        let labels: Vec<&str> = lower.split('.').collect();
        if labels.len() <= 2 && self.suffix_labels(&labels) < labels.len() {
            return lower;
        }
        if labels.len() > 2 && labels[1..].iter().any(|label| GOVERNMENT_LABELS.contains(label)) {
            return lower;
        }
        let suffix = self.suffix_labels(&labels);
        if suffix >= labels.len() {
            return lower;
        }
        labels[labels.len() - suffix - 1..].join(".")
    }
}

fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4 && parts.iter().all(|part| (1..=3).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit()))
}

/// The registrable domain of an address a person typed or an import brought (`https://www.example.co.uk/login`), or none when it
/// names no host (`host_of`'s rules)
pub fn registrable_of_address(psl: &Psl, address: &str) -> Option<String> {
    crate::kemlock::sync::items::host_of(address).map(|host| psl.registrable(&host))
}
