//! The data sets the reports read (contract section 8): breaches (Have I Been Pwned, CC BY 4.0), the sites that offer two-step codes
//! (2FA Directory, MIT) and the sites that offer passkeys (2FA Directory, CC BY 4.0), bundled byte for byte as kemlock-core writes them
//! (`assets/reports`), and read once. Each says where it is from under the report, as the licences ask (`ATTRIBUTION`).
//!
//! A list a refresh brings is held to the same checks before it is used (`accept`): the bundled copy stays otherwise.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde::Deserialize;

use super::domain::Psl;
use super::{BreachRow, ReportData, SiteInfo};

pub const BREACHES_JSON: &str = include_str!("../../assets/reports/breaches.json");
pub const TWO_FACTOR_JSON: &str = include_str!("../../assets/reports/two_factor.json");
pub const PASSKEYS_JSON: &str = include_str!("../../assets/reports/passkeys.json");

/// What is said under the reports, with the address each links to (https only)
pub const ATTRIBUTION: [(&str, &str); 2] = [("Breach data: Have I Been Pwned (CC BY 4.0)", "https://haveibeenpwned.com"), ("Data sourced from 2FA Directory by 2factorauth", "https://2fa.directory")];

/// The most a refreshed list may be, and the least of the bundled copy's entries it must have
pub const MOST_LIST_BYTES: usize = 8 * 1024 * 1024;

#[derive(Deserialize)]
struct Breaches {
    rows: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct Sites {
    sites: HashMap<String, SiteInfo>,
}

/// A list file is a JSON object, as core reads it: serde would also take a struct from an array (`[]` as an empty list).
fn from_object<T: serde::de::DeserializeOwned>(text: &str) -> Option<T> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    if !value.is_object() {
        return None;
    }
    serde_json::from_value(value).ok()
}

fn is_day(text: &str) -> bool {
    super::day_start_ms(text).is_some()
}

/// The breach rows of a list in core's format that read: a name, a domain, two days, a count and the passwords flag. `None` when the
/// text is not such a list at all.
pub fn parse_breaches(text: &str) -> Option<Vec<BreachRow>> {
    if text.len() > MOST_LIST_BYTES {
        return None;
    }
    let list: Breaches = from_object(text)?;
    Some(
        list.rows
            .into_iter()
            .filter_map(|row| serde_json::from_value::<BreachRow>(row).ok())
            .filter(|BreachRow(name, _, domain, breach, added, _, _)| !name.is_empty() && !domain.is_empty() && is_day(breach) && is_day(added))
            .collect(),
    )
}

/// The sites of a list in core's format, each by its registrable domain, and a documentation address only if it is `https://`. When two
/// keys make one domain, the one with a documentation address stands. `None` when the text is not such a list.
pub fn parse_sites(text: &str, psl: &Psl) -> Option<HashMap<String, SiteInfo>> {
    if text.len() > MOST_LIST_BYTES {
        return None;
    }
    let list: Sites = from_object(text)?;
    let mut out: HashMap<String, SiteInfo> = HashMap::new();
    for (site, info) in list.sites {
        let documentation = info.documentation.filter(|url| url.starts_with("https://"));
        let domain = psl.registrable(&site);
        let better = out.get(&domain).is_none_or(|held| held.documentation.is_none() && documentation.is_some());
        if better {
            out.insert(domain, SiteInfo { documentation });
        }
    }
    Some(out)
}

/// Whether a refreshed list with `fresh` entries may replace one with `bundled`: at least half as many
pub fn accept(bundled: usize, fresh: usize) -> bool {
    fresh * 2 >= bundled && fresh > 0
}

/// The bundled data sets, read on first use and kept
pub fn bundled() -> &'static ReportData {
    static DATA: OnceLock<ReportData> = OnceLock::new();
    DATA.get_or_init(|| {
        let psl = Psl::shared();
        ReportData {
            breaches: parse_breaches(BREACHES_JSON).unwrap_or_default(),
            two_factor: parse_sites(TWO_FACTOR_JSON, psl).unwrap_or_default(),
            passkey_sites: parse_sites(PASSKEYS_JSON, psl).unwrap_or_default(),
        }
    })
}
