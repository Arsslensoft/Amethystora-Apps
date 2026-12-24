//! What the reports stand on: registrable domains, Pwned Passwords' ranges, the synced settings and the Vault's items as report input.

use amethystora_vault_core::items::{Account, OldPassword, Password, Secret};
use amethystora_vault_core::reports::data::{self, accept, parse_breaches, parse_sites};
use amethystora_vault_core::reports::domain::{Psl, registrable_of_address};
use amethystora_vault_core::reports::map::{certificate_expires_on, dated_item, dismiss, dismiss_dated, report_input, restore, restore_dated};
use amethystora_vault_core::reports::pwned::{counts, parse_range, split_hash};
use amethystora_vault_core::reports::settings::{Confirmation, ReportSettings, confirmation_from_json, confirmation_json, item_id, leak_check_runs, local_item_id};
use amethystora_vault_core::reports::{Finding, Kind, report};
use serde_json::json;
use std::collections::HashMap;

#[test]
fn a_site_is_its_registrable_domain() {
    let psl = Psl::built_in();
    for (address, domain) in [
        ("https://www.example.com/login", "example.com"),
        ("https://accounts.example.co.uk", "example.co.uk"),
        ("http://mail.example.com.au:8080/x", "example.com.au"),
        ("https://someone.github.io/page", "someone.github.io"),
        ("https://deep.sub.example.org", "example.org"),
        ("http://192.168.1.5/admin", "192.168.1.5"),
    ] {
        assert_eq!(registrable_of_address(&psl, address).as_deref(), Some(domain), "{address}");
    }
    assert_eq!(registrable_of_address(&psl, "not a host"), None);
}

#[test]
fn without_a_list_a_host_stands_for_itself() {
    // No Public Suffix List on the machine: kemlock-core's no-list behaviour, not a short list's guess
    let none = Psl::default();
    assert!(none.is_empty());
    assert_eq!(none.registrable("a.b.example.com"), "a.b.example.com");
    assert_eq!(none.registrable("a.example.org.uk"), "a.example.org.uk");
    assert_eq!(registrable_of_address(&none, "https://www.example.com/login").as_deref(), Some("example.com"));
    assert_eq!(registrable_of_address(&none, "http://192.168.1.5/x").as_deref(), Some("192.168.1.5"));
}

#[test]
fn the_lists_rules_are_read_as_they_are_written() {
    let psl = Psl::parse("// a comment\ncom\nck\n*.ck\n!www.ck\nuk\nco.uk\n");
    assert_eq!(psl.registrable("a.b.example.com"), "example.com");
    assert_eq!(psl.registrable("a.example.co.uk"), "example.co.uk");
    // A wildcard makes `x.ck` a suffix, and an exception takes `www.ck` out of it
    assert_eq!(psl.registrable("shop.example.ck"), "shop.example.ck");
    assert_eq!(psl.registrable("a.www.ck"), "www.ck");
}

#[test]
fn a_range_answer_gives_counts_and_leaves_the_padding_out() {
    let (prefix, suffix) = split_hash("password");
    assert_eq!((prefix.as_str(), suffix.as_str()), ("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8"));
    let body = format!("{}:9545824\r\n0018A45C4D1DEF81644B54AB7F969B88D65:0\r\nnot a line\r\n003D68EB55068C33ACE09247EE4C639306B:3\r\n", suffix.as_str());
    let range = parse_range(&body);
    assert_eq!(range.len(), 2);
    let mut ranges = HashMap::new();
    ranges.insert(prefix, range);
    let found = counts(["password", "kQ9#vZp2!xLm7"], &ranges);
    assert_eq!(found.get("password"), Some(&9_545_824));
    assert_eq!(found.len(), 1);
}

#[test]
fn a_password_two_logins_share_is_one_key_in_the_counts() {
    let (prefix, suffix) = split_hash("password");
    let mut ranges = HashMap::new();
    ranges.insert(prefix, parse_range(&format!("{}:7\r\n", suffix.as_str())));
    let found = counts(["password", "password", "other-one"], &ranges);
    assert_eq!(found.len(), 1);
    assert_eq!(found["password"], 7);
}

#[test]
fn the_bundled_lists_read() {
    let bundled = data::bundled();
    assert!(bundled.breaches.len() > 500);
    assert!(bundled.two_factor.len() > 1000);
    assert!(bundled.passkey_sites.len() > 100);
    assert!(bundled.two_factor.values().all(|site| site.documentation.as_deref().is_none_or(|url| url.starts_with("https://"))));
    assert!(parse_breaches("[]").is_none());
    assert!(parse_sites("{\"sites\": {\"example.com\": {\"documentation\": \"http://x\"}}}", &Psl::built_in()).unwrap()["example.com"].documentation.is_none());
    assert!(accept(100, 50) && !accept(100, 49) && !accept(0, 0));
}

#[test]
fn the_settings_item_has_the_one_id_every_client_makes() {
    assert_eq!(item_id("user-1"), "cd1ee2c7-41b2-8613-b2fa-ed803fbfa2a0");
    assert_eq!(item_id("11111111-2222-3333-4444-555555555555"), "0df3640b-2588-89a2-a060-fcc5875c4500");
    assert_eq!(local_item_id("vault-1"), item_id("local:vault-1"));
}

#[test]
fn settings_merge_field_by_field_and_keep_what_they_do_not_know() {
    let id = item_id("user-1");
    let ours = ReportSettings::from_json(&json!({"id": id, "leakCheck": {"value": true, "changedAt": 20}, "listRefresh": {"value": false, "changedAt": 5}, "oldPasswordDays": {"value": 90, "changedAt": 10}, "mine": 1}));
    let theirs = ReportSettings::from_json(&json!({"id": id, "leakCheck": {"value": false, "changedAt": 10}, "listRefresh": {"value": true, "changedAt": 30}, "oldPasswordDays": {"value": 365, "changedAt": 10}, "theirs": 2}));
    let merged = ours.merge(&theirs);
    assert!(merged.leak_check.value && merged.leak_check.changed_at == 20);
    assert!(merged.list_refresh.value && merged.list_refresh.changed_at == 30);
    // A tie sends less: the smaller number of days
    assert_eq!(merged.old_password_days.value, 90);
    assert_eq!((merged.extra["mine"].clone(), merged.extra["theirs"].clone()), (json!(1), json!(2)));
    assert_eq!(merged, theirs.merge(&ours));
    // A tie of a flag: false over true
    let on = ReportSettings::defaults(&id).with_leak_check(true, 7);
    let off = ReportSettings::from_json(&json!({"id": id, "leakCheck": {"value": false, "changedAt": 7}}));
    assert!(!on.merge(&off).leak_check.value);
}

#[test]
fn nothing_is_set_until_a_person_changes_a_setting() {
    let defaults = ReportSettings::defaults("x");
    assert!(!defaults.leak_check.value && !defaults.list_refresh.value && defaults.old_password_days.value == 365);
    assert_eq!(defaults.changed_at(), 0);
    assert_eq!(ReportSettings::from_json(&json!({"oldPasswordDays": {"value": -3, "changedAt": 9}})).old_password_days.value, 365);
    assert_eq!(ReportSettings::from_json(&defaults.to_json()), defaults);
}

#[test]
fn the_check_runs_only_with_the_switch_and_this_computers_yes() {
    let on = ReportSettings::defaults("x").with_leak_check(true, 1);
    assert!(leak_check_runs(&on, Confirmation::Confirmed));
    assert!(!leak_check_runs(&on, Confirmation::NotAsked) && !leak_check_runs(&on, Confirmation::Declined));
    assert!(!leak_check_runs(&on.with_leak_check(false, 2), Confirmation::Confirmed));
}

fn login(id: &str, title: &str, address: &str, password: &str) -> Password {
    Password { id: id.into(), title: title.into(), address: address.into(), password: Secret::new(password), added_at: 1_700_000_000_000, ..Password::default() }
}

#[test]
fn logins_become_input_and_a_dismissal_goes_back_on_the_login() {
    let psl = Psl::built_in();
    let mut shop = login("p1", "Shop", "https://www.shop.example.co.uk/login", "password");
    let other = login("p2", "Other", "http://other.example", "password");
    let input = report_input(&[shop.clone(), other], &[], Vec::new(), &ReportSettings::defaults("x"), HashMap::new(), Default::default(), 1_800_000_000_000, &psl);
    assert_eq!(input.logins[0].domains, ["example.co.uk"]);
    let result = report(&input);
    let weak = result.findings.iter().find(|finding| finding.kind == Kind::Weak && finding.item_ids == ["p1"]).unwrap().clone();
    assert!(result.findings.iter().any(|finding| finding.kind == Kind::Unsecured));
    // Dismissed, the finding goes, and the entry is the contract's
    dismiss(&mut shop, &weak, 1_800_000_000_001);
    assert_eq!(shop.health_ignore.as_ref().unwrap()["weak"], json!({"at": 1_800_000_000_001i64, "context": ""}));
    let again = report_input(&[shop.clone(), login("p2", "Other", "http://other.example", "password")], &[], Vec::new(), &ReportSettings::defaults("x"), HashMap::new(), Default::default(), 1_800_000_000_002, &psl);
    assert!(!report(&again).findings.iter().any(|finding| finding.id == "weak:p1"));
    // A new password ends it
    shop.set_password(Secret::new("another-password"), 1_800_000_000_003);
    assert!(shop.health_ignore.as_ref().is_some_and(|entries| entries.is_empty()));
    assert_eq!(shop.password_changed_at, Some(1_800_000_000_003));
    // And it can be taken back
    let mut shop = login("p1", "Shop", "https://shop.example", "password");
    dismiss(&mut shop, &weak, 5);
    restore(&mut shop, &weak, 6);
    assert!(shop.health_ignore.as_ref().is_some_and(|entries| entries.is_empty()));
}

#[test]
fn dismissing_no_two_step_also_writes_the_older_key() {
    let psl = Psl::built_in();
    let mut one = login("p1", "Shop", "https://shop.example", "kQ9#vZp2!xLm7");
    let mut data = amethystora_vault_core::reports::ReportData::default();
    data.two_factor.insert("shop.example".into(), Default::default());
    let input = report_input(&[one.clone()], &[], Vec::new(), &ReportSettings::defaults("x"), HashMap::new(), data.clone(), 1, &psl);
    let finding = report(&input).findings.into_iter().find(|finding| finding.kind == Kind::NoTwoStep).unwrap();
    dismiss(&mut one, &finding, 9);
    assert_eq!(one.code_warning, Some(false));
    assert!(report(&report_input(&[one.clone()], &[], Vec::new(), &ReportSettings::defaults("x"), HashMap::new(), data.clone(), 10, &psl)).findings.is_empty());
    // A login that only has the older key counts as dismissed too
    let mut legacy = login("p2", "Shop", "https://shop.example", "kQ9#vZp2!xLm7");
    legacy.code_warning = Some(false);
    assert!(report(&report_input(&[legacy], &[], Vec::new(), &ReportSettings::defaults("x"), HashMap::new(), data.clone(), 10, &psl)).findings.is_empty());
    // A code of the same name answers it
    let account = Account { issuer: "Shop".into(), label: "me@x".into(), ..Account::default() };
    let coded = login("p3", "Shop", "https://shop.example", "kQ9#vZp2!xLm7");
    assert!(report(&report_input(&[coded], &[account], Vec::new(), &ReportSettings::defaults("x"), HashMap::new(), data, 10, &psl)).findings.is_empty());
}

#[test]
fn a_code_answers_a_login_only_by_an_exact_name_and_never_from_the_trash() {
    let psl = Psl::built_in();
    let mut data = amethystora_vault_core::reports::ReportData::default();
    data.two_factor.insert("mail.example".into(), Default::default());
    let has_two_step_finding = |accounts: &[Account], login: &Password| {
        let input = report_input(std::slice::from_ref(login), accounts, Vec::new(), &ReportSettings::defaults("x"), HashMap::new(), data.clone(), 10, &psl);
        report(&input).findings.iter().any(|finding| finding.kind == Kind::NoTwoStep)
    };
    let mail = login("p1", "Mail", "https://mail.example", "kQ9#vZp2!xLm7");
    let account = |issuer: &str, label: &str| Account { issuer: issuer.into(), label: label.into(), ..Account::default() };
    // "Gmail" is not "Mail", an issuer that merely holds the name is not it, and a label that starts with the login's title says nothing
    assert!(has_two_step_finding(&[account("Gmail", "me@x")], &mail));
    assert!(has_two_step_finding(&[account("Mail Order Co", "me@x")], &mail));
    assert!(has_two_step_finding(&[account("", "Mail: me@x")], &mail));
    // The first label of the domain, the whole domain, and a case that differs are
    assert!(!has_two_step_finding(&[account("MAIL", "")], &mail));
    assert!(!has_two_step_finding(&[account("mail.example", "")], &mail));
    // An account in the trash is none, and a link the login names is one
    let trashed = Account { deleted_at: Some(5), ..account("mail", "") };
    assert!(has_two_step_finding(&[trashed], &mail));
    let linked = Password { account_id: Some("a1".into()), ..mail };
    assert!(!has_two_step_finding(&[], &linked));
}

#[test]
fn an_answer_counts_only_while_its_stamp_is_the_switchs_change_time() {
    let on = ReportSettings::defaults("x").with_leak_check(true, 100);
    let stored = confirmation_json(Confirmation::Confirmed, &on);
    assert_eq!(stored, json!({"choice": "confirmed", "stamp": 100}));
    assert_eq!(confirmation_from_json(&stored, &on), Confirmation::Confirmed);
    assert_eq!(confirmation_from_json(&confirmation_json(Confirmation::Declined, &on), &on), Confirmation::Declined);
    // Another device turned it off and on again: the change time moved, and this device is asked again
    let again = on.clone().with_leak_check(false, 200).with_leak_check(true, 300);
    assert_eq!(confirmation_from_json(&stored, &again), Confirmation::NotAsked);
    // Off, whatever the stamp
    assert_eq!(confirmation_from_json(&stored, &on.clone().with_leak_check(false, 100)), Confirmation::NotAsked);
    // An older build's word, a missing or fractional stamp and another choice are no answer
    for bad in [json!({"leakCheck": "confirmed"}), json!("confirmed"), json!({"choice": "confirmed"}), json!({"choice": "confirmed", "stamp": 100.5}), json!({"choice": "not-asked", "stamp": 100}), json!({"choice": "yes", "stamp": 100})] {
        assert_eq!(confirmation_from_json(&bad, &on), Confirmation::NotAsked, "{bad}");
    }
}

#[test]
fn a_logins_old_passwords_are_its_history_to_the_engine() {
    let psl = Psl::built_in();
    let mut one = login("p1", "Shop", "https://shop.example", "kQ9#vZp2!xLm7");
    one.history = vec![OldPassword { password: Secret::new("Wn4$Hj7!Bc2&Ys5"), changed_at: 5 }, OldPassword { password: Secret::new("Tf6@Gp9#Ld3^Rv8"), changed_at: 4 }];
    let other = login("p2", "Other", "https://other.example", "Wn4$Hj7!Bc2&Ys5");
    let input = report_input(&[one, other], &[], Vec::new(), &ReportSettings::defaults("x"), HashMap::new(), Default::default(), 1_700_000_000_001, &psl);
    assert_eq!(input.logins[0].previous_passwords.iter().map(|old| old.as_str()).collect::<Vec<_>>(), ["Wn4$Hj7!Bc2&Ys5", "Tf6@Gp9#Ld3^Rv8"]);
    let result = report(&input);
    let found: Vec<_> = result.findings.iter().filter(|finding| finding.kind == Kind::HistoryReused).collect();
    assert_eq!((found.len(), found[0].id.as_str(), &found[0].detail), (1, "historyReused:p2", &json!({"with": ["p1"]})));
}

#[test]
fn a_key_expires_on_its_date_and_a_certificate_on_the_day_it_ends() {
    // A key carries the `expiresOn` a Kemlock client gave it; an AES key, a key without one and one that does not read have none
    let key = |value: serde_json::Value| dated_item("key", "k1", &json!({}), &value);
    let dated = key(json!({"type": "ed25519", "expiresOn": "2027-03-15", "healthIgnore": {"expiring": {"at": 7, "context": "2027-03-15"}, "weak": 3}})).unwrap();
    assert_eq!((dated.kind.as_str(), dated.expires_at, dated.id.as_str()), ("sshKey", 1_805_155_199_999, "k1"));
    assert_eq!(dated.health_ignore["expiring"].context, "2027-03-15");
    assert!(!dated.health_ignore.contains_key("weak"));
    assert!(key(json!({"type": "aes-256", "expiresOn": "2027-03-15"})).is_none());
    assert!(key(json!({"type": "ed25519"})).is_none());
    for odd in [json!(20270315), json!("2027-3-15"), json!("2027-02-30"), json!(null)] {
        assert!(key(json!({"type": "ed25519", "expiresOn": odd})).is_none(), "{odd}");
    }
    // A certificate: the UTC day of its `not_after`, which is in seconds
    let meta = json!({"not_after": 1_798_761_599i64, "sha256": "aa"});
    assert_eq!(certificate_expires_on(&meta).as_deref(), Some("2026-12-31"));
    let cert = dated_item("certificate", "c1", &meta, &json!({"type": "ed25519"})).unwrap();
    // Its end is its own `not_after`, to the second, so that it is expired at once and not at the end of its day
    assert_eq!((cert.kind.as_str(), cert.expires_at), ("sshKey", 1_798_761_599_000));
    let psl = Psl::built_in();
    let at = |now: i64| report(&report_input(&[], &[], vec![cert.clone()], &ReportSettings::defaults("x"), HashMap::new(), Default::default(), now, &psl));
    let ended = at(1_798_761_599_000 + 1);
    assert_eq!(ended.findings.iter().map(|finding| finding.id.as_str()).collect::<Vec<_>>(), ["expired:c1@2026-12-31"]);
    // On its last millisecond it is still valid, with no day left; the context is the UTC day of `not_after` either way
    let last = at(1_798_761_599_000);
    assert_eq!((last.findings[0].id.as_str(), &last.findings[0].detail), ("expiring:c1@2026-12-31", &json!({"type": "sshKey", "days": 0})));
    // One a renewal replaced, one with no end and one that is neither a key nor a certificate are none
    assert!(dated_item("certificate", "c1", &json!({"not_after": 1_798_761_599i64, "renewed_by": "c2"}), &json!({})).is_none());
    assert!(dated_item("certificate", "c1", &json!({"not_after": 0}), &json!({})).is_none());
    assert!(dated_item("certificate", "c1", &json!({}), &json!({})).is_none());
    assert!(dated_item("password", "p1", &meta, &json!({"expiresOn": "2027-03-15"})).is_none());
}

#[test]
fn a_dismissal_of_an_expiry_is_written_into_the_items_value_and_taken_back() {
    let mut value = json!({"type": "ed25519", "key": "S0VZ", "expiresOn": "2027-03-15", "futureField": [1]});
    let finding = Finding::new(Kind::Expiring, vec!["k1".into()], "2027-03-15".into(), json!({}));
    dismiss_dated(&mut value, &finding, 99);
    assert_eq!(value["healthIgnore"], json!({"expiring": {"at": 99, "context": "2027-03-15"}}));
    assert_eq!(value["futureField"], json!([1]));
    // It counts when the report reads the item again, until the date changes
    let now = 1_805_155_199_999i64 - 10 * 86_400_000;
    let psl = Psl::built_in();
    let read = |value: &serde_json::Value| {
        let input = report_input(&[], &[], vec![dated_item("key", "k1", &json!({}), value).unwrap()], &ReportSettings::defaults("x"), HashMap::new(), Default::default(), now, &psl);
        report(&input)
    };
    assert!(read(&value).findings.is_empty());
    // A renewed key, with another date inside the lead time, alerts again
    let mut renewed = value.clone();
    renewed["expiresOn"] = json!("2027-03-25");
    assert_eq!(read(&renewed).findings.len(), 1);
    // Taken back, the key is left as an empty map, and a second take back says there was nothing
    assert!(restore_dated(&mut value, &finding));
    assert_eq!(value["healthIgnore"], json!({}));
    assert!(!restore_dated(&mut value, &finding));
    assert_eq!(read(&value).findings.len(), 1);
}

#[test]
fn passkey_available_is_never_said_because_the_vault_cannot_see_passkeys() {
    let psl = Psl::built_in();
    let mut data = amethystora_vault_core::reports::ReportData::default();
    data.passkey_sites.insert("shop.example".into(), Default::default());
    let one = login("p1", "Shop", "https://shop.example", "kQ9#vZp2!xLm7");
    let input = report_input(&[one], &[], Vec::new(), &ReportSettings::defaults("x"), HashMap::new(), data.clone(), 1, &psl);
    assert!(input.data.passkey_sites.is_empty());
    assert!(!report(&input).findings.iter().any(|finding| finding.kind == Kind::PasskeyAvailable));
    // The engine itself still says it, for a client that does know the passkeys (the vectors)
    let mut with_list = input;
    with_list.data = data;
    assert!(report(&with_list).findings.iter().any(|finding| finding.kind == Kind::PasskeyAvailable));
}
