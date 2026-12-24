//! The report engine (contract sections 1 to 4 and 6): the shared vectors of kemlock-core (`vectors/reports/phase1/*.json` and
//! `phase2/*.json`, copied from it), each run with the `phase` its header declares, and the checks that do not need a vector.

use amethystora_vault_core::reports::expiry::{DAY_MS, MAX_EXPIRES_AT, expires_at_of_date};
use amethystora_vault_core::reports::{Kind, ReportInput, ReportResult, report, report_phase};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::Path;

/// A report of the phase 1 rules: what the unit tests below were written for
fn run(input: Value) -> ReportResult {
    let input: ReportInput = serde_json::from_value(input).unwrap();
    report_phase(&input, 1)
}

/// A report as a client makes it: phase 2
fn run2(input: Value) -> ReportResult {
    let input: ReportInput = serde_json::from_value(input).unwrap();
    report(&input)
}

fn ids(result: &ReportResult) -> Vec<String> {
    result.findings.iter().map(|finding| finding.id.clone()).collect()
}

/// Every number exactly, except `guessesLog10`, which the contract allows to differ by 0.01
fn same(got: &Value, want: &Value, key: &str) -> bool {
    match (got, want) {
        (Value::Number(a), Value::Number(b)) => {
            let tolerance = if key == "guessesLog10" { 0.0101 } else { 0.0 };
            (a.as_f64().unwrap() - b.as_f64().unwrap()).abs() <= tolerance
        }
        (Value::Array(a), Value::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b, key)),
        (Value::Object(a), Value::Object(b)) => a.len() == b.len() && a.iter().all(|(key, value)| b.get(key).is_some_and(|other| same(value, other, key))),
        _ => got == want,
    }
}

/// The vector files of both phases, sorted: each with the phase its header declares
fn vector_files() -> Vec<(String, Value)> {
    let mut files = Vec::new();
    for folder in ["phase1", "phase2"] {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/reports").join(folder);
        let mut paths: Vec<_> = std::fs::read_dir(&folder).unwrap().filter_map(Result::ok).map(|entry| entry.path()).filter(|path| path.extension().is_some_and(|ext| ext == "json")).collect();
        paths.sort();
        for path in paths {
            let document: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            files.push((format!("{}/{}", folder.file_name().unwrap().to_string_lossy(), path.file_name().unwrap().to_string_lossy()), document));
        }
    }
    files
}

/// The cases of one file, with the file's name for the messages
fn cases_of<'a>(file: &str, document: &'a Value) -> &'a Vec<Value> {
    document["cases"].as_array().unwrap_or_else(|| panic!("{file} has no cases"))
}

/// What a link case wants: each address, or none
fn link_differences(host: &str, expected: &Value) -> Vec<String> {
    use amethystora_vault_core::reports::links::{change_password_url, public_hostname, site_url};
    let mut wrong = Vec::new();
    for (name, got) in [("publicHostname", public_hostname(host)), ("changePasswordUrl", change_password_url(host)), ("siteUrl", site_url(host))] {
        let want = expected[name].as_str().map(str::to_string);
        if got != want {
            wrong.push(format!("{name} of {host:?}: got {got:?}, want {want:?}"));
        }
    }
    wrong
}

#[test]
fn every_vector_of_core() {
    let (mut cases, mut engine) = (0, 0);
    let mut names = HashSet::new();
    let mut wrong = Vec::new();
    for (file, document) in vector_files() {
        // A file's header says which phase's rules its vectors were written for (contract section 1), and its format what its cases are
        let phase = document["phase"].as_u64().filter(|phase| matches!(phase, 1 | 2)).unwrap_or_else(|| panic!("{file} has no phase")) as u8;
        assert_eq!(document["version"].as_u64(), Some(1), "{file}");
        let format = document["format"].as_str().unwrap_or("");
        // A file of a format this runner does not know is skipped, so that a new format never breaks an older runner
        if !matches!(format, "kemlock-report-vectors" | "kemlock-report-link-vectors" | "kemlock-report-builder-vectors") {
            continue;
        }
        for case in cases_of(&file, &document) {
            let name = format!("{file} / {}", case["name"].as_str().unwrap());
            cases += 1;
            assert!(names.insert(case["name"].as_str().unwrap().to_string()), "{name}: a name used twice");
            match format {
                "kemlock-report-link-vectors" => {
                    // The host is passed as written, with no trimming
                    wrong.extend(link_differences(case["host"].as_str().unwrap(), &case["expected"]).into_iter().map(|difference| format!("{name}: {difference}")));
                }
                "kemlock-report-builder-vectors" => match case["kind"].as_str().unwrap() {
                    "date" => {
                        let got = case["input"]["text"].as_str().and_then(amethystora_vault_core::reports::expiry::expires_at_of_date);
                        let want = case["expected"]["expiresAt"].as_i64();
                        // A number in the file that is not an integer would be no answer at all: it must read as one or be null
                        assert!(want.is_some() || case["expected"]["expiresAt"].is_null(), "{name}");
                        if got != want {
                            wrong.push(format!("{name}: got {got:?}, want {want:?}"));
                        }
                    }
                    // The Vault has no cards and no identities, so there is nothing of its own to run these through. Any other kind fails.
                    "card" | "identity" => {}
                    other => panic!("{name}: a builder case of a kind this runner does not know: {other}"),
                },
                _ => {
                    engine += 1;
                    let expected = &case["expected"];
                    let make = |input: &Value| -> Value {
                        let input: ReportInput = serde_json::from_value(input.clone()).unwrap();
                        serde_json::to_value(report_phase(&input, phase)).unwrap()
                    };
                    if !same(&make(&case["input"]), expected, "") {
                        wrong.push(name.clone());
                    }
                    // The order the logins and dated items come in changes nothing, nor does the random key the grouping uses. A file that
                    // says it is order sensitive is run only as written.
                    if document["orderSensitive"] != json!(true) {
                        let mut shuffled = case["input"].clone();
                        for list in ["logins", "expiring"] {
                            if let Some(items) = shuffled.get_mut(list).and_then(Value::as_array_mut) {
                                items.reverse();
                            }
                        }
                        if !same(&make(&shuffled), expected, "") {
                            wrong.push(format!("{name} (reversed)"));
                        }
                    }
                }
            }
        }
    }
    assert!(engine >= 25 && cases >= 25, "{engine} engine vectors of {cases}");
    assert!(wrong.is_empty(), "{} of {cases} differ: {wrong:?}", wrong.len());
}

fn login(id: &str, password: &str) -> Value {
    json!({"id": id, "name": "Mail", "username": "a@b.c", "password": password, "uris": [], "domains": ["example.com"], "addedAt": 1_700_000_000_000i64})
}

#[test]
fn a_reused_password_is_one_finding_for_the_group() {
    let result = run(json!({"now": 1, "logins": [login("l2", "kQ9#vZp2!xLm7"), login("l1", "kQ9#vZp2!xLm7"), login("l3", "Tf6@Gp9#Ld3^Rv8")]}));
    let reused: Vec<_> = result.findings.iter().filter(|finding| finding.kind == Kind::Reused).collect();
    assert_eq!(reused.len(), 1);
    assert_eq!(reused[0].item_ids, ["l1", "l2"]);
    assert_eq!(reused[0].id, "reused:l1,l2");
    assert_eq!(reused[0].detail, json!({"size": 2}));
}

#[test]
fn a_hidden_password_is_skipped_by_the_password_checks_only() {
    let mut hidden = login("l1", "password");
    hidden["password"] = Value::Null;
    hidden["hiddenPassword"] = json!(true);
    hidden["uris"] = json!([{"uri": "http://example.com/login", "match": null}]);
    let result = run(json!({"now": 1, "logins": [hidden], "pwned": {"password": 5}}));
    assert_eq!(ids(&result), ["unsecured:l1"]);
}

#[test]
fn exposed_is_critical_and_sorts_first() {
    let result = run(json!({"now": 1, "logins": [login("l1", "password")], "pwned": {"password": 12}}));
    assert_eq!(ids(&result), ["exposed:l1", "weak:l1"]);
    assert_eq!(result.findings[0].detail, json!({"count": 12}));
    assert_eq!(result.counts[&Kind::Exposed], 1);
    assert_eq!(result.score, None);
}

#[test]
fn unsecured_leaves_this_computer_and_its_network_alone() {
    let uris = ["http://example.com", "HTTP://Example.com/x", "http://localhost:8080", "http://nas.local/", "http://192.168.1.5/", "http://10.0.0.1", "http://172.20.0.1", "http://172.32.0.1", "http://[::1]:3000/", "http://[fe80::1%eth0]/", "http://[2001:db8::1]/", "http://user@intranet.localhost/", "example.com", "https://example.com"];
    let rules: Vec<Value> = uris.iter().map(|uri| json!({"uri": uri, "match": null})).collect();
    let mut with = login("l1", "kQ9#vZp2!xLm7");
    with["uris"] = json!(rules);
    let result = run(json!({"now": 1, "logins": [with]}));
    let finding = result.findings.iter().find(|finding| finding.kind == Kind::Unsecured).unwrap();
    assert_eq!(finding.detail["uris"], json!(["http://example.com", "HTTP://Example.com/x", "http://172.32.0.1", "http://[2001:db8::1]/"]));
    // A regular expression and a never rule are no site
    let mut regex = login("l2", "kQ9#vZp2!xLm7");
    regex["uris"] = json!([{"uri": "http://example.com", "match": 4}, {"uri": "http://example.com", "match": 5}]);
    assert!(run(json!({"now": 1, "logins": [regex]})).findings.is_empty());
}

fn two_factor_data() -> Value {
    json!({"twoFactor": {"example.com": {"documentation": "https://example.com/2fa"}, "other.org": {"documentation": "http://other.org/2fa"}}})
}

#[test]
fn no_two_step_names_the_first_domain_and_a_documentation_link_that_is_https() {
    let mut a = login("l1", "kQ9#vZp2!xLm7");
    a["domains"] = json!(["other.org", "example.com"]);
    let result = run(json!({"now": 1, "logins": [a], "data": two_factor_data()}));
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.findings[0].detail, json!({"domain": "example.com", "documentation": "https://example.com/2fa"}));
    let mut b = login("l2", "kQ9#vZp2!xLm7");
    b["domains"] = json!(["other.org"]);
    let result = run(json!({"now": 1, "logins": [b], "data": two_factor_data()}));
    assert_eq!(result.findings[0].detail, json!({"domain": "other.org", "documentation": null}));
}

#[test]
fn a_linked_code_or_passkey_answers_it() {
    let mut coded = login("l1", "kQ9#vZp2!xLm7");
    coded["hasCode"] = json!(true);
    let mut keyed = login("l2", "Wn4$Hj7!Bc2&Ys5");
    keyed["linkedPasskeyIds"] = json!(["p1", "nobody"]);
    let result = run(json!({"now": 1, "logins": [coded, keyed], "passkeys": [{"id": "p1", "rpId": "example.com", "domains": ["example.com"]}], "data": two_factor_data()}));
    assert!(result.findings.is_empty(), "{:?}", ids(&result));
}

fn breaches() -> Value {
    json!({"breaches": [
        ["Alpha", "Alpha", "example.com", "2020-01-01", "2020-02-01", 10, 1],
        ["Beta", "Beta", "example.com", "2023-06-15", "2023-07-01", 10, 1],
        ["Gamma", "Gamma", "example.com", "2024-01-01", "2024-02-01", 10, 0],
    ]})
}

#[test]
fn a_site_breached_after_the_password_was_set_is_compromised() {
    let day = |text: &str| amethystora_vault_core::reports::day_start_ms(text).unwrap();
    let mut old = login("l1", "kQ9#vZp2!xLm7");
    old["passwordChangedAt"] = json!(day("2021-01-01"));
    let result = run(json!({"now": 1, "logins": [old], "data": breaches()}));
    assert_eq!(ids(&result), ["compromisedSite:l1@2023-06-15"]);
    assert_eq!(result.findings[0].detail, json!({"breaches": ["Beta"], "breachDate": "2023-06-15"}));
    // Set on the very day of a breach: not newer than it
    let mut same_day = login("l2", "kQ9#vZp2!xLm7");
    same_day["passwordChangedAt"] = json!(day("2023-06-15"));
    assert!(run(json!({"now": 1, "logins": [same_day], "data": breaches()})).findings.is_empty());
    // Imported with no date: every breach that took passwords counts, in name order
    let mut imported = login("l3", "kQ9#vZp2!xLm7");
    imported["imported"] = json!(true);
    imported["addedAt"] = json!(day("2025-01-01"));
    let result = run(json!({"now": 1, "logins": [imported], "data": breaches()}));
    assert_eq!(result.findings[0].detail["breaches"], json!(["Alpha", "Beta"]));
}

#[test]
fn a_dismissal_holds_until_the_password_or_the_breach_is_newer() {
    let day = |text: &str| amethystora_vault_core::reports::day_start_ms(text).unwrap();
    let mut dismissed = login("l1", "kQ9#vZp2!xLm7");
    dismissed["passwordChangedAt"] = json!(day("2021-01-01"));
    dismissed["healthIgnore"] = json!({"compromisedSite": {"at": day("2024-01-01"), "context": "2023-06-15"}});
    let result = run(json!({"now": 1, "logins": [dismissed.clone()], "data": breaches()}));
    assert!(result.findings.is_empty());
    assert_eq!(result.dismissed, ["compromisedSite:l1@2023-06-15"]);
    // A newer breach alerts again
    dismissed["healthIgnore"]["compromisedSite"]["context"] = json!("2022-01-01");
    assert_eq!(run(json!({"now": 1, "logins": [dismissed.clone()], "data": breaches()})).findings.len(), 1);
    // And so does a password changed after the dismissal
    dismissed["healthIgnore"]["compromisedSite"] = json!({"at": day("2021-06-01"), "context": "2023-06-15"});
    dismissed["passwordChangedAt"] = json!(day("2022-01-01"));
    assert_eq!(run(json!({"now": 1, "logins": [dismissed], "data": breaches()})).findings.len(), 1);
}

#[test]
fn a_reuse_group_is_dismissed_only_when_every_login_says_so_for_this_group() {
    let entry = |context: &str| json!({"reused": {"at": 5, "context": context}});
    let mut a = login("l1", "kQ9#vZp2!xLm7");
    let mut b = login("l2", "kQ9#vZp2!xLm7");
    a["healthIgnore"] = entry("l1,l2");
    let result = run(json!({"now": 1, "logins": [a.clone(), b.clone()]}));
    assert_eq!(ids(&result), ["reused:l1,l2"]);
    b["healthIgnore"] = entry("l1,l2");
    let result = run(json!({"now": 1, "logins": [a.clone(), b.clone()]}));
    assert!(result.findings.is_empty());
    assert_eq!(result.dismissed, ["reused:l1,l2"]);
    // A third login with the password makes another group: the entries no longer say it
    let c = login("l3", "kQ9#vZp2!xLm7");
    assert_eq!(ids(&run(json!({"now": 1, "logins": [a, b, c]}))), ["reused:l1,l2,l3"]);
}

#[test]
fn the_name_and_site_are_words_a_guess_starts_from() {
    // zxcvbn's own figure for this password with these words (the vector of `strength.json`)
    let mut one = login("l1", "larkspur2024");
    one["name"] = json!("Larkspur Mail");
    one["username"] = json!("alex@larkspur.example");
    one["domains"] = json!(["larkspur.example"]);
    let result = run(json!({"now": 1, "logins": [one]}));
    assert_eq!(ids(&result), ["weak:l1"]);
    assert_eq!(result.findings[0].detail, json!({"score": 1, "guessesLog10": 5.91}));
}

#[test]
fn findings_are_sorted_by_severity_then_kind_then_id() {
    let mut first = login("a", "password");
    first["uris"] = json!([{"uri": "http://example.com", "match": null}]);
    let result = run(json!({"now": 1, "logins": [first, login("b", "password")], "pwned": {"password": 3}}));
    assert_eq!(ids(&result), ["exposed:a", "exposed:b", "reused:a,b", "weak:a", "weak:b", "unsecured:a"]);
    let severities: Vec<_> = result.findings.iter().map(|finding| finding.severity).collect();
    assert!(severities.windows(2).all(|pair| pair[0] <= pair[1]));
}

// --- Phase 2 ------------------------------------------------------------------------------------------------------------------

const STRONG: &str = "kQ9#vZp2!xLm7";

/// A login that has a password, a website and a date of now: nothing the phase 2 checks would say about it
fn tidy(id: &str, password: &str, now: i64) -> Value {
    json!({"id": id, "password": password, "uris": [{"uri": "https://example.com", "match": null}], "domains": ["example.com"], "addedAt": now})
}

fn of_kind(result: &ReportResult, kind: Kind) -> Vec<&amethystora_vault_core::reports::Finding> {
    result.findings.iter().filter(|finding| finding.kind == kind).collect()
}

#[test]
fn phase_1_computes_no_phase_2_kind_and_no_score() {
    let input = json!({"now": 1_800_000_000_000i64, "logins": [login("l1", STRONG)], "expiring": [{"id": "c1", "type": "card", "expiresAt": 5}]});
    let first: ReportInput = serde_json::from_value(input.clone()).unwrap();
    let phase1 = report_phase(&first, 1);
    assert!(phase1.findings.is_empty() && phase1.counts.is_empty() && phase1.score.is_none());
    // And the default is phase 2: a login with no website, an old one, an expired card, and a score
    let result = run2(input);
    assert_eq!(ids(&result), ["old:l1", "expired:c1@1970-01-01", "missingFields:l1"]);
    assert!(result.score.is_some());
}

#[test]
fn a_password_is_old_after_the_days_the_setting_says() {
    let now = 1_800_000_000_000i64;
    let aged = |days: i64, extra: i64, setting: Value| {
        let mut one = tidy("l1", STRONG, now);
        one["passwordChangedAt"] = json!(now - days * DAY_MS + extra);
        run2(json!({"now": now, "settings": setting, "logins": [one]}))
    };
    let result = aged(365, 0, json!({"oldPasswordDays": 365}));
    assert_eq!(ids(&result), ["old:l1"]);
    assert_eq!(result.findings[0].detail, json!({"days": 365}));
    // A millisecond short of the day is the day before
    assert!(aged(365, 1, json!({"oldPasswordDays": 365})).findings.is_empty());
    // The setting's own number, and off at 0 or less
    assert_eq!(ids(&aged(91, 0, json!({"oldPasswordDays": 90}))), ["old:l1"]);
    assert!(aged(4000, 0, json!({"oldPasswordDays": 0})).findings.is_empty());
    assert!(aged(4000, 0, json!({"oldPasswordDays": -5})).findings.is_empty());
    // With no setting it is a year; a date after now is a negative number of days, never old
    assert_eq!(ids(&aged(400, 0, json!({}))), ["old:l1"]);
    assert!(aged(-3, 0, json!({})).findings.is_empty());
    // A login made here is dated by when it was added, and an import with no date of its own is never old
    let mut added = tidy("l1", STRONG, now - 800 * DAY_MS);
    assert_eq!(ids(&run2(json!({"now": now, "logins": [added.clone()]}))), ["old:l1"]);
    added["imported"] = json!(true);
    assert!(run2(json!({"now": now, "logins": [added.clone()]})).findings.is_empty());
    added["passwordChangedAt"] = json!(now - 800 * DAY_MS);
    assert_eq!(ids(&run2(json!({"now": now, "logins": [added]}))), ["old:l1"]);
    // A hidden password is skipped
    let mut hidden = tidy("l1", STRONG, now - 800 * DAY_MS);
    hidden["password"] = Value::Null;
    hidden["hiddenPassword"] = json!(true);
    assert!(run2(json!({"now": now, "logins": [hidden]})).findings.is_empty());
}

#[test]
fn an_item_expires_after_its_last_millisecond_and_is_expiring_inside_its_lead_time() {
    let end = expires_at_of_date("2026-12-31").unwrap();
    let card = json!({"id": "c1", "type": "card", "expiresAt": end});
    let at = |now: i64| run2(json!({"now": now, "expiring": [card.clone()]}));
    // Sixty-two whole days away is outside the card's 61, and a millisecond later it is 61
    assert!(at(end - 62 * DAY_MS).findings.is_empty());
    let inside = at(end - 62 * DAY_MS + 1);
    assert_eq!(ids(&inside), ["expiring:c1@2026-12-31"]);
    assert_eq!(inside.findings[0].detail, json!({"type": "card", "days": 61}));
    // Still expiring on the last millisecond, with no day left; expired from the next
    let last = at(end);
    assert_eq!(last.findings[0].detail, json!({"type": "card", "days": 0}));
    let after = at(end + 1);
    assert_eq!(ids(&after), ["expired:c1@2026-12-31"]);
    assert_eq!(after.findings[0].detail, json!({"type": "card"}));
    assert_eq!(after.counts[&Kind::Expired], 1);
    // No logins, so no score: dated items alone don't make one
    assert_eq!(after.score, None);
    // Each type has its own lead time
    for (kind, lead) in [("identity", 183), ("passport", 274), ("pgpKey", 60), ("sshKey", 60)] {
        let item = json!({"id": "d", "type": kind, "expiresAt": end});
        let now = |days: i64| end - days * DAY_MS;
        assert_eq!(run2(json!({"now": now(lead), "expiring": [item.clone()]})).findings.len(), 1, "{kind}");
        assert!(run2(json!({"now": now(lead + 1), "expiring": [item]})).findings.is_empty(), "{kind}");
    }
}

#[test]
fn a_dated_entry_the_engine_cannot_read_is_ignored_and_the_first_one_of_an_id_counts() {
    let end = expires_at_of_date("2026-12-31").unwrap();
    let expiring = json!([
        {"id": "x", "type": "note", "expiresAt": end},
        {"id": "x", "type": "card", "expiresAt": end},
        {"id": "x", "type": "card", "expiresAt": end - 5 * DAY_MS},
        {"id": "zero", "type": "sshKey", "expiresAt": 0},
        {"id": "far", "type": "sshKey", "expiresAt": MAX_EXPIRES_AT + 1},
        {"id": "last", "type": "sshKey", "expiresAt": MAX_EXPIRES_AT}
    ]);
    // The unreadable first entry never takes the id, the second does, and the third is the same id again
    let result = run2(json!({"now": end + 1, "expiring": expiring}));
    assert_eq!(ids(&result), ["expired:x@2026-12-31"]);
}

#[test]
fn a_dismissal_of_an_expiry_holds_for_its_date_and_for_its_kind_alone() {
    let end = expires_at_of_date("2026-12-31").unwrap();
    let dismissal = |kind: &str, context: &str| {
        let mut entries = serde_json::Map::new();
        entries.insert(kind.to_string(), json!({"at": 5, "context": context}));
        Value::Object(entries)
    };
    let item = |ignore: Value, local: Value| json!({"id": "k1", "type": "sshKey", "expiresAt": end, "healthIgnore": ignore, "localIgnore": local});
    let soon = end - 10 * DAY_MS;
    let result = run2(json!({"now": soon, "expiring": [item(dismissal("expiring", "2026-12-31"), json!({}))]}));
    assert!(result.findings.is_empty());
    assert_eq!(result.dismissed, ["expiring:k1@2026-12-31"]);
    // The device's own dismissal counts as the synced one does
    assert!(run2(json!({"now": soon, "expiring": [item(json!({}), dismissal("expiring", "2026-12-31"))]})).findings.is_empty());
    // A renewed item, with another date, alerts again
    assert_eq!(run2(json!({"now": soon, "expiring": [item(dismissal("expiring", "2025-12-31"), json!({}))]})).findings.len(), 1);
    // Dismissing "expiring" does not hide the "expired" that follows it
    assert_eq!(ids(&run2(json!({"now": end + 1, "expiring": [item(dismissal("expiring", "2026-12-31"), json!({}))]}))), ["expired:k1@2026-12-31"]);
    assert!(run2(json!({"now": end + 1, "expiring": [item(dismissal("expired", "2026-12-31"), json!({}))]})).findings.is_empty());
}

#[test]
fn a_password_in_another_logins_history_is_reused_from_history() {
    let now = 1_800_000_000_000i64;
    let mut holder = tidy("l1", "Wn4$Hj7!Bc2&Ys5", now);
    holder["previousPasswords"] = json!([STRONG, ""]);
    let mut again = tidy("l2", STRONG, now);
    again["previousPasswords"] = json!([STRONG]);
    let mut third = tidy("l3", "Tf6@Gp9#Ld3^Rv8", now);
    third["previousPasswords"] = json!([STRONG]);
    let result = run2(json!({"now": now, "logins": [holder, again, third]}));
    let found = of_kind(&result, Kind::HistoryReused);
    // l2's own history never counts; it is named once, with both logins that hold the password in their history
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].id.as_str(), &found[0].detail), ("historyReused:l2", &json!({"with": ["l1", "l3"]})));
    // A login whose password is hidden neither gives nor takes
    let mut hidden = tidy("l1", "Wn4$Hj7!Bc2&Ys5", now);
    hidden["previousPasswords"] = json!([STRONG]);
    hidden["hiddenPassword"] = json!(true);
    let result = run2(json!({"now": now, "logins": [hidden, tidy("l2", STRONG, now)]}));
    assert!(of_kind(&result, Kind::HistoryReused).is_empty());
}

#[test]
fn a_passkey_is_available_when_the_site_offers_one_and_the_vault_has_none() {
    let now = 1_800_000_000_000i64;
    let data = json!({"passkeySites": {"example.com": {}, "other.org": {}}});
    let mut one = tidy("l1", STRONG, now);
    one["domains"] = json!(["other.org", "example.com"]);
    let result = run2(json!({"now": now, "logins": [one.clone()], "data": data}));
    assert_eq!(ids(&result), ["passkeyAvailable:l1"]);
    assert_eq!(result.findings[0].detail, json!({"domain": "example.com"}));
    // Any passkey of one of its domains, linked or not, answers it
    let passkeys = json!([{"id": "p1", "rpId": "other.org", "domains": ["other.org"]}]);
    assert!(run2(json!({"now": now, "logins": [one.clone()], "passkeys": passkeys, "data": data})).findings.is_empty());
    // The password does not matter: a hidden one is still checked
    one["password"] = Value::Null;
    one["hiddenPassword"] = json!(true);
    assert_eq!(ids(&run2(json!({"now": now, "logins": [one], "data": data}))), ["passkeyAvailable:l1"]);
}

#[test]
fn a_login_without_a_password_or_a_website_says_which() {
    let now = 1_800_000_000_000i64;
    let mut bare = tidy("l1", "", now);
    bare["uris"] = json!([{"uri": "   ", "match": null}]);
    bare["password"] = Value::Null;
    let result = run2(json!({"now": now, "logins": [bare.clone()]}));
    assert_eq!(result.findings[0].detail, json!({"password": true, "website": true}));
    // A hidden password is not a missing one, and a rule of the kind never is still a website
    bare["hiddenPassword"] = json!(true);
    bare["uris"] = json!([{"uri": "x", "match": 5}]);
    assert!(run2(json!({"now": now, "logins": [bare]})).findings.is_empty());
    let mut empty = tidy("l2", "", now);
    empty["uris"] = json!([]);
    assert_eq!(run2(json!({"now": now, "logins": [empty]})).findings[0].detail, json!({"password": true, "website": true}));
}

/// The contract's worked example: four logins, `l1` pinned
fn example() -> Value {
    let now = 1_800_000_000_000i64;
    let mut l1 = tidy("l1", "password", now);
    l1["pinned"] = json!(true);
    let l2 = tidy("l2", STRONG, now);
    let l3 = tidy("l3", STRONG, now);
    let mut l4 = tidy("l4", "Tf6@Gp9#Ld3^Rv8", now);
    l4["domains"] = json!(["shop.example"]);
    json!({"now": now, "logins": [l1, l2, l3, l4], "data": {"twoFactor": {"shop.example": {}}, "passkeySites": {"shop.example": {}}}})
}

#[test]
fn the_score_is_the_contracts_ratio_of_penalty_to_total() {
    let result = run2(example());
    assert_eq!(ids(&result), ["reused:l2,l3", "weak:l1", "noTwoStep:l4", "passkeyAvailable:l4"]);
    // T = 2 + 1 + 1 + 1 = 5, P = 4 * 2 + 4 * (1 + 1) + 2 * 1 = 18: floor(5061 / 122)
    assert_eq!(result.score, Some(41));
    // Dismissing the weak finding of l1: P = 10, floor(5045 / 90)
    let mut input = example();
    input["logins"][0]["healthIgnore"] = json!({"weak": {"at": 5, "context": ""}});
    let dismissed = run2(input);
    assert_eq!(dismissed.dismissed, ["weak:l1"]);
    assert_eq!(dismissed.score, Some(56));
    // A vault with no findings is 100, and with no logins there is no score yet
    assert_eq!(run2(json!({"now": 1, "logins": [tidy("l1", STRONG, 1)]})).score, Some(100));
    assert_eq!(run2(json!({"now": 1, "logins": []})).score, None);
}

#[test]
fn a_dated_item_weighs_in_the_total_and_in_the_penalty() {
    let now = 1_800_000_000_000i64;
    let expired = json!({"id": "c1", "type": "card", "expiresAt": now - DAY_MS, "pinned": true});
    let result = run2(json!({"now": now, "logins": [tidy("l1", STRONG, now)], "expiring": [expired]}));
    assert_eq!(ids(&result), ["expired:c1@".to_string() + &amethystora_vault_core::reports::expiry::utc_date_of(now - DAY_MS)]);
    // T = 1 + 2, P = 2 * 2: floor(3023 / 46)
    assert_eq!(result.score, Some(65));
}
