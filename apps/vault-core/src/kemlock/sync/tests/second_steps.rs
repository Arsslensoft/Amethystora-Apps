//! The second steps of a sign-in beyond an authenticator's code: the email's code asked for again, a security key's
//! assertion (signed here the way an authenticator signs, and checked by the fake server the way a relying party checks it), each with
//! the request it sends; the methods a server lists that the Vault does not know; and every method at once.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

use super::common::*;
use crate::kemlock::conv::b64_decode;
use crate::kemlock::sync::dpop::DpopKey;
use crate::kemlock::sync::fake::{BASE, EMAIL_CODE, FakeAuthenticator, FakeKemlock, RECOVERY_CODE, TOTP_CODE};
use crate::kemlock::sync::second;
use crate::kemlock::sync::signin::{Pending, Prompt, Second, Start, Step, finish_pending};
use crate::kemlock::sync::word;
use crate::sync::api::Problem;

/// The body of the last request the server got at this route
fn last_body(fake: &FakeKemlock, route: &str) -> Value {
    let seen = fake.seen.iter().rev().find(|seen| seen.method == "POST" && seen.path().ends_with(route)).unwrap_or_else(|| panic!("no request to {route}"));
    serde_json::from_str(&seen.body).expect("a JSON body")
}

fn members(body: &Value) -> Vec<&str> {
    let mut names: Vec<&str> = body.as_object().expect("an object").keys().map(String::as_str).collect();
    names.sort_unstable();
    names
}

/// A sign-in that stops at the start of a second step
fn started(fake: &mut FakeKemlock, start: Start) -> Result<(Box<Pending>, Option<Prompt>), Problem> {
    match sign(fake, EMAIL, PASSWORD, &DpopKey::generate(), |t| t.start = Some(start)) {
        Ok(Step::EmailSent(pending)) => Ok((pending, None)),
        Ok(Step::Prompt(pending, prompt)) => Ok((pending, Some(prompt))),
        Ok(Step::Connected(_)) => panic!("connected without the second step"),
        Err(problem) => Err(problem),
    }
}

fn answer<'a>(method: &'a str, code: &'a str) -> Second<'a> {
    Second { method, code }
}

/// What a terminal makes of the key's request: `fido2-assert -G` signs, and prints the authenticator data CBOR-wrapped
fn key_answer_of(key: &FakeAuthenticator, ask: &Value) -> String {
    let rp_id = ask["rp_id"].as_str().unwrap();
    let hash = B64.decode(ask["challenge_hash"].as_str().unwrap()).unwrap();
    let (data, signature) = key.assert(rp_id, &hash);
    let mut wrapped = vec![0x58, u8::try_from(data.len()).unwrap()];
    wrapped.extend_from_slice(&data);
    let printed = vec![ask["challenge_hash"].as_str().unwrap().to_string(), rp_id.to_string(), B64.encode(&wrapped), B64.encode(&signature)];
    let (data, signature) = second::read_assertion(&printed).expect("the tool's output reads");
    second::key_answer(&key.credential_id, &data, &signature)
}

fn ask_of(prompt: Option<Prompt>) -> Value {
    match prompt {
        Some(Prompt::Key(ask)) => ask,
        _ => panic!("a security key was asked for"),
    }
}

// --- The email's code -----------------------------------------------------------------------------------------------------------

#[test]
fn the_emails_code_can_be_sent_again_and_the_last_login_finishes() {
    let mut fake = server();
    fake.require_email_code(EMAIL, EMAIL_CODE);
    let address = fake.server();
    let (first, _) = started(&mut fake, Start::Email).ok().unwrap();
    assert_eq!(fake.account(EMAIL).email_sent, 1);
    assert_eq!(members(&last_body(&fake, "/auth/two-factor/email/send")), ["challenge"]);
    // Sent again: another login with another challenge, whose pending is the one the code goes with
    let (second_login, _) = started(&mut fake, Start::Email).ok().unwrap();
    assert_eq!(fake.account(EMAIL).email_sent, 2);
    drop(first);
    let Ok(Step::Connected(done)) = finish_pending(&mut fake, &address, *second_login, answer("email", EMAIL_CODE)) else { panic!("not connected") };
    assert_eq!(done.state.key_version, 1);
    let body = last_body(&fake, "/auth/two-factor/email");
    assert_eq!(members(&body), ["challenge", "code"]);
    assert_eq!(body["code"], json!(EMAIL_CODE));
}

// --- A security key or passkey --------------------------------------------------------------------------------------------------

#[test]
fn a_security_key_is_asked_for_its_options_and_its_assertion_signs_in() {
    let mut fake = server();
    let key = fake.require_key(EMAIL);
    let address = fake.server();
    assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |_| {}).err(), Some(Problem::TwoFactor(vec![second::WEBAUTHN, second::RECOVERY])));
    let (pending, prompt) = started(&mut fake, Start::Webauthn).ok().unwrap();
    assert_eq!(members(&last_body(&fake, "/auth/two-factor/webauthn/options")), ["challenge"]);
    let ask = ask_of(prompt);
    assert_eq!(ask["rp_id"], json!("kemlock.example.test"));
    assert_eq!(ask["credentials"], json!([B64.encode(&key.credential_id)]));
    let signed = key_answer_of(&key, &ask);
    let Ok(Step::Connected(done)) = finish_pending(&mut fake, &address, *pending, answer("webauthn", &signed)) else { panic!("not connected") };
    assert_eq!(done.state.key_version, 1);
    // What the server got is a `PublicKeyCredential` as `toJSON()` makes it
    let body = last_body(&fake, "/auth/two-factor/webauthn");
    assert_eq!(members(&body), ["challenge", "credential"]);
    let credential = &body["credential"];
    assert_eq!(members(credential), ["clientExtensionResults", "id", "rawId", "response", "type"]);
    assert_eq!(credential["type"], json!("public-key"));
    assert_eq!(b64_decode(credential["id"].as_str().unwrap()).unwrap(), key.credential_id);
    assert_eq!(members(&credential["response"]), ["authenticatorData", "clientDataJSON", "signature"]);
    let client: Value = serde_json::from_slice(&b64_decode(credential["response"]["clientDataJSON"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(client["type"], json!("webauthn.get"));
    assert_eq!(client["origin"], json!(BASE));
}

#[test]
fn a_security_keys_answer_that_does_not_check_out_is_refused() {
    let mut fake = server();
    let key = fake.require_key(EMAIL);
    let address = fake.server();
    // Signed by another key, for another site, or not an answer at all
    let mut other = FakeAuthenticator::new();
    other.credential_id = key.credential_id.clone();
    for (why, signer, rp) in [("another key", &other, "kemlock.example.test"), ("another relying party", &key, "evil.example.test")] {
        let (pending, prompt) = started(&mut fake, Start::Webauthn).ok().unwrap();
        let mut ask = ask_of(prompt);
        ask["rp_id"] = json!(rp);
        let signed = key_answer_of(signer, &ask);
        let attempted = finish_pending(&mut fake, &address, *pending, answer("webauthn", &signed));
        assert_eq!(attempted.err(), Some(Problem::Kemlock(word::SECOND_STEP_REFUSED)), "{why}");
    }
    let (pending, _) = started(&mut fake, Start::Webauthn).ok().unwrap();
    assert_eq!(finish_pending(&mut fake, &address, *pending, answer("webauthn", "not an answer")).err(), Some(Problem::Kemlock(word::SECOND_STEP_REFUSED)));
    // A login kept too long, and an answer for a login that asked for no key
    let (mut stale, prompt) = started(&mut fake, Start::Webauthn).ok().unwrap();
    let signed = key_answer_of(&key, &ask_of(prompt));
    stale.born -= 6 * 60;
    assert_eq!(finish_pending(&mut fake, &address, *stale, answer("webauthn", &signed)).err(), Some(Problem::LoginExpired));
    let (no_request, _) = {
        let mut other_account = server();
        other_account.require_email_code(EMAIL, EMAIL_CODE);
        started(&mut other_account, Start::Email).ok().unwrap()
    };
    assert_eq!(finish_pending(&mut fake, &address, *no_request, answer("webauthn", &signed)).err(), Some(Problem::Unsupported));
}

#[test]
fn a_security_key_asked_of_an_account_without_one_is_unavailable_not_refused() {
    let mut fake = server();
    fake.require_totp(EMAIL, TOTP_CODE);
    assert_eq!(started(&mut fake, Start::Webauthn).err(), Some(Problem::Kemlock(word::SECOND_STEP_UNAVAILABLE)));
}

#[test]
fn a_server_that_asks_the_key_to_sign_for_another_site_gets_nothing_signed() {
    let mut fake = server();
    fake.require_key(EMAIL);
    fake.key_rp_override = Some("github.com".into());
    assert_eq!(started(&mut fake, Start::Webauthn).err(), Some(Problem::Kemlock(word::KEY_REQUEST_REFUSED)));
    assert_eq!(fake.requests_to("/auth/two-factor/webauthn/options"), 1);
    assert_eq!(fake.requests_to("two-factor/webauthn") - 1, 0, "no answer went anywhere");
}

// --- What the server lists ------------------------------------------------------------------------------------------------------

#[test]
fn every_method_an_account_has_is_offered_in_the_servers_order_with_the_recovery_code_last() {
    let mut fake = server();
    fake.require_totp(EMAIL, TOTP_CODE);
    fake.require_email_code(EMAIL, EMAIL_CODE);
    fake.require_key(EMAIL);
    let expected = vec![second::TOTP, second::EMAIL, second::WEBAUTHN, second::RECOVERY];
    assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |_| {}).err(), Some(Problem::TwoFactor(expected)));
}

#[test]
fn a_method_the_vault_does_not_know_is_named_and_the_recovery_code_is_only_what_the_person_chooses() {
    let mut fake = server();
    fake.require_totp(EMAIL, TOTP_CODE);
    // A YubiKey's OTP and Duo are not done, and are named like any other: the YubiKey is used as a security key instead
    fake.account_mut(EMAIL).other_methods = vec!["yubikey".into(), "duo".into(), "carrier-pigeon".into()];
    let key = DpopKey::generate();
    assert_eq!(
        sign(&mut fake, EMAIL, PASSWORD, &key, |_| {}).err(),
        Some(Problem::TwoFactorSome { providers: vec![second::TOTP, second::RECOVERY], unsupported: vec!["yubikey".into(), "duo".into(), "carrier-pigeon".into()] })
    );
    // Nothing the vault does: the recovery code is offered, and it takes naming it to use it
    let mut fake = server();
    fake.account_mut(EMAIL).other_methods = vec!["carrier-pigeon".into(), "smoke-signal".into()];
    fake.account_mut(EMAIL).recovery = Some(RECOVERY_CODE.into());
    let asked = sign(&mut fake, EMAIL, PASSWORD, &key, |_| {}).err();
    assert_eq!(asked, Some(Problem::TwoFactorSome { providers: vec![second::RECOVERY], unsupported: vec!["carrier-pigeon".into(), "smoke-signal".into()] }));
    assert_eq!(asked.as_ref().map(Problem::name), Some("two-factor"));
    let done = connected(sign(&mut fake, EMAIL, PASSWORD, &key, |t| t.second = Some(("recovery".into(), RECOVERY_CODE.into()))));
    assert_eq!(done.state.key_version, 1);
    assert_eq!(fake.account(EMAIL).recovery, None, "the code is spent");
    assert_eq!(asked.map(|problem| problem.detail()), Some(json!({"providers": [8], "unsupported": ["carrier-pigeon", "smoke-signal"]})));
}
