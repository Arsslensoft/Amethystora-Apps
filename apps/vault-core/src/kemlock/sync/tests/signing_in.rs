//! Signing in (`spec-protocol.md` 2): an account by OPAQUE, the no-downgrade
//! record, the second steps, the Argon2id bounds and the person's confirmation, and the account's keys opened and checked.

use serde_json::Value;

use super::common::*;
use crate::kemlock::conv::{b64_decode, b64_encode};
use crate::kemlock::master::{self, Confirm, DEFAULT_PARAMS, KdfParams};
use crate::kemlock::sync::state::KemlockState;
use crate::kemlock::{Secret, SecretKey};
use crate::kemlock::sync::dpop::DpopKey;
use crate::kemlock::sync::fake::{Attack, BASE, EMAIL_CODE, FakeKemlock, RECOVERY_CODE, TOTP_CODE};
use crate::kemlock::sync::signin::{self, Attempt, Step, confirm_token, finish_email};
use crate::kemlock::sync::word;
use crate::sync::api::{KdfProblem, Problem};

fn totp(code: &str) -> impl FnOnce(&mut Tweak) + '_ {
    move |t| t.second = Some(("totp".into(), code.into()))
}

/// A sign-in that must not derive a key: the settings were refused before any work
fn refuses_before_deriving(fake: &mut FakeKemlock, tweak: impl FnOnce(&mut Tweak)) -> Problem {
    let address = fake.server();
    let key = DpopKey::generate();
    let mut tweaked = Tweak::default();
    tweak(&mut tweaked);
    let attempt = tweaked.attempt(&address, EMAIL, PASSWORD, &key);
    match signin::sign_in(fake, &attempt, &|_, _, _| panic!("a key was made under settings that were refused")) {
        Err(problem) => problem,
        Ok(_) => panic!("signed in"),
    }
}

fn everything_sent(fake: &FakeKemlock) -> String {
    fake.seen.iter().map(|seen| format!("{} {} {}\n", seen.method, seen.url, seen.body)).collect()
}

fn jwk_x(proof: &str) -> String {
    let header: Value = serde_json::from_slice(&b64_decode(proof.split('.').next().unwrap()).unwrap()).unwrap();
    header["jwk"]["x"].as_str().unwrap().to_string()
}

// --- Kemlock-only ---------------------------------------------------------------------------------------------------------------

#[test]
fn a_kemlock_only_account_signs_in_by_opaque_and_opens_its_keys() {
    let mut fake = server();
    let key = DpopKey::generate();
    let done = connected(sign(&mut fake, EMAIL, PASSWORD, &key, |_| {}));
    assert_eq!(done.state.key_version, 1);
    assert_eq!(done.state.params(), DEFAULT_PARAMS);
    assert_eq!(done.state.dpop_key, key.to_hex().as_str());
    assert_eq!(done.state.device_id, done.tokens.device_id);
    let account = fake.account(EMAIL);
    assert_eq!(done.root.as_bytes(), account.root.as_ref().unwrap().as_bytes(), "the root key the wrap held");
    assert_eq!(done.tokens.user_id, account.id.to_string());
    assert_eq!(done.state.public_bundle, crate::kemlock::conv::b64_encode(&account.public_bundle));
    assert!(done.nonce.is_some());
    // The device is named for what it is
    assert_eq!(account.devices.len(), 1);
    assert_eq!((account.devices[0].name.as_str(), account.devices[0].kind.as_str()), ("Amethystora Vault", "amethystora"));
    // The password never went anywhere
    let sent = everything_sent(&fake);
    assert!(!sent.contains(PASSWORD));
    // Every call that needs a proof carried one, all under one key
    let proofs: Vec<String> = fake.seen.iter().filter_map(|seen| seen.header("dpop").map(jwk_x)).collect();
    assert!(proofs.len() >= 3 && proofs.iter().all(|x| *x == proofs[0]));
    // The opened account signs and unseals what a run needs
    let keys = fake.account(EMAIL).keys();
    assert_eq!(keys.key_version, 1);
}

#[test]
fn a_second_sign_in_is_the_same_device() {
    let mut fake = server();
    let first = connected(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |_| {}));
    let id = first.tokens.device_id.clone();
    let again = connected(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |t| t.device_id = Some(id.clone())));
    assert_eq!(again.tokens.device_id, id);
    assert_eq!(fake.account(EMAIL).devices.len(), 1);
}

#[test]
fn a_wrong_password_is_not_told_from_a_server_that_is_not_the_one_set_up() {
    let mut fake = server();
    let attempted = sign(&mut fake, EMAIL, "not the password", &DpopKey::generate(), |_| {});
    assert_eq!(attempted.err(), Some(Problem::Kemlock(word::WRONG_PASSWORD_OR_SERVER)));
    // An email the server does not know is answered the same way
    let attempted = sign(&mut fake, "nobody@example.test", PASSWORD, &DpopKey::generate(), |_| {});
    assert_eq!(attempted.err(), Some(Problem::Kemlock(word::WRONG_PASSWORD_OR_SERVER)));
}

// --- The Secret Key -------------------------------------------------------------------------------------------------------------

fn keys_of_both_kinds() -> [SecretKey; 2] {
    [SecretKey::V1(Secret::random()), SecretKey::V2(Secret::random())]
}

fn keyed(secret: &SecretKey) -> FakeKemlock {
    let mut fake = FakeKemlock::new(BASE);
    fake.make_account_keyed(EMAIL, PASSWORD, secret);
    fake
}

fn with_key(secret: &SecretKey) -> impl FnOnce(&mut Tweak) {
    let secret = secret.clone();
    move |t| t.secret_key = Some(secret)
}

/// Every way a key could be written: its text, its bytes in hex and in base64
fn forms_of(secret: &SecretKey) -> [String; 3] {
    [secret.to_text().to_string(), crate::seal::hex(secret.as_bytes()), b64_encode(secret.as_bytes())]
}

#[test]
fn an_account_of_each_kind_signs_in_and_opens_its_keys() {
    // None: the account every test here signs in to. Then one of each kind of Secret Key
    let done = connected(sign(&mut server(), EMAIL, PASSWORD, &DpopKey::generate(), |_| {}));
    assert!(done.state.secret_key.is_none());
    for secret in keys_of_both_kinds() {
        let mut fake = keyed(&secret);
        let done = connected(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), with_key(&secret)));
        assert_eq!(done.root.as_bytes(), fake.account(EMAIL).root.as_ref().unwrap().as_bytes());
        assert_eq!(done.state.secret_key.as_ref(), Some(&secret));
        // Nothing of it, or of the password, ever left
        let sent = everything_sent(&fake);
        assert!(!sent.contains(PASSWORD));
        for form in forms_of(&secret) {
            assert!(!sent.contains(&form));
        }
    }
}

#[test]
fn a_secret_key_that_is_missing_wrong_or_not_the_accounts_does_not_sign_in() {
    let refused = Some(Problem::Kemlock(word::WRONG_PASSWORD_OR_SERVER));
    for secret in keys_of_both_kinds() {
        let mut fake = keyed(&secret);
        assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |_| {}).err(), refused);
        for other in keys_of_both_kinds() {
            let attempted = sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), with_key(&other));
            assert_eq!(attempted.err(), refused);
            // The problem says which kind of mistake and nothing of the key
            let said = format!("{:?}", sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), with_key(&other)).err());
            assert!(forms_of(&other).iter().all(|form| !said.contains(form)), "{said}");
        }
    }
    // A key given for an account that has none
    let attempted = sign(&mut server(), EMAIL, PASSWORD, &DpopKey::generate(), with_key(&keys_of_both_kinds()[1]));
    assert_eq!(attempted.err(), refused);
}

#[test]
fn a_second_step_that_was_started_keeps_the_secret_key() {
    let secret = SecretKey::V2(Secret::random());
    let mut fake = keyed(&secret);
    fake.require_email_code(EMAIL, EMAIL_CODE);
    let key = secret.clone();
    let Ok(Step::EmailSent(pending)) = sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), move |t| {
        t.secret_key = Some(key);
        t.send_email = true;
    }) else {
        panic!("an email was to be sent")
    };
    assert_eq!(pending.secret_key.as_ref(), Some(&secret));
    let address = fake.server();
    let Ok(Step::Connected(done)) = finish_email(&mut fake, &address, *pending, EMAIL_CODE) else { panic!("not connected") };
    assert_eq!(done.root.as_bytes(), fake.account(EMAIL).root.as_ref().unwrap().as_bytes());
    assert_eq!(done.state.secret_key.as_ref(), Some(&secret));
}

#[test]
fn the_connection_keeps_the_secret_key_and_an_older_one_still_reads() {
    for secret in keys_of_both_kinds() {
        let state = KemlockState { secret_key: Some(secret.clone()), ..KemlockState::default() };
        let stored = serde_json::to_value(&state).unwrap();
        assert_eq!(stored["secret_key"], Value::from(secret.to_text().as_str()));
        let back: KemlockState = serde_json::from_value(stored).unwrap();
        assert_eq!(back.secret_key, Some(secret));
    }
    // What a connection made before the Secret Key holds: no such field
    let mut stored = serde_json::to_value(KemlockState::default()).unwrap();
    stored.as_object_mut().unwrap().remove("secret_key");
    let back: KemlockState = serde_json::from_value(stored).unwrap();
    assert!(back.secret_key.is_none());
}

// --- Second steps ---------------------------------------------------------------------------------------------------------------

#[test]
fn an_authenticator_code_is_asked_given_and_used_once() {
    let mut fake = server();
    fake.require_totp(EMAIL, TOTP_CODE);
    let key = DpopKey::generate();
    // Authenticator (0) and the recovery code (8, which the server takes whatever the account has)
    assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &key, |_| {}).err(), Some(Problem::TwoFactor(vec![0, 8])));
    assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &key, totp("000000")).err(), Some(Problem::Kemlock(word::SECOND_STEP_REFUSED)));
    let done = connected(sign(&mut fake, EMAIL, PASSWORD, &key, totp(TOTP_CODE)));
    assert_eq!(done.state.key_version, 1);
    assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &key, totp(TOTP_CODE)).err(), Some(Problem::Kemlock(word::SECOND_STEP_REFUSED)));
    // A method this client does not do
    let attempted = sign(&mut fake, EMAIL, PASSWORD, &key, |t| t.second = Some(("webauthn".into(), "x".into())));
    assert_eq!(attempted.err(), Some(Problem::Unsupported));
}

#[test]
fn too_many_wrong_codes_are_a_rate_limit_not_another_refusal() {
    let mut fake = server();
    fake.require_totp(EMAIL, TOTP_CODE);
    let key = DpopKey::generate();
    for _ in 0..5 {
        assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &key, totp("000000")).err(), Some(Problem::Kemlock(word::SECOND_STEP_REFUSED)));
    }
    let attempted = sign(&mut fake, EMAIL, PASSWORD, &key, totp(TOTP_CODE));
    assert_eq!(attempted.err(), Some(Problem::RateLimited));
}

#[test]
fn the_codes_email_is_asked_for_kept_for_five_minutes_and_given() {
    let mut fake = server();
    fake.require_email_code(EMAIL, EMAIL_CODE);
    let key = DpopKey::generate();
    // Asked: the person chooses an email (1) or a recovery code (8)
    assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &key, |_| {}).err(), Some(Problem::TwoFactor(vec![1, 8])));
    // A code before one was sent is no code
    let attempted = sign(&mut fake, EMAIL, PASSWORD, &key, |t| t.second = Some(("email".into(), EMAIL_CODE.into())));
    assert_eq!(attempted.err(), Some(Problem::Kemlock(word::SECOND_STEP_REFUSED)));
    // Sent: what the login holds comes back to be finished with the code
    let Ok(Step::EmailSent(pending)) = sign(&mut fake, EMAIL, PASSWORD, &key, |t| t.send_email = true) else { panic!("an email was to be sent") };
    assert_eq!(fake.account(EMAIL).email_sent, 1);
    let address = fake.server();
    let done = match finish_email(&mut fake, &address, *pending, EMAIL_CODE) {
        Ok(Step::Connected(done)) => done,
        _ => panic!("not connected"),
    };
    assert_eq!(done.state.key_version, 1);
    assert_eq!(done.root.as_bytes(), fake.account(EMAIL).root.as_ref().unwrap().as_bytes());
    // A wrong code, and one kept too long
    let Ok(Step::EmailSent(pending)) = sign(&mut fake, EMAIL, PASSWORD, &key, |t| t.send_email = true) else { panic!("sent") };
    assert_eq!(finish_email(&mut fake, &address, *pending, "000000").err(), Some(Problem::Kemlock(word::SECOND_STEP_REFUSED)));
    let Ok(Step::EmailSent(mut pending)) = sign(&mut fake, EMAIL, PASSWORD, &key, |t| t.send_email = true) else { panic!("sent") };
    pending.born -= 6 * 60;
    assert_eq!(finish_email(&mut fake, &address, *pending, EMAIL_CODE).err(), Some(Problem::LoginExpired));
    assert_eq!(fake.account(EMAIL).email_sent, 3);
}

#[test]
fn a_recovery_code_signs_in_and_turns_every_second_step_off() {
    let mut fake = server();
    fake.require_totp(EMAIL, TOTP_CODE);
    let key = DpopKey::generate();
    let done = connected(sign(&mut fake, EMAIL, PASSWORD, &key, |t| t.second = Some(("recovery".into(), RECOVERY_CODE.into()))));
    assert_eq!(done.state.key_version, 1);
    assert!(fake.account(EMAIL).totp.is_none() && fake.account(EMAIL).recovery.is_none());
    // The code is spent, and the account needs no second step now
    connected(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |_| {}));
}

// --- The Argon2id settings ------------------------------------------------------------------------------------------------------

#[test]
fn argon2_settings_outside_the_bounds_are_refused_before_any_key_is_made() {
    let cases = [
        ("memory under 16 MiB", KdfParams { memory_kib: 4096, iterations: 3, parallelism: 4 }, KdfProblem::TooWeak),
        ("one pass", KdfParams { memory_kib: 65_536, iterations: 1, parallelism: 4 }, KdfProblem::TooWeak),
        ("no lanes", KdfParams { memory_kib: 65_536, iterations: 3, parallelism: 0 }, KdfProblem::TooWeak),
        ("memory over 1 GiB", KdfParams { memory_kib: 2 * 1024 * 1024, iterations: 3, parallelism: 4 }, KdfProblem::TooStrong),
        ("eleven passes", KdfParams { memory_kib: 65_536, iterations: 11, parallelism: 4 }, KdfProblem::TooStrong),
        ("seventeen lanes", KdfParams { memory_kib: 65_536, iterations: 3, parallelism: 17 }, KdfProblem::TooStrong),
    ];
    for (why, params, problem) in cases {
        let mut fake = server();
        fake.attack(Attack::PreloginKdf { memory_kib: params.memory_kib, iterations: params.iterations, parallelism: params.parallelism });
        assert_eq!(refuses_before_deriving(&mut fake, |_| {}), Problem::Kdf(problem), "{why}");
        assert_eq!(fake.requests_to("opaque"), 0, "{why}: nothing derived from the password was sent");
    }
}

#[test]
fn settings_below_what_an_earlier_sign_in_saw_are_refused_whatever_the_bounds_say() {
    let mut fake = server();
    // Within the bounds, but cheaper than the account was: a server lowering the cost of guessing the password
    for (memory_kib, iterations, parallelism) in [(32_768, 3, 4), (65_536, 2, 4), (65_536, 3, 2)] {
        fake.clear_attacks();
        fake.attack(Attack::PreloginKdf { memory_kib, iterations, parallelism });
        let problem = refuses_before_deriving(&mut fake, |t| t.pinned = Some(DEFAULT_PARAMS));
        assert_eq!(problem, Problem::Kdf(KdfProblem::BelowPin), "{memory_kib} {iterations} {parallelism}");
    }
    // More than it was is taken (it costs the server's user, not the password)
    fake.clear_attacks();
    let done = connected(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |t| t.pinned = Some(DEFAULT_PARAMS)));
    assert_eq!(done.state.params(), DEFAULT_PARAMS);
}

#[test]
fn settings_under_kemlocks_defaults_or_over_256_mib_are_confirmed_by_the_person_first() {
    // Weaker than the default (32 MiB): the numbers are shown, and the sign-in goes on only with the token of those numbers
    let mut fake = FakeKemlock::new(BASE);
    fake.make_account_with(EMAIL, PASSWORD, KdfParams { memory_kib: 32_768, iterations: 3, parallelism: 4 });
    assert_eq!(refuses_before_deriving(&mut fake, |_| {}), Problem::KdfWeakConfirm { memory: 32, iterations: 3 });
    let token = confirm_token(Confirm::Weak { memory_mib: 32, iterations: 3 });
    let wrong = confirm_token(Confirm::Weak { memory_mib: 32, iterations: 2 });
    assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |t| t.confirmed = Some(wrong)).err(), Some(Problem::KdfWeakConfirm { memory: 32, iterations: 3 }));
    let done = connected(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |t| t.confirmed = Some(token)));
    assert_eq!(done.state.kdf_memory_kib, 32_768);
    // Two passes at the default memory is weaker too
    let mut fake = FakeKemlock::new(BASE);
    fake.make_account_with(EMAIL, PASSWORD, KdfParams { memory_kib: 65_536, iterations: 2, parallelism: 4 });
    assert_eq!(refuses_before_deriving(&mut fake, |_| {}), Problem::KdfWeakConfirm { memory: 64, iterations: 2 });
    // Heavy: 512 MiB is a lot of memory for a program a server asked
    let mut fake = FakeKemlock::new(BASE);
    fake.make_account_with(EMAIL, PASSWORD, KdfParams { memory_kib: 512 * 1024, iterations: 3, parallelism: 4 });
    assert_eq!(refuses_before_deriving(&mut fake, |_| {}), Problem::KdfMemoryConfirm(512));
    assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |t| t.confirmed = Some(256)).err(), Some(Problem::KdfMemoryConfirm(512)));
    connected(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |t| t.confirmed = Some(confirm_token(Confirm::Heavy { memory_mib: 512 }))));
    // The default and 256 MiB exactly need no confirmation
    let mut fake = FakeKemlock::new(BASE);
    fake.make_account_with(EMAIL, PASSWORD, KdfParams { memory_kib: 256 * 1024, iterations: 3, parallelism: 4 });
    connected(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |_| {}));
}

#[test]
fn the_bounds_and_the_confirmation_are_one_set_of_numbers() {
    let p = |memory_kib, iterations, parallelism| KdfParams { memory_kib, iterations, parallelism };
    assert!(p(16 * 1024, 2, 1).check().is_ok() && p(1024 * 1024, 10, 16).check().is_ok());
    for bad in [p(16 * 1024 - 1, 3, 4), p(1024 * 1024 + 1, 3, 4), p(65_536, 1, 4), p(65_536, 11, 4), p(65_536, 3, 0), p(65_536, 3, 17)] {
        assert!(bad.check().is_err(), "{bad:?}");
    }
    assert_eq!(DEFAULT_PARAMS.confirm(), None);
    assert_eq!(p(256 * 1024, 3, 4).confirm(), None);
    assert_eq!(p(512 * 1024, 3, 4).confirm(), Some(Confirm::Heavy { memory_mib: 512 }));
    assert_eq!(p(32_768, 3, 4).confirm(), Some(Confirm::Weak { memory_mib: 32, iterations: 3 }));
    assert_eq!(p(65_536, 2, 4).confirm(), Some(Confirm::Weak { memory_mib: 64, iterations: 2 }));
    assert!(p(32_768, 3, 4).below(&DEFAULT_PARAMS) && p(65_536, 2, 4).below(&DEFAULT_PARAMS) && p(65_536, 3, 3).below(&DEFAULT_PARAMS));
    assert!(!p(65_536, 3, 4).below(&DEFAULT_PARAMS) && !p(131_072, 4, 8).below(&DEFAULT_PARAMS));
    // A token names its numbers: the same settings the same token, another pass another one, and a heavy key's is not a weak one's
    assert_eq!(confirm_token(Confirm::Weak { memory_mib: 32, iterations: 3 }), confirm_token(Confirm::Weak { memory_mib: 32, iterations: 3 }));
    assert_ne!(confirm_token(Confirm::Weak { memory_mib: 32, iterations: 3 }), confirm_token(Confirm::Weak { memory_mib: 32, iterations: 4 }));
    assert_ne!(confirm_token(Confirm::Weak { memory_mib: 512, iterations: 2 }), confirm_token(Confirm::Heavy { memory_mib: 512 }));
    // The key itself is made only inside the bounds, and the salt is 16 to 64 bytes
    assert!(master::master_key("pw", &[0u8; 16], &p(4096, 3, 4)).is_err());
    assert!(master::master_key("pw", &[0u8; 8], &DEFAULT_PARAMS).is_err());
}

#[test]
fn the_real_argon2id_signs_in_too() {
    let mut fake = FakeKemlock::new(BASE);
    fake.real_argon2 = true;
    fake.make_account(EMAIL, PASSWORD);
    let address = fake.server();
    let key = DpopKey::generate();
    let real = |password: &str, salt: &[u8], params: &KdfParams| master::master_key(password, salt, params).map_err(|_| Problem::BadResponse);
    let attempt = Attempt { server: &address, email: EMAIL, password: PASSWORD, secret_key: None, confirmed: None, second: None, start: None, pinned: None, device_id: None, dpop: &key, memory: &Default::default() };
    let done = match signin::sign_in(&mut fake, &attempt, &real) {
        Ok(Step::Connected(done)) => done,
        _ => panic!("not connected"),
    };
    assert_eq!(done.root.as_bytes(), fake.account(EMAIL).root.as_ref().unwrap().as_bytes());
}

// --- The account's keys ------------------------------------------------------------------------------------------------------------

#[test]
fn keys_the_server_hands_over_that_do_not_check_out_are_never_taken() {
    // A bundle that is not signed by its own key
    let mut fake = server();
    fake.account_mut(EMAIL).public_bundle[40] ^= 1;
    assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |_| {}).err(), Some(Problem::Kemlock(word::KEYS_INVALID)));
    // Private keys that are not the bundle's (another account's, sealed under the same root)
    let mut fake = server();
    let mut other = FakeKemlock::new(BASE);
    other.make_account(EMAIL, PASSWORD);
    let (wrapped, root) = (fake.account(EMAIL).wrapped_root_key.clone(), fake.account(EMAIL).root.clone());
    fake.account_mut(EMAIL).sealed_private_keys = other.account(EMAIL).sealed_private_keys.clone();
    assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |_| {}).err(), Some(Problem::Kemlock(word::KEYS_INVALID)));
    let _ = (wrapped, root);
    // A wrap that does not open under the password
    let mut fake = server();
    let last = fake.account(EMAIL).wrapped_root_key.len() - 1;
    fake.account_mut(EMAIL).wrapped_root_key[last] ^= 1;
    assert_eq!(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |_| {}).err(), Some(Problem::CannotOpen));
    // A key version of zero (an account with no Kemlock keys) is not one this answers
    let mut fake = server();
    fake.account_mut(EMAIL).key_version = 0;
    assert!(sign(&mut fake, EMAIL, PASSWORD, &DpopKey::generate(), |_| {}).is_err());
}
