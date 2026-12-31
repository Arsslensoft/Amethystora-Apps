//! Signing in to a server that offers both sign-ins (`opaque2-pq-spec.md` 4): which one runs, the move, what is remembered of the
//! server, and what never happens to an account that used the stronger one.

use std::cell::RefCell;

use serde_json::Value;

use super::common::*;
use crate::kemlock::sync::dpop::DpopKey;
use crate::kemlock::sync::fake::{self, Attack, FakeKemlock, TOTP_CODE};
use crate::kemlock::sync::signin::{self, KeyMark, Memory, Step};
use crate::kemlock::sync::word;
use crate::kemlock::{Secret, SecretKey};
use crate::sync::api::Problem;

fn both(moves: bool) -> FakeKemlock {
    let mut server = server();
    server.combine();
    server.combined_mut().moves = moves;
    server
}

/// A sign-in of a vault that remembers `memory`, which is updated whatever it comes to
fn remembering(server: &mut FakeKemlock, memory: &mut Memory, tweak: impl FnOnce(&mut Tweak)) -> Result<Step, Problem> {
    let mut tweaked = Tweak { memory: RefCell::new(memory.clone()), ..Tweak::default() };
    tweak(&mut tweaked);
    let address = server.server();
    let key = DpopKey::generate();
    server.seen.clear();
    let result = signin::sign_in(server, &tweaked.attempt(&address, EMAIL, PASSWORD, &key), &fake::derive);
    *memory = tweaked.memory.into_inner();
    result
}

fn stopped(server: &mut FakeKemlock, memory: &mut Memory) -> Problem {
    match remembering(server, memory, |_| {}) {
        Err(problem) => problem,
        Ok(_) => panic!("signed in"),
    }
}

/// The bodies of the combined starts of the last sign-in
fn starts(server: &FakeKemlock) -> Vec<Value> {
    server.seen.iter().filter(|seen| seen.path().ends_with("/auth/sign-in/start")).map(|seen| serde_json::from_str(&seen.body).expect("JSON")).collect()
}

#[test]
fn an_account_on_the_older_sign_in_signs_in_in_one_exchange_and_the_identity_is_remembered() {
    let mut server = both(false);
    let mut memory = Memory::default();
    connected(remembering(&mut server, &mut memory, |_| {}));
    assert_eq!((&memory.identity, memory.strong, memory.sig2), (&Some(server.identity_public()), false, false));
    assert_eq!(memory.keys.len(), 1, "the keys are remembered");
    let sent = starts(&server);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].get("opaque1Request").is_some());
    assert_eq!(sent[0]["attempts"].as_array().unwrap().len(), 1);
    assert_eq!(server.requests_to("/auth/opaque/"), 0);
}

#[test]
fn a_granted_sign_in_moves_the_account_and_the_older_sign_in_is_never_asked_for_again() {
    let mut server = both(true);
    let mut memory = Memory::default();
    let first = connected(remembering(&mut server, &mut memory, |_| {}));
    assert!(server.account_mut(EMAIL).record2.is_some(), "the account moved");
    assert!(memory.strong);
    let again = connected(remembering(&mut server, &mut memory, |_| {}));
    assert_eq!(again.root.as_bytes(), first.root.as_bytes());
    assert!(starts(&server)[0].get("opaque1Request").is_none());
}

#[test]
fn a_move_is_made_after_a_second_step_too() {
    let mut server = both(true);
    server.account_mut(EMAIL).totp = Some(TOTP_CODE.into());
    let mut memory = Memory::default();
    connected(remembering(&mut server, &mut memory, |t| t.second = Some(("totp".into(), TOTP_CODE.into()))));
    assert!(server.account_mut(EMAIL).record2.is_some());
    assert!(memory.strong);
}

#[test]
fn a_commit_whose_answer_is_lost_is_sent_once_more() {
    let mut server = both(true);
    server.attack(Attack::CommitAnswerLost);
    let mut memory = Memory::default();
    connected(remembering(&mut server, &mut memory, |_| {}));
    assert_eq!(server.requests_to("/account/sign-in/commit"), 2);
    assert!(server.account_mut(EMAIL).record2.is_some());
    assert!(memory.strong);
}

#[test]
fn of_two_devices_moving_at_once_the_second_is_signed_in_and_takes_the_first_ones_move() {
    let mut server = both(true);
    server.attack(Attack::MovedAtCommit);
    let mut memory = Memory::default();
    let first = connected(remembering(&mut server, &mut memory, |_| {}));
    assert!(!memory.strong, "its own move was refused");
    assert_eq!(server.requests_to("/account/sign-in/commit"), 1);
    let again = connected(remembering(&mut server, &mut memory, |_| {}));
    assert_eq!(again.root.as_bytes(), first.root.as_bytes());
    assert!(memory.strong);
}

#[test]
fn an_account_another_device_moved_during_the_sign_in_is_checked_again() {
    let mut server = both(false);
    server.attack(Attack::MovedBeforeKeys(EMAIL.into()));
    let mut memory = Memory::default();
    let done = connected(remembering(&mut server, &mut memory, |_| {}));
    assert_eq!(server.requests_to("/v2/auth/login/start"), 1);
    assert_eq!(done.root.as_bytes(), server.account(EMAIL).root.as_ref().unwrap().as_bytes());
}

#[test]
fn an_account_with_a_secret_key_moves_and_signs_in_with_it_again() {
    let secret = SecretKey::V2(Secret::random());
    let mut server = FakeKemlock::new(fake::BASE);
    server.make_account_keyed(EMAIL, PASSWORD, &secret);
    server.combine();
    server.combined_mut().moves = true;
    let mut memory = Memory::default();
    let first = connected(remembering(&mut server, &mut memory, |t| t.secret_key = Some(secret.clone())));
    assert!(server.account_mut(EMAIL).record2.is_some(), "the account moved");
    assert!(memory.strong);
    let again = connected(remembering(&mut server, &mut memory, |t| t.secret_key = Some(secret.clone())));
    assert_eq!(again.root.as_bytes(), first.root.as_bytes());
}

#[test]
fn an_account_another_device_moved_opens_under_an_older_epoch() {
    let mut server = both(false);
    server.move_to_opaque2(EMAIL, None);
    server.new_epoch();
    let mut memory = Memory::default();
    let done = connected(remembering(&mut server, &mut memory, |_| {}));
    assert_eq!(done.root.as_bytes(), server.account(EMAIL).root.as_ref().unwrap().as_bytes());
    assert_eq!(starts(&server)[0]["attempts"].as_array().unwrap().len(), 2);
    assert!(memory.strong);
}

#[test]
fn a_server_with_another_identity_is_sent_no_password_exchange() {
    let mut server = both(false);
    let mut memory = Memory::default();
    connected(remembering(&mut server, &mut memory, |_| {}));
    server.new_identity();
    let before = memory.clone();
    assert_eq!(stopped(&mut server, &mut memory), Problem::Kemlock(word::SERVER_CHANGED));
    assert_eq!(memory, before);
    assert_eq!(starts(&server).len(), 0);
}

#[test]
fn an_identity_the_server_does_not_prove_is_not_remembered() {
    let mut server = both(true);
    server.attack(Attack::ForeignIdentity);
    let mut memory = Memory::default();
    assert_eq!(stopped(&mut server, &mut memory), Problem::Kemlock(word::SERVER_CHANGED));
    assert_eq!(memory, Memory::default());
    assert!(server.account_mut(EMAIL).record2.is_none(), "nothing was moved");
}

#[test]
fn a_sign_in_answered_without_an_identity_is_signed_out_of() {
    let mut server = both(true);
    server.attack(Attack::NoIdentity);
    let mut memory = Memory::default();
    assert_eq!(stopped(&mut server, &mut memory), Problem::Kemlock(word::SERVER_CHANGED));
    assert_eq!(memory, Memory::default());
    assert_eq!(server.requests_to("/devices/sign-out"), 1);
}

#[test]
fn a_moved_account_uses_opaque2_on_a_rolled_back_server_and_nothing_older() {
    let mut server = both(true);
    let mut memory = Memory::default();
    connected(remembering(&mut server, &mut memory, |_| {}));
    server.combined_mut().rolled_back = true;
    connected(remembering(&mut server, &mut memory, |_| {}));
    assert_eq!(server.requests_to("/auth/opaque/"), 0);
    // Another identity on such a server is no proof at all
    server.new_identity();
    assert_eq!(stopped(&mut server, &mut memory), Problem::Kemlock(word::SIGN_IN_DOWNGRADE));
    assert_eq!(server.requests_to("/login/"), 0);
}

#[test]
fn a_moved_account_is_never_sent_to_a_server_from_before_the_stronger_sign_in() {
    let mut old = server();
    let mut memory = Memory { strong: true, ..Memory::default() };
    assert_eq!(stopped(&mut old, &mut memory), Problem::Kemlock(word::SIGN_IN_DOWNGRADE));
    assert_eq!(old.requests_to("/auth/opaque/"), 0);
}

#[test]
fn a_restored_server_is_signed_in_to_only_after_the_proof_is_forgotten() {
    let mut server = both(true);
    let mut memory = Memory::default();
    connected(remembering(&mut server, &mut memory, |_| {}));
    server.restore_before_move(EMAIL);
    assert_eq!(stopped(&mut server, &mut memory), Problem::Kemlock(word::WRONG_PASSWORD_PINNED));
    assert!(starts(&server)[0].get("opaque1Request").is_none());
    // What "Server was restored" forgets
    memory.strong = false;
    connected(remembering(&mut server, &mut memory, |_| {}));
    assert!(memory.strong, "moved again");
}

#[test]
fn older_keys_are_refused_until_the_person_goes_on_with_them() {
    let mut server = server();
    let id = server.account(EMAIL).id.to_string();
    let mut memory = Memory::default();
    connected(remembering(&mut server, &mut memory, |_| {}));
    let served = memory.keys[&id].clone();
    assert_eq!(served.version, 1);
    // Other keys under the same version, a newer version seen before, and stronger keys seen before
    let other = KeyMark { version: 1, fingerprint: "00".into() };
    let newer = KeyMark { version: 2, ..served.clone() };
    for (mark, sig2) in [(other, false), (newer, false), (served.clone(), true)] {
        memory.keys.insert(id.clone(), mark.clone());
        memory.sig2 = sig2;
        let before = memory.clone();
        assert_eq!(stopped(&mut server, &mut memory), Problem::Kemlock(word::KEYS_OLDER));
        assert_eq!(memory, before, "nothing was lowered");
        memory.older_keys_accepted = true;
        connected(remembering(&mut server, &mut memory, |_| {}));
        assert_eq!((&memory.keys[&id], memory.sig2), (&served, false));
        memory.older_keys_accepted = false;
    }
    // A newer version than the one seen is taken and remembered
    memory.keys.insert(id.clone(), KeyMark { version: 0, fingerprint: "00".into() });
    connected(remembering(&mut server, &mut memory, |_| {}));
    assert_eq!(memory.keys[&id], served);
}

#[test]
fn a_start_is_repeated_once_and_never_in_a_loop() {
    let mut server = both(false);
    server.attack(Attack::SignInKeysChanged);
    let mut memory = Memory::default();
    connected(remembering(&mut server, &mut memory, |_| {}));
    server.attack(Attack::SignInKeysChanged);
    server.attack(Attack::SignInKeysChanged);
    assert_eq!(stopped(&mut server, &mut memory), Problem::Kemlock(word::SIGN_IN_KEYS_CHANGED));
    assert_eq!(starts(&server).len(), 2);
    server.attack(Attack::LoginStateGone);
    connected(remembering(&mut server, &mut memory, |_| {}));
    assert_eq!(starts(&server).len(), 2);
    server.attack(Attack::FinishRefused);
    connected(remembering(&mut server, &mut memory, |_| {}));
    assert_eq!(starts(&server).len(), 2);
    server.attack(Attack::FinishRefused);
    server.attack(Attack::FinishRefused);
    assert_eq!(stopped(&mut server, &mut memory), Problem::Kemlock(word::WRONG_PASSWORD_OR_SERVER));
    assert_eq!(starts(&server).len(), 2);
}

#[test]
fn what_the_vault_supports_goes_with_every_sign_in_and_refresh_of_a_server_that_asks() {
    let mut server = both(false);
    let mut client = Client::connect(&mut server, EMAIL);
    let body = |server: &FakeKemlock, path: &str| -> Value { serde_json::from_str(&server.seen.iter().rev().find(|seen| seen.path().ends_with(path)).expect(path).body).expect("JSON") };
    assert_eq!(body(&server, "/auth/sign-in/finish")["device"]["clientFeatures"], serde_json::json!(crate::kemlock::sync::CLIENT_FEATURES));
    client.access = None;
    assert!(client.sync(&mut server).problem.is_none());
    assert_eq!(body(&server, "/auth/token")["clientFeatures"], serde_json::json!(crate::kemlock::sync::CLIENT_FEATURES));
    // A server from before it: nothing is said, and nothing is refused
    server.features.retain(|feature| feature != "client-features");
    client.access = None;
    assert!(client.sync(&mut server).problem.is_none());
    assert!(body(&server, "/auth/token").get("clientFeatures").is_none());
}

// --- The second device key ------------------------------------------------------------------------------------------------------

fn keeping_second_keys() -> FakeKemlock {
    let mut server = server();
    server.features.push("device-proof-2".into());
    server
}

#[test]
fn a_second_key_is_made_at_sign_in_kept_and_signs_every_refresh() {
    let mut server = keeping_second_keys();
    let mut client = Client::connect(&mut server, EMAIL);
    let kept = client.connection.kemlock.second_key.clone().expect("a second key");
    assert!(client.connection.kemlock.second_hash.is_some(), "the server answered tokens to it");
    let dpop = client.connection.kemlock.dpop_key.clone();
    // Read back as after a restart, then refreshed
    client.connection.kemlock = serde_json::from_str(&serde_json::to_string(&client.connection.kemlock).unwrap()).unwrap();
    client.access = None;
    assert!(client.sync(&mut server).problem.is_none());
    let refresh: Value = serde_json::from_str(&server.seen.iter().rev().find(|seen| seen.path().ends_with("/auth/token")).unwrap().body).unwrap();
    assert!(refresh.get("deviceProof").is_some());
    assert_eq!(client.connection.kemlock.second_key.as_ref(), Some(&kept));
    assert_eq!(client.connection.kemlock.dpop_key, dpop);
}

#[test]
fn a_second_key_that_is_gone_leads_to_signing_in_and_to_no_request() {
    let mut server = keeping_second_keys();
    let mut client = Client::connect(&mut server, EMAIL);
    client.connection.kemlock.second_key = None;
    client.access = None;
    server.seen.clear();
    for _ in 0..2 {
        assert_eq!(client.sync(&mut server).problem, Some(Problem::LoginExpired));
    }
    assert!(server.seen.is_empty(), "no refresh without its proof");
}

#[test]
fn a_proof_the_server_refuses_is_made_again_once_and_keeps_the_session() {
    let mut server = keeping_second_keys();
    let mut client = Client::connect(&mut server, EMAIL);
    client.access = None;
    server.attack(Attack::DeviceProofInvalid);
    assert!(client.sync(&mut server).problem.is_none());
    client.access = None;
    server.attack(Attack::DeviceProofInvalid);
    server.attack(Attack::DeviceProofInvalid);
    server.seen.clear();
    assert_eq!(client.sync(&mut server).problem, Some(Problem::Kemlock(word::DEVICE_PROOF_REFUSED)));
    assert_eq!(server.requests_to("/auth/token"), 2);
    assert!(client.sync(&mut server).problem.is_none(), "the session is still good");
}

#[test]
fn a_server_that_stopped_keeping_second_keys_is_served_without_one() {
    let mut server = keeping_second_keys();
    let mut client = Client::connect(&mut server, EMAIL);
    server.features.retain(|feature| feature != "device-proof-2");
    client.access = None;
    server.seen.clear();
    // The session still holds the hash in the fake, as a server rolled back would not look at it
    server.forget_second_keys();
    assert!(client.sync(&mut server).problem.is_none());
    let refresh: Value = serde_json::from_str(&server.seen.iter().rev().find(|seen| seen.path().ends_with("/auth/token")).unwrap().body).unwrap();
    assert!(refresh.get("deviceProof").is_none());
}

#[test]
fn a_config_that_cannot_be_read_stops_nothing_for_good() {
    let mut server = keeping_second_keys();
    let mut client = Client::connect(&mut server, EMAIL);
    // A proxy's page, or anything else that is not the server's answer
    server.config_override = Some((404, serde_json::json!({})));
    client.access = None;
    server.seen.clear();
    assert_eq!(client.sync(&mut server).problem, Some(Problem::ServerDown));
    assert_eq!(server.requests_to("/auth/token"), 0, "no refresh without knowing whether it needs its proof");
    server.config_override = None;
    assert!(client.sync(&mut server).problem.is_none());
}

// --- Passkeys, which this vault shows none of -------------------------------------------------------------------------------------

#[test]
fn an_ml_dsa_passkey_is_kept_as_it_is_when_other_items_are_saved() {
    let mut server = server();
    let passkey = serde_json::json!({"id": "5d0a7c1e-2b9f-4e43-8a61-0f6b2c9d4e11", "rpId": "example.test", "userName": "sam", "algorithm": -50, "privateKey": "c2VlZA", "counter": 0});
    let id = server.plant_item(EMAIL, "passkey", &passkey);
    server.sign_manifest(EMAIL);
    let before = (server.wire_of(EMAIL, &id).unwrap(), server.plain_of(EMAIL, &id));
    let mut client = Client::connect(&mut server, EMAIL);
    assert!(client.sync(&mut server).problem.is_none());
    client.put("password", PASSWORD_ID, with_id(password("Mail", "sam", "p1", "mail.example"), PASSWORD_ID));
    assert!(client.sync(&mut server).problem.is_none());
    assert!(client.sync(&mut server).problem.is_none());
    assert_eq!((server.wire_of(EMAIL, &id).unwrap(), server.plain_of(EMAIL, &id)), before);
    // And the vault's signed list still holds it
    assert!(server.manifest(EMAIL).unwrap().entries.iter().any(|entry| entry.item_id.to_string() == id && !entry.deleted));
}
