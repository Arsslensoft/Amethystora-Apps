//! Move from Vaultwarden: an old server's Logins read into the vault, sign-in's second step and new device, the refusals, and that nothing
//! is ever written to the old server.

use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::fake::{Fake, BASE, EMAIL, PASSWORD};
use super::items::already_there;
use super::{crypto, read, send_code, Ask};
use crate::items::{KIND_ACCOUNT, KIND_PASSWORD};
use crate::protocol::Approval;
use crate::sync::address::Server;
use crate::sync::api::{KdfProblem, Problem};
use crate::sync::map::{self, Local};

const DEVICE: &str = "5c1f0000-0000-4000-8000-000000000001";

fn derive(password: &[u8], email: &str, kdf: &crypto::Kdf) -> Result<Zeroizing<[u8; 32]>, KdfProblem> {
    crypto::master_key(password, email, kdf)
}

fn ask<'a>(server: &'a Server, password: &'a [u8]) -> Ask<'a> {
    Ask { server, email: EMAIL, password, confirmed: None, two_factor: None, new_device: None, device: DEVICE }
}

fn server() -> Server {
    Server::from_address(BASE).unwrap()
}

fn local_of(write: &crate::sync::merge::Write) -> Local {
    Local { kind: write.kind.clone(), id: write.id.clone(), name: write.name.clone(), meta: write.meta.clone(), approval: Approval::WhileOpen, value: write.value.clone() }
}

fn stocked() -> Fake {
    let mut fake = Fake::default();
    fake.add_login("GitHub", "sam", "hunter2-but-longer", "https://github.com/login", None, Some("work account"));
    fake.add_login("Example", "me@example.test", "another-secret", "https://example.test", Some("otpauth://totp/Example:me?secret=JBSWY3DPEHPK3PXP&issuer=Example"), None);
    fake.add_login("Only a code", "", "", "", Some("JBSWY3DPEHPK3PXP"), None);
    fake
}

#[test]
fn a_code_with_notes_brings_the_notes_and_a_login_that_makes_nothing_is_unreadable() {
    let mut fake = Fake::default();
    fake.add_login("Code and notes", "", "", "", Some("JBSWY3DPEHPK3PXP"), Some("where the backup is"));
    fake.add_login("Nothing usable", "", "", "", Some("not a secret!"), None);
    let server = server();
    let moved = read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 1_800_000_000_000).unwrap();
    assert_eq!((moved.counts.logins, moved.counts.unreadable), (1, 1));
    let kinds: Vec<&str> = moved.writes.iter().map(|write| write.kind.as_str()).collect();
    assert_eq!(kinds, [KIND_PASSWORD, KIND_ACCOUNT]);
}

#[test]
fn logins_come_in_as_password_items_and_a_login_with_a_code_brings_an_authenticator_account_too() {
    let mut fake = stocked();
    fake.add_other(2, "A note");
    fake.add_other(3, "A card");
    fake.add_other(4, "An identity");
    fake.add_other(5, "An SSH key");
    let server = server();
    let moved = read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 1_800_000_000_000).unwrap();
    assert_eq!(moved.counts.logins, 3);
    assert_eq!(moved.counts.left_alone, 4, "a note, a card, an identity and an SSH key item are counted and left alone");
    assert_eq!((moved.counts.organization, moved.counts.trashed, moved.counts.unreadable), (0, 0, 0));
    let kinds: Vec<&str> = moved.writes.iter().map(|write| write.kind.as_str()).collect();
    assert_eq!(kinds, [KIND_PASSWORD, KIND_PASSWORD, KIND_ACCOUNT, KIND_ACCOUNT]);
    let first = map::password(&local_of(&moved.writes[0])).unwrap();
    assert_eq!((first.title.as_str(), first.username.as_str(), first.address.as_str(), first.password.as_str()), ("GitHub", "sam", "https://github.com/login", "hunter2-but-longer"));
    assert_eq!(first.note.as_ref().map(|note| note.as_str()), Some("work account"));
    let account = map::account(&local_of(&moved.writes[2])).unwrap();
    assert_eq!((account.issuer.as_str(), account.secret.as_str()), ("Example", "JBSWY3DPEHPK3PXP"));
    // A login that is only a code is the authenticator account alone, named for the login
    let bare = map::account(&local_of(&moved.writes[3])).unwrap();
    assert_eq!(bare.issuer, "Only a code");
    // Every item has an id of its own
    let mut ids: Vec<&str> = moved.writes.iter().map(|write| write.id.as_str()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 4);
}

#[test]
fn nothing_is_ever_written_to_the_old_server() {
    let mut fake = stocked();
    let server = server();
    read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 1).unwrap();
    assert!(fake.writes().is_empty(), "{:?}", fake.writes());
    assert!(fake.seen.iter().any(|seen| seen.url.ends_with("/api/sync?excludeDomains=true")));
    // The password itself never goes: only its hash
    assert!(fake.seen.iter().all(|seen| !seen.body.contains(PASSWORD)));
}

#[test]
fn the_trash_an_organizations_items_and_what_does_not_open_are_not_brought() {
    let mut fake = stocked();
    let trashed = fake.add_login("In the trash", "x", "y", "", None, None);
    fake.find_mut(&trashed).unwrap()["deletedDate"] = json!("2026-02-01T00:00:00.0000000Z");
    let shared = fake.add_login("Shared", "x", "y", "", None, None);
    fake.find_mut(&shared).unwrap()["organizationId"] = json!("3f2504e0-4f89-11d3-9a0c-0305e82c3301");
    let tampered = fake.add_login("Tampered", "x", "y", "https://example.test/a", None, None);
    let somewhere_else = fake.ciphers[0]["name"].clone();
    fake.find_mut(&tampered).unwrap()["login"]["uris"][0]["uriChecksum"] = somewhere_else;
    let empty = fake.add_login("Empty", "", "", "", None, None);
    fake.find_mut(&empty).unwrap()["login"] = json!({"username": null, "password": null, "totp": null, "uris": null});
    fake.find_mut(&empty).unwrap()["notes"] = Value::Null;
    let server = server();
    let moved = read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 1).unwrap();
    assert_eq!(moved.counts.logins, 3);
    assert_eq!((moved.counts.trashed, moved.counts.organization, moved.counts.unreadable, moved.counts.left_alone), (1, 1, 1, 1));
}

#[test]
fn a_second_step_is_asked_for_and_then_taken() {
    let mut fake = stocked();
    fake.two_factor = Some((0, "123456"));
    let server = server();
    assert_eq!(read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 1).err(), Some(Problem::TwoFactor(vec![0])));
    let mut with = ask(&server, PASSWORD.as_bytes());
    with.two_factor = Some((0, "000000"));
    assert!(matches!(read(&mut fake, &derive, &with, 1).err(), Some(Problem::TwoFactor(_))), "a wrong code is asked for again");
    with.two_factor = Some((0, "123456"));
    assert_eq!(read(&mut fake, &derive, &with, 1).unwrap().counts.logins, 3);
}

#[test]
fn an_emails_code_and_a_new_devices_code_are_sent_when_asked() {
    let mut fake = stocked();
    fake.two_factor = Some((1, "654321"));
    fake.new_device = Some("111222");
    let server = server();
    send_code(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), false).unwrap();
    send_code(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), true).unwrap();
    assert!(fake.seen.iter().any(|seen| seen.url.ends_with("/two-factor/send-email-login")));
    assert!(fake.seen.iter().any(|seen| seen.url.ends_with("/accounts/resend-new-device-otp")));
    let mut with = ask(&server, PASSWORD.as_bytes());
    with.two_factor = Some((1, "654321"));
    assert_eq!(read(&mut fake, &derive, &with, 1).err(), Some(Problem::NewDevice));
    with.new_device = Some("111222");
    assert_eq!(read(&mut fake, &derive, &with, 1).unwrap().counts.logins, 3);
    assert!(fake.writes().is_empty());
}

#[test]
fn a_wrong_password_is_the_servers_refusal_and_nothing_more() {
    let mut fake = stocked();
    let server = server();
    let result = read(&mut fake, &derive, &ask(&server, b"not the password"), 1);
    assert!(matches!(result.err(), Some(Problem::ServerSaid(_))));
    assert!(fake.seen.iter().all(|seen| !seen.url.contains("/api/sync")), "no sync is asked for without a login");
}

#[test]
fn a_server_that_changes_the_account_between_login_and_sync_is_refused() {
    let server = server();
    let mut fake = stocked();
    fake.hook = Some(Box::new(|sync| sync["profile"]["email"] = json!("someone.else@example.test")));
    assert_eq!(read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 1).err(), Some(Problem::IdentityChanged));
    let mut fake = stocked();
    fake.hook = Some(Box::new(|sync| sync["profile"]["key"] = json!("2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")));
    assert_eq!(read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 1).err(), Some(Problem::KeysChanged));
    let mut fake = stocked();
    fake.hook = Some(Box::new(|sync| sync["profile"]["privateKey"] = json!("7.something")));
    assert_eq!(read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 1).err(), Some(Problem::NewerEncryption));
}

#[test]
fn a_weak_key_asks_the_person_before_it_is_computed_and_a_too_weak_one_is_refused() {
    let server = server();
    let weak = crypto::Kdf { kind: 0, iterations: 300_000, memory: None, parallelism: None };
    let mut fake = Fake::new(weak);
    assert_eq!(read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 1).err(), Some(Problem::KdfConfirm(300_000)));
    let mut agreed = ask(&server, PASSWORD.as_bytes());
    agreed.confirmed = Some(300_000);
    assert!(read(&mut fake, &derive, &agreed, 1).is_ok());
    let too_weak = crypto::Kdf { kind: 0, iterations: 5000, memory: None, parallelism: None };
    let mut fake = Fake::new(too_weak);
    assert_eq!(read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 1).err(), Some(Problem::Kdf(KdfProblem::TooWeak)));
}

#[test]
fn what_the_vault_already_has_is_not_added_again() {
    let mut fake = stocked();
    let server = server();
    let first = read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 1).unwrap();
    let held: Vec<Local> = first.writes.iter().map(local_of).collect();
    let again = read(&mut fake, &derive, &ask(&server, PASSWORD.as_bytes()), 2).unwrap();
    assert!(again.writes.iter().all(|write| already_there(write, &held)));
    assert!(first.writes.iter().all(|write| !already_there(write, &[])));
    // Another password under the same title is another item
    let mut other = Fake::default();
    other.add_login("GitHub", "sam", "a different password", "https://github.com/login", None, None);
    let different = read(&mut other, &derive, &ask(&server, PASSWORD.as_bytes()), 3).unwrap();
    assert!(!already_there(&different.writes[0], &held));
    // An item in the vault's trash does not count
    let mut trashed = held.clone();
    for local in &mut trashed {
        local.value["deletedAt"] = json!(5);
    }
    assert!(again.writes.iter().all(|write| !already_there(write, &trashed)));
}
