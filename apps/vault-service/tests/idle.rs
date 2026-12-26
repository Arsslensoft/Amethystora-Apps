//! The idle time, without waiting for it: the service's own clock passed in, its requests carried out in line.

mod common;

use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use amethystora_vault_core::slots::fake::FakeChip;
use amethystora_vault_service::outside::Event;
use amethystora_vault_service::peer::Peer;
use amethystora_vault_service::service::{Config, Next, Service};
use common::{b64, fake, Folder};
use serde_json::{json, Value};

fn carry_out(service: &mut Service, peer: &Rc<Peer>, next: Next) -> Value {
    match next {
        Next::Answer(answer) => answer,
        Next::Approve { then, .. } => {
            let next = then(service, peer, true);
            carry_out(service, peer, next)
        }
        Next::WhenUnlocked { then } => {
            let next = then(service, peer, true);
            carry_out(service, peer, next)
        }
        Next::Work { job, then } | Next::Slow { job, then } => {
            let next = then(service, peer, job());
            carry_out(service, peer, next)
        }
    }
}

fn ask(service: &mut Service, peer: &Rc<Peer>, request: Value) -> Value {
    let mut request = request;
    request["v"] = json!(1);
    let next = service.request(peer, request.to_string().as_bytes());
    carry_out(service, peer, next)
}

/// As `ask`, for what has to go through with no prompt
fn unasked(service: &mut Service, peer: &Rc<Peer>, request: Value) -> Value {
    let mut request = request;
    request["v"] = json!(1);
    let mut next = service.request(peer, request.to_string().as_bytes());
    loop {
        next = match next {
            Next::Answer(answer) => return answer,
            Next::Approve { ask, .. } => panic!("{request} asks: {}", ask.message),
            Next::WhenUnlocked { then } => then(service, peer, true),
            Next::Work { job, then } | Next::Slow { job, then } => then(service, peer, job()),
        };
    }
}

struct Fixture {
    _folder: Folder,
    service: Service,
    peer: Rc<Peer>,
}

fn open_vault() -> Fixture {
    let folder = Folder::new("idle");
    let (outside, _) = fake();
    let mut service = Service::new(Config { state: folder.0.clone(), log_n: 10, worker: env!("CARGO_BIN_EXE_amethystora-vault-work").into() }, Arc::new(FakeChip::new()), Box::new(outside));
    let peer = Rc::new(Peer { uid: 1000, pid: 1, pidfd: None });
    let answer = ask(&mut service, &peer, json!({"op": "setup", "method": "password", "secret": b64("a good password")}));
    let recovery = answer["recovery"].as_str().unwrap().to_string();
    assert_eq!(ask(&mut service, &peer, json!({"op": "confirm", "recovery": b64(&recovery)}))["ok"], json!(true));
    Fixture { _folder: folder, service, peer }
}

#[test]
fn it_closes_after_the_idle_time_and_not_before() {
    let Fixture { mut service, peer, _folder } = open_vault();
    assert!(service.is_open(1000));
    let deadline = service.deadline().unwrap();
    let left = deadline - Instant::now();
    assert!(left > Duration::from_secs(14 * 60) && left <= Duration::from_secs(15 * 60), "{left:?}");
    service.tick(deadline - Duration::from_secs(1));
    assert!(service.is_open(1000));
    service.tick(deadline);
    assert!(!service.is_open(1000));
    assert_eq!(service.deadline(), None, "nothing left to wake for");
    assert_eq!(ask(&mut service, &peer, json!({"op": "list"}))["why"], json!("closed"));
}

#[test]
fn the_setting_is_kept_and_read() {
    let Fixture { mut service, peer, _folder } = open_vault();
    assert_eq!(ask(&mut service, &peer, json!({"op": "set-idle", "minutes": 1}))["ok"], json!(true));
    assert!(service.deadline().unwrap() - Instant::now() <= Duration::from_secs(60));
    assert_eq!(ask(&mut service, &peer, json!({"op": "status"}))["idle_minutes"], json!(1));
    assert_eq!(ask(&mut service, &peer, json!({"op": "set-idle", "minutes": 0}))["why"], json!("bad-request"));
}

#[test]
fn only_what_a_person_uses_keeps_it_open() {
    let Fixture { mut service, peer, _folder } = open_vault();
    let start = service.deadline().unwrap();
    std::thread::sleep(Duration::from_millis(5));
    // A feature sealing in the background is not the person
    assert_eq!(ask(&mut service, &peer, json!({"op": "seal", "purpose": "resume", "record": "r", "data": ""}))["ok"], json!(true));
    assert_eq!(service.deadline().unwrap(), start);
    // A new item asks nobody, and counts for a while: somebody may be typing them in
    let kept = ask(&mut service, &peer, json!({"op": "put", "kind": "k", "name": "n", "value": 1}));
    assert_eq!(kept["ok"], json!(true));
    let added = service.deadline().unwrap();
    assert!(added > start);
    std::thread::sleep(Duration::from_millis(5));
    // The first time it is read, they say yes to it
    assert_eq!(ask(&mut service, &peer, json!({"op": "get", "kind": "k", "id": kept["id"]}))["ok"], json!(true));
    assert!(service.deadline().unwrap() > added);
}

/// Audit 2026-12-26, V-2: whatever asks nobody, said again and again, does not keep a vault open
#[test]
fn nothing_that_asks_nobody_and_adds_nothing_keeps_a_vault_open() {
    let Fixture { mut service, peer, _folder } = open_vault();
    assert_eq!(ask(&mut service, &peer, json!({"op": "set-idle", "minutes": 1}))["ok"], json!(true));
    // A person said yes to these once: an item that never asks, and a way in that asks nobody
    let never = ask(&mut service, &peer, json!({"op": "put", "kind": "k", "name": "never", "value": 1, "approval": "never"}));
    let key = ask(&mut service, &peer, json!({"op": "key-new", "name": "key", "key_kind": "ssh"}));
    assert_eq!((never["ok"].clone(), key["ok"].clone()), (json!(true), json!(true)), "{never} {key}");
    assert_eq!(ask(&mut service, &peer, json!({"op": "add-slot", "kind": "no-prompt"}))["ok"], json!(true));
    let start = service.deadline().unwrap();
    for request in [
        json!({"op": "get", "kind": "k", "id": never["id"]}),
        json!({"op": "key-public", "id": key["id"]}),
        json!({"op": "unlock", "method": "no-prompt"}),
    ] {
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(unasked(&mut service, &peer, request.clone())["ok"], json!(true), "{request}");
        assert_eq!(service.deadline().unwrap(), start, "{request}");
    }
    // What the window goes by to look again
    assert!(unasked(&mut service, &peer, json!({"op": "status"}))["closes_in"].as_u64().is_some_and(|seconds| (50..60).contains(&seconds)));
    service.tick(start);
    assert!(!service.is_open(1000));
}

/// Audit 2026-12-26, V-4: the question that removes a vault says when it was made, and its name changes only with a yes
#[test]
fn the_question_that_removes_a_vault_says_what_a_program_cannot_change() {
    let Fixture { mut service, peer, _folder } = open_vault();
    let second = ask(&mut service, &peer, json!({"op": "new", "name": "Work", "hidden": false, "secret": b64("another password")}));
    assert_eq!(ask(&mut service, &peer, json!({"op": "confirm", "recovery": b64(second["recovery"].as_str().unwrap())}))["ok"], json!(true));
    let shown = |service: &mut Service| match service.request(&peer, json!({"v": 1, "op": "remove-this"}).to_string().as_bytes()) {
        Next::Approve { ask, .. } => ask.item,
        _ => panic!("removing a vault asks"),
    };
    let first = shown(&mut service);
    let (made, name) = first.split_once(" · ").unwrap();
    assert!(made.len() == "2026-12-26 10:00".len() && name == "Work", "{first}");
    for name in ["Other", "Test"] {
        assert_eq!(ask(&mut service, &peer, json!({"op": "rename", "name": name}))["ok"], json!(true));
    }
    assert_eq!(shown(&mut service), format!("{made} · Test"));
    // No name changes without a yes, which shows the one it had
    let Next::Approve { ask: asked, then } = service.request(&peer, json!({"v": 1, "op": "rename", "name": "Work"}).to_string().as_bytes()) else { panic!("a new name asks") };
    assert_eq!(asked.item, format!("{made} · Test > Work"));
    then(&mut service, &peer, false);
    assert_eq!(shown(&mut service), format!("{made} · Test"));
}

#[test]
fn a_setup_left_waiting_is_dropped_with_its_key() {
    let folder = Folder::new("draft");
    let (outside, _) = fake();
    let mut service = Service::new(Config { state: folder.0.clone(), log_n: 10, worker: env!("CARGO_BIN_EXE_amethystora-vault-work").into() }, Arc::new(FakeChip::new()), Box::new(outside));
    let peer = Rc::new(Peer { uid: 1000, pid: 1, pidfd: None });
    let answer = ask(&mut service, &peer, json!({"op": "setup", "method": "password", "secret": b64("a good password")}));
    let recovery = answer["recovery"].as_str().unwrap().to_string();
    assert!(!service.is_quiet());
    let deadline = service.deadline().unwrap();
    service.tick(deadline);
    assert!(service.is_quiet());
    // The right key, typed after: refused, and said to be no wrong key but a set-up let go (W2)
    let late = ask(&mut service, &peer, json!({"op": "confirm", "recovery": b64(&recovery)}));
    assert_eq!((late["why"].clone(), late["problem"].clone()), (json!("refused"), json!("no-draft")), "{late}");
}

/// A wrong key while the set-up waits is only a wrong key
#[test]
fn a_wrong_recovery_key_is_not_a_set_up_let_go() {
    let folder = Folder::new("draft-wrong");
    let (outside, _) = fake();
    let mut service = Service::new(Config { state: folder.0.clone(), log_n: 10, worker: env!("CARGO_BIN_EXE_amethystora-vault-work").into() }, Arc::new(FakeChip::new()), Box::new(outside));
    let peer = Rc::new(Peer { uid: 1000, pid: 1, pidfd: None });
    assert_eq!(ask(&mut service, &peer, json!({"op": "setup", "method": "password", "secret": b64("a good password")}))["ok"], json!(true));
    let wrong = ask(&mut service, &peer, json!({"op": "confirm", "recovery": b64("00000-00000-00000-00000-00000-00000-00000-00000-00000-00000-00000")}));
    assert_eq!((wrong["why"].clone(), wrong["problem"].clone()), (json!("refused"), Value::Null), "{wrong}");
}

#[test]
fn what_fails_keeps_nothing_open() {
    let Fixture { mut service, peer, _folder } = open_vault();
    let start = service.deadline().unwrap();
    std::thread::sleep(Duration::from_millis(5));
    // Asking for what is not there, or for what is refused, is no use of the vault: a program could ask for ever
    for request in [
        json!({"op": "get", "kind": "k", "id": "nothing"}),
        json!({"op": "remove", "kind": "k", "id": "nothing"}),
        json!({"op": "set-approval", "kind": "k", "id": "nothing", "approval": "ask"}),
        json!({"op": "get", "kind": "data-key", "id": "resume"}),
        json!({"op": "put", "kind": "data-key", "name": "n", "value": 1}),
        json!({"op": "rename", "vault": "0".repeat(32), "name": "x"}),
        json!({"op": "put", "vault": "0".repeat(32), "kind": "k", "name": "n", "value": 1}),
    ] {
        assert_ne!(ask(&mut service, &peer, request.clone())["ok"], json!(true), "{request}");
        assert_eq!(service.deadline().unwrap(), start, "{request}");
    }
    // A yes is use
    let kept = ask(&mut service, &peer, json!({"op": "put", "kind": "k", "name": "n", "value": 1}));
    assert_eq!(ask(&mut service, &peer, json!({"op": "remove", "kind": "k", "id": kept["id"]}))["ok"], json!(true));
    assert!(service.deadline().unwrap() > start);
}

/// J-4: a list reads no secret, so asking for it never keeps a vault from closing
#[test]
fn a_list_does_not_keep_a_vault_open() {
    let Fixture { mut service, peer, _folder } = open_vault();
    assert_eq!(ask(&mut service, &peer, json!({"op": "set-idle", "minutes": 1}))["ok"], json!(true));
    let start = service.deadline().unwrap();
    for kind in [json!({"op": "list"}), json!({"op": "auth-list"}), json!({"op": "codes-list"})] {
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(ask(&mut service, &peer, kind.clone())["ok"], json!(true), "{kind}");
        assert_eq!(service.deadline().unwrap(), start, "{kind}");
    }
    service.tick(start);
    assert!(!service.is_open(1000));
}

/// Audit 2026-12-23, V-3: a logo is set and read without a question and holds no secret, so neither is the person's use, and a
/// program that sets or reads one again and again does not keep the vault from closing
#[test]
fn a_logo_does_not_keep_a_vault_open() {
    let Fixture { mut service, peer, _folder } = open_vault();
    assert_eq!(ask(&mut service, &peer, json!({"op": "set-idle", "minutes": 1}))["ok"], json!(true));
    let start = service.deadline().unwrap();
    let logo = json!({"op": "put", "kind": "logo", "id": "example-test", "name": "example.test", "meta": {"picture": false}, "value": {}});
    // New the first time, written over the second
    for _ in 0..2 {
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(ask(&mut service, &peer, logo.clone())["ok"], json!(true));
        assert_eq!(service.deadline().unwrap(), start, "setting a logo");
        assert_eq!(ask(&mut service, &peer, json!({"op": "get", "kind": "logo", "id": "example-test"}))["ok"], json!(true));
        assert_eq!(service.deadline().unwrap(), start, "reading a logo");
    }
    service.tick(start - Duration::from_secs(1));
    assert!(service.is_open(1000));
    service.tick(start);
    assert!(!service.is_open(1000), "the minute passed with nothing but logos");
}

/// Review of the audit of 2026-12-23 (V-3): the idle time set to what it already is, and a vault's name changed, ask nobody and
/// read no secret, so a program that does either again and again does not keep the vault from closing. A lower idle time is a
/// change, and the minutes then run from it
#[test]
fn setting_the_same_idle_time_or_name_does_not_keep_a_vault_open() {
    let Fixture { mut service, peer, _folder } = open_vault();
    assert_eq!(ask(&mut service, &peer, json!({"op": "set-idle", "minutes": 2}))["ok"], json!(true));
    let mut start = service.deadline().unwrap();
    for name in ["Mine", "Ours", "Mine"] {
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(ask(&mut service, &peer, json!({"op": "set-idle", "minutes": 2}))["ok"], json!(true));
        assert_eq!(service.deadline().unwrap(), start, "the same minutes again");
        assert_eq!(ask(&mut service, &peer, json!({"op": "rename", "name": name}))["ok"], json!(true));
        // A new name is asked about, and a yes is use
        assert!(service.deadline().unwrap() > start, "a name changed to {name}");
        start = service.deadline().unwrap();
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(ask(&mut service, &peer, json!({"op": "rename", "name": name}))["ok"], json!(true));
        assert_eq!(service.deadline().unwrap(), start, "the same name again");
    }
    let status = ask(&mut service, &peer, json!({"op": "status"}));
    assert_eq!((status["idle_minutes"].clone(), status["vaults"][0]["name"].clone()), (json!(2), json!("Mine")), "{status}");
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(ask(&mut service, &peer, json!({"op": "set-idle", "minutes": 1}))["ok"], json!(true));
    assert!(service.deadline().unwrap() < start, "fewer minutes, from now");
    service.tick(start);
    assert!(!service.is_open(1000));
}

/// Review of the audit of 2026-12-23 (V-1): nothing opens behind the lock screen, and a second vault does not either beside one
/// that stays open there. Its password was typed just before the screen locked, and its key is worked out after
#[test]
fn a_vault_still_being_opened_when_the_screen_locks_stays_closed_beside_one_that_stays_open() {
    let Fixture { mut service, peer, _folder } = open_vault();
    let open = |service: &mut Service, peer: &Rc<Peer>| ask(service, peer, json!({"op": "status"}))["vaults"].as_array().unwrap().iter().filter(|vault| vault["open"] == json!(true)).count();
    let second = ask(&mut service, &peer, json!({"op": "new", "name": "Second", "hidden": false, "secret": b64("another password")}));
    let recovery = second["recovery"].as_str().unwrap().to_string();
    assert_eq!(ask(&mut service, &peer, json!({"op": "confirm", "recovery": b64(&recovery)}))["ok"], json!(true));
    // Only the first open, and set to stay open behind the lock screen
    assert_eq!(ask(&mut service, &peer, json!({"op": "lock"}))["ok"], json!(true));
    assert_eq!(ask(&mut service, &peer, json!({"op": "unlock", "method": "password", "secret": b64("a good password")}))["ok"], json!(true));
    assert_eq!(ask(&mut service, &peer, json!({"op": "set-open-when-locked", "on": true}))["ok"], json!(true));
    assert_eq!(open(&mut service, &peer), 1);
    let unlock = json!({"v": 1, "op": "unlock", "method": "password", "secret": b64("another password")});
    // The screen was unlocked when it was asked, the key is worked out, and the screen locks before the vault is opened with it
    let Next::WhenUnlocked { then } = service.request(&peer, unlock.to_string().as_bytes()) else { panic!("opening looks at the lock first") };
    let Next::Work { job, then } = then(&mut service, &peer, true) else { panic!("a password is worked out off the loop") };
    let done = job();
    service.event(&Event::Locked(1000));
    let next = then(&mut service, &peer, done);
    assert_eq!(carry_out(&mut service, &peer, next)["why"], json!("closed"));
    assert_eq!(open(&mut service, &peer), 1, "the first stays open, and the second did not open behind the lock screen");
    // Unlocked again, the same password opens it
    let next = service.request(&peer, unlock.to_string().as_bytes());
    assert_eq!(carry_out(&mut service, &peer, next)["ok"], json!(true));
    assert_eq!(open(&mut service, &peer), 2);
}

/// Audit 2026-12-23, V-1: a lock that leaves a vault open is said of the account that locked and of no other, and once
#[test]
fn a_lock_that_leaves_a_vault_open_is_one_accounts() {
    let Fixture { mut service, peer, _folder } = open_vault();
    let other = Rc::new(Peer { uid: 1001, pid: 2, pidfd: None });
    let answer = ask(&mut service, &other, json!({"op": "setup", "method": "password", "secret": b64("the other's password")}));
    let recovery = answer["recovery"].as_str().unwrap().to_string();
    assert_eq!(ask(&mut service, &other, json!({"op": "confirm", "recovery": b64(&recovery)}))["ok"], json!(true));
    for peer in [&peer, &other] {
        assert_eq!(ask(&mut service, peer, json!({"op": "set-open-when-locked", "on": true}))["ok"], json!(true));
    }
    service.event(&Event::Locked(1001));
    assert_eq!(service.take_locked(), [1001]);
    assert!(service.take_locked().is_empty() && service.take_closed().is_empty());
    assert!(service.is_open(1000) && service.is_open(1001));
    // Without the switch the lock closes, and is said as a close
    assert_eq!(ask(&mut service, &peer, json!({"op": "set-open-when-locked", "on": false}))["ok"], json!(true));
    service.event(&Event::Locked(1000));
    assert!(service.take_locked().is_empty());
    assert_eq!(service.take_closed(), [Some(1000)]);
    assert!(!service.is_open(1000) && service.is_open(1001));
}

/// F9: a backup being brought in is held for one account at a time, and only while it keeps coming: each account with a session
/// could otherwise have the service hold 48 MiB for it, asked of nobody
#[test]
fn a_backup_brought_in_is_held_for_one_account_and_not_for_long() {
    let Fixture { mut service, peer, _folder } = open_vault();
    let other = Rc::new(Peer { uid: 1001, pid: 2, pidfd: None });
    let chunk = |offset: usize| json!({"op": "vault-restore-put", "offset": offset, "data": b64("part of a backup")});
    assert_eq!(ask(&mut service, &peer, chunk(0))["ok"], json!(true));
    assert_eq!(ask(&mut service, &other, chunk(0))["why"], json!("failed"));
    // The first goes on, and starting again is its own
    assert_eq!(ask(&mut service, &peer, chunk(16))["ok"], json!(true));
    assert_eq!(ask(&mut service, &peer, chunk(0))["ok"], json!(true));
    // A minute after its last chunk it is let go, and the other account may bring one in
    let left = service.deadline().unwrap() - Instant::now();
    assert!(left <= Duration::from_secs(60), "{left:?}");
    service.tick(Instant::now() + Duration::from_secs(61));
    assert_eq!(ask(&mut service, &other, chunk(0))["ok"], json!(true));
}

/// J-6: chunks that keep coming do not hold the one place for ever, nor does starting again, and its account may not take it
/// straight back
#[test]
fn a_backup_brought_in_holds_the_place_for_its_life_at_most() {
    let Fixture { mut service, peer, _folder } = open_vault();
    let other = Rc::new(Peer { uid: 1001, pid: 2, pidfd: None });
    service.staged_life = Duration::from_millis(300);
    let chunk = |offset: usize| json!({"op": "vault-restore-put", "offset": offset, "data": b64("part of a backup")});
    assert_eq!(ask(&mut service, &peer, chunk(0))["ok"], json!(true));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(ask(&mut service, &peer, chunk(16))["ok"], json!(true));
    // Starting again keeps the life it began with
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(ask(&mut service, &peer, chunk(0))["ok"], json!(true));
    assert_eq!(ask(&mut service, &other, chunk(0))["why"], json!("failed"));
    std::thread::sleep(Duration::from_millis(150));
    // Past its life: the next chunk finds nothing held, and the place is the other account's
    assert_eq!(ask(&mut service, &peer, chunk(16))["why"], json!("bad-request"));
    assert_eq!(ask(&mut service, &peer, chunk(0))["why"], json!("failed"));
    assert_eq!(ask(&mut service, &other, chunk(0))["ok"], json!(true));
    // The account that held it may try again once the other is done with it and its own wait is over
    service.tick(Instant::now() + Duration::from_secs(61));
    assert_eq!(ask(&mut service, &peer, chunk(0))["ok"], json!(true));
}
