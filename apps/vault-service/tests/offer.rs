//! What a safe room may do with the vault: offer logins to the person who opened it, and nothing else.

mod common;

use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use amethystora_vault_core::slots::fake::FakeChip;
use amethystora_vault_service::outside::Event;
use amethystora_vault_service::peer::Peer;
use amethystora_vault_service::plugs::offer::{Door, LIFE};
use amethystora_vault_service::service::{Config, Next, Service};
use common::{b64, fake, Folder, Handle};
use serde_json::{json, Value};

const ROOM: u32 = 849;
const PERSON: u32 = 1000;
const OTHER: u32 = 1001;

struct World {
    service: Service,
    outside: Handle,
    folder: Folder,
}

fn world(name: &str) -> World {
    let folder = Folder::new(name);
    let state = folder.0.join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(folder.0.join("person"), format!("{PERSON}\n")).unwrap();
    let (outside, handle) = fake();
    let mut service = Service::new(Config { state, log_n: 10, worker: "/nowhere".into() }, Arc::new(FakeChip::new()), Box::new(outside));
    service.room = Door { uid: Some(ROOM), person: folder.0.join("person") };
    World { service, outside: handle, folder }
}

impl World {
    /// Every question is answered `yes`, and how many there were is counted
    fn ask_as(&mut self, uid: u32, mut request: Value, yes: bool) -> (Value, usize) {
        request["v"] = json!(1);
        let peer = Rc::new(Peer { uid, pid: std::process::id() as i32, pidfd: None });
        let mut next = self.service.request(&peer, request.to_string().as_bytes());
        let mut asked = 0;
        loop {
            next = match next {
                Next::Answer(answer) => return (answer, asked),
                Next::Approve { then, .. } => {
                    asked += 1;
                    then(&mut self.service, &peer, yes)
                }
                Next::WhenUnlocked { then } => then(&mut self.service, &peer, true),
                Next::Work { job, then } | Next::Slow { job, then } => then(&mut self.service, &peer, job()),
            };
        }
    }

    fn ask(&mut self, uid: u32, request: Value) -> Value {
        self.ask_as(uid, request, true).0
    }

    fn set_up(&mut self, uid: u32) {
        let answer = self.ask(uid, json!({"op": "setup", "method": "password", "name": "Personal", "secret": b64("a long password")}));
        let recovery = answer["recovery"].as_str().unwrap().to_string();
        assert_eq!(self.ask(uid, json!({"op": "confirm", "recovery": b64(&recovery)}))["ok"], json!(true));
    }

    fn logins(&mut self, uid: u32) -> usize {
        self.ask(uid, json!({"op": "list", "kind": "password"}))["items"].as_array().unwrap().len()
    }
}

fn login(at: usize) -> Value {
    json!({"title": format!("site {at}"), "username": "me", "address": format!("https://{at}.example"), "password": format!("secret {at}")})
}

fn offer(count: usize) -> Value {
    json!({"op": "offer-put", "part": 0, "last": true, "logins": (0..count).map(login).collect::<Vec<_>>()})
}

#[test]
fn the_room_is_refused_everything_but_an_offer() {
    let mut world = world("offer-only");
    world.set_up(PERSON);
    // Its own account has no vault, and must not be able to make one, nor learn whether anyone else has
    for op in ["status", "list", "lock", "methods", "setup", "password-generate", "password-reused", "offer-show", "offer-take", "offer-drop", "lookalike", "sync-status", "vault-backup"] {
        let answer = world.ask(ROOM, json!({"op": op, "method": "password", "name": "x", "secret": b64("a long password")}));
        assert_ne!(answer["ok"], json!(true), "{op}: {answer}");
    }
    let answer = world.ask(ROOM, json!({"op": "seal", "purpose": "background", "record": "x", "data": b64("x")}));
    assert_eq!(answer["ok"], json!(false));
    // And nobody else may offer, the person least of all
    for uid in [PERSON, OTHER, 0] {
        assert_eq!(world.ask(uid, offer(1))["ok"], json!(false), "{uid}");
    }
    assert_eq!(world.ask(PERSON, json!({"op": "offer-show"}))["count"], json!(0));
}

#[test]
fn an_offer_is_the_persons_who_opened_the_room() {
    let mut world = world("offer-whose");
    world.set_up(PERSON);
    world.set_up(OTHER);
    assert_eq!(world.ask(ROOM, offer(3)), json!({"ok": true, "held": 3, "unfit": 0}));
    assert_eq!(world.ask(OTHER, json!({"op": "offer-show"}))["count"], json!(0));
    assert_eq!(world.ask(OTHER, json!({"op": "offer-take"}))["ok"], json!(false));
    world.ask(OTHER, json!({"op": "offer-drop"}));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-show"}))["count"], json!(3));
    // Without the file, or for somebody who is not logged in, there is nobody to offer to
    world.outside.said.lock().unwrap().no_session.push(PERSON);
    assert_eq!(world.ask(ROOM, offer(1))["ok"], json!(false));
    std::fs::remove_file(world.folder.0.join("person")).unwrap();
    assert_eq!(world.ask(ROOM, offer(1))["ok"], json!(false));
}

#[test]
fn a_yes_keeps_them_all_once_and_a_no_keeps_none() {
    let mut world = world("offer-take");
    world.set_up(PERSON);
    world.ask(ROOM, offer(600));
    let (answer, asked) = world.ask_as(PERSON, json!({"op": "offer-take"}), false);
    assert_eq!((answer["ok"].clone(), asked, world.logins(PERSON)), (json!(false), 1, 0));
    // One question, then the rest in turns
    let (answer, asked) = world.ask_as(PERSON, json!({"op": "offer-take"}), true);
    assert_eq!((answer["added"].clone(), answer["left"].clone(), asked), (json!(256), json!(344), 1));
    let (answer, asked) = world.ask_as(PERSON, json!({"op": "offer-take"}), true);
    assert_eq!((answer["added"].clone(), answer["left"].clone(), asked), (json!(512), json!(88), 0));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-take"}))["left"], json!(0));
    assert_eq!(world.logins(PERSON), 600);
    // It is gone, and the same again adds only what is new
    assert_eq!(world.ask(PERSON, json!({"op": "offer-take"}))["ok"], json!(false));
    world.ask(ROOM, offer(602));
    let answer = world.ask(PERSON, json!({"op": "offer-take"}));
    assert_eq!((answer["added"].clone(), answer["same"].clone()), (json!(2), json!(600)));
    assert_eq!(world.logins(PERSON), 602);
}

#[test]
fn a_yes_is_not_for_an_offer_that_came_after_or_a_vault_that_closed() {
    let mut world = world("offer-yes");
    world.set_up(PERSON);
    world.ask(ROOM, offer(300));
    let peer = Rc::new(Peer { uid: PERSON, pid: std::process::id() as i32, pidfd: None });
    let Next::Approve { then, .. } = world.service.request(&peer, json!({"v": 1, "op": "offer-take"}).to_string().as_bytes()) else { panic!("nobody was asked") };
    std::thread::sleep(Duration::from_millis(2));
    world.ask(ROOM, offer(302));
    let Next::Answer(answer) = then(&mut world.service, &peer, true) else { panic!("asked again") };
    assert_eq!((answer["problem"].clone(), world.logins(PERSON)), (json!("offer-gone"), 0));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-take"}))["left"], json!(46));
    // More from the room while they are being added: asked again
    assert_eq!(world.ask(ROOM, offer(303))["held"], json!(303));
    let (answer, asked) = world.ask_as(PERSON, json!({"op": "offer-take"}), true);
    assert_eq!((asked, answer["same"].clone(), answer["left"].clone(), world.logins(PERSON)), (1, json!(256), json!(0), 303));
    world.ask(ROOM, offer(600));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-take"}))["left"], json!(41));
    world.ask(PERSON, json!({"op": "lock"}));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-take"}))["why"], json!("closed"));
    world.ask(PERSON, json!({"op": "unlock", "method": "password", "secret": b64("a long password")}));
    assert_eq!(world.ask_as(PERSON, json!({"op": "offer-take"}), true).1, 1);
}

#[test]
fn a_second_file_joins_the_first() {
    let mut world = world("offer-second");
    world.set_up(PERSON);
    let other = |count: usize| json!({"op": "offer-put", "part": 0, "last": true, "logins": (0..count).map(|at| login(at + 10_000)).collect::<Vec<_>>()});
    world.ask(ROOM, offer(3));
    // Sent again, and another file: the first are still there, and once
    assert_eq!(world.ask(ROOM, offer(3))["held"], json!(3));
    assert_eq!(world.ask(ROOM, other(2))["held"], json!(5));
    // Begun and not finished, or too much, changes nothing of what waits
    world.ask(ROOM, json!({"op": "offer-put", "part": 0, "logins": [login(77)]}));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-show"}))["count"], json!(5));
    assert_eq!(world.ask(ROOM, other(4998))["why"], json!("too-large"));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-show"}))["count"], json!(5));
    // A file with nothing the Vault takes is no offer
    assert_eq!(world.ask(ROOM, json!({"op": "offer-put", "part": 0, "last": true, "logins": [3]})), json!({"ok": true, "held": 5, "unfit": 1}));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-take"}))["added"], json!(5));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-take"}))["problem"], json!("offer-gone"));
}

#[test]
fn a_vault_without_room_for_all_takes_none() {
    let mut world = world("offer-full");
    world.set_up(PERSON);
    world.ask(ROOM, offer(3));
    while world.ask(PERSON, json!({"op": "offer-take"}))["left"] != json!(0) {}
    world.ask(ROOM, json!({"op": "offer-put", "part": 0, "last": true, "logins": (3..5001).map(login).collect::<Vec<_>>()}));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-take"}))["why"], json!("too-large"));
    assert_eq!(world.logins(PERSON), 3);
}

#[test]
fn names_are_shown_only_while_the_vault_is_open() {
    let mut world = world("offer-names");
    world.set_up(PERSON);
    world.ask(ROOM, offer(1));
    let answer = world.ask(PERSON, json!({"op": "offer-show", "names": true}));
    assert_eq!(answer["logins"], json!([["site 0", "me", "https://0.example"]]));
    assert!(!answer.to_string().contains("secret 0"));
    world.ask(PERSON, json!({"op": "lock"}));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-show", "names": true}))["ok"], json!(false));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-show"}))["count"], json!(1));
}

#[test]
fn an_offer_ends_by_itself_with_sleep_and_with_the_session() {
    let mut world = world("offer-ends");
    assert!(world.service.is_quiet());
    let left = |world: &mut World| world.ask(PERSON, json!({"op": "offer-show"}))["count"].clone();
    world.ask(ROOM, offer(1));
    assert!(!world.service.is_quiet() && world.service.deadline().is_some());
    world.service.tick(Instant::now() + LIFE - Duration::from_secs(5));
    assert_eq!(left(&mut world), json!(1));
    world.service.tick(Instant::now() + LIFE);
    assert_eq!(left(&mut world), json!(0));
    assert!(world.service.is_quiet());
    for event in [Event::Sleeping, Event::SessionsLeft(vec![OTHER])] {
        world.ask(ROOM, offer(1));
        world.service.event(&event);
        assert_eq!(left(&mut world), json!(0));
    }
}

#[test]
fn what_does_not_fit_is_left_out_and_parts_come_in_order() {
    let mut world = world("offer-parts");
    world.set_up(PERSON);
    let bad = [json!({"title": "no password"}), json!({"title": "", "password": "x"}), json!({"title": "long", "password": "x".repeat(2000)}), json!({"title": "a\nb", "password": "x"}), json!(3), json!({"title": "x", "username": "a\u{0}", "password": "x"})];
    let answer = world.ask(ROOM, json!({"op": "offer-put", "part": 0, "logins": bad}));
    assert_eq!(answer, json!({"ok": true, "held": 0, "unfit": 6}));
    // Not whole yet, so nobody sees it; a part out of order, and one after the last, are refused
    assert_eq!(world.ask(PERSON, json!({"op": "offer-show"}))["count"], json!(0));
    assert_eq!(world.ask(ROOM, json!({"op": "offer-put", "part": 2, "logins": []}))["ok"], json!(false));
    assert_eq!(world.ask(ROOM, json!({"op": "offer-put", "part": 1, "last": true, "logins": [login(1)]}))["held"], json!(1));
    assert_eq!(world.ask(ROOM, json!({"op": "offer-put", "part": 2, "last": true, "logins": [login(2)]}))["ok"], json!(false));
    world.ask(PERSON, json!({"op": "offer-drop"}));
    // Nothing the room says about a login but its own fields is kept
    world.ask(ROOM, json!({"op": "offer-put", "part": 0, "last": true, "logins": [{"id": "../x", "title": "t", "password": "p", "history": [{"password": "h", "changedAt": 1}], "accountId": "a", "extra": 1}]}));
    let answer = world.ask(PERSON, json!({"op": "offer-take"}));
    assert_eq!(answer["added"], json!(1), "{answer}");
    let id = world.ask(PERSON, json!({"op": "list", "kind": "password"}))["items"][0]["id"].as_str().unwrap().to_string();
    let value = world.ask(PERSON, json!({"op": "get", "kind": "password", "id": id}))["value"].clone();
    assert_eq!((value["source"].clone(), value.get("history"), value.get("extra"), value.get("accountId")), (json!("csv"), None, None, None));
}

#[test]
fn more_than_a_vault_holds_is_refused_whole() {
    let mut world = world("offer-many");
    let logins: Vec<Value> = (0..4000).map(login).collect();
    assert_eq!(world.ask(ROOM, json!({"op": "offer-put", "part": 0, "logins": logins}))["held"], json!(4000));
    assert_eq!(world.ask(ROOM, json!({"op": "offer-put", "part": 1, "last": true, "logins": logins}))["why"], json!("too-large"));
    assert_eq!(world.ask(PERSON, json!({"op": "offer-show"}))["count"], json!(0));
}
