//! What happens to each first packet: the whole of the policy, with no socket in it, so that every promise of it is a
//! test. It fails open at every bound: past a limit, after `WAIT`, or with nobody to ask, the packet passes.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::packet::{Flow, UDP};
use crate::state::Store;
use crate::who::{Kind, Note, Who};

/// How long a connection waits for an answer before it passes
pub const WAIT: Duration = Duration::from_secs(30);
/// After a question nobody answered, how long that app is not held again
pub const QUIET: Duration = Duration::from_secs(300);
/// Packets held for one question, and in all
pub const HELD_EACH: usize = 64;
pub const HELD_ALL: usize = 512;
/// Questions open for one account
pub const QUESTIONS: usize = 8;
const REMEMBERED: usize = 4096;

/// Marks put on a packet for the second chain of amethystora-outbound.nft. Network protection's is 0x10000000.
pub const ALLOW_MARK: u32 = 0x0400_0000;
pub const BLOCK_MARK: u32 = 0x0800_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Watch,
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Once,
    Always,
    Block,
}

/// What is asked of one account's shell
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Card {
    pub id: u64,
    pub name: String,
    pub program: String,
    /// sandbox, started, mismatch or writable
    pub note: &'static str,
    /// The name it was started under, for mismatch
    pub claimed: String,
    pub host: String,
    pub address: String,
    pub port: u16,
    pub udp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Let it through, with this mark
    Accept { id: u32, mark: Option<u32> },
    Drop { id: u32 },
    Ask { uid: u32, card: Card },
    /// The question is over, however it ended
    Gone { uid: u32, question: u64 },
}

#[derive(Debug, Clone, Copy)]
struct Held {
    id: u32,
    mark: u32,
    flow: Flow,
}

struct Question {
    uid: u32,
    key: String,
    card: Card,
    held: Vec<Held>,
    /// Every host and port waiting on this question
    places: Vec<(String, u16, bool)>,
    /// None while nobody can be asked (the screen is locked)
    deadline: Option<Instant>,
}

pub struct Engine {
    pub mode: Mode,
    pub store: Store,
    listening: HashSet<u32>,
    /// Accounts that have had a shell to ask since the service started
    seen: HashSet<u32>,
    questions: Vec<Question>,
    once: HashSet<(u32, String, String)>,
    quiet: HashMap<(u32, String), Instant>,
    next: u64,
}

fn release(held: &Held) -> Action {
    Action::Accept { id: held.id, mark: (held.flow.proto == UDP).then_some(held.mark | ALLOW_MARK) }
}

fn refuse(held: &Held) -> Action {
    Action::Accept { id: held.id, mark: Some(held.mark | BLOCK_MARK) }
}

fn note_of(note: &Note) -> (&'static str, String) {
    match note {
        Note::Sandbox => ("sandbox", String::new()),
        Note::Started => ("started", String::new()),
        Note::Mismatch(claimed) => ("mismatch", claimed.clone()),
        Note::Writable => ("writable", String::new()),
    }
}

impl Engine {
    pub fn new(mode: Mode, store: Store) -> Engine {
        Engine { mode, store, listening: HashSet::new(), seen: HashSet::new(), questions: Vec::new(), once: HashSet::new(), quiet: HashMap::new(), next: 0 }
    }

    fn record(&mut self, wall: u64, uid: u32, who: &Who, host: &str, flow: &Flow, outcome: &str) {
        if self.store.account(uid, wall).note(wall, &who.key, &who.name, host, flow.dport, flow.proto == UDP, outcome) {
            self.store.changed(uid);
        }
    }

    /// One first packet. `host` is the destination's name, or its address.
    #[allow(clippy::too_many_arguments)]
    pub fn packet(&mut self, now: Instant, wall: u64, uid: u32, id: u32, mark: u32, flow: Flow, who: &Who, host: &str) -> Vec<Action> {
        let held = Held { id, mark, flow };
        // In watch nothing waits and no rule applies; a program that is not an app is never asked about
        if self.mode == Mode::Watch || who.kind == Kind::Program {
            self.record(wall, uid, who, host, &flow, "seen");
            return vec![release(&held)];
        }
        match self.store.account(uid, wall).rule(&who.key) {
            Some(true) => {
                self.record(wall, uid, who, host, &flow, "allowed");
                return vec![release(&held)];
            }
            Some(false) => {
                self.record(wall, uid, who, host, &flow, "blocked");
                return vec![refuse(&held)];
            }
            None => {}
        }
        if self.once.contains(&(uid, who.key.clone(), host.to_string())) {
            return vec![release(&held)];
        }
        let place = (host.to_string(), flow.dport, flow.proto == UDP);
        let waiting: usize = self.questions.iter().map(|q| q.held.len()).sum();
        let listening = self.listening.contains(&uid);
        if let Some(at) = self.questions.iter().position(|q| q.uid == uid && q.key == who.key) {
            // A connection's first packet sent again while it waits: the one held will answer for it
            if listening && flow.proto != UDP && self.questions[at].held.iter().any(|h| h.flow == flow) {
                return vec![Action::Drop { id }];
            }
            if !listening || self.questions[at].held.len() >= HELD_EACH || waiting >= HELD_ALL {
                self.record(wall, uid, who, host, &flow, "passed");
                return vec![release(&held)];
            }
            let question = &mut self.questions[at];
            if !question.places.contains(&place) {
                question.places.push(place);
            }
            question.held.push(held);
            question.deadline.get_or_insert(now + WAIT);
            return Vec::new();
        }
        let open = self.questions.iter().filter(|q| q.uid == uid).count();
        let quiet = self.quiet.get(&(uid, who.key.clone())).is_some_and(|until| *until > now);
        // With no shell ever seen for the account (a remote login), there is nothing to ask later either
        if quiet || open >= QUESTIONS || waiting >= HELD_ALL || !self.seen.contains(&uid) {
            self.record(wall, uid, who, host, &flow, "passed");
            return vec![release(&held)];
        }
        self.next += 1;
        let (note, claimed) = note_of(&who.note);
        let card = Card {
            id: self.next,
            name: who.name.clone(),
            program: who.program.clone(),
            note,
            claimed,
            host: host.to_string(),
            address: flow.dst.to_string(),
            port: flow.dport,
            udp: flow.proto == UDP,
        };
        let mut question = Question { uid, key: who.key.clone(), card: card.clone(), held: Vec::new(), places: vec![place], deadline: None };
        let mut actions = Vec::new();
        if listening {
            question.held.push(held);
            question.deadline = Some(now + WAIT);
            actions.push(Action::Ask { uid, card });
        } else {
            // Locked: the connection passes, and the question waits for the unlock
            self.record(wall, uid, who, host, &flow, "passed");
            actions.push(release(&held));
        }
        self.questions.push(question);
        actions
    }

    /// The answer of the account's shell to one of its own questions
    pub fn answer(&mut self, wall: u64, uid: u32, id: u64, answer: Answer) -> Vec<Action> {
        let Some(at) = self.questions.iter().position(|q| q.uid == uid && q.card.id == id) else { return Vec::new() };
        let question = self.questions.remove(at);
        if answer == Answer::Once {
            if self.once.len() >= REMEMBERED {
                self.once.clear();
            }
            self.once.extend(question.places.iter().map(|(host, ..)| (uid, question.key.clone(), host.clone())));
        } else {
            self.store.account(uid, wall).set_rule(&question.key, &question.card.name, answer == Answer::Always);
            self.store.changed(uid);
        }
        let outcome = if answer == Answer::Block { "blocked" } else { "allowed" };
        for (host, port, udp) in &question.places {
            if self.store.account(uid, wall).note(wall, &question.key, &question.card.name, host, *port, *udp, outcome) {
                self.store.changed(uid);
            }
        }
        let mut actions: Vec<Action> = question.held.iter().map(|h| if answer == Answer::Block { refuse(h) } else { release(h) }).collect();
        actions.push(Action::Gone { uid, question: id });
        actions
    }

    /// The questions nobody answered in time: their connections pass, and the app is left alone for a while
    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        let quiet = &mut self.quiet;
        quiet.retain(|_, until| *until > now);
        self.questions.retain(|question| {
            if question.deadline.is_none_or(|d| d > now) {
                return true;
            }
            actions.extend(question.held.iter().map(release));
            actions.push(Action::Gone { uid: question.uid, question: question.card.id });
            if quiet.len() < REMEMBERED {
                quiet.insert((question.uid, question.key.clone()), now + QUIET);
            }
            false
        });
        actions
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.questions.iter().filter_map(|q| q.deadline).min()
    }

    /// The account's shell can be asked (`true`: the session is unlocked) or no longer can (the screen locked, the
    /// shell went). What waits for it passes; the questions themselves are kept for when it is back.
    pub fn listener(&mut self, uid: u32, present: bool) -> Vec<Action> {
        let mut actions = Vec::new();
        if present {
            self.listening.insert(uid);
            self.seen.insert(uid);
            // One kept over a lock holds nothing any more: it is offered again, for as long as any other
            let until = Instant::now() + WAIT;
            for question in self.questions.iter_mut().filter(|q| q.uid == uid) {
                question.deadline.get_or_insert(until);
                actions.push(Action::Ask { uid, card: question.card.clone() });
            }
        } else {
            self.listening.remove(&uid);
            for question in self.questions.iter_mut().filter(|q| q.uid == uid) {
                actions.extend(question.held.drain(..).map(|h| release(&h)));
                question.deadline = None;
            }
        }
        actions
    }

    /// Every packet still held, let through: the service is stopping
    pub fn let_all_go(&mut self) -> Vec<Action> {
        self.questions.drain(..).flat_map(|q| q.held.into_iter().map(|h| release(&h))).collect()
    }

    /// Takes a rule and its records away, or everything of the account's
    pub fn forget(&mut self, wall: u64, uid: u32, key: Option<&str>) {
        self.store.account(uid, wall).forget(key);
        self.store.changed(uid);
        self.once.retain(|(u, k, _)| *u != uid || key.is_some_and(|key| k != key));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::TCP;

    fn engine(mode: Mode, name: &str) -> Engine {
        let folder = std::env::temp_dir().join(format!("outbound-engine-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let mut store = Store::new(folder);
        store.whose = |_| crate::state::Whose::Named("ana".into());
        Engine::new(mode, store)
    }

    fn app(key: &str) -> Who {
        Who { kind: Kind::App, key: key.into(), name: "Firefox".into(), program: "/usr/lib64/firefox/firefox".into(), note: Note::Started }
    }

    fn flow(proto: u8, sport: u16) -> Flow {
        Flow { proto, src: "10.0.0.2".parse().unwrap(), sport, dst: "1.2.3.4".parse().unwrap(), dport: 443 }
    }

    fn send(e: &mut Engine, now: Instant, id: u32, proto: u8, sport: u16, who: &Who, host: &str) -> Vec<Action> {
        e.packet(now, 100, 1000, id, 0, flow(proto, sport), who, host)
    }

    fn asked(actions: &[Action]) -> Option<u64> {
        actions.iter().find_map(|a| if let Action::Ask { card, .. } = a { Some(card.id) } else { None })
    }

    fn passed(id: u32) -> Action {
        Action::Accept { id, mark: None }
    }

    #[test]
    fn a_new_app_waits_and_allow_once_holds_for_that_host() {
        let mut e = engine(Mode::Ask, "once");
        let now = Instant::now();
        e.listener(1000, true);
        let first = send(&mut e, now, 1, TCP, 5000, &app("app:f:/f"), "example.org");
        let q = asked(&first).expect("asked");
        assert_eq!(first.len(), 1, "no verdict while it waits");
        // Another connection of the same app waits on the same question, its retransmission is dropped
        assert_eq!(send(&mut e, now, 2, TCP, 5001, &app("app:f:/f"), "other.org"), vec![]);
        assert_eq!(send(&mut e, now, 3, TCP, 5000, &app("app:f:/f"), "example.org"), vec![Action::Drop { id: 3 }]);
        // Another account cannot answer it
        assert_eq!(e.answer(100, 1001, q, Answer::Always), vec![]);
        assert_eq!(e.answer(100, 1000, q, Answer::Once), vec![passed(1), passed(2), Action::Gone { uid: 1000, question: q }]);
        assert_eq!(send(&mut e, now, 4, TCP, 5002, &app("app:f:/f"), "example.org"), vec![passed(4)]);
        assert!(asked(&send(&mut e, now, 5, TCP, 5003, &app("app:f:/f"), "third.org")).is_some(), "once is once");
    }

    #[test]
    fn always_and_block_are_rules() {
        let mut e = engine(Mode::Ask, "rules");
        let now = Instant::now();
        e.listener(1000, true);
        let q = asked(&send(&mut e, now, 1, TCP, 1, &app("app:f:/f"), "a")).unwrap();
        e.answer(100, 1000, q, Answer::Always);
        assert_eq!(send(&mut e, now, 2, TCP, 2, &app("app:f:/f"), "b"), vec![passed(2)]);
        let q = asked(&send(&mut e, now, 3, UDP, 3, &app("app:g:/g"), "a")).unwrap();
        assert_eq!(e.answer(100, 1000, q, Answer::Block)[0], Action::Accept { id: 3, mark: Some(BLOCK_MARK) });
        assert_eq!(send(&mut e, now, 4, TCP, 4, &app("app:g:/g"), "b"), vec![Action::Accept { id: 4, mark: Some(BLOCK_MARK) }]);
        // An allowed UDP flow is marked so that its next datagrams do not come here
        assert_eq!(send(&mut e, now, 5, UDP, 5, &app("app:f:/f"), "a"), vec![Action::Accept { id: 5, mark: Some(ALLOW_MARK) }]);
        assert_eq!(e.store.account(1000, 100).rules.len(), 2);
        e.forget(100, 1000, Some("app:g:/g"));
        assert!(asked(&send(&mut e, now, 6, TCP, 6, &app("app:g:/g"), "a")).is_some());
    }

    #[test]
    fn after_thirty_seconds_it_passes_and_is_left_alone_for_a_while() {
        let mut e = engine(Mode::Ask, "timeout");
        let now = Instant::now();
        e.listener(1000, true);
        let q = asked(&send(&mut e, now, 1, TCP, 1, &app("k"), "a")).unwrap();
        assert_eq!(e.deadline(), Some(now + WAIT));
        assert_eq!(e.tick(now + WAIT - Duration::from_millis(1)), vec![]);
        assert_eq!(e.tick(now + WAIT), vec![passed(1), Action::Gone { uid: 1000, question: q }]);
        assert_eq!(e.deadline(), None);
        assert_eq!(send(&mut e, now + WAIT, 2, TCP, 2, &app("k"), "a"), vec![passed(2)]);
        assert!(e.store.account(1000, 100).rules.is_empty(), "no answer is no rule");
        e.tick(now + WAIT + QUIET);
        assert!(asked(&send(&mut e, now + WAIT + QUIET, 3, TCP, 3, &app("k"), "a")).is_some(), "asked again next time");
    }

    #[test]
    fn it_never_asks_while_locked_and_asks_at_the_unlock() {
        let mut e = engine(Mode::Ask, "lock");
        let now = Instant::now();
        e.listener(1000, true);
        send(&mut e, now, 1, TCP, 1, &app("k"), "a");
        // The screen locks while one waits: it passes
        assert_eq!(e.listener(1000, false), vec![passed(1)]);
        assert_eq!(e.deadline(), None);
        assert_eq!(send(&mut e, now, 2, TCP, 2, &app("k"), "a"), vec![passed(2)]);
        assert_eq!(send(&mut e, now, 3, TCP, 3, &app("other"), "a"), vec![passed(3)]);
        let again = e.listener(1000, true);
        assert!(e.deadline().is_some(), "offered again, it does not stay on the pill for good");
        assert_eq!(again.iter().filter(|a| matches!(a, Action::Ask { .. })).count(), 2);
        // An account with no shell at all is never held
        assert_eq!(e.packet(now, 100, 2000, 4, 0, flow(TCP, 4), &app("k"), "a"), vec![passed(4)]);
    }

    #[test]
    fn programs_and_watch_are_recorded_and_never_wait() {
        let now = Instant::now();
        let mut e = engine(Mode::Ask, "program");
        e.listener(1000, true);
        let program = Who { kind: Kind::Program, ..app("program:/usr/bin/curl") };
        assert_eq!(send(&mut e, now, 1, TCP, 1, &program, "a"), vec![passed(1)]);
        assert_eq!(e.store.account(1000, 100).records[0].outcome, "seen");

        let mut e = engine(Mode::Watch, "watch");
        e.listener(1000, true);
        e.store.account(1000, 100).set_rule("k", "K", false);
        assert_eq!(send(&mut e, now, 2, TCP, 2, &app("k"), "a"), vec![passed(2)], "watch blocks nothing");
        assert_eq!(e.store.account(1000, 100).records.len(), 1);
    }

    /// Audit 2026-12-26, R-1: a Flatpak app that was blocked gives itself a terminal
    #[test]
    fn a_blocked_flatpak_with_a_terminal_is_refused() {
        let mut e = engine(Mode::Ask, "flatpak-terminal");
        e.listener(1000, true);
        e.store.account(1000, 100).set_rule("flatpak:org.example.Chat", "Chat", false);
        let facts = crate::who::Facts { program: "/app/bin/chat".into(), terminal: true, flatpak: Some("org.example.Chat".into()), ..Default::default() };
        let who = crate::who::identify(&facts, &crate::desktop::Desktops(Vec::new()));
        assert_eq!(send(&mut e, Instant::now(), 1, TCP, 1, &who, "a"), vec![Action::Accept { id: 1, mark: Some(BLOCK_MARK) }]);
    }

    #[test]
    fn a_hundred_connections_are_bounded_and_the_rest_pass() {
        let mut e = engine(Mode::Ask, "bound");
        let now = Instant::now();
        e.listener(1000, true);
        let mut through = 0;
        for i in 0..100u32 {
            through += send(&mut e, now, i, TCP, i as u16, &app("k"), "a").iter().filter(|a| matches!(a, Action::Accept { .. })).count();
        }
        assert_eq!(through, 100 - HELD_EACH);
        // A thousand apps cannot fill the shell with questions
        for i in 0..1000u32 {
            send(&mut e, now, 1000 + i, TCP, i as u16, &app(&format!("k{i}")), "a");
        }
        assert!(e.questions.len() <= QUESTIONS);
        assert!(e.questions.iter().map(|q| q.held.len()).sum::<usize>() <= HELD_ALL);
        // Stopping lets every held packet go
        assert_eq!(e.let_all_go().len(), HELD_EACH + QUESTIONS - 1);
    }
}
