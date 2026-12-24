//! One file a detector. A detector is told what happens (`Event`), keeps what it needs for the session, and says what it
//! finds through `Guard::finding`, the only way anything is said. It runs only while one of its keys is on, and only the
//! sources its `needs` names are opened for it.
//!
//! To add one: `pub mod NAME;` here and a line in `all()`.

use crate::config::{Config, Key};
use crate::event::Event;
use crate::guard::Guard;

pub mod answers;
pub mod clock;
pub mod deauth;
pub mod lookalike;
pub mod poison;
pub mod router;
pub mod routes;
pub mod twin;

/// What the event loop opens for a detector
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Needs {
    /// Packet sockets on the local links
    pub frames: bool,
    /// nl80211's mlme messages while a Wi-Fi link is up
    pub wifi: bool,
    /// What the access points advertise, read once a join
    pub scan: bool,
    /// resolved's monitor
    pub names: bool,
    /// The neighbour table's changes
    pub neighbours: bool,
    /// The clock being set
    pub clock: bool,
}

impl Needs {
    pub fn or(self, o: Needs) -> Needs {
        Needs {
            frames: self.frames || o.frames,
            wifi: self.wifi || o.wifi,
            scan: self.scan || o.scan,
            names: self.names || o.names,
            neighbours: self.neighbours || o.neighbours,
            clock: self.clock || o.clock,
        }
    }
}

pub trait Detector {
    fn name(&self) -> &'static str;
    /// The switches that turn it on
    fn keys(&self) -> &'static [Key];
    fn needs(&self) -> Needs;
    fn event(&mut self, guard: &mut Guard, event: &Event);
    /// A timer it set with `Guard::after` went off
    fn timer(&mut self, _guard: &mut Guard, _token: u64) {}

    fn wanted(&self, config: &Config) -> bool {
        self.keys().iter().any(|&k| config.on(k))
    }
}

/// Every detector there is, on or not
pub fn all() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(deauth::Deauth::default()),
        Box::new(twin::Twin),
        Box::new(router::Router::default()),
        Box::new(poison::Poison::default()),
        Box::new(answers::Answers::default()),
        Box::new(routes::Routes::default()),
        Box::new(clock::Clock),
        Box::new(lookalike::Lookalike::default()),
    ]
}

/// Hands one event to each detector that is on
pub fn dispatch(detectors: &mut [Box<dyn Detector>], guard: &mut Guard, event: &Event) {
    for d in detectors {
        if d.wanted(&guard.config) {
            guard.owner = d.name();
            d.event(guard, event);
        }
    }
}

/// What the detectors that are on need between them
pub fn needs(detectors: &[Box<dyn Detector>], config: &Config) -> Needs {
    detectors
        .iter()
        .filter(|d| d.wanted(config))
        .fold(Needs::default(), |n, d| n.or(d.needs()))
}
