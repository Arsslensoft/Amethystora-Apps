//! What to do, from numbers alone: nothing here reads or changes anything.

use crate::cgroup::{Kind, Reading, Waited};

/// The desktop is held up when it spent this share of the time looked at waiting
const HELD_UP: f64 = 0.2;
/// Below this share of the RAM available, a desktop that waits for memory waits because there is none. Above it, it is only
/// reading back what was swapped out, which passes by itself
const LOW_MEMORY: f64 = 0.10;
/// Pausing a program that holds less than this share of the RAM would not help
const LEAST_MEMORY: f64 = 0.05;
/// A program that grows counts for what it will hold this many seconds from now, so that a small one running away is
/// chosen before a large one that sits still
const AHEAD_S: f64 = 20.0;
/// The least that is worth pausing for the processor (half a core) or the disk (1 MB a second)
const LEAST_CPU: f64 = 500_000.0;
const LEAST_DISK: f64 = 1_000_000.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Short {
    Memory,
    Disk,
    Processor,
}

/// What the desktop waited for between two looks, if it waited. Memory first: a computer out of memory reads its programs
/// back from the disk all the time, so it seems short of both
pub fn short(before: Waited, after: Waited, seconds: f64) -> Option<Short> {
    let held = |a: u64, b: u64| b.saturating_sub(a) as f64 / 1e6 >= HELD_UP * seconds;
    if held(before.memory, after.memory) {
        Some(Short::Memory)
    } else if held(before.disk, after.disk) {
        Some(Short::Disk)
    } else if held(before.cpu, after.cpu) {
        Some(Short::Processor)
    } else {
        None
    }
}

/// Whether so little memory is left that a waiting desktop will not recover by itself (both in kB, as /proc/meminfo has them)
pub fn low_memory(available: u64, total: u64) -> bool {
    (available as f64) < total as f64 * LOW_MEMORY
}

/// The program that takes the most of what the desktop is short of. `before` has the paused ones as well: one that was let go
/// meanwhile has not grown from nothing
pub fn culprit<'a>(before: &[Reading], after: &'a [Reading], seconds: f64, short: Short, ram: u64) -> Option<&'a Reading> {
    let rate = |a: u64, b: u64| b.saturating_sub(a) as f64 / seconds;
    // One that was not there a moment ago has grown from nothing
    let earlier = |now: &Reading| before.iter().find(|b| b.unit == now.unit).cloned().unwrap_or_default();
    let weight = |now: &Reading| {
        let was = earlier(now);
        match short {
            Short::Memory if (now.memory as f64) < ram as f64 * LEAST_MEMORY => 0.0,
            Short::Memory => now.memory as f64 + AHEAD_S * rate(was.memory, now.memory),
            // The desktop is what waits: how much it draws is not what holds it up. Its memory it may well leak
            _ if now.unit.starts_with("session.slice/") => 0.0,
            Short::Processor => Some(rate(was.cpu, now.cpu)).filter(|r| *r >= LEAST_CPU).unwrap_or(0.0),
            Short::Disk => Some(rate(was.disk, now.disk)).filter(|r| *r >= LEAST_DISK).unwrap_or(0.0),
        }
    };
    let most = |of: &dyn Fn(&Reading) -> bool| {
        after.iter().filter(|r| !r.frozen && of(r)).map(|r| (weight(r), r)).filter(|(w, _)| *w > 0.0).max_by(|a, b| a.0.total_cmp(&b.0)).map(|(_, r)| r)
    };
    let found = most(&|_| true)?;
    // Something large that may not be paused and sits still, such as a virtual machine, does not keep an app running away
    let grows = |r: &Reading| AHEAD_S * rate(earlier(r).memory, r.memory) >= ram as f64 * LEAST_MEMORY;
    if short == Short::Memory && found.kind != Kind::App && !grows(found) {
        return most(&|r| r.kind == Kind::App && grows(r)).or(Some(found));
    }
    Some(found)
}

/// The paused program whose memory would help the most: a paused program keeps what it holds. None if something that still
/// runs (the culprit) holds more
pub fn holder<'a>(paused: &'a [Reading], culprit: Option<&Reading>, ram: u64) -> Option<&'a Reading> {
    let least = (ram as f64 * LEAST_MEMORY).max(culprit.map_or(0.0, |c| c.memory as f64));
    paused.iter().max_by_key(|p| p.memory).filter(|p| p.memory as f64 >= least)
}

/// What a press of the rescue key does
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Nothing is wrong: say so
    Fine,
    Pause,
    /// End a paused program, to get back what it holds
    ForceQuit,
    /// The desktop itself hangs: back to the login screen
    EndSession,
    /// The desktop does not answer, though nothing holds it up: the next press may end the session
    Wait,
}

/// `press`: which press in a row this is, from 1. Nothing is lost at the first, and the session is ended only for a desktop
/// that does not answer. `holds`: whether a paused program holds the memory that is short (`holder`); one that was paused for the
/// processor or the disk takes no more of it. `may_end`: false from a locked screen, where anybody can press the key.
pub fn step(press: u32, held_up: bool, answers: bool, holds: bool, may_end: bool) -> Step {
    match (if may_end { press } else { 1 }, held_up, answers) {
        (_, false, true) => Step::Fine,
        (0 | 1, true, _) => Step::Pause,
        (0 | 1, false, false) => Step::Wait,
        (2, true, _) if holds => Step::ForceQuit,
        (_, _, false) => Step::EndSession,
        (_, true, true) => Step::Pause,
    }
}

/// The application a unit's name holds, as systemd's names for desktop environments have it: app-LAUNCHER-ID-RANDOM.scope,
/// app-ID@RANDOM.service, a dash of the ID's own written \x2d
pub fn app_id(unit: &str) -> Option<String> {
    let name = unit.rsplit('/').next()?.strip_prefix("app-")?;
    let id = if let Some(name) = name.strip_suffix(".scope") {
        name.rsplit_once('-')?.0
    } else {
        let name = name.strip_suffix(".service")?;
        name.split_once('@').map_or(name, |(name, _)| name)
    };
    let mut bytes = Vec::new();
    let mut rest = id.rsplit('-').next()?.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        let escaped = rest.strip_prefix(b"\\x").and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex.get(..2)?).ok()?, 16).ok());
        rest = if let Some(byte) = escaped {
            bytes.push(byte);
            &rest[4..]
        } else {
            bytes.push(first);
            tail
        };
    }
    // It names a file: nothing that could lead elsewhere, and no NUL, which GLib's paths do not take
    String::from_utf8(bytes).ok().filter(|id| !id.is_empty() && !id.contains(|c: char| c == '/' || c.is_control()))
}

/// Bytes as a person reads them
pub fn size(bytes: u64) -> String {
    if bytes >= 1_000_000_000 { format!("{:.1} GB", bytes as f64 / 1e9) } else { format!("{} MB", bytes / 1_000_000) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: u64 = 1_000_000_000;

    fn program(unit: &str, memory: u64, cpu: u64, disk: u64) -> Reading {
        Reading { unit: unit.into(), memory, cpu, disk, ..Reading::default() }
    }

    #[test]
    fn a_wait_has_to_be_long_enough() {
        let none = Waited::default();
        assert_eq!(short(none, none, 1.0), None);
        assert_eq!(short(none, Waited { memory: 199_000, cpu: 199_000, disk: 199_000 }, 1.0), None);
        assert_eq!(short(none, Waited { cpu: 400_000, ..none }, 1.0), Some(Short::Processor));
        assert_eq!(short(none, Waited { disk: 400_000, cpu: 900_000, ..none }, 1.0), Some(Short::Disk));
        assert_eq!(short(none, Waited { memory: 400_000, disk: 900_000, cpu: 900_000 }, 1.0), Some(Short::Memory));
    }

    #[test]
    fn memory_is_low_under_a_tenth() {
        assert!(low_memory(99, 1000));
        assert!(!low_memory(100, 1000));
    }

    #[test]
    fn the_largest_is_paused_and_the_fastest_growing_before_it() {
        let still = [program("browser", 8 * GB, 0, 0), program("build", 3 * GB, 0, 0)];
        assert_eq!(culprit(&still, &still, 1.0, Short::Memory, 32 * GB).unwrap().unit, "browser");
        let grown = [program("browser", 8 * GB, 0, 0), program("build", 3 * GB + GB / 2, 0, 0)];
        assert_eq!(culprit(&still, &grown, 1.0, Short::Memory, 32 * GB).unwrap().unit, "build");
    }

    #[test]
    fn one_let_go_meanwhile_is_not_taken_for_one_that_grows() {
        let resting = Reading { frozen: true, ..program("editor", 2 * GB, 90_000_000, 0) };
        let before = [resting.clone(), program("hog", 10 * GB, 0, 0)];
        let after = [program("editor", 2 * GB, 90_000_000, 0), program("hog", 10 * GB, 700_000, 0)];
        assert_eq!(culprit(&before, &after, 1.0, Short::Memory, 16 * GB).unwrap().unit, "hog");
        assert_eq!(culprit(&before, &after, 1.0, Short::Processor, 16 * GB).unwrap().unit, "hog");
        // And one that is paused is not chosen again
        assert_eq!(culprit(&before, &[resting], 1.0, Short::Memory, 16 * GB), None);
    }

    #[test]
    fn only_a_paused_program_that_holds_the_memory_is_ended() {
        let (hog, editor) = (program("hog", 12 * GB, 0, 0), program("editor", GB, 0, 0));
        let of = |paused: &[Reading], culprit: Option<&Reading>| holder(paused, culprit, 16 * GB).map(|p| p.unit.clone());
        // The one that took the memory, not the last one paused
        assert_eq!(of(&[hog.clone(), editor.clone()], None).unwrap(), "hog");
        // A small service of the system does not keep it alive, and a large one is not a reason to end an editor
        assert_eq!(of(std::slice::from_ref(&hog), Some(&editor)).unwrap(), "hog");
        assert_eq!(of(std::slice::from_ref(&editor), Some(&hog)), None);
        assert_eq!(of(&[program("small", GB / 2, 0, 0)], None), None);
        assert_eq!(of(&[], None), None);
    }

    #[test]
    fn nothing_small_is_paused_for_nothing() {
        let small = [program("a", GB, 100_000, 1000)];
        for kind in [Short::Memory, Short::Processor, Short::Disk] {
            assert_eq!(culprit(&small, &small, 1.0, kind, 32 * GB), None);
        }
        assert_eq!(culprit(&[], &[], 1.0, Short::Memory, 32 * GB), None);
    }

    #[test]
    fn the_processor_and_the_disk_have_culprits_of_their_own() {
        let before = [program("a", 9 * GB, 0, 0), program("b", 0, 0, 0), program("c", 0, 0, 0)];
        let after = [program("a", 9 * GB, 0, 0), program("b", 0, 9_000_000, 0), program("c", 0, 600_000, 50_000_000)];
        assert_eq!(culprit(&before, &after, 1.0, Short::Processor, 32 * GB).unwrap().unit, "b");
        assert_eq!(culprit(&before, &after, 1.0, Short::Disk, 32 * GB).unwrap().unit, "c");
    }

    #[test]
    fn a_large_one_that_sits_still_does_not_keep_an_app_running_away() {
        let machine = Reading { kind: Kind::Others, ..program("/machine.slice/vm.scope", 8 * GB, 0, 0) };
        let app = |memory: u64| program("app", memory, 0, 0);
        let of = |before: &[Reading], after: &[Reading]| culprit(before, after, 1.0, Short::Memory, 16 * GB).unwrap().unit.clone();
        assert_eq!(of(&[machine.clone(), app(5 * GB)], &[machine.clone(), app(5 * GB + GB / 10)]), "app");
        // An app that sits still as well is not paused for it, nor one beside something that grows faster
        assert_eq!(of(&[machine.clone(), app(5 * GB)], &[machine.clone(), app(5 * GB)]), machine.unit);
        let grown = Reading { memory: 9 * GB, ..machine.clone() };
        assert_eq!(of(&[machine.clone(), app(5 * GB)], &[grown, app(5 * GB + GB / 10)]), machine.unit);
    }

    #[test]
    fn the_desktop_is_not_blamed_for_drawing() {
        let shell = "session.slice/org.gnome.Shell@user.service";
        let before = [program(shell, 9 * GB, 0, 0), program("b", GB, 0, 0)];
        let after = [program(shell, 9 * GB, 3_000_000, 90_000_000), program("b", GB, 600_000, 2_000_000)];
        assert_eq!(culprit(&before, &after, 1.0, Short::Processor, 32 * GB).unwrap().unit, "b");
        assert_eq!(culprit(&before, &after, 1.0, Short::Disk, 32 * GB).unwrap().unit, "b");
        assert_eq!(culprit(&before, &after, 1.0, Short::Memory, 32 * GB).unwrap().unit, shell);
    }

    #[test]
    fn a_desktop_that_answers_never_loses_its_session() {
        for press in 0..6 {
            for held_up in [false, true] {
                for holds in [false, true] {
                    assert_ne!(step(press, held_up, true, holds, true), Step::EndSession);
                    // Nor does a locked one lose anything, whether it answers or not
                    for answers in [false, true] {
                        assert!(!matches!(step(press, held_up, answers, holds, false), Step::ForceQuit | Step::EndSession));
                    }
                }
            }
            assert_eq!(step(press, false, true, false, true), Step::Fine);
        }
    }

    #[test]
    fn the_first_press_loses_nothing_and_the_next_ones_go_further() {
        for held_up in [false, true] {
            for holds in [false, true] {
                assert!(matches!(step(1, held_up, false, holds, true), Step::Pause | Step::Wait));
            }
        }
        // Out of memory: pause, end what was paused, and only a desktop that still hangs goes back to the login screen
        assert_eq!(step(1, true, false, false, true), Step::Pause);
        assert_eq!(step(2, true, false, true, true), Step::ForceQuit);
        assert_eq!(step(3, true, false, false, true), Step::EndSession);
        // Two programs that take the processor: the second is paused as well, and the first is not ended for it
        assert_eq!(step(2, true, true, false, true), Step::Pause);
        // Only the desktop hangs
        assert_eq!(step(1, false, false, false, true), Step::Wait);
        assert_eq!(step(2, false, false, false, true), Step::EndSession);
    }

    #[test]
    fn units_name_their_apps() {
        let id = |unit: &str| app_id(unit);
        assert_eq!(id("app.slice/app-flatpak-com.brave.Browser-28767.scope").unwrap(), "com.brave.Browser");
        assert_eq!(id("app.slice/app-gnome-amethystora\\x2dvault-404322.scope").unwrap(), "amethystora-vault");
        assert_eq!(id("app.slice/app-org.gnome.Software@autostart.service").unwrap(), "org.gnome.Software");
        assert_eq!(id("app.slice/kitty-10088-0.scope"), None);
        assert_eq!(id("app.slice/app-gnome-..\\x2f..\\x2fetc-1.scope"), None);
        assert_eq!(id("app.slice/app-gnome-a\\x2-1.scope").unwrap(), "a\\x2");
        assert_eq!(id("app.slice/app-gnome-a\\x00b-1.scope"), None);
    }

    #[test]
    fn sizes_are_short() {
        assert_eq!(size(9_130_000_000), "9.1 GB");
        assert_eq!(size(740_000_000), "740 MB");
    }
}
