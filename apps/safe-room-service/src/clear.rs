//! amethystora-safe-room-clear: clears the memory a safe room has just given back (amethystora-safe-room-clear.service).
//!
//! The kernel clears memory as it hands it out, not as it is freed, so what a room held stays in it until something else needs it. No
//! program of the person's can read it there; root, or a copy of the machine's memory, could. This claims what is free, which clears
//! it, and gives it back, five times over, since the kernel keeps some aside each time.
//!
//! It never takes more than was free as a pass began, and stops above the kernel's own marks, so that nothing is swapped or dropped
//! for it. A computer going to sleep waits three seconds for it at most.

use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Barrier;
use std::time::{Duration, Instant};

const PASSES: u32 = 5;
const AT_MOST: Duration = Duration::from_secs(60);
const BEFORE_SLEEP: Duration = Duration::from_secs(3);
const KIB: usize = 1024;
/// Beside the zones' marks
const SPARE: usize = 16 * KIB * KIB;
/// The largest first: the kernel gives it as huge pages where it has them, and the small ones reach what is between
const SIZES: [usize; 3] = [32 * KIB * KIB, 2 * KIB * KIB, 256 * KIB];

fn number_after(text: &str, name: &str) -> usize {
    text.lines().find_map(|line| line.trim_start().strip_prefix(name)?.split_ascii_whitespace().next()?.parse().ok()).unwrap_or(0)
}

fn free() -> usize {
    number_after(&fs::read_to_string("/proc/meminfo").unwrap_or_default(), "MemFree:") * KIB
}

/// Below this the kernel starts to look for memory to take back: each zone's mark, and what it keeps from requests that could have been
/// met from a higher zone, as ours can
fn marks(zones: &str, page: usize) -> usize {
    let pages = |line: &str| {
        let line = line.trim_start();
        match line.strip_prefix("protection:") {
            Some(kept) => kept.trim().trim_matches(['(', ')']).split(',').filter_map(|one| one.trim().parse::<usize>().ok()).max(),
            None => line.strip_prefix("high ")?.trim().parse().ok(),
        }
    };
    zones.lines().filter_map(pages).sum::<usize>() * page
}

struct Held {
    at: *mut libc::c_void,
    size: usize,
}

impl Held {
    fn claim(size: usize) -> Option<Held> {
        // SAFETY: a new private mapping of its own, which nothing else points into
        let at = unsafe { libc::mmap(std::ptr::null_mut(), size, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE, -1, 0) };
        (at != libc::MAP_FAILED).then_some(Held { at, size })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // SAFETY: the mapping made above, whole, and once
        unsafe { libc::munmap(self.at, self.size) };
    }
}

/// One pass on every processor, each holding what it claimed until all have finished
fn pass(threads: usize, keep: usize, stop: &AtomicBool) {
    let share = free().saturating_sub(keep) / threads;
    let together = Barrier::new(threads);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut held = Vec::new();
                let mut got = 0;
                for size in SIZES {
                    while !stop.load(Ordering::Relaxed) && got + size <= share && free() > keep + size * threads {
                        let Some(one) = Held::claim(size) else { break };
                        got += size;
                        held.push(one);
                    }
                }
                together.wait();
            });
        }
    });
}

fn going_to_sleep() -> bool {
    Command::new("/usr/bin/busctl")
        .args(["get-property", "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PreparingForSleep"])
        .output()
        .is_ok_and(|output| output.stdout.starts_with(b"b true"))
}

fn main() {
    // The first to go if memory runs out all the same
    let _ = fs::write("/proc/self/oom_score_adj", "1000");
    // SAFETY: sysconf reads a constant
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
    let keep = marks(&fs::read_to_string("/proc/zoneinfo").unwrap_or_default(), page) + SPARE;
    let threads = std::thread::available_parallelism().map_or(1, usize::from).min(16);
    let stop = AtomicBool::new(false);
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut until = Instant::now() + AT_MOST;
            let mut sleeping = false;
            while !finished.load(Ordering::Relaxed) && Instant::now() < until {
                if !sleeping && going_to_sleep() {
                    sleeping = true;
                    until = until.min(Instant::now() + BEFORE_SLEEP);
                }
                std::thread::park_timeout(Duration::from_millis(500).min(until.saturating_duration_since(Instant::now())));
            }
            stop.store(true, Ordering::Relaxed);
        });
        for _ in 0..PASSES {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            pass(threads, keep, &stop);
        }
        finished.store(true, Ordering::Relaxed);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_marks_are_every_zones() {
        assert_eq!(marks("Node 0, zone DMA\n  pages free 3\n        min 1\n        high     10\n        protection: (0, 7, 9, 9)\nNode 0, zone Normal\n        high     32\n        high_not 5\n        protection: (0, 0, 0, 0)\n", 4096), 51 * 4096);
        assert_eq!(number_after("MemTotal: 5 kB\nMemFree:   7 kB\n", "MemFree:"), 7);
    }

    #[test]
    fn with_nothing_to_spare_nothing_is_claimed() {
        pass(2, usize::MAX / 4, &AtomicBool::new(false));
        assert!(Held::claim(4096).is_some());
    }
}
