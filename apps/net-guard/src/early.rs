//! The adapters NetworkManager manages, whose packet sockets are open before anything is joined: the address exchange of
//! a join takes milliseconds, so sockets opened as it starts would miss a second server answering. What is heard while
//! there is no link yet to judge it by is kept here, bounded, and given to the detectors once there is one.

use std::collections::{HashMap, HashSet, VecDeque};

const ADAPTERS: usize = 16;
/// The newest of each kind kept: a busy network's ARP never pushes out what the address servers said
const ARP_FRAMES: usize = 16;
const OTHER_FRAMES: usize = 16;
const FRAME_MAX: usize = 1600;

#[derive(Default)]
struct Adapter {
    /// The practice network's: nothing of it is kept as proof
    practice: bool,
    arp: VecDeque<Vec<u8>>,
    /// Address servers and router advertisements
    other: VecDeque<Vec<u8>>,
}

#[derive(Default)]
pub struct Early {
    adapters: HashMap<u32, Adapter>,
}

impl Early {
    /// Watches this adapter; `true` when it was not watched before and there was room for it
    pub fn watch(&mut self, ifindex: u32, practice: bool) -> bool {
        let new = !self.adapters.contains_key(&ifindex);
        if new && self.adapters.len() >= ADAPTERS {
            return false;
        }
        self.adapters.entry(ifindex).or_default().practice = practice;
        new
    }

    pub fn unwatch(&mut self, ifindex: u32) -> bool {
        self.adapters.remove(&ifindex).is_some()
    }

    /// Keeps only these, after every adapter was read again
    pub fn retain(&mut self, keep: &HashSet<u32>) {
        self.adapters.retain(|i, _| keep.contains(i));
    }

    pub fn keep(&mut self, ifindex: u32, frame: &[u8], arp: bool) {
        let Some(adapter) = self.adapters.get_mut(&ifindex) else {
            return;
        };
        if frame.len() > FRAME_MAX {
            return;
        }
        let (queue, max) = if arp {
            (&mut adapter.arp, ARP_FRAMES)
        } else {
            (&mut adapter.other, OTHER_FRAMES)
        };
        if queue.len() == max {
            queue.pop_front();
        }
        queue.push_back(frame.to_vec());
    }

    pub fn practice(&self, ifindex: u32) -> bool {
        self.adapters.get(&ifindex).is_some_and(|a| a.practice)
    }

    /// What was kept of the adapter, which is watched on: ARP last, so that the address servers are judged first
    pub fn take(&mut self, ifindex: u32) -> Vec<Vec<u8>> {
        self.adapters
            .get_mut(&ifindex)
            .map(|a| a.other.drain(..).chain(a.arp.drain(..)).collect())
            .unwrap_or_default()
    }

    pub fn interfaces(&self) -> impl Iterator<Item = u32> {
        self.adapters.keys().copied()
    }

    pub fn clear(&mut self) {
        self.adapters.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_kept_is_bounded_and_the_newest() {
        let mut early = Early::default();
        early.keep(1, &[0; 60], true);
        assert!(
            early.take(1).is_empty(),
            "nothing is kept of an adapter not watched"
        );

        assert!(early.watch(1, true));
        assert!(!early.watch(1, true), "watched already");
        assert!(early.practice(1) && !early.practice(2));
        early.keep(1, &[7; 60], false);
        for i in 0..100u8 {
            early.keep(1, &[i; 60], true);
        }
        early.keep(1, &[0; FRAME_MAX + 1], false);
        let kept = early.take(1);
        assert_eq!(kept.len(), 1 + ARP_FRAMES);
        assert_eq!(kept[0][0], 7, "a flood of ARP does not push out an offer");
        assert_eq!(kept[ARP_FRAMES][0], 99);
        assert!(early.take(1).is_empty() && early.interfaces().count() == 1);

        for i in 2..=ADAPTERS as u32 {
            assert!(early.watch(i, false));
        }
        assert!(!early.watch(100, false), "no more adapters than the limit");
        early.retain(&HashSet::from([2]));
        assert_eq!(early.interfaces().collect::<Vec<_>>(), vec![2]);
        assert!(early.unwatch(2) && !early.unwatch(2));
    }
}
