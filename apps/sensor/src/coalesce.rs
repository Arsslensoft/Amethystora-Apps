//! Coalesces repeated journal copies of identical file-watch events within a short window,
//! preventing noisy bursts (e.g. a process reading the same credential file dozens of times in
//! milliseconds) from flooding the journal and inflating `amethystora-security-watch` scan time.
//! The full audit log (`/var/log/amethystora-sensor/audit.log`) still receives every record.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Identity of a burst of identical journal notifications: `(key_mask, uid, comm, object)`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CoalesceKey {
    pub keys: u32,
    pub uid: u32,
    pub comm: Vec<u8>,
    pub object: Vec<u8>,
}

struct Entry {
    first_seen: Instant,
    suppressed: u64,
    sample_line: Vec<u8>,
}

/// Bounded per-key coalescing window for syslog/journal output.
pub struct JournalCoalescer {
    window: Duration,
    max_entries: usize,
    entries: HashMap<CoalesceKey, Entry>,
}

impl JournalCoalescer {
    pub fn new(window: Duration, max_entries: usize) -> Self {
        Self {
            window,
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
        }
    }

    /// Processes a single event's journal line at `now`.
    ///
    /// Returns zero or more lines to send to the journal: any expired repeat summaries, plus `line`
    /// itself if this key was not already seen inside the active window.
    pub fn push(&mut self, key: CoalesceKey, line: Vec<u8>, now: Instant) -> Vec<Vec<u8>> {
        let mut out = self.flush_expired(now);

        if let Some(entry) = self.entries.get_mut(&key) {
            entry.suppressed = entry.suppressed.saturating_add(1);
            return out;
        }

        if self.entries.len() >= self.max_entries {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.first_seen)
                .map(|(k, _)| k.clone())
            {
                if let Some(evicted) = self.entries.remove(&oldest_key) {
                    if evicted.suppressed > 0 {
                        out.push(summary_line(&evicted.sample_line, evicted.suppressed));
                    }
                }
            }
        }

        out.push(line.clone());
        self.entries.insert(
            key,
            Entry {
                first_seen: now,
                suppressed: 0,
                sample_line: line,
            },
        );
        out
    }

    /// When the first entry's window ends, and with it the summary of what it suppressed; none when nothing
    /// was suppressed, since an entry that ends with nothing to say can wait for the next flush.
    pub fn next_due(&self) -> Option<Instant> {
        self.entries.values().filter(|e| e.suppressed > 0).map(|e| e.first_seen + self.window).min()
    }

    /// Flushes all entries whose window has elapsed by `now`, returning repeat-count summary lines
    /// for any entry that suppressed one or more duplicates.
    pub fn flush_expired(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut expired = Vec::new();
        self.entries.retain(|_, entry| {
            if now.saturating_duration_since(entry.first_seen) >= self.window {
                if entry.suppressed > 0 {
                    expired.push(summary_line(&entry.sample_line, entry.suppressed));
                }
                false
            } else {
                true
            }
        });
        expired
    }
}

fn summary_line(sample: &[u8], suppressed: u64) -> Vec<u8> {
    let mut line = sample.to_vec();
    let suffix = if suppressed == 1 {
        " [repeated 1 more time]".to_string()
    } else {
        format!(" [repeated {suppressed} more times]")
    };
    line.extend_from_slice(suffix.as_bytes());
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(keys: u32, uid: u32, comm: &str, object: &str) -> CoalesceKey {
        CoalesceKey {
            keys,
            uid,
            comm: comm.as_bytes().to_vec(),
            object: object.as_bytes().to_vec(),
        }
    }

    #[test]
    fn suppresses_burst_and_emits_summary_on_expiry() {
        let mut c = JournalCoalescer::new(Duration::from_secs(5), 64);
        let t0 = Instant::now();
        let k = key(1, 1000, "claude", "/var/home/a/.claude/.credentials.json");
        let line = b"<85>amethystora-sensor[1]: credentials: /var/home/a/.claude/.credentials.json".to_vec();

        // First event is emitted immediately.
        assert_eq!(c.push(k.clone(), line.clone(), t0), vec![line.clone()]);

        // 28 duplicates within 150ms are suppressed.
        for ms in 1..=28 {
            let out = c.push(k.clone(), line.clone(), t0 + Duration::from_millis(ms * 5));
            assert!(out.is_empty(), "duplicate {ms} should be suppressed");
        }

        // Before window expires, nothing flushes.
        assert!(c.flush_expired(t0 + Duration::from_secs(4)).is_empty());

        // At window expiry, a single summary line with the repeat count is emitted.
        let flushed = c.flush_expired(t0 + Duration::from_secs(5));
        assert_eq!(flushed.len(), 1);
        assert!(String::from_utf8_lossy(&flushed[0]).ends_with(" [repeated 28 more times]"));

        // After expiry, a new event is emitted immediately again.
        let again = c.push(k, line.clone(), t0 + Duration::from_secs(6));
        assert_eq!(again, vec![line]);
    }

    #[test]
    fn distinct_keys_are_not_coalesced() {
        let mut c = JournalCoalescer::new(Duration::from_secs(5), 64);
        let t0 = Instant::now();
        let l1 = b"line1".to_vec();
        let l2 = b"line2".to_vec();
        let l3 = b"line3".to_vec();

        assert_eq!(c.push(key(1, 1000, "claude", "/a"), l1.clone(), t0), vec![l1]);
        assert_eq!(c.push(key(1, 1000, "claude", "/b"), l2.clone(), t0), vec![l2]);
        assert_eq!(c.push(key(1, 1000, "curl", "/a"), l3.clone(), t0), vec![l3]);
    }

    #[test]
    fn evicts_oldest_entry_when_at_capacity() {
        let mut c = JournalCoalescer::new(Duration::from_secs(10), 2);
        let t0 = Instant::now();
        let k1 = key(1, 1000, "a", "/1");
        let k2 = key(1, 1000, "b", "/2");
        let k3 = key(1, 1000, "c", "/3");

        assert_eq!(c.push(k1.clone(), b"one".to_vec(), t0).len(), 1);
        assert!(c.push(k1, b"one".to_vec(), t0 + Duration::from_millis(10)).is_empty());
        assert_eq!(c.push(k2, b"two".to_vec(), t0 + Duration::from_millis(20)).len(), 1);

        // Inserting k3 evicts oldest (k1) and flushes k1's 1 suppressed repeat alongside k3.
        let out = c.push(k3, b"three".to_vec(), t0 + Duration::from_millis(30));
        assert_eq!(out.len(), 2);
        assert_eq!(String::from_utf8_lossy(&out[0]), "one [repeated 1 more time]");
        assert_eq!(String::from_utf8_lossy(&out[1]), "three");
    }
}
