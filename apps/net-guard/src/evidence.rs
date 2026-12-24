//! N18, proof when it fires (NET_EVIDENCE): the last 60 seconds of the frames the packet sockets took, at most 2 MB, in
//! memory, written as a pcapng file beside the finding it proves. ARP, DHCP, router and neighbour messages in full;
//! name-service answers only when addressed to this machine or answering a name it asked. At most 50 files or 50 MB,
//! for 30 days, 0600 in a 0700 folder.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::store::write_private;

pub const RING_AGE: Duration = Duration::from_secs(60);
pub const RING_BYTES: usize = 2 * 1024 * 1024;
pub const FILES: usize = 50;
pub const BYTES: u64 = 50 * 1024 * 1024;
pub const KEEP: Duration = Duration::from_secs(30 * 86400);

struct Frame {
    at: Instant,
    time: SystemTime,
    ifindex: u32,
    bytes: Vec<u8>,
}

#[derive(Default)]
pub struct Ring {
    frames: VecDeque<Frame>,
    size: usize,
}

impl Ring {
    pub fn push(&mut self, ifindex: u32, bytes: &[u8]) {
        let now = Instant::now();
        self.size += bytes.len();
        self.frames.push_back(Frame {
            at: now,
            time: SystemTime::now(),
            ifindex,
            bytes: bytes.to_vec(),
        });
        while self.size > RING_BYTES
            || self
                .frames
                .front()
                .is_some_and(|f| now.duration_since(f.at) > RING_AGE)
        {
            match self.frames.pop_front() {
                Some(f) => self.size -= f.bytes.len(),
                None => break,
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub fn clear(&mut self) {
        self.frames.clear();
        self.size = 0;
    }

    /// The ring as a pcapng file of Ethernet frames, of one link or of all
    pub fn pcapng(&self, ifindex: Option<u32>) -> Vec<u8> {
        let mut out = Vec::new();
        // Section Header Block: byte-order magic, version 1.0, length unknown
        let mut shb = 0x1a2b_3c4du32.to_le_bytes().to_vec();
        shb.extend_from_slice(&[1, 0, 0, 0]);
        shb.extend_from_slice(&u64::MAX.to_le_bytes());
        block(&mut out, 0x0a0d_0d0a, &shb);
        // Interface Description Block: LINKTYPE_ETHERNET, microsecond times
        block(&mut out, 1, &[1, 0, 0, 0, 0, 0, 0, 0]);
        for f in self
            .frames
            .iter()
            .filter(|f| ifindex.is_none_or(|i| i == f.ifindex))
        {
            let micros = f
                .time
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_micros() as u64);
            let mut epb = 0u32.to_le_bytes().to_vec();
            epb.extend_from_slice(&((micros >> 32) as u32).to_le_bytes());
            epb.extend_from_slice(&(micros as u32).to_le_bytes());
            let len = (f.bytes.len() as u32).to_le_bytes();
            epb.extend_from_slice(&len);
            epb.extend_from_slice(&len);
            epb.extend_from_slice(&f.bytes);
            block(&mut out, 6, &epb);
        }
        out
    }
}

fn block(out: &mut Vec<u8>, kind: u32, body: &[u8]) {
    let padded = body.len().next_multiple_of(4);
    let total = (12 + padded) as u32;
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(body);
    out.resize(out.len() + padded - body.len(), 0);
    out.extend_from_slice(&total.to_le_bytes());
}

/// Writes the ring as evidence for the finding `id`, then keeps the folder within its limits
pub fn write(dir: &Path, id: &str, ring: &Ring, ifindex: Option<u32>) -> std::io::Result<PathBuf> {
    let path = dir.join(format!("{id}.pcapng"));
    write_private(&path, &ring.pcapng(ifindex))?;
    prune(dir, SystemTime::now());
    Ok(path)
}

/// Takes away what is older than 30 days, then the oldest while there are more than 50 files or 50 MB
pub fn prune(dir: &Path, now: SystemTime) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(SystemTime, u64, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "pcapng"))
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            Some((m.modified().ok()?, m.len(), e.path()))
        })
        .collect();
    files.sort();
    let mut total: u64 = files.iter().map(|f| f.1).sum();
    let mut count = files.len();
    for (modified, size, path) in files {
        let old = now.duration_since(modified).is_ok_and(|age| age > KEEP);
        if (old || count > FILES || total > BYTES) && fs::remove_file(path).is_ok() {
            count -= 1;
            total -= size;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_wireshark_reads() {
        let mut r = Ring::default();
        r.push(3, &[1; 61]);
        r.push(4, &[2; 64]);
        let b = r.pcapng(Some(3));
        assert_eq!(&b[0..4], &[0x0a, 0x0d, 0x0d, 0x0a]);
        // Every block's length is at its start and its end
        let mut at = 0;
        let mut blocks = 0;
        while at < b.len() {
            let len = u32::from_le_bytes(b[at + 4..at + 8].try_into().unwrap()) as usize;
            assert_eq!(&b[at + len - 4..at + len], &b[at + 4..at + 8]);
            assert_eq!(len % 4, 0);
            at += len;
            blocks += 1;
        }
        assert_eq!(blocks, 3);
    }

    #[test]
    fn the_ring_and_the_folder_stay_within_bounds() {
        let mut r = Ring::default();
        for _ in 0..3000 {
            r.push(1, &[0; 1500]);
        }
        assert!(r.size <= RING_BYTES && r.frames.len() * 1500 == r.size);
        let d = std::env::temp_dir().join(format!("net-guard-evidence-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        for i in 0..FILES + 5 {
            fs::write(d.join(format!("{i:03}.pcapng")), b"x").unwrap();
        }
        fs::write(d.join("keep.txt"), b"x").unwrap();
        prune(&d, SystemTime::now());
        assert_eq!(fs::read_dir(&d).unwrap().count(), FILES + 1);
        prune(&d, SystemTime::now() + KEEP + Duration::from_secs(60));
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        fs::remove_dir_all(d).unwrap();
    }
}
