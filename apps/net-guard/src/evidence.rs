//! N18, proof when it fires (NET_EVIDENCE): the last 60 seconds of the frames the packet sockets took, at most 2 MB, in
//! memory, written as a pcapng file beside the finding it proves. ARP, DHCP, router and neighbour messages in full;
//! name-service answers only when addressed to this machine or answering a name it asked. At most 50 files or 50 MB,
//! for 30 days, 0600 in a 0700 folder.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::store::write_private;

pub const RING_AGE: Duration = Duration::from_secs(60);
pub const RING_BYTES: usize = 2 * 1024 * 1024;
pub const FILES: usize = 50;
pub const BYTES: u64 = 50 * 1024 * 1024;
pub const KEEP: Duration = Duration::from_secs(30 * 86400);

const PROGRAM: &str = "amethystora-net-guard ";
/// Where that is in a file: after the block's 24 bytes and the option's 4
const PROGRAM_AT: u64 = 28;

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
    pub fn pcapng(&self, ifindex: Option<u32>, kind: u64) -> Vec<u8> {
        let mut out = Vec::new();
        // Section Header Block: byte-order magic, version 1.0, length unknown
        let mut shb = 0x1a2b_3c4du32.to_le_bytes().to_vec();
        shb.extend_from_slice(&[1, 0, 0, 0]);
        shb.extend_from_slice(&u64::MAX.to_le_bytes());
        // Its one option, the program that wrote it (shb_userappl) with the kind, and the end of the options
        let program = format!("{PROGRAM}{kind:016x}");
        shb.extend_from_slice(&4u16.to_le_bytes());
        shb.extend_from_slice(&(program.len() as u16).to_le_bytes());
        shb.extend_from_slice(program.as_bytes());
        shb.resize(shb.len().next_multiple_of(4) + 4, 0);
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

/// Writes the ring as evidence for the finding `id`, one of `kind` (a number that stands for a detector and a network),
/// then keeps the folder within its limits
pub fn write(
    dir: &Path,
    id: &str,
    kind: u64,
    ring: &Ring,
    ifindex: Option<u32>,
) -> std::io::Result<PathBuf> {
    let path = dir.join(format!("{id}.pcapng"));
    write_private(&path, &ring.pcapng(ifindex, kind))?;
    prune(dir, SystemTime::now());
    Ok(path)
}

/// A file of proof: when it was written, its size, and where it is
type File = (SystemTime, u64, PathBuf);

/// The kind a file says it is of, or `None` for one of an older version
fn kind_of(path: &Path) -> Option<[u8; 16]> {
    let mut file = fs::File::open(path).ok()?;
    file.seek(SeekFrom::Start(PROGRAM_AT)).ok()?;
    let mut program = [0; PROGRAM.len() + 16];
    file.read_exact(&mut program).ok()?;
    program.strip_prefix(PROGRAM.as_bytes())?.try_into().ok()
}

/// Takes away what is older than 30 days, then, while there are more than 50 files or 50 MB, one of the kind there is
/// most of: the one that came soonest after another of its kind. A flood of made-up findings so thins itself out, and
/// the proof that was there before it, and the first of the flood, stay.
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
    files.retain(|(modified, _, path)| {
        let old = now.duration_since(*modified).is_ok_and(|age| age > KEEP);
        !(old && fs::remove_file(path).is_ok())
    });
    let mut total: u64 = files.iter().map(|f| f.1).sum();
    let mut count = files.len();
    if count <= FILES && total <= BYTES {
        return;
    }
    files.sort();
    let mut kinds: BTreeMap<Option<[u8; 16]>, Vec<File>> = BTreeMap::new();
    for file in files {
        kinds.entry(kind_of(&file.2)).or_default().push(file);
    }
    while count > FILES || total > BYTES {
        let by_size = total > BYTES;
        let Some(most) = kinds.values_mut().max_by_key(|k| {
            if by_size {
                k.iter().map(|f| f.1).sum()
            } else {
                k.len() as u64
            }
        }) else {
            return;
        };
        // Never the newest, which may just have been written
        let soonest = (1..most.len().saturating_sub(1))
            .min_by_key(|&i| most[i].0.duration_since(most[i - 1].0).unwrap_or_default())
            .unwrap_or(0);
        if most.is_empty() {
            return;
        }
        let (_, size, path) = most.remove(soonest);
        if let Err(e) = fs::remove_file(&path) {
            eprintln!("net-guard: old proof could not be deleted: {e}");
        }
        count -= 1;
        total -= size;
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
        let b = r.pcapng(Some(3), 7);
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
        let d = std::env::temp_dir().join(format!("net-guard-kind-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let path = write(&d, "1-1", 0xabc, &r, None).unwrap();
        assert_eq!(kind_of(&path), Some(*b"0000000000000abc"));
        fs::remove_dir_all(d).unwrap();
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

    #[test]
    fn a_flood_takes_its_own_place_and_no_older_proof() {
        let d = std::env::temp_dir().join(format!("net-guard-flood-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let mut r = Ring::default();
        r.push(1, &[0; 60]);
        let start = SystemTime::now() - Duration::from_secs(10 * 86400);
        let keep = |id: String, kind, seconds| {
            let path = write(&d, &id, kind, &r, None).unwrap();
            let file = fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(start + Duration::from_secs(seconds))
                .unwrap();
            path
        };
        // Two of other kinds, and one of the flood's own kind days before it
        let real = [
            keep("1-1".into(), 1, 0),
            keep("1-2".into(), 1, 5),
            keep("1-3".into(), 2, 60),
        ];
        for i in 0..300 {
            keep(format!("2-{i}"), 2, 5 * 86400 + i * 60);
        }
        prune(&d, SystemTime::now());
        assert_eq!(fs::read_dir(&d).unwrap().count(), FILES);
        for path in real {
            assert!(path.exists(), "{} is gone", path.display());
        }
        assert!(
            d.join("2-0.pcapng").exists(),
            "the first of the flood is gone"
        );
        fs::remove_dir_all(d).unwrap();
    }
}
