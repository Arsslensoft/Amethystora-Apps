//! resolved's monitor over Varlink: every question it is asked and what came back. Names are read, never kept.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde_json::Value;

use crate::event::DnsAnswer;

/// The longest message taken from the monitor
const MAX: usize = 256 * 1024;

/// The address of a record as resolved writes it: the bytes as a list of numbers, or the text
fn address(v: &Value) -> Option<IpAddr> {
    if let Some(s) = v.as_str() {
        return s.parse().ok();
    }
    let bytes: Vec<u8> = v
        .as_array()?
        .iter()
        .take(17)
        .filter_map(|b| u8::try_from(b.as_u64()?).ok())
        .collect();
    match bytes.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        _ => None,
    }
}

/// The answers of one message of the monitor's, each name with its addresses
pub fn answers(message: &[u8]) -> Vec<DnsAnswer> {
    let Ok(v) = serde_json::from_slice::<Value>(message) else {
        return Vec::new();
    };
    let p = &v["parameters"];
    let Some(records) = p["answer"].as_array() else {
        return Vec::new();
    };
    let mut out: Vec<DnsAnswer> = Vec::new();
    // What was asked, which a CNAME's answers are about too
    let asked = p["question"]
        .as_array()
        .and_then(|q| q.first())
        .and_then(|q| q["name"].as_str());
    for record in records.iter().take(64) {
        let rr = &record["rr"];
        let Some(address) = address(&rr["address"]) else {
            continue;
        };
        let Some(name) = asked.or_else(|| rr["key"]["name"].as_str()) else {
            continue;
        };
        if name.len() > 253 {
            continue;
        }
        let ifindex = record["ifindex"].as_u64().unwrap_or(0) as u32;
        match out
            .iter_mut()
            .find(|a| a.name == name && a.ifindex == ifindex)
        {
            Some(a) => a.addresses.push(address),
            None => out.push(DnsAnswer {
                ifindex,
                name: name.to_string(),
                addresses: vec![address],
            }),
        }
    }
    out
}

pub struct Monitor {
    stream: UnixStream,
    buf: Vec<u8>,
}

impl AsRawFd for Monitor {
    fn as_raw_fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }
}

impl Monitor {
    pub fn connect(path: &str) -> io::Result<Monitor> {
        let mut stream = UnixStream::connect(path)?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(
            b"{\"method\":\"io.systemd.Resolve.Monitor.SubscribeQueryResults\",\"more\":true}\0",
        )?;
        stream.set_nonblocking(true)?;
        Ok(Monitor {
            stream,
            buf: Vec::new(),
        })
    }

    /// What came in, without waiting. An error reply (no right to subscribe) or an end closes the monitor.
    pub fn read(&mut self) -> io::Result<Vec<DnsAnswer>> {
        let mut chunk = [0u8; 16384];
        let mut out = Vec::new();
        // A bounded amount at a time, so that a flood of lookups leaves the rest of the loop its turn
        for _ in 0..32 {
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
            while let Some(end) = self.buf.iter().position(|&b| b == 0) {
                let message: Vec<u8> = self.buf.drain(..=end).take(end).collect();
                if message.windows(8).any(|w| w == b"\"error\":") {
                    return Err(io::Error::other("resolved refused the monitor"));
                }
                out.extend(answers(&message));
            }
            if self.buf.len() > MAX {
                return Err(io::Error::other("a message too long"));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_reads_as_the_monitor_writes_it() {
        let m = br#"{"parameters":{"state":"success","question":[{"class":1,"type":1,"name":"www.example.org"}],
            "answer":[{"rr":{"key":{"class":1,"type":5,"name":"www.example.org"},"name":"e.example.org"},"ifindex":2},
                      {"rr":{"key":{"class":1,"type":1,"name":"e.example.org"},"address":[93,184,216,34]},"raw":"x","ifindex":2},
                      {"rr":{"key":{"class":1,"type":1,"name":"e.example.org"},"address":[10,0,0,1]},"ifindex":2}]},"continues":true}"#;
        let a = answers(m);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].name, "www.example.org");
        assert_eq!(
            a[0].addresses,
            vec![
                IpAddr::from([93, 184, 216, 34]),
                IpAddr::from([10, 0, 0, 1])
            ]
        );
    }

    #[test]
    fn anything_else_is_nothing() {
        for m in [
            &b"{}"[..],
            b"[1,2",
            b"",
            b"{\"parameters\":{\"ready\":true}}",
            b"{\"parameters\":{\"answer\":[1,{\"rr\":{\"address\":[1]}}]}}",
        ] {
            assert!(answers(m).is_empty());
        }
    }
}
