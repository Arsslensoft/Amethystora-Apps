//! The names behind addresses, from what systemd-resolved answers while the service runs (its monitor's stream over
//! varlink). Nothing is asked of any server. Kept in memory only, at most `MOST` addresses: never written, never logged.
//!
//! The resolver does not say whose lookup an answer was, so names are learned and shown only while one person's account
//! has a session, and are forgotten when that changes: another account never reads a name this one looked up.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream;

use serde_json::Value;

const SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";
const REQUEST: &[u8] = b"{\"method\":\"io.systemd.Resolve.Monitor.SubscribeQueryResults\",\"parameters\":{\"allowInteractiveAuthentication\":false},\"more\":true}\0";
/// Addresses remembered
const MOST: usize = 4096;
/// The longest reply taken whole; a longer one is thrown away to its end
const LONGEST: usize = 256 << 10;

#[derive(Default)]
pub struct Names {
    known: HashMap<IpAddr, String>,
    order: VecDeque<IpAddr>,
    buffer: Vec<u8>,
    skipping: bool,
    stream: Option<UnixStream>,
    /// The one person's account with a session, whose names these are
    owner: Option<u32>,
}

impl Names {
    /// The name of `address`, for `uid` alone: the account the names were learned for
    pub fn get(&self, uid: u32, address: &IpAddr) -> Option<&str> {
        (self.owner == Some(uid)).then(|| self.known.get(address).map(String::as_str)).flatten()
    }

    /// Whose session it is now, or none when there is not exactly one; true when that changed, and all was forgotten
    pub fn turn(&mut self, owner: Option<u32>) -> bool {
        if owner == self.owner {
            return false;
        }
        self.owner = owner;
        self.known.clear();
        self.order.clear();
        // A reply half read is thrown away to its end
        self.skipping = self.skipping || !self.buffer.is_empty();
        self.buffer.clear();
        true
    }

    /// Subscribes, when not yet subscribed. A machine without systemd-resolved shows addresses.
    pub fn connect(&mut self) {
        if self.stream.is_some() {
            return;
        }
        let stream = connect_now(SOCKET).and_then(|mut stream| {
            stream.write_all(REQUEST)?;
            Ok(stream)
        });
        self.stream = stream.ok();
    }

    pub fn fd(&self) -> Option<RawFd> {
        self.stream.as_ref().map(|s| s.as_raw_fd())
    }

    /// Takes in what has arrived, without waiting, as `owner`'s. What had arrived when the owner changed is the
    /// other's, and is read away.
    pub fn read(&mut self, owner: Option<u32>) {
        let changed = self.turn(owner);
        if changed {
            self.owner = None;
        }
        self.drain();
        self.owner = owner;
        if changed && !self.buffer.is_empty() {
            self.buffer.clear();
            self.skipping = true;
        }
    }

    fn drain(&mut self) {
        let mut chunk = [0u8; 16 << 10];
        // A bounded share of one turn of the loop
        for _ in 0..64 {
            let Some(stream) = &mut self.stream else { return };
            match stream.read(&mut chunk) {
                Ok(read) if read > 0 => self.take(&chunk[..read]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                // The end or a fault: let go of, or the loop's poll would not rest
                _ => {
                    self.stream = None;
                    self.buffer.clear();
                }
            }
        }
    }

    pub fn take(&mut self, mut data: &[u8]) {
        while let Some(end) = data.iter().position(|b| *b == 0) {
            let (head, tail) = data.split_at(end);
            data = &tail[1..];
            if !self.skipping && self.buffer.len() + head.len() <= LONGEST {
                self.buffer.extend_from_slice(head);
                let message = std::mem::take(&mut self.buffer);
                self.learn(&message);
            }
            self.buffer.clear();
            self.skipping = false;
        }
        if self.skipping || self.buffer.len() + data.len() > LONGEST {
            self.buffer.clear();
            self.skipping = true;
        } else {
            self.buffer.extend_from_slice(data);
        }
    }

    fn learn(&mut self, message: &[u8]) {
        let Ok(reply) = serde_json::from_slice::<Value>(message) else { return };
        // A refusal (resolved without a monitor) ends the subscription
        if reply.get("error").is_some() {
            self.stream = None;
            return;
        }
        let Some(parameters) = reply.get("parameters") else { return };
        if self.owner.is_none() {
            return;
        }
        // The name that was asked for, whatever chain of aliases answered it
        let Some(name) = parameters["question"][0]["name"].as_str().and_then(crate::clean::host) else { return };
        for answer in parameters["answer"].as_array().into_iter().flatten().take(64) {
            let Some(bytes) = answer["rr"]["address"].as_array() else { continue };
            let bytes: Vec<u8> = bytes.iter().filter_map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok())).collect();
            let address = match bytes.len() {
                4 => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
                16 => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
                _ => None,
            };
            if let Some(address) = address {
                self.remember(address.to_canonical(), name.clone());
            }
        }
    }

    fn remember(&mut self, address: IpAddr, name: String) {
        if self.known.insert(address, name).is_none() {
            self.order.push_back(address);
            if self.order.len() > MOST
                && let Some(old) = self.order.pop_front()
            {
                self.known.remove(&old);
            }
        }
    }
}

/// A connection that never waits: a resolver that does not take it must not hold up the packets
fn connect_now(path: &str) -> io::Result<UnixStream> {
    // SAFETY: plain call; the descriptor is owned at once
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // SAFETY: plain data
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if path.len() >= address.sun_path.len() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    for (to, from) in address.sun_path.iter_mut().zip(path.bytes()) {
        *to = from as libc::c_char;
    }
    // SAFETY: the address is a local of the length given
    let done = unsafe { libc::connect(fd, (&raw const address).cast(), size_of::<libc::sockaddr_un>() as libc::socklen_t) };
    if done < 0 { Err(io::Error::last_os_error()) } else { Ok(stream) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(name: &str, address: &str) -> Vec<u8> {
        let mut r = format!("{{\"parameters\":{{\"state\":\"success\",\"question\":[{{\"type\":1,\"name\":\"{name}\"}}],\"answer\":[{{\"rr\":{{\"key\":{{\"name\":\"cdn.example\",\"type\":1}},\"address\":{address}}},\"raw\":\"\"}}]}},\"continues\":true}}").into_bytes();
        r.push(0);
        r
    }

    /// As one person's session has them
    fn theirs() -> Names {
        let mut names = Names::default();
        names.turn(Some(1000));
        names
    }

    #[test]
    fn another_account_never_reads_a_name_this_one_looked_up() {
        let mut names = theirs();
        let address: IpAddr = "93.184.216.34".parse().unwrap();
        let looked_up = reply("private.example", "[93,184,216,34]");
        names.take(&looked_up);
        assert_eq!(names.get(1000, &address), Some("private.example"));
        assert_eq!(names.get(1001, &address), None, "the other account sees the address");
        // A second person signs in: all is forgotten, and nothing more is learned
        assert!(names.turn(None));
        names.take(&looked_up);
        assert!(names.known.is_empty());
        assert_eq!(names.get(1000, &address), None);
        // They leave: what was looked up meanwhile is not there either
        names.turn(Some(1000));
        assert_eq!(names.get(1000, &address), None);
        // A reply half read when the owner changes is not learned for the next one
        names.take(&looked_up[..20]);
        names.turn(Some(1001));
        names.take(&looked_up[20..]);
        assert!(names.known.is_empty());
    }

    #[test]
    fn an_address_gets_the_name_that_was_asked_for_however_the_bytes_arrive() {
        let mut names = theirs();
        let bytes = reply("Example.ORG", "[93,184,216,34]");
        for piece in bytes.chunks(7) {
            names.take(piece);
        }
        assert_eq!(names.get(1000, &"93.184.216.34".parse().unwrap()), Some("example.org"));
    }

    #[test]
    fn garbage_hostile_names_and_endless_replies_are_bounded() {
        let mut names = theirs();
        names.take(b"not json\0{}\0{\"parameters\":{}}\0");
        names.take(&reply("<script>", "[1,2,3,4]"));
        names.take(&reply("ok.example", "[1,2,3,4,5]"));
        names.take(&reply("ok.example", "[999,2,3,4]"));
        assert!(names.known.is_empty());
        for _ in 0..40 {
            names.take(&vec![b'x'; 16 << 10]);
            assert!(names.buffer.len() <= LONGEST);
        }
        names.take(b"tail\0");
        names.take(&reply("after.example", "[1,2,3,4]"));
        assert_eq!(names.get(1000, &"1.2.3.4".parse().unwrap()), Some("after.example"));
        for i in 0..(MOST as u32 + 100) {
            names.remember(IpAddr::from(i.to_be_bytes()), "n".into());
        }
        assert!(names.known.len() <= MOST && names.order.len() <= MOST);
    }
}
