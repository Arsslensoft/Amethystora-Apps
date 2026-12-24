//! The little of netlink this program needs: building a message with attributes, walking the messages and attributes of
//! a reply (bounds-checked), and a socket.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub const REQUEST: u16 = 1;
pub const ACK: u16 = 4;
pub const DUMP: u16 = 0x300;
pub const ERROR: u16 = 2;
pub const DONE: u16 = 3;
const HEADER: usize = 16;

/// One message being built
pub struct Message(Vec<u8>);

impl Message {
    /// `body` is the protocol's own fixed header
    pub fn new(kind: u16, flags: u16, seq: u32, body: &[u8]) -> Message {
        let mut bytes = vec![0; HEADER];
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
        bytes[8..12].copy_from_slice(&seq.to_ne_bytes());
        bytes.extend_from_slice(body);
        align(&mut bytes);
        Message(bytes)
    }

    pub fn attr(mut self, kind: u16, value: &[u8]) -> Message {
        let length = (4 + value.len()) as u16;
        self.0.extend_from_slice(&length.to_ne_bytes());
        self.0.extend_from_slice(&kind.to_ne_bytes());
        self.0.extend_from_slice(value);
        align(&mut self.0);
        self
    }

    pub fn finish(mut self) -> Vec<u8> {
        let length = self.0.len() as u32;
        self.0[0..4].copy_from_slice(&length.to_ne_bytes());
        self.0
    }
}

fn align(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}

/// The messages in what was read: (type, sequence, payload)
pub fn messages(mut data: &[u8]) -> impl Iterator<Item = (u16, u32, &[u8])> {
    std::iter::from_fn(move || {
        if data.len() < HEADER {
            return None;
        }
        let length = u32::from_ne_bytes(data[0..4].try_into().ok()?) as usize;
        if length < HEADER || length > data.len() {
            return None;
        }
        let kind = u16::from_ne_bytes(data[4..6].try_into().ok()?);
        let seq = u32::from_ne_bytes(data[8..12].try_into().ok()?);
        let payload = &data[HEADER..length];
        data = &data[((length + 3) & !3).min(data.len())..];
        Some((kind, seq, payload))
    })
}

/// The attributes after a fixed header: (type without its flag bits, value)
pub fn attributes(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if data.len() < 4 {
            return None;
        }
        let length = usize::from(u16::from_ne_bytes([data[0], data[1]]));
        if length < 4 || length > data.len() {
            return None;
        }
        let kind = u16::from_ne_bytes([data[2], data[3]]) & 0x3fff;
        let value = &data[4..length];
        data = &data[((length + 3) & !3).min(data.len())..];
        Some((kind, value))
    })
}

/// A netlink socket of `protocol`
pub struct Socket(OwnedFd);

impl Socket {
    pub fn open(protocol: i32) -> io::Result<Socket> {
        // SAFETY: a plain system call; the descriptor is owned at once
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just opened and is nobody else's
        Ok(Socket(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub fn set_option(&self, level: i32, name: i32, value: i32) -> io::Result<()> {
        // SAFETY: the pointer and length are of a local i32
        let done = unsafe { libc::setsockopt(self.0.as_raw_fd(), level, name, (&raw const value).cast(), 4) };
        if done < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub fn send(&self, bytes: &[u8]) -> io::Result<()> {
        // SAFETY: the pointer and length are of the slice
        let sent = unsafe { libc::send(self.0.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) };
        if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// One read, from the kernel alone: a message another process sent to this socket's number is thrown away
    pub fn recv(&self, buffer: &mut [u8], wait: bool) -> io::Result<usize> {
        loop {
            // SAFETY: sockaddr_nl is plain data, and the pointers and lengths are of locals
            let (read, sender) = unsafe {
                let mut from: libc::sockaddr_nl = std::mem::zeroed();
                let mut size = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
                let flags = if wait { 0 } else { libc::MSG_DONTWAIT };
                let read = libc::recvfrom(self.0.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), flags, (&raw mut from).cast(), &raw mut size);
                (read, from.nl_pid)
            };
            if read < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if sender == 0 {
                return Ok(read as usize);
            }
        }
    }
}

impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_comes_back_as_it_was_built() {
        let bytes = Message::new(0x302, REQUEST, 7, &[1, 2, 3, 4]).attr(1, &[9, 9, 9]).attr(2, &[5]).finish();
        let (kind, seq, payload) = messages(&bytes).next().unwrap();
        assert_eq!((kind, seq), (0x302, 7));
        let found: Vec<_> = attributes(&payload[4..]).collect();
        assert_eq!(found, vec![(1, &[9u8, 9, 9][..]), (2, &[5u8][..])]);
    }

    #[test]
    fn lengths_that_lie_end_the_walk() {
        for length in [0u32, 3, 15, 999, u32::MAX] {
            let mut bytes = vec![0; 32];
            bytes[0..4].copy_from_slice(&length.to_ne_bytes());
            assert_eq!(messages(&bytes).count(), 0, "{length}");
        }
        assert_eq!(attributes(&[0, 0, 1, 0]).count(), 0);
        assert_eq!(attributes(&[200, 0, 1, 0, 0]).count(), 0);
    }
}
