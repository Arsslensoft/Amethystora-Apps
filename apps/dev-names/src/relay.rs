//! Bytes both ways between two sockets until both sides are done, with no thread per direction: one `poll` on the two. A side is a
//! plain socket or a TLS stream over one; both are non-blocking. Neither buffer grows: what one side does not take stops the
//! other from being read.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use openssl::ssl::{ErrorCode, SslStream};

const BUFFER: usize = 16 * 1024;
/// Once one side has ended and what it sent is delivered, how long the other may stay quiet
const LINGER: Duration = Duration::from_secs(30);
const CONNECT: Duration = Duration::from_secs(3);

/// The program on this computer's own loopback, IPv4 first and then IPv6, where some development servers listen
pub fn upstream(port: u16) -> io::Result<TcpStream> {
    TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), CONNECT).or_else(
        |_| TcpStream::connect_timeout(&SocketAddr::from((Ipv6Addr::LOCALHOST, port)), CONNECT),
    )
}

#[derive(Debug)]
pub enum Step {
    Done(usize),
    /// Nothing now: wait for the socket to be readable or writable
    Wait(i16),
    /// This side sends nothing more
    End,
}

pub trait Side {
    fn fd(&self) -> RawFd;
    fn recv(&mut self, into: &mut [u8]) -> io::Result<Step>;
    fn send(&mut self, from: &[u8]) -> io::Result<Step>;
    /// No more will be sent this way
    fn finish(&mut self);
}

fn plain_recv(stream: &mut impl Read, into: &mut [u8]) -> io::Result<Step> {
    match stream.read(into) {
        Ok(0) => Ok(Step::End),
        Ok(got) => Ok(Step::Done(got)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(Step::Wait(libc::POLLIN))
        }
        Err(error) => Err(error),
    }
}

fn plain_send(stream: &mut impl Write, from: &[u8]) -> io::Result<Step> {
    match stream.write(from) {
        Ok(0) => Err(io::ErrorKind::WriteZero.into()),
        Ok(sent) => Ok(Step::Done(sent)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(Step::Wait(libc::POLLOUT))
        }
        Err(error) => Err(error),
    }
}

impl Side for TcpStream {
    fn fd(&self) -> RawFd {
        self.as_raw_fd()
    }
    fn recv(&mut self, into: &mut [u8]) -> io::Result<Step> {
        plain_recv(self, into)
    }
    fn send(&mut self, from: &[u8]) -> io::Result<Step> {
        plain_send(self, from)
    }
    fn finish(&mut self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

impl Side for SslStream<UnixStream> {
    fn fd(&self) -> RawFd {
        self.get_ref().as_raw_fd()
    }
    fn recv(&mut self, into: &mut [u8]) -> io::Result<Step> {
        match self.ssl_read(into) {
            Ok(got) => Ok(if got == 0 { Step::End } else { Step::Done(got) }),
            Err(error) => match error.code() {
                ErrorCode::WANT_READ => Ok(Step::Wait(libc::POLLIN)),
                ErrorCode::WANT_WRITE => Ok(Step::Wait(libc::POLLOUT)),
                // A close_notify, or a peer that just went: either way it sends no more
                ErrorCode::ZERO_RETURN => Ok(Step::End),
                ErrorCode::SYSCALL if error.io_error().is_none() => Ok(Step::End),
                _ => Err(io::Error::other(error)),
            },
        }
    }
    fn send(&mut self, from: &[u8]) -> io::Result<Step> {
        match self.ssl_write(from) {
            Ok(sent) => Ok(Step::Done(sent)),
            Err(error) => match error.code() {
                ErrorCode::WANT_READ => Ok(Step::Wait(libc::POLLIN)),
                ErrorCode::WANT_WRITE => Ok(Step::Wait(libc::POLLOUT)),
                _ => Err(io::Error::other(error)),
            },
        }
    }
    fn finish(&mut self) {
        let _ = self.shutdown();
    }
}

struct Way {
    buffer: Box<[u8; BUFFER]>,
    start: usize,
    end: usize,
    ended: bool,
    closed: bool,
}

impl Way {
    fn new(seed: &[u8]) -> Way {
        let mut way = Way {
            buffer: Box::new([0; BUFFER]),
            start: 0,
            end: 0,
            ended: false,
            closed: false,
        };
        let take = seed.len().min(BUFFER);
        way.buffer[..take].copy_from_slice(&seed[..take]);
        way.end = take;
        way
    }

    /// Moves what it can from `from` to `to`; says whether anything moved and adds what each waits for
    fn turn(
        &mut self,
        from: &mut dyn Side,
        to: &mut dyn Side,
        from_wants: &mut i16,
        to_wants: &mut i16,
    ) -> io::Result<bool> {
        let mut moved = false;
        if self.start == self.end && !self.ended {
            match from.recv(&mut self.buffer[..])? {
                Step::Done(got) => {
                    (self.start, self.end) = (0, got);
                    moved = true;
                }
                Step::Wait(events) => *from_wants |= events,
                Step::End => {
                    self.ended = true;
                    moved = true;
                }
            }
        }
        if self.start < self.end {
            match to.send(&self.buffer[self.start..self.end])? {
                Step::Done(sent) => {
                    self.start += sent;
                    moved = true;
                }
                Step::Wait(events) => *to_wants |= events,
                Step::End => return Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
        if self.ended && self.start == self.end && !self.closed {
            to.finish();
            self.closed = true;
            moved = true;
        }
        Ok(moved)
    }
}

impl Side for UnixStream {
    fn fd(&self) -> RawFd {
        self.as_raw_fd()
    }
    fn recv(&mut self, into: &mut [u8]) -> io::Result<Step> {
        plain_recv(self, into)
    }
    fn send(&mut self, from: &[u8]) -> io::Result<Step> {
        plain_send(self, from)
    }
    fn finish(&mut self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

/// `first` is sent to `b` before anything read from `a`: a request head that was already taken off the wire
pub fn relay(a: &mut dyn Side, b: &mut dyn Side, first: &[u8], idle: Duration) -> io::Result<()> {
    relay_lingering(a, b, first, idle, LINGER)
}

/// `relay`, where one side having ended the other may stay quiet for `linger`: a terminal attached to a long job ends what it
/// sends at once and then hears nothing for a long while
pub fn relay_lingering(
    a: &mut dyn Side,
    b: &mut dyn Side,
    first: &[u8],
    idle: Duration,
    linger: Duration,
) -> io::Result<()> {
    let mut up = Way::new(first);
    let mut down = Way::new(&[]);
    // A seed larger than the buffer goes out in pieces before anything is read
    let mut rest = &first[up.end.min(first.len())..];
    loop {
        let (mut a_wants, mut b_wants) = (0i16, 0i16);
        if up.start == up.end && !rest.is_empty() {
            let take = rest.len().min(BUFFER);
            up.buffer[..take].copy_from_slice(&rest[..take]);
            (up.start, up.end) = (0, take);
            rest = &rest[take..];
        }
        let moved_up = up.turn(a, b, &mut a_wants, &mut b_wants)?;
        let moved_down = down.turn(b, a, &mut b_wants, &mut a_wants)?;
        if up.closed && down.closed {
            return Ok(());
        }
        if moved_up || moved_down {
            continue;
        }
        let limit = if up.closed || down.closed {
            linger.min(idle)
        } else {
            idle
        };
        if !wait(&[(a.fd(), a_wants), (b.fd(), b_wants)], Some(limit))? {
            return Ok(());
        }
    }
}

/// Waits for any of the file descriptors; false when the time ran out. A descriptor with nothing wanted is not watched.
pub fn wait(wanted: &[(RawFd, i16)], limit: Option<Duration>) -> io::Result<bool> {
    let mut polled: Vec<libc::pollfd> = wanted
        .iter()
        .map(|&(fd, events)| libc::pollfd {
            fd: if events == 0 { -1 } else { fd },
            events,
            revents: 0,
        })
        .collect();
    let millis = limit.map_or(-1, |limit| {
        i32::try_from(limit.as_millis()).unwrap_or(i32::MAX)
    });
    loop {
        // SAFETY: the array is as long as the count says, and lives through the call
        let ready =
            unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as libc::nfds_t, millis) };
        if ready >= 0 {
            return Ok(ready > 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let one = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (other, _) = listener.accept().unwrap();
        (one, other)
    }

    #[test]
    fn carries_both_ways_and_a_head_larger_than_the_buffer_first() {
        let (mut client, mut near) = pair();
        let (mut far, mut server) = pair();
        near.set_nonblocking(true).unwrap();
        far.set_nonblocking(true).unwrap();
        let seed = vec![b'h'; BUFFER * 2 + 7];
        let relayed =
            thread::spawn(move || relay(&mut near, &mut far, &seed, Duration::from_secs(5)));
        let answered = thread::spawn(move || {
            let mut got = Vec::new();
            server.read_to_end(&mut got).unwrap();
            server.write_all(&got).unwrap();
        });
        client.write_all(&vec![b'x'; 200_000]).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut back = Vec::new();
        client.read_to_end(&mut back).unwrap();
        answered.join().unwrap();
        relayed.join().unwrap().unwrap();
        assert_eq!(back.len(), BUFFER * 2 + 7 + 200_000);
        assert!(back[..BUFFER * 2 + 7].iter().all(|&b| b == b'h'));
    }

    #[test]
    fn an_idle_pair_is_given_up() {
        let (_client, mut near) = pair();
        let (mut far, _server) = pair();
        near.set_nonblocking(true).unwrap();
        far.set_nonblocking(true).unwrap();
        let started = std::time::Instant::now();
        relay(&mut near, &mut far, &[], Duration::from_millis(100)).unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
