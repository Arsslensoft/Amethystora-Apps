//! The kernel's packet queue (nfnetlink_queue): what it hands over, and the verdict it is given back. The queue is told
//! to let packets through when it is full (fail open), and the nftables rule that feeds it says `bypass`, so that they
//! also pass while nothing reads it.

use std::io;
use std::os::fd::{AsRawFd, RawFd};

use crate::netlink::{self, Message, Socket};
use crate::packet::{self, Flow};

/// The queue the nftables rule names (amethystora-outbound.nft; network protection has 0 to 3)
pub const QUEUE: u16 = 40;

const SUBSYSTEM: u16 = 3;
const PACKET: u16 = SUBSYSTEM << 8;
const VERDICT: u16 = (SUBSYSTEM << 8) | 1;
const CONFIG: u16 = (SUBSYSTEM << 8) | 2;

const CFG_CMD: u16 = 1;
const CFG_PARAMS: u16 = 2;
const CFG_QUEUE_MAXLEN: u16 = 3;
const CFG_MASK: u16 = 4;
const CFG_FLAGS: u16 = 5;
const CMD_BIND: u8 = 1;
const COPY_PACKET: u8 = 2;
const F_FAIL_OPEN: u32 = 1;
const F_UID_GID: u32 = 8;

const A_PACKET_HDR: u16 = 1;
const A_VERDICT_HDR: u16 = 2;
const A_MARK: u16 = 3;
const A_PAYLOAD: u16 = 10;
const A_UID: u16 = 16;

const DROP: u32 = 0;
const ACCEPT: u32 = 1;

/// Bytes of each packet copied here: enough for an IPv6 header, its extensions and the ports
const COPY: u32 = 256;
/// Packets read and looked up together at most, so that a flood cannot keep the loop from the clients and the clock
pub const BATCH: usize = 512;
/// Packets the kernel holds at most before it lets further ones pass (fail open)
const HELD: u32 = 1024;

/// One packet waiting for its verdict
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub id: u32,
    /// The account whose socket sent it, as the kernel says
    pub uid: Option<u32>,
    pub mark: u32,
    /// None for a packet that is neither TCP nor UDP, or cut short: it passes
    pub flow: Option<Flow>,
}

/// The packet in one message of the queue
pub fn read_packet(payload: &[u8]) -> Option<Packet> {
    let mut packet = Packet { id: 0, uid: None, mark: 0, flow: None };
    let mut seen = false;
    // nfgenmsg, then the attributes
    for (kind, value) in netlink::attributes(payload.get(4..)?) {
        let word = || value.get(0..4).and_then(|b| b.try_into().ok()).map(u32::from_be_bytes);
        match kind {
            A_PACKET_HDR => {
                packet.id = word()?;
                seen = true;
            }
            A_MARK => packet.mark = word()?,
            A_UID => packet.uid = word(),
            A_PAYLOAD => packet.flow = packet::parse(value),
            _ => {}
        }
    }
    seen.then_some(packet)
}

fn nfgen(queue: u16) -> [u8; 4] {
    let queue = queue.to_be_bytes();
    [libc::AF_UNSPEC as u8, 0, queue[0], queue[1]]
}

fn config() -> Message {
    Message::new(CONFIG, netlink::REQUEST | netlink::ACK, 1, &nfgen(QUEUE))
}

/// The verdict for one packet; `mark` replaces the packet's own
pub fn verdict_message(id: u32, accept: bool, mark: Option<u32>) -> Vec<u8> {
    let mut header = [0u8; 8];
    header[0..4].copy_from_slice(&(if accept { ACCEPT } else { DROP }).to_be_bytes());
    header[4..8].copy_from_slice(&id.to_be_bytes());
    let mut message = Message::new(VERDICT, netlink::REQUEST, 0, &nfgen(QUEUE)).attr(A_VERDICT_HDR, &header);
    if let Some(mark) = mark {
        message = message.attr(A_MARK, &mark.to_be_bytes());
    }
    message.finish()
}

pub struct Queue {
    socket: Socket,
}

impl Queue {
    pub fn bind() -> io::Result<Queue> {
        let queue = Queue { socket: Socket::open(libc::NETLINK_NETFILTER)? };
        queue.ask(config().attr(CFG_CMD, &[CMD_BIND, 0, 0, 0]))?;
        let mut params = [0u8; 5];
        params[0..4].copy_from_slice(&COPY.to_be_bytes());
        params[4] = COPY_PACKET;
        queue.ask(config().attr(CFG_PARAMS, &params))?;
        queue.ask(config().attr(CFG_QUEUE_MAXLEN, &HELD.to_be_bytes()))?;
        let flags = (F_FAIL_OPEN | F_UID_GID).to_be_bytes();
        queue.ask(config().attr(CFG_FLAGS, &flags).attr(CFG_MASK, &flags))?;
        // A read that could not keep up loses those packets' messages, not the socket (SOL_NETLINK, NETLINK_NO_ENOBUFS)
        queue.socket.set_option(270, 5, 1)?;
        queue.socket.set_option(libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, 4 << 20)?;
        Ok(queue)
    }

    /// Sends a configuration message and reads its acknowledgement
    fn ask(&self, message: Message) -> io::Result<()> {
        self.socket.send(&message.finish())?;
        let mut buffer = [0u8; 4096];
        loop {
            let read = self.socket.recv(&mut buffer, true)?;
            for (kind, _, payload) in netlink::messages(&buffer[..read]) {
                // One that was queued while the queue was still being set up: it passes
                if kind == PACKET && let Some(packet) = read_packet(payload) {
                    self.verdict(packet.id, true, None);
                }
                if kind == netlink::ERROR {
                    let code = payload.get(0..4).and_then(|b| b.try_into().ok()).map(i32::from_ne_bytes).unwrap_or(-libc::EPROTO);
                    return if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(-code)) };
                }
            }
        }
    }

    /// The packets waiting to be read, without waiting for more
    pub fn read(&self) -> io::Result<Vec<Packet>> {
        let mut buffer = vec![0u8; 64 << 10];
        let mut packets = Vec::new();
        while packets.len() < BATCH {
            let read = match self.socket.recv(&mut buffer, false) {
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            };
            for (kind, _, payload) in netlink::messages(&buffer[..read]) {
                if kind == PACKET && let Some(packet) = read_packet(payload) {
                    packets.push(packet);
                }
            }
        }
        Ok(packets)
    }

    pub fn verdict(&self, id: u32, accept: bool, mark: Option<u32>) {
        if let Err(error) = self.socket.send(&verdict_message(id, accept, mark)) {
            eprintln!("A verdict could not be given: {error}");
        }
    }
}

impl AsRawFd for Queue {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(uid: u32, ip: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 7];
        header[0..4].copy_from_slice(&42u32.to_be_bytes());
        let bytes = Message::new(PACKET, 0, 0, &nfgen(QUEUE)).attr(A_PACKET_HDR, &header).attr(A_UID, &uid.to_be_bytes()).attr(A_MARK, &5u32.to_be_bytes()).attr(A_PAYLOAD, ip).finish();
        netlink::messages(&bytes).next().unwrap().2.to_vec()
    }

    #[test]
    fn reads_a_packet_and_survives_what_is_not_one() {
        let ip = [0x45, 0, 0, 24, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 1, 1, 1, 1, 0x9c, 0x40, 1, 0xbb];
        let packet = read_packet(&message(1000, &ip)).unwrap();
        assert_eq!((packet.id, packet.uid, packet.mark, packet.flow.unwrap().dport), (42, Some(1000), 5, 443));
        assert_eq!(read_packet(&message(1000, &[1, 2, 3])).unwrap().flow, None);
        assert_eq!(read_packet(&[0, 0]), None);
        assert_eq!(read_packet(&[0; 64]), None);
    }

    #[test]
    fn a_verdict_says_which_packet_and_what() {
        let bytes = verdict_message(9, true, Some(0x0400_0000));
        let (kind, _, payload) = netlink::messages(&bytes).next().unwrap();
        assert_eq!(kind, VERDICT);
        assert_eq!(&payload[2..4], QUEUE.to_be_bytes().as_slice());
        let attrs: Vec<_> = netlink::attributes(&payload[4..]).collect();
        assert_eq!(attrs[0], (A_VERDICT_HDR, &[0, 0, 0, 1, 0, 0, 0, 9][..]));
        assert_eq!(attrs[1], (A_MARK, &[4, 0, 0, 0][..]));
    }
}
