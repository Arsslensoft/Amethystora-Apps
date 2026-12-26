//! One packet socket per protocol and link, bound to it, with a filter in the kernel so that only ARP, DHCP, router and
//! neighbour messages and name-service answers ever wake the guard. A packet socket sees a frame before the firewall and
//! nftables' arp and inet hooks, so it sees answers the firewall refuses.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::parse::Mac;

pub const ARP: u16 = 0x0806;
pub const IPV4: u16 = 0x0800;
pub const IPV6: u16 = 0x86dd;
/// Every protocol: the kernel shows what this machine sends to a socket of no other kind
const ALL: u16 = 0x0003;

// Classic BPF: what each instruction does
const LD_H_ABS: u16 = 0x28;
const LD_B_ABS: u16 = 0x30;
const LD_H_IND: u16 = 0x48;
const LD_B_IND: u16 = 0x50;
const LDX_MSH: u16 = 0xb1;
const JEQ: u16 = 0x15;
const JGT: u16 = 0x25;
const JSET: u16 = 0x45;
const RET: u16 = 0x06;

/// Where a filter finds a packet's type (SKF_AD_OFF + SKF_AD_PKTTYPE), and the type of one this machine sends
const PKTTYPE: u32 = (-0x1000i32 + 4) as u32;
const OUTGOING: u8 = 4;

/// How much of a frame is taken: any of these messages fits an Ethernet frame
const SNAP: u32 = 2048;

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// Builds a filter out of blocks that jump to `accept` or `drop`, which end the program
struct Program {
    code: Vec<libc::sock_filter>,
    /// (instruction, true branch, false branch) to be filled in with the distance to a label
    fix: Vec<(usize, Target, Target)>,
    labels: Vec<(u8, usize)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Target {
    Next,
    Accept,
    Drop,
    Label(u8),
}

impl Program {
    fn new() -> Self {
        Program {
            code: Vec::new(),
            fix: Vec::new(),
            labels: Vec::new(),
        }
    }

    fn load(&mut self, code: u16, k: u32) {
        self.code.push(stmt(code, k));
    }

    fn when(&mut self, code: u16, k: u32, yes: Target, no: Target) {
        self.fix.push((self.code.len(), yes, no));
        self.code.push(jump(code, k, 0, 0));
    }

    fn label(&mut self, name: u8) {
        self.labels.push((name, self.code.len()));
    }

    fn finish(mut self) -> Vec<libc::sock_filter> {
        let drop = self.code.len();
        self.code.push(stmt(RET, 0));
        let accept = self.code.len();
        self.code.push(stmt(RET, SNAP));
        for (at, yes, no) in std::mem::take(&mut self.fix) {
            let to = |t: Target| -> u8 {
                let target = match t {
                    Target::Next => at + 1,
                    Target::Accept => accept,
                    Target::Drop => drop,
                    Target::Label(l) => self
                        .labels
                        .iter()
                        .find(|(n, _)| *n == l)
                        .map_or(drop, |(_, i)| *i),
                };
                (target - at - 1) as u8
            };
            self.code[at].jt = to(yes);
            self.code[at].jf = to(no);
        }
        self.code
    }
}

/// The source ports of the name services, whose answers alone are wanted
const NAME_PORTS: [u32; 3] = [5353, 5355, 137];

/// ARP: everything
pub fn arp_filter() -> Vec<libc::sock_filter> {
    let mut p = Program::new();
    p.when(JEQ, 0, Target::Accept, Target::Accept);
    p.finish()
}

/// IPv4 in an Ethernet frame: UDP from or to the DHCP ports, and name-service answers
pub fn ipv4_filter() -> Vec<libc::sock_filter> {
    let mut p = Program::new();
    p.load(LD_B_ABS, 23);
    p.when(JEQ, 17, Target::Next, Target::Drop);
    p.load(LD_H_ABS, 20);
    p.when(JSET, 0x1fff, Target::Drop, Target::Next);
    p.load(LDX_MSH, 14);
    // source port
    p.load(LD_H_IND, 14);
    p.when(JEQ, 67, Target::Accept, Target::Next);
    p.when(JEQ, 68, Target::Accept, Target::Next);
    for port in NAME_PORTS {
        p.when(JEQ, port, Target::Label(1), Target::Next);
    }
    // destination port
    p.load(LD_H_IND, 16);
    p.when(JEQ, 67, Target::Accept, Target::Next);
    p.when(JEQ, 68, Target::Accept, Target::Drop);
    p.label(1);
    // the answer bit of the name service's header, after UDP's 8 bytes
    p.load(LD_B_IND, 14 + 8 + 2);
    p.when(JSET, 0x80, Target::Accept, Target::Drop);
    p.finish()
}

/// What this machine asks its address servers: UDP from the DHCP client's port, going out. Everything else is left at
/// the first instruction, since every frame of the link passes here.
pub fn asked_filter() -> Vec<libc::sock_filter> {
    let mut p = Program::new();
    p.load(LD_B_ABS, PKTTYPE);
    p.when(JEQ, u32::from(OUTGOING), Target::Next, Target::Drop);
    p.load(LD_H_ABS, 12);
    p.when(JEQ, u32::from(IPV4), Target::Next, Target::Drop);
    p.load(LD_B_ABS, 23);
    p.when(JEQ, 17, Target::Next, Target::Drop);
    p.load(LD_H_ABS, 20);
    p.when(JSET, 0x1fff, Target::Drop, Target::Next);
    p.load(LDX_MSH, 14);
    p.load(LD_H_IND, 14);
    p.when(JEQ, 68, Target::Accept, Target::Drop);
    p.finish()
}

/// IPv6: router and neighbour messages, DHCPv6 and name-service answers, and whatever has an extension header in front,
/// which the parser walks as the kernel does. A message behind one is as good to the kernel as one without.
pub fn ipv6_filter() -> Vec<libc::sock_filter> {
    let mut p = Program::new();
    p.load(LD_B_ABS, 20);
    p.when(JEQ, 58, Target::Label(1), Target::Next);
    p.when(JEQ, 17, Target::Label(2), Target::Next);
    // routing, fragment and destination options
    p.when(JEQ, 43, Target::Accept, Target::Next);
    p.when(JEQ, 44, Target::Accept, Target::Next);
    p.when(JEQ, 60, Target::Accept, Target::Next);
    p.when(JEQ, 0, Target::Label(4), Target::Drop);
    p.label(1);
    p.load(LD_B_ABS, 54);
    // 133 to 137
    p.when(JGT, 132, Target::Next, Target::Drop);
    p.when(JGT, 137, Target::Drop, Target::Accept);
    p.label(2);
    p.load(LD_H_ABS, 54);
    p.when(JEQ, 546, Target::Accept, Target::Next);
    p.when(JEQ, 547, Target::Accept, Target::Next);
    for port in NAME_PORTS {
        p.when(JEQ, port, Target::Label(3), Target::Next);
    }
    p.load(LD_H_ABS, 56);
    p.when(JEQ, 546, Target::Accept, Target::Next);
    p.when(JEQ, 547, Target::Accept, Target::Drop);
    p.label(3);
    p.load(LD_B_ABS, 54 + 8 + 2);
    p.when(JSET, 0x80, Target::Accept, Target::Drop);
    // Hop-by-hop options: the multicast listener reports every host sends are this, and are dropped here
    p.label(4);
    p.load(LD_B_ABS, 55);
    p.when(JEQ, 0, Target::Next, Target::Accept);
    p.load(LD_B_ABS, 54);
    p.when(JEQ, 58, Target::Next, Target::Accept);
    p.load(LD_B_ABS, 62);
    p.when(JGT, 132, Target::Next, Target::Drop);
    p.when(JGT, 137, Target::Drop, Target::Accept);
    p.finish()
}

fn check(n: libc::c_int) -> io::Result<libc::c_int> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}

pub struct Socket {
    fd: OwnedFd,
    ifindex: u32,
    protocol: u16,
}

impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

fn address(ifindex: u32, protocol: u16, mac: Option<Mac>) -> libc::sockaddr_ll {
    // SAFETY: a zeroed sockaddr_ll is valid
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = protocol.to_be();
    addr.sll_ifindex = ifindex as i32;
    if let Some(mac) = mac {
        addr.sll_halen = 6;
        addr.sll_addr[..6].copy_from_slice(&mac);
    }
    addr
}

impl Socket {
    /// The filter goes in before the socket is bound, so no other frame is ever taken
    pub fn open(ifindex: u32, protocol: u16) -> io::Result<Socket> {
        let filter = match protocol {
            ARP => arp_filter(),
            IPV4 => ipv4_filter(),
            _ => ipv6_filter(),
        };
        Self::filtered(ifindex, protocol, filter)
    }

    /// The one that takes what this machine asks its address servers (`recv_asked`)
    pub fn open_asked(ifindex: u32) -> io::Result<Socket> {
        Self::filtered(ifindex, ALL, asked_filter())
    }

    fn filtered(ifindex: u32, protocol: u16, filter: Vec<libc::sock_filter>) -> io::Result<Socket> {
        // SAFETY: a new descriptor of protocol 0, which takes nothing until it is bound
        let fd = unsafe {
            OwnedFd::from_raw_fd(check(libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            ))?)
        };
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_ptr().cast_mut(),
        };
        // SAFETY: the program points at `filter`, which outlives the call, and the kernel copies it
        unsafe {
            check(libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&raw const program).cast(),
                size_of_val(&program) as u32,
            ))?;
        }
        let addr = address(ifindex, protocol, None);
        // SAFETY: the address and its size
        unsafe {
            check(libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast(),
                size_of_val(&addr) as u32,
            ))?
        };
        Ok(Socket {
            fd,
            ifindex,
            protocol,
        })
    }

    /// A frame that came in, or `None` when there is none. What this machine sent is left out.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        loop {
            match self.recv_any(buf) {
                Ok((_, OUTGOING)) => {}
                Ok((n, _)) => return Ok(Some(n)),
                Err(err) => {
                    return match err.raw_os_error() {
                        Some(libc::EAGAIN | libc::EINTR) => Ok(None),
                        // The link went down: the socket goes with it
                        Some(libc::ENETDOWN | libc::ENODEV) => Ok(None),
                        _ => Err(err),
                    };
                }
            }
        }
    }

    /// A frame this machine sent, or `None` when there is none
    pub fn recv_asked(&self, buf: &mut [u8]) -> Option<usize> {
        // A link that went down and up is said once, before the frames that came after it
        for _ in 0..4 {
            match self.recv_any(buf) {
                Ok((n, _)) => return Some(n),
                Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => return None,
                Err(_) => {}
            }
        }
        None
    }

    /// A frame's length and its packet type
    fn recv_any(&self, buf: &mut [u8]) -> io::Result<(usize, u8)> {
        // SAFETY: the buffer and the address are our own, with their sizes
        let (n, addr) = unsafe {
            let mut addr: libc::sockaddr_ll = std::mem::zeroed();
            let mut len = size_of_val(&addr) as libc::socklen_t;
            let n = libc::recvfrom(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
                (&raw mut addr).cast(),
                &mut len,
            );
            (n, addr)
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((n as usize, addr.sll_pkttype))
    }

    /// Sends a frame built in full
    pub fn send(&self, dst: Mac, frame: &[u8]) -> io::Result<()> {
        let addr = address(self.ifindex, self.protocol, Some(dst));
        // SAFETY: the frame and the address with their sizes
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
                0,
                (&raw const addr).cast(),
                size_of_val(&addr) as u32,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::tests::{
        OTHER, advert_frame, arp_frame, dhcp_frame, ether, llmnr_frame, udp4,
    };

    /// Enough of the classic BPF machine to run the filters on a frame
    fn run(code: &[libc::sock_filter], f: &[u8]) -> u32 {
        run_as(code, f, 0)
    }

    fn run_as(code: &[libc::sock_filter], f: &[u8], pkttype: u8) -> u32 {
        let (mut a, mut x, mut at) = (0u32, 0u32, 0usize);
        let byte = |i: usize| f.get(i).map(|&b| u32::from(b));
        let half = |i: usize| Some(byte(i)? << 8 | byte(i + 1)?);
        loop {
            let ins = code[at];
            at += 1;
            let k = ins.k as usize;
            let loaded = match ins.code {
                LD_H_ABS => half(k),
                LD_B_ABS if ins.k == PKTTYPE => Some(u32::from(pkttype)),
                LD_B_ABS => byte(k),
                LD_H_IND => half(x as usize + k),
                LD_B_IND => byte(x as usize + k),
                LDX_MSH => {
                    x = (byte(k).unwrap_or(0) & 0xf) * 4;
                    continue;
                }
                JEQ | JGT | JSET => {
                    let hit = match ins.code {
                        JEQ => a == ins.k,
                        JGT => a > ins.k,
                        _ => a & ins.k != 0,
                    };
                    at += usize::from(if hit { ins.jt } else { ins.jf });
                    continue;
                }
                RET => return ins.k,
                _ => panic!("unknown instruction"),
            };
            // A load past the end drops the frame, as the kernel does
            let Some(v) = loaded else { return 0 };
            a = v;
        }
    }

    #[test]
    fn extension_headers_do_not_hide_a_message() {
        use crate::parse::tests::extended;
        let v6 = ipv6_filter();
        let advert = advert_frame("fe80::1".parse().unwrap(), OTHER, None, None);
        let options = vec![0, 1, 4, 0, 0, 0, 0];
        for kind in [0, 43, 60] {
            let f = extended(&advert, &[(kind, options.clone())]);
            assert!(run(&v6, &f) > 0, "behind header {kind}");
        }
        let two = extended(&advert, &[(0, options.clone()), (60, options.clone())]);
        assert!(run(&v6, &two) > 0);
        // A longer hop-by-hop header is the parser's to walk
        let long = extended(&advert, &[(0, [vec![1], vec![0; 14]].concat())]);
        assert!(run(&v6, &long) > 0);
        // What every host sends all day, a multicast listener report, stays out
        let mut report = extended(&advert, &[(0, options)]);
        report[62] = 143;
        assert_eq!(run(&v6, &report), 0);
    }

    #[test]
    fn what_the_filters_let_through() {
        let v4 = ipv4_filter();
        assert!(run(&v4, &dhcp_frame(2, [10, 0, 0, 1], [10, 0, 0, 1], [1; 4])) > 0);
        assert!(run(&v4, &llmnr_frame(OTHER, [10, 0, 0, 9], "abc")) > 0);
        // A query is no answer, and other UDP and TCP stay out
        let query = ether(
            OTHER,
            OTHER,
            0x0800,
            &udp4([10; 4], [224, 0, 0, 252], 40000, 5355, &[0; 20]),
        );
        assert_eq!(run(&v4, &query), 0);
        let mdns_query = ether(
            OTHER,
            OTHER,
            0x0800,
            &udp4([10; 4], [224, 0, 0, 251], 5353, 5353, &[0; 20]),
        );
        assert_eq!(run(&v4, &mdns_query), 0);
        let other = ether(
            OTHER,
            OTHER,
            0x0800,
            &udp4([10; 4], [10; 4], 1234, 4321, &[0x80; 20]),
        );
        assert_eq!(run(&v4, &other), 0);
        let request = ether(
            OTHER,
            OTHER,
            0x0800,
            &udp4([0; 4], [255; 4], 68, 67, &[1; 20]),
        );
        assert!(run(&v4, &request) > 0);
        // What this machine asks is told from what anybody else sends by the kernel alone
        let asked = asked_filter();
        assert!(run_as(&asked, &request, OUTGOING) > 0);
        assert_eq!(run(&asked, &request), 0);
        assert_eq!(run_as(&asked, &query, OUTGOING), 0);
        assert_eq!(
            run_as(
                &asked,
                &dhcp_frame(2, [10, 0, 0, 1], [10, 0, 0, 1], [1; 4]),
                OUTGOING
            ),
            0
        );
        let mut tcp = llmnr_frame(OTHER, [10, 0, 0, 9], "abc");
        tcp[23] = 6;
        assert_eq!(run(&v4, &tcp), 0);
        let mut fragment = llmnr_frame(OTHER, [10, 0, 0, 9], "abc");
        fragment[21] = 1;
        assert_eq!(run(&v4, &fragment), 0);
        assert_eq!(run(&v4, &[0; 10]), 0);

        let v6 = ipv6_filter();
        assert!(
            run(
                &v6,
                &advert_frame("fe80::1".parse().unwrap(), OTHER, None, None)
            ) > 0
        );
        let mut echo = advert_frame("fe80::1".parse().unwrap(), OTHER, None, None);
        echo[54] = 128;
        assert_eq!(run(&v6, &echo), 0);
        echo[54] = 138;
        assert_eq!(run(&v6, &echo), 0);

        assert!(run(&arp_filter(), &arp_frame(true, OTHER, [10; 4], [10; 4])) > 0);
    }

    /// With CAP_NET_RAW (in a namespace of its own), a real socket takes what the filter says
    #[test]
    fn on_a_real_socket() {
        // SAFETY: a name of a real interface
        let lo = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
        match Socket::open(lo, IPV4) {
            Ok(_) => {
                assert!(Socket::open(lo, IPV6).is_ok());
                assert!(Socket::open(lo, ARP).is_ok());
                let asked = Socket::open_asked(lo).unwrap();
                let plain = Socket::open(lo, IPV4).unwrap();
                let request = crate::parse::tests::dhcp_request(77);
                let udp = std::net::UdpSocket::bind("127.0.0.1:68").unwrap();
                udp.send_to(&request[42..], "127.0.0.1:67").unwrap();
                let mut buf = [0; 2048];
                // Only the socket of every protocol is shown what goes out
                let n = asked.recv_asked(&mut buf).expect("the question");
                assert_eq!(crate::parse::dhcp_asked(&buf[..n]), Some(77));
                assert_eq!(asked.recv_asked(&mut buf), None);
                assert!(matches!(plain.recv_any(&mut buf), Ok((_, kind)) if kind != OUTGOING));
                assert!(plain.recv_any(&mut buf).is_err());
            }
            Err(e) => eprintln!("skipped: no packet socket here ({e})"),
        }
    }
}
