//! Just enough of D-Bus to ask NetworkManager, resolved and logind what the guard needs: the SASL EXTERNAL login,
//! method calls, and signals that only ever mark the state as stale. Every message is bounded in size, nesting and number
//! of values. Any account may send a signal straight to this connection, so what a message is for is settled from its
//! header, and one that cannot or should not be read is passed over by its length, its body never looked at: nothing
//! another account sends ends the guard.

use std::collections::{HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// The largest message taken: NetworkManager's replies are kilobytes
const MAX_MESSAGE: usize = 1 << 20;
const MAX_DEPTH: u32 = 24;
/// The longest header taken, and the most values in it: nine fields of one value each
const MAX_HEADER: usize = 1 << 16;
const HEADER_VALUES: usize = 32;
/// The most values one body may hold: each costs memory far beyond its bytes on the wire
const BODY_VALUES: usize = 1 << 16;
/// The signals the guard matches, and what each carries: any other is not read
const SIGNALS: [(&str, &str); 4] = [
    ("PropertiesChanged", "sa{sv}as"),
    ("ConnectionRemoved", "o"),
    ("NameOwnerChanged", "sss"),
    ("SessionNew", "so"),
];
/// Signals waiting while a call is answered; past that the oldest go, since all they say is "look again"
const MAX_QUEUE: usize = 256;
/// Reads of 16 KiB in one turn
const READS: usize = 64;

pub const BUS: &str = "org.freedesktop.DBus";

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Bool(bool),
    Int(i64),
    Uint(u64),
    Str(String),
    /// `ay`
    Bytes(Vec<u8>),
    Array(Vec<Value>),
    /// `a{..}`
    Dict(Vec<(Value, Value)>),
    Struct(Vec<Value>),
    Variant(Box<Value>),
}

impl Value {
    /// The value inside any variants
    pub fn plain(&self) -> &Value {
        match self {
            Value::Variant(v) => v.plain(),
            v => v,
        }
    }

    pub fn str(&self) -> Option<&str> {
        match self.plain() {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn uint(&self) -> Option<u64> {
        match self.plain() {
            Value::Uint(n) => Some(*n),
            Value::Int(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    }

    pub fn bool(&self) -> Option<bool> {
        match self.plain() {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn bytes(&self) -> Option<&[u8]> {
        match self.plain() {
            Value::Bytes(b) => Some(b),
            Value::Array(a) if a.is_empty() => Some(&[]),
            _ => None,
        }
    }

    pub fn array(&self) -> &[Value] {
        match self.plain() {
            Value::Array(a) => a,
            _ => &[],
        }
    }

    /// The entry `key` of a dictionary of strings
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self.plain() {
            Value::Dict(d) => d
                .iter()
                .find(|(k, _)| k.str() == Some(key))
                .map(|(_, v)| v.plain()),
            _ => None,
        }
    }
}

/// What a method call is given
#[derive(Clone, Debug)]
pub enum Arg<'a> {
    Str(&'a str),
    Int32(i32),
    Uint64(u64),
}

fn pad(buf: &mut Vec<u8>, align: usize) {
    while !buf.len().is_multiple_of(align) {
        buf.push(0);
    }
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    pad(buf, 4);
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

fn put_sig(buf: &mut Vec<u8>, s: &str) {
    buf.push(s.len() as u8);
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

/// A method call's bytes
pub fn marshal_call(
    serial: u32,
    dest: &str,
    path: &str,
    interface: &str,
    member: &str,
    args: &[Arg],
) -> Vec<u8> {
    let mut body = Vec::new();
    let mut signature = String::new();
    for arg in args {
        match arg {
            Arg::Str(s) => {
                signature.push('s');
                put_str(&mut body, s);
            }
            Arg::Int32(n) => {
                signature.push('i');
                pad(&mut body, 4);
                body.extend_from_slice(&n.to_le_bytes());
            }
            Arg::Uint64(n) => {
                signature.push('t');
                pad(&mut body, 8);
                body.extend_from_slice(&n.to_le_bytes());
            }
        }
    }
    let mut msg = vec![b'l', 1, 0, 1];
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    let mut fields = Vec::new();
    // The fields' array starts at offset 16, which is 8-aligned, so padding within it matches the message
    let mut field = |code: u8, sig: &str, value: &str| {
        pad(&mut fields, 8);
        fields.push(code);
        put_sig(&mut fields, sig);
        if sig == "g" {
            put_sig(&mut fields, value);
        } else {
            put_str(&mut fields, value);
        }
    };
    field(1, "o", path);
    field(6, "s", dest);
    field(2, "s", interface);
    field(3, "s", member);
    if !signature.is_empty() {
        field(8, "g", &signature);
    }
    msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    msg.extend_from_slice(&fields);
    pad(&mut msg, 8);
    msg.extend_from_slice(&body);
    msg
}

struct Cursor<'a> {
    buf: &'a [u8],
    at: usize,
    /// How many more values may be read
    left: usize,
}

impl<'a> Cursor<'a> {
    fn align(&mut self, n: usize) -> Option<()> {
        let at = self.at.checked_next_multiple_of(n)?;
        (at <= self.buf.len()).then(|| self.at = at)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let out = self.buf.get(self.at..end)?;
        self.at = end;
        Some(out)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u32(&mut self) -> Option<u32> {
        self.align(4)?;
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.align(N)?;
        self.take(N)?.try_into().ok()
    }

    fn string(&mut self) -> Option<String> {
        let len = self.u32()? as usize;
        let s = self.take(len)?;
        self.take(1)?;
        Some(String::from_utf8_lossy(s).into_owned())
    }

    fn signature(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()? as usize;
        let s = self.take(len)?;
        self.take(1)?;
        Some(s)
    }
}

fn alignment(t: u8) -> usize {
    match t {
        b'y' | b'g' | b'v' => 1,
        b'n' | b'q' => 2,
        b'x' | b't' | b'd' | b'(' | b'{' => 8,
        _ => 4,
    }
}

/// The length of the complete type that starts `sig`
fn type_len(sig: &[u8], depth: u32) -> Option<usize> {
    if depth > MAX_DEPTH {
        return None;
    }
    match *sig.first()? {
        b'a' => Some(1 + type_len(sig.get(1..)?, depth + 1)?),
        b'(' | b'{' => {
            let close = if sig[0] == b'(' { b')' } else { b'}' };
            let mut at = 1;
            while *sig.get(at)? != close {
                at += type_len(&sig[at..], depth + 1)?;
            }
            Some(at + 1)
        }
        _ => Some(1),
    }
}

fn read_value(c: &mut Cursor, sig: &[u8], depth: u32) -> Option<Value> {
    if depth > MAX_DEPTH {
        return None;
    }
    c.left = c.left.checked_sub(1)?;
    let t = *sig.first()?;
    Some(match t {
        b'y' => Value::Uint(c.u8()?.into()),
        b'b' => Value::Bool(c.u32()? != 0),
        b'n' => Value::Int(i16::from_le_bytes(c.fixed()?).into()),
        b'q' => Value::Uint(u16::from_le_bytes(c.fixed()?).into()),
        b'i' => Value::Int(i32::from_le_bytes(c.fixed()?).into()),
        b'u' | b'h' => Value::Uint(c.u32()?.into()),
        b'x' => Value::Int(i64::from_le_bytes(c.fixed()?)),
        b't' => Value::Uint(u64::from_le_bytes(c.fixed()?)),
        b'd' => Value::Uint(u64::from_le_bytes(c.fixed()?)),
        b's' | b'o' => Value::Str(c.string()?),
        b'g' => Value::Str(String::from_utf8_lossy(c.signature()?).into_owned()),
        b'v' => {
            let inner = c.signature()?;
            if type_len(inner, depth + 1)? != inner.len() {
                return None;
            }
            Value::Variant(Box::new(read_value(c, inner, depth + 1)?))
        }
        b'(' => {
            c.align(8)?;
            let mut at = 1;
            let mut members = Vec::new();
            while *sig.get(at)? != b')' {
                let len = type_len(&sig[at..], depth + 1)?;
                members.push(read_value(c, &sig[at..at + len], depth + 1)?);
                at += len;
            }
            Value::Struct(members)
        }
        b'a' => {
            let elem = sig.get(1..)?;
            let elem = &elem[..type_len(elem, depth + 1)?];
            let len = c.u32()? as usize;
            if len > MAX_MESSAGE {
                return None;
            }
            c.align(alignment(elem[0]))?;
            if elem == b"y" {
                return Some(Value::Bytes(c.take(len)?.to_vec()));
            }
            let end = c.at.checked_add(len)?;
            if end > c.buf.len() {
                return None;
            }
            if elem[0] == b'{' {
                let key_len = type_len(&elem[1..], depth + 1)?;
                let key = &elem[1..1 + key_len];
                let value = &elem[1 + key_len..elem.len() - 1];
                let mut entries = Vec::new();
                while c.at < end {
                    c.align(8)?;
                    let k = read_value(c, key, depth + 1)?;
                    let v = read_value(c, value, depth + 1)?;
                    entries.push((k, v));
                }
                Value::Dict(entries)
            } else {
                let mut items = Vec::new();
                while c.at < end {
                    let before = c.at;
                    items.push(read_value(c, elem, depth + 1)?);
                    // An element of no size would loop for ever
                    if c.at == before {
                        return None;
                    }
                }
                Value::Array(items)
            }
        }
        _ => return None,
    })
}

#[derive(Debug, Default, PartialEq)]
pub struct Message {
    /// 1 call, 2 return, 3 error, 4 signal
    pub kind: u8,
    pub reply_serial: u32,
    pub path: String,
    pub interface: String,
    pub member: String,
    pub error: String,
    pub sender: String,
    pub destination: String,
    pub body: Vec<Value>,
}

/// What is at the start of the buffer
#[derive(Debug, PartialEq)]
pub enum Parsed {
    /// Not all there yet
    More,
    /// A message and its length
    Message(Message, usize),
    /// This many bytes that are not read: too long, big-endian or out of shape
    Skip(usize),
}

/// The length of the message at the start of the buffer and of its header's fields, once enough is there to tell. A
/// message that is not read, whatever it is for, has no length of fields.
///
/// `Err` only when the bytes are not a message's, so that the framing is lost: the bus, which checks every message it
/// passes on, never sends that
fn lengths(buf: &[u8]) -> Result<Option<(usize, Option<usize>)>, &'static str> {
    if buf.len() < 16 {
        return Ok(None);
    }
    let big = match buf[0] {
        b'l' => false,
        b'B' => true,
        _ => return Err("not a message"),
    };
    let length = |at: usize| {
        let b = [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]];
        if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let (body, fields) = (u64::from(length(4)), u64::from(length(12)));
    let total = (16 + fields).next_multiple_of(8) + body;
    let total = usize::try_from(total).map_err(|_| "message too long")?;
    // Every program of the system writes little-endian, and nothing it says is this long
    let read = !big && total <= MAX_MESSAGE && fields <= MAX_HEADER as u64;
    Ok(Some((total, read.then_some(fields as usize))))
}

/// The message at the start of the buffer. Its body is read only when `wanted` says so of its header and its body's
/// signature.
pub fn parse_message(
    buf: &[u8],
    wanted: impl FnOnce(&Message, &str) -> bool,
) -> Result<Parsed, &'static str> {
    let Some((total, fields)) = lengths(buf)? else {
        return Ok(Parsed::More);
    };
    let Some(fields) = fields else {
        return Ok(Parsed::Skip(total));
    };
    if buf.len() < total {
        return Ok(Parsed::More);
    }
    Ok(match read_message(&buf[..total], fields, wanted) {
        Some(msg) => Parsed::Message(msg, total),
        None => Parsed::Skip(total),
    })
}

fn read_message(
    buf: &[u8],
    fields_len: usize,
    wanted: impl FnOnce(&Message, &str) -> bool,
) -> Option<Message> {
    let header = (16 + fields_len).next_multiple_of(8);
    let mut msg = Message {
        kind: buf[1],
        ..Message::default()
    };
    let mut c = Cursor {
        buf: &buf[..16 + fields_len],
        at: 16,
        left: HEADER_VALUES,
    };
    let mut signature = String::new();
    while c.at < c.buf.len() {
        c.align(8)?;
        let code = c.u8()?;
        let sig = c.signature()?;
        let value = read_value(&mut c, sig, 1)?;
        match (code, value) {
            (1, Value::Str(s)) => msg.path = s,
            (2, Value::Str(s)) => msg.interface = s,
            (3, Value::Str(s)) => msg.member = s,
            (4, Value::Str(s)) => msg.error = s,
            (5, Value::Uint(n)) => msg.reply_serial = n as u32,
            (6, Value::Str(s)) => msg.destination = s,
            (7, Value::Str(s)) => msg.sender = s,
            (8, Value::Str(s)) => signature = s,
            _ => {}
        }
    }
    if !wanted(&msg, &signature) {
        return None;
    }
    let signature = signature.as_bytes();
    let mut c = Cursor {
        buf: &buf[header..],
        at: 0,
        left: BODY_VALUES,
    };
    let mut at = 0;
    while at < signature.len() {
        let len = type_len(&signature[at..], 0)?;
        msg.body
            .push(read_value(&mut c, signature.get(at..at + len)?, 0)?);
        at += len;
    }
    Some(msg)
}

/// Whether a message is one the guard waits for: the answer to a call of its own, or a signal it matched. Signals are
/// broadcast to whoever matched them, by the sender each match names, so one sent straight to this connection by
/// anything but the bus, like any call, is another program trying its luck.
fn expected(msg: &Message, signature: &str, waiting: &HashSet<u32>) -> bool {
    match msg.kind {
        2 | 3 => waiting.contains(&msg.reply_serial),
        4 => {
            (msg.destination.is_empty() || msg.sender == BUS)
                && (msg.member != "NameOwnerChanged" || msg.sender == BUS)
                && SIGNALS.contains(&(msg.member.as_str(), signature))
        }
        _ => false,
    }
}

pub struct Connection {
    stream: UnixStream,
    buf: Vec<u8>,
    serial: u32,
    /// The calls whose answer is still to come: no other answer is read
    waiting: HashSet<u32>,
    /// Signals and late replies read while a call waited for its own
    queue: VecDeque<Message>,
    /// What is still to come of a message that is passed over
    skip: usize,
}

impl AsRawFd for Connection {
    fn as_raw_fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }
}

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

impl Connection {
    pub fn connect(path: &str) -> io::Result<Connection> {
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        // SAFETY: getuid only returns a number
        let uid = unsafe { libc::getuid() };
        stream.write_all(format!("\0AUTH EXTERNAL {}\r\n", hex(&uid.to_string())).as_bytes())?;
        let mut line = Vec::new();
        let mut byte = [0];
        while !line.ends_with(b"\r\n") {
            stream.read_exact(&mut byte)?;
            line.push(byte[0]);
            if line.len() > 512 {
                return Err(io::Error::other("bus login too long"));
            }
        }
        if !line.starts_with(b"OK ") {
            return Err(io::Error::other("the bus refused the login"));
        }
        stream.write_all(b"BEGIN\r\n")?;
        let mut conn = Connection {
            stream,
            buf: Vec::new(),
            serial: 0,
            waiting: HashSet::new(),
            queue: VecDeque::new(),
            skip: 0,
        };
        conn.call(
            BUS,
            "/org/freedesktop/DBus",
            BUS,
            "Hello",
            &[],
            Duration::from_secs(10),
        )?;
        Ok(conn)
    }

    /// Sends a call and returns its serial, for a reply taken up later
    pub fn send(
        &mut self,
        dest: &str,
        path: &str,
        interface: &str,
        member: &str,
        args: &[Arg],
    ) -> io::Result<u32> {
        self.serial = self.serial.wrapping_add(1).max(1);
        let msg = marshal_call(self.serial, dest, path, interface, member, args);
        self.stream.write_all(&msg)?;
        self.waiting.insert(self.serial);
        Ok(self.serial)
    }

    fn fill(&mut self, timeout: Duration) -> io::Result<bool> {
        if !wait_readable(self.stream.as_raw_fd(), timeout)? {
            return Ok(false);
        }
        let mut chunk = [0u8; 16384];
        let n = self.stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the bus closed",
            ));
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(true)
    }

    /// The next message meant for the guard; what is not is passed over, its body unread
    fn parse_one(&mut self) -> io::Result<Option<Message>> {
        loop {
            let past = self.skip.min(self.buf.len());
            self.buf.drain(..past);
            self.skip -= past;
            if self.skip > 0 {
                return Ok(None);
            }
            let waiting = &self.waiting;
            let parsed = parse_message(&self.buf, |msg, sig| expected(msg, sig, waiting));
            match parsed.map_err(io::Error::other)? {
                Parsed::More => return Ok(None),
                Parsed::Skip(n) => self.skip = n,
                Parsed::Message(msg, used) => {
                    self.buf.drain(..used);
                    if msg.kind != 4 {
                        self.waiting.remove(&msg.reply_serial);
                    }
                    return Ok(Some(msg));
                }
            }
        }
    }

    /// The messages there are now, without waiting: a bounded number of reads, so that a flood leaves the loop its turn
    pub fn read_pending(&mut self) -> io::Result<Vec<Message>> {
        let mut out: Vec<Message> = self.queue.drain(..).collect();
        for _ in 0..READS {
            // Parsed as they arrive, so that no more than one message is ever held
            while let Some(msg) = self.parse_one()? {
                out.push(msg);
            }
            if !self.fill(Duration::ZERO)? {
                return Ok(out);
            }
        }
        while let Some(msg) = self.parse_one()? {
            out.push(msg);
        }
        Ok(out)
    }

    /// Calls and waits for the answer; an error reply is an `Err` with the error's name
    pub fn call(
        &mut self,
        dest: &str,
        path: &str,
        interface: &str,
        member: &str,
        args: &[Arg],
        timeout: Duration,
    ) -> io::Result<Vec<Value>> {
        let serial = self.send(dest, path, interface, member, args)?;
        let end = Instant::now() + timeout;
        loop {
            while let Some(msg) = self.parse_one()? {
                if (msg.kind == 2 || msg.kind == 3) && msg.reply_serial == serial {
                    if msg.kind == 3 {
                        return Err(io::Error::other(msg.error));
                    }
                    return Ok(msg.body);
                }
                if self.queue.len() == MAX_QUEUE {
                    self.queue.pop_front();
                }
                self.queue.push_back(msg);
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.waiting.remove(&serial);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no answer on the bus",
                ));
            }
            self.fill(left)?;
        }
    }

    pub fn add_match(&mut self, rule: &str) -> io::Result<()> {
        self.call(
            BUS,
            "/org/freedesktop/DBus",
            BUS,
            "AddMatch",
            &[Arg::Str(rule)],
            Duration::from_secs(5),
        )
        .map(drop)
    }

    /// Whether messages wait that no poll on the socket would tell of
    pub fn has_pending(&self) -> bool {
        !self.queue.is_empty()
            || lengths(&self.buf).is_ok_and(|l| l.is_some_and(|(total, _)| self.buf.len() >= total))
    }
}

fn wait_readable(fd: RawFd, timeout: Duration) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    loop {
        // SAFETY: one valid pollfd
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n >= 0 {
            return Ok(n > 0);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signal as the bus sends one, written by hand: PropertiesChanged(s a{sv} as)
    fn signal() -> Vec<u8> {
        let mut body = Vec::new();
        put_str(&mut body, "org.freedesktop.NetworkManager");
        pad(&mut body, 4);
        let len_at = body.len();
        body.extend_from_slice(&[0; 4]);
        pad(&mut body, 8);
        let start = body.len();
        put_str(&mut body, "Connectivity");
        put_sig(&mut body, "u");
        pad(&mut body, 4);
        body.extend_from_slice(&4u32.to_le_bytes());
        let len = (body.len() - start) as u32;
        body[len_at..len_at + 4].copy_from_slice(&len.to_le_bytes());
        pad(&mut body, 4);
        body.extend_from_slice(&0u32.to_le_bytes());

        let mut fields = Vec::new();
        for (code, sig, value) in [
            (1u8, "o", "/org/freedesktop/NetworkManager"),
            (3, "s", "PropertiesChanged"),
            (8, "g", "sa{sv}as"),
        ] {
            pad(&mut fields, 8);
            fields.push(code);
            put_sig(&mut fields, sig);
            if sig == "g" {
                put_sig(&mut fields, value);
            } else {
                put_str(&mut fields, value);
            }
        }
        let mut msg = vec![b'l', 4, 1, 1];
        msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
        msg.extend_from_slice(&7u32.to_le_bytes());
        msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        msg.extend_from_slice(&fields);
        pad(&mut msg, 8);
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn a_signal_reads_back() {
        let bytes = signal();
        let (msg, used) = read(&bytes);
        assert_eq!(used, bytes.len());
        assert_eq!(msg.kind, 4);
        assert_eq!(msg.member, "PropertiesChanged");
        assert_eq!(msg.body[0].str(), Some("org.freedesktop.NetworkManager"));
        assert_eq!(
            msg.body[1].get("Connectivity").and_then(Value::uint),
            Some(4)
        );
        assert!(msg.body[2].array().is_empty());
    }

    fn read(bytes: &[u8]) -> (Message, usize) {
        let Ok(Parsed::Message(msg, used)) = parse_message(bytes, |_, _| true) else {
            panic!("not a message")
        };
        (msg, used)
    }

    #[test]
    fn half_a_message_waits_and_a_broken_one_is_passed_over() {
        let bytes = signal();
        for n in 0..bytes.len() {
            assert_eq!(
                parse_message(&bytes[..n], |_, _| true),
                Ok(Parsed::More),
                "at {n}"
            );
        }
        let mut long = bytes.clone();
        long[4..8].copy_from_slice(&(3 * MAX_MESSAGE as u32).to_le_bytes());
        assert!(
            matches!(parse_message(&long, |_, _| true), Ok(Parsed::Skip(n)) if n > 3 * MAX_MESSAGE)
        );
        assert_eq!(
            parse_message(&big_endian(100), |_, _| true),
            Ok(Parsed::Skip(big_endian(100).len()))
        );
        assert!(parse_message(&[0; 32], |_, _| true).is_err());
    }

    /// A signal of nearly the largest size: an array of one-byte values, each inside 20 structs, which takes 8 bytes an
    /// element here and hundreds in memory
    fn greedy(member: &str, destination: Option<&str>) -> Vec<u8> {
        let signature = format!("a{}y{}", "(".repeat(20), ")".repeat(20));
        let count = (MAX_MESSAGE - 1024) / 8;
        let mut body = ((count * 8 - 7) as u32).to_le_bytes().to_vec();
        body.extend_from_slice(&[0; 4]);
        body.resize(8 + count * 8 - 7, 1);
        let mut fields = Vec::new();
        let mut field = |code: u8, sig: &str, value: &str| {
            pad(&mut fields, 8);
            fields.push(code);
            put_sig(&mut fields, sig);
            if sig == "g" {
                put_sig(&mut fields, value);
            } else {
                put_str(&mut fields, value);
            }
        };
        field(1, "o", "/x");
        field(3, "s", member);
        field(8, "g", &signature);
        if let Some(d) = destination {
            field(6, "s", d);
        }
        let mut msg = vec![b'l', 4, 1, 1];
        msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
        msg.extend_from_slice(&7u32.to_le_bytes());
        msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        msg.extend_from_slice(&fields);
        pad(&mut msg, 8);
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn a_body_is_read_only_when_expected_and_never_past_its_values() {
        let none = HashSet::new();
        for (bytes, sent) in [
            (greedy("PropertiesChanged", Some(":1.23")), "to the guard"),
            (greedy("PropertiesChanged", None), "to everybody"),
            (greedy("Other", None), "of another name"),
        ] {
            assert!(bytes.len() <= MAX_MESSAGE && bytes.len() > MAX_MESSAGE - 2048);
            // Left out by its header alone
            assert_eq!(
                parse_message(&bytes, |m, s| expected(m, s, &none)),
                Ok(Parsed::Skip(bytes.len())),
                "sent {sent}"
            );
            // And were it one to read, the count of its values ends it
            assert_eq!(
                parse_message(&bytes, |_, _| true),
                Ok(Parsed::Skip(bytes.len()))
            );
        }
        // An answer nobody waits for
        let mut answer = signal();
        answer[1] = 2;
        assert!(matches!(
            parse_message(&answer, |m, s| expected(m, s, &none)),
            Ok(Parsed::Skip(_))
        ));
        assert!(matches!(
            parse_message(&answer, |m, s| expected(m, s, &HashSet::from([0]))),
            Ok(Parsed::Message(..))
        ));
        assert!(matches!(
            parse_message(&signal(), |m, s| expected(m, s, &none)),
            Ok(Parsed::Message(..))
        ));
        assert!(matches!(
            parse_message(&directed(), |m, s| expected(m, s, &none)),
            Ok(Parsed::Skip(_))
        ));
    }

    /// The header of a big-endian signal, and a body of `n` bytes
    fn big_endian(n: usize) -> Vec<u8> {
        let mut msg = vec![b'B', 4, 1, 1];
        msg.extend_from_slice(&(n as u32).to_be_bytes());
        msg.extend_from_slice(&1u32.to_be_bytes());
        msg.extend_from_slice(&0u32.to_be_bytes());
        msg.resize(16 + n, 0);
        msg
    }

    /// The signal with a destination of its own, as `dbus-send --dest=:1.23` makes one
    fn directed() -> Vec<u8> {
        let (bytes, mut fields) = (signal(), Vec::new());
        let old = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        fields.extend_from_slice(&bytes[16..16 + old]);
        pad(&mut fields, 8);
        fields.push(6);
        put_sig(&mut fields, "s");
        put_str(&mut fields, ":1.23");
        let mut msg = bytes[..12].to_vec();
        msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        msg.extend_from_slice(&fields);
        pad(&mut msg, 8);
        msg.extend_from_slice(&bytes[(16 + old).next_multiple_of(8)..]);
        msg
    }

    #[test]
    fn nothing_another_account_sends_ends_the_connection() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut conn = Connection {
            stream: ours,
            buf: Vec::new(),
            serial: 0,
            waiting: HashSet::new(),
            queue: VecDeque::new(),
            skip: 0,
        };
        let writer = std::thread::spawn(move || {
            let mut theirs = theirs;
            // Big-endian, far over the limit, nested deeper than is read, and sent straight to the guard
            theirs.write_all(&big_endian(64)).unwrap();
            theirs.write_all(&big_endian(3 * MAX_MESSAGE)).unwrap();
            let mut deep = signal();
            let at = deep.windows(8).position(|w| w == b"sa{sv}as").unwrap();
            deep[at] = b'Z';
            theirs.write_all(&deep).unwrap();
            theirs.write_all(&directed()).unwrap();
            theirs
                .write_all(&greedy("PropertiesChanged", Some(":1.23")))
                .unwrap();
            theirs
                .write_all(&greedy("PropertiesChanged", None))
                .unwrap();
            theirs.write_all(&signal()).unwrap();
            theirs
        });
        let end = Instant::now() + Duration::from_secs(10);
        let mut got = Vec::new();
        while got.is_empty() && Instant::now() < end {
            got = conn.read_pending().expect("the connection ended");
            assert!(conn.buf.len() <= MAX_MESSAGE + 16384, "held too much");
        }
        let _theirs = writer.join().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].member, "PropertiesChanged");
        assert!(got[0].destination.is_empty());
        assert!(!conn.has_pending());
    }

    #[test]
    fn garbage_never_panics() {
        let base = signal();
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..30_000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let mut bytes = base.clone();
            for k in 0..(seed % 6 + 1) {
                let at = ((seed >> (k * 8)) as usize) % bytes.len();
                bytes[at] = (seed >> (k * 5 + 3)) as u8;
            }
            let _ = parse_message(&bytes, |_, _| true);
        }
        let nest = "a".repeat(200) + "s";
        assert!(type_len(nest.as_bytes(), 0).is_none());
    }

    #[test]
    fn a_call_parses_as_a_message() {
        let bytes = marshal_call(
            9,
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
            "ResolveHostname",
            &[
                Arg::Int32(3),
                Arg::Str("x.y"),
                Arg::Int32(0),
                Arg::Uint64(1 << 12),
            ],
        );
        let (msg, _) = read(&bytes);
        assert_eq!(msg.member, "ResolveHostname");
        assert_eq!(
            msg.body,
            vec![
                Value::Int(3),
                Value::Str("x.y".into()),
                Value::Int(0),
                Value::Uint(4096)
            ]
        );
    }
}
