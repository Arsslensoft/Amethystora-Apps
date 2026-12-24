//! What the service manager is told (Type=notify and WatchdogSec= in the unit): that the service is ready, and, from the
//! main loop, that it is alive; a loop that stops saying
//! so is killed, its queue closes, new first packets pass (`bypass`) and the table is taken away.

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::{Duration, Instant};

pub struct Watchdog {
    socket: Option<(UnixDatagram, SocketAddr)>,
    /// The longest the loop may sleep: half of what the manager waits
    tick: Option<Duration>,
    last: Option<Instant>,
}

impl Watchdog {
    pub fn from_environment() -> Watchdog {
        Watchdog::new(std::env::var("NOTIFY_SOCKET").ok().as_deref(), std::env::var("WATCHDOG_USEC").ok().as_deref())
    }

    pub fn new(socket: Option<&str>, microseconds: Option<&str>) -> Watchdog {
        let tick = microseconds.and_then(|text| text.parse::<u64>().ok()).filter(|us| *us > 0).map(|us| Duration::from_micros(us / 2));
        let address = socket.and_then(|path| match path.strip_prefix('@') {
            Some(name) => SocketAddr::from_abstract_name(name).ok(),
            None => SocketAddr::from_pathname(path).ok(),
        });
        let socket = address.and_then(|address| Some((UnixDatagram::unbound().ok()?, address)));
        Watchdog { socket, tick, last: None }
    }

    /// Says the service is ready (Type=notify): a restart returns once it can be connected to
    pub fn ready(&self) {
        if let Some((socket, address)) = &self.socket {
            let _ = socket.send_to_addr(b"READY=1", address);
        }
    }

    pub fn tick(&self) -> Option<Duration> {
        self.socket.as_ref().and(self.tick)
    }

    /// Called by the loop on every turn; says it is alive when half a tick has gone by since it last did
    pub fn alive(&mut self, now: Instant) {
        let (Some((socket, address)), Some(tick)) = (&self.socket, self.tick) else { return };
        if self.last.is_none_or(|last| now.saturating_duration_since(last) >= tick / 2) && socket.send_to_addr(b"WATCHDOG=1", address).is_ok() {
            self.last = Some(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_loop_says_it_is_alive_often_enough() {
        let path = std::env::temp_dir().join(format!("outbound-watchdog-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let manager = UnixDatagram::bind(&path).unwrap();
        manager.set_nonblocking(true).unwrap();
        let mut watchdog = Watchdog::new(path.to_str(), Some("20000000"));
        assert_eq!(watchdog.tick(), Some(Duration::from_secs(10)));
        let start = Instant::now();
        let said = || {
            let mut bytes = [0u8; 32];
            manager.recv(&mut bytes).ok().map(|n| bytes[..n].to_vec())
        };
        watchdog.alive(start);
        assert_eq!(said().as_deref(), Some(&b"WATCHDOG=1"[..]));
        watchdog.alive(start + Duration::from_secs(4));
        assert_eq!(said(), None, "not on every turn");
        watchdog.alive(start + Duration::from_secs(5));
        assert!(said().is_some());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn it_says_it_is_ready_with_or_without_a_watchdog() {
        let path = std::env::temp_dir().join(format!("outbound-ready-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let manager = UnixDatagram::bind(&path).unwrap();
        manager.set_nonblocking(true).unwrap();
        for microseconds in [None, Some("20000000")] {
            Watchdog::new(path.to_str(), microseconds).ready();
            let mut bytes = [0u8; 32];
            assert_eq!(manager.recv(&mut bytes).map(|n| bytes[..n].to_vec()).unwrap(), b"READY=1");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn without_a_watchdog_the_loop_sleeps_as_long_as_it_likes() {
        assert_eq!(Watchdog::new(None, Some("20000000")).tick(), None);
        assert_eq!(Watchdog::new(Some("/run/x"), None).tick(), None);
        assert_eq!(Watchdog::new(Some("/run/x"), Some("0")).tick(), None);
    }
}
