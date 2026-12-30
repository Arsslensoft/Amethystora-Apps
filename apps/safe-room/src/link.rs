//! Asks of the room's service, always off the window's thread: one connection each, answered with one line.

use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use amethystora_safe_room_service::wire;
use serde::Serialize;
use serde_json::{json, Value};

/// Opening waits for a session to start, saving for a disk
const PATIENCE: Duration = Duration::from_secs(70);

/// The answer, and the descriptor that came with it. No answer is `gone`: there is no service here, or it ended.
pub fn ask(request: &impl Serialize, with: Option<&OwnedFd>, then: &[u8]) -> (Value, Option<OwnedFd>) {
    let asked = || {
        let mut stream = UnixStream::connect(wire::SOCKET)?;
        stream.set_write_timeout(Some(PATIENCE))?;
        wire::send_line(&stream, &serde_json::to_string(request)?, with.map(AsRawFd::as_raw_fd))?;
        stream.write_all(then)?;
        let (line, came) = wire::read_line(&stream, PATIENCE)?;
        Ok::<_, std::io::Error>((serde_json::from_slice(&line)?, came))
    };
    asked().unwrap_or_else(|_| (json!({"ok": false, "why": "gone"}), None))
}

pub fn ok(answer: &Value) -> bool {
    answer["ok"] == json!(true)
}
