//! amethystora-outbound: the daemon behind "Ask before connect" (amethystora-outbound.service), and the two ways to it.
//!
//!   amethystora-outbound serve            what the service runs: CONNECT_ASK=watch or ask
//!   amethystora-outbound list             this account's apps, hosts and rules, as JSON
//!   amethystora-outbound forget -         take away the rule and records of the key on its input (root, for PKEXEC_UID
//!                                         or SUDO_UID). Never as an argument, which sudo and pkexec write to the journal
//!   amethystora-outbound forget --all     and everything of that account
//!   amethystora-outbound tidy             what the unit runs when it stops (root): with CONNECT_ASK=off all that was
//!                                         kept goes, and always what a deleted account left

mod clean;
mod desktop;
mod diag;
mod engine;
mod names;
mod netlink;
mod nfq;
mod packet;
mod server;
mod state;
mod watchdog;
mod who;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Value, json};

const CONFIG: &str = "/usr/libexec/amethystora-security-config";

fn setting() -> Option<String> {
    let output = std::process::Command::new(CONFIG).arg("CONNECT_ASK").output().ok()?;
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn mode() -> Option<engine::Mode> {
    match setting()?.as_str() {
        "watch" => Some(engine::Mode::Watch),
        "ask" => Some(engine::Mode::Ask),
        _ => None,
    }
}

/// One request to the running service, and its line back
fn ask(request: &Value) -> std::io::Result<Value> {
    let mut stream = UnixStream::connect(server::SOCKET)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    writeln!(stream, "{request}")?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line)?;
    serde_json::from_str(&line).map_err(std::io::Error::other)
}

/// The account a root command acts for
fn account() -> Option<u32> {
    ["PKEXEC_UID", "SUDO_UID"].iter().find_map(|name| std::env::var(name).ok()?.parse().ok()).filter(|uid| *uid != 0)
}

fn forget(key: Option<String>) -> ExitCode {
    // SAFETY: no arguments
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("amethystora-outbound: taking a rule away needs an administrator");
        return ExitCode::from(77);
    }
    let Some(uid) = account() else {
        eprintln!("amethystora-outbound: run it with sudo or pkexec, from the account whose rule it is");
        return ExitCode::from(64);
    };
    match ask(&json!({"op": "forget", "uid": uid, "key": key})) {
        Ok(reply) if reply["ok"] == true => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        // Not running: its file is changed directly
        Err(_) => {
            let mut store = state::Store::new(server::STATE.into());
            store.account(uid, server::wall()).forget(key.as_deref());
            store.changed(uid);
            store.save();
            ExitCode::SUCCESS
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Serve,
    List,
    Tidy,
    ForgetOne,
    ForgetAll,
    Usage,
}

fn command(args: &[&str]) -> Command {
    match args {
        ["serve"] => Command::Serve,
        ["list"] => Command::List,
        ["tidy"] => Command::Tidy,
        ["forget", "-"] => Command::ForgetOne,
        ["forget", "--all"] => Command::ForgetAll,
        _ => Command::Usage,
    }
}

/// The key on the first line of `input`
fn key_from(input: impl BufRead) -> Option<String> {
    let mut line = String::new();
    input.take(4096).read_line(&mut line).ok()?;
    let key = line.trim_end_matches(['\r', '\n']);
    (!key.is_empty() && key.len() <= 1024).then(|| key.to_string())
}

fn tidy() -> ExitCode {
    // Off only when the setting says so: a helper that could not be read takes nothing away
    state::Store::new(server::STATE.into()).tidy(setting().as_deref() == Some("off"));
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match command(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        Command::Serve => {
            let Some(mode) = mode() else {
                eprintln!("amethystora-outbound: CONNECT_ASK is off");
                return ExitCode::SUCCESS;
            };
            // What a deleted account left goes before anyone is served
            state::Store::new(server::STATE.into()).tidy(false);
            match server::Server::new(mode).and_then(server::Server::run) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("amethystora-outbound: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::List => match ask(&json!({"op": "list"})) {
            Ok(reply) => {
                println!("{reply}");
                ExitCode::SUCCESS
            }
            Err(_) => {
                println!("{}", json!({"mode": "off", "rules": [], "records": []}));
                ExitCode::from(3)
            }
        },
        Command::Tidy => tidy(),
        Command::ForgetAll => forget(None),
        Command::ForgetOne => match key_from(std::io::stdin().lock()) {
            Some(key) => forget(Some(key)),
            None => {
                eprintln!("amethystora-outbound: forget - reads the key from its input");
                ExitCode::from(64)
            }
        },
        Command::Usage => {
            eprintln!("usage: amethystora-outbound serve | list | forget -|--all | tidy");
            ExitCode::from(64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_read_from_the_input_and_never_taken_as_an_argument() {
        assert_eq!(command(&["forget", "-"]), Command::ForgetOne);
        assert_eq!(command(&["forget", "--all"]), Command::ForgetAll);
        assert_eq!(command(&["forget", "app:org.x:/var/home/ana/x"]), Command::Usage);
        assert_eq!(key_from(&b"app:org.x:/var/home/ana/x\n"[..]).as_deref(), Some("app:org.x:/var/home/ana/x"));
        assert_eq!(key_from(&b"\n"[..]), None);
        assert_eq!(key_from(&[b'k'; 9000][..]), None);
    }
}
