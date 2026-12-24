//! `amethystora-plugin-host shim SOCKET -- COMMAND...`: runs inside a plugin's sandbox when it holds a network permission.
//! The sandbox's network namespace has only loopback, so HTTPS_PROXY points at 127.0.0.1 here; this forwards each
//! connection, byte for byte, to the host's proxy socket (the one thing bound into the sandbox), and ends with the plugin.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::Command;

fn pipe(mut from: impl Read, mut to: impl std::io::Write) {
    let _ = std::io::copy(&mut from, &mut to);
}

/// Says which program holds the other end of a connection
pub type Who = fn(&TcpStream) -> String;

fn forward(client: TcpStream, socket: String, who: Option<Who>) {
    let said = who.map(|who| who(&client));
    let Ok(mut upstream) = UnixStream::connect(&socket) else { return };
    if let Some(said) = said {
        // One line: a path with a line break in it is no program's anyone means
        let said = if said.contains(['\n', '\r']) { String::new() } else { said };
        if upstream.write_all(format!("{said}\n").as_bytes()).is_err() {
            return;
        }
    }
    let (Ok(client_in), Ok(upstream_in)) = (client.try_clone(), upstream.try_clone()) else { return };
    std::thread::spawn(move || {
        pipe(client_in, &upstream);
        let _ = upstream.shutdown(Shutdown::Write);
    });
    pipe(upstream_in, &client);
    let _ = client.shutdown(Shutdown::Both);
}

/// Binds the port and forwards each connection to the proxy's socket, from a thread, for as long as this process lives
pub fn listen(socket: &str, port: u16) -> std::io::Result<()> {
    listening(socket, port, None)
}

/// The same, saying first which program asks: for a forwarder out of the sandbox's reach, before a proxy whose guard believes it
pub fn listen_named(socket: &str, port: u16, who: Who) -> std::io::Result<()> {
    listening(socket, port, Some(who))
}

fn listening(socket: &str, port: u16, who: Option<Who>) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let socket = socket.to_string();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let socket = socket.clone();
            std::thread::spawn(move || forward(client, socket, who));
        }
    });
    Ok(())
}

/// Binds the port, then starts the plugin and waits for it: its exit code is ours
pub fn run(socket: &str, port: u16, command: &[String]) -> i32 {
    let Some(program) = command.first() else { return 64 };
    if let Err(e) = listen(socket, port) {
        eprintln!("amethystora-plugin-host shim: {e}");
        return 1;
    }
    match Command::new(program).args(&command[1..]).status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => {
            eprintln!("amethystora-plugin-host shim: {e}");
            127
        }
    }
}
