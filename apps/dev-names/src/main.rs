//! amethystora-dev-names: `ame dev share` and `ame dev names` (dev-security D11 and D4), the developer image's.
//!
//! ```text
//! amethystora-dev-names share [--network] PORT   one loopback port shown to a phone on this network while this runs
//! amethystora-dev-names add NAME PORT            https://NAME.localhost for the program on 127.0.0.1:PORT
//! amethystora-dev-names remove NAME
//! amethystora-dev-names list [--json]
//! amethystora-dev-names serve                    the proxy, started by amethystora-dev-names-proxy.socket
//! ```

mod cli;
mod proxy;
mod share;
mod vault;

use amethystora_dev_names::{names, relay, text};

use std::process::ExitCode;

const USAGE: &str = "usage: amethystora-dev-names share [--network] PORT | add NAME PORT | remove NAME | list | serve";

fn main() -> ExitCode {
    // SAFETY: a broken pipe is then an error the writer sees, not a signal that kills the program
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match words.as_slice() {
        ["share", ..] => share::run(&args[1..]),
        ["add", name, port] => cli::add(name, port),
        ["remove", name] => cli::remove(name),
        ["list"] => cli::list(),
        ["list", "--json"] => cli::list_json(),
        ["serve"] => proxy::serve(),
        _ => Err(USAGE.to_string()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(said) => {
            eprintln!("{said}");
            ExitCode::FAILURE
        }
    }
}
