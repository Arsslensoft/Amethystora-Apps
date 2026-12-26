//! amethystora-dev-project: `ame dev open|close`, `ame dev container` and `ame dev ci` (dev-security D3, D12, D16), the developer
//! image's.

mod ci;
mod container;
mod docker;
mod jsonc;
mod open;
mod util;

use std::process::ExitCode;

const USAGE: &str = "usage: amethystora-dev-project open [--list | --suggest [NAME] | NAME] | close NAME | container up|shell|editor [FOLDER] | ci [...]";

fn main() -> ExitCode {
    // In the namespace of a CI run's network the account is root in name (network.rs)
    if std::env::args_os().nth(1).is_some_and(|a| a == "ci-inside") {
        if let Err(said) = ci::inside() {
            eprintln!("{said}");
        }
        return ExitCode::FAILURE;
    }
    // SAFETY: getuid only reads
    if unsafe { libc::getuid() } == 0 {
        eprintln!("This is for your own account: it never runs as root.");
        return ExitCode::FAILURE;
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let done = match args.first().map(String::as_str) {
        Some("open" | "close" | "tab") => open::run(&args),
        Some("container") if args.len() > 1 => container::run(&args[1..]),
        Some("ci") => ci::run(&args[1..]),
        Some("ci-filter") => ci::filter_alone(&args[1..]),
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
