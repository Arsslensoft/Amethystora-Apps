//! amethystora-mask: a native app on a made-up computer. A prototype, in no image (see Cargo.toml).
//!
//!   amethystora-mask run [--profile NAME | --ephemeral] [--strict] [--gui] [--gpu | --no-gpu] [--audio]
//!                        [--microphone] [--net isolated|none|host] [--host-port PORT] [--share PATH] [--ro PATH] -- COMMAND…
//!   amethystora-mask probe [the same options]
//!
//! `run` ends as the command does, or with 125 when it could not be set up, and then the command did not run. `probe` looks for
//! this computer's own values from inside, prints where it found any and never the value, and ends with 1 when it did.

mod gpu;
mod identity;
mod plan;
mod probe;
mod run;
mod sound;

#[cfg(test)]
use std::ffi::OsString;
use std::process::ExitCode;

const USAGE: &str = "amethystora-mask run|probe [--profile NAME | --ephemeral] [--strict] [--gui] [--gpu | --no-gpu] [--audio] [--microphone] \
[--net isolated|none|host] [--host-port PORT] [--share PATH] [--ro PATH] -- COMMAND…";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let ended = match args.next().as_deref().and_then(|word| word.to_str()) {
        Some("run") => plan::options(args).and_then(|options| run::launch(&options, None, |_| {})),
        Some("probe") => plan::options(args).and_then(probe::outside),
        Some("look") => probe::inside(),
        Some("keep") => run::keep(args).map(|()| 0),
        _ => Err(USAGE.into()),
    };
    match ended {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(why) => {
            eprintln!("amethystora-mask: {why}");
            ExitCode::from(run::NOT_SET_UP as u8)
        }
    }
}

/// The words of a test
#[cfg(test)]
fn words(text: &str) -> Vec<OsString> {
    text.split_whitespace().map(OsString::from).collect()
}
