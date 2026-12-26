//! amethystora-plugin-root: the one writer of /var/lib/amethystora/plugins, started only by pkexec with one polkit
//! action for each verb (org.amethystora.plugins.policy). See rootcmd.rs for the verbs and what each trusts.
//!
//!   pkexec /usr/libexec/amethystora-plugin-root VERB [ARGUMENT...]
//!
//! The account is pkexec's PKEXEC_UID, never an argument. A file or an archive is read from standard input and never
//! from a path the account could swap underneath it.

use std::process::ExitCode;

use amethystora_plugin_host::rootcmd::{APPROVAL_OFF_RULE, ARRIVAL, Arriving, Ctx};
use amethystora_plugin_host::store::Store;

fn main() -> ExitCode {
    // SAFETY: geteuid has no arguments and cannot fail
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("amethystora-plugin-root: it runs as root, through pkexec");
        return ExitCode::from(1);
    }
    // The caller's terminal sends its stop (Ctrl+Z) to this too, which would keep the locks from every account
    // SAFETY: ignoring a signal has no other effect
    unsafe {
        for stop in [libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] {
            libc::signal(stop, libc::SIG_IGN);
        }
    }
    // A plugin's own files are created by this program with its own modes; nothing it writes is group or world writable
    // SAFETY: umask has no failure mode
    unsafe { libc::umask(0o022) };
    let uid = std::env::var("PKEXEC_UID").ok().and_then(|u| u.parse::<u32>().ok());
    let approval_off = std::path::Path::new(APPROVAL_OFF_RULE).exists();
    let ctx = Ctx { store: Store::production(), uid, approval_off };
    // Unbuffered, so that the wait is for what the caller still has to send
    let input = match std::os::fd::AsFd::as_fd(&std::io::stdin()).try_clone_to_owned() {
        Ok(fd) => Arriving::new(std::fs::File::from(fd), ARRIVAL),
        Err(why) => {
            eprintln!("amethystora-plugin-root: {why}");
            return ExitCode::from(1);
        }
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    match ctx.run(&args, input, &mut std::io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("amethystora-plugin-root: {why}");
            ExitCode::from(1)
        }
    }
}
