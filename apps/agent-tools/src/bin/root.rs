//! amethystora-agent-root: runs the AI agent's root commands, started by the agent's tool server with pkexec in
//! the mode the administrator chose (/etc/amethystora/agent.conf's ROOT), after an administrator's password.
//!
//!   pkexec /usr/libexec/amethystora-agent-root session|minutes|each
//!
//! It trusts nothing its caller says. It reads agent.conf itself, and runs only for the tool server
//! (/usr/libexec/amethystora-agent-tools) of an account the lock allows to act and that turned changes on,
//! under an agent whose own checks are on. It talks only over the socket pair on its stdin and stdout, one
//! JSON request a line ({id, argv, reason}) and one answer a line ({id, status, output} or {id, refused}):
//! a socket cannot be opened through /proc/PID/fd by another process of the account, as a pipe could. Each
//! command is an argument vector, never a shell, run with `env -i`, in /, for ten minutes at most, its output
//! capped; the never list is refused; and each one is said in a notification to the account and a journal
//! line (identifier amethystora-agent-root) before it runs; one that line would not hold whole, or not show
//! as it is, is refused.
//!
//! In the `session` mode it serves until its socket closes (the agent ended), the account's screen locks, an
//! hour passes without a request, or agent.conf changes, each looked at while it waits and the lock and the
//! hour again before each request. In the others it serves one request, and none with the screen locked. A
//! lock that cannot be read counts as locked.

use std::ffi::CString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use amethystora_agent_tools::policy::{self, Conf, Level, RootMode};
use amethystora_agent_tools::{checks, history, never, run, text};
use serde_json::{Value, json};

const TOOLS: &str = "/usr/libexec/amethystora-agent-tools";
const NOTIFY: &str = "/usr/libexec/amethystora-notify-users";
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";
/// The most a command may take, and the most of what it prints that is kept and given back
const LIMIT: Duration = Duration::from_secs(600);
const KEPT: usize = 8192;
const GIVEN: usize = 4096;
const IDLE: Duration = Duration::from_secs(3600);
const MAX_LINE: usize = 1 << 16;
/// The most of a command, as it is shown, that its journal line holds whole beside the account's name and the agent's
/// reason: journal() cuts a line at 2000 characters, of which the reason is 601 at most
const SHOWN: usize = 1200;
/// ...and the most of it the notification says, whose lines amethystora-notify-users cuts at 400 characters
const NOTICED: usize = 300;

fn journal(message: &str) {
    static IDENT: &[u8] = b"amethystora-agent-root\0";
    let message = CString::new(text::field(message, 2000)).unwrap_or_default();
    unsafe {
        libc::openlog(IDENT.as_ptr().cast(), libc::LOG_PID, libc::LOG_AUTHPRIV);
        libc::syslog(libc::LOG_NOTICE, c"%s".as_ptr(), message.as_ptr());
    }
}

fn refuse(why: &str) -> ExitCode {
    eprintln!("amethystora-agent-root: {why}");
    journal(&format!("refused to start: {why}"));
    ExitCode::from(1)
}

/// The account's home, as the system has it
fn home_of(uid: u32) -> Option<PathBuf> {
    let mut buffer = vec![0 as libc::c_char; 16384];
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let found = unsafe { libc::getpwuid_r(uid, &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut result) };
    if found != 0 || result.is_null() {
        return None;
    }
    Some(PathBuf::from(unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) }.to_string_lossy().into_owned()))
}

/// agent.conf's text, only when root alone can write it; None for a file anyone else could have changed
fn conf_text() -> Result<String, String> {
    let path = Path::new(policy::CONF);
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.uid() != 0 || meta.mode() & 0o022 != 0 || !meta.file_type().is_file() => {
            Err(format!("{} is not root's alone", policy::CONF))
        }
        Ok(_) => std::fs::read_to_string(path).map_err(|error| error.to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(error.to_string()),
    }
}

/// Whether one of the account's desktop sessions is locked (GNOME tells logind, LockedHint), from what loginctl said: the
/// list of sessions, and each of the account's own as SHOW gives it. None when either was not said, which is not "unlocked";
/// but a session that closed between the list and the look at it (an ssh login that ended) is no session to ask, when a
/// second list no longer has it: it would otherwise end a root session, or refuse a request, with nothing locked
fn lock_state(uid: u32, sessions: impl Fn() -> Option<String>, show: impl Fn(&str) -> Option<String>) -> Option<bool> {
    for line in sessions()?.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 || fields[1] != uid.to_string() {
            continue;
        }
        let Some(shown) = show(fields[0]) else {
            if sessions()?.lines().any(|line| line.split_whitespace().next() == Some(fields[0])) {
                return None;
            }
            continue;
        };
        let graphical = shown.lines().any(|line| line == "Type=wayland" || line == "Type=x11");
        if graphical && shown.lines().any(|line| line == "LockedHint=yes") {
            return Some(true);
        }
    }
    Some(false)
}

/// ...asked of loginctl. One that fails or takes too long has said nothing: with its output read as it was, an empty one
/// was "no session is locked", and every request ran (the second review of audit 2026-12-23, A-6)
fn locked(uid: u32) -> Option<bool> {
    let said = |argv: &[&str]| Some(run::run(argv, Duration::from_secs(10))).filter(run::Output::ok).map(|output| output.stdout);
    lock_state(uid, || said(&["loginctl", "list-sessions", "--no-legend"]), |session| said(&["loginctl", "show-session", session, "-p", "Type", "-p", "LockedHint"]))
}

/// Why a session serves no longer, if it does not: an hour without a request, the account's screen locked or its lock not
/// readable, agent.conf changed; what the journal says after "root session ended". Looked at while no request is waiting,
/// and the first two again before each request is run (audit 2026-12-23, A-6: a request that came within the wait, or right
/// behind another, was run with the screen locked)
fn ended(idle: Duration, locked: impl FnOnce() -> Option<bool>, changed: impl FnOnce() -> bool) -> Option<&'static str> {
    if idle > IDLE {
        return Some(" after an hour without a command");
    }
    match locked() {
        Some(true) => Some(": the screen locked"),
        None => Some(": whether the screen is locked could not be read"),
        Some(false) if changed() => Some(": agent.conf changed"),
        Some(false) => None,
    }
}

/// Why the request that was just read is not run, if it is not, in MODE: what main asks before each one. A session's lock
/// and its hour; in the other modes the lock alone (within the minutes polkit keeps a password, a request needs none, and
/// would run with the screen locked). agent.conf is looked at just after, in every mode
fn stopped(mode: RootMode, idle: Duration, locked: impl FnOnce() -> Option<bool>) -> Option<&'static str> {
    ended(if mode == RootMode::Session { idle } else { Duration::ZERO }, locked, || false)
}

/// What a request that is not run is answered with outside a session. Why says which: a locked screen is the person's to
/// unlock, and a lock that could not be read is not one that unlocking mends
fn not_run(why: &str) -> String {
    format!("this was not run{why}: ask again{}", if why.contains("could not be read") { "" } else { " with the screen unlocked" })
}

/// A root command's journal line, written before it runs
fn record(account: &str, shown: &str, reason: &str) -> String {
    format!("{account}'s AI agent ran as root: {shown} (its reason: {reason})")
}

/// Why a command would not be recorded as it runs (audit 2026-12-23, A-5): its journal line and its notification are
/// cleaned and cut (text::field), so the words after the cut would run and be in neither, and a line break or a control
/// character in a word would not be shown as it is. SHOWN is the command as history::words writes it
fn unrecorded(shown: &str) -> Option<String> {
    let count = shown.chars().count();
    if count > SHOWN {
        return Some(format!(
            "the command is {count} characters as it is recorded, and its journal line holds {SHOWN}: what followed would run unrecorded. Run it in shorter parts, or name it for the user to run"
        ));
    }
    if text::field(shown, SHOWN) != shown {
        return Some("a word of the command has a line break, a tab or a control character, which its journal line and its notification would not show as it runs".into());
    }
    // ...nor a character that takes no room, which text::field leaves in: a word with one reads as another word in the notice
    shown
        .chars()
        .any(|c| matches!(c, '\u{ad}' | '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'))
        .then(|| "a word of the command has a character that is not shown (a zero-width one, a soft hyphen or a tag), so it would read as another word where it is recorded".into())
}

/// The command as its notification says it: all of it, or its start and how much more of it the journal has
fn noticed(shown: &str) -> String {
    let count = shown.chars().count();
    if count <= NOTICED {
        return shown.to_string();
    }
    let start: String = shown.chars().take(NOTICED).collect();
    format!("{start}…\n({} more characters: journalctl -t amethystora-agent-root has all of it)", count - NOTICED)
}

/// Whether stdin is a socket: the pair the tool server made, and nothing a terminal or a pipe could be
fn stdin_is_socket() -> bool {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    unsafe { libc::fstat(0, &mut stat) == 0 && stat.st_mode & libc::S_IFMT == libc::S_IFSOCK }
}

/// One request's argument vector and reason, as far as they are well made
fn request(line: &str) -> Result<(String, Vec<String>, String), String> {
    let value: Value = serde_json::from_str(line).map_err(|_| "not JSON".to_string())?;
    let id = value["id"].as_str().filter(|id| !id.is_empty() && id.len() <= 16 && id.chars().all(|c| c.is_ascii_hexdigit())).ok_or("no id")?;
    let argv: Vec<String> = value["argv"]
        .as_array()
        .filter(|list| !list.is_empty() && list.len() <= 64)
        .ok_or("argv is 1 to 64 words")?
        .iter()
        .map(|word| word.as_str().filter(|word| word.len() <= 4096 && !word.contains('\0')).map(str::to_string))
        .collect::<Option<_>>()
        .ok_or("each word of argv is text of at most 4096 characters")?;
    let reason = value["reason"].as_str().map(|reason| text::field(reason, 600)).unwrap_or_default();
    Ok((id.to_string(), argv, reason))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(mode) = args.first().and_then(|word| RootMode::parse(word)).filter(|mode| *mode != RootMode::Terminal) else {
        return refuse("usage: pkexec amethystora-agent-root session|minutes|each");
    };
    if args.len() != 1 {
        return refuse("usage: pkexec amethystora-agent-root session|minutes|each");
    }
    if unsafe { libc::geteuid() } != 0 {
        return refuse("not root: it is started with pkexec");
    }
    // pkexec says who asked; started any other way, nobody did
    let Some(uid) = std::env::var("PKEXEC_UID").ok().and_then(|uid| uid.parse::<u32>().ok()) else {
        return refuse("not started by pkexec");
    };
    if !stdin_is_socket() {
        return refuse("it talks only over the tool server's socket");
    }
    // Only the agent's tool server, of the same account, asks it
    let parent = unsafe { libc::getppid() } as u32;
    let server = std::fs::read_link(format!("/proc/{parent}/exe")).unwrap_or_default();
    let server_uid = std::fs::metadata(format!("/proc/{parent}")).map(|meta| meta.uid()).unwrap_or(u32::MAX);
    if server != Path::new(TOOLS) || server_uid != uid {
        return refuse("only the AI agent's tool server starts it");
    }
    let first = match conf_text() {
        Ok(text) => text,
        Err(error) => return refuse(&error),
    };
    let conf = Conf::parse(&first);
    let account = policy::account_of(uid).unwrap_or_else(|| uid.to_string());
    if conf.root != mode {
        return refuse(&format!("the administrator chose the {} mode for root commands, not {}", conf.root.word(), mode.word()));
    }
    if conf.ceiling(&account) < Level::Act {
        return refuse("an administrator does not let the agent make changes for this account");
    }
    let Some(home) = home_of(uid) else { return refuse("the account has no home") };
    let config = home.join(".config/amethystora");
    if std::fs::symlink_metadata(config.join("agentic")).is_err() || std::fs::symlink_metadata(config.join("agent-tools")).is_err() {
        return refuse("the account has not let the agent make changes");
    }
    // Only a tool server that an agent started through the launcher is served, not one a program started itself
    if let Err(why) = checks::launched_by_launcher(parent, checks::environment_of(parent).as_deref()) {
        return refuse(&why);
    }
    // The agent above the tool server, with its own checks off, is refused everything
    let flags = std::fs::read_to_string(checks::FLAGS).unwrap_or_default();
    if let Some((agent, Some(flag))) = checks::agent_above(parent, &flags) {
        return refuse(&format!("{agent} runs with {flag}, which turns its own checks off"));
    }

    // SAFETY: fd 0 and 1 are the socket pair, which nothing else here uses
    let input = unsafe { std::fs::File::from_raw_fd(0) };
    let mut output = unsafe { std::fs::File::from_raw_fd(1) };
    let mut reader = BufReader::new(input);
    let mut last = Instant::now();
    let reply = |output: &mut std::fs::File, value: Value| -> bool { writeln!(output, "{value}").and_then(|()| output.flush()).is_ok() };
    loop {
        // Waits for a request a few seconds at a time, and in the session mode ends its session in between
        let mut ready = libc::pollfd { fd: reader.get_ref().as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let polled = if reader.buffer().is_empty() { unsafe { libc::poll(&mut ready, 1, 5000) } } else { 1 };
        if polled == 0 {
            if mode == RootMode::Session {
                if let Some(why) = ended(last.elapsed(), || locked(uid), || conf_text().ok().as_deref() != Some(first.as_str())) {
                    journal(&format!("{account}'s root session ended{why}"));
                    return ExitCode::SUCCESS;
                }
            }
            continue;
        }
        if polled < 0 {
            return ExitCode::FAILURE;
        }
        let mut line = String::new();
        match (&mut reader).take(MAX_LINE as u64).read_line(&mut line) {
            Ok(0) | Err(_) => return ExitCode::SUCCESS,
            Ok(_) => {}
        }
        let idle = last.elapsed();
        last = Instant::now();
        let (id, argv, reason) = match request(&line) {
            Ok(request) => request,
            Err(why) => {
                if !reply(&mut output, json!({"refused": why})) {
                    return ExitCode::FAILURE;
                }
                continue;
            }
        };
        let shown = history::words(&json!(argv));
        // A session that is over serves this request no more than the next: the lock and the hour are looked at before each
        // one, not only while none is waiting (agent.conf is, just below, in every mode). It is answered, so that the tool
        // server says why, and the session ends as it would have at the next look
        if let Some(why) = stopped(mode, idle, || locked(uid)) {
            let said = if mode == RootMode::Session {
                journal(&format!("{account} asked for {shown} as root, not run: its root session ended{why}"));
                format!("the root session ended{why}, so this was not run: asking again starts a new one, behind the password")
            } else {
                journal(&format!("{account} asked for {shown} as root, not run{why}"));
                not_run(why)
            };
            return if reply(&mut output, json!({"id": id, "refused": said})) { ExitCode::SUCCESS } else { ExitCode::FAILURE };
        }
        let answer = if conf_text().ok().as_deref() != Some(first.as_str()) {
            json!({"id": id, "refused": "agent.conf changed since this helper started: ask again"})
        } else if let Some(why) = never::refusal_as_root(&argv, PATH).or_else(|| unrecorded(&shown)) {
            journal(&format!("{account} asked for {shown} as root, refused: {why}"));
            json!({"id": id, "refused": why})
        } else {
            journal(&record(&account, &shown, &reason));
            let _ = run::run(
                &[NOTIFY, "--user", &account, "The AI agent ran a command as root", &format!("{}\nIts reason: {reason}", noticed(&shown))],
                Duration::from_secs(15),
            );
            let ran = run::run_clean(&argv, &[("PATH", PATH), ("LANG", "C.UTF-8"), ("HOME", "/root")], LIMIT, KEPT);
            journal(&format!(
                "{account}'s root command ended: {}",
                match (ran.timed_out, ran.code) {
                    (true, _) => "stopped after ten minutes".to_string(),
                    (_, Some(code)) => format!("exit {code}"),
                    _ => "could not start".to_string(),
                }
            ));
            let given = run::tail(&ran.stdout, GIVEN).to_string();
            json!({"id": id, "status": ran.code, "timed_out": ran.timed_out, "output": given})
        };
        if !reply(&mut output, answer) {
            return ExitCode::FAILURE;
        }
        if mode != RootMode::Session {
            return ExitCode::SUCCESS;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_checked() {
        assert!(request(r#"{"id": "ab12", "argv": ["rpm-ostree", "status"], "reason": "why"}"#).is_ok());
        assert!(request(r#"{"id": "ab12", "argv": [], "reason": ""}"#).is_err());
        assert!(request(r#"{"id": "../x", "argv": ["a"]}"#).is_err());
        assert!(request(r#"{"id": "ab", "argv": ["a", 1]}"#).is_err());
        assert!(request("rm -rf /").is_err());
        let (_, _, reason) = request(r#"{"id": "ab", "argv": ["a"], "reason": "x\u001b[2Jy"}"#).unwrap();
        assert_eq!(reason, "x[2Jy");
    }

    /// Audit 2026-12-23, A-5: a command runs only when its journal line says all of it, as it is
    #[test]
    fn a_command_the_record_would_not_hold_is_refused() {
        let shown = |words: &[&str]| history::words(&json!(words));
        assert_eq!(unrecorded(&shown(&["rpm-ostree", "status"])), None);
        assert_eq!(unrecorded(&shown(&["touch", "/root/a file's name", "héllo"])), None);
        // The longest that passes, with the longest account's name and reason, is whole in its line as journal() cuts it
        let longest = shown(&["touch", "x".repeat(SHOWN - 6).as_str()]);
        assert_eq!((longest.chars().count(), unrecorded(&longest)), (SHOWN, None));
        let (_, _, reason) = request(&format!(r#"{{"id": "ab", "argv": ["a"], "reason": "{}"}}"#, "y".repeat(5000))).unwrap();
        let line = record(&"n".repeat(32), &longest, &reason);
        assert_eq!(text::field(&line, 2000), line, "{} characters", line.chars().count());
        // One character more, and the 64 words of 4096 characters a request may carry: refused, with the count
        let over = shown(&["touch", "x".repeat(SHOWN - 5).as_str()]);
        assert!(unrecorded(&over).is_some_and(|why| why.contains(&(SHOWN + 1).to_string())));
        let (_, argv, _) = request(&json!({"id": "ab", "argv": vec!["x".repeat(4096); 64]}).to_string()).unwrap();
        assert!(unrecorded(&history::words(&json!(argv))).is_some());
        // A word the line would not show as it is: a line break (which would read as two words), a tab, an escape, a reversed run
        for word in ["a\nb", "a\tb", "a\u{1b}[2Jb", "a\u{202e}b", "a\u{2028}b"] {
            assert!(unrecorded(&shown(&["touch", word])).is_some_and(|why| why.contains("line break")), "{word:?}");
        }
        // ...or would show as another word: a zero-width space or joiner, a word joiner, a byte-order mark, a soft hyphen, a tag
        for word in ["/etc/pass\u{200b}wd", "a\u{200c}b", "a\u{200d}b", "a\u{2060}b", "\u{feff}ab", "a\u{ad}b", "a\u{e0061}b"] {
            assert!(unrecorded(&shown(&["touch", word])).is_some_and(|why| why.contains("not shown")), "{word:?}");
        }
        // The notification says how much more of a long one the journal has, each of its lines within the 400 it is cut at
        assert_eq!(noticed("id -u"), "id -u");
        let said = noticed(&longest);
        assert!(said.lines().count() == 2 && said.lines().all(|line| line.chars().count() < 400), "{said}");
        assert!(said.starts_with(&longest[..NOTICED]) && said.contains(&format!("({} more characters", SHOWN - NOTICED)), "{said}");
    }

    /// Audit 2026-12-23, A-6: what ends a session is looked at before a request too, with the lock's probe stood in for
    #[test]
    fn a_session_that_is_over_runs_no_request() {
        let never = || -> bool { panic!("not asked") };
        let unasked = || -> Option<bool> { panic!("not asked") };
        assert_eq!(ended(Duration::ZERO, || Some(false), || false), None);
        assert_eq!(ended(IDLE, || Some(false), || false), None);
        // The screen locked: the request that is waiting is not run, whatever came just before it
        assert_eq!(ended(Duration::ZERO, || Some(true), never), Some(": the screen locked"));
        assert_eq!(ended(IDLE + Duration::from_secs(1), unasked, never), Some(" after an hour without a command"));
        assert_eq!(ended(Duration::ZERO, || Some(false), || true), Some(": agent.conf changed"));
        // A lock that could not be read is not an unlocked screen
        assert_eq!(ended(Duration::ZERO, || None, never), Some(": whether the screen is locked could not be read"));
        // What main asks before each request, by mode: a session's lock and hour, and in the others the lock alone, which
        // the minutes polkit keeps a password would otherwise pass
        let hour = IDLE + Duration::from_secs(1);
        for mode in [RootMode::Session, RootMode::Minutes, RootMode::Each] {
            assert_eq!(stopped(mode, Duration::ZERO, || Some(false)), None, "{mode:?}");
            assert_eq!(stopped(mode, Duration::ZERO, || Some(true)), Some(": the screen locked"), "{mode:?}");
            assert!(stopped(mode, Duration::ZERO, || None).is_some(), "{mode:?}");
        }
        assert_eq!(stopped(RootMode::Session, hour, unasked), Some(" after an hour without a command"));
        assert_eq!(stopped(RootMode::Minutes, hour, || Some(false)), None);
    }

    /// The second review of audit 2026-12-23, A-6: the lock is read from what loginctl said, and a loginctl that failed or
    /// took too long said nothing
    #[test]
    fn a_lock_that_cannot_be_read_is_not_an_unlocked_screen() {
        let list = "  3 1000 ada seat0 4242 user tty2 no -\n  7 1001 bob - 4300 user - no -\n c1 1000 ada - 4400 manager - no -\n";
        let show = |locked: &'static str| move |session: &str| Some(if session == "3" { format!("Type=wayland\nLockedHint={locked}\n") } else { "Type=unspecified\nLockedHint=no\n".to_string() });
        assert_eq!(lock_state(1000, || Some(list.into()), show("no")), Some(false));
        assert_eq!(lock_state(1000, || Some(list.into()), show("yes")), Some(true));
        // What is answered says to unlock the screen only when that is what would mend it
        assert!(not_run(ended(Duration::ZERO, || Some(true), || false).unwrap()).ends_with("ask again with the screen unlocked"));
        assert!(not_run(ended(Duration::ZERO, || None, || false).unwrap()).ends_with("could not be read: ask again"));
        // Another account's lock is not this one's, and an account with no session at all has none locked
        assert_eq!(lock_state(1001, || Some(list.into()), show("yes")), Some(false));
        assert_eq!(lock_state(1002, || Some(String::new()), |_| -> Option<String> { panic!("not asked") }), Some(false));
        // The list not said, or one of the account's sessions not said: not known
        assert_eq!(lock_state(1000, || None, show("no")), None);
        assert_eq!(lock_state(1000, || Some(list.into()), |_| None), None);
        assert_eq!(lock_state(1000, || Some(list.into()), |session| (session != "c1").then(|| "Type=wayland\nLockedHint=no\n".to_string())), None);
        // ...unless that session closed since the list was made: a second list no longer has it, and the others say
        let asked = std::cell::Cell::new(0);
        let lists = || {
            asked.set(asked.get() + 1);
            Some(if asked.get() == 1 { list.to_string() } else { list.lines().filter(|line| !line.contains(" c1 ")).map(|line| format!("{line}\n")).collect() })
        };
        let gone = |locked: &'static str| move |session: &str| (session != "c1").then(|| format!("Type=wayland\nLockedHint={locked}\n"));
        assert_eq!(lock_state(1000, lists, gone("no")), Some(false));
        asked.set(0);
        assert_eq!(lock_state(1000, lists, gone("yes")), Some(true));
        // ...and a second list that cannot be had is not known either
        asked.set(0);
        assert_eq!(lock_state(1000, || (asked.replace(1) == 0).then(|| list.to_string()), |_| None), None);
    }
}
