//! What a trace says (`ame security watch-run`): the folder's outside it reached for and which were refused, the
//! programs it started, what it connected to. The trace is strace's, of a program that may be hostile: every name in
//! it is bounded and cleaned, and what it chose to print cannot make a line of the trace (strace escapes newlines).
//! Each phase starts with the sandbox being set up, which is not the program's doing and is left out: from the line this program
//! writes itself (PHASE) to the exec that follows `closed exec`. Nothing the program starts, bubblewrap itself included, is taken
//! for a part of that (audit 2026-12-26, A-3).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::BufRead;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::super::*;
use super::clean;

/// The longest trace line read, the most of each list kept: a program that opens a million files is summed up
const LINE: usize = 16 << 10;
const MOST: usize = 200;
/// Written into the trace by the run, never by strace, each of whose lines begins with a process's number
pub const PHASE: &str = "--- the sandbox is set up here ---";
pub const FULL: &str = "--- the trace reached its limit here: the rest was not kept ---";

#[derive(Debug, Default)]
pub struct Summary {
    /// Keys and logins reached for, and whether any was read
    pub secrets: BTreeMap<String, &'static str>,
    /// Places outside the folder: the word of what happened
    pub outside: BTreeMap<String, &'static str>,
    pub programs: BTreeMap<String, usize>,
    pub connections: BTreeMap<String, &'static str>,
    pub written: BTreeSet<String>,
    pub cut: bool,
}

/// The quoted strings of a call, unescaped as strace writes them
fn strings(args: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut chars = args.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '"' || found.len() >= 8 {
            continue;
        }
        let mut bytes = Vec::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => bytes.push(b'\n'),
                    Some('t') => bytes.push(b'\t'),
                    Some('r') => bytes.push(b'\r'),
                    Some('v') => bytes.push(11),
                    Some('f') => bytes.push(12),
                    Some('x') => {
                        let hex: String = [chars.next(), chars.next()].into_iter().flatten().collect();
                        bytes.push(u8::from_str_radix(&hex, 16).unwrap_or(b'?'));
                    }
                    Some(digit @ '0'..='7') => {
                        let mut value = digit.to_digit(8).unwrap_or(0);
                        for _ in 0..2 {
                            let Some(next) = chars.peek().and_then(|c| c.to_digit(8)) else { break };
                            value = value * 8 + next;
                            chars.next();
                        }
                        bytes.push(value as u8);
                    }
                    Some(other) => {
                        let mut buffer = [0u8; 4];
                        bytes.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
                    }
                    None => break,
                },
                other => {
                    let mut buffer = [0u8; 4];
                    bytes.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
                }
            }
        }
        found.push(String::from_utf8_lossy(&bytes).into_owned());
    }
    found
}

/// The folder a relative path is taken from: `AT_FDCWD</dir>` or `3</dir>` before the first string
fn base_of(args: &str) -> Option<PathBuf> {
    let upto = &args[..args.find('"').unwrap_or(args.len())];
    let start = upto.find('<')?;
    let end = upto[start..].find('>')?;
    let text = &upto[start + 1..start + end];
    text.starts_with('/').then(|| PathBuf::from(text))
}

fn absolute(path: &str, base: Option<&Path>) -> Option<PathBuf> {
    let joined = if path.starts_with('/') { PathBuf::from(path) } else { base?.join(path) };
    let mut out = PathBuf::new();
    for part in joined.components() {
        match part {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    Some(out)
}

/// Whether a path under the home is a key's or a login's place, by the sandbox's own lines
fn secret(relative: &Path, patterns: &[String]) -> bool {
    let parts: Vec<String> = relative.components().map(|part| part.as_os_str().to_string_lossy().into_owned()).collect();
    patterns.iter().any(|pattern| {
        let want: Vec<&str> = pattern.split('/').collect();
        parts.len() >= want.len()
            && want.iter().zip(&parts).all(|(want, part)| match want.split_once('*') {
                Some((head, tail)) => part.len() >= head.len() + tail.len() && part.starts_with(head) && part.ends_with(tail),
                None => part == want,
            })
    })
}

const PATH_CALLS: &[&str] = &[
    "open", "openat", "openat2", "creat", "access", "faccessat", "faccessat2", "stat", "lstat", "newfstatat", "statx", "readlink", "readlinkat",
    "unlink", "unlinkat", "rmdir", "mkdir", "mkdirat", "rename", "renameat", "renameat2", "symlink", "symlinkat", "link", "linkat",
    "truncate", "chmod", "fchmodat", "fchmodat2", "chown", "lchown", "fchownat", "utimensat", "chdir", "mknod", "mknodat",
];
const CHANGES: &[&str] = &[
    "creat", "unlink", "unlinkat", "rmdir", "mkdir", "mkdirat", "rename", "renameat", "renameat2", "symlink", "symlinkat", "link", "linkat",
    "truncate", "chmod", "fchmodat", "fchmodat2", "chown", "lchown", "fchownat", "utimensat", "mknod", "mknodat",
];
/// Places every program reads, never listed unless it tried to change them and was refused
const SYSTEM: &[&str] = &["/usr", "/etc", "/proc", "/sys", "/dev", "/tmp", "/var/tmp", "/run", "/lib", "/lib64", "/bin", "/sbin", "/opt", "/var/lib"];

struct Read<'a> {
    home: &'a Path,
    project: &'a Path,
    patterns: &'a [String],
    summary: Summary,
    /// The program has started: what is before is bubblewrap setting the sandbox up
    started: bool,
    /// The process that is `closed exec`, whose next program is the command, whatever that is
    last: Option<u32>,
    /// Processes seen before it did: bubblewrap's own, whose lines are never the program's while they live
    theirs: HashSet<u32>,
}

impl Read<'_> {
    /// A phase begins: what the one before it left is over
    fn phase(&mut self) {
        self.started = false;
        self.last = None;
        self.theirs.clear();
    }

    fn path(&mut self, call: &str, args: &str, result: &str) {
        let names = strings(args);
        let Some(first) = names.first() else { return };
        // A link's text is not a place it reached: the link is made at the second name
        let place = if matches!(call, "symlink" | "symlinkat") { names.get(1) } else { Some(first) };
        let Some(place) = place else { return };
        let Some(path) = absolute(place, base_of(args).as_deref()) else { return };
        let changes = CHANGES.contains(&call) || (call.starts_with("open") && ["O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC"].iter().any(|flag| args.contains(flag)));
        let error = result.strip_prefix("-1 ").map(|rest| rest.split_whitespace().next().unwrap_or(""));
        let refused = matches!(error, Some("EACCES" | "EPERM" | "EROFS"));
        let shown = clean(&path.to_string_lossy(), 400);
        if path.starts_with(self.project) {
            if changes && error.is_none() {
                if self.summary.written.len() < MOST {
                    self.summary.written.insert(shown);
                } else if !self.summary.written.contains(&shown) {
                    self.summary.cut = true;
                }
            }
            return;
        }
        if path.strip_prefix(self.home).is_ok_and(|relative| secret(relative, self.patterns)) {
            let word = if error.is_none() { "read" } else { "hidden from it" };
            if self.summary.secrets.len() < MOST || self.summary.secrets.contains_key(&shown) {
                if self.summary.secrets.get(&shown).copied() != Some("read") {
                    self.summary.secrets.insert(shown, word);
                }
            } else {
                self.summary.cut = true;
            }
            return;
        }
        // The home is the account's wherever it is
        let system = !path.starts_with(self.home) && SYSTEM.iter().any(|place| path.starts_with(place));
        let word = match (error, changes) {
            (None, false) if !system && path.starts_with(self.home) => "read",
            (None, true) if !system => "changed",
            (Some(_), true) if refused => "tried to change, refused",
            (Some(_), _) if refused => "refused",
            // A file that is there on this computer but not in the sandbox was hidden from it; a name that is not there
            // at all is a program's ordinary search
            (Some("ENOENT"), _) if !system && path.starts_with(self.home) && std::fs::symlink_metadata(&path).is_ok() => "hidden from it",
            _ => return,
        };
        if self.summary.outside.len() < MOST {
            self.summary.outside.insert(shown, word);
        } else if !self.summary.outside.contains_key(&shown) {
            self.summary.cut = true;
        }
    }

    fn line(&mut self, pid: u32, call: &str, args: &str, result: &str) {
        if matches!(call, "execve" | "execveat") && result.starts_with('0') {
            // Its path, then its words
            let words = strings(args);
            let Some(program) = words.first().cloned() else { return };
            if !self.started {
                self.theirs.insert(pid);
                if self.last != Some(pid) && matches!(program.as_str(), BWRAP | TOOLS | "/usr/bin/unshare" | "/usr/bin/setpriv") {
                    if program == TOOLS && words.get(2..4).is_some_and(|words| words == ["closed", "exec"]) {
                        self.last = Some(pid);
                    }
                    return;
                }
                self.started = true;
                self.theirs.remove(&pid);
            }
            if self.theirs.contains(&pid) {
                return;
            }
            let shown = clean(&program, 300);
            if self.summary.programs.len() < MOST || self.summary.programs.contains_key(&shown) {
                *self.summary.programs.entry(shown).or_default() += 1;
            } else {
                self.summary.cut = true;
            }
            return;
        }
        if !self.started {
            self.theirs.insert(pid);
            return;
        }
        if self.theirs.contains(&pid) {
            // Its number can be the program's once it has ended
            if matches!(call, "exit" | "exit_group") {
                self.theirs.remove(&pid);
            }
            return;
        }
        if PATH_CALLS.contains(&call) {
            self.path(call, args, result);
        } else if call == "connect" {
            let address = |key: &str, stop: char| args.split_once(key).and_then(|(_, rest)| rest.split(stop).next()).map(str::to_string);
            let found = if args.contains("AF_INET6") {
                address("inet_pton(AF_INET6, \"", '"').zip(address("sin6_port=htons(", ')')).map(|(ip, port)| format!("[{ip}]:{port}"))
            } else if args.contains("AF_INET,") {
                address("sin_addr=inet_addr(\"", '"').zip(address("sin_port=htons(", ')')).map(|(ip, port)| format!("{ip}:{port}"))
            } else {
                None
            };
            let Some(found) = found else { return };
            let word = if result.starts_with('0') || result.contains("EINPROGRESS") { "connected" } else { "no route or refused" };
            if self.summary.connections.len() < MOST {
                self.summary.connections.insert(clean(&found, 80), word);
            } else {
                self.summary.cut = true;
            }
        }
    }
}

/// The summary of a trace read line by line
pub fn summarize(trace: impl BufRead, home: &Path, project: &Path, patterns: &[String]) -> Summary {
    let mut read = Read { home, project, patterns, summary: Summary::default(), started: false, last: None, theirs: HashSet::new() };
    let mut unfinished: BTreeMap<u32, String> = BTreeMap::new();
    let mut reader = trace;
    let mut line = Vec::new();
    loop {
        line.clear();
        // Bounded: a longer line is read on and dropped
        let mut over = false;
        let done = loop {
            let Ok(buffer) = reader.fill_buf() else { break true };
            if buffer.is_empty() {
                break line.is_empty();
            }
            let end = buffer.iter().position(|byte| *byte == b'\n');
            let take = end.map_or(buffer.len(), |at| at + 1);
            if line.len() + take > LINE {
                over = true;
            } else {
                line.extend_from_slice(&buffer[..take]);
            }
            reader.consume(take);
            if end.is_some() {
                break false;
            }
        };
        if done {
            break;
        }
        if over {
            read.summary.cut = true;
            continue;
        }
        let text = String::from_utf8_lossy(&line);
        if text.trim_end() == PHASE {
            read.phase();
            unfinished.clear();
            continue;
        }
        if text.trim_end() == FULL {
            read.summary.cut = true;
            continue;
        }
        let Some((pid, rest)) = text.trim_end().split_once(char::is_whitespace) else { continue };
        let Ok(pid) = pid.parse::<u32>() else { continue };
        let mut rest = rest.trim_start().to_string();
        if let Some(start) = rest.strip_suffix(" <unfinished ...>") {
            if unfinished.len() < 4096 {
                unfinished.insert(pid, start.to_string());
            } else {
                read.summary.cut = true;
            }
            continue;
        }
        if rest.starts_with("<... ") {
            let Some(start) = unfinished.remove(&pid) else { continue };
            let Some((_, tail)) = rest.split_once(" resumed>") else { continue };
            rest = format!("{start}{tail}");
        }
        let Some(open) = rest.find('(') else { continue };
        // strace fills a short call up to a column: `chdir("/x")          = 0`
        let Some((close, result)) = rest.rmatch_indices(" = ").find_map(|(at, _)| Some((rest[..at].trim_end().strip_suffix(')')?.len(), &rest[at + 3..]))) else { continue };
        if close < open {
            continue;
        }
        read.line(pid, &rest[..open], &rest[open + 1..close], result);
    }
    read.summary
}

impl Summary {
    pub fn json(&self) -> Value {
        json!({
            "secrets": self.secrets.iter().map(|(path, word)| json!({"path": path, "what": word})).collect::<Vec<_>>(),
            "outside": self.outside.iter().map(|(path, word)| json!({"path": path, "what": word})).collect::<Vec<_>>(),
            "programs": self.programs.iter().map(|(path, times)| json!({"program": path, "times": times})).collect::<Vec<_>>(),
            "connections": self.connections.iter().map(|(to, word)| json!({"to": to, "what": word})).collect::<Vec<_>>(),
            "written": self.written.iter().collect::<Vec<_>>(),
            "cut": self.cut,
        })
    }

    pub fn words(&self, report: &Value) -> String {
        let mut out = String::new();
        let mut section = |title: &str, lines: Vec<String>, none: &str| {
            out.push_str(title);
            out.push('\n');
            if lines.is_empty() {
                out.push_str(&format!("  {none}\n"));
            }
            for line in lines {
                out.push_str(&format!("  {line}\n"));
            }
        };
        section("Keys and logins it reached for:", self.secrets.iter().map(|(path, word)| format!("{path}  ({word})")).collect(), "none");
        section("Outside the folder:", self.outside.iter().map(|(path, word)| format!("{path}  ({word})")).collect(), "nothing of yours");
        section("Programs it started:", self.programs.iter().map(|(path, times)| format!("{path}  ({times}x)")).collect(), "none");
        let listed = |key: &str| report[key].as_array().map(|list| list.iter().filter_map(Value::as_str).map(|text| clean(text, 300)).collect::<Vec<_>>()).unwrap_or_default();
        section("Hosts it asked the network list for:", listed("asked"), "none");
        section("Refused by the list:", listed("refused"), "none");
        // With the allow list, loopback's proxy is how it reaches the network at all: its hosts are the lines above
        let through = report["network"].as_str() == Some("list");
        let connected = self.connections.iter().filter(|(to, _)| !(through && to.as_str() == "127.0.0.1:3128"));
        section("Addresses it connected to itself:", connected.map(|(to, word)| format!("{to}  ({word})")).collect(), "none");
        section("Written in the folder:", self.written.iter().take(30).cloned().collect(), "nothing");
        if self.cut {
            out.push_str("There was more than is listed; the whole trace is kept with --raw.\n");
        }
        out
    }
}

/// `closed trace-summary --trace FILE --project DIR [--report FILE] [--json FILE]`
pub fn main(args: &[String]) -> i32 {
    let value = |name: &str| args.iter().position(|arg| arg == name).and_then(|at| args.get(at + 1)).map(PathBuf::from);
    let (Some(trace), Some(project)) = (value("--trace"), value("--project")) else {
        eprintln!("usage: amethystora-agent-tools closed trace-summary --trace FILE --project DIR [--report FILE] [--json FILE]");
        return 64;
    };
    let table = match Table::load() {
        Ok(table) => table,
        Err(why) => {
            eprintln!("{why}");
            return 70;
        }
    };
    let home = crate::agents::real_home();
    let mut patterns: Vec<String> = table.hidden.iter().filter(|line| !line.starts_with('/')).cloned().collect();
    patterns.extend(crate::agents::credential_globs());
    let file = match std::fs::File::open(&trace) {
        Ok(file) => file,
        Err(error) => {
            eprintln!("{}: {error}", trace.display());
            return 2;
        }
    };
    let summary = summarize(std::io::BufReader::new(file), &home, &project, &patterns);
    let report: Value = value("--report").and_then(|path| std::fs::read_to_string(path).ok()).and_then(|text| serde_json::from_str(&text).ok()).unwrap_or(Value::Null);
    print!("{}", summary.words(&report));
    if let Some(out) = value("--json") {
        let mut doc = summary.json();
        doc["asked"] = report["asked"].clone();
        doc["refused"] = report["refused"].clone();
        doc["project"] = json!(project.to_string_lossy());
        let written = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&out).and_then(|mut file| std::io::Write::write_all(&mut file, format!("{doc:#}\n").as_bytes()));
        if let Err(error) = written {
            eprintln!("{}: {error}", out.display());
            return 2;
        }
    }
    0
}
