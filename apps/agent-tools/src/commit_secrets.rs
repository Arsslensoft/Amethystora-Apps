//! Stop a secret before it is committed (`ame dev secrets on`): git runs this before every commit, in every repository, as a
//! hook of the account's own settings. It reads the lines the commit adds (`git diff --cached`) for a small set of patterns that
//! seldom match anything else: provider keys that carry their maker's prefix, and private-key blocks. It names the file and the
//! line, never the secret. A line with `amethystora-allow-secret` in it passes, and so does a value whose hash is in the
//! account's own list (~/.config/amethystora/dev/secrets-allowed). gitleaks is run as well where it is installed.
//!
//! A repository's own settings and attributes (binary, -diff, textconv, an external diff, diff.* settings, replace refs)
//! do not decide what is read: the diff is asked for as text, with each such setting pinned.
//!
//! A scan that cannot run, or a file it cannot read (too large, an archive, kept by Git LFS), says so and lets the commit
//! through: it is a second look, never the only lock.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use regex::bytes::{Regex, RegexSet};
use sha2::{Digest, Sha256};

/// What a line may carry to pass
pub const MARKER: &str = "amethystora-allow-secret";
/// How much of one line is read at a time; a longer one is read in pieces, each with the end of the one before it
const LINE: usize = 4 << 20;
/// That end: longer than any key, so one that falls across two pieces is whole in the second
const OVERLAP: usize = 4 << 10;
/// A file larger than this is named, not read: git holds both sides of a diff in memory
const LARGE: u64 = 100 << 20;
/// How compressed files begin: what is inside them cannot be read
const ARCHIVES: &[&[u8]] = &[
    b"PK\x03\x04",
    b"\x1f\x8b\x08",
    b"\xfd7zXZ\x00",
    b"\x28\xb5\x2f\xfd",
    b"BZh",
    b"7z\xbc\xaf\x27\x1c",
];
/// How many findings are said; the rest are counted
const SAID: usize = 20;
/// How many added lines after a private key's first are looked at for the key itself
const AFTER: u8 = 5;
/// The list of hashes is read up to this
const ALLOWED_BYTES: u64 = 1 << 20;

/// Each kind: what it is called, and the pattern. The patterns are the image's own.
const PATTERNS: &[(&str, &str)] = &[
    (
        "private key",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
    ),
    ("AWS access key", r"(?-u:\b)(?:AKIA|ASIA)[0-9A-Z]{16}(?-u:\b)"),
    (
        "GitHub token",
        r"(?-u:\b)(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})(?-u:\b)",
    ),
    ("GitLab token", r"(?-u:\b)gl(?:pat|rt|dt)-[A-Za-z0-9_-]{20,}"),
    ("Slack token", r"(?-u:\b)xox[abprs]-[0-9]{10,}-[0-9A-Za-z-]{10,}"),
    (
        "Slack webhook",
        r"hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}",
    ),
    ("Stripe key", r"(?-u:\b)(?:sk|rk)_live_[0-9A-Za-z]{24,}"),
    ("Google API key", r"(?-u:\b)AIza[0-9A-Za-z_-]{35}(?-u:\b)"),
    ("Google client secret", r"(?-u:\b)GOCSPX-[A-Za-z0-9_-]{28}"),
    ("OpenAI key", r"(?-u:\b)sk-(?:proj|svcacct)-[A-Za-z0-9_-]{40,}"),
    ("Anthropic key", r"(?-u:\b)sk-ant-[a-z0-9]{5,}-[A-Za-z0-9_-]{80,}"),
    ("npm token", r"(?-u:\b)npm_[A-Za-z0-9]{36}(?-u:\b)"),
    ("PyPI token", r"(?-u:\b)pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"),
    (
        "SendGrid key",
        r"(?-u:\b)SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?-u:\b)",
    ),
    ("Hugging Face token", r"(?-u:\b)hf_[A-Za-z0-9]{34}(?-u:\b)"),
    ("DigitalOcean token", r"(?-u:\b)do[opr]_v1_[a-f0-9]{64}(?-u:\b)"),
    ("Telegram bot token", r"(?-u:\b)[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?-u:\b)"),
    ("age secret key", r"(?-u:\b)AGE-SECRET-KEY-1[0-9A-Z]{58}(?-u:\b)"),
];

/// One of these is in every line a pattern can match: looked for first, so that the lines of a large commit, nearly all of
/// which hold none, are passed at the speed of a search for a few words
const FIRST: &str = r"-----BEGIN |AKIA|ASIA|gh[pousr]_|github_pat_|gl(?:pat|rt|dt)-|xox[abprs]-|hooks\.slack\.com|[sr]k_live_|AIza|GOCSPX-|sk-(?:proj|svcacct|ant)-|npm_|pypi-|SG\.|hf_|do[opr]_v1_|:AA|AGE-SECRET-KEY-";

/// A run of base64 long enough to be a key's body, not a word, where a key's body would be: at the start of its line, after
/// no more than indentation, quotes and comment marks. Anywhere else it is as likely a name, as it is in a compiled program
const BODY: &str = r#"^(?:\\+[rn]|[\s"'`+,.(\[{#*|>;:/-])*?([A-Za-z0-9+/]{32,}={0,2})"#;
/// The same on the header's own line, after line ends written as `\n` (a key in a .env file or in JSON, with its own headers)
const ESCAPED: &str = r"\\n([A-Za-z0-9+/]{20,})";
/// How far past a header on its own line those are looked for
const NEAR: usize = 512;

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub file: String,
    pub line: u64,
    pub kind: &'static str,
    /// SHA-256 of what matched (a private key's: of its first line and the first line of its body), for the allow list
    pub hash: String,
}

struct Patterns {
    first: Regex,
    set: RegexSet,
    each: Vec<Regex>,
    body: Regex,
    escaped: Regex,
}

fn patterns() -> Patterns {
    let sources = PATTERNS.iter().map(|(_, pattern)| *pattern);
    Patterns {
        first: Regex::new(FIRST).expect("the pattern compiles"),
        set: RegexSet::new(sources.clone()).expect("the patterns compile"),
        each: sources
            .map(|pattern| Regex::new(pattern).expect("the patterns compile"))
            .collect(),
        body: Regex::new(BODY).expect("the pattern compiles"),
        escaped: Regex::new(ESCAPED).expect("the pattern compiles"),
    }
}

fn hash(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A file's name as git wrote it on a diff's header, fit to print: never a control character
fn named(path: &[u8]) -> String {
    let path = path
        .strip_prefix(b"\"")
        .and_then(|p| p.strip_suffix(b"\""))
        .unwrap_or(path);
    let path = path.strip_prefix(b"b/").unwrap_or(path);
    String::from_utf8_lossy(path)
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(400)
        .collect()
}

/// The next line of the diff into `line`, or the next piece of one longer than LINE (`goes_on`: the line in `line` did not
/// end, so its last OVERLAP bytes stay in front). None at the end; else whether this line goes on
fn next_chunk(input: &mut impl BufRead, line: &mut Vec<u8>, goes_on: bool) -> std::io::Result<Option<bool>> {
    if goes_on {
        line.drain(..line.len().saturating_sub(OVERLAP));
    } else {
        line.clear();
    }
    let read = input.by_ref().take(LINE as u64).read_until(b'\n', line)?;
    if read == 0 && !goes_on {
        return Ok(None);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        return Ok(Some(false));
    }
    Ok(Some(read >= LINE))
}

/// What a scan found, and what it could not read
#[derive(Default)]
pub struct Scan {
    pub found: Vec<Finding>,
    /// How many there were in all
    pub count: usize,
    /// "FILE: why", each once
    pub unread: Vec<String>,
}

struct Scanner<'a> {
    patterns: Patterns,
    allowed: &'a HashSet<String>,
    out: Scan,
    /// What was counted on the line being read, so that a key seen twice there is said once
    seen: HashSet<(u64, String)>,
    file: String,
    /// A private key's first line, waiting for its body: (line, its bytes, added lines still looked at)
    key: Option<(u64, Vec<u8>, u8)>,
}

impl Scanner<'_> {
    fn add(&mut self, line: u64, kind: &'static str, hash: String) {
        if self.allowed.contains(&hash) || !self.seen.insert((line, hash.clone())) {
            return;
        }
        self.out.count += 1;
        if self.out.found.len() < SAID {
            self.out.found.push(Finding {
                file: self.file.clone(),
                line,
                kind,
                hash,
            });
        }
    }

    fn unread(&mut self, why: &str) {
        let said = format!("{}: {why}", self.file);
        if self.out.unread.len() < SAID && !self.out.unread.contains(&said) {
            self.out.unread.push(said);
        }
    }

    /// One added line, or a piece of one: as it is, and, when a third of it is NUL bytes, without them, which is how UTF-16
    /// text reads. A compiled program's strings, NUL between each, are not run together so
    fn added(&mut self, number: u64, raw: &[u8], goes_on: bool) {
        // A match that starts past `cut` is whole in the next piece, and is left to it
        let cut = if goes_on {
            raw.len().saturating_sub(OVERLAP)
        } else {
            raw.len()
        };
        self.look(number, raw, cut);
        if raw.iter().filter(|&&byte| byte == 0).count() * 3 >= raw.len().max(1) {
            let plain: Vec<u8> = raw.iter().copied().filter(|&byte| byte != 0).collect();
            let cut = raw[..cut].iter().filter(|&&byte| byte != 0).count();
            self.look(number, &plain, if goes_on { cut } else { plain.len() });
        }
    }

    fn look(&mut self, number: u64, added: &[u8], cut: usize) {
        let candidate = self.patterns.first.is_match(added);
        if !candidate && self.key.is_none() {
            return;
        }
        let marked = added.windows(MARKER.len()).any(|w| w == MARKER.as_bytes());
        if let Some((start, header, left)) = self.key.take() {
            let body = body_of(&self.patterns, added);
            match body {
                Some(body) if !marked => self.add(start, PATTERNS[0].0, hash(&[&header, &body])),
                Some(_) => {}
                None if left > 1 => self.key = Some((start, header, left - 1)),
                None => {}
            }
        }
        if marked || !candidate {
            return;
        }
        for index in self.patterns.set.matches(added) {
            let matches: Vec<(usize, usize)> = self.patterns.each[index]
                .find_iter(added)
                .filter(|matched| matched.start() < cut)
                .take(SAID)
                .map(|matched| (matched.start(), matched.end()))
                .collect();
            for (start, end) in matches {
                let value = &added[start..end];
                // Amazon's and others' published examples
                if value.ends_with(b"EXAMPLE") {
                    continue;
                }
                if index == 0 {
                    // The header alone is a constant in every program that reads keys: the body must follow, here or below
                    match body_after(&self.patterns, &added[end..]) {
                        Some(body) => self.add(number, PATTERNS[0].0, hash(&[value, &body])),
                        None => self.key = Some((number, value.to_vec(), AFTER)),
                    }
                } else {
                    self.add(number, PATTERNS[index].0, hash(&[value]));
                }
            }
        }
    }
}

/// The key's body at the start of a line, or of what follows a header
fn body_of(patterns: &Patterns, text: &[u8]) -> Option<Vec<u8>> {
    Some(patterns.body.captures(text)?.get(1)?.as_bytes().to_vec())
}

/// The key's body on its header's line
fn body_after(patterns: &Patterns, rest: &[u8]) -> Option<Vec<u8>> {
    let near = &rest[..rest.len().min(NEAR)];
    body_of(patterns, near).or_else(|| Some(patterns.escaped.captures(near)?.get(1)?.as_bytes().to_vec()))
}

/// The counts of a hunk's header, `@@ -a[,b] +c[,d] @@`: old lines, new lines, the new file's first line
fn hunk(line: &[u8]) -> Option<(u64, u64, u64)> {
    let text = std::str::from_utf8(line).ok().or_else(|| {
        line.split(|&b| b > 127)
            .next()
            .and_then(|a| std::str::from_utf8(a).ok())
    })?;
    let mut words = text.split(' ').skip(1);
    let range = |word: &str, sign: char| -> Option<(u64, u64)> {
        let word = word.strip_prefix(sign)?;
        match word.split_once(',') {
            Some((start, count)) => Some((start.parse().ok()?, count.parse().ok()?)),
            None => Some((word.parse().ok()?, 1)),
        }
    };
    let (_, old) = range(words.next()?, '-')?;
    let (start, new) = range(words.next()?, '+')?;
    Some((old, new, start))
}

/// The secrets on the lines a diff adds (the diff `hook` asks git for), and what of it could not be read
pub fn scan(mut input: impl BufRead, allowed: &HashSet<String>) -> std::io::Result<Scan> {
    let mut scanner = Scanner {
        patterns: patterns(),
        allowed,
        out: Scan::default(),
        seen: HashSet::new(),
        file: String::new(),
        key: None,
    };
    let mut line = Vec::new();
    let mut goes_on = false;
    // The number of the added line being read, while its pieces come
    let mut adding: Option<u64> = None;
    // What the hunk still holds: old lines, new lines, and the number of the next new one
    let (mut old, mut new, mut at) = (0u64, 0u64, 0u64);
    while let Some(more) = next_chunk(&mut input, &mut line, goes_on)? {
        let continued = std::mem::replace(&mut goes_on, more);
        if continued {
            if let Some(number) = adding {
                scanner.added(number, &line, more);
            }
            continue;
        }
        adding = None;
        if old == 0 && new == 0 {
            if line.starts_with(b"+++ ") {
                scanner.file = named(&line[4..]);
            } else if line.starts_with(b"@@") {
                match hunk(&line) {
                    Some((o, n, start)) => (old, new, at) = (o, n, start),
                    None => scanner.unread("a part of its diff could not be followed"),
                }
                scanner.key = None;
            } else if line.starts_with(b"Binary files ") || line.starts_with(b"GIT binary patch") {
                scanner.file = named(&line);
                scanner.unread("git gave no text for it");
            }
            continue;
        }
        match line.first() {
            Some(b'-') => old = old.saturating_sub(1),
            // A context line, an empty one with diff.suppressBlankEmpty
            Some(b' ') | None => {
                old = old.saturating_sub(1);
                new = new.saturating_sub(1);
                at += 1;
            }
            Some(b'+') => {
                scanner.seen.clear();
                let number = at;
                new = new.saturating_sub(1);
                at += 1;
                if number == 1 {
                    let first = &line[1..];
                    if ARCHIVES.iter().any(|magic| first.starts_with(magic)) {
                        scanner.unread("compressed, so what is inside was not looked at");
                    } else if first == b"version https://git-lfs.github.com/spec/v1" {
                        scanner.unread("kept by Git LFS, which sends its content elsewhere");
                    }
                }
                adding = Some(number);
                scanner.added(number, &line[1..], more);
            }
            // "\ No newline at end of file"
            Some(b'\\') => {}
            _ => {
                scanner.unread("a part of its diff could not be followed");
                (old, new) = (0, 0);
            }
        }
    }
    if old != 0 || new != 0 {
        scanner.unread("its diff ended early");
    }
    Ok(scanner.out)
}

fn allow_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".config")))?;
    Some(base.join("amethystora/dev/secrets-allowed"))
}

fn allowed() -> HashSet<String> {
    let mut text = String::new();
    if let Some(file) = allow_file()
        .filter(|path| path.is_file())
        .and_then(|path| std::fs::File::open(path).ok())
    {
        let _ = file.take(ALLOWED_BYTES).read_to_string(&mut text);
    }
    text.lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|word| word.len() == 64 && word.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
        .collect()
}

/// gitleaks on the PATH, from a folder named whole and outside the repository, so that a repository cannot bring its own
fn gitleaks(top: Option<&Path>) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|folder| folder.is_absolute() && top.is_none_or(|top| !folder.starts_with(top)))
        .map(|folder| folder.join("gitleaks"))
        .find(|candidate| candidate.is_file())
}

/// Whether gitleaks found something too, its report (redacted) printed
fn second_look(out: &mut impl Write) -> bool {
    let top = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .stderr(Stdio::null())
        .output()
        .ok()
        .map(|done| PathBuf::from(String::from_utf8_lossy(&done.stdout).trim_end_matches('\n')));
    let Some(program) = gitleaks(top.as_deref()) else {
        return false;
    };
    let done = Command::new("timeout")
        .arg("60")
        .arg(program)
        .args([
            "git",
            "--pre-commit",
            "--staged",
            "--redact",
            "--no-banner",
            "--no-color",
            "--verbose",
            "--exit-code",
            "42",
        ])
        .stdin(Stdio::null())
        .output();
    match done {
        Ok(done) if done.status.code() == Some(42) => {
            let report: String = String::from_utf8_lossy(&done.stdout)
                .chars()
                .filter(|c| !c.is_control() || *c == '\n')
                .take(8000)
                .collect();
            let _ = writeln!(out, "amethystora: gitleaks found something too:\n{report}");
            true
        }
        Ok(done) if done.status.success() => false,
        _ => {
            let _ = writeln!(
                out,
                "amethystora: gitleaks could not run; only the image's own patterns looked"
            );
            false
        }
    }
}

fn say(out: &mut impl Write, found: &[Finding], count: usize) {
    let _ = writeln!(
        out,
        "amethystora: this commit adds what looks like a secret, so it was stopped:"
    );
    for finding in found {
        let _ = writeln!(out, "  {}:{}  {}", finding.file, finding.line, finding.kind);
        let _ = writeln!(out, "      not a secret? ame dev secrets allow {}", finding.hash);
    }
    if count > found.len() {
        let _ = writeln!(out, "  and {} more", count - found.len());
    }
    let _ = writeln!(
        out,
        "Take it out of the file and keep it in the Vault: ame vault password add NAME asks for the value, and"
    );
    let _ = writeln!(
        out,
        "ame vault run NAME -- COMMAND hands it to your program as a variable, never to a file."
    );
    let _ = writeln!(
        out,
        "To commit anyway: git commit --no-verify (or put {MARKER} on the line)"
    );
}

/// git, with replace refs off: they would show another blob or commit than the one that is committed
fn git() -> Command {
    let mut command = Command::new("git");
    command.args(["--no-replace-objects", "-c", "core.quotePath=false"]);
    command
}

/// The staged files larger than LARGE, by the path git has for them. Empty when git cannot say: the diff then reads all
fn too_large() -> Vec<Vec<u8>> {
    let listed = git()
        .args([
            "diff",
            "--cached",
            "--raw",
            "-z",
            "--no-renames",
            "--no-abbrev",
            "--no-relative",
            "--diff-filter=AMT",
        ])
        .stderr(Stdio::null())
        .output();
    let Ok(listed) = listed else { return Vec::new() };
    // ":100644 100644 OLD NEW M", a NUL, the path, a NUL
    let mut fields = listed.stdout.split(|&byte| byte == 0);
    let mut staged: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    while let (Some(about), Some(path)) = (fields.next(), fields.next()) {
        let words: Vec<&[u8]> = about.split(|&byte| byte == b' ').collect();
        // A submodule's entry is a commit of another repository, not a file
        if words.len() >= 4 && words[1] != b"160000" {
            staged.push((words[3].to_vec(), path.to_vec()));
        }
    }
    if staged.is_empty() {
        return Vec::new();
    }
    let asked: Vec<u8> = staged
        .iter()
        .flat_map(|(id, _)| id.iter().copied().chain(*b"\n"))
        .collect();
    let child = git()
        .args(["cat-file", "--batch-check=%(objectsize)"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return Vec::new() };
    let writer = child
        .stdin
        .take()
        .map(|mut input| std::thread::spawn(move || input.write_all(&asked)));
    let answered = child.wait_with_output();
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    let Ok(answered) = answered else { return Vec::new() };
    String::from_utf8_lossy(&answered.stdout)
        .lines()
        .zip(staged)
        .filter(|(size, _)| size.parse::<u64>().is_ok_and(|size| size > LARGE))
        .map(|(_, (_, path))| path)
        .collect()
}

/// The added lines of what is staged, as text, whatever the repository's settings and attributes say
fn diff(large: &[Vec<u8>]) -> Command {
    let mut command = git();
    command.args([
        "-c",
        "diff.suppressBlankEmpty=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "diff",
        "--cached",
        // binary and -diff attributes, core.bigFileThreshold and NUL bytes hide nothing
        "--text",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--unified=0",
        "--inter-hunk-context=0",
        "--submodule=short",
        "--no-relative",
        // Renames and no copies, whatever diff.renames says
        "--find-renames",
        // diff.orderFile naming a file that is not there would fail the diff
        "-O/dev/null",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--diff-filter=ACMRT",
    ]);
    if !large.is_empty() {
        command.args(["--", ":(top)"]);
        for path in large {
            let mut spec = b":(top,exclude,literal)".to_vec();
            spec.extend_from_slice(path);
            command.arg(std::ffi::OsString::from_vec(spec));
        }
    }
    command
}

/// The pre-commit hook: exit 1 stops the commit
pub fn hook() -> ExitCode {
    let mut err = std::io::stderr().lock();
    let large = too_large();
    let child = diff(&large).stdin(Stdio::null()).stdout(Stdio::piped()).spawn();
    let scanned = child.and_then(|mut child| {
        let out = child.stdout.take().ok_or_else(|| std::io::Error::other("no output"))?;
        let mut scanned = scan(BufReader::with_capacity(1 << 16, out), &allowed())?;
        // What was found before git gave up still stops the commit
        if !child.wait()?.success() {
            scanned.unread.push("the rest of the commit: git diff failed".into());
        }
        Ok(scanned)
    });
    let mut scanned = match scanned {
        Ok(scanned) => scanned,
        Err(error) => {
            let _ = writeln!(
                err,
                "amethystora: the commit could not be looked at for secrets ({error}); it goes through unchecked"
            );
            return ExitCode::SUCCESS;
        }
    };
    for path in &large {
        let said = format!("{}: larger than {} MiB", named(path), LARGE >> 20);
        scanned.unread.push(said);
    }
    if scanned.count > 0 {
        say(&mut err, &scanned.found, scanned.count);
    }
    if !scanned.unread.is_empty() {
        let _ = writeln!(err, "amethystora: not looked at for secrets:");
        for unread in &scanned.unread {
            let _ = writeln!(err, "  {unread}");
        }
    }
    let leaked = second_look(&mut err);
    if scanned.count > 0 || leaked {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::diff as diff_of;
    use super::*;

    /// Made here, so that no file of the repository holds anything that looks like a real one
    fn fake(prefix: &str, length: usize) -> String {
        let alphabet = "aB3dE6gH9jKmN0pQrStUvWxYz";
        format!("{prefix}{}", alphabet.chars().cycle().take(length).collect::<String>())
    }

    fn diff(file: &str, lines: &[&str]) -> String {
        let added: String = lines.iter().map(|line| format!("+{line}\n")).collect();
        format!(
            "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -0,0 +1,{} @@\n{added}",
            lines.len()
        )
    }

    fn found(text: &str) -> Vec<Finding> {
        scan(text.as_bytes(), &HashSet::new()).unwrap().found
    }

    fn unread(text: &[u8]) -> Vec<String> {
        scan(text, &HashSet::new()).unwrap().unread
    }

    #[test]
    fn each_provider_key_is_named_with_its_line() {
        let cases: &[(&str, String)] = &[
            ("GitHub token", fake(&["gh", "p_"].concat(), 36)),
            ("GitHub token", fake(&["github", "_pat_"].concat(), 82)),
            ("GitLab token", fake(&["glp", "at-"].concat(), 20)),
            (
                "AWS access key",
                format!("{}{}", ["AK", "IA"].concat(), "Q7ZJ2N4M8P1R6T3V"),
            ),
            ("Stripe key", fake(&["sk_", "live_"].concat(), 24)),
            ("Google API key", fake(&["AI", "za"].concat(), 35)),
            ("OpenAI key", fake(&["sk-", "proj-"].concat(), 48)),
            ("npm token", fake(&["np", "m_"].concat(), 36)),
            ("Hugging Face token", fake(&["h", "f_"].concat(), 34)),
            (
                "AWS access key",
                format!("{}{}", ["AS", "IA"].concat(), "Q7ZJ2N4M8P1R6T3V"),
            ),
            ("GitLab token", fake(&["gl", "rt-"].concat(), 20)),
            ("GitLab token", fake(&["gl", "dt-"].concat(), 20)),
            (
                "Slack token",
                format!("{}{}", ["xo", "xb-"].concat(), "123456789012-abcdefghijKL"),
            ),
            (
                "Slack webhook",
                format!(
                    "https://{}/services/T01234567/B01234567/{}",
                    ["hooks.", "slack.com"].concat(),
                    fake("", 24)
                ),
            ),
            ("Stripe key", fake(&["rk_", "live_"].concat(), 24)),
            ("Google client secret", fake(&["GOC", "SPX-"].concat(), 28)),
            ("OpenAI key", fake(&["sk-", "svcacct-"].concat(), 48)),
            ("Anthropic key", fake(&["sk-", "ant-api03-"].concat(), 90)),
            ("PyPI token", fake(&["pypi-", "AgEIcHlwaS5vcmc"].concat(), 60)),
            (
                "SendGrid key",
                format!("{}{}.{}", ["S", "G."].concat(), fake("", 22), fake("", 43)),
            ),
            (
                "DigitalOcean token",
                format!("{}{}", ["do", "p_v1_"].concat(), "0123456789abcdef".repeat(4)),
            ),
            (
                "Telegram bot token",
                format!("123456789:{}{}", ["A", "A"].concat(), fake("", 33)),
            ),
            (
                "age secret key",
                format!("{}{}", ["AGE-SECRET-", "KEY-1"].concat(), "Q".repeat(58)),
            ),
        ];
        for (kind, value) in cases {
            let text = diff("a/b.py", &["x = 1", &format!("TOKEN = \"{value}\"")]);
            let found = found(&text);
            assert_eq!(found.len(), 1, "{kind}: {found:?}");
            assert_eq!(
                (found[0].kind, found[0].file.as_str(), found[0].line),
                (*kind, "a/b.py", 2)
            );
        }
    }

    #[test]
    fn a_private_key_needs_its_body() {
        let header = ["-----BEGIN ", "OPENSSH PRIVATE KEY-----"].concat();
        assert!(
            found(&diff(
                "parser.py",
                &[&format!("HEADER = \"{header}\""), "if line == HEADER:"]
            ))
            .is_empty()
        );
        let body = fake("", 70);
        let text = diff("id", &[&header, &body, "-----END"]);
        let got = found(&text);
        assert_eq!((got.len(), got[0].line, got[0].kind), (1, 1, "private key"));
        // All on one line, as in a .env or JSON
        let inline = format!("KEY=\"{header}\\n{body}\\n\"");
        assert_eq!(found(&diff(".env", &[&inline])).len(), 1);
    }

    #[test]
    fn a_header_in_a_compiled_program_is_no_key() {
        let header = ["-----BEGIN ", "OPENSSH PRIVATE KEY-----"].concat();
        let name = fake("", 40);
        // Its strings, NUL between each: on the header's line, and on the lines after it
        assert!(found(&diff("ssh", &[&format!("{header}\0{name}\0{name}")])).is_empty());
        assert!(
            found(&diff(
                "ssh",
                &[&header, &format!("\0{name}\0"), &format!("error in {name}")]
            ))
            .is_empty()
        );
        // In source, in quotes or a comment, it is still one
        for body in [format!("    \"{name}\\n\" +"), format!("# {name}"), format!("  {name}")] {
            assert_eq!(found(&diff("k.py", &[&header, &body])).len(), 1, "{body}");
        }
    }

    #[test]
    fn words_and_published_examples_pass() {
        let text = diff(
            "README.md",
            &[
                "AKIAIOSFODNN7EXAMPLE",
                "ghp_short",
                "sk-abc",
                "the npm_config_cache variable",
                "secret = os.environ['TOKEN']",
                "password: ${{ secrets.PASSWORD }}",
            ],
        );
        assert!(found(&text).is_empty(), "{:?}", found(&text));
    }

    #[test]
    fn a_marker_or_an_allowed_hash_passes() {
        let value = fake(&["gh", "p_"].concat(), 36);
        assert!(found(&diff("t", &[&format!("k = '{value}'  # {MARKER}")])).is_empty());
        let text = diff("t", &[&value]);
        let hash = found(&text)[0].hash.clone();
        assert!(scan(text.as_bytes(), &HashSet::from([hash])).unwrap().found.is_empty());
    }

    #[test]
    fn only_added_lines_count_and_headers_are_not_lines() {
        let value = fake(&["gh", "p_"].concat(), 36);
        let text = format!(
            "diff --git a/t b/t\n--- a/t\n+++ b/t\n@@ -1 +1,0 @@\n-{value}\n@@ -5,0 +5 @@ def x():\n+fine\n\
                            diff --git a/u b/u\n--- /dev/null\n+++ \"b/u\\t.txt\"\n@@ -0,0 +1,2 @@\n+++ {value}\n+{value}\n\\ No newline at end of file\n"
        );
        let got = found(&text);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!((got[0].line, got[1].line), (1, 2));
        assert!(got[0].file.starts_with('u'), "{}", got[0].file);
        assert!(!got[0].file.chars().any(char::is_control));
    }

    #[test]
    fn every_piece_of_a_very_long_line_is_read() {
        let value = fake(&["gh", "p_"].concat(), 36);
        // Far past the first piece, across the edge of two, and at the very end
        for before in [LINE + 100, LINE - 2 - 20, LINE - 2 - OVERLAP - 10, 3 * LINE + 7] {
            let long = format!("{} {value} {}", "a".repeat(before), "b".repeat(100));
            let got = scan(diff("min.js", &[&long, &value]).as_bytes(), &HashSet::new()).unwrap();
            assert_eq!(got.count, 2, "{before}: {:?}", got.found);
            assert_eq!((got.found[0].line, got.found[1].line), (1, 2), "{before}");
            assert_eq!(got.found[0].hash, got.found[1].hash, "{before}: cut in two");
            assert!(got.unread.is_empty(), "{:?}", got.unread);
        }
    }

    #[test]
    fn utf16_text_and_a_blank_context_line_hide_nothing() {
        let value = fake(&["gh", "p_"].concat(), 36);
        let wide: String = value.chars().flat_map(|c| [c, '\0']).collect();
        assert_eq!(found(&diff("w.txt", &[&wide])).len(), 1);
        // Seen both as it is and without its NULs: said once
        assert_eq!(found(&diff("w.txt", &[&format!("\0{value}")])).len(), 1);
        let text = format!("+++ b/t\n@@ -1,1 +1,2 @@\n\n+{value}\n");
        assert_eq!(found(&text).len(), 1);
    }

    #[test]
    fn what_cannot_be_read_is_named() {
        let lfs = diff(
            "a.bin",
            &["version https://git-lfs.github.com/spec/v1", "oid sha256:0", "size 1"],
        );
        assert!(unread(lfs.as_bytes())[0].starts_with("a.bin: kept by Git LFS"));
        assert!(unread(b"+++ b/a.zip\n@@ -0,0 +1 @@\n+PK\x03\x04rest\n")[0].starts_with("a.zip: compressed"));
        assert_eq!(unread(b"Binary files /dev/null and b/k.pem differ\n").len(), 1);
        assert_eq!(unread(b"+++ b/t\n@@ -x +y @@\n+a\n").len(), 1);
        assert_eq!(unread(b"+++ b/t\n@@ -0,0 +1,3 @@\n+a\n").len(), 1);
        assert_eq!(unread(b"+++ b/t\n@@ -0,0 +1,2 @@\n+a\nrubbish\n").len(), 1);
        assert!(unread(diff("t", &["x = 1"]).as_bytes()).is_empty());
    }

    #[test]
    fn the_diff_is_asked_for_as_text_with_the_repositorys_settings_pinned() {
        let command = diff_of(&[b"big\nfile".to_vec()]);
        let args: Vec<_> = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        for wanted in [
            "--no-replace-objects",
            "--text",
            "--no-ext-diff",
            "--no-textconv",
            ":(top,exclude,literal)big\nfile",
        ] {
            assert!(args.iter().any(|arg| arg == wanted), "{wanted}: {args:?}");
        }
    }

    #[test]
    fn garbage_is_read_without_trouble() {
        for text in [
            "",
            "@@",
            "@@ -x +y @@\n+a",
            "+++\n@@ -0,0 +1,999999999999999999999 @@\n+a",
            "\u{0}\u{1}\n@@ -1 +1 @@\nrubbish\n",
        ] {
            assert!(found(text).is_empty());
        }
    }

    #[test]
    fn many_findings_are_counted_past_the_ones_said() {
        let value = fake(&["gh", "p_"].concat(), 36);
        let lines: Vec<&str> = std::iter::repeat_n(value.as_str(), SAID + 5).collect();
        let got = scan(diff("t", &lines).as_bytes(), &HashSet::new()).unwrap();
        assert_eq!((got.found.len(), got.count), (SAID, SAID + 5));
    }
}
