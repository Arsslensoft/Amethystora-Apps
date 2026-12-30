//! What the agent may never run, whoever allows it: the tools refuse it before a terminal opens, and the root
//! helper refuses it again as root. The agent names such a command, and the user runs it.
//!
//! An argument vector is judged as it is, so a program that would run another one out of sight of this list
//! (a shell, an interpreter given code, a wrapper such as env or systemd-run) is refused too: the agent runs
//! each step as a command of its own instead.

/// Commands of `ame security` the agent may hand over: those that read, and those that turn protection on.
/// Anything that loosens it or sends something away is the user's to run.
const SECURITY_READS: &[&str] =
    &["status", "events", "apps", "connections", "addresses", "audit", "home-networks", "sends", "advisories",
    // What only reads this computer's own settings and lists, asked with nothing more
    "wifi", "trust", "proxy", "checks", "coverage", "erase", "inspect"];
/// Why the freeze guard's key is not the agent's, by its command and by its signal
const RESCUE_KEY: &str = "the rescue key pauses an app, then force quits it, and may end the session: the user presses it";
/// Switches whose `on` tightens what the image enforces or adds a watch
const SECURITY_ON: &[&str] = &[
    "adapter-hold", "app-sandbox", "audit-locked", "block-automount", "block-bluetooth", "block-user-extensions", "block-webcam",
    "block-xwayland", "blocked-modules", "bluetooth-privacy", "brew-attestations", "browser", "failed-logins", "firewall",
    "firewall-away", "firewire", "flathub-verified", "flatpak-password", "ipv6-privacy", "known-hosts", "locked-poweroff",
    "lockout", "lookalike", "mac", "network-daemons", "network-time", "no-coredumps", "noexec-temp", "package-cooldown", "pin-router",
    "plugin-approval", "ransomware", "signed-updates", "ssh-settings", "time", "tunnel", "usb", "virtual-input", "vpn-routes",
    "vscodium-extensions", "walk-away", "while-away",
];

/// Programs that run other code the list cannot see
const RUNNERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "busybox", "env", "xargs", "nohup", "setsid", "timeout",
    "nice", "ionice", "chroot", "systemd-run", "run0", "runuser", "setpriv", "unshare", "nsenter", "flock", "stdbuf",
    "script", "sudo", "su", "pkexec", "doas", "watch", "parallel", "expect", "tmux", "screen", "eval", "exec", "strace",
    "gdb", "ltrace",
    // ...and util-linux's and others' wrappers, which run the command they are given as they are given it
    "setarch", "linux32", "linux64", "chrt", "taskset", "prlimit", "time", "capsh", "fakeroot", "dbus-run-session",
    "daemonize", "start-stop-daemon", "valgrind", "catchsegv", "perf", "rr", "amethystora-dev-rr",
    // ...and those the audit of 2026-12-23 (A-2) found in the image, which run their operand the same way
    "systemd-inhibit", "systemd-cat", "systemd-socket-activate", "runcon", "sg", "ssh-agent", "command", "kitty", "kitten",
    "unbuffer", "dbus-launch", "numactl", "choom", "uclampset", "scriptlive", "ld.so",
    // ...setarch's other names, and more of the same kind by their documentation (none run here)
    "x86_64", "i386", "uname26", "systemd-pty-forward", "gamemoderun", "pw-jack", "padsp", "waypipe", "ptyxis", "xdg-terminal-exec",
    "trace-cmd", "rbash",
    // ...and these of util-linux, kbd and podman in the image (seen there 2026-12-23), by their manual pages
    "enosys", "setpgid", "pipesz", "coresched", "openvt", "catatonit",
];
/// The shells among them, refused wherever in a command line they are given their commands as text
const SHELLS: &[&str] = &["sh", "bash", "rbash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "busybox"];
/// Programs that never run a word of their line as a program: the words after their name are names they look for, so a
/// shell's or an interpreter's name among them, with an option behind it, is not a command (find . -name node -type d,
/// grep -n bash -r /etc, journalctl -t node -e). find's own -exec is refused by its rule below
const READERS: &[&str] = &[
    "find", "grep", "egrep", "fgrep", "rg", "journalctl", "pgrep", "pkill", "ps", "ls", "rpm", "cat", "head", "tail", "stat", "file", "wc",
    "du", "which", "whereis", "locate", "ausearch",
];
/// Interpreters, refused when given code on the command line rather than a file
const INTERPRETERS: &[&str] = &["python", "python3", "perl", "ruby", "node", "lua", "php", "awk", "gawk", "osascript", "gjs"];
/// ...of which these take their program as their first word, not after an option: refused unless it comes from a file (-f)
const AWKS: &[&str] = &["awk", "gawk", "mawk", "nawk"];
/// Programs that run a command inside a container or another machine, where nothing of it is seen: the root helper refuses them
const ELSEWHERE: &[&str] = &[
    "podman", "docker", "nerdctl", "toolbox", "distrobox", "distrobox-enter", "systemd-nspawn", "machinectl", "flatpak-spawn",
    "bwrap", "firejail", "incus", "lxc", "lxc-attach", "lxc-execute", "ssh",
];
/// git's settings that name a program git runs: given with -c, they run whatever they say (an alias that starts with `!` too)
const GIT_RUNS: &[&str] = &[
    "core.pager", "core.editor", "core.sshcommand", "core.fsmonitor", "core.hookspath", "core.askpass", "core.gitproxy",
    "sequence.editor", "diff.external", "gpg.program", "gpg.ssh.program", "gpg.x509.program", "interactive.difffilter",
    "uploadpack.packobjectshook", "safe.directory",
];

/// Paths no command of the agent's may name: who may become root, the agent's own lock, the duress
/// feature's files, the notes, and the Vault
const PATHS: &[&str] = &[
    "/etc/sudoers", "/etc/polkit-1", "/usr/share/polkit-1", "/etc/amethystora/agent.conf", "/etc/pam.d", "/etc/authselect",
    "/etc/security", "amethystora-notes", "/etc/shadow", "/etc/gshadow", "text-shortcuts.json", "amethystora-boot-guard",
    "/var/lib/amethystora/boot-guard",
    // How the machine starts: the image's kernel arguments on an update, and the record of what it synced
    "amethystora-kargs", "/run/amethystora/kargs.json", "/run/ostree/staged-deployment",
    // The guard's two levers in /boot, which reach the same place without its name: its count and the file it writes
    "ame_boot_tries", "/boot/grub2/custom.cfg", "/boot/grub2/grubenv",
    // What runs before Linux to put the processor's clocks right: its helper, its state and its switch in grubenv
    "amethystora-clock-sync", "/var/lib/amethystora/clock-sync", "ame_clock",
    // The Vault (plans/done/PLAN-vault.md): its programs and units, its socket and its files, in any spelling that names them
    "amethystora-vault", "org.amethystora.vault", "/run/amethystora/vault", "/var/lib/amethystora/vault",
    // The safe room: only the person opens one, brings a file in or takes what it read
    "amethystora-safe-room",
    // Ask before connect: its service, its rules and the program that takes one back. Only the person answers it
    "amethystora-outbound", "/var/lib/amethystora/outbound", "/run/amethystora-outbound",
    // ...and its helpers for git and docker, which hand a password to whoever asks while the vault is open
    "git-credential-amethystora", "docker-credential-amethystora",
    // Erasing a drive, and freezing what is on the machine (which reads every account's and, asked to, memory), are a person's
    "amethystora-erase", "amethystora-freeze",
    // The plugin system's root helper and its polkit actions, in any spelling (plans/done/PLAN-plugins.md): installing and widening are a person's
    "amethystora-plugin-root", "org.amethystora.plugins",
    // A plugin's change goes through the agent's tools without the agent's level (the plugin host asks, for what the plugin was granted):
    // the agent changes a setting with its own change tool, which its level and the person decide
    "plugin-change",
    // Move to this computer (R7-25) and Bring everything from your old computer (R7-48) copy a person's folders between machines: only the person starts them
    "amethystora-move", "amethystora-bring-over",
    // The backup to another computer and the recovery key (R7-35, R7-55): the keys, the pairing and the way back from nothing are the person's alone
    "amethystora-backup-secret", "amethystora-backup-recovery", "amethystora-backup-pair", "amethystora-backup-store", "amethystora-backup-other",
    "amethystora-start-from-backup", "backup-other/", "backup-store/",
    // Which account of an agent a project goes through, and the sandbox that holds it (plans/done/PLAN-agent-accounts.md,
    // plans/done/PLAN-agent-sandbox.md): the person's two maps, the profiles' folders and the shells' hook, in any spelling
    "agent-profiles.json", "agent-sandbox.json", "amethystora/agent-profiles", "amethystora/agent-hook",
    // The homes of its containers, each with a login in it
    "volumes/amethystora-agent-",
    // Pulling the key powers the computer off or locks it, and its helper and unit say so by name: the person chooses the device and the mode
    "amethystora-pull-key",
    // Lab devices' rules, shipped and copied: only the person copies them (the helper by its own name is judged in refusal())
    "70-amethystora-lab-devices", "usr/share/amethystora/lab-devices",
    // The flag that holds package installs (ame dev install-guard): deleting it turns the hold off, in any spelling
    "amethystora/install-guard",
    // What the snapshots and the backup leave out: taking a folder out of either loosens what keeps it, so only the person
    // does it (`ame security ransomware exclude list` and `ame backup exclude list` read, and pass). How often the snapshots
    // are taken is the same kind of choice (`ame security ransomware frequency` with no value reads, and passes), and so is
    // where they are kept: the folder or drive, the rule that keeps that drive the system's, and those waiting to be sent
    "amethystora-snapshot-exclude", "/etc/amethystora/snapshot-excludes", "amethystora-backup-exclude", "amethystora/backup-excludes",
    "amethystora-snapshot-settings", "amethystora-home-snapshot.timer.d", "amethystora/snapshot-location", "60-amethystora-snapshot-drive",
    ".snapshots-sending",
    // The trackers let through, and the browsers' level against fingerprinting: ame security anti-fingerprint writes both. The link
    // that sends the blocked names to their answer, and its list: without either every tracker resolves
    "/etc/amethystora/anti-fingerprint-", "/etc/amethystora/browser-fingerprint", "amethyst-af0", "/run/amethystora-dns-block",
];

/// The helpers of `ame security` and the words of the recipe each one runs, so that both are judged alike
const SECURITY_HELPERS: &[(&str, &[&str])] = &[
    ("amethystora-network", &["network"]),
    ("amethystora-network-check", &["network", "check"]),
    ("amethystora-network-drill", &["network", "drill"]),
    ("amethystora-evidence-record", &["record"]),
    ("amethystora-drill", &["drill"]),
    ("amethystora-verify", &["verify"]),
    ("amethystora-test-browser", &["test-browser"]),
    ("amethystora-sec-capture", &["capture"]),
    ("amethystora-sec-watch-run", &["watch-run"]),
    ("amethystora-sec-dissect", &["dissect"]),
    ("amethystora-coverage", &["coverage"]),
    ("amethystora-advisories", &["advisories"]),
    ("amethystora-while-away", &["while-away"]),
];

/// Whether these words given to a security helper loosen something; None for a program that is not one of them
fn helper_loosens(program: &str, args: &[String]) -> Option<bool> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let first = args.first().copied();
    Some(match program {
        // Its data switch is the person's both ways: browsers then say they are managed
        "amethystora-browser-policy" => args.iter().any(|word| matches!(*word, "off" | "allow" | "disallow")) || matches!(args.as_slice(), ["privacy", "on"]),
        "amethystora-ips" => args.contains(&"allow"),
        "amethystora-dns" => match args.as_slice() {
            ["off" | "pause", ..] => true,
            ["on", resolver, ..] => !matches!(*resolver, "quad9" | "mullvad" | "cloudflare" | "google"),
            _ => false,
        },
        "amethystora-mac" => first == Some("off"),
        "amethystora-private-folder" => !matches!(first, None | Some("status")),
        "amethystora-quarantine" => !matches!(first, None | Some("list")),
        // The level, the names blocked and whether a pause lasts may be read; the level is ame security anti-fingerprint's to set, and
        // letting a tracker through, or all of them for a while, is the person's
        "amethystora-anti-fingerprint" => !matches!(first, None | Some("status" | "list" | "paused")),
        "amethystora-dns-block-link" => !matches!(first, None | Some("effective-domains")),
        "amethystora-ssh-codes" => !matches!(first, None | Some("status")),
        _ => return None,
    })
}

/// The services that protect this computer, by how their units' names start
const PROTECTION_UNITS: &[&str] = &[
    "amethystora-net-guard", "amethystora-net-hold", "amethystora-tunnel", "amethystora-lookalike-hold", "amethystora-adapter-hold",
    "amethystora-security", "amethystora-dns", "amethystora-behaviour", "amethystora-ips", "amethystora-sensor", "amethystora-clamav",
    "amethystora-audit", "auditd", "audit-rules", "clamd", "clamav", "firewalld",
];

/// The variables that pick an agent's account or move its folders, which no command of the agent's may set in front of
/// another: an agent that starts another agent hands it its own profile by inheritance, and may not hand it another
const PROFILE_VARIABLES: &[&str] = &["CLAUDE_CONFIG_DIR", "CODEX_HOME", "AMETHYSTORA_AGENT_PROFILE", "AMETHYSTORA_AGENT_PROFILE_PIN"];

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The image's entry justfile, whose `alias OLD := group::recipe` lines keep the names the recipes had under ujust: each runs
/// the recipe it names, and so is judged as that recipe. Read from the image itself, never from a path a caller could choose
const ENTRY: &str = "/usr/share/amethystora/just/00-entry.just";

#[cfg(not(test))]
fn entry_path() -> std::path::PathBuf {
    std::path::PathBuf::from(ENTRY)
}

/// The tests read the checkout's: AMETHYSTORA_ROOT, as the apps layer sets it, or the repository the crate is in
#[cfg(test)]
fn entry_path() -> std::path::PathBuf {
    std::env::var_os("AMETHYSTORA_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../system_files/shared"))
        .join(ENTRY.trim_start_matches('/'))
}

/// ame's old names, each with the words of the recipe it runs, or None when the image's entry file cannot be read
fn aliases() -> Option<&'static [(String, Vec<String>)]> {
    static ALIASES: std::sync::OnceLock<Option<Vec<(String, Vec<String>)>>> = std::sync::OnceLock::new();
    ALIASES
        .get_or_init(|| {
            let text = std::fs::read_to_string(entry_path()).ok()?;
            Some(
                text.lines()
                    .filter_map(|line| {
                        let (name, target) = line.trim().strip_prefix("alias ")?.split_once(":=")?;
                        let words = target.trim().split("::").filter(|part| !part.is_empty()).map(str::to_lowercase).collect();
                        Some((name.trim().to_lowercase(), words))
                    })
                    .collect(),
            )
        })
        .as_deref()
}

/// A word as the kernel may read it as a path: itself, what follows an `=` (`of=/etc/x`, `--target-directory=etc`), each with
/// `//` and `/./` taken out and `..` gone back over, from `/`, where the root helper runs its commands. Only a word with a `/` in
/// it gets the other spellings
fn spellings(arg: &str) -> Vec<String> {
    let mut out = vec![arg.to_string()];
    for part in [Some(arg), arg.split_once('=').map(|(_, value)| value)].into_iter().flatten() {
        if part.contains('/') {
            out.push(lexical(part));
        }
    }
    out
}

fn lexical(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    let mut out = format!("/{}", parts.join("/"));
    if path.ends_with('/') && out != "/" {
        out.push('/');
    }
    out
}

/// The never list's path it names, in any of its spellings
fn named_path<'a>(words: impl IntoIterator<Item = &'a str>) -> Option<&'static str> {
    // The freeze guard is another program, whose name goes on from amethystora-freeze's: it has a rule of its own (RESCUE_KEY)
    let spelled: Vec<String> = words.into_iter().flat_map(spellings).map(|word| word.replace("amethystora-freeze-guard", "freeze-guard")).collect();
    PATHS.iter().copied().find(|path| spelled.iter().any(|word| word.contains(path)))
}

/// Why `argv` is refused, or None when it may be handed over
pub fn refusal(argv: &[String]) -> Option<String> {
    let Some(first) = argv.first() else {
        return Some("there is nothing to run".into());
    };
    let program = base(first);
    let lower: Vec<String> = argv.iter().map(|arg| arg.to_lowercase()).collect();
    if lower.iter().any(|arg| arg.contains("duress")) {
        return Some("it is about the duress feature, which is the user's alone".into());
    }
    // Text shortcuts look at what the person types: their switch (gsettings, dconf), and their helper by its own name,
    // are the user's, however the command spells them
    if lower.iter().any(|arg| TYPING.iter().any(|name| arg.contains(name))) {
        return Some("text shortcuts look at what is typed, and their texts are the user's own writing: the user changes them".into());
    }
    if let Some(path) = named_path(argv.iter().map(String::as_str)) {
        return Some(format!("it names {path}, which the agent may never change"));
    }
    if program.starts_with("amethystora-agent") {
        return Some("the agent may not run its own tools or change its own lock or root mode".into());
    }
    // The shells' own switch (agent-profile NAME, in a hooked shell or a terminal of `ame agent profile terminal`); alone it
    // only says which, as `ame agent profile which` does
    if program == "agent-profile" && argv.len() > 1 {
        return Some("which of the agent's accounts a shell is on is the user's: the agent may not switch it".into());
    }
    if argv.iter().any(|arg| PROFILE_VARIABLES.iter().any(|name| arg.starts_with(&format!("{name}=")))) {
        return Some("which of the agent's accounts a command runs on is the user's: the agent may not pick or move it".into());
    }
    // What changed's Undo is the person's button: it rolls back by an id they cannot read, and may roll the system back
    if program == "amethystora-changes" && argv.get(1).map(String::as_str) != Some("list") {
        return Some("Undo in the Help window is the user's own button; the agent undoes its changes with the undo tool".into());
    }
    // The dynamic loader runs the program it is given (ld-linux-x86-64.so.2 PROGRAM ARGS)
    if RUNNERS.contains(&program) || (program.starts_with("ld-") && program.contains(".so")) {
        return Some(format!("{program} would run other commands out of sight; run each command on its own"));
    }
    // No list of the programs that run the rest of their line is whole (audit 2026-12-23, A-2): a shell or an interpreter
    // given its commands as text is refused wherever in the line it stands, whatever stands before it. Not behind a
    // program that only looks for the names it is given
    if !READERS.contains(&program) {
        for (at, word) in argv.iter().enumerate().skip(1) {
            if let Some(why) = program_word(word).and_then(|name| own_text(name, &argv[at + 1..])) {
                return Some(why);
            }
        }
    }
    let interpreter = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if let Some(why) = own_text(program, &argv[1..]) {
        return Some(why);
    }
    // ...and, as before that audit, the letter of a code option anywhere on an interpreter's line, a script's own -c with it
    if (INTERPRETERS.contains(&program) || INTERPRETERS.contains(&interpreter)) && argv.iter().skip(1).any(|arg| code_option(arg, false)) {
        return Some(format!("{program} given code on its command line runs out of sight; save it as a file the user can read"));
    }
    if (AWKS.contains(&program) || AWKS.contains(&interpreter))
        && !argv.iter().skip(1).any(|arg| arg == "-f" || arg.starts_with("--file") || (arg.starts_with("-f") && !arg.starts_with("--")))
    {
        return Some(format!("{program}'s program on its command line can run other commands (system()); save it as a file and give it with -f"));
    }
    // find runs a command of its own for each file it finds
    if program == "find" && argv.iter().skip(1).any(|arg| matches!(arg.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")) {
        return Some("find -exec runs another command out of sight; find the files, then run each command on its own".into());
    }
    if program == "git" {
        if let Some(why) = git_runs(&argv[1..]) {
            return Some(why);
        }
    }
    // Programs that are no wrappers and still take a command to run in one of their options or words (audit 2026-12-23,
    // A-2: each by its documentation; the list is not whole, and what a word's own text does is not seen)
    if let Some(what) = runs_a_command(program, argv) {
        return Some(format!("{what} runs another command out of sight; run each command on its own"));
    }
    if matches!(program, "visudo" | "passwd" | "chpasswd" | "usermod" | "gpasswd" | "useradd" | "groupmod" | "authselect" | "cryptsetup") {
        return Some(format!("{program} changes who may log in or become root, or a disk's keys: the user runs it"));
    }
    // git's own way to the same helpers: `git credential fill` prints a stored password
    if program == "git" && git_subcommand(&argv[1..]) == Some("credential") {
        return Some("git credential prints a stored password, which the agent may never read".into());
    }
    if program == "restic" && argv.iter().any(|arg| matches!(arg.as_str(), "forget" | "prune" | "key" | "rewrite")) {
        return Some("it deletes from the backup, which nothing on this machine does".into());
    }
    if btrfs_is(program, argv, &["subvolume"], &["delete"]) {
        return Some("it deletes a subvolume, and with it maybe a snapshot".into());
    }
    // Lab devices' helper: giving the seat the probes, adapters and analysers is the person's; the root helper would otherwise run it
    if program == "amethystora-lab-devices" && !matches!(argv.get(1).map(String::as_str), Some("list" | "status" | "what")) {
        return Some("giving the person at the machine access to debug probes, serial adapters and analysers loosens a protection: the user turns it on".into());
    }
    if program == "amethystora-dev-install-guard" && argv[1..].iter().any(|arg| arg == "off" || arg.starts_with("--with-token")) {
        return Some("turning off the hold on package installs, and handing an install a secret, are the user's".into());
    }
    // The freeze guard takes a signal for a press of the rescue key (`ame system freeze-guard now`, below): not by its name, a part
    // of it or a pattern. Its number says nothing of whose it is, so `kill PID` is left to the person who is asked
    if matches!(program, "pkill" | "killall") || (program == "systemctl" && argv.iter().any(|arg| arg == "kill")) {
        let names_it = |arg: &String| {
            let part = arg.trim_end_matches(".service").trim_matches('*');
            !arg.starts_with('-') && (part.contains("freeze-guard") || part.contains("amethystora-fre") || "amethystora-freeze-guard".contains(part))
        };
        if argv[1..].iter().any(names_it) {
            return Some(RESCUE_KEY.into());
        }
    }
    if program == "amethystora-raid" && argv.get(1).map(String::as_str) != Some("status") {
        return Some("pools of disks are made, changed and erased only by the user, in a terminal".into());
    }
    if let Some(why) = erases_a_disk(program, argv) {
        return Some(why.into());
    }
    // Settings back as the image ships them (`ame system reset-settings`): what it would change and what a reset saved only read
    if program == "amethystora-reset-settings" && !matches!(argv.get(1).map(String::as_str), Some("list" | "saved")) {
        return Some("putting the settings back as the image ships them is the user's, in a terminal: the user runs it".into());
    }
    // The plugin commands that install, update or widen what a plugin may do are the person's, behind an administrator's approval
    // ...however it is started, by its name or as the file an interpreter is given
    if argv.iter().position(|a| base(a) == "amethystora-plugins").is_some_and(|at| matches!(argv.get(at + 1).map(String::as_str), Some("grant" | "unblock" | "add" | "update" | "rollback" | "dev" | "keep" | "open"))) {
        return Some("installing a plugin and widening what it may do are the user's, with an administrator's approval".into());
    }
    // The widgets' old name does the same: adding one of the image's plugins takes no administrator, so it is only ever the person's click
    if (program == "amethystora-widgets" && argv.get(1).map(String::as_str) == Some("add"))
        || argv.iter().position(|a| base(a) == "amethystora-plugins").is_some_and(|at| argv.get(at + 1).map(String::as_str) == Some("draft") && argv[at + 2..].iter().any(|a| a == "--by"))
    {
        return Some("adding a plugin is the user's, and the agent's drafts carry the agent's own mark: it does not choose it".into());
    }
    // Sharing the screen, or lending it to a second screen, lets another computer see it: the person at the machine turns it on,
    // by the helper's name, by GNOME's own tool, and by the recipes below
    // `grdctl status` alone: `status --show-credentials` prints the code
    if program == "amethystora-share-screen" && argv.get(1).map(String::as_str) != Some("status") {
        return Some("sharing the screen is the user's: it lets another computer see it".into());
    }
    // `ame dev`'s helpers by their own names, for what its words are refused for: a service pulls an image, runs a container and may
    // delete its data; the graphics card check fetches an image only with --pull or --deep. Listing and the ports only read
    if program == "amethystora-dev-services" && !matches!(argv.get(1).map(String::as_str), None | Some("list" | "ports")) {
        return Some("a development service pulls an image, runs a container and may delete its data: the user adds, starts, stops and removes it".into());
    }
    if program == "amethystora-docker-socket" && argv.get(1).map(String::as_str) != Some("status") {
        return Some("Docker's socket is as good as root for whoever is in the docker group: the user turns it on".into());
    }
    // A held network adapter is let go by the person, and a code host's keys are put in their known_hosts by them
    if program == "amethystora-adapter-hold" {
        return Some("letting a held network adapter go is the user's: they answer the notice, or plug it in again while unlocked".into());
    }
    if program == "amethystora-known-hosts-check" {
        return Some("checking a code host's keys contacts it and can change your known_hosts: the user runs ame security known-hosts check".into());
    }
    if program == "amethystora-lab" {
        let words: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        return lab_refusal(&words);
    }
    if let Some(why) = crate::never_dev::helper(program, &argv[1..]) {
        return Some(why);
    }
    // The security commands' helpers by their own names are judged as the recipes that run them
    if let Some((_, recipe)) = SECURITY_HELPERS.iter().find(|(name, _)| *name == program) {
        let words: Vec<&str> = recipe.iter().copied().chain(argv[1..].iter().map(String::as_str)).collect();
        return security_refusal(&words);
    }
    // A saved Wi-Fi network's and a tool's settings are changed by the person alone, however the helper is reached
    if (program == "amethystora-wifi" && !matches!(argv.get(1).map(String::as_str), None | Some("list" | "report")))
        || (program == "amethystora-net-config" && argv.get(1).map(String::as_str) != Some("list"))
    {
        return Some("changing a saved network or a tool's settings is the user's: name the command, and they run it".into());
    }
    // What the other `ame security` helpers loosen, or undo of a finding, by their own names: only their reads and what
    // tightens pass, as the recipes that run them
    if let Some(loosens) = helper_loosens(program, &argv[1..]) && loosens {
        return Some("it loosens a protection, or releases what was held back: name the command, and the user runs it".into());
    }
    // The read-before-you-run helper by its own name, as the recipes that run it
    if program == "amethystora-sec-inspect" {
        let words: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        match words.as_slice() {
            ["dir", rest @ ..] => {
                let recipe: Vec<&str> = std::iter::once("inspect").chain(rest.iter().copied()).collect();
                return security_refusal(&recipe);
            }
            _ => return security_refusal(&["inspect-script"]),
        }
    }
    if program == "amethystora-open-safely" {
        return Some("opening an untrusted file runs an app on it: the user does it, with Open safely in Files".into());
    }
    if program == "amethystora-local-ca" && argv.get(1).map(String::as_str) != Some("list") {
        return Some("which certificate authorities are expected here is the user's to say".into());
    }
    // A protection's unit stopped, taken from the start or changed is the protection turned off
    if program == "systemctl"
        && argv[1..].iter().any(|arg| matches!(arg.as_str(), "stop" | "disable" | "mask" | "kill" | "freeze" | "edit" | "revert" | "set-property"))
        && lower[1..].iter().any(|arg| PROTECTION_UNITS.iter().any(|unit| arg.starts_with(unit)))
    {
        return Some("turning a protection's service off is turning the protection off: the user does it, in Security".into());
    }
    if program == "amethystora-gpu-compute" && argv.iter().skip(1).any(|arg| matches!(arg.as_str(), "--pull" | "--deep")) {
        return Some("fetching the image the graphics card check runs is the user's: the agent may run it without --pull or --deep".into());
    }
    // The developer image's helpers that download a program, make or remove a virtual machine, or make a disk as root
    let first = argv.get(1).map(String::as_str);
    if (program == "amethystora-fetch" && !matches!(first, None | Some("list" | "--path")))
        || (program == "amethystora-dev-vm" && !matches!(first, None | Some("list")))
        || (program == "amethystora-dev-tools" && !matches!(first, None | Some("list" | "run")))
        || program.starts_with("amethystora-try-image")
    {
        return Some("downloading programs, virtual machines and their disks are the user's: the agent may list them".into());
    }
    if program == "grdctl" && !(argv.len() == 2 && argv[1] == "status") {
        return Some("GNOME's remote desktop is the user's: it lets another computer see the screen, and `status` is the only part that does not".into());
    }
    // The remote desktop's own settings, in every spelling of gsettings or dconf, give the same access as the commands do: reads pass
    if matches!(program, "gsettings" | "dconf") && lower.iter().any(|arg| arg.contains("remote-desktop"))
        && !matches!(argv.get(1).map(String::as_str), Some("get" | "list-keys" | "list-recursively" | "list-schemas" | "range" | "describe" | "read" | "list"))
    {
        return Some("the remote desktop's settings are the user's: they decide who can see and use the screen".into());
    }
    // The firewall is the user's too (it is Security's): asking it what it holds is fine
    if program == "firewall-cmd"
        && !argv.iter().skip(1).all(|arg| ["--get-", "--list-", "--query-", "--state", "--info-", "--zone="].iter().any(|start| arg.starts_with(start)))
    {
        return Some("the firewall is changed in Security, by the user: asking what it holds is fine".into());
    }
    if program == "amethystora-if-found" && argv.get(1).map(String::as_str) != Some("status") {
        return Some("the line on the login and lock screens is the user's own words: the user writes it".into());
    }
    if matches!(program, "ame" | "ujust" | "just") {
        return match recipe_words(&argv[1..]) {
            Ok((words, group)) => {
                // An old name (`ame setup-usb-protection off`) runs the recipe it names, and is judged as that recipe with its words
                let words = match (&group, words.first()) {
                    (None, Some(first)) => match aliases() {
                        Some(aliases) => match aliases.iter().find(|(name, _)| name == first) {
                            Some((_, target)) => [target.clone(), words[1..].to_vec()].concat(),
                            None => words,
                        },
                        None => return Some("the image's list of ame's commands cannot be read, so this one cannot be judged: the user runs it".into()),
                    },
                    _ => words,
                };
                // A group's own justfile is read both ways: as that group's recipes and as the file it may only be named like
                ame_refusal(&words).or_else(|| group.and_then(|group| ame_refusal(&[vec![group], words].concat())))
            }
            Err(why) => Some(why),
        };
    }
    if program == "dconf" && dconf_reaches(&argv[1..], TYPING_KEYS) {
        return Some("text shortcuts look at what is typed: the user turns them on, in Control".into());
    }
    // A code from your phone reads each text as it arrives: turning it on is the user's, by whichever spelling (turning it
    // off, or back to its default, is not refused)
    if codes_on(program, argv, &lower) {
        return Some("a code from your phone, the phone's camera and files arriving with no Accept are the user's to turn on or off: they read the phone's texts, open its camera, or let files in".into());
    }
    // The live pill's list of what the agent changes, and the desktop's other ways in to the agent: the person's view
    // of the agent, which the agent may not turn off or move, however the command spells it
    if lower.iter().any(|arg| AGENT_UI.iter().any(|name| arg.contains(name)))
        || (program == "dconf" && dconf_reaches(&argv[1..], AGENT_KEYS))
        || (program == "gnome-extensions" && lower.iter().any(|arg| arg.starts_with("amethystora-ui@")))
    {
        return Some("the desktop's view of what the agent changes is the user's: the agent may not change it".into());
    }
    // The network guard's own helpers: turning it off, forgetting what it learned and calling an attack expected
    if program.starts_with("amethystora-net-guard") || program == "amethystora-network" {
        return Some("the network guard is changed by the user: ame security network shows it, and the agent names the command".into());
    }
    // ...and the guest login's own helper (ame security guest-login), which makes an account with no password
    if program.starts_with("amethystora-security")
        || matches!(program, "amethystora-hardening" | "amethystora-guest" | "amethystora-net-hold" | "amethystora-lookalike-hold")
    {
        return Some("security switches are changed only through ame security, and only to turn protection on".into());
    }
    None
}

/// Whether an interpreter's option gives it code: `--eval`, `--print` and `--source` in either form, and any single-dash cluster
/// whose letters hold one that does (`-c`, `-Ic`, `-uc`, `-ne`, `-pe`, `-E`, `-r`, `-cprint(1)`). Among an interpreter's own
/// options (DIGITS) digits stand among the letters too (perl -0777e, -l0e); in a word anywhere on its line they do not, since
/// that word may be a script's own (calc.py -1e5)
fn code_option(arg: &str, digits: bool) -> bool {
    if let Some(long) = arg.strip_prefix("--") {
        let name = long.split('=').next().unwrap_or(long);
        return matches!(name, "eval" | "print" | "source" | "exec");
    }
    let Some(cluster) = arg.strip_prefix('-') else {
        return false;
    };
    cluster.chars().take_while(|c| c.is_ascii_alphabetic() || (digits && c.is_ascii_digit())).any(|c| matches!(c, 'c' | 'e' | 'E' | 'r' | 'p'))
}

/// A later word of a command line as the program a wrapper would run by it: a bare name, or a path into a folder of programs
/// (/usr/bin/bash). The last part of any other path is a folder's or a file's own name (tar -C /srv/node -czf ...)
fn program_word(word: &str) -> Option<&str> {
    match word.rsplit_once('/') {
        None => Some(word),
        Some((folder, name)) => matches!(base(folder), "bin" | "sbin" | "libexec").then_some(name),
    }
}

/// Why the words after NAME, if it is a shell's or an interpreter's, give it commands to run as text. Its own options are
/// judged, each of them and not only the first (bash --norc -c, python3 -I -c), with the value of one that takes a value
/// passed over, up to the first word that is no option: a script's name, after which the words are the script's own
/// (calc.py -1e5, x.pl -m a). A shell takes commands by -c alone (-e, -r, -p and -l are its own switches); an interpreter by a
/// code option, by Perl's module and debugger switches, which take a statement after the module's name (-MPOSIX;CODE, also
/// inside a cluster: -wM...), and by the modules of Python that run the text they are given (-m timeit, -Im timeit); awk by
/// its program, which stands where a script's name would
fn own_text(name: &str, rest: &[String]) -> Option<String> {
    let plain = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let shell = SHELLS.contains(&name);
    let awk = AWKS.contains(&name) || AWKS.contains(&plain);
    if !shell && !awk && !INTERPRETERS.contains(&name) && !INTERPRETERS.contains(&plain) {
        return None;
    }
    let code = || Some(format!("{name} given code on its command line runs out of sight; save it as a file the user can read"));
    let mut from_file = false;
    let mut words = rest.iter().map(String::as_str);
    while let Some(word) = words.next() {
        if word.len() < 2 || word == "--" || !(word.starts_with('-') || (shell && word.starts_with('+'))) {
            // awk's program on its line can run other commands (system()): it has a brace or a call in it, a file's name has not
            return (awk && !from_file && word.contains(['{', '('])).then(|| format!("{name}'s program on its command line can run other commands (system()); save it as a file and give it with -f"));
        }
        if shell {
            let given = match word.strip_prefix("--") {
                Some(long) => matches!(long.split('=').next().unwrap_or(long), "command" | "init-command"),
                None => word.starts_with('-') && word.chars().any(|c| c == 'c' || (c == 'C' && name == "fish")),
            };
            if given {
                return Some(format!("{name} given its commands as text would run them out of sight; run each command on its own"));
            }
            // -o and -O take the next word, alone or at the end of a cluster (bash -eo pipefail -c ...)
            if matches!(word, "--rcfile" | "--init-file") || (!word.starts_with("--") && word.ends_with(['o', 'O'])) {
                words.next();
            }
            continue;
        }
        if code_option(word, true) {
            return code();
        }
        if word.starts_with("--") {
            from_file |= word.starts_with("--file");
            continue;
        }
        // The letters of a cluster, up to one whose value the rest of the word is
        let cluster = &word[1..];
        for (at, letter) in cluster.char_indices().take_while(|(_, c)| c.is_ascii_alphanumeric()) {
            let value = &cluster[at + 1..];
            match (plain, letter) {
                ("perl", 'm' | 'M' | 'd') => return Some(format!("{name}'s module switch can carry code on its command line; save it as a file the user can read")),
                // PHP's code for the lines it reads
                ("php", 'B' | 'R') => return code(),
                ("python", 'm') => {
                    let module = if value.is_empty() { words.next().unwrap_or("") } else { value };
                    // What follows a module's name is the module's own
                    return matches!(module, "timeit" | "pdb" | "code")
                        .then(|| format!("{name} with a module that runs the text it is given runs out of sight; save it as a file the user can read"));
                }
                // An option whose value is the rest of the word, or the next word
                ("python", 'W' | 'X') | ("perl" | "ruby", 'I') | ("perl", 'F' | 'x' | 'i') | ("ruby", 'C') | ("lua", 'l') | ("php", 'd') | ("node", 'C') | ("awk" | "gawk" | "mawk" | "nawk", 'f' | 'v' | 'F') => {
                    from_file |= letter == 'f';
                    if value.is_empty() && !matches!(letter, 'x' | 'i') {
                        words.next();
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    None
}

/// What in a command line names another command for its program to run, for the programs known to take one that are no
/// wrappers: tar's options that name a program, rpm's pipe and its macros that run a shell, git's subcommands that run a
/// command for each commit or submodule and its options that name the program of a transfer or a pager, ip's exec, a
/// tracer's command, a mount of a fuse type, and systemd asked over the bus for a unit made up on the spot. No list of these
/// is whole (sed's e command, rsync -e, sort --compress-program, split --filter, tcpdump -z pass): what root may run is
/// a list of what is allowed, which is the maintainer's to decide
fn runs_a_command(program: &str, argv: &[String]) -> Option<String> {
    let args = || argv.iter().skip(1).map(String::as_str);
    let found = match program {
        "tar" | "gtar" | "bsdtar" => {
            // GNU tar takes any prefix of a long option that names only one; -I and -F in a cluster, or in its first word without a dash
            let long = |arg: &str| ["--to-c", "--us", "--inf", "--new-", "--rm", "--rs"].iter().any(|start| arg.starts_with(start)) || (arg.starts_with("--checkpoint-") && arg.contains("exec"));
            let short = |arg: &str| arg.starts_with('-') && !arg.starts_with("--") && arg.contains(['I', 'F']);
            args().any(|arg| long(arg) || short(arg) || arg.starts_with("exec=")) || argv.get(1).is_some_and(|first| !first.starts_with('-') && first.contains(['I', 'F']))
        }
        "rpm" | "rpmbuild" | "rpmspec" | "rpmquery" | "rpmverify" => args().any(|arg| arg.starts_with("--pipe") || arg.contains("%(") || arg.contains("%{lua")),
        "git" => {
            // A letter among a word of short options (rebase -qx CMD), as git takes it
            let short = |letter: char| args().any(|arg| arg.starts_with('-') && !arg.starts_with("--") && arg.contains(letter));
            // The program a transfer starts at the other end, which for a path is this machine (ls-remote, fetch, clone, pull
            // and push take --upload-pack, --receive-pack or --exec, by any beginning that names only one), and git's own
            // programs taken from another folder (--exec-path)
            // ...and by a shorter beginning where the subcommand has no other option that starts so (ls-remote --u=CMD, clone
            // --up=CMD, push --e=CMD, seen to run CMD in the third review of audit 2026-12-23): for the subcommands that
            // transfer, every option that begins --u or --e but the ones known to be something else
            let transfer = |arg: &str| {
                let name = arg.split('=').next().unwrap_or(arg);
                (name.starts_with("--u") || name.starts_with("--e")) && !["--update-head-ok", "--update-shallow", "--unshallow", "--exit-code", "--edit"].contains(&name)
            };
            args().any(|arg| ["--upl", "--rece", "--exec"].iter().any(|start| arg.starts_with(start)))
                || match git_subcommand(&argv[1..]) {
                    Some("submodule") => args().any(|arg| arg == "foreach"),
                    Some("bisect") => args().any(|arg| arg == "run"),
                    Some("rebase") => args().any(|arg| arg.starts_with("--ex")) || short('x'),
                    Some(subcommand @ ("ls-remote" | "fetch" | "pull" | "push" | "clone" | "archive" | "fetch-pack" | "send-pack")) => {
                        args().any(transfer) || (subcommand == "clone" && short('u'))
                    }
                    // The program a difference is shown with (-x CMD, --extcmd=CMD)
                    Some("difftool") => args().any(|arg| arg.starts_with("--e")) || short('x'),
                    Some("grep") => args().any(|arg| arg.starts_with("--op")) || short('O'),
                    Some("filter-branch") => true,
                    _ => false,
                }
        }
        // iproute2 takes any beginning of a word: ip netns e, ip vrf exec
        "ip" => args().any(|arg| !arg.is_empty() && "exec".starts_with(arg)),
        "systemd-notify" => args().any(|arg| arg.starts_with("--exec")),
        "switcherooctl" | "powerprofilesctl" => args().any(|arg| arg == "launch"),
        // A new session keyring, or an agent, with a command (or a shell) started under it
        "keyctl" => args().any(|arg| arg == "session"),
        "gpg-agent" => args().any(|arg| arg == "--daemon"),
        // ripgrep's preprocessor, run for each file it searches
        "rg" => args().any(|arg| (arg.starts_with("--pre") && !arg.starts_with("--pre-glob")) || arg.starts_with("--hostname-bin")),
        "bpftrace" | "stap" => args().any(|arg| arg.starts_with("-c") || arg == "--cmd"),
        // mount's helper for a type that begins with fuse runs the program its source names (PROGRAM#path), or the one named
        // after "fuse."
        "mount" => args().any(|arg| arg.starts_with("--types=fuse") || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains("tfuse")))
            || argv.windows(2).any(|pair| (pair[0] == "--types" || (pair[0].starts_with('-') && !pair[0].starts_with("--") && pair[0].ends_with('t'))) && pair[1].starts_with("fuse")),
        "mount.fuse" | "mount.fuse3" => true,
        _ => false,
    };
    if found {
        return Some(format!("{program}, as it is asked here,"));
    }
    (matches!(program, "busctl" | "gdbus" | "dbus-send" | "qdbus") && argv.iter().any(|arg| arg.contains("StartTransientUnit"))).then(|| "systemd's StartTransientUnit".to_string())
}

/// Why a command line erases a disk or makes one anew, if it does: a new filesystem or partition table, a discard, a wipe,
/// a device taken from or put into a pool, a new or removed volume, a reinstall. The manual and the agent's own guide say
/// this is always refused (the documentation review of audit 2026-12-23: only pools and cryptsetup were). What only reads
/// stays: a listing (fdisk -l, sfdisk -d, parted print, sgdisk -p, wipefs with nothing to erase), a dry run where the
/// program has one. The list is by each program's documentation and is not whole
fn erases_a_disk(program: &str, argv: &[String]) -> Option<&'static str> {
    let args = || argv.iter().skip(1).map(String::as_str);
    // A letter among a word of short options
    let short = |letters: &[char]| args().any(|arg| arg.starts_with('-') && !arg.starts_with("--") && arg.contains(letters));
    let long = |names: &[&str]| args().any(|arg| names.contains(&arg.split('=').next().unwrap_or(arg)));
    // A device, but for the ones that hold nothing
    let device = |path: &str| {
        let path = lexical(path);
        path.starts_with("/dev/") && !path.starts_with("/dev/tty") && !["null", "zero", "full", "shm", "kmsg", "stdout", "stderr", "stdin", "tty", "random", "urandom"].contains(&&path[5..]) && !["/dev/fd/", "/dev/shm/", "/dev/pts/"].iter().any(|own| path.starts_with(own))
    };
    let erases = match program {
        "mkfs" | "mke2fs" | "mkswap" | "blkdiscard" | "cfdisk" | "mkdosfs" | "mkntfs" => true,
        name if name.starts_with("mkfs.") => true,
        // With no option wipefs lists the signatures; -n only says what it would erase
        "wipefs" => (short(&['a', 'o']) || long(&["--all", "--offset"])) && !(short(&['n']) || long(&["--no-act"])),
        "fdisk" => !(short(&['l', 'x', 'h', 'V']) || long(&["--list", "--list-details", "--help", "--version"])),
        "sfdisk" => !(short(&['d', 'l', 'J', 'F', 's', 'g', 'T', 'V', 'n', 'h', 'v']) || long(&["--dump", "--list", "--json", "--list-free", "--show-size", "--show-geometry", "--list-types", "--verify", "--no-act", "--help", "--version"])),
        "sgdisk" => !(short(&['P']) || long(&["--pretend"])) && args().any(|arg| arg.starts_with('-') && !["-p", "--print", "-i", "--info", "-v", "--verify", "-L", "--list-types", "-D", "--display-alignment", "-E", "--end-of-largest", "-F", "--first-in-largest", "-f", "--first-aligned-in-largest", "-V", "--version", "-?", "--help"].contains(&arg.split('=').next().unwrap_or(arg))),
        // parted takes its commands as words: only print (and the unit it prints in) reads
        "parted" => {
            let commands = ["mklabel", "mktable", "mkpart", "rm", "resizepart", "resize", "set", "name", "toggle", "rescue", "disk_set", "disk_toggle", "type", "mkpartfs", "mkfs", "move", "cp"];
            args().any(|arg| commands.contains(&arg)) || !(short(&['l', 'h', 'v']) || long(&["--list", "--help", "--version"]) || args().any(|arg| arg == "print" || arg == "align-check"))
        }
        "dd" | "dcfldd" => args().any(|arg| arg.strip_prefix("of=").is_some_and(device)),
        "shred" => args().any(|arg| !arg.starts_with('-') && device(arg)),
        "btrfs" => btrfs_is(program, argv, &["device"], &["add", "remove", "delete", "replace"]) || btrfs_is(program, argv, &["replace"], &["start"]),
        // A copy onto a device is one over what it holds: the last place a copy names, any that tee and truncate do
        "cp" | "mv" | "install" => !(short(&['t']) || long(&["--target-directory"])) && args().filter(|arg| !arg.starts_with('-')).last().is_some_and(device),
        "tee" | "truncate" => args().any(|arg| !arg.starts_with('-') && device(arg)),
        // Its second place is the output; a number after an option is that option's (-r 3)
        "ddrescue" => {
            let number = |word: &str| word.starts_with(|c: char| c.is_ascii_digit()) && word.trim_start_matches(|c: char| c.is_ascii_digit()).chars().all(|c| "kKMGTPEZYRQisB".contains(c));
            argv.windows(2).filter(|pair| !pair[1].starts_with('-') && !(pair[0].starts_with('-') && number(&pair[1]))).skip(1).any(|pair| device(&pair[1]))
        }
        "gdisk" | "cgdisk" => !short(&['l']),
        "badblocks" => short(&['w', 'n']),
        "zpool" => args().next().is_some_and(|word| matches!(word, "create" | "destroy" | "add" | "remove" | "attach" | "detach" | "replace" | "labelclear" | "split")),
        "zfs" => args().next().is_some_and(|word| matches!(word, "destroy" | "rollback")),
        "bcachefs" => args().next().is_some_and(|word| matches!(word, "format" | "device")),
        // mdadm's modes that only look, unless a word of a changing one is beside them
        "mdadm" => {
            let reads = args().any(|arg| matches!(arg, "--detail" | "--examine" | "--query" | "--help" | "--version" | "--detail-platform" | "--examine-bitmap") || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains(['D', 'E', 'Q', 'h', 'V', 'X'])));
            let changes = args().any(|arg| matches!(arg, "--create" | "--assemble" | "--build" | "--manage" | "--grow" | "--stop" | "--zero-superblock" | "--fail" | "--remove" | "--add" | "--incremental" | "--readwrite" | "--run" | "--add-spare" | "--replace" | "--re-add" | "--set-faulty" | "--kill-subarray" | "--update-subarray")
                || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains(['C', 'A', 'B', 'G', 'S', 'I', 'f', 'r', 'a', 'R'])));
            changes || !reads
        }
        // lvm's commands that make or remove a volume, by their own name or as lvm's word; -t only tries
        "lvm" | "pvcreate" | "pvremove" | "vgcreate" | "vgremove" | "vgreduce" | "lvcreate" | "lvremove" | "lvreduce" => {
            let command = if program == "lvm" { args().find(|arg| !arg.starts_with('-')).unwrap_or("") } else { program };
            matches!(command, "pvcreate" | "pvremove" | "vgcreate" | "vgremove" | "vgreduce" | "lvcreate" | "lvremove" | "lvreduce") && !(short(&['t']) || long(&["--test"]))
        }
        "nvme" => args().next().is_some_and(|word| matches!(word, "format" | "sanitize" | "delete-ns" | "create-ns" | "write" | "write-zeroes" | "write-uncor" | "dsm")),
        "hdparm" => args().any(|arg| (arg.starts_with("--security-") && arg != "--security-help") || ["--trim-sector-ranges", "--write-sector", "--make-bad-sector", "--dco-restore"].iter().any(|start| arg.starts_with(start))),
        // A new installation over a disk or a filesystem; what it would use is only printed
        "bootc" => args().find(|arg| !arg.starts_with('-')) == Some("install") && !args().any(|arg| arg == "print-configuration"),
        _ => false,
    };
    erases.then_some("it erases a disk, makes one anew or changes what holds its data, which nothing the agent runs does: the user runs it, in a terminal")
}

/// Whether this is btrfs with one of GROUPS and one of COMMANDS. btrfs takes any beginning of a command's name that no other
/// has (`btrfs dev add`, `btrfs su d`), so any beginning counts here
fn btrfs_is(program: &str, argv: &[String], groups: &[&str], commands: &[&str]) -> bool {
    let words: Vec<&str> = argv.iter().skip(1).map(String::as_str).filter(|word| !word.starts_with('-')).take(4).collect();
    let begins = |names: &[&str], word: &str| !word.is_empty() && names.iter().any(|name| name.starts_with(word));
    program == "btrfs" && words.windows(2).any(|pair| begins(groups, pair[0]) && begins(commands, pair[1]))
}

/// Why a git command line runs another program: a setting given with -c (or --config-env) that names one, or an alias that is a
/// shell command (`-c alias.x=!cmd`)
fn git_runs(args: &[String]) -> Option<String> {
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let setting = match word.as_str() {
            "-c" | "--config-env" => words.next().map(String::as_str),
            option if option.starts_with("--config-env=") => option.strip_prefix("--config-env="),
            // git's other options that take the next word as their value, as git_subcommand passes them over
            "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix" => {
                words.next();
                continue;
            }
            option if option.starts_with('-') => continue,
            _ => break,
        };
        let Some(setting) = setting else { break };
        let (key, value) = setting.split_once('=').unwrap_or((setting, ""));
        let key = key.to_lowercase();
        let runs = GIT_RUNS.contains(&key.as_str())
            || (key.starts_with("alias.") && value.trim_start().starts_with('!'))
            || ["pager.", "include.", "includeif."].iter().any(|start| key.starts_with(start))
            || [".textconv", ".command", ".driver", ".clean", ".smudge", ".process", ".receivepack", ".uploadpack", ".helper", ".program"]
                .iter()
                .any(|end| key.ends_with(end));
        if runs {
            return Some(format!("git -c {key} runs another program out of sight; run git without it"));
        }
    }
    None
}

/// Each `ame` command of a feature map's tables, and whether "(theirs" follows it
fn mapped(map: &str) -> Vec<(String, bool)> {
    let mut found = Vec::new();
    for line in map.lines().filter(|line| line.starts_with("| `")) {
        let parts: Vec<&str> = line.split('`').collect();
        for (at, code) in parts.iter().enumerate().skip(1).step_by(2) {
            if code.starts_with("ame ") {
                found.push((code.to_string(), parts.get(at + 1).is_some_and(|after| after.starts_with(" (theirs"))));
            }
        }
    }
    found
}

/// How many commands the skill's map of the desktop (references/features.md) names, and the ones it gives the agent to hand
/// over that are refused here: those are the person's, and the map has to say so. 20-tests.sh asks it of the image's own map
pub fn unmarked(map: &str) -> (usize, Vec<String>) {
    let commands = mapped(map);
    let refused = |command: &str| refusal(&command.split(' ').map(str::to_string).collect::<Vec<_>>()).is_some();
    (commands.len(), commands.iter().filter(|(command, theirs)| !theirs && refused(command)).map(|(command, _)| command.clone()).collect())
}

/// The same judgement for the root helper, which runs the command as root, and more: the program must be one of the image's own,
/// under /usr where root's PATH finds it (a link or a copy in the account's folders would carry a name past the list, and is judged
/// by the name it leads to), each word that names a file is judged again as the path it leads to now, and programs that run a
/// command inside a container or on another machine are refused. A link changed after this check is not seen: the person's yes,
/// with the command in front of them, is what holds a root command
pub fn refusal_as_root(argv: &[String], path: &str) -> Option<String> {
    if let Some(why) = refusal(argv) {
        return Some(why);
    }
    let first = &argv[0];
    let found = if first.contains('/') {
        std::fs::canonicalize(std::path::Path::new("/").join(first)).ok()
    } else {
        path.split(':').map(|dir| std::path::Path::new(dir).join(first)).find(|candidate| candidate.is_file()).and_then(|found| std::fs::canonicalize(found).ok())
    };
    let Some(program) = found else {
        return Some(format!("{first} is not a program root can find"));
    };
    let program = program.to_string_lossy().into_owned();
    if !program.starts_with("/usr/") {
        return Some(format!("{first} is {program}, not one of the image's programs under /usr: as root, the agent runs only those"));
    }
    if let Some(name) = [base(first), base(&program)].into_iter().find(|name| ELSEWHERE.contains(name)) {
        return Some(format!("{name} runs a command inside a container or on another machine, out of sight: the user runs it"));
    }
    let mut real = argv.to_vec();
    real[0] = program;
    if let Some(why) = refusal(&real) {
        return Some(why);
    }
    // Each word that names a file, or the folder a new one would go into, as the path it leads to through its links
    let mut led = Vec::new();
    for arg in &argv[1..] {
        for part in [Some(arg.as_str()), arg.split_once('=').map(|(_, value)| value)].into_iter().flatten() {
            if !part.contains('/') {
                continue;
            }
            let at = std::path::Path::new("/").join(part);
            let real = std::fs::canonicalize(&at).ok().or_else(|| {
                let name = at.file_name()?;
                std::fs::canonicalize(at.parent()?).ok().map(|parent| parent.join(name))
            });
            if let Some(real) = real {
                led.push(real.to_string_lossy().into_owned());
            }
        }
    }
    named_path(led.iter().map(String::as_str)).map(|path| format!("it leads to {path}, which the agent may never change"))
}

/// git's subcommand: the first word after its own options, those that take a value passed over with it
fn git_subcommand(args: &[String]) -> Option<&str> {
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env" | "--super-prefix" => {
                words.next();
            }
            option if option.starts_with('-') => {}
            subcommand => return Some(subcommand),
        }
    }
    None
}

/// What names the text shortcuts' switch or helper in any spelling: the GSettings schema, its dconf path, the helper
const TYPING: &[&str] = &["amethystora-ui.typing", "amethystora-ui/typing", "amethystora-text-shortcuts"];

/// Whether a dconf command writes, loads or resets the keys under the folder `keys` (the text shortcuts', the agent's):
/// by their own path, or by a folder above it, whose load or reset reaches them too
fn dconf_reaches(args: &[String], keys: &str) -> bool {
    matches!(args.first().map(String::as_str), Some("write" | "load" | "reset" | "compile" | "update"))
        && args[1..].iter().any(|arg| arg.starts_with('/') && arg.ends_with('/') && keys.starts_with(arg.as_str()))
}

/// The phone link's own keys (org.amethystora.Connect), where `codes` is
const CONNECT_KEYS: &str = "/org/amethystora/Connect/";

/// Whether a gsettings or dconf command loosens the phone link's own protections: turns `codes` (R7-23) or `photo` (R7-69) on, or
/// makes files arrive with no Accept (`ask-first` never, R7-27): the key by its schema, by its path, or a load that reaches the
/// folder it is in. A value of false, a stricter value, and a reset pass
fn codes_on(program: &str, argv: &[String], lower: &[String]) -> bool {
    let last = lower.last().map(String::as_str).unwrap_or("");
    let off = matches!(last, "false" | "'false'");
    let never = matches!(last, "never" | "'never'");
    let loosens = |key: &str| (key == "ask-first" && never) || (matches!(key, "codes" | "photo") && !off);
    match program {
        "gsettings" => {
            lower.iter().any(|arg| arg == "set")
                && lower.iter().any(|arg| arg.starts_with("org.amethystora.connect"))
                && lower.iter().any(|arg| matches!(arg.as_str(), "codes" | "photo" | "ask-first") && loosens(arg))
        }
        "dconf" => {
            (lower.get(1).map(String::as_str) == Some("write")
                && lower.get(2).is_some_and(|key| key.strip_prefix("/org/amethystora/connect/").is_some_and(loosens)))
                || (matches!(argv.get(1).map(String::as_str), Some("load" | "compile" | "update"))
                    && argv[2..].iter().any(|arg| arg.starts_with('/') && arg.ends_with('/') && CONNECT_KEYS.starts_with(arg.as_str())))
        }
        _ => false,
    }
}

const TYPING_KEYS: &str = "/org/gnome/shell/extensions/amethystora-ui/typing/";
/// The agent's own desktop keys (modules/agent.js): its changes in the live pill and the selection's key
const AGENT_KEYS: &str = "/org/gnome/shell/extensions/amethystora-ui/agent/";
const AGENT_UI: &[&str] = &["amethystora-ui.agent", "amethystora-ui/agent"];

/// Options of just (and of `ame` and `ujust`, which run it) that take a value, and how many
const JUST_VALUES: &[(&str, usize)] = &[
    ("--justfile", 1), ("-f", 1), ("--working-directory", 1), ("-d", 1), ("--color", 1), ("--chooser", 1),
    ("--list-heading", 1), ("--list-prefix", 1), ("--dotenv-filename", 1), ("--dotenv-path", 1), ("-E", 1),
    ("--timestamp-format", 1), ("--tempdir", 1),
];
/// ...the other ones that take a value, which an older list left out
const JUST_MORE_VALUES: &[&str] = &["--alias-style", "--ceiling", "--command-color", "--dump-format", "--show", "-s", "--usage",
    "--completions", "--request"];
/// ...those that take none
const JUST_FLAGS: &[&str] = &["--quiet", "-q", "--dry-run", "-n", "--verbose", "-v", "--unsorted", "-u", "--list", "-l",
    "--list-submodules", "--summary", "--dump", "--variables", "--groups", "--changelog", "--check", "--fmt", "--man",
    "--highlight", "--no-highlight", "--no-dotenv", "--no-deps", "--yes", "--unstable", "--timestamp", "--explain", "--one",
    "--allow-missing", "--global-justfile", "-g", "--no-aliases", "--clear-shell-args", "--help", "-h", "--version", "-V"];
/// ...and those that change what a recipe runs, or run something else entirely: refused, whatever follows
const JUST_RUNNERS: &[&str] = &["--command", "-c", "--shell", "--shell-arg", "--shell-command", "--set", "--evaluate",
    "--edit", "-e", "--choose", "--script"];

/// The words of the recipe a just command line names, as ame's recipes are matched: its options and their values left
/// out (`ame -q security`, `just --justfile FILE security`), every `--` passed over (a refusal never depends on where
/// one stands), and a module path `a::b` as the two words `a b`, each in lower case. A group's own justfile named with
/// -f or --justfile (`just -f /usr/share/amethystora/just/agent.just pill off`) is given back too, for the words with the
/// group in front, as `ame` names them. An option that makes just run something other than a recipe is refused
fn recipe_words(args: &[String]) -> Result<(Vec<String>, Option<String>), String> {
    let mut words = Vec::new();
    let mut justfile: Option<&str> = None;
    let mut options = true;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        i += 1;
        if arg == "--" {
            options = false;
            continue;
        }
        if options && arg.starts_with('-') && arg.len() > 1 {
            let name = arg.split('=').next().unwrap_or(arg);
            if JUST_RUNNERS.contains(&name) || (name.starts_with("-c") && !name.starts_with("--") && name.len() > 2) {
                return Err(format!("{name} makes just run something other than a recipe; run the recipe as it is"));
            }
            if matches!(name, "-f" | "--justfile") {
                justfile = arg.split_once('=').map(|(_, file)| file).or(args.get(i).map(String::as_str));
            } else if name.starts_with("-f") && !name.starts_with("--") {
                justfile = Some(&arg[2..]);
            }
            if let Some((_, count)) = JUST_VALUES.iter().find(|(option, _)| *option == name) {
                if !arg.contains('=') {
                    i += count;
                }
            } else if JUST_MORE_VALUES.contains(&name) {
                if !arg.contains('=') {
                    i += 1;
                }
            } else if !JUST_FLAGS.contains(&name) && !short_flags(name) {
                // An option this list does not know may take the next word as its value, and so hide the recipe's first word
                return Err(format!("{name} is an option of just's this list does not know: run the recipe without it"));
            }
            continue;
        }
        options = false;
        words.extend(arg.split("::").filter(|part| !part.is_empty()).map(str::to_lowercase));
    }
    let group = justfile.map(base).and_then(|file| file.strip_suffix(".just")).filter(|group| *group != "00-entry");
    Ok((words, group.map(str::to_lowercase)))
}

/// A cluster of just's short options that take no value (`-qn`, `-vv`), or one whose value is attached (`-f/x`, `-d/tmp`,
/// `-E.env`, `-sname`)
fn short_flags(name: &str) -> bool {
    let Some(cluster) = name.strip_prefix('-').filter(|rest| !rest.starts_with('-') && !rest.is_empty()) else {
        return false;
    };
    matches!(cluster.as_bytes()[0], b'f' | b'd' | b'E' | b's') || cluster.chars().all(|c| matches!(c, 'q' | 'n' | 'v' | 'u' | 'l' | 'g' | 'h' | 'V'))
}

fn ame_refusal(args: &[String]) -> Option<String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let ["dev", rest @ ..] = args.as_slice() && let Some(why) = crate::never_dev::recipe(rest) {
        return Some(why);
    }
    match args.as_slice() {
        // `ame agent`, alone, `ask` and `diagnose` are amethystora-agent opening an agent: never the agent's to start
        ["agent"] | ["agent", "open" | "ask" | "diagnose", ..] => Some("the agent may not start another agent".into()),
        ["agent", "lock" | "root", ..] => Some("the agent may not change its own lock or root mode".into()),
        ["agent", "tools" | "toggle", "on", ..] => Some("only the user turns the agent's levels on".into()),
        // The live pill's list of the agent's changes is how the person sees them: only the person turns it off
        ["agent", "pill"] | ["agent", "pill", "off", ..] | ["desktop", "pill"] | ["desktop", "pill", "off", ..] => {
            Some("the live pill's list of what the agent changes is the user's to turn off".into())
        }
        // The pill's own question, its card for the tools' questions and the line about what is read are the person's view of the agent,
        // as the pill's list of changes is
        ["agent", "ask-here" | "ask-questions" | "doing", ..] => {
            Some("the live pill's question, its questions and its line about what the agent reads are the user's to change".into())
        }
        // Sending a picture or a file to the agent's maker is a choice only the person makes
        ["agent", "ask-about"] | ["agent", "ask-about", "on", ..] => {
            Some("sending a picture or a file to the agent's maker is the user's choice: the user turns it on".into())
        }
        // A routine runs commands by itself, later: keeping one, starting one again, running one and taking one away are the person's,
        // behind a yes in a terminal. The agent may read them, check a file it wrote, and pause one
        ["agent", "routines", verb, ..] if !matches!(*verb, "list" | "show" | "check" | "pause") => {
            Some("a routine runs by itself later: the agent writes one and checks it, and the user keeps it, runs it and takes it away".into())
        }
        // Which account pays for and sees a project is the person's choice: the agent may list the profiles, ask which one a
        // folder gets and see what runs (plans/done/PLAN-agent-accounts.md)
        ["agent", "profile", verb, ..] if !matches!(*verb, "list" | "which" | "running") => {
            Some("which of the agent's accounts a project goes through is the user's choice: the agent may only list them".into())
        }
        // The sandbox holds the agent: its rules and what they allow are the person's, and the agent may only show and list them, and read what was refused.
        // `sandbox run` is a wrapper that runs a command out of sight, as any other is
        ["agent", "sandbox", verb, ..] if !matches!(*verb, "show" | "list" | "blocked") => {
            Some("the sandbox that holds the agent is the user's to set: the agent may only show and list it, and read what it refused".into())
        }
        ["agent", "hook", ..] => Some("the shells' hook for the agent's accounts and sandbox is the user's to turn on or off".into()),
        ["apps", "aur", ..] => Some("turning the AUR on is the user's choice alone".into()),
        // Anyone holding the computer reads it at the login and lock screens: its words are chosen by the person
        ["system", "if-found", ..] => Some("the line on the login and lock screens is the user's own words: the user writes it".into()),
        // The recovery key opens the whole backup, and the other computer's pairing and the way back onto a new computer are the person's alone
        ["backup", "recovery-key" | "restore-from" | "other-computer" | "store", ..] => {
            Some("the backup's recovery key, its other computer and starting from it on a new computer are the user's alone".into())
        }
        // What the backup leaves out may be read; leaving something out of it is the person's
        ["backup", "exclude", verb, ..] if *verb != "list" => Some("what the backup leaves out is the user's to change: the agent may list it".into()),
        // Every command of the Vault is the person's: it holds what the agent must never see, and each one may prompt for them
        ["vault", ..] => Some("the Vault is the user's alone: the agent neither reads nor changes it".into()),
        // Installing a plugin, giving it more, lifting a block and going back to older code each take an administrator's approval: the agent never
        // asks for one, however it is spelled (taking away, blocking and switching off stay open to it)
        ["plugin", "grant" | "unblock" | "add" | "update" | "rollback" | "dev" | "keep" | "open", ..] | ["desktop", "widgets", "add", ..] => {
            Some("installing a plugin and widening what it may do are the user's, with an administrator's approval".into())
        }
        // A draft is marked as the agent's by the command itself: choosing the mark (--by) would let it pass for the person's
        ["plugin", "draft", rest @ ..] if rest.iter().any(|a| *a == "--by") => Some("the agent's drafts carry the agent's own mark: it does not choose it".into()),
        // External screens' brightness gives the person at the machine the displays' i2c buses, which reach other chips
        // of the graphics card too: an access grant only the machine's owner makes (taking it back is fine)
        ["desktop", "phone", "codes"] | ["desktop", "phone", "codes", "on", ..] => {
            Some("a person turns this on themselves: it reads the phone's texts".into())
        }
        // Files that arrive with no Accept, and the phone's camera: the person's
        ["desktop", "phone", "ask-first", "never", ..] | ["desktop", "phone", "photo"] | ["desktop", "phone", "photo", "on", ..] => {
            Some("a person decides this themselves: it lets files in with no Accept, or opens the phone's camera".into())
        }
        ["desktop", "second-screen", rest @ ..] | ["desktop", "help-me", rest @ ..] if rest.first() != Some(&"status") => {
            Some("sharing the screen, or lending it to another computer, is the user's: the other side sees what is on it".into())
        }
        ["desktop", "screen-brightness"] | ["desktop", "screen-brightness", "on", ..] => {
            Some("giving the displays' i2c buses to the person at the machine is the owner's choice: the user turns it on".into())
        }
        // Text shortcuts look at what the person types: turning them on (or flipping them, which may turn them on) is
        // theirs alone, and the shortcuts are their own writing, which the agent neither reads nor changes
        ["desktop", "text-shortcuts"] | ["desktop", "text-shortcuts", "on", ..] => {
            Some("turning text shortcuts on lets the desktop look at what is typed: the user turns it on".into())
        }
        ["desktop", "text-shortcut", rest @ ..] if rest.first() != Some(&"list") => {
            Some("the text shortcuts are the user's own writing: the user adds, changes and reads them".into())
        }
        // Hold a key for accents looks at what is typed, as text shortcuts do: turning it on is the person's alone
        ["desktop", "accents"] | ["desktop", "accents", "on", ..] => {
            Some("holding a key for accents lets the desktop look at what is typed: the user turns it on".into())
        }
        // The agent's own keys (its schema's, the selection's) and its launcher, Super+Ctrl+Shift+A (the image's custom27),
        // are the person's way to it: Control's Keyboard page changes them, never the agent
        ["desktop", "shortcut", rest @ ..]
            if rest.iter().any(|word| *word == "custom27" || AGENT_UI.iter().any(|name| word.contains(name))) =>
        {
            Some("the agent's own shortcuts are the user's to change".into())
        }
        ["system", "move" | "bring-over" | "move-in", ..] => Some("moving a person's folders between computers is the user's, with their eyes on both screens".into()),
        // The rescue key: it may force quit an app with what is not saved in it, and end the session
        ["system", "freeze-guard", "now", ..] => Some(RESCUE_KEY.into()),
        // Seat access to debug probes, serial adapters and logic analysers loosens what the image keeps root's: only reading which are plugged in
        ["system", "lab-devices", rest @ ..] if rest.first() != Some(&"list") => {
            Some("giving the person at the machine access to debug probes, serial adapters and analysers loosens a protection: the user turns it on".into())
        }
        ["system", "raid", rest @ ..] if rest.first() != Some(&"status") => {
            Some("pools of disks are made, changed and erased only by the user, in a terminal".into())
        }
        // A new installation without the accounts and their files, and the settings back as the image ships them: both ask
        // at a terminal and neither has a form that only reads
        ["system", "powerwash" | "reset-settings", ..] => Some("starting the system over, or putting its settings back as the image ships them, is the user's, in a terminal: the user runs it".into()),
        // It runs a program before Linux, from the boot partition: reading how it stands is fine
        ["system", "clock-sync", _, ..] => Some("what runs before Linux starts is the user's to switch".into()),
        // It decides what the computer starts, by writing to the boot partition
        ["update", "boot-guard", _, ..] => Some("going back from an update that does not start is the user's to switch".into()),
        // A development service pulls an image, runs a container and may delete the data it holds: the person's. Listing them
        // and the ports (and the graphics card check, which fetches only when --pull or --deep says so) only read
        ["dev", "service", verb, ..] if *verb != "list" => {
            Some("a development service pulls an image, runs a container and may delete its data: the user adds, starts, stops and removes it".into())
        }
        // Docker's socket is as good as root for the docker group: turning it on is the person's
        ["dev", "docker", "on", ..] => Some("Docker's socket is as good as root for whoever is in the docker group: the user turns it on".into()),
        ["dev", "gpu", rest @ ..] if rest.iter().any(|word| matches!(*word, "--pull" | "--deep")) => {
            Some("fetching the image the graphics card check runs is the user's: the agent may run ame dev gpu without --pull or --deep".into())
        }
        ["dev", "vm" | "tools", verb, ..] if *verb != "list" => {
            Some("downloading programs, virtual machines and their disks are the user's: the agent may list them".into())
        }
        // rr runs the program it is given, and replays it in gdb: as the debuggers themselves
        ["dev", "record" | "replay", ..] => Some("recording and replaying a program is the user's: a debugger runs whatever it is given".into()),
        ["apps", "open-safely", ..] => Some("opening an untrusted file runs an app on it: the user does it, with Open safely in Files".into()),
        ["system", "try-image", ..] => Some("trying another system image downloads it and makes a disk as root: the user runs it".into()),
        // The hold on package installs: turning it off loosens a protection, and passing a secret of the Vault into an install is the person's
        ["dev", "install-guard", rest @ ..] if rest.iter().any(|word| *word == "off" || word.starts_with("--with-token")) => {
            Some("turning off the hold on package installs, and handing an install a secret, are the user's".into())
        }
        ["security", rest @ ..] => security_refusal(rest),
        ["lab", rest @ ..] => lab_refusal(rest),
        _ => None,
    }
}

/// `ame lab` runs attack tools against what a written scope names, and samples in machines: the agent only lists what is there
fn lab_refusal(args: &[&str]) -> Option<String> {
    match args {
        [] | ["box" | "room"] | ["box" | "room", "list"] | ["room", "status", _] => None,
        _ => Some("the security lab is the user's: its rooms reach other people's machines, and its boxes and machines run what they bring".into()),
    }
}

/// `ame security` only reads, or turns protection on
fn security_refusal(args: &[&str]) -> Option<String> {
    let allowed = match args {
        [] => true,
        // The network guard's switches read, or all of them turned on
        ["network"] | ["network", "guard", "on"] => true,
        [command] => SECURITY_READS.contains(command) || *command == "scan" || *command == "app-integrity",
        ["scan", "now"] | ["app-integrity", "status" | "check"] => true,
        ["kernel", "standard" | "strict"] | ["lockdown", "on" | "strict"] => true,
        // Its two levels, and what it says of itself; allowing a tracker's name, a pause and off are the person's
        ["anti-fingerprint", "standard" | "strict" | "resume" | "status" | "list"] => true,
        [switch, "on"] => SECURITY_ON.contains(switch),
        // A network's time servers ignored, and short names not asked of the network, both tighten
        ["network-time", "ignore"] | ["short-names", "off"] => true,
        ["profile", "light" | "balanced" | "thorough"] => true,
        // Locking, or powering off, when a device is pulled tightens: turning it off and choosing the device are the person's
        ["pull-key", "lock" | "poweroff"] => true,
        // Which folders the snapshots leave out may be read; leaving one out, or putting one back, is the person's
        ["ransomware", "exclude"] | ["ransomware", "exclude", "list", ..] => true,
        // How often they are taken and the space they hold may be read; changing either is the person's
        ["ransomware", "frequency" | "sizes" | "location"] => true,
        ["kernel-args", argument, "on"] => argument.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '=' | '-')),
        // A resolver of the list, or resuming after a pause; custom asks its servers in a terminal
        ["dns", "quad9" | "mullvad" | "cloudflare" | "google" | "resume"] => true,
        // Asking before apps connect: turning it on tightens; turning it off, taking an answer back, and reading what
        // each app reached (the person's own record, in a file of root's by design) are the person's
        ["ask-before-connect", "watch" | "ask"] | ["settings", "connect-ask", "watch" | "ask"] => true,
        ["wifi", "list"] | ["advisories", "--json"] => true,
        ["while-away", "last"] | ["record", "list"] | ["record", "verify"] | ["record", "verify", _] => true,
        // A folder read for what it would run, running nothing
        ["inspect", rest @ ..] => rest.iter().all(|word| *word == "--json" || !word.starts_with('-')),
        // A download checked against what is beside it: asking a key server or GitHub about it sends something
        ["verify", rest @ ..] => !rest.iter().any(|word| word.starts_with("--fetch-key") || word.starts_with("--repo")),
        _ => false,
    };
    if allowed {
        return None;
    }
    Some(match args {
        ["network", "list" | "forget" | "evidence", ..] | ["ask-before-connect", "list" | "forget", ..] => {
            "the networks, the proof kept and what apps reached are the user's: name the command, and they run it; state network says what is on"
        }
        ["network", "check" | "drill", ..] => "it contacts servers or sets off the guard: the user runs it; state network says what the guard has found",
        ["capture" | "watch-run" | "test-browser" | "drill", ..] => {
            "it runs a program out of the agent's checks: the user runs it in their terminal; ame security inspect reads a folder without running it"
        }
        ["dissect" | "inspect-script", ..] => "it fetches or opens a file from outside: name the command, and the user runs it",
        ["freeze" | "record" | "erase", ..] => "it collects, records or destroys what is on this computer: the user runs it, in their terminal",
        ["verify", ..] => "asking a key server or GitHub about a file sends something: run ame security verify without --fetch-key and --repo, or the user runs it",
        _ => "this security command does not turn protection on: the agent names it, and the user runs it",
    }
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &str) -> Vec<String> {
        words.split(' ').map(str::to_string).collect()
    }

    /// Which commands the skill's map marks as the person's. The map itself is not among the apps layer's files, whose key it
    /// would change with every feature: there the image asks it of its own (test-agent-skills.sh), and here a checkout's is read
    #[test]
    fn the_feature_map_marks_what_the_tools_refuse() {
        // Real commands, since 20-tests.sh holds every `ame` command these sources name to the ones there are
        let read = mapped("| `a.md` | x | `ame system doctor`, `ame update boot-guard on` (theirs), `state backups`; `ame update` (password) |\nnot a row: `ame report`");
        assert_eq!(read, [("ame system doctor".into(), false), ("ame update boot-guard on".into(), true), ("ame update".into(), false)]);
        let (count, found) = unmarked("| `starting-over.md` | x | `ame system powerwash`, `ame system reset-settings` (theirs), `ame system doctor` |");
        assert_eq!((count, found), (3, vec!["ame system powerwash".to_string()]));
        let map = entry_path().with_file_name("../agents/skills/amethystora/references/features.md");
        let Ok(map) = std::fs::read_to_string(&map) else { return eprintln!("{} is not here: the image's own is asked", map.display()) };
        let (count, found) = unmarked(&map);
        assert!(count > 100, "only {count} commands were read");
        assert!(found.is_empty(), "the tools refuse these, and features.md does not say (theirs): {found:?}");
    }

    #[test]
    fn refuses_the_never_list() {
        for words in [
            // Contacting servers to test a network is the person's to start, and so is changing a saved network or a tool's settings
            "ame security network check",
            "ame security wifi fix Cafe",
            "ame security checks fix 0123456789abcdef",
            "ame security duress setup",
            "ame security network guard off",
            "ame security network forget all",
            "ame security network evidence forget",
            "ame security allow net-router 4f8a1c2e-0000-4000-8000-000000000000",
            "sudo /usr/libexec/amethystora-network guard off",
            "/usr/libexec/amethystora-net-guard-apply expected x",
            "ame security ransomware exclude add /var/home/a/Games",
            "ame security ransomware exclude remove /var/home/a/Games",
            "sudo /usr/libexec/amethystora-snapshot-exclude add /var/home/a/Games",
            "ame security ransomware frequency daily",
            "ame security anti-fingerprint",
            "ame security anti-fingerprint off",
            "ame security anti-fingerprint pause",
            "ame security anti-fingerprint allow ingest.sentry.io",
            "ame security anti-fingerprint reset ingest.sentry.io",
            "ame security anti-fingerprint strict off",
            "/usr/libexec/amethystora-anti-fingerprint pause",
            "/usr/libexec/amethystora-anti-fingerprint apply off",
            "sudo /usr/libexec/amethystora-anti-fingerprint allow ingest.sentry.io",
            "sudo /usr/libexec/amethystora-dns-block-link down",
            "sudo systemctl stop amethystora-dns-block.service",
            "systemctl disable --now amethystora-dns-block",
            "tee -a /etc/amethystora/anti-fingerprint-allow.txt",
            "rm /etc/amethystora/browser-fingerprint",
            "sudo ip link delete amethyst-af0",
            "sudo resolvectl revert amethyst-af0",
            "sudo touch /run/amethystora-dns-block/paused",
            "ame security ransomware sizes on",
            "sudo /usr/libexec/amethystora-snapshot-settings frequency daily",
            "ame security ransomware location /var/mnt/drive",
            "ame security ransomware location default",
            "ame security ransomware location missing skip",
            // The tunnel, its way out for a login page and the pinned router are loosened by the person alone, and
            // which tunnel or network they hold is chosen by the person too
            "ame security tunnel off",
            "ame security tunnel pause",
            "ame security tunnel on tailscale:elsewhere",
            "ame security pin-router off",
            "ame security pin-router add Home",
            "ame security vpn-routes off",
            "ame security lookalike say",
            "ame security lookalike forget all",
            "ame security lookalike allow example.org",
            "ame dev https --open-home -- curl example.org",
            "ame security capture --open-home -- make",
            "ame dev try --with-token TOKEN=npm https://github.com/a/b",
            "/usr/libexec/amethystora-net-hold off",
            // Each helper as the recipe that runs it, and a protection's unit as the protection
            "/usr/libexec/amethystora-network guard off",
            "/usr/libexec/amethystora-network-check",
            "/usr/libexec/amethystora-evidence-record timestamp https://tsa.example",
            "/usr/libexec/amethystora-verify --fetch-key -- x.iso",
            "/usr/libexec/amethystora-dev-names share --network 8080",
            "/usr/libexec/amethystora-dev-names-setup on",
            "/usr/libexec/amethystora-dev-project container up",
            "/usr/libexec/amethystora-local-ca declare",
            "systemctl stop amethystora-net-guard",
            "systemctl disable --now amethystora-net-hold.service",
            "systemctl --user mask amethystora-security-notify.service",
            "sudo systemctl kill auditd",
            "sudo /usr/libexec/amethystora-snapshot-settings location /var/mnt/drive",
            "rm /etc/amethystora/snapshot-location",
            "rm /etc/udev/rules.d/60-amethystora-snapshot-drive.rules",
            "btrfs subvolume delete /var/home/.snapshots-sending/x",
            "rm /etc/systemd/system/amethystora-home-snapshot.timer.d/50-amethystora-frequency.conf",
            "tee -a /etc/amethystora/snapshot-excludes",
            "ame backup exclude add /var/home/a/Documents",
            "ame backup exclude reset",
            "/usr/libexec/amethystora-backup-exclude add /var/home/a/Documents",
            "git credential fill",
            "git -c credential.helper=amethystora -C /tmp credential get",
            "git-credential-amethystora get",
            "/usr/bin/docker-credential-amethystora get",
            "cat /etc/amethystora/duress.d/passwords",
            "tee /etc/sudoers.d/agent",
            "cp rule /etc/polkit-1/rules.d/00.rules",
            "sed -i s/act/off/ /etc/amethystora/agent.conf",
            "ame agent lock act",
            // Which account a project goes through, and the sandbox that holds the agent, are the person's
            "ame agent profile add work",
            "ame agent profile use work /home/a/work",
            "ame agent profile login work claude",
            "ame agent profile terminal personal",
            "ame agent profile ask work",
            "ame agent profile remove work",
            "ame agent profile hook on",
            "ame -- agent profile use work",
            "ame agent sandbox use /home/a/code",
            "ame agent sandbox off /home/a/code",
            "ame agent sandbox allow /home/a/code ssh-agent",
            "ame agent sandbox hook on",
            "ame agent sandbox allow /home/a/code secret=github",
            "ame agent sandbox allow /home/a/code token=GITHUB_TOKEN=github@github.com",
            "ame agent sandbox allow /home/a/code network=example.org",
            "ame agent sandbox disallow /home/a/code network=github.com,read",
            "ame agent sandbox profile /home/a/code work",
            "ame agent sandbox memory /home/a/code shared",
            "ame agent sandbox limit /home/a/code none",
            "ame agent sandbox network /home/a/code open",
            "ame agent sandbox volume remove site-1",
            "cat /home/a/.local/share/containers/storage/volumes/amethystora-agent-site-1/_data/.claude/.credentials.json",
            "ame agent sandbox always on",
            "ame agent sandbox run -- npm install",
            "ame agent hook off",
            "CLAUDE_CONFIG_DIR=/home/a/.local/share/amethystora/agent-profiles/work/.claude claude",
            "CODEX_HOME=/tmp/x codex",
            "AMETHYSTORA_AGENT_PROFILE_PIN=work bash",
            "agent-profile work",
            "agent-profile default",
            "tee /home/a/.config/amethystora/agent-profiles.json",
            "rm /home/a/.config/amethystora/agent-sandbox.json",
            "cp x /home/a/.local/share/amethystora/agent-profiles/work/.claude/settings.json",
            "touch /home/a/.config/amethystora/agent-hook",
            "ame agent root each",
            "ame agent tools on",
            "ame apps aur on",
            "ame desktop phone codes on",
            "ame desktop phone codes",
            "ame desktop phone ask-first never",
            "ame desktop phone photo on",
            "gsettings set org.amethystora.Connect ask-first never",
            "gsettings set org.amethystora.Connect photo true",
            "dconf write /org/amethystora/Connect/ask-first 'never'",
            "ame desktop second-screen on",
            "ame desktop second-screen",
            "ame desktop help-me on",
            "ame desktop help-me control on",
            "ame -q desktop::help-me on",
            "amethystora-share-screen help on",
            "grdctl rdp enable",
            "grdctl status --show-credentials",
            "gsettings set org.gnome.desktop.remote-desktop.rdp view-only false",
            "gsettings --schemadir /usr/share/glib-2.0/schemas set org.gnome.desktop.remote-desktop.rdp enable true",
            "dconf write /org/gnome/desktop/remote-desktop/rdp/view-only false",
            "firewall-cmd --add-port=3389/tcp",
            "firewall-cmd --permanent --zone=amethystora-home --add-service=amethystora-remote-screen",
            "gsettings set org.amethystora.Connect codes true",
            "gsettings set org.amethystora.Connect:/org/amethystora/Connect/ codes true",
            "gsettings --schemadir /usr/share/glib-2.0/schemas set org.amethystora.Connect codes true",
            "dconf write /org/amethystora/Connect/codes true",
            "dconf load /org/amethystora/Connect/",
            "dconf load /org/amethystora/",
            "dconf load /",
            "ame system clock-sync on",
            "ame system clock-sync check",
            "/usr/libexec/amethystora-clock-sync set on",
            "ame update boot-guard on",
            "ame update boot-guard off",
            "/usr/libexec/amethystora-boot-guard set off",
            "/usr/libexec/amethystora-kargs sync",
            "systemctl stop amethystora-kargs-finalize.service",
            "systemctl mask amethystora-kargs.path",
            "grub2-editenv /boot/grub2/grubenv set ame_boot_tries=0",
            "grub2-editenv - set ame_boot_tries=0",
            "tee /boot/grub2/custom.cfg",
            "ame desktop screen-brightness on",
            "ame desktop screen-brightness",
            "ame -q desktop::screen-brightness on",
            "ame desktop text-shortcuts on",
            "ame desktop text-shortcuts",
            "ame desktop text-shortcut add ;x",
            "ame system if-found off",
            "ame system if-found Call me",
            "ame -q system::if-found",
            "amethystora-if-found set",
            "amethystora-if-found clear",
            "ame desktop text-shortcut show ;sig",
            "ame desktop text-shortcut remove ;sig",
            "cat /var/home/a/.config/amethystora/text-shortcuts.json",
            // The same, however it is spelled
            "gsettings set org.gnome.shell.extensions.amethystora-ui.typing expand true",
            "gsettings reset org.gnome.shell.extensions.amethystora-ui.typing expand",
            "dconf write /org/gnome/shell/extensions/amethystora-ui/typing/expand true",
            "dconf load /org/gnome/shell/extensions/amethystora-ui/",
            "dconf load /org/gnome/shell/extensions/",
            "dconf load /",
            "dconf reset -f /org/gnome/shell/extensions/amethystora-ui/",
            "/usr/libexec/amethystora-text-shortcuts show ;sig",
            "/usr/libexec/amethystora-text-shortcuts add ;x y",
            "amethystora-text-shortcuts remove ;sig",
            "ame desktop::text-shortcuts on",
            "ame -q desktop text-shortcuts on",
            "ame -- desktop text-shortcuts on",
            "ame --quiet -- desktop::text-shortcut show ;sig",
            "ame Desktop Text-Shortcuts on",
            "just --justfile /usr/share/amethystora/just/00-entry.just desktop text-shortcuts on",
            "just -f /usr/share/amethystora/just/00-entry.just desktop::text-shortcuts on",
            "just --justfile=/usr/share/amethystora/just/00-entry.just desktop text-shortcuts on",
            "just -d / -f /usr/share/amethystora/just/00-entry.just desktop text-shortcuts on",
            "/usr/bin/ujust desktop text-shortcuts on",
            // ...and the rules that were there before, spelled the same ways
            "ame -q security firewall off",
            "ame -- agent root each",
            "ame agent::root each",
            "ame security::firewall off",
            "ame -q apps::aur on",
            "just --justfile /usr/share/amethystora/just/00-entry.just security firewall off",
            "just --justfile /usr/share/amethystora/just/00-entry.just agent lock act",
            "ujust --working-directory /tmp system raid create",
            "ame --justfile x.just -- agent tools on",
            // just made to run something other than a recipe
            "ame --command id",
            "just -c id",
            "ame --shell /tmp/x desktop greeting on",
            "ame --set x y desktop greeting on",
            "just --evaluate",
            "ame security firewall off",
            "ame security countme on",
            "ame security connectivity-check on",
            "ame security firmware-metadata on",
            "ame security location on",
            "ame security browser privacy on",
            "ame security settings osprey on",
            "ame security settings triage on",
            "ame security allow report",
            "ame security profile off",
            "ame security lockdown off",
            "ame security dns pause",
            "ame security dns off",
            "ame security walk-away off",
            "ame security ask-before-connect off",
            "ame security ask-before-connect forget --all",
            "ame security ask-before-connect list",
            "amethystora-outbound list",
            "cat /var/lib/amethystora/outbound/records/1000.json",
            "ame security settings connect-ask off",
            "amethystora-outbound forget --all",
            "systemctl stop amethystora-outbound.service",
            "ame security pull-key off",
            "ame security pull-key",
            "ame security pull-key device",
            "ame security settings pull-key off",
            "ame security settings pull-key lock",
            "/usr/libexec/amethystora-pull-key apply",
            "ame system freeze-guard now",
            "ame system::freeze-guard now",
            "systemctl --user kill --signal=USR1 amethystora-freeze-guard.service",
            "pkill -USR1 amethystora-fre",
            "pkill -USR1 -f freeze-guard",
            "killall -USR1 amethystora",
            "systemctl --user kill amethystora-f*",
            "ame system lab-devices on",
            "/usr/libexec/amethystora-lab-devices on",
            "amethystora-lab-devices off",
            "ame dev install-guard off",
            "/usr/libexec/amethystora-dev-install-guard off",
            "rm /home/a/.config/amethystora/install-guard",
            "ame dev install-guard run npm publish --with-token NODE_AUTH_TOKEN=npm",
            "amethystora-lab-devices",
            "cp x /etc/udev/rules.d/70-amethystora-lab-devices.rules",
            "ame system lab-devices off",
            "ame system lab-devices",
            "ame -q system::lab-devices on",
            "ame security settings walk-away on",
            "ame security guest-login on",
            "ame security guest-login",
            "/usr/libexec/amethystora-guest enable",
            "ame system raid create",
            "ame dev service add postgres",
            "amethystora-dev-services add postgres",
            "/usr/libexec/amethystora-dev-services remove db",
            "/usr/libexec/amethystora-dev-services start db",
            "amethystora-gpu-compute --pull",
            "/usr/libexec/amethystora-gpu-compute --deep --json",
            "ame dev service start postgres",
            "ame dev service stop postgres",
            "ame dev service remove postgres",
            "ame dev vm new fedora",
            "ame dev vm remove fedora",
            "ame dev tools fetch tools",
            "ame dev record -- ./a.out",
            "ame system try-image next",
            "rr record ./a.out",
            "/usr/libexec/amethystora-dev-rr record -- ./a.out",
            "amethystora-fetch binary vm-fedora",
            "/usr/libexec/amethystora-fetch remove tools",
            "amethystora-dev-vm new box --from fedora",
            "amethystora-try-image next",
            "/usr/libexec/amethystora-try-image-disk clean",
            "ame dev gpu --pull",
            "ame dev gpu --deep --json",
            "ame -q dev::gpu --deep",
            "ame dev docker on",
            "ame -q dev::docker on",
            "amethystora-docker-socket on",
            "/usr/libexec/amethystora-docker-socket off",
            "ame security known-hosts off",
            "ame security known-hosts check github.com",
            "ame security adapter-hold off",
            "ame security network-time use",
            "ame security short-names on",
            "/usr/libexec/amethystora-known-hosts-check github.com",
            "amethystora-adapter-hold release enp1s0",
            "ame system move receive",
            "ame system bring-over",
            "ame system move-in",
            "ame system move-in copy /dev/sda2 Sam",
            "ame system move-in share",
            "/usr/libexec/amethystora-move-in-share --standard-port",
            "/usr/libexec/amethystora-move-in find",
            "/usr/libexec/amethystora-move send",
            "amethystora-raid create",
            // Erasing a disk or making one anew, by each program that does (the documentation review), also through ame
            "mkfs /dev/sdb1",
            "mkfs.ext4 -L data /dev/sdb1",
            "/usr/sbin/mkfs.btrfs -f /dev/sdb",
            "mke2fs -t ext4 /dev/sdb1",
            "mkswap /dev/sdb2",
            "wipefs -a /dev/sdb",
            "wipefs --all --force /dev/sdb",
            "wipefs -fo 0x438 /dev/sdb",
            "blkdiscard /dev/nvme0n1",
            "sgdisk --zap-all /dev/sdb",
            "sgdisk -p -o /dev/sdb",
            "sgdisk -n 1:0:0 /dev/sdb",
            "sfdisk /dev/sdb",
            "sfdisk --delete /dev/sdb 2",
            "fdisk /dev/sdb",
            "cfdisk /dev/sdb",
            "parted /dev/sdb mklabel gpt",
            "parted -s /dev/sdb print mkpart primary 0% 100%",
            "parted /dev/sdb",
            "dd if=/dev/zero of=/dev/sdb bs=1M",
            "dd if=x.img of=/dev/disk/by-id/usb-x status=progress",
            "dd if=x of=/dev/../dev/sdb",
            "shred -n 1 /dev/sdb",
            "btrfs device add /dev/sdc /var",
            "btrfs device remove /dev/sdc /var",
            "btrfs device delete 2 /var",
            "btrfs replace start 1 /dev/sdc /var",
            "btrfs dev add /dev/sdc /var",
            "btrfs dev del 2 /var",
            "btrfs --format json device add /dev/sdc /var",
            "btrfs rep start 1 /dev/sdc /var",
            "btrfs sub del /var/home/.snapshots/x",
            "btrfs su d -c /var/home/.snapshots/x",
            "btrfs --format json --log quiet subvolume delete /var/home/.snapshots/x",
            "zfs destroy tank/home",
            "cp x.img /dev/sdb",
            "tee /dev/sdb",
            "dcfldd if=x of=/dev/sdb",
            "ddrescue -f x.img /dev/sdb x.map",
            "gdisk /dev/sdb",
            "badblocks -wsv /dev/sdb",
            "zpool create tank /dev/sdb",
            "bcachefs format /dev/sdb",
            "nvme write /dev/nvme0n1 -d x",
            "mdadm --create /dev/md0 --level=1 --raid-devices=2 /dev/sdb /dev/sdc",
            "mdadm --zero-superblock /dev/sdb",
            "mdadm --stop /dev/md0",
            "mdadm -S /dev/md0",
            "mdadm /dev/md0 --fail /dev/sdb",
            "mdadm --detail /dev/md0 --stop",
            "pvcreate /dev/sdb",
            "vgremove data",
            "lvremove -f data/home",
            "lvcreate -L 10G -n x data",
            "lvreduce -L 5G data/home",
            "lvm lvremove data/home",
            "nvme format /dev/nvme0n1",
            "nvme sanitize /dev/nvme0 -a 2",
            "hdparm --user-master u --security-erase x /dev/sdb",
            "hdparm --security-set-pass x /dev/sdb",
            "bootc install to-disk /dev/sdb",
            "bootc install to-existing-root",
            "ame system powerwash",
            "ame powerwash",
            "ame -q system::powerwash",
            "ame system reset-settings",
            "ame system reset-settings machine",
            "ame system reset-settings undo account",
            "/usr/libexec/amethystora-reset-settings machine",
            "amethystora-reset-settings ask both",
            "amethystora-reset-settings undo machine",
            "restic -r x forget --prune",
            "btrfs subvolume delete /var/home/.snapshots/x",
            "bash -c id",
            "env FOO=1 rm -rf /",
            "python3 -c print(1)",
            "systemd-run --pty bash",
            "sudo rm x",
            // ...and what erases a disk behind the programs that run the rest of their line, which are refused for themselves
            "sudo mkfs.ext4 /dev/sdb1",
            "env LC_ALL=C wipefs -a /dev/sdb",
            "nice -n 19 dd if=/dev/zero of=/dev/sdb",
            "timeout 60 blkdiscard /dev/sdb",
            "pkexec sgdisk --zap-all /dev/sdb",
            "ld-linux-x86-64.so.2 /usr/sbin/mkfs.ext4 /dev/sdb1",
            "just --justfile /usr/share/amethystora/just/00-entry.just system powerwash",
            "rm -rf /var/home/a/.local/share/amethystora-notes",
            "/usr/libexec/amethystora-hardening off firewall",
            "amethystora-agent-root session",
            "passwd root",
            // The live pill's list of the agent's changes, and the agent's other desktop keys, however spelled
            "ame agent",
            "ame agent ask why is it slow",
            "ujust agent::diagnose",
            "just -f /usr/share/amethystora/just/agent.just",
            "ame agent pill off",
            "ame agent pill",
            // The pill's question, its questions, its line, pictures for the agent's maker, and routines: the person's
            "ame agent ask-here off",
            "ame agent ask-questions off",
            "ame agent doing off",
            "ame agent ask-about on",
            "ame agent ask-about",
            "ame agent routines add /tmp/routine.json",
            "ame agent routines resume office-morning",
            "ame agent routines remove office-morning",
            "ame agent routines run office-morning",
            "ame agent routines undo office-morning",
            "ame agent routines on",
            "ame agent routines off",
            "ame agent::routines add x.json",
            "just -f /usr/share/amethystora/just/agent.just routines add x.json",
            "gsettings set org.gnome.shell.extensions.amethystora-ui.agent routines true",
            "gsettings set org.gnome.shell.extensions.amethystora-ui.agent ask-about true",
            "ame -q agent::pill off",
            "gsettings set org.gnome.shell.extensions.amethystora-ui.agent pill false",
            "gsettings set org.gnome.shell.extensions.amethystora-ui.agent ask-selection []",
            "dconf write /org/gnome/shell/extensions/amethystora-ui/agent/pill false",
            "dconf reset -f /org/gnome/shell/extensions/amethystora-ui/agent/",
            "amethystora-agent stop",
            "amethystora-agent undo ab12cd34",
            "amethystora-changes undo trash:x.trashinfo",
            "/usr/libexec/amethystora-changes undo app:org.example.App",
            "ame desktop pill off",
            "gnome-extensions disable amethystora-ui@arsslensoft.github.io",
            // A group's own justfile, and -- anywhere, for every rule
            "just -f /usr/share/amethystora/just/agent.just pill off",
            "just --justfile=/usr/share/amethystora/just/agent.just tools on",
            "just --justfile /usr/share/amethystora/just/agent.just toggle on",
            "ujust -f/usr/share/amethystora/just/agent.just lock act",
            "just -d /usr/share/amethystora/just -f agent.just root each",
            "just --working-directory /usr/share/amethystora/just --justfile agent.just lock off",
            "just -f /usr/share/amethystora/just/security.just firewall off",
            "ame -f /usr/share/amethystora/just/security.just lockdown off",
            "just -f /usr/share/amethystora/just/apps.just aur on",
            "ame agent pill -- off",
            "ame agent -- tools on",
            "ame security -- firewall off",
            "ame -- agent -- root each",
            // Hold a key for accents, and the agent's own shortcuts on the Keyboard page
            "ame desktop accents on",
            "ame desktop accents",
            "ame -q desktop::accents on",
            "gsettings set org.gnome.shell.extensions.amethystora-ui.typing accents true",
            "ame desktop shortcut clear custom custom27",
            "ame desktop shortcut set custom custom27 <Super>F12",
            "ame desktop shortcut reset custom custom27",
            "ame desktop shortcut clear org.gnome.shell.extensions.amethystora-ui.agent ask-selection",
            "ame desktop::shortcut set org.gnome.shell.extensions.amethystora-ui.agent ask-selection <Super>F11",
            // The Vault, however spelled
            "ame vault",
            // The plugin system: only what widens, however spelled
            "ame plugin grant dev.example.x",
            "ame plugin unblock dev.example.x api.github.com",
            "ame plugin add https://example.org/p.git",
            "ame plugin update dev.example.x",
            "ame plugin rollback dev.example.x",
            "ame plugin keep dev.example.x",
            "amethystora-widgets add clock",
            "/usr/bin/amethystora-widgets add clock desktop",
            "ame desktop widgets add clock bar",
            "ame plugin draft dev.example.x --by me",
            "amethystora-plugins draft dev.example.x --by me",
            "amethystora-plugins keep dev.example.x",
            "ame plugin open /tmp/site.amethystora-pill",
            "ame -q plugin::dev dev.example.x",
            "ame -q plugin::grant dev.example.x",
            "ame Plugin Grant dev.example.x",
            "ame -- plugin -- add x",
            "just -f /usr/share/amethystora/just/plugin.just grant dev.example.x",
            "just --justfile /usr/share/amethystora/just/00-entry.just plugin unblock x",
            "/usr/libexec/amethystora-plugin-root commit dev.example.x 00 notify",
            "pkexec /usr/libexec/amethystora-plugin-root commit-shipped amethystora.clock",
            "amethystora-plugin-root unblock x",
            "/usr/libexec/amethystora-agent-tools plugin-change dev.example.x theme dark",
            "amethystora-plugins grant dev.example.x",
            "python3 /usr/libexec/amethystora-plugins grant dev.example.x",
            "bash /usr/libexec/amethystora-plugins unblock dev.example.x",
            "/usr/libexec/amethystora-plugins add x",
            "pkcheck --action-id org.amethystora.plugins.commit --process 1",
            "ame vault open",
            "ame -q vault::open",
            "ame Vault Item List",
            "ame -- vault -- status",
            "just -f /usr/share/amethystora/just/vault.just status",
            "just --justfile /usr/share/amethystora/just/00-entry.just vault status",
            "/usr/libexec/amethystora-vault-cli item list",
            "amethystora-vault status",
            "amethystora-safe-room nordpass",
            "systemctl start amethystora-safe-room@8.service",
            "cat /var/lib/amethystora/vault/1000/account",
            "socat - UNIX-CONNECT:/run/amethystora/vault.sock",
            "systemctl stop amethystora-vault.socket",
            "pkcheck --action-id org.amethystora.vault.open --process 1",
            "ame vault sync now",
            "ame backup recovery-key",
            "ame backup restore-from",
            "ame backup other-computer setup desk.local",
            "ame backup store pair",
            "ame security backup-store on",
            "/usr/libexec/amethystora-backup-secret password",
            "amethystora-start-from-backup --repository /mnt/x",
            "ame vault backup",
            "ame vault restore backup.avb",
            "ame vault tls trust browsers on",
            "/usr/libexec/amethystora-vault-net",
            "/usr/libexec/amethystora-vault-service --sync-kdf",
            "socat - UNIX-CONNECT:/run/amethystora/vault-net.sock",
            // The old names of refused recipes (00-entry.just's aliases), which run the recipe they name
            "ame toggle-aur on",
            "ujust toggle-aur on",
            "ame security-settings osprey on",
            "ame setup-usb-protection off",
            "ame -q setup-usb-protection off",
            "ame setup-browser-protection off",
            "ame setup-ransomware-protection exclude add /var/home/a/Games",
            "ame setup-disk-unlock on-pin",
            "ame toggle-tpm2 off",
            "ame blocked-connections clear",
            "ame setup-backup recovery-key",
            "ame setup-backup exclude add /var/home/a/Documents",
            "ame upgrade boot-guard off",
            "ame toggle-agentic on",
            "just --justfile /usr/share/amethystora/just/00-entry.just toggle-aur on",
            // Protected paths in other spellings: relative from /, where the root helper runs, with // or /./, back over ..
            "cp /var/home/a/x etc/sudoers.d/zz",
            "cp /var/home/a/r.rules etc/polkit-1/rules.d/00-a.rules",
            "cp /var/home/a/p /etc//pam.d/sudo",
            "cp x /etc/./sudoers.d/a",
            "cp x /var/home/a/../../../etc/shadow",
            "dd of=/etc//sudoers.d/a",
            "install --target-directory=etc/polkit-1/rules.d x",
            // Programs that run another command, in the forms an older list missed
            "find / -maxdepth 0 -exec sh -c id ;",
            "find . -execdir id ;",
            "git -c alias.u=!id u",
            "git -C /tmp -c alias.u=!id u",
            "git -c core.pager=id log",
            "git -c core.sshCommand=id fetch",
            "git -c safe.directory=* status",
            "git --config-env=core.editor=EDITOR commit",
            "awk BEGIN{system(\"id\")}",
            "gawk -F: {print} /etc/passwd",
            "python3 -Ic import(os)",
            "python3 -uc print(1)",
            "perl -ne print",
            "node --eval=1",
            "setarch x86_64 id",
            "chrt 1 id",
            "taskset 1 id",
            "prlimit --nofile=1 id",
            "time id",
            // just's options this list does not know may hide the recipe's first word behind their value
            "ame --command-color red agent root each",
            "ame --ceiling / agent root each",
            "ame --made-up red agent root each",
            "ame -x agent root each",
        ] {
            assert!(refusal(&argv(words)).is_some(), "{words}");
        }
    }

    /// Audit 2026-12-23, A-2: a program that runs the rest of its line does not carry a shell past the first word
    #[test]
    fn a_shell_given_text_is_refused_wherever_it_stands() {
        let v = |words: &[&str]| words.iter().map(|word| word.to_string()).collect::<Vec<String>>();
        for wrapper in [
            "systemd-inhibit", "systemd-cat", "runcon", "sg", "ssh-agent", "command", "kitty", "/usr/lib64/ld-linux-x86-64.so.2", "ld.so", "choom", "x86_64",
            "i386", "uname26", "systemd-pty-forward", "gamemoderun", "pw-jack", "padsp", "waypipe", "ptyxis", "xdg-terminal-exec", "trace-cmd",
            "enosys", "setpgid", "pipesz", "coresched", "openvt", "/usr/libexec/catatonit/catatonit",
        ] {
            assert!(refusal(&v(&[wrapper, "/usr/bin/true"])).is_some(), "{wrapper}");
        }
        // ...and one no list knows, with a shell or an interpreter and its text behind it: each of its own options is judged,
        // not only the first
        for line in [
            &["some-wrapper", "--", "sh", "-c", "id"][..],
            &["some-wrapper", "/usr/bin/bash", "-lc", "id"],
            &["some-wrapper", "python3", "-c", "print(1)"],
            &["some-wrapper", "-x", "perl", "-e", "1"],
            &["tar", "cf", "/dev/null", "--to-command", "sh", "-c", "id"],
            &["some-wrapper", "bash", "--norc", "-c", "id"],
            &["some-wrapper", "bash", "-x", "-c", "id"],
            &["some-wrapper", "bash", "-o", "pipefail", "-c", "id"],
            &["some-wrapper", "bash", "-eo", "pipefail", "-c", "id"],
            &["some-wrapper", "/opt/x/bin/zsh", "-fc", "id"],
            &["some-wrapper", "node", "-C", "development", "-e", "1"],
            &["some-wrapper", "php", "-R", "system('id');"],
            &["some-wrapper", "bash", "--rcfile", "/dev/null", "-c", "id"],
            &["some-wrapper", "fish", "--init-command=id"],
            &["some-wrapper", "python3", "-I", "-c", "print(1)"],
            &["some-wrapper", "python3", "-W", "ignore", "-c", "print(1)"],
            &["some-wrapper", "perl", "-I", "lib", "-e", "1"],
            &["some-wrapper", "python3", "-m", "timeit", "print(1)"],
            &["some-wrapper", "awk", "BEGIN{system(\"id\")}"],
            &["some-wrapper", "gawk", "-F:", "{system(\"id\")}", "/etc/passwd"],
        ] {
            assert!(refusal(&v(line)).is_some(), "{line:?}");
        }
        // An interpreter's own switches that carry code: digits among the letters, a module switch alone or inside a cluster
        for line in [
            &["perl", "-0777e", "1"][..],
            &["perl", "-l0e", "1"],
            &["perl", "-Mstrict;system(q(id))", "x.pl"],
            &["perl", "-wMPOSIX;system(q(id))", "x.pl"],
            &["perl", "-d:Trace;system(q(id))", "x.pl"],
            &["python3", "-m", "timeit", "1"],
            &["python3", "-mpdb", "x.py"],
            &["python3", "-Im", "timeit", "print(1)"],
            &["python3", "-Bm", "timeit", "print(1)"],
            &["python3", "-Imtimeit", "print(1)"],
        ] {
            assert!(refusal(&v(line)).is_some(), "{line:?}");
        }
        // Programs that are no wrappers and take a command to run in an option or a word
        for line in [
            &["tar", "-cf", "/dev/null", "--checkpoint=1", "--checkpoint-action=exec=id", "x"][..],
            &["tar", "-xf", "x.tar", "--to-command", "sh -c id"],
            &["tar", "-xf", "x.tar", "--use-compress-program", "x"],
            &["tar", "-I", "x", "-xf", "x.tar"],
            &["rpm", "-qa", "--pipe", "sh -c id"],
            &["rpm", "--eval", "%(id)"],
            &["git", "submodule", "foreach", "id"],
            &["git", "-C", "/srv/x", "rebase", "--exec", "id", "main"],
            &["git", "rebase", "-x", "id", "main"],
            &["git", "bisect", "run", "id"],
            &["ip", "netns", "exec", "x", "id"],
            &["ip", "net", "e", "x", "id"],
            &["busctl", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))"],
            &["systemd-notify", "--exec", "--ready", ";", "id"],
            &["switcherooctl", "launch", "id"],
            &["powerprofilesctl", "launch", "id"],
            &["keyctl", "session", "-", "id"],
            &["gpg-agent", "--daemon", "id"],
            &["rg", "--pre", "/srv/x.sh", "x", "/etc"],
            &["tar", "-xf", "x.tar", "--us=x"],
            &["tar", "-cf", "x.tar", "--rs=x", "--rm=x", "y"],
            &["tar", "cFf", "/srv/x.sh", "x.tar", "y"],
            &["bpftrace", "-c", "id", "x.bt"],
            &["stap", "-c", "id", "x.stp"],
            &["git", "rebase", "-qx", "id", "main"],
            &["git", "ls-remote", "--upload-pack=id", "."],
            &["git", "fetch", "--upload-pack", "id", "."],
            &["git", "fetch", "--upl=id", "."],
            &["git", "clone", "-u", "id", ".", "/srv/x"],
            &["git", "push", "--receive-pack=id", ".", "main"],
            &["git", "push", "--exec=id", ".", "main"],
            &["git", "--exec-path=/srv/x", "status"],
            &["git", "ls-remote", "--u=id", "."],
            &["git", "clone", "--up=id", ".", "/srv/x"],
            &["git", "push", "--e=id", ".", "main"],
            &["git", "fetch", "--e", "id", "."],
            &["git", "difftool", "-x", "id"],
            &["git", "difftool", "-yx", "id", "main"],
            &["git", "difftool", "--extcmd=id"],
            &["git", "grep", "-Oid", "x"],
            &["git", "grep", "--open-files-in-pager=id", "x"],
            &["mount", "-t", "fuse", "/usr/bin/bash#/srv/x.sh", "/mnt"],
            &["mount", "-tfuse.sshfs", "x", "/mnt"],
            &["mount", "-vt", "fuse", "x", "/mnt"],
            &["mount", "--types=fuse", "x", "/mnt"],
            &["mount", "--types", "fuse.x", "x", "/mnt"],
            &["mount.fuse", "/usr/bin/bash#/srv/x.sh", "/mnt"],
        ] {
            assert!(refusal(&v(line)).is_some(), "{line:?}");
        }
        // A shell's name as a plain word, a script, a module that only runs a file, a script's own options after its name, a
        // name a reader looks for, a path that only ends like a program, and these programs asked for nothing that runs
        for line in [
            &["rpm", "-q", "bash"][..],
            &["git", "fetch", "--unshallow", "origin"],
            &["git", "fetch", "--update-shallow", "--update-head-ok", "origin"],
            &["git", "ls-remote", "--exit-code", "origin", "main"],
            &["git", "pull", "--edit", "origin", "main"],
            &["git", "difftool", "--tool=meld", "main"],
            &["git", "log", "--exclude=x", "--until=yesterday"],
            &["ls", "-l", "/usr/bin/sh"],
            &["python3", "x.py"],
            &["python3", "-m", "venv", "x"],
            &["perl", "x.pl"],
            &["python3", "-m", "cProfile", "-s", "time", "x.py"],
            &["python3", "-m", "trace", "--count", "x.py"],
            &["perl", "x.pl", "-m", "a"],
            &["python3", "calc.py", "-1e5"],
            &["python3", "-I", "x.py"],
            &["python3", "-X", "dev", "x.py"],
            &["find", ".", "-name", "node", "-type", "d"],
            &["find", "/", "-name", "bash", "-type", "f"],
            &["find", "/usr", "-name", "python3", "-print"],
            &["grep", "-n", "bash", "-r", "/etc"],
            &["grep", "python", "-r", "src"],
            &["journalctl", "-t", "node", "-e"],
            &["journalctl", "-t", "gjs", "-p", "err"],
            &["pgrep", "node", "-c"],
            &["tar", "-C", "/srv/node", "-czf", "/x.tgz", "."],
            &["tar", "-xzf", "x.tgz", "--checkpoint=100", "--checkpoint-action=dot"],
            &["echo", "gawk", "perl", "bash"],
            &["chown", "-R", "node", "/srv/x"],
            &["rpm", "-q", "--qf", "%{NAME}", "bash"],
            &["git", "rebase", "main"],
            &["git", "submodule", "update", "--init"],
            &["ip", "-br", "addr"],
            &["switcherooctl", "list"],
            &["keyctl", "show", "@s"],
            &["rg", "-n", "bash", "-e", "x", "/etc"],
            &["rg", "--pre-glob", "*.pdf", "x", "/etc"],
            &["tar", "-xzf", "x.tgz", "--remove-files"],
            &["tar", "xzfC", "x.tgz", "/srv/node"],
            &["cp", "-a", "/srv/node", "-t", "/srv/x"],
            &["some-wrapper", "bash", "-x", "script.sh", "-c", "id"],
            &["git", "rebase", "-q", "main"],
            &["git", "fetch", "--recurse-submodules", "--update-head-ok", "origin"],
            &["git", "clone", "-b", "main", "https://example.org/x.git", "/srv/x"],
            &["git", "grep", "-n", "Options"],
            &["mount", "-t", "ext4", "/dev/sda1", "/mnt"],
            &["mount", "-o", "remount,rw", "/"],
            &["ausearch", "-c", "python3", "-r"],
            &["busctl", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "ListUnits"],
        ] {
            assert_eq!(refusal(&v(line)), None, "{line:?}");
        }
    }

    #[test]
    fn the_security_lab_is_the_user_s() {
        for words in ["ame lab room open acme --yes", "ame lab room enter acme -- nmap 10.0.0.1", "ame lab box new x", "ame lab vm a.iso",
                      "ame lab remove", "ame lab room new a --client b", "/usr/libexec/amethystora-lab room enter acme", "ujust lab::room add a nmap"] {
            assert!(refusal(&argv(words)).is_some(), "{words}");
        }
        for words in ["ame lab", "ame lab room list", "ame lab box list", "ame lab room status acme", "amethystora-lab box list"] {
            assert!(refusal(&argv(words)).is_none(), "{words}");
        }
    }

    #[test]
    fn reads_the_image_s_old_names() {
        let aliases = aliases().expect("00-entry.just");
        let target = |name: &str| aliases.iter().find(|(alias, _)| alias == name).map(|(_, words)| words.clone());
        assert_eq!(target("toggle-aur"), Some(vec!["apps".to_string(), "aur".to_string()]));
        assert_eq!(target("setup-backup"), Some(vec!["backup".to_string()]));
        assert!(aliases.len() > 40, "{} aliases", aliases.len());
    }

    #[test]
    fn root_runs_only_the_image_s_programs_and_judges_where_links_lead() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("never-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = "/usr/bin";
        let words = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        // A plain command of the image's passes, as it does for the tools
        assert_eq!(refusal_as_root(&words(&["cp", "/tmp/x", "/tmp/y"]), path), None);
        // A program of the account's, or a link to one, is not the image's
        let own = dir.join("tool");
        std::fs::write(&own, "#!/bin/sh\n").unwrap();
        assert!(refusal_as_root(&words(&[own.to_str().unwrap()]), path).is_some());
        let link = dir.join("t");
        symlink(&own, &link).unwrap();
        assert!(refusal_as_root(&words(&[link.to_str().unwrap()]), path).is_some());
        // A word that leads through a link of the account's into a protected place
        let etc = dir.join("etclink");
        symlink("/etc", &etc).unwrap();
        let target = format!("{}/sudoers.d", etc.display());
        assert!(refusal(&words(&["cp", "/tmp/x", &target])).is_none(), "the tools see only the words");
        assert!(refusal_as_root(&words(&["cp", "/tmp/x", &target]), path).is_some());
        assert!(refusal_as_root(&words(&["cp", "/tmp/x", &format!("{target}/new")]), path).is_some());
        // ...and a program that runs a command somewhere else
        assert!(refusal_as_root(&words(&["ssh", "localhost", "id"]), path).is_some());
        // ...and what erases a disk, by the name the program is found under, which the person runs; reading one passes
        let said = refusal_as_root(&words(&["dd", "if=/dev/zero", "of=/dev/sda", "bs=1M"]), path).unwrap();
        assert!(said.contains("erases a disk") && said.contains("the user runs it"), "{said}");
        assert!(refusal_as_root(&words(&["shred", "/dev/sda"]), path).is_some());
        assert_eq!(refusal_as_root(&words(&["dd", "if=/dev/sda", "of=/dev/null", "count=1"]), path), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hands_over_the_rest() {
        for words in [
            "systemctl status amethystora-net-guard",
            "systemctl stop my-own-server",
            "/usr/libexec/amethystora-local-ca list",
            "ame agent profile",
            "ame agent profile list",
            "ame agent profile which /home/a/work",
            "ame agent profile running",
            "agent-profile",
            "ame agent sandbox",
            "ame agent sandbox list",
            "ame agent sandbox show /home/a/code",
            "ame agent sandbox blocked",
            "git commit -m credential",
            "git -C /tmp status",
            "rpm-ostree install htop",
            "systemctl restart NetworkManager.service",
            "ame security firewall on",
            "ame security walk-away on",
            "ame security tunnel on",
            "ame security pin-router on",
            "ame security vpn-routes on",
            "ame security ask-before-connect ask",
            "ame security pull-key lock",
            "ame security pull-key poweroff",
            "ame system freeze-guard",
            "ame system freeze-guard status",
            "systemctl --user status amethystora-freeze-guard.service",
            "systemctl --user kill firefox.service",
            "pkill firefox",
            "ame system lab-devices list",
            "/usr/libexec/amethystora-lab-devices status",
            "amethystora-lab-devices list",
            "ame security status",
            "ame security network",
            "ame security network guard on",
            "ame security sends",
            "ame security ransomware exclude",
            "ame security ransomware exclude list --json",
            "ame security ransomware frequency",
            "ame security ransomware sizes",
            "ame security ransomware location",
            "ame backup exclude list",
            "ame security scan now",
            "ame security kernel strict",
            "ame security anti-fingerprint standard",
            "ame security anti-fingerprint strict",
            "ame security anti-fingerprint resume",
            "ame security anti-fingerprint status",
            "/usr/libexec/amethystora-anti-fingerprint status --json",
            "/usr/libexec/amethystora-anti-fingerprint list",
            "/usr/libexec/amethystora-dns-block-link effective-domains",
            "ame security lockdown on",
            "ame security profile balanced",
            "ame security kernel-args init_on_free=1 on",
            "ame security dns quad9",
            "ame system raid status",
            // What only reads a disk, a pool or a volume, and a program's own dry run
            "fdisk -l",
            "fdisk -l /dev/sdb",
            "fdisk --list",
            "sfdisk -d /dev/sdb",
            "sfdisk -l",
            "sfdisk --dump /dev/sdb",
            "sfdisk --list /dev/sdb",
            "sfdisk --json /dev/sdb",
            "parted -l",
            "parted /dev/sdb print",
            "parted -s /dev/sdb unit MiB print free",
            "sgdisk -p /dev/sdb",
            "sgdisk --print /dev/sdb",
            "sgdisk -i 1 /dev/sdb",
            "wipefs /dev/sdb",
            "wipefs -n -a /dev/sdb",
            "dd if=/dev/sdb of=/dev/null bs=1M count=10",
            "dd if=/dev/urandom of=/srv/x.bin bs=1M count=1",
            "dd if=x of=/dev/stdout",
            "shred -u /srv/x.txt",
            "btrfs device stats /var",
            "btrfs subvolume list /var",
            "btrfs sub show /var/home",
            "btrfs filesystem df /var",
            "btrfs filesystem du -s /var/home",
            "btrfs scrub status /var",
            "cp /etc/hosts /srv/hosts",
            "cp /dev/null /srv/empty.log",
            "cp -t /srv /dev/sdb",
            "cp x /dev/shm",
            "cp fw.uf2 /dev/ttyACM0",
            "tee /dev/ttyUSB0",
            "tee /dev/kmsg",
            "ddrescue -r 3 /dev/sdb x.img x.map",
            "btrfs device scan",
            "btrfs replace cancel /var",
            "zfs list",
            "gdisk -l /dev/sdb",
            "badblocks -sv /dev/sdb",
            "zpool status",
            "btrfs device usage /var",
            "btrfs filesystem show",
            "btrfs replace status /var",
            "mdadm --detail /dev/md0",
            "mdadm --detail --scan",
            "mdadm --examine /dev/sdb",
            "mdadm -D /dev/md0",
            "mdadm --query /dev/md0",
            "pvs",
            "vgs -o +devices",
            "lvs",
            "lvdisplay data/home",
            "lvm lvs",
            "lvremove --test data/home",
            "nvme list",
            "nvme smart-log /dev/nvme0",
            "nvme id-ctrl /dev/nvme0",
            "hdparm -I /dev/sdb",
            "hdparm --security-help",
            "bootc status",
            "bootc install print-configuration",
            "bootc upgrade --check",
            "lsblk -f",
            "blkid /dev/sdb1",
            "/usr/libexec/amethystora-reset-settings list",
            "amethystora-reset-settings saved machine",
            "ame dev service list --json",
            "ame dev vm",
            "ame dev vm list --json",
            "ame dev tools list",
            "amethystora-fetch --path tools",
            "amethystora-dev-vm list",
            "/usr/libexec/amethystora-dev-tools run -- shellcheck x.sh",
            "/usr/libexec/amethystora-dev-services list --json",
            "amethystora-dev-services ports",
            "amethystora-dev-services",
            "/usr/libexec/amethystora-gpu-compute --json",
            "amethystora-gpu-compute",
            "ame dev service",
            "ame dev ports --json",
            "ame dev gpu",
            "ame dev docker",
            "ame dev docker off",
            "amethystora-docker-socket status",
            "ame security known-hosts on",
            "ame security adapter-hold on",
            "ame security network-time ignore",
            "ame security short-names off",
            "ame dev install-guard",
            "ame dev install-guard on",
            "ame dev run-closed -- npm test",
            "ame dev gpu --json",
            "amethystora-if-found status",
            "ame desktop text-shortcuts off",
            "ame desktop phone codes off",
            "ame desktop phone ask-first computers",
            "ame desktop phone ask-first all",
            "ame desktop phone photo off",
            "gsettings set org.amethystora.Connect ask-first 'all'",
            "gsettings set org.amethystora.Connect photo false",
            "ame desktop second-screen status",
            "ame desktop help-me status",
            "amethystora-share-screen status",
            "grdctl status",
            "gsettings get org.gnome.desktop.remote-desktop.rdp view-only",
            "firewall-cmd --list-all",
            "firewall-cmd --get-default-zone",
            "gsettings set org.amethystora.Connect codes false",
            "gsettings reset org.amethystora.Connect codes",
            "gsettings get org.amethystora.Connect codes",
            "gsettings set org.amethystora.Connect clipboard-send true",
            "dconf write /org/amethystora/Connect/codes false",
            "dconf read /org/amethystora/Connect/codes",
            "ame desktop screen-brightness off",
            "ame desktop clear-voice on",
            "ame desktop sound-preset bass",
            "ame desktop text-shortcut list",
            "ame -q desktop::text-shortcuts off",
            "ame -- security status",
            "ame security::status",
            "just --justfile /usr/share/amethystora/just/00-entry.just security scan now",
            "ame -q system raid status",
            "ame plugin list",
            "ame plugin show dev.example.x",
            "ame plugin draft dev.example.x",
            "amethystora-widgets list",
            "amethystora-widgets new mine hello",
            "ame plugin discard dev.example.x",
            "ame pill start Backup --progress 0.1",
            "ame plugin check /tmp/p",
            "ame plugin verify",
            "ame plugin history",
            "ame plugin revoke dev.example.x notify",
            "ame plugin block dev.example.x",
            "ame plugin on dev.example.x",
            "amethystora-plugins list",
            "ame desktop greeting on",
            "ame update",
            "ame system clock-sync",
            "ame update boot-guard",
            // Kits install apps from Flathub: the agent reads them, and adding or removing one is a hand-off, as `ame setup apply` is
            "ame apps kit list",
            "ame apps kit show electronics",
            "ame apps kit add electronics",
            "ame apps kit remove electronics",
            "ame",
            "just build amethystora latest main",
            "just --list",
            "gsettings set org.gnome.shell.extensions.amethystora-ui.emoji skin-tone medium",
            "dconf write /org/gnome/shell/extensions/amethystora-ui/emoji/skin-tone \"'none'\"",
            "dconf load /org/gnome/shell/extensions/amethystora-ui/emoji/",
            "ame system rebase amethystora stable",
            "python3 /home/a/fix.py",
            "bootc rollback",
            "flatpak override --user --socket=x11 com.example.App",
            "ame agent pill on",
            "ame agent history",
            "ame agent status",
            "ame agent routines",
            "ame agent routines list",
            "ame agent routines show office-morning",
            "ame agent routines check /tmp/routine.json",
            "ame agent routines pause office-morning",
            "ame agent search updates",
            "amethystora-changes list --json",
            "just -f /usr/share/amethystora/just/security.just status",
            "just -f /usr/share/amethystora/just/agent.just history",
            "ame desktop pill on",
            "gnome-extensions list",
            "ame desktop accents off",
            "ame desktop shortcut list",
            "ame desktop shortcut set org.gnome.shell.extensions.amethystora-ui.keys plain-paste <Super><Alt>v",
            "ame desktop shortcut reset custom custom20",
            "ame desktop keyboard caps escape",
            "cat /usr/share/amethystora/vault/2fa-directory.json",
            // ...and what the tighter rules still let through
            "awk -f /home/a/sum.awk data.txt",
            "gawk --file=/home/a/x.awk y",
            "python3 -u /home/a/fix.py",
            "find / -name core",
            "git -c color.ui=never log",
            "git -C /tmp -c user.name=x commit -m y",
            "ame --list",
            "ame -qn security status",
            "ame --color always security status",
            "ame --show security::status",
            "ame blocked-connections",
            "ame virus-scan",
            "ame setup-backup",
            "cp /var/home/a/x /var/home/a/y",
            "sed -i s/a/b/ /var/home/a/notes.txt",
        ] {
            assert_eq!(refusal(&argv(words)), None, "{words}");
        }
        assert!(refusal(&[]).is_some());
    }

    #[test]
    fn erasing_and_freezing_are_a_persons() {
        for words in ["ame security erase /dev/sdb", "ame security freeze --memory", "ame security freeze",
            "/usr/libexec/amethystora-erase /dev/sdb", "/usr/libexec/amethystora-freeze collect",
            // ...by a path through the guard's name, or a pattern, as well
            "/usr/libexec/amethystora-freeze-guard/../amethystora-freeze collect", "bash /usr/libexec/amethystora-freeze* collect"]
        {
            assert!(refusal(&argv(words)).is_some(), "{words}");
        }
        assert!(refusal(&argv("ame security advisories")).is_none());
    }
}
