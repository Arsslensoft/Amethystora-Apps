//! Which factors are on, read from /etc/pam.d/system-auth as authselect wrote it: the one place `ame security` turns the
//! fingerprint and the security key on and off. The module takes over only when the file's auth lines are the image's own
//! local setup, line for line, because the lines after it in polkit-1 are that setup again. Anything else (a domain
//! joined, two-factor keys, systemd-homed, a line added by hand) is `None`, and polkit-1 then asks system-auth as it is.
//!
//! The login and lock screens' gdm-password-auth-substack reads password-auth the same way ([`Stack::PasswordAuth`]): there
//! the lines after it are that setup with the password asked before the key, and anything else is password-auth as it is.

use std::io::Read;
use std::os::unix::fs::MetadataExt;

/// Where authselect writes the stack that sudo and polkit share
pub const SYSTEM_AUTH: &str = "/etc/pam.d/system-auth";
/// Where authselect writes the stack of GDM's password service (the login and lock screens) and SSH
pub const PASSWORD_AUTH: &str = "/etc/pam.d/password-auth";

/// One of the two stacks authselect writes that the module reads
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stack {
    /// sudo, su, the text consoles and polkit: the fingerprint, then the key, then the password
    SystemAuth,
    /// GDM's password service and SSH: the key, then the password; the fingerprint has a GDM service of its own
    PasswordAuth,
}

impl Stack {
    /// The stack a line of polkit-1 or gdm-password-auth-substack names after its mode, system-auth when it names none
    pub fn named(name: Option<&[u8]>) -> Option<Stack> {
        match name {
            None | Some(b"system-auth") => Some(Stack::SystemAuth),
            Some(b"password-auth") => Some(Stack::PasswordAuth),
            Some(_) => None,
        }
    }

    pub fn path(self) -> &'static str {
        match self {
            Stack::SystemAuth => SYSTEM_AUTH,
            Stack::PasswordAuth => PASSWORD_AUTH,
        }
    }
}

/// A system-auth bigger than this is not one authselect wrote, and is not read further
pub const MAX_SIZE: u64 = 64 * 1024;

/// What a line may carry at most, past which the file is taken for not the image's
const MAX_ARGS: usize = 32;
const MAX_ARG_LEN: usize = 256;

/// The duress password's line (`ame security duress`, feature with-duress-password), exactly as authselect writes it
const DURESS_PASSWORD: [&str; 3] = [
    "quiet",
    "expose_authtok",
    "/usr/libexec/amethystora-duress-pam",
];

/// The image's local setup, as far as polkit-1 needs to know it
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Setup {
    /// pam_fprintd's arguments when the fingerprint is on (whatever authselect wrote)
    pub fingerprint: Option<Vec<String>>,
    /// pam_u2f's arguments when security keys are on (`cue`)
    pub security_key: Option<Vec<String>>,
    /// Whether the duress password's line follows pam_unix
    pub duress_password: bool,
}

/// One auth line: its control (a bracketed one with single spaces), its module and its arguments
#[derive(Debug, PartialEq, Eq)]
struct Line<'a> {
    control: String,
    module: &'a str,
    args: Vec<&'a str>,
}

/// system-auth's auth lines, or `None` when a line is one this reader does not take apart (a continued line, an argument
/// in brackets, a type in other letters): those are never the image's own setup
fn auth_lines(text: &str) -> Option<Vec<Line<'_>>> {
    let mut lines = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.ends_with('\\') {
            return None;
        }
        let mut words = line.split_ascii_whitespace();
        let kind = words.next()?;
        // libpam reads the type in any case, and a leading - only says to skip a missing module
        let bare = kind.strip_prefix('-').unwrap_or(kind);
        if !bare.eq_ignore_ascii_case("auth") {
            continue;
        }
        if kind != "auth" {
            return None;
        }
        let first = words.next()?;
        let control = if first.starts_with('[') {
            let mut parts = vec![first];
            while !parts.last()?.ends_with(']') {
                parts.push(words.next()?);
            }
            parts.join(" ")
        } else {
            first.to_string()
        };
        let module = words.next()?;
        let args: Vec<&str> = words.collect();
        if args.len() > MAX_ARGS
            || args
                .iter()
                .any(|a| a.len() > MAX_ARG_LEN || a.contains('[') || a.contains(']'))
        {
            return None;
        }
        lines.push(Line {
            control,
            module,
            args,
        });
    }
    Some(lines)
}

/// The image's local setup read from system-auth's text, or `None` when its auth lines are anything else
pub fn parse(text: &str) -> Option<Setup> {
    parse_stack(text, Stack::SystemAuth)
}

/// The image's local setup read from the text of either stack, or `None` when its auth lines are anything else
pub fn parse_stack(text: &str, stack: Stack) -> Option<Setup> {
    let lines = auth_lines(text)?;
    let mut at = lines.iter().peekable();
    let mut setup = Setup::default();
    let is = |line: &Line, control: &str, module: &str, args: &[&str]| {
        line.control == control && line.module == module && line.args == args
    };
    let not_the_guest = ["quiet", "user", "!=", "amethystora-guest"];
    match stack {
        // The guest login's line (ame security guest-login), which polkit-1 always carries: it refuses only that account
        Stack::SystemAuth => {
            if at
                .peek()
                .is_some_and(|l| is(l, "requisite", "pam_succeed_if.so", &not_the_guest))
            {
                at.next();
            }
        }
        // Its two lines here, which keep that account to gdm-password: the only service that reads this setup's copy, which
        // leaves them out, so both or neither
        Stack::PasswordAuth => {
            if at
                .next_if(|l| {
                    is(
                        l,
                        "[success=1 default=ignore]",
                        "pam_succeed_if.so",
                        &not_the_guest,
                    )
                })
                .is_some()
                && !is(
                    at.next()?,
                    "requisite",
                    "pam_succeed_if.so",
                    &["quiet", "service", "=", "gdm-password"],
                )
            {
                return None;
            }
        }
    }
    for (control, module, args) in [
        ("required", "pam_env.so", &[][..]),
        ("required", "pam_faildelay.so", &["delay=2000000"][..]),
        ("required", "pam_faillock.so", &["preauth", "silent"][..]),
    ] {
        if !is(at.next()?, control, module, args) {
            return None;
        }
    }
    let owned = |args: &[&str]| args.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    // password-auth never carries the finger: a line of it there is not the image's
    if let Some(line) = at.next_if(|l| {
        stack == Stack::SystemAuth && l.control == "sufficient" && l.module == "pam_fprintd.so"
    }) {
        setup.fingerprint = Some(owned(&line.args));
    }
    if let Some(line) = at.next_if(|l| l.control == "sufficient" && l.module == "pam_u2f.so") {
        setup.security_key = Some(owned(&line.args));
    }
    if !is(at.next()?, "sufficient", "pam_unix.so", &["nullok"]) {
        return None;
    }
    if at
        .next_if(|l| {
            is(
                l,
                "[success=done default=ignore]",
                "pam_exec.so",
                &DURESS_PASSWORD,
            )
        })
        .is_some()
    {
        setup.duress_password = true;
    }
    for (control, module, args) in [
        ("required", "pam_faillock.so", &["authfail"][..]),
        ("required", "pam_deny.so", &[][..]),
    ] {
        if !is(at.next()?, control, module, args) {
            return None;
        }
    }
    at.next().is_none().then_some(setup)
}

/// system-auth's text, when it is root's alone and no bigger than authselect makes it
pub fn read_system_auth() -> Option<String> {
    read_stack(Stack::SystemAuth)
}

/// The stack's text, when it is root's alone and no bigger than authselect makes it
pub fn read_stack(stack: Stack) -> Option<String> {
    let file = std::fs::File::open(stack.path()).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > MAX_SIZE {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_SIZE + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= MAX_SIZE).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "# Generated by authselect\n# Do not modify this file manually, use authselect instead.\n\n";
    const TAIL: &str = "\naccount     required                                     pam_faillock.so\n\
        account     required                                     pam_unix.so\n\n\
        password    requisite                                    pam_pwquality.so\n\
        session     optional                                     pam_keyinit.so revoke\n";

    fn file(auth: &[&str]) -> String {
        format!("{HEADER}{}\n{TAIL}", auth.join("\n"))
    }

    fn image(middle: &[&str], after_unix: &[&str]) -> String {
        let mut auth = vec![
            "auth        required                                     pam_env.so",
            "auth        required                                     pam_faildelay.so delay=2000000",
            "auth        required                                     pam_faillock.so preauth silent",
        ];
        auth.extend_from_slice(middle);
        auth.push("auth        sufficient                                   pam_unix.so nullok");
        auth.extend_from_slice(after_unix);
        auth.push(
            "auth        required                                     pam_faillock.so authfail",
        );
        auth.push("auth        required                                     pam_deny.so");
        file(&auth)
    }

    const FPRINTD: &str = "auth        sufficient                                   pam_fprintd.so";
    const U2F: &str = "auth        sufficient                                   pam_u2f.so cue";
    // authselect leaves the spaces of a {include if} behind
    const DURESS_PW: &str = "auth [success=done default=ignore] pam_exec.so quiet expose_authtok /usr/libexec/amethystora-duress-pam   ";

    fn args(list: &[&str]) -> Option<Vec<String>> {
        Some(list.iter().map(|a| a.to_string()).collect())
    }

    #[test]
    fn the_image_as_it_ships_has_both_factors() {
        let setup = parse(&image(&[FPRINTD, U2F], &[])).unwrap();
        assert_eq!(
            setup,
            Setup {
                fingerprint: args(&[]),
                security_key: args(&["cue"]),
                duress_password: false
            }
        );
    }

    #[test]
    fn a_factor_turned_off_is_absent() {
        assert_eq!(parse(&image(&[U2F], &[])).unwrap().fingerprint, None);
        assert_eq!(parse(&image(&[FPRINTD], &[])).unwrap().security_key, None);
        let none = parse(&image(&[], &[])).unwrap();
        assert_eq!((none.fingerprint, none.security_key), (None, None));
    }

    #[test]
    fn the_arguments_are_taken_as_written() {
        let duress =
            "auth        sufficient                                   pam_fprintd.so timeout=10";
        let setup = parse(&image(&[duress, U2F], &[])).unwrap();
        assert_eq!(setup.fingerprint, args(&["timeout=10"]));
        let more = "auth sufficient pam_u2f.so cue pinverification=0 authfile=/etc/u2f_mappings";
        assert_eq!(
            parse(&image(&[more], &[])).unwrap().security_key,
            args(&["cue", "pinverification=0", "authfile=/etc/u2f_mappings"])
        );
    }

    #[test]
    fn the_duress_password_and_the_guest_login_are_known() {
        let setup = parse(&image(&[FPRINTD, U2F], &[DURESS_PW])).unwrap();
        assert!(setup.duress_password);
        let guest = "auth        requisite                                            pam_succeed_if.so quiet user != amethystora-guest ";
        let text = image(&[FPRINTD], &[]).replacen(
            "auth        required      ",
            &format!("{guest}\nauth        required      "),
            1,
        );
        assert!(parse(&text).is_some());
    }

    #[test]
    fn anything_else_is_not_the_image_setup() {
        // Two-factor keys, systemd-homed, the domains' modules, a line added anywhere, nullok taken away
        let two_factor =
            "auth        required                                     pam_u2f.so cue nouserok";
        assert_eq!(parse(&image(&[FPRINTD, two_factor], &[])), None);
        let homed = "-auth       [success=done authtok_err=bad perm_denied=bad maxtries=bad default=ignore] pam_systemd_home.so";
        assert_eq!(parse(&image(&[FPRINTD, homed], &[])), None);
        assert_eq!(
            parse(&image(
                &[FPRINTD],
                &["auth sufficient pam_sss.so forward_pass"]
            )),
            None
        );
        assert_eq!(
            parse(&image(
                &[FPRINTD],
                &["auth optional pam_gnome_keyring.so only_if=login auto_start"]
            )),
            None
        );
        assert_eq!(
            parse(&image(&["auth sufficient pam_permit.so", FPRINTD], &[])),
            None
        );
        assert_eq!(
            parse(&image(&[FPRINTD], &[]).replace("pam_unix.so nullok", "pam_unix.so")),
            None
        );
        assert_eq!(
            parse(&format!(
                "{}\nauth required pam_permit.so\n",
                image(&[], &[])
            )),
            None
        );
        assert_eq!(parse(&image(&[U2F, FPRINTD], &[])), None);
        assert_eq!(
            parse(&image(&[FPRINTD], &[]).replace("pam_faillock.so authfail\n", "")),
            None
        );
        // A factor whose control is not sufficient
        assert_eq!(parse(&image(&["auth required pam_fprintd.so"], &[])), None);
        // The duress password's line with other arguments
        assert_eq!(
            parse(&image(
                &[],
                &["auth [success=done default=ignore] pam_exec.so /tmp/x"]
            )),
            None
        );
        assert_eq!(parse(""), None);
    }

    #[test]
    fn lines_it_cannot_take_apart_are_not_the_image_setup() {
        assert_eq!(
            parse(&image(&["auth sufficient pam_fprintd.so \\"], &[])),
            None
        );
        assert_eq!(
            parse(&image(&["auth sufficient pam_fprintd.so [a b]"], &[])),
            None
        );
        assert_eq!(
            parse(
                &image(&[FPRINTD], &[])
                    .replace("auth        required      ", "AUTH        required      ")
            ),
            None
        );
        assert_eq!(
            parse(
                &image(&[FPRINTD], &[])
                    .replace("auth        sufficient", "-auth        sufficient")
            ),
            None
        );
        assert_eq!(
            parse(&image(
                &["auth [success=done default=ignore pam_fprintd.so"],
                &[]
            )),
            None
        );
        let long = format!("auth sufficient pam_u2f.so {}", "a".repeat(MAX_ARG_LEN + 1));
        assert_eq!(parse(&image(&[&long], &[])), None);
    }

    #[test]
    fn comments_spaces_and_other_types_do_not_matter() {
        let mut text = image(&[FPRINTD, U2F], &[]);
        text = text.replace("pam_u2f.so cue", "pam_u2f.so\tcue   # keys");
        text.push_str(
            "\n# auth sufficient pam_permit.so\n   \npassword sufficient pam_permit.so\n",
        );
        let setup = parse(&text).unwrap();
        assert_eq!(setup.security_key, args(&["cue"]));
        // A bracketed control is compared with single spaces
        let wide = DURESS_PW.replace(
            "[success=done default=ignore]",
            "[success=done    default=ignore]",
        );
        assert!(parse(&image(&[], &[&wide])).unwrap().duress_password);
    }

    #[test]
    fn this_machine_if_it_is_one_of_the_image() {
        // Only says what it found: a build machine's own system-auth may be anything
        if let Some(text) = read_system_auth() {
            eprintln!("system-auth here: {:?}", parse(&text));
        }
    }

    /// The image's polkit-1: its first line's jump lands on system-auth, and the lines it jumps over are the local setup
    /// again, in the same order, with the factors in the module's line
    #[test]
    fn polkit_1_mirrors_the_setup_it_takes_over() {
        let root = std::env::var_os("AMETHYSTORA_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../system_files/shared")
            });
        let Ok(text) = std::fs::read_to_string(root.join("etc/pam.d/polkit-1")) else {
            eprintln!("no polkit-1 under {}: skipped", root.display());
            return;
        };
        let lines = auth_lines(&text).unwrap();
        let first = &lines[0];
        assert_eq!(
            (first.module, first.args.as_slice()),
            ("pam_amethystora_any.so", &["check"][..])
        );
        let jump: usize = first
            .control
            .strip_prefix("[success=ignore default=")
            .unwrap()
            .strip_suffix(']')
            .unwrap()
            .parse()
            .unwrap();
        let target = &lines[1 + jump];
        assert_eq!(
            (
                target.control.as_str(),
                target.module,
                target.args.as_slice()
            ),
            ("substack", "system-auth", &[][..])
        );
        assert_eq!(lines.len(), 2 + jump, "nothing after the substack");
        // The fast path, as system-auth with its two factors and the duress password's line would be
        let fast: Vec<String> = lines[1..=jump]
            .iter()
            .map(|l| format!("{} {} {}", l.control, l.module, l.args.join(" ")))
            .collect();
        assert_eq!(
            fast,
            [
                "requisite pam_succeed_if.so quiet user != amethystora-guest",
                "required pam_env.so ",
                "required pam_faildelay.so delay=2000000",
                "required pam_faillock.so preauth silent",
                "[success=done ignore=ignore default=bad] pam_amethystora_any.so ",
                "sufficient pam_unix.so use_first_pass nullok",
                "[success=1 default=ignore] pam_amethystora_any.so duress-password-off",
                "[success=done default=ignore] pam_exec.so quiet expose_authtok /usr/libexec/amethystora-duress-pam",
                "required pam_faillock.so authfail",
                "requisite pam_deny.so ",
            ]
        );
        // The rest of polkit-1 is Fedora's
        for kind in ["account", "password", "session"] {
            assert!(
                text.lines()
                    .any(|l| l.split_ascii_whitespace().collect::<Vec<_>>()
                        == [kind, "include", "system-auth"])
            );
        }
    }

    /// password-auth as authselect writes it for the image: the guest login's two lines when that is on, and no finger
    fn password_auth(guest: bool, middle: &[&str], after_unix: &[&str]) -> String {
        let text = image(middle, after_unix);
        if !guest {
            return text;
        }
        text.replacen(
            "auth        required      ",
            "auth        [success=1 default=ignore]                           pam_succeed_if.so quiet user != amethystora-guest \n\
             auth        requisite                                            pam_succeed_if.so quiet service = gdm-password \n\
             auth        required      ",
            1,
        )
    }

    #[test]
    fn password_auth_as_it_ships_has_the_key() {
        let setup = parse_stack(&password_auth(false, &[U2F], &[]), Stack::PasswordAuth).unwrap();
        assert_eq!(
            setup,
            Setup {
                fingerprint: None,
                security_key: args(&["cue"]),
                duress_password: false
            }
        );
        let both = parse_stack(
            &password_auth(true, &[U2F], &[DURESS_PW]),
            Stack::PasswordAuth,
        )
        .unwrap();
        assert!(both.duress_password);
        assert_eq!(both.security_key, args(&["cue"]));
        let off = parse_stack(&password_auth(false, &[], &[]), Stack::PasswordAuth).unwrap();
        assert_eq!(off.security_key, None);
    }

    #[test]
    fn password_auth_with_anything_else_is_not_the_image_setup() {
        let parse = |text: &str| parse_stack(text, Stack::PasswordAuth);
        // The finger has a GDM service of its own; a line of it here is not the image's
        assert_eq!(parse(&password_auth(false, &[FPRINTD, U2F], &[])), None);
        // The guest's first line without its second, and system-auth's form of it
        let half = password_auth(true, &[U2F], &[]).replacen(
            "auth        requisite                                            pam_succeed_if.so quiet service = gdm-password \n",
            "",
            1,
        );
        assert_eq!(parse(&half), None);
        let system_form = image(&[U2F], &[]).replacen(
            "auth        required      ",
            "auth requisite pam_succeed_if.so quiet user != amethystora-guest\nauth        required      ",
            1,
        );
        assert_eq!(parse(&system_form), None);
        let two_factor =
            "auth        required                                     pam_u2f.so cue nouserok";
        assert_eq!(parse(&password_auth(false, &[two_factor], &[])), None);
        let homed = "-auth       [success=done authtok_err=bad perm_denied=bad maxtries=bad default=ignore] pam_systemd_home.so";
        assert_eq!(parse(&password_auth(false, &[U2F, homed], &[])), None);
        assert_eq!(
            parse(&password_auth(
                false,
                &[U2F],
                &["auth sufficient pam_sss.so forward_pass"]
            )),
            None
        );
        assert_eq!(
            parse(&password_auth(false, &[U2F], &[]).replace("pam_unix.so nullok", "pam_unix.so")),
            None
        );
        // ...while system-auth's reading of the same text stays as it was
        assert!(
            parse_stack(
                &password_auth(false, &[FPRINTD, U2F], &[]),
                Stack::SystemAuth
            )
            .is_some()
        );
        assert_eq!(
            parse_stack(&password_auth(true, &[U2F], &[]), Stack::SystemAuth),
            None
        );
    }

    #[test]
    fn a_line_names_its_stack() {
        assert_eq!(Stack::named(None), Some(Stack::SystemAuth));
        assert_eq!(Stack::named(Some(b"system-auth")), Some(Stack::SystemAuth));
        assert_eq!(
            Stack::named(Some(b"password-auth")),
            Some(Stack::PasswordAuth)
        );
        assert_eq!(Stack::named(Some(b"/etc/shadow")), None);
        assert_eq!(Stack::PasswordAuth.path(), "/etc/pam.d/password-auth");
    }

    /// The image's gdm-password-auth-substack: its first line's jump lands on password-auth, and the lines it jumps over are
    /// the local setup again with the password before the key, which is the module's line
    #[test]
    fn gdm_password_mirrors_the_setup_it_takes_over() {
        let root = std::env::var_os("AMETHYSTORA_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../system_files/shared")
            });
        let Ok(text) = std::fs::read_to_string(root.join("etc/pam.d/gdm-password-auth-substack"))
        else {
            eprintln!(
                "no gdm-password-auth-substack under {}: skipped",
                root.display()
            );
            return;
        };
        let lines = auth_lines(&text).unwrap();
        let first = &lines[0];
        assert_eq!(
            (first.module, first.args.as_slice()),
            ("pam_amethystora_any.so", &["check", "password-auth"][..])
        );
        let jump: usize = first
            .control
            .strip_prefix("[success=ignore default=")
            .unwrap()
            .strip_suffix(']')
            .unwrap()
            .parse()
            .unwrap();
        // An include, as GDM's own file has it: a substack would end in success and go on to the deny after it
        let line = |l: &Line| format!("{} {} {}", l.control, l.module, l.args.join(" "));
        assert_eq!(
            lines[1 + jump..].iter().map(line).collect::<Vec<_>>(),
            ["include password-auth ", "required pam_deny.so "]
        );
        assert_eq!(
            lines[1..=jump].iter().map(line).collect::<Vec<_>>(),
            [
                "required pam_env.so ",
                "required pam_faildelay.so delay=2000000",
                "required pam_faillock.so preauth silent",
                "sufficient pam_unix.so nullok",
                "[success=1 default=ignore] pam_amethystora_any.so duress-password-off password-auth",
                "[success=done default=ignore] pam_exec.so quiet expose_authtok /usr/libexec/amethystora-duress-pam",
                "sufficient pam_amethystora_any.so security-key password-auth",
                "required pam_faillock.so authfail",
                "requisite pam_deny.so ",
            ]
        );
        // The same lines, the key's moved back before pam_unix and the duress password's switch taken out, are the setup
        // `check` takes over: nothing is left out or added
        let mut setup: Vec<String> = lines[1..jump].iter().map(line).collect();
        let key = setup.remove(6);
        setup.remove(4);
        setup.insert(
            3,
            key.replace(
                "pam_amethystora_any.so security-key password-auth",
                "pam_u2f.so cue",
            ),
        );
        let written = image(&[U2F], &[DURESS_PW]);
        let image_lines: Vec<String> = auth_lines(&written).unwrap().iter().map(line).collect();
        assert_eq!(setup, image_lines[..image_lines.len() - 1]);
        assert!(parse_stack(&written, Stack::PasswordAuth).is_some());
        // GDM's password stack, as its own file has it
        let password: Vec<Vec<&str>> = text
            .lines()
            .filter(|l| l.starts_with("password"))
            .map(|l| l.split_ascii_whitespace().collect())
            .collect();
        assert_eq!(
            password,
            [
                vec!["password", "include", "password-auth"],
                vec!["password", "required", "pam_deny.so"]
            ]
        );
    }
}
