use super::*;
use crate::words;

fn parsed(text: &str) -> Result<Options, String> {
    options(words(text))
}

fn identity() -> Identity {
    Identity {
        machine_id: "0123456789ab4def0123456789abcdef".into(),
        mac: "02:11:22:33:44:55".into(),
    }
}

fn host() -> Host {
    Host {
        home: "/var/home/person".into(),
        runtime: "/run/user/1000".into(),
        wayland: Some("/run/user/1000/wayland-0".into()),
        bus: Some("/run/user/1000/m/bus".into()),
        sound: Some("/run/user/1000/m/sound".into()),
        language: "fr_FR.UTF-8".into(),
        etc: vec![
            ("pki".into(), Entry::Folder("/etc/pki".into())),
            ("nsswitch.conf".into(), Entry::File(b"hosts: dns".to_vec())),
            (
                "localtime".into(),
                Entry::Link("../usr/share/zoneinfo/Africa/Tunis".into()),
            ),
        ],
        proc_files: vec!["swaps".into()],
        proc_folders: vec!["bus".into()],
        resolv: "/run/systemd/resolve/stub-resolv.conf".into(),
        gpu: vec![GpuFile::Device("/dev/dri/renderD128".into())],
    }
}

/// The arguments as words, with a file's bytes in the place of its descriptor
fn said(options: &Options) -> Vec<String> {
    let mut host = host();
    if !options.gpu {
        host.gpu.clear();
    }
    let plan = sandbox(options, &identity(), "boot-id", &host, Path::new("/p"));
    plan.args
        .iter()
        .map(|arg| match arg {
            Arg::Word(word) => word.to_string_lossy().into_owned(),
            Arg::File(at) => String::from_utf8_lossy(&plan.files[*at]).into_owned(),
        })
        .collect()
}

fn has(all: &[String], some: &[&str]) -> bool {
    all.windows(some.len()).any(|window| window == some)
}

#[test]
fn reads_the_options() {
    let got = parsed(
        "--profile Work --gui --audio --microphone --host-port 8080 --host-port 5432 -- app --strict -- x",
    )
    .unwrap();
    assert_eq!(got.profile.as_deref(), Some("Work"));
    assert!(got.gui && got.audio && got.microphone && got.gpu && !got.strict);
    assert_eq!(got.ports, [8080, 5432]);
    assert_eq!(got.command, words("app --strict -- x"));
    let plain = parsed("-- id").unwrap();
    assert_eq!(
        (plain.net, plain.gpu, plain.profile.as_deref()),
        (Net::Isolated, false, Some("default"))
    );
    assert_eq!(parsed("--ephemeral -- id").unwrap().profile, None);
    assert!(!parsed("--strict --gui -- id").unwrap().gpu);
    assert!(!parsed("--gui --no-gpu -- id").unwrap().gpu);
    for bad in [
        "--net wifi",
        "--microphone",
        "--net",
        "--host-port 0",
        "--host-port 70000",
        "--host-port x",
        "--gui=yes",
        "id",
        "--profile",
    ] {
        assert!(parsed(bad).is_err(), "{bad}");
    }
    assert!(parsed("--net none --host-port 80 -- id").is_err());
    assert!(parsed("--net host --host-port 80 -- id").is_err());
    assert!(parsed("--strict --gpu -- id").is_err());
}

#[test]
fn never_shares_what_is_the_computers() {
    let folder = std::env::temp_dir();
    let folder = fs::canonicalize(&folder).unwrap();
    let base = folder.join(format!("mask-share-{}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    for never in [
        "/",
        "/etc",
        "/etc/ssl",
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/boot",
        "/var/lib",
        "/var",
        "/usr/share",
    ] {
        if Path::new(never).exists() {
            assert!(share(Path::new(never)).is_err(), "{never}");
        }
    }
    let link = base.join("etc");
    std::os::unix::fs::symlink("/etc", &link).unwrap();
    assert!(share(&link).is_err(), "a link to /etc");
    assert!(
        share(&base.join("nothing")).is_err(),
        "a path that is not there"
    );
    assert!(share(&folder).is_err(), "all of /tmp");
    // Asked of the paths alone: where a test may write is another place in each build, and in some of them only /tmp
    for (path, never) in [
        ("/var/home/person/project", false),
        ("/home/person", false),
        ("/srv/project", false),
        ("/run/media/person/drive", false),
        ("/run/media/person", true),
        ("/run/user/1000", true),
        ("/tmp/project", true),
        ("/etcetera", false),
    ] {
        assert_eq!(the_computers(Path::new(path)), never, "{path}");
    }
    // A folder that is there: this one, shared under its own name wherever the source is not in /tmp
    let here = std::env::current_dir().unwrap();
    let real = fs::canonicalize(&here).unwrap();
    assert_eq!(share(&here).ok(), (!the_computers(&real)).then_some(real));
    fs::remove_dir_all(&base).unwrap();
    assert_eq!(
        inside(
            Path::new("/var/home/person/a/b"),
            Path::new("/var/home/person")
        ),
        Path::new("/home/user/a/b")
    );
    assert_eq!(
        inside(Path::new("/srv/x"), Path::new("/var/home/person")),
        Path::new("/srv/x")
    );
}

#[test]
fn the_root_is_empty_and_nothing_names_a_disk() {
    let all = said(&parsed("-- id").unwrap());
    // Not one bind mount: each would name the disk and the folder it came from
    for word in [
        "--bind",
        "--ro-bind",
        "--dev-bind",
        "--bind-try",
        "--ro-bind-try",
    ] {
        assert!(!all.iter().any(|arg| arg == word), "{word}");
    }
    for folder in ["/usr", "/etc/pki"] {
        assert!(
            has(
                &all,
                &[
                    "--overlay-src",
                    "/p/empty",
                    "--overlay-src",
                    folder,
                    "--ro-overlay",
                    folder
                ]
            ),
            "{folder}"
        );
    }
    assert!(has(
        &all,
        &[
            "--overlay-src",
            "/p/empty",
            "--overlay",
            "/p/home",
            "/p/work",
            "/home/user"
        ]
    ));
    assert!(has(&all, &["--tmpfs", "/etc"]));
    assert!(has(&all, &["--cap-drop", "ALL"]));
    assert!(has(
        &all,
        &[
            "--file",
            "0123456789ab4def0123456789abcdef\n",
            "/etc/machine-id"
        ]
    ));
    assert!(has(
        &all,
        &[
            "--ro-bind-data",
            "boot-id\n",
            "/proc/sys/kernel/random/boot_id"
        ]
    ));
    assert!(has(&all, &["--file", "hosts: dns", "/etc/nsswitch.conf"]));
    assert!(has(
        &all,
        &[
            "--file",
            "nameserver 169.254.1.1\n",
            "/run/systemd/resolve/stub-resolv.conf"
        ]
    ));
    assert!(has(&all, &["--ro-bind-data", "", "/proc/swaps"]));
    assert!(has(&all, &["--tmpfs", "/proc/bus"]));
    assert!(
        !all.iter().any(|arg| arg.contains("person")),
        "the account's name"
    );
    assert_eq!(all[all.len() - ENDING.len()..], ENDING.map(String::from));
}

#[test]
fn the_environment_is_a_short_list() {
    let all = said(&parsed("-- id").unwrap());
    let names: Vec<&str> = all
        .windows(2)
        .filter(|two| two[0] == "--setenv")
        .map(|two| two[1].as_str())
        .collect();
    assert_eq!(
        names,
        [
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "TERM",
            "XDG_RUNTIME_DIR",
            "LANG"
        ]
    );
    assert!(
        all.iter().position(|arg| arg == "--clearenv")
            < all.iter().position(|arg| arg == "--setenv")
    );
    assert!(has(&all, &["LANG", "fr_FR.UTF-8"]));
    let strict = said(&parsed("--strict -- id").unwrap());
    assert!(
        has(&strict, &["LANG", "C.UTF-8"])
            && has(&strict, &["TZ", "UTC"])
            && has(&strict, &["LIBGL_ALWAYS_SOFTWARE", "1"])
    );
}

#[test]
fn a_graphical_app_gets_its_sockets_and_no_more() {
    let all = said(&parsed("--gui --audio --profile a-b -- app").unwrap());
    assert!(has(
        &all,
        &[
            "--ro-bind",
            "/run/user/1000/wayland-0",
            "/run/user/1000/wayland-0"
        ]
    ));
    assert!(has(
        &all,
        &["--ro-bind", "/run/user/1000/m/bus", "/run/user/1000/bus"]
    ));
    assert!(has(
        &all,
        &[
            "--bind-try",
            "/run/user/1000/doc/by-app/org.amethystora.Mask.p_a_b",
            "/run/user/1000/doc"
        ]
    ));
    assert!(has(
        &all,
        &["--dev-bind", "/dev/dri/renderD128", "/dev/dri/renderD128"]
    ));
    // A sound server of its own, never this computer's
    assert!(has(
        &all,
        &[
            "--ro-bind",
            "/run/user/1000/m/sound",
            "/run/user/1000/pulse"
        ]
    ));
    assert!(!all.contains(&"/run/user/1000/pulse/native".into()));
    assert!(!all.iter().any(|arg| arg.contains("X11-unix")
        || arg.contains("pipewire")
        || arg.contains("/dev/dri/card")));
    assert!(!all.iter().any(|arg| arg == "/.flatpak-info"));
    let quiet = said(&parsed("-- app").unwrap());
    assert!(!quiet.iter().any(|arg| arg.contains("wayland")
        || arg.contains("pulse")
        || arg.contains("/bus") && arg != "/proc/bus"));
    let rules = bus_rules();
    assert_eq!(rules[0], "--filter");
    for never in [
        "OpenURI",
        "Flatpak",
        "Account",
        "Location",
        "DynamicLauncher",
        "--talk",
        "--own",
        "ScreenCast",
    ] {
        assert!(!rules.iter().any(|rule| rule.contains(never)), "{never}");
    }
}

#[test]
fn a_network_of_its_own() {
    let options = parsed("--host-port 8080 --host-port 5432 -- id").unwrap();
    let args: Vec<String> = pasta(&options, &identity(), 42, Path::new("/r/pasta"), true)
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    assert!(has(&args, &["--ns-mac-addr", "02:11:22:33:44:55"]));
    assert!(has(&args, &["--dns-forward", "169.254.1.1"]));
    assert!(has(&args, &["-T", "8080,5432"]));
    for closed in ["-t", "-u", "-U"] {
        assert!(has(&args, &[closed, "none"]), "{closed}");
    }
    // Sets pasta's side, and the app would see a random one
    assert!(!args.iter().any(|arg| arg == "--mac-addr"));
    assert!(args.contains(&"--no-map-gw".into()));
    let none = pasta(
        &parsed("-- id").unwrap(),
        &identity(),
        42,
        Path::new("/r/pasta"),
        false,
    );
    assert!(
        none.windows(2)
            .any(|two| two[0] == "-T" && two[1] == "none")
    );
    assert!(none.contains(&"--ipv4-only".into()));
    assert!(said(&parsed("--net none -- id").unwrap()).contains(&"--unshare-net".into()));
    assert!(!said(&parsed("--net host -- id").unwrap()).contains(&"--unshare-net".into()));
}

#[test]
fn the_firewall_closes_the_networks_this_computer_is_on() {
    let near = [
        "2001:db8:1::5/64",
        "203.0.113.9/24",
        "127.0.0.1/8",
        "::1/128",
    ]
    .map(|text| {
        let (address, length) = text.split_once('/').unwrap();
        (address.parse().unwrap(), length.parse().unwrap())
    });
    let rules = firewall(&near);
    assert!(rules.contains("policy drop"));
    assert!(rules.contains("192.168.0.0/16") && rules.contains(", 203.0.113.9/24 }"));
    assert!(rules.contains("fc00::/7") && rules.contains(", 2001:db8:1::5/64 }"));
    let at = |text: &str| rules.find(text).unwrap();
    assert!(at("dport 53 accept") < at("@four reject") && at("@six reject") < at("\n  accept"));
}
