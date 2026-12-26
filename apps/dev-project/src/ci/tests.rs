use std::os::fd::AsRawFd;

use super::*;

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn no_word_is_an_option_of_the_programs() {
    let got = asked(&words(&[
        "--secret",
        "TOKEN",
        "--secret",
        "NPM=my npm token",
        "ci.yml",
        "build",
    ]))
    .unwrap();
    assert_eq!(
        got.secrets,
        vec![
            ("TOKEN".into(), "TOKEN".into()),
            ("NPM".into(), "my npm token".into())
        ]
    );
    assert_eq!(got.words, ["ci.yml", "build"]);
    for bad in [
        &["--privileged"][..],
        &["-b"],
        &[".."],
        &["a/b"],
        &["--secret"],
        &["--secret", "A B"],
        &["--secret", "A", "--secret", "A"],
        &["x\ny"],
    ] {
        assert!(asked(&words(bad)).is_err(), "{bad:?}");
    }
    let args = act_args("ghcr.io/x@sha256:1", Some("ci.yml"), Some("test"));
    let after = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .map(|i| args[i + 1].clone())
    };
    assert_eq!(after("--container-daemon-socket").as_deref(), Some("-"));
    assert_eq!(
        after("--container-options-policy").as_deref(),
        Some("restrict")
    );
    assert_eq!(after("--secret-file").as_deref(), Some("/run/ci/secrets"));
    assert_eq!(after("--env-file").as_deref(), Some("/dev/null"));
    assert!(
        args.contains(&"--no-cache-server".to_string())
            && args.contains(&"--bind=false".to_string())
    );
    let gitlab = gitlab_args(&words(&["test"]));
    assert!(
        gitlab.contains(&"--shell-executor-no-image=false".to_string())
            && !gitlab.iter().any(|a| a.starts_with("--variables-file"))
    );
}

/// gitlab-ci-local puts every variable on the command line of `docker create`: no secret of the vault goes that way
#[test]
fn a_secret_is_refused_with_a_gitlab_pipeline() {
    let repo = std::env::temp_dir().join(format!("dev-ci-gitlab-{}", std::process::id()));
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::write(repo.join(".gitlab-ci.yml"), "test:\n  script: [true]\n").unwrap();
    let with = |list: &[&str]| pipeline(&asked(&words(list)).unwrap(), &repo);
    // GitLab only, then GitLab asked for beside a GitHub workflow
    for list in [
        &["--secret", "TOKEN"][..],
        &["--gitlab", "--secret", "TOKEN"],
    ] {
        let said = with(list).unwrap_err();
        assert!(said.contains("command line"), "{said}");
    }
    assert_eq!(with(&[]), Ok(false));
    fs::write(repo.join(".github/workflows/ci.yml"), "on: push\n").unwrap();
    assert_eq!(with(&["--secret", "TOKEN"]), Ok(true));
    assert!(with(&["--gitlab", "--secret", "TOKEN"]).is_err());
    assert_eq!(with(&["--gitlab"]), Ok(false));
    fs::remove_dir_all(repo).unwrap();
}

#[test]
fn a_secret_is_written_so_that_act_reads_it_back() {
    let one = |value: &str| {
        dotenv(&[("A".into(), Zeroizing::new(value.to_string()))]).map(|z| z.to_string())
    };
    assert_eq!(one("p4$w\"\\x").as_deref(), Some("A='p4$w\"\\x'\n"));
    assert_eq!(
        one("it's $x \"q\" y").as_deref(),
        Some("A=\"it's \\$x \\\"q\\\" y\"\n")
    );
    assert_eq!(one("a'\nb").as_deref(), Some("A=\"a'\\nb\"\n"));
    assert_eq!(one("x'\\"), None);
    assert_eq!(one("x'\""), None);
    assert_eq!(one("x\0"), None);
}

#[test]
fn what_act_ignores_is_named() {
    let text = "on: push\npermissions:\n  id-token: write\njobs:\n  a:\n    concurrency: x\n";
    assert_eq!(
        ignored(text),
        ["permissions", "OpenID Connect (id-token)", "concurrency"]
    );
    assert!(ignored("name: permissions\n").is_empty());
}

#[test]
fn the_sandbox_sees_the_repository_read_only_and_no_engine_socket() {
    let args = bwrap(&Sandbox {
        repo: Path::new("/var/home/u/p"),
        socket: Path::new("/run/user/1000/amethystora/ci-1/api.sock"),
        cache: Path::new("/var/home/u/.cache/amethystora/dev/ci/ab"),
        state: None,
        secrets: Some(7),
        resolver: &(
            "/run/user/1000/amethystora/ci-1/resolv.conf".into(),
            "/run/systemd/resolve/stub-resolv.conf".into(),
        ),
        new_session: true,
    });
    let line = args
        .iter()
        .map(|a| a.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        line.contains("--ro-bind /var/home/u/p /var/home/u/p"),
        "{line}"
    );
    assert!(
        line.contains("--ro-bind-data 7 /run/ci/secrets")
            && line.contains("--clearenv")
            && line.contains("--new-session")
    );
    // The run's resolver, not the folder with the socket of this computer's
    assert!(
        line.contains("ci-1/resolv.conf /run/systemd/resolve/stub-resolv.conf")
            && !line.contains("/run/systemd/resolve /run"),
        "{line}"
    );
    // Or act tells api.nektosact.com its version, the system and the processor
    assert!(
        line.contains("--setenv ACT_DISABLE_VERSION_CHECK 1"),
        "{line}"
    );
    assert!(
        !line.contains("podman")
            && !line.contains("docker.sock")
            && !line.contains("--bind /var/home/u ")
    );
}

/// The sandbox itself, where bubblewrap can make one here: the repository cannot be written, the rest of the home is not there
#[test]
fn a_real_sandbox_where_one_can_be_made() {
    let base = std::env::temp_dir().join(format!("dev-ci-sandbox-{}", std::process::id()));
    let repo = base.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(base.join("outside"), "x").unwrap();
    fs::write(base.join("api.sock"), "").unwrap();
    fs::write(base.join("resolv.conf"), "").unwrap();
    let memory = in_memory(b"A='1'\n").unwrap();
    let args = bwrap(&Sandbox {
        repo: &repo,
        socket: &base.join("api.sock"),
        cache: &base,
        state: None,
        secrets: Some(memory.as_raw_fd()),
        resolver: &(base.join("resolv.conf"), "/run/ci/resolv.conf".into()),
        new_session: false,
    });
    let script = format!(
        "cat /run/ci/secrets; (: >new) 2>/dev/null && echo wrote; [ -e {} ] && echo saw; true",
        base.join("outside").display()
    );
    match Command::new("bwrap")
        .args(&args)
        .args(["sh", "-c", &script])
        .output()
    {
        Ok(done) if done.status.success() => {
            assert_eq!(String::from_utf8_lossy(&done.stdout), "A='1'\n")
        }
        other => eprintln!("bubblewrap cannot make a sandbox here: not tested ({other:?})"),
    }
    fs::remove_dir_all(base).unwrap();
}
