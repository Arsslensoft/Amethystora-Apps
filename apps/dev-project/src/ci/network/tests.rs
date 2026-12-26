use std::net::TcpListener;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::SocketAddr;

use super::*;
use crate::ci::{Sandbox, bwrap};

const ARGUMENTS: &str = "AMETHYSTORA_TEST_CI_INSIDE";

#[test]
fn this_computers_addresses_are_closed() {
    let said = r#"[{"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1"},{"family":"inet6","local":"::1"}]},
        {"ifname":"wlan0","addr_info":[{"family":"inet","local":"192.168.1.7","broadcast":"192.168.1.255"},{"family":"inet6","local":"fe80::1"}]},{}]"#;
    let own = addresses(said).unwrap();
    assert_eq!(
        refusals(&own),
        "add element inet amethystora own4 { 192.168.1.7 }\nadd element inet amethystora own4 { 192.168.1.255 }\n\
         add element inet amethystora own6 { fe80::1 }\n"
    );
    // What cannot be read closes nothing, so nothing may start
    assert_eq!(addresses("nonsense"), None);
    assert_eq!(addresses(r#"[{"addr_info":[{"local":"x"}]}]"#), None);
}

#[test]
fn what_is_told_is_read_back() {
    let read = |text: &[u8]| {
        told(&mut BufReader::new(text)).map(|(a, s)| (a.len(), s.map(|s| s.to_vec())))
    };
    assert_eq!(
        read(b"10.0.0.1\nfe80::1\n\n6\nA='1'\nmore"),
        Some((2, Some(b"A='1'\n".to_vec())))
    );
    assert_eq!(read(b"\nnone\n"), Some((0, None)));
    for bad in [
        &b""[..],
        b"10.0.0.1\n",
        b"x\n\nnone\n",
        b"\n9\nshort",
        b"\n",
    ] {
        assert_eq!(read(bad), None, "{bad:?}");
    }
}

/// The step `ci-inside`, started by pasta in the test below: not a test of its own
#[test]
fn the_inner_step() {
    if let Ok(arguments) = std::env::var(ARGUMENTS) {
        let arguments: Vec<OsString> = arguments.lines().map(OsString::from).collect();
        match inside(&arguments) {
            Ok(code) => std::process::exit(code),
            Err(why) => panic!("{why}"),
        }
    }
}

/// The whole chain, where pasta can make a network: neither this computer's localhost, nor its other addresses, nor its abstract
/// sockets are reached from inside, and the secrets arrive
#[test]
fn a_run_does_not_reach_this_computer() {
    let base = std::env::temp_dir().join(format!("dev-ci-network-{}", std::process::id()));
    let (repo, cache, folder) = (base.join("repo"), base.join("cache"), base.join("run"));
    for one in [&repo, &cache, &folder] {
        std::fs::create_dir_all(one).unwrap();
    }
    std::fs::write(folder.join("api.sock"), "").unwrap();
    let everywhere = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = everywhere.local_addr().unwrap().port();
    let name = format!("dev-ci-network-{}", std::process::id());
    let _abstract =
        UnixListener::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes()).unwrap()).unwrap();
    let own = own_addresses()
        .unwrap()
        .into_iter()
        .filter(IpAddr::is_ipv4)
        .map(|a| a.to_string());
    let targets: Vec<String> = std::iter::once("127.0.0.1".to_string())
        .chain(own)
        .collect();
    std::fs::write(
        repo.join("look.py"),
        r#"import socket, sys
name, port, targets = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
out = open("/tmp/home/.cache/seen", "w")
out.write(open("/run/ci/secrets").read())
for target in targets:
    try:
        socket.create_connection((target, port), 3)
        out.write("reached " + target + "\n")
    except OSError:
        pass
unix = socket.socket(socket.AF_UNIX)
try:
    unix.connect("\0" + name)
    out.write("reached the abstract socket\n")
except OSError:
    pass
out.write("done\n")
"#,
    )
    .unwrap();
    let network = Network::new(&folder, Some(Zeroizing::new("A='1'\n".into()))).unwrap();
    let mut sandboxed = bwrap(&Sandbox {
        repo: &repo,
        socket: &folder.join("api.sock"),
        cache: &cache,
        state: None,
        secrets: Some(SECRETS_FD),
        resolver: &network.resolver,
        new_session: false,
    });
    sandboxed.extend([
        "python3".into(),
        "look.py".into(),
        OsString::from(&name),
        port.to_string().into(),
    ]);
    sandboxed.extend(targets.iter().map(OsString::from));
    let script = format!(
        "{ARGUMENTS}=\"$(printf '%s\\n' \"$@\")\" exec \"$0\" --exact ci::network::tests::the_inner_step"
    );
    let me = std::env::current_exe().unwrap();
    let inner = ["sh".into(), "-c".into(), script.into(), me.into_os_string()];
    let mut command = network.command(&inner, &sandboxed);
    let done = command.output();
    let seen = std::fs::read_to_string(cache.join("seen"));
    std::fs::remove_dir_all(&base).unwrap();
    match (done, seen) {
        (Ok(done), Ok(seen)) => {
            assert_eq!(seen, "A='1'\ndone\n");
            assert!(done.status.success());
        }
        (done, _) => {
            // Only where the tools cannot run at all: a chain that broke is no reason to pass
            let runs = |program: &str, args: &[&str]| Command::new(program).args(args).output().is_ok_and(|done| done.status.success());
            let able = Path::new(NFT).exists() && runs(PASTA, &["--config-net", "--", "true"]) && runs("bwrap", &["--ro-bind", "/", "/", "--unshare-user", "--unshare-net", "true"]);
            assert!(!able && std::env::var_os("DEV_TOOLS_REQUIRED").is_none(), "{done:?}");
            eprintln!("pasta or bubblewrap cannot run here: not tested ({done:?})");
        }
    }
}
