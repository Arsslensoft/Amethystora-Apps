use std::io::{Read, Write};
use std::thread;

use super::*;

const KEY: &str = "0123456789abcdef";

fn request(method: &str, target: &str, body: &str) -> Request {
    let head_text = format!(
        "{method} {target} HTTP/1.1\r\nHost: d\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    head(head_text.as_bytes()).unwrap()
}

fn judged(method: &str, target: &str, body: &str, made: &Made) -> Result<Plan, String> {
    judge(&mut request(method, target, body), body.as_bytes(), made)
}

fn create(host_config: &str) -> Result<Plan, String> {
    judged(
        "POST",
        "/v1.43/containers/create?name=act-x",
        &format!(r#"{{"Image":"node:22","HostConfig":{host_config}}}"#),
        &Made::default(),
    )
}

#[test]
fn what_reaches_this_computer_is_refused() {
    for host in [
        r#"{"Privileged":true}"#,
        r#"{"privileged":true}"#,
        r#"{"Binds":["/home:/h"]}"#,
        r#"{"Binds":["/var/run/docker.sock:/var/run/docker.sock"]}"#,
        r#"{"Binds":["mine:/h"]}"#,
        r#"{"Binds":["act-x/../..:/h"]}"#,
        r#"{"Mounts":[{"Type":"bind","Source":"/etc","Target":"/e"}]}"#,
        r#"{"Mounts":[{"Type":"volume","Source":"act-v","Target":"/e","VolumeOptions":{"DriverConfig":{"Options":{"device":"/","o":"bind"}}}}]}"#,
        r#"{"NetworkMode":"host"}"#,
        r#"{"NetworkMode":"container:abc"}"#,
        r#"{"PidMode":"host"}"#,
        r#"{"IpcMode":"host"}"#,
        r#"{"UsernsMode":"host"}"#,
        r#"{"CapAdd":["SYS_ADMIN"]}"#,
        r#"{"SecurityOpt":["label=disable"]}"#,
        r#"{"SecurityOpt":["seccomp=unconfined"]}"#,
        r#"{"Devices":[{"PathOnHost":"/dev/sda"}]}"#,
        r#"{"DeviceRequests":[{"Count":-1}]}"#,
        r#"{"VolumesFrom":["abc"]}"#,
        r#"{"CgroupParent":"x"}"#,
        r#"{"ExtraHosts":["h:host-gateway"]}"#,
        r#"{"GroupAdd":["wheel"]}"#,
    ] {
        assert!(create(host).is_err(), "{host}");
    }
    for body in [
        r#"{"Image":"node","Env":["HOME"]}"#,
        r#"{"Image":"dir:/etc"}"#,
        r#"{"Image":"dir:Documents"}"#,
        r#"{"Image":"docker-archive:/tmp/x"}"#,
        r#"{"Image":"oci:../x"}"#,
        r#"{"Image":"node","Unknown":{"a":1}}"#,
        "not json",
        "{}",
    ] {
        assert!(
            judged("POST", "/containers/create", body, &Made::default()).is_err(),
            "{body}"
        );
    }
}

#[test]
fn what_a_job_needs_goes_through_written_again() {
    let body = r#"{"Image":"ghcr.io/catthehacker/ubuntu:act-latest","Env":["A=b="],"hostconfig":null,"HostConfig":{"Binds":["act-toolcache:/opt/hostedtoolcache"],"NetworkMode":"bridge","PortBindings":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]},"MemorySwappiness":-1,"ConsoleSize":[0,0],"RestartPolicy":{"Name":"no","MaximumRetryCount":0},"LogConfig":{"Type":"","Config":{}},"Privileged":false,"Devices":[],"Mounts":[{"Type":"volume","Source":"act-env","Target":"/var/run/act"}]},"NetworkingConfig":{"EndpointsConfig":{}}}"#;
    let Plan::Create(sent, Kind::Container) = judged(
        "POST",
        "/v1.43/containers/create?name=act-CI-test-1",
        body,
        &Made::default(),
    )
    .unwrap() else {
        panic!()
    };
    let sent = String::from_utf8(sent).unwrap();
    assert!(sent.contains(r#""HostIp":"127.0.0.1""#), "{sent}");
    assert!(
        !sent.contains("hostconfig") && !sent.contains("Privileged") && !sent.contains("Devices"),
        "{sent}"
    );
}

#[test]
fn only_this_runs_things() {
    let mut made = Made::default();
    for (method, target) in [
        ("GET", "/containers/abc/json"),
        ("DELETE", "/containers/abc"),
        ("GET", "/containers/abc/archive?path=/"),
        ("POST", "/containers/abc/start"),
        ("GET", "/exec/abc/json"),
        ("DELETE", "/volumes/mine"),
        ("DELETE", "/networks/mine"),
        ("DELETE", "/images/node:22"),
        ("POST", "/images/load"),
        ("POST", "/images/create?fromSrc=-"),
        ("POST", "/containers/prune"),
        ("GET", "/secrets"),
        ("GET", "/libpod/containers/json"),
        ("POST", "/commit?container=abc"),
        ("POST", "/build?t=act-a&networkmode=host"),
        ("POST", "/build?t=act-a&volume=/home:/h"),
        ("POST", "/build?t=act-a&dockerfile=/etc/passwd"),
        ("POST", "/build?t=myimage"),
        (
            "POST",
            "/build?t=act-a&dockerfile=%5B%22%2Fetc%2Fpasswd%22%5D",
        ),
    ] {
        assert!(
            judged(method, target, "", &made).is_err(),
            "{method} {target}"
        );
    }
    made.containers.insert("abc".into());
    assert_eq!(
        judged("GET", "/v1.41/containers/abc/json", "", &made),
        Ok(Plan::Pass)
    );
    assert!(
        judged(
            "POST",
            "/containers/abc/exec",
            r#"{"Privileged":true,"Cmd":["sh"]}"#,
            &made
        )
        .is_err()
    );
    assert!(
        judged(
            "POST",
            "/containers/abc/exec",
            r#"{"Cmd":["sh"],"Env":["SECRET"]}"#,
            &made
        )
        .is_err()
    );
    assert!(matches!(
        judged(
            "POST",
            "/containers/abc/exec",
            r#"{"Cmd":["sh"],"AttachStdout":true}"#,
            &made
        ),
        Ok(Plan::Create(_, Kind::Exec))
    ));
    let listed = br#"[{"Id":"1","Names":["/my-database"]},{"Id":"2","Names":["/act-CI-1.0123456789abcdef"]},{"Id":"3","Names":["/act-CI-1.fedcba9876543210"]}]"#;
    let shown = String::from_utf8(kept(Kind::Container, listed, &mut made, KEY).unwrap()).unwrap();
    assert!(!shown.contains("my-database") && shown.contains(r#""/act-CI-1""#));
    // Another repository's, under the same name
    assert!(!shown.contains(r#""Id":"3""#) && !made.containers.contains("3"));
    assert_eq!(
        judged("DELETE", "/containers/2?force=1", "", &made),
        Ok(Plan::Pass)
    );
}

#[test]
fn a_request_two_readers_could_read_two_ways_is_refused() {
    for bad in [
        "GET /containers/%2e%2e HTTP/1.1\r\n\r\n",
        "GET /a/../b HTTP/1.1\r\n\r\n",
        "GET //a HTTP/1.1\r\n\r\n",
        "GET http://x/_ping HTTP/1.1\r\n\r\n",
        "POST /build HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST /build HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
        "POST /build HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        "PATCH /_ping HTTP/1.1\r\n\r\n",
        "GET /_ping HTTP/1.0\r\n\r\n",
    ] {
        assert_eq!(head(bad.as_bytes()), None, "{bad:?}");
    }
    let mut out = Vec::new();
    chunks(
        &mut &b"3;x=1\r\nabc\r\n0\r\nT: 1\r\n\r\nrest"[..],
        &mut |p| {
            out.extend_from_slice(p);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(out, b"abc");
    assert!(chunks(&mut &b"zz\r\n"[..], &mut |_| Ok(())).is_err());
}

/// Through the socket: a stand-in engine sees the request written again, and the client gets the answer with the id remembered
#[test]
fn end_to_end_against_a_stand_in_engine() {
    let folder = std::env::temp_dir().join(format!("dev-ci-filter-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let engine = UnixListener::bind(folder.join("engine.sock")).unwrap();
    let front = UnixListener::bind(folder.join("api.sock")).unwrap();
    let filter = Filter::new(folder.join("engine.sock"), KEY.into());
    let serving = filter.clone();
    thread::spawn(move || serving.listen(front));
    let stand_in = thread::spawn(move || {
        let mut seen = Vec::new();
        for reply in [
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nd\r\n{\"Id\":\"c123\"}\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK",
        ] {
            let (mut stream, _) = engine.accept().unwrap();
            let mut got = [0u8; 4096];
            let mut text = String::new();
            while !text.contains("\r\n\r\n") || (text.starts_with("POST") && !text.ends_with('}')) {
                let n = stream.read(&mut got).unwrap();
                if n == 0 {
                    break;
                }
                text.push_str(&String::from_utf8_lossy(&got[..n]));
            }
            seen.push(text);
            stream.write_all(reply.as_bytes()).unwrap();
        }
        seen
    });
    let ask = |raw: &str| {
        let mut client = UnixStream::connect(folder.join("api.sock")).unwrap();
        client.write_all(raw.as_bytes()).unwrap();
        let mut back = String::new();
        client.read_to_string(&mut back).unwrap();
        back
    };
    let body = r#"{"Image":"node","Extra":null}"#;
    let back = ask(&format!(
        "POST /v1.43/containers/create HTTP/1.1\r\nHost: x\r\nX-Evil: 1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ));
    assert!(
        back.starts_with("HTTP/1.1 201")
            && back.contains("Content-Length: 13")
            && back.ends_with("{\"Id\":\"c123\"}"),
        "{back}"
    );
    let back = ask("GET /containers/c123/json HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(
        back.contains("Connection: close") && !back.contains("keep-alive") && back.ends_with("OK"),
        "{back}"
    );
    let seen = stand_in.join().unwrap();
    assert!(
        !seen[0].contains("X-Evil")
            && !seen[0].contains("Extra")
            && seen[0].contains("Connection: close"),
        "{}",
        seen[0]
    );
    assert!(
        seen[1].starts_with("GET /containers/c123/json HTTP/1.1"),
        "{}",
        seen[1]
    );
    // Refused without the engine being asked
    assert!(
        ask("GET /containers/other/json HTTP/1.1\r\nHost: x\r\n\r\n").starts_with("HTTP/1.1 403")
    );
    std::fs::remove_dir_all(folder).unwrap();
}

/// At the end of a run with a secret, what the run made is removed, so that nothing a job was given stays in the engine's files;
/// a container the run only saw in a list is another's and stays
#[test]
fn what_the_run_made_is_removed_and_nothing_else() {
    let folder = std::env::temp_dir().join(format!("dev-ci-sweep-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let engine = UnixListener::bind(folder.join("engine.sock")).unwrap();
    let front = UnixListener::bind(folder.join("api.sock")).unwrap();
    let filter = Filter::new(folder.join("engine.sock"), KEY.into());
    let serving = filter.clone();
    thread::spawn(move || serving.listen(front));
    let listed = r#"[{"Id":"other","Names":["/act-from-an-earlier-run.0123456789abcdef"]}]"#;
    let replies = [
        "HTTP/1.1 201 Created\r\nContent-Length: 13\r\n\r\n{\"Id\":\"c123\"}".to_string(),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{listed}",
            listed.len()
        ),
        "HTTP/1.1 204 No Content\r\n\r\n".to_string(),
        "HTTP/1.1 500 Internal Server Error\r\n\r\n".to_string(),
    ];
    let stand_in = thread::spawn(move || {
        replies
            .iter()
            .map(|reply| {
                let (mut stream, _) = engine.accept().unwrap();
                let mut got = [0u8; 4096];
                let mut text = String::new();
                while !text.contains("\r\n\r\n")
                    || (text.starts_with("POST") && !text.ends_with('}'))
                {
                    let n = stream.read(&mut got).unwrap();
                    if n == 0 {
                        break;
                    }
                    text.push_str(&String::from_utf8_lossy(&got[..n]));
                }
                stream.write_all(reply.as_bytes()).unwrap();
                text
            })
            .collect::<Vec<_>>()
    });
    let ask = |raw: String| {
        let mut client = UnixStream::connect(folder.join("api.sock")).unwrap();
        client.write_all(raw.as_bytes()).unwrap();
        let mut back = String::new();
        client.read_to_string(&mut back).unwrap();
        back
    };
    let body = r#"{"Image":"node","Env":["TOKEN=x"]}"#;
    ask(format!(
        "POST /containers/create HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ));
    assert!(
        ask("GET /containers/json?all=1 HTTP/1.1\r\nHost: x\r\n\r\n".into())
            .contains("earlier-run")
    );
    assert!(filter.sweep());
    // An engine that does not remove it is said, not passed over
    assert!(!filter.sweep());
    let seen = stand_in.join().unwrap();
    for removal in &seen[2..] {
        assert!(
            removal.starts_with("DELETE /containers/c123?force=1&v=1 HTTP/1.1"),
            "{removal}"
        );
    }
    std::fs::remove_dir_all(folder).unwrap();
}

/// The engine reads a key of `Volumes` as a `-v` value, so `/home/me:/host` would be a folder of this computer, writable
#[test]
fn every_member_of_a_container_is_judged_not_passed_on() {
    let made = Made::default();
    for more in [
        r#""Volumes":{"/home/me:/host":{}}"#,
        r#""Volumes":{"/h:ro":{}}"#,
        r#""Volumes":{"home":{}}"#,
        r#""Volumes":{"/a":{"x":1}}"#,
        r#""ExposedPorts":{"80:80:80":{}}"#,
        r#""Labels":{"io.containers.autoupdate":"registry"}"#,
        r#""Labels":{"PODMAN_SYSTEMD_UNIT":"x.service"}"#,
        r#""Labels":{"a":{"b":1}}"#,
        r#""Healthcheck":{"Test":["CMD","true"],"LogDestination":"/home/me"}"#,
        r#""Cmd":{"a":1}"#,
        r#""User":"a\nb""#,
        r#""Hostname":"a b""#,
        r#""StopSignal":"1;x""#,
        r#""Tty":"yes""#,
        r#""NetworkingConfig":{"EndpointsConfig":{"act-n":{"DriverOpts":{"a":"b"}}}}"#,
        r#""name":"mine""#,
    ] {
        let body = format!(r#"{{"Image":"node",{more}}}"#);
        assert!(
            judged("POST", "/containers/create", &body, &made).is_err(),
            "{body}"
        );
    }
    for host in [
        // The engine does not care about the case of a name: a nested object passed as it is would be read whole
        r#"{"LogConfig":{"type":"k8s-file","config":{"path":"/home/me/.bashrc"}}}"#,
        r#"{"RestartPolicy":{"name":"always"}}"#,
        r#"{"RestartPolicy":{"Name":"no","name":"always"}}"#,
        // A mount is one comma separated line to the engine
        r#"{"Mounts":[{"Type":"volume","Source":"act-v","Target":"/e,source=/home"}]}"#,
        r#"{"Mounts":[{"Type":"tmpfs","Target":"/e,type=bind,source=/home"}]}"#,
        r#"{"Mounts":[{"Type":"volume","Source":"act-v","Target":"/e","Consistency":"x,source=/home"}]}"#,
        r#"{"Mounts":[{"Type":"volume","Source":"act-v","Target":"/e","VolumeOptions":{"Labels":{"a":"b,source=/home"}}}]}"#,
        r#"{"Mounts":[{"Type":"volume","Source":"act-v","Target":"/e","VolumeOptions":{"Subpath":"x,source=/home"}}]}"#,
        r#"{"Mounts":[{"Type":"tmpfs","Target":"/e","TmpfsOptions":{"Options":[["source=/home"]]}}]}"#,
        r#"{"Binds":["act-v:/e:O"]}"#,
        r#"{"Binds":["act-v:/e:U"]}"#,
        r#"{"Binds":["act-v:/e:rshared"]}"#,
        r#"{"Tmpfs":{"/a:/b":""}}"#,
        r#"{"Tmpfs":{"/a":"rw,bind"}}"#,
        r#"{"PortBindings":{"0.0.0.0:80:80":[{"HostPort":"80"}]}}"#,
        r#"{"PortBindings":{"80/tcp":[{"HostPort":"0.0.0.0:80"}]}}"#,
        r#"{"PortBindings":{"80/tcp":[{"hostip":"0.0.0.0"}]}}"#,
        r#"{"Ulimits":[{"Name":"nofile=1:1,x","Soft":1,"Hard":1}]}"#,
        r#"{"DnsSearch":["a\nnameserver 1.2.3.4"]}"#,
        r#"{"ExtraHosts":["h:1.2.3.4\nx"]}"#,
        r#"{"ConsoleSize":{"a":1}}"#,
    ] {
        assert!(create(host).is_err(), "{host}");
    }
}

/// The same for the other requests: what is not understood is not sent
#[test]
fn every_other_request_is_judged_too() {
    let mut made = Made::default();
    made.containers.insert("abc".into());
    made.execs.insert("e1".into());
    for (method, target, body) in [
        // No image is built: a Dockerfile's `RUN --network=host` puts the build on this computer's network
        ("POST", "/build?t=act-a", ""),
        // Put together, the two are a transport that reads a folder of this computer
        ("POST", "/images/create?fromImage=dir&tag=Documents", ""),
        (
            "POST",
            "/images/create?fromImage=docker-archive&tag=x.tar",
            "",
        ),
        ("GET", "/containers/abc/top?ps_args=-ef", ""),
        ("GET", "/containers/abc/logs?path=/", ""),
        ("GET", "/containers/abc/json?x=1", ""),
        ("GET", "/_ping?x=1", ""),
        ("DELETE", "/containers/abc?link=1", ""),
        (
            "POST",
            "/containers/abc/exec?privileged=1",
            r#"{"Cmd":["sh"]}"#,
        ),
        ("POST", "/exec/e1/start?x=1", "{}"),
        ("POST", "/exec/e1/start", r#"{"Tty":{"a":1}}"#),
        ("POST", "/volumes/create?driver=x", r#"{"Name":"act-v"}"#),
        ("POST", "/networks/create?x=1", r#"{"Name":"act-n"}"#),
        (
            "POST",
            "/volumes/create",
            r#"{"Name":"act-v","DriverOpts":{"type":"none","o":"bind","device":"/home"}}"#,
        ),
        (
            "POST",
            "/volumes/create",
            r#"{"Name":"act-v","driveropts":{"o":"bind"}}"#,
        ),
        (
            "POST",
            "/volumes/create",
            r#"{"Name":"act-v","Labels":{"a":[1]}}"#,
        ),
        (
            "POST",
            "/networks/create",
            r#"{"Name":"act-n","Internal":{"a":1}}"#,
        ),
        (
            "POST",
            "/containers/abc/exec",
            r#"{"Cmd":["sh"],"User":{"a":1}}"#,
        ),
    ] {
        assert!(
            judged(method, target, body, &made).is_err(),
            "{method} {target} {body}"
        );
    }
    assert!(head(b"GET /v1.43 HTTP/1.1\r\n\r\n").is_none());
    // The head is written from what was checked: not the client's content type, nor its upgrade where no stream follows
    let mut asked = head(
        b"GET /containers/abc/json HTTP/1.1\r\nContent-Type: multipart/form-data\r\nUpgrade: tcp\r\n\r\n",
    )
    .unwrap();
    judge(&mut asked, b"", &made).unwrap();
    let sent = String::from_utf8(sent_head(&asked, None)).unwrap();
    assert!(
        !sent.contains("multipart") && !sent.contains("Upgrade"),
        "{sent}"
    );
}

/// A registry's credentials are read and written again, field by field
#[test]
fn registry_credentials_are_written_again() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE;
    let pull = |name: &str, json: &str| {
        let head_text = format!(
            "POST /images/create?fromImage=node&tag=22 HTTP/1.1\r\n{name}: {}\r\n\r\n",
            URL_SAFE.encode(json)
        );
        let mut asked = head(head_text.as_bytes()).unwrap();
        judge(&mut asked, b"", &Made::default()).map(|_| {
            asked
                .registry
                .iter()
                .map(|(_, v)| String::from_utf8(URL_SAFE.decode(v).unwrap()).unwrap())
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(
        pull(
            "X-Registry-Auth",
            r#"{"username":"u", "password":"p","email":""}"#
        ),
        Ok(vec![
            r#"{"email":"","password":"p","username":"u"}"#.to_string()
        ])
    );
    assert_eq!(
        pull("X-Registry-Config", r#"{"r.io":{"auth":"eDp5"}}"#),
        Ok(vec![r#"{"r.io":{"auth":"eDp5"}}"#.to_string()])
    );
    assert_eq!(pull("X-Registry-Auth", "null"), Ok(Vec::new()));
    assert!(pull("X-Registry-Auth", r#"{"credsStore":"x"}"#).is_err());
    assert!(pull("X-Registry-Config", r#"{"r.io":{"credHelpers":{"a":"b"}}}"#).is_err());
}

/// What the Docker clients send for a job: every field of theirs, the ones not asked for as nothing
#[test]
fn what_the_clients_of_act_and_gitlab_send_goes_through() {
    let mut made = Made::default();
    made.containers.insert("abc".into());
    made.execs.insert("e1".into());
    let container = r#"{"Hostname":"","Domainname":"","User":"1000:1000","AttachStdin":false,"AttachStdout":true,"AttachStderr":true,
        "ExposedPorts":{"5432/tcp":{}},"Tty":true,"OpenStdin":true,"StdinOnce":false,"Env":["CI=true","EMPTY="],"Cmd":null,
        "Healthcheck":{"Test":["CMD-SHELL","pg_isready"],"Interval":10000000000,"Timeout":5000000000,"Retries":5},
        "Image":"node:22","Volumes":{"/gcl-builds":{}},"WorkingDir":"/var/home/u/My Project","Entrypoint":["tail","-f","/dev/null"],
        "OnBuild":null,"Labels":{"com.example.job":"a"},"StopSignal":"SIGINT","StopTimeout":10,"Shell":null,"MacAddress":"",
        "HostConfig":{"Binds":["act-toolcache:/opt/hostedtoolcache:ro,z"],"ContainerIDFile":"","LogConfig":{"Type":"","Config":{}},
        "NetworkMode":"act-net","PortBindings":{"5432/tcp":[{"HostIp":"","HostPort":""}]},"RestartPolicy":{"Name":"no","MaximumRetryCount":0},
        "AutoRemove":true,"VolumeDriver":"","VolumesFrom":null,"ConsoleSize":[40,120],"CapAdd":null,"CapDrop":["NET_RAW"],"CgroupnsMode":"",
        "Dns":["9.9.9.9"],"DnsOptions":["ndots:1"],"DnsSearch":["lan"],"ExtraHosts":["db:10.0.0.2"],"GroupAdd":null,"IpcMode":"",
        "Cgroup":"","Links":null,"OomScoreAdj":0,"PidMode":"","Privileged":false,"PublishAllPorts":false,"ReadonlyRootfs":false,
        "SecurityOpt":["no-new-privileges"],"UTSMode":"","UsernsMode":"","ShmSize":0,"Isolation":"","CpuShares":0,"Memory":0,"NanoCpus":0,
        "CgroupParent":"","BlkioWeight":0,"Devices":[],"DeviceRequests":null,"MemorySwappiness":-1,"OomKillDisable":false,"PidsLimit":0,
        "Ulimits":[{"Name":"nofile","Soft":1024,"Hard":4096}],"Tmpfs":{"/tmp":"","/run":"rw,noexec,size=64m"},
        "Mounts":[{"Type":"volume","Source":"act-env","Target":"/var/run/act","ReadOnly":false},{"Type":"tmpfs","Target":"/scratch","TmpfsOptions":{"SizeBytes":1048576,"Mode":511}}],
        "MaskedPaths":null,"ReadonlyPaths":null,"Init":true},
        "NetworkingConfig":{"EndpointsConfig":{"act-net":{"IPAMConfig":null,"Links":null,"Aliases":["postgres","Build and test (ubuntu)-1"],"NetworkID":"","DriverOpts":null}}}}"#;
    for (method, target, body) in [
        (
            "POST",
            "/v1.47/containers/create?name=act-x&platform=linux%2Famd64",
            container,
        ),
        ("GET", "/_ping", ""),
        (
            "GET",
            "/images/json?filters=%7B%22reference%22%3A%7B%22node%3A22%22%3Atrue%7D%7D",
            "",
        ),
        (
            "POST",
            "/images/create?fromImage=docker.io%2Fcatthehacker%2Fubuntu&tag=act-latest&platform=linux%2Famd64",
            "",
        ),
        (
            "GET",
            "/containers/json?all=1&filters=%7B%22name%22%3A%5B%22act-x%22%5D%7D",
            "",
        ),
        (
            "GET",
            "/containers/abc/logs?follow=1&stdout=1&stderr=1&since=0&tail=all&timestamps=0",
            "",
        ),
        ("HEAD", "/containers/abc/archive?path=%2Fgcl-builds", ""),
        (
            "PUT",
            "/containers/abc/archive?noOverwriteDirNonDir=true&path=%2F",
            "",
        ),
        (
            "POST",
            "/containers/abc/start?detachKeys=ctrl-p%2Cctrl-q",
            "",
        ),
        ("POST", "/containers/abc/stop?t=10&signal=SIGKILL", ""),
        ("POST", "/containers/abc/wait?condition=not-running", ""),
        ("POST", "/containers/abc/resize?h=40&w=120", ""),
        (
            "POST",
            "/containers/abc/attach?stream=1&stdin=1&stdout=1&stderr=1",
            "",
        ),
        ("DELETE", "/containers/abc?force=1&v=1", ""),
        (
            "POST",
            "/containers/abc/exec",
            r#"{"User":"","Privileged":false,"Tty":false,"AttachStdin":false,"AttachStderr":true,"AttachStdout":true,"Detach":false,"DetachKeys":"","Env":[],"WorkingDir":"","Cmd":["sh","-c","true"]}"#,
        ),
        (
            "POST",
            "/exec/e1/start",
            r#"{"Detach":false,"Tty":false,"ConsoleSize":null}"#,
        ),
        ("GET", "/exec/e1/json", ""),
        (
            "POST",
            "/volumes/create",
            r#"{"Name":"act-v","Driver":"local","DriverOpts":{},"Labels":{},"ClusterVolumeSpec":null}"#,
        ),
        (
            "POST",
            "/networks/create",
            r#"{"Name":"act-n","Driver":"bridge","Scope":"","EnableIPv6":false,"IPAM":{"Driver":"default","Options":null,"Config":[]},"Internal":false,"Attachable":false,"Ingress":false,"ConfigOnly":false,"ConfigFrom":null,"Options":null,"Labels":null}"#,
        ),
    ] {
        if let Err(why) = judged(method, target, body, &made) {
            panic!("{method} {target}: {why}");
        }
    }
}

/// What the engine is asked, for a request of a repository's
fn sent(method: &str, target: &str, body: &str, key: &str) -> (String, String) {
    let mut made = Made::default();
    made.containers.insert("act-job".into());
    let mut asked = request(method, target, body);
    let mut plan = judge(&mut asked, body.as_bytes(), &made).unwrap();
    scope(&mut asked, &mut plan, key);
    let body = match plan {
        Plan::Body(body) | Plan::Create(body, _) => String::from_utf8(body).unwrap(),
        _ => String::new(),
    };
    let head = String::from_utf8(sent_head(&asked, None)).unwrap();
    (head.lines().next().unwrap().to_string(), body)
}

/// act names its tool cache the same in every repository: what one leaves there must not be what another runs, with its secret
#[test]
fn two_repositories_never_share_a_name() {
    let container = r#"{"Image":"node","HostConfig":{"Binds":["act-toolcache:/opt/hostedtoolcache","/unnamed"],"NetworkMode":"act-net",
        "Mounts":[{"Type":"volume","Source":"act-env","Target":"/var/run/act"}]},"NetworkingConfig":{"EndpointsConfig":{"act-net":{}}}}"#;
    let requests = [
        ("POST", "/v1.43/containers/create?name=act-job", container),
        ("POST", "/volumes/create", r#"{"Name":"act-toolcache"}"#),
        ("GET", "/volumes/act-toolcache", ""),
        ("DELETE", "/v1.43/volumes/act-toolcache?force=1", ""),
        ("POST", "/networks/create", r#"{"Name":"act-net"}"#),
        ("DELETE", "/networks/act-net", ""),
        (
            "POST",
            "/networks/act-net/connect",
            r#"{"Container":"act-job"}"#,
        ),
        ("GET", "/containers/act-job/json", ""),
    ];
    for (method, target, body) in requests {
        for key in [KEY, "fedcba9876543210"] {
            let (line, body) = sent(method, target, body, key);
            let all = format!("{line}\n{body}");
            for name in ["act-toolcache", "act-env", "act-net", "act-job"] {
                assert_eq!(
                    all.matches(name).count(),
                    all.matches(&format!("{name}.{key}")).count(),
                    "{all}"
                );
            }
            assert!(all.contains(key), "{all}");
        }
    }
    // A name that holds another repository's key is still this one's
    let other = r#"{"Name":"act-toolcache.fedcba9876543210"}"#;
    let (_, body) = sent("POST", "/volumes/create", other, KEY);
    assert!(
        body.contains("act-toolcache.fedcba9876543210.0123456789abcdef"),
        "{body}"
    );
    // On the way back the names are the program's own again, and another repository's are not there
    let listed = br#"{"Volumes":[{"Name":"act-toolcache.0123456789abcdef"},{"Name":"act-toolcache.fedcba9876543210"},{"Name":"act-old"}]}"#;
    let shown = kept(Kind::Volume, listed, &mut Made::default(), KEY).unwrap();
    assert_eq!(shown, br#"{"Volumes":[{"Name":"act-toolcache"}]}"#);
    assert!(names_back(&request("GET", "/volumes/act-toolcache", "")));
    assert!(names_back(&request("GET", "/containers/abc/json", "")));
}
