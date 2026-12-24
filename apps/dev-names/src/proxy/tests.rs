use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::ssl::{SslConnector, SslVerifyMode};
use openssl::x509::X509NameBuilder;

use super::*;

#[test]
fn a_head_has_one_host_and_nothing_two_readers_would_read_differently() {
    let ok =
        head(b"GET /a?b HTTP/1.1\r\nHost: Shop.localhost\r\nUpgrade: websocket\r\n\r\n").unwrap();
    assert_eq!(
        ok,
        Head {
            host: "shop.localhost".into(),
            upgrade: true
        }
    );
    assert_eq!(
        head(b"GET / HTTP/1.1\r\nHost: shop.localhost:443\r\n\r\n")
            .unwrap()
            .host,
        "shop.localhost"
    );
    for bad in [
        &b"GET / HTTP/1.1\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nHost: a.localhost\r\nHost: b.localhost\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.localhost:80\r\n\r\n",
        b"GET http://a.localhost/ HTTP/1.1\r\nHost: a.localhost\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.localhost\r\n folded: x\r\n\r\n",
        b"GET / HTTP/1.1\nHost: a.localhost\n\n",
        b"GET / HTTP/2\r\nHost: a.localhost\r\n\r\n",
        b"GET /\x01 HTTP/1.1\r\nHost: a.localhost\r\n\r\n",
        b"GET  / HTTP/1.1\r\nHost: a.localhost\r\n\r\n",
        b"\x00\xff\r\n\r\n",
        b"",
    ] {
        assert_eq!(head(bad), None, "{:?}", String::from_utf8_lossy(bad));
    }
}

fn self_signed() -> (Vec<u8>, Vec<u8>) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "test").unwrap();
    let name = name.build();
    let mut cert = openssl::x509::X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    (
        key.private_key_to_pem_pkcs8().unwrap(),
        cert.build().to_pem().unwrap(),
    )
}

/// A request through `handle`, whole: what the program got and what the client read back
fn through(folder: &Path, sni: &str, request: &str) -> Option<String> {
    let (key, chain) = self_signed();
    let server = Arc::new(Server::new(folder.to_path_buf()));
    *server.keys.lock().unwrap() = Keys::Ready(context_of(&key, &chain).unwrap());
    let context = gate(server.clone()).unwrap();
    let (near, far) = UnixStream::pair().unwrap();
    let served = thread::spawn(move || handle(&server, &context, far));
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    let got = connector.build().connect(sni, near).ok().map(|mut tls| {
        let _ = tls.write_all(request.as_bytes());
        let mut back = Vec::new();
        let _ = tls.read_to_end(&mut back);
        String::from_utf8_lossy(&back).into_owned()
    });
    served.join().unwrap();
    got
}

#[test]
fn routes_by_name_and_refuses_the_rest() {
    let folder = std::env::temp_dir().join(format!("dev-names-proxy-{}", std::process::id()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    names::save(&folder, &[("shop".into(), port), ("blog".into(), port)]).unwrap();
    let program = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = [0u8; 4096];
        let got = stream.read(&mut head).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
            .unwrap();
        String::from_utf8_lossy(&head[..got]).into_owned()
    });
    let back = through(
        &folder,
        "shop.localhost",
        "GET / HTTP/1.1\r\nHost: shop.localhost\r\n\r\n",
    )
    .unwrap();
    assert!(back.ends_with("hi"), "{back}");
    assert!(program.join().unwrap().contains("Host: shop.localhost"));
    // Another registered name in the Host of this name's connection
    let back = through(
        &folder,
        "shop.localhost",
        "GET / HTTP/1.1\r\nHost: blog.localhost\r\n\r\n",
    )
    .unwrap();
    assert!(back.starts_with("HTTP/1.1 421"), "{back}");
    // A name nobody registered never gets past the handshake
    assert_eq!(
        through(
            &folder,
            "evil.localhost",
            "GET / HTTP/1.1\r\nHost: evil.localhost\r\n\r\n"
        ),
        None
    );
    // A head that never ends is cut off at its limit
    let long = format!(
        "GET / HTTP/1.1\r\nHost: shop.localhost\r\nX: {}\r\n\r\n",
        "a".repeat(MOST_HEAD)
    );
    assert_eq!(
        through(&folder, "shop.localhost", &long).as_deref(),
        Some("")
    );
    std::fs::remove_dir_all(folder).unwrap();
}
