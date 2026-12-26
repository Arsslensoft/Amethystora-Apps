use super::*;
use std::sync::Arc;
use std::net::TcpListener;

const HOST: &str = "api.example.org";
const REAL: &str = "ghp_the-real-token-itself";
const STAND: &str = "ghp_amethystora0123456789";

fn stands() -> Vec<Stand> {
    vec![Stand { placeholder: STAND.into(), real: REAL.into() }]
}

fn request(text: &str) -> std::result::Result<Request, &'static str> {
    Request::parse(text.replace('\n', "\r\n").as_bytes(), HOST)
}

fn reads(line: &str, more: &str) -> bool {
    request(&format!("{line} HTTP/1.1\nHost: {HOST}\n{more}\n")).unwrap().reads()
}

#[test]
fn a_request_that_can_be_read_in_two_ways_is_refused() {
    let head = |more: &str| request(&format!("POST /a HTTP/1.1\nHost: {HOST}\n{more}\n"));
    assert_eq!(head("Content-Length: 5\n").unwrap().body, Body::Length(5));
    assert_eq!(head("Transfer-Encoding: Chunked\n").unwrap().body, Body::Chunks);
    assert_eq!((head("").unwrap().body, head("Content-Length: 0\n").unwrap().body), (Body::None, Body::None));
    for bad in [
        "Content-Length: 5\nTransfer-Encoding: chunked\n",
        "Content-Length: 5\nContent-Length: 6\n",
        "Content-Length: 5\nContent-Length: 5\n",
        "Content-Length: +5\n",
        "Content-Length: 5, 5\n",
        "Transfer-Encoding: gzip, chunked\n",
        "Transfer-Encoding: chunked\nTransfer-Encoding: chunked\n",
        "Transfer-Encoding: xchunked\n",
        "Content-Length : 5\n",
        "X: a\n folded\n",
        "Host: other.example.org\n",
        "Upgrade: websocket\nConnection: Upgrade\n",
        "Connection: keep-alive, upgrade\n",
        "No colon\n",
    ] {
        assert!(head(bad).is_err(), "{bad:?}");
    }
    // Another site's name, none, and one with its port
    assert!(request("GET / HTTP/1.1\nHost: other.example.org\n\n").is_err() && request("GET / HTTP/1.1\n\n").is_err());
    assert!(request("GET / HTTP/1.1\nHost: API.example.org:443\n\n").is_ok());
    for line in ["GET https://other.example.org/ HTTP/1.1", "GET / HTTP/1.0", "GET / HTTP/2", "GET  / HTTP/1.1", "GET /a b HTTP/1.1", "get / HTTP/1.1", "TRACE / HTTP/1.1", "CONNECT a:443 HTTP/1.1", "GET * HTTP/1.1", "GET /a#b HTTP/1.1", ""] {
        assert!(request(&format!("{line}\nHost: {HOST}\n\n")).is_err(), "{line:?}");
    }
    // A bare line break or a zero, which one reader takes for the end of a line and another does not
    for bytes in [&b"GET / HTTP/1.1\r\nHost: api.example.org\r\nX: a\nY: b\r\n\r\n"[..], b"GET / HTTP/1.1\r\nHost: api.example.org\r\nX: a\rY: b\r\n\r\n", b"GET / HTTP/1.1\r\nHost: api.example.org\r\nX: a\0\r\n\r\n"] {
        assert!(Request::parse(bytes, HOST).is_err());
    }
}

#[test]
fn only_what_reads_is_let_through_where_a_site_is_read() {
    for line in ["GET /repos/o/r", "HEAD /", "OPTIONS *", "GET /o/r.git/info/refs?service=git-upload-pack", "GET /search?q=method"] {
        assert!(reads(line, ""), "{line}");
    }
    assert!(reads("POST /o/r.git/git-upload-pack", "Content-Type: application/x-git-upload-pack-request\nContent-Length: 9\n"));
    assert!(reads("POST /o/r/git-upload-pack", "Content-Type: application/x-git-upload-pack-request\nTransfer-Encoding: chunked\n"));
    for (line, more) in [
        ("POST /repos/o/r/issues", "Content-Length: 9\n"),
        ("PUT /a", ""), ("PATCH /a", ""), ("DELETE /a", ""), ("MKCOL /a", ""),
        // GraphQL asks and changes by the same request
        ("POST /graphql", "Content-Type: application/json\nContent-Length: 9\n"),
        // git's push, from its first question on
        ("GET /o/r.git/info/refs?service=git-receive-pack", ""),
        ("GET /o/r.git/info/refs?a=b&service=git%2Dreceive%2dpack", ""),
        ("POST /o/r.git/git-receive-pack", "Content-Type: application/x-git-receive-pack-request\nContent-Length: 9\n"),
        // Dressed up as a fetch
        ("POST /o/r.git/git-upload-pack", "Content-Type: application/json\nContent-Length: 9\n"),
        ("POST /o/r.git/git-upload-pack", "Content-Length: 9\n"),
        ("POST /graphql;/git-upload-pack", "Content-Type: application/x-git-upload-pack-request\nContent-Length: 9\n"),
        ("POST /graphql%3f/git-upload-pack", "Content-Type: application/x-git-upload-pack-request\nContent-Length: 9\n"),
        ("POST /a/../git-upload-pack", "Content-Type: application/x-git-upload-pack-request\nContent-Length: 9\n"),
        ("POST /graphql?x=/git-upload-pack", "Content-Type: application/x-git-upload-pack-request\nContent-Length: 9\n"),
        // A method said again elsewhere, and a body where there should be none
        ("GET /a", "X-HTTP-Method-Override: DELETE\n"), ("GET /a", "x_http_method_override: DELETE\n"), ("GET /a", "X-HTTP-Method: PUT\n"),
        ("GET /a?_method=delete", ""), ("GET /a?%5Fmethod=delete", ""), ("GET /a?$httpMethod=DELETE", ""),
        ("GET /a", "Content-Length: 9\n"), ("GET /a", "Transfer-Encoding: chunked\n"),
    ] {
        assert!(!reads(line, more), "{line} {more:?}");
    }
}

fn given(more: &str) -> (Request, Vec<Vec<u8>>) {
    let mut request = request(&format!("GET /?t={STAND} HTTP/1.1\nHost: {HOST}\nAccept-Encoding: gzip\n{more}\n")).unwrap();
    let needles = request.give(&stands());
    (request, needles)
}

#[test]
fn a_token_goes_where_one_is_carried_and_nowhere_else() {
    let basic = |pair: &str| openssl::base64::encode_block(pair.as_bytes());
    for (sent, wanted) in [
        (format!("Authorization: Bearer {STAND}"), format!("Bearer {REAL}")),
        (format!("authorization: token {STAND}"), format!("token {REAL}")),
        (format!("Authorization: {STAND}"), REAL.to_string()),
        (format!("Authorization: Basic {}", basic(&format!("x-access-token:{STAND}"))), format!("Basic {}", basic(&format!("x-access-token:{REAL}")))),
        (format!("Authorization: basic {}", basic(&format!("{STAND}:"))), format!("basic {}", basic(&format!("{REAL}:")))),
        (format!("X-Api-Key: {STAND}"), REAL.to_string()),
        (format!("PRIVATE-TOKEN: {STAND}"), REAL.to_string()),
    ] {
        let (request, needles) = given(&format!("{sent}\n"));
        let value = request.fields.iter().find(|(name, _)| sent.starts_with(name.as_str())).unwrap();
        assert_eq!(String::from_utf8_lossy(&value.1), wanted);
        // Held back as it was sent and as it is
        assert!(needles.contains(&REAL.as_bytes().to_vec()) && needles.iter().any(|needle| wanted.as_bytes().ends_with(needle)), "{sent}");
        // The answer comes back unpacked, so that the token is seen in it. The address keeps the placeholder
        assert_eq!(all(&request.fields, "accept-encoding").collect::<Vec<_>>(), [b"identity"]);
        assert!(request.target.contains(STAND));
    }
    for sent in [
        format!("X-Note: {STAND}"), format!("User-Agent: {STAND}"), format!("Cookie: t={STAND}"), format!("Referer: https://a/{STAND}"),
        format!("Authorization: Bearer x{STAND}"), format!("Authorization: Bearer {STAND} {STAND}"), format!("Authorization: Basic {}", basic(&format!("a:x{STAND}"))),
        // Names that only end like a token's, which a site keeps, shows or passes on (audit 2026-12-26, A-1)
        format!("Idempotency-Key: {STAND}"), format!("Sec-WebSocket-Key: {STAND}"), format!("Surrogate-Key: {STAND}"), format!("X-CSRF-Token: {STAND}"),
        format!("X-Continuation-Token: {STAND}"), format!("X-Note-Api-Key: {STAND}"), format!("X-Api-Key-Token: {STAND}"),
        "Authorization: Basic !!!".into(), "Authorization: Bearer another".into(), format!("X-Api-Key: a{STAND}"),
    ] {
        let (request, needles) = given(&format!("{sent}\n"));
        assert!(needles.is_empty() && !String::from_utf8_lossy(&head_bytes("", &request.fields)).contains(REAL), "{sent}");
        assert_eq!(all(&request.fields, "accept-encoding").collect::<Vec<_>>(), [b"gzip"]);
    }
}

#[test]
fn the_headers_that_services_sign_in_by_take_a_token() {
    for name in ["Authorization", "x-api-key", "API-Key", "X-Auth-Token", "PRIVATE-TOKEN", "JOB-TOKEN", "x-goog-api-key", "X-Figma-Token", "X-Auth-Key", "X-Vault-Token", "DD-API-KEY"] {
        let (request, needles) = given(&format!("{name}: {STAND}\n"));
        assert!(!needles.is_empty() && all(&request.fields, name).collect::<Vec<_>>() == [REAL.as_bytes()], "{name}");
    }
    assert!(SIGNS_IN.iter().all(|name| *name == name.to_ascii_lowercase()));
}

#[test]
fn an_answer_with_the_token_in_it_is_held_back_wherever_it_is_cut() {
    let whole = format!("a gh ghp_ and {REAL} after").into_bytes();
    for cut in 0..=whole.len() {
        let mut sieve = Sieve { needles: vec![REAL.into()], waiting: Vec::new() };
        let mut passed = Vec::new();
        let ended = [&whole[..cut], &whole[cut..]].iter().any(|part| match sieve.pass(part) {
            Some(bytes) => {
                passed.extend(bytes);
                false
            }
            None => true,
        });
        assert!(ended && passed.len() <= 14, "cut at {cut}: {}", String::from_utf8_lossy(&passed));
    }
    // What only begins like it goes on, whole
    let mut sieve = Sieve { needles: vec![REAL.into()], waiting: Vec::new() };
    let mut passed = sieve.pass(b"x ghp_the-real").unwrap();
    assert_eq!(passed, b"x ");
    passed.extend(sieve.pass(b"ly not").unwrap());
    passed.extend(sieve.waiting);
    assert_eq!(passed, b"x ghp_the-really not");
}

fn carried(body: Body, text: &str) -> std::result::Result<String, Broken> {
    let mut out = Vec::new();
    carry(&mut Wire::new(text.as_bytes()), &mut out, body, &mut Sieve::default()).map(|_| String::from_utf8(out).unwrap())
}

#[test]
fn a_body_is_carried_whole_and_no_further() {
    assert_eq!(carried(Body::Length(5), "helloGET /").unwrap(), "hello");
    assert_eq!(carried(Body::Rest, "all of it").unwrap(), "all of it");
    assert_eq!(carried(Body::Chunks, "5;ext=1\r\nhello\r\n3\r\n yo\r\n0\r\nTrailer: x\r\n\r\nGET /").unwrap(), "5\r\nhello\r\n3\r\n yo\r\n0\r\n\r\n");
    assert_eq!(carried(Body::Length(5), "hell"), Err(Broken::From));
    for bad in ["zz\r\nhello\r\n0\r\n\r\n", "-5\r\nhello\r\n0\r\n\r\n", "5\r\nhelloXX0\r\n\r\n", "5\r\nhel", "\r\nhello", "fffffffffffffffff\r\nx"] {
        assert_eq!(carried(Body::Chunks, bad), Err(Broken::From), "{bad:?}");
    }
}

#[test]
fn a_head_is_found_however_it_arrives() {
    /// One byte at a time
    struct Slow<'a>(&'a [u8]);
    impl Read for Slow<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> Result<usize> {
            let Some((first, rest)) = self.0.split_first() else { return Ok(0) };
            buffer[0] = *first;
            self.0 = rest;
            Ok(1)
        }
    }
    let mut wire = Wire::new(Slow(b"A\r\n\r\nB\r\n\r\nrest"));
    assert_eq!(wire.until(b"\r\n\r\n", 100).unwrap().unwrap(), b"A\r\n\r\n");
    assert_eq!(wire.until(b"\r\n\r\n", 100).unwrap().unwrap(), b"B\r\n\r\n");
    assert_eq!(wire.some(99).unwrap(), b"r");
    assert!(wire.until(b"\r\n\r\n", 100).is_err());
    assert_eq!(Wire::new(&b""[..]).until(b"\n", 9).unwrap(), None);
    assert!(Wire::new(&[b'x'; 5000][..]).until(b"\r\n", 100).is_err());
}

#[test]
fn an_answers_end_is_known() {
    let answer = |text: &str, method: &str| Answer::parse(text.replace('\n', "\r\n").as_bytes(), method).unwrap();
    let plain = answer("HTTP/1.1 200 OK\nContent-Length: 5\nAlt-Svc: h3=\":443\"\n\n", "GET");
    assert!(plain.body == Body::Length(5) && plain.stays && plain.fields.len() == 1);
    assert_eq!(answer("HTTP/1.1 200 OK\nContent-Length: 5\n\n", "HEAD").body, Body::None);
    assert_eq!(answer("HTTP/1.1 304 Not Modified\nContent-Length: 5\n\n", "GET").body, Body::None);
    let both = answer("HTTP/1.1 200 OK\nTransfer-Encoding: chunked\nContent-Length: 5\n\n", "GET");
    assert!(both.body == Body::Chunks && all(&both.fields, "content-length").next().is_none());
    let rest = answer("HTTP/1.0 200 OK\n\n", "GET");
    assert!(rest.body == Body::Rest && !rest.stays);
    assert!(!answer("HTTP/1.1 200 OK\nContent-Length: 0\nConnection: close\n\n", "GET").stays);
    for bad in ["HTTP/2 200\r\n\r\n", "HTTP/1.1 2x0 OK\r\n\r\n", "HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: a\r\n\r\n"] {
        assert!(Answer::parse(bad.as_bytes(), "GET").is_err(), "{bad:?}");
    }
}

// --- Over TLS, with a site of the test's own ------------------------------------------------------------------------------------

/// A site that answers each request with `answer(request)`, and what it was sent
struct Site {
    port: u16,
    heads: Arc<Mutex<Vec<String>>>,
    authority: Authority,
}

/// The program's end, which counts the greetings (ClientHello) it sends
#[derive(Debug)]
struct Greeting(UnixStream, Arc<std::sync::atomic::AtomicUsize>);

impl Read for Greeting {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(into)
    }
}

impl Write for Greeting {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // A second one may follow the compatibility record of six bytes in one write
        let greets = |at: usize| bytes.get(at) == Some(&22) && bytes.get(at + 5) == Some(&1);
        if greets(0) || (bytes.first() == Some(&20) && greets(6)) {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.0.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// NAME is what its certificate says it is
fn site(name: &'static str, answer: fn(&str) -> String) -> Site {
    let own = Authority::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let (acceptor, record) = (own.acceptor(name).unwrap(), heads.clone());
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let (acceptor, record) = (acceptor.clone(), record.clone());
            std::thread::spawn(move || {
                let Ok(tls) = acceptor.accept(tcp) else { return };
                let mut wire = Wire::new(tls);
                while let Ok(Some(head)) = wire.until(b"\r\n\r\n", 65536) {
                    let mut text = String::from_utf8(head.clone()).unwrap();
                    let length = Request::parse(&head, HOST).ok().map(|request| request.body);
                    if let Some(body) = length {
                        let mut out = Vec::new();
                        carry(&mut wire, &mut out, body, &mut Sieve::default()).unwrap();
                        text.push_str(&String::from_utf8(out).unwrap());
                    }
                    let said = answer(&text);
                    record.lock().unwrap().push(text);
                    if wire.stream.write_all(said.as_bytes()).is_err() || said.contains("Connection: close") {
                        break;
                    }
                }
            });
        }
    });
    let mut out = SslConnector::builder(SslMethod::tls_client()).unwrap();
    out.cert_store_mut().add_cert(own.cert.clone()).unwrap();
    out.set_alpn_protos(HTTP).unwrap();
    Site { port, heads, authority: Authority::reaching(out.build()).unwrap() }
}

/// A program in the container that trusts the launch's authority, or not, and says TEXT; what it is answered, and what was told
fn talk(site: &Site, read: bool, trusts: bool, text: &str) -> (String, Vec<Event>) {
    let told = Mutex::new(Vec::new());
    let said = std::thread::scope(|scope| {
        let (mine, theirs) = UnixStream::pair().unwrap();
        let dial = || TcpStream::connect(("127.0.0.1", site.port));
        let first = dial().unwrap();
        let (told, stands) = (&told, stands());
        scope.spawn(move || {
            Opened { authority: &site.authority, host: HOST, read: &|| read, stands: &stands, told: &|event| told.lock().unwrap().push(event) }.relay(theirs, first, &dial);
        });
        let mut program = SslConnector::builder(SslMethod::tls_client()).unwrap();
        program.set_alpn_protos(b"\x02h2\x08http/1.1").unwrap();
        if trusts {
            program.cert_store_mut().add_cert(X509::from_pem(&site.authority.pem().unwrap()).unwrap()).unwrap();
        }
        let Ok(mut tls) = program.build().connect(HOST, mine) else { return "no connection".to_string() };
        tls.write_all(text.replace('\n', "\r\n").as_bytes()).unwrap();
        let mut said = Vec::new();
        let _ = tls.read_to_end(&mut said);
        String::from_utf8(said).unwrap()
    });
    (said, told.into_inner().unwrap())
}

/// The closed run's proxy (`--net list`) with a site of the test's own behind every address. Audit 2026-12-26: it lets a listed host
/// through (A-6), and only to the site that was named to it, by a real client's greeting (A-2)
#[test]
fn a_list_lets_its_hosts_through_and_a_connection_to_no_other() {
    use crate::sandbox::closed::{Asked, list_proxy};
    let there = site(HOST, hello);
    let port = there.port;
    let asked = Arc::new(Mutex::new(Asked::default()));
    let proxy = list_proxy(vec![HOST.into()], &asked, Box::new(|_, _| Ok(vec!["8.8.8.8".parse().unwrap()])), Box::new(move |_, _| TcpStream::connect(("127.0.0.1", port))));
    let greetings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // GROUPS are the keys the client knows, and it sends one of the first: a site that wants another asks for a second greeting
    let ask = |named: Option<&str>, groups: &str| -> String {
        let (mut mine, theirs) = UnixStream::pair().unwrap();
        let serving = proxy.clone();
        std::thread::spawn(move || serving.handle(theirs));
        mine.write_all(format!("CONNECT {HOST}:443 HTTP/1.1\r\n\r\n").as_bytes()).unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            mine.read_exact(&mut byte).unwrap();
            head.extend(byte);
        }
        let head = String::from_utf8(head).unwrap();
        if !head.starts_with("HTTP/1.1 200") {
            return head;
        }
        let mut program = SslConnector::builder(SslMethod::tls_client()).unwrap();
        program.set_verify(openssl::ssl::SslVerifyMode::NONE);
        program.set_groups_list(groups).unwrap();
        let config = program.build().configure().unwrap().verify_hostname(false).use_server_name_indication(named.is_some());
        let mut tls = match config.connect(named.unwrap_or(HOST), Greeting(mine, greetings.clone())) {
            Ok(tls) => tls,
            Err(error) => return format!("no connection: {error}"),
        };
        tls.write_all(format!("GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        let mut said = [0; 15];
        tls.read_exact(&mut said).unwrap();
        String::from_utf8_lossy(&said).into_owned()
    };
    assert!(amethystora_net_proxy::proxy::own_addresses().is_some(), "this test needs /usr/bin/ip, as the proxy does");
    assert_eq!(ask(Some(HOST), "X25519:P-256"), "HTTP/1.1 200 OK");
    assert_eq!(greetings.swap(0, std::sync::atomic::Ordering::SeqCst), 1);
    // A key of a kind the site does not take first
    assert_eq!(ask(Some(HOST), "brainpoolP256r1tls13:P-256"), "HTTP/1.1 200 OK", "with a second greeting");
    assert_eq!(greetings.load(std::sync::atomic::Ordering::SeqCst), 2, "no second greeting was asked for");
    assert_eq!(asked.lock().unwrap().hosts, [HOST]);
    assert!(proxy.refused.lock().unwrap().is_empty());
    let before = there.heads.lock().unwrap().len();
    for named in [Some("other.example.org"), None] {
        let said = ask(named, "X25519:P-256");
        assert!(said.starts_with("no connection") && said.contains("unrecognized name"), "{said}");
    }
    assert_eq!((there.heads.lock().unwrap().len(), proxy.refused.lock().unwrap().len()), (before, 2));
}

fn hello(_: &str) -> String {
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".into()
}

#[test]
fn a_program_reads_a_site_with_a_token_it_never_has() {
    let there = site(HOST, hello);
    let get = |more: &str| format!("GET /user HTTP/1.1\nHost: {HOST}\nAuthorization: Bearer {STAND}\n{more}\n");
    // Two requests on one connection, the second its last
    let (said, told) = talk(&there, true, true, &format!("{}{}", get(""), get("Connection: close\n")));
    assert_eq!(said.matches("hello").count(), 2, "{said}");
    assert!(told.is_empty() && !said.contains(REAL));
    let heads = there.heads.lock().unwrap();
    assert!(heads.len() == 2 && heads.iter().all(|head| head.contains(&format!("Authorization: Bearer {REAL}\r\n")) && !head.contains(STAND)), "{heads:?}");
}

#[test]
fn a_change_at_a_site_that_is_read_never_reaches_it() {
    let there = site(HOST, hello);
    let post = format!("POST /repos HTTP/1.1\nHost: {HOST}\nContent-Length: 4\n\nbodyGET / HTTP/1.1\nHost: {HOST}\n\n");
    let (said, told) = talk(&there, true, true, &post);
    assert!(said.starts_with("HTTP/1.1 403") && said.contains("may read api.example.org, not change it") && !said.contains("hello"), "{said}");
    assert_eq!(told, [Event::Change]);
    assert!(there.heads.lock().unwrap().is_empty());
    // The same where it may be changed, with its body, written in chunks
    let post = format!("POST /repos HTTP/1.1\nHost: {HOST}\nExpect: 100-continue\nTransfer-Encoding: chunked\nConnection: close\n\n4\nbody\n0\n\n");
    let (said, told) = talk(&there, false, true, &post);
    assert!(said.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK") && said.ends_with("hello") && told.is_empty(), "{said}");
    assert!(there.heads.lock().unwrap()[0].ends_with("4\r\nbody\r\n0\r\n\r\n") && !there.heads.lock().unwrap()[0].contains("Expect"));
}

#[test]
fn a_token_a_site_sends_back_does_not_arrive() {
    let ask = format!("GET / HTTP/1.1\nHost: {HOST}\nAuthorization: Bearer {STAND}\nConnection: close\n\n");
    for answer in [
        (|_| format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nit is {REAL}", REAL.len() + 6)) as fn(&str) -> String,
        |_| format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n{}\r\n10\r\n{}\r\n0\r\n\r\n", &REAL[..9], &REAL[9..]),
        |_| format!("HTTP/1.1 200 OK\r\nX-You-Sent: {REAL}\r\nContent-Length: 0\r\n\r\n"),
        |_| format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{REAL}"),
    ] {
        let there = site(HOST, answer);
        let (said, told) = talk(&there, false, true, &ask);
        assert!(!said.contains(REAL) && !said.contains(&REAL[..9]), "{said}");
        assert_eq!(told, [Event::Shown], "{said}");
    }
}

#[test]
fn neither_side_is_taken_for_another() {
    // A program that does not trust the launch's authority is told of, and gets nothing
    let there = site(HOST, hello);
    let (said, told) = talk(&there, false, false, "");
    assert_eq!((said.as_str(), told), ("no connection", vec![Event::Distrust]));
    // A site whose certificate is another's is not sent the token, nor anything
    let there = site("other.example.org", hello);
    let (said, _) = talk(&there, false, true, &format!("GET / HTTP/1.1\nHost: {HOST}\nAuthorization: Bearer {STAND}\n\n"));
    assert!(said.starts_with("HTTP/1.1 502"), "{said}");
    assert!(there.heads.lock().unwrap().is_empty());
}

#[test]
fn a_connection_the_site_ended_is_made_again() {
    let there = site(HOST, |_| "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".into());
    let get = format!("GET / HTTP/1.1\nHost: {HOST}\n\n");
    let (said, _) = talk(&there, false, true, &get);
    assert!(said.ends_with("hello"));
    // An answer with no length ends with its connection
    let there = site(HOST, |_| "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nto the end".into());
    assert!(talk(&there, false, true, &get).0.ends_with("to the end"));
}
