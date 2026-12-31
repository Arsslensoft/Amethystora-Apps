//! `ame vault sync ...`: connecting the vault to a Kemlock Server and running it, and moving the items of an old Vaultwarden server into it. The words come from
//! `vault.just` through `--say-...` options, which is where gettext has them; what is printed to a script is tab-separated.
//! A secret is read with its echo off, or from standard input, and travels to the service only as base64 in a request.

use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};

use amethystora_vault_client::{exchange, MAX_LINE};
use amethystora_vault_core::kemlock::SecretKey;
use amethystora_vault_core::kemlock::sync::second;
use amethystora_vault_core::protocol::encode;
use serde_json::{json, Value};

use super::{read_secret, socket, Args, PATIENCE, USAGE};

/// A request, and whatever the service answered, a refusal's reasons included
fn ask(request: Value) -> Result<Value, u8> {
    let mut request = request;
    request["v"] = json!(1);
    let answer = exchange(&socket(), &request, PATIENCE).map_err(super::code_of)?;
    if answer.get("wait").is_some() {
        return Err(1);
    }
    Ok(answer)
}

fn refusal_code(answer: &Value) -> u8 {
    super::code_of(amethystora_vault_client::Refusal::from_name(answer["why"].as_str().unwrap_or("failed")))
}

/// One connection to the service for a whole conversation: what a person says yes to is said yes to for the connection it was asked on,
/// so a connection to a server (the yes, then a code, then a certificate) is all made on this one
struct Talk {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Talk {
    fn open() -> Result<Talk, u8> {
        let failed = || super::code_of(amethystora_vault_client::Refusal::Failed);
        let stream = UnixStream::connect(socket()).map_err(|_| failed())?;
        stream.set_read_timeout(Some(PATIENCE)).and_then(|()| stream.set_write_timeout(Some(PATIENCE))).map_err(|_| failed())?;
        let reader = BufReader::new(stream.try_clone().map_err(|_| failed())?);
        Ok(Talk { stream, reader })
    }

    fn ask(&mut self, request: Value) -> Result<Value, u8> {
        let failed = || super::code_of(amethystora_vault_client::Refusal::Failed);
        let mut request = request;
        request["v"] = json!(1);
        let mut line = zeroize::Zeroizing::new(request.to_string());
        line.push('\n');
        self.stream.write_all(line.as_bytes()).map_err(|_| failed())?;
        let mut answer = String::new();
        (&mut self.reader).take(MAX_LINE as u64).read_line(&mut answer).map_err(|_| failed())?;
        let answer: Value = serde_json::from_str(&answer).map_err(|_| failed())?;
        if answer.get("wait").is_some() {
            return Err(1);
        }
        Ok(answer)
    }
}

/// What the person types between two steps of a login, while the connection is kept: the service lets a connection with
/// nothing asked of it go after 5 s, and with it the yes said to this connection, so it is asked something harmless meanwhile
fn kept<T>(talk: &mut Talk, typed: impl FnOnce() -> T) -> T {
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut quiet = std::time::Duration::ZERO;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(100));
                quiet += std::time::Duration::from_millis(100);
                if quiet >= std::time::Duration::from_secs(2) {
                    quiet = std::time::Duration::ZERO;
                    if talk.ask(json!({"op": "status"})).is_err() {
                        return;
                    }
                }
            }
        });
        let value = typed();
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        value
    })
}

/// A line that is not a secret
fn plain(prompt: &str) -> Option<String> {
    if std::io::stdin().is_terminal() {
        eprint!("{prompt}");
        std::io::stderr().flush().ok();
    }
    let mut line = String::new();
    std::io::stdin().lock().take_bytes(1024, &mut line)?;
    let line = line.trim().to_string();
    if line.is_empty() { None } else { Some(line) }
}

trait TakeBytes {
    fn take_bytes(&mut self, most: u64, into: &mut String) -> Option<()>;
}

impl<T: BufRead> TakeBytes for T {
    fn take_bytes(&mut self, most: u64, into: &mut String) -> Option<()> {
        use std::io::Read;
        self.by_ref().take(most).read_line(into).ok()?;
        Some(())
    }
}

/// A sentence the recipe passed, with `{name}` filled in
fn said(args: &Args, name: &str, otherwise: &str, fill: &[(&str, &str)]) -> String {
    let mut text = args.option(name).unwrap_or(otherwise).to_string();
    for (key, value) in fill {
        text = text.replace(&format!("{{{key}}}"), value);
    }
    text
}

/// What else may be wrong when a sign-in is refused: the Secret Key, or the account the vault is connected to
fn secret_key_hint(args: &Args, answer: &Value, request: &Value, moving: bool) {
    use amethystora_vault_core::kemlock::sync::word::{WRONG_PASSWORD_OR_SERVER, WRONG_PASSWORD_PINNED};
    if let Some(account) = answer["kept_key_of"].as_object() {
        let field = |name: &str| data(account.get(name).and_then(Value::as_str).unwrap_or(""));
        let account = format!("{} at {}", field("email"), field("address"));
        eprintln!("{}", said(args, "say-sync-other-account", "This vault is connected to {account}. For another account, disconnect first.", &[("account", &account)]));
    } else if answer["with_secret_key"] == json!(true) {
        eprintln!("{}", said(args, "say-sync-secret-key-refused", "The Secret Key may be the wrong one, or may have been replaced on another device.", &[]));
    } else if !moving && request.get("secret_key").is_none() && [WRONG_PASSWORD_OR_SERVER, WRONG_PASSWORD_PINNED].iter().any(|word| answer["problem"] == json!(word)) {
        eprintln!("{}", said(args, "say-sync-secret-key-maybe", "If your account has a Secret Key, it is needed too.", &[]));
    }
}

/// What a server said is data: one line, nothing that moves the cursor
fn data(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}

fn problem_text(args: &Args, answer: &Value) -> String {
    let name = answer["problem"].as_str().unwrap_or("failed");
    let fallback = match name {
        "move-secret-key-account" => "This is a Klavidor account that uses a Secret Key, not an old Vaultwarden server. Nothing was sent.".to_string(),
        "secret-key-needed" => "This vault has used a Secret Key for this account, so it is needed again. It's in your Recovery Kit or in Klavidor on another device. Run this again in a terminal and type it when asked. If the account no longer has one, add one in the web vault first.".to_string(),
        "server-changed" => "This server is not the one this vault signed in to before: its identity has changed, so the vault stopped. If you, or the person who runs it, set it up again, choose This server was set up again.".to_string(),
        "sign-in-downgrade" => "This server offers only an older sign-in than this vault used for this account. If it was just restored from a backup, choose Server was restored.".to_string(),
        "wrong-password-pinned" => "Wrong email or password. If your server was just restored from a backup, choose Server was restored.".to_string(),
        "sign-in-keys-changed" => "The server's sign-in keys changed. Try again in a few minutes.".to_string(),
        "device-proof-refused" => "The server refused this computer's second key. Connect to the server again to sign in with new keys.".to_string(),
        "keys-older" => "The server handed out older keys for this account than this vault has seen, so nothing was opened. Check with whoever runs the server.".to_string(),
        "signature-required" => "The server takes only signed changes, and refused one of the vault's. Ask whoever runs the server.".to_string(),
        _ => format!("It did not work: {name}"),
    };
    let mut text = said(args, &format!("say-problem-{name}"), &fallback, &[("n", &answer["count"].to_string())]);
    if let Some(message) = answer["message"].as_str() {
        text.push_str(&format!(" {}", data(message)));
    }
    text
}

/// What a second step is called when the person is asked to choose
fn second_step_label(args: &Args, provider: u8) -> String {
    match provider {
        second::TOTP => said(args, "say-sync-provider-app", "Authenticator app", &[]),
        second::EMAIL => said(args, "say-sync-provider-email", "Code sent by email", &[]),
        second::WEBAUTHN => said(args, "say-sync-provider-key", "Security key or passkey", &[]),
        _ => said(args, "say-sync-provider-recovery", "Recovery code (a last resort: it turns off all of the account's second steps)", &[]),
    }
}

/// Which second step the person does. The recovery code is listed last and is never what Enter picks while another method exists; a
/// method the vault does not know is named and never stands in for one it does.
fn chosen_second_step(args: &Args, talk: &mut Talk, providers: &[u8], unsupported: &[String]) -> Result<u8, u8> {
    if !unsupported.is_empty() {
        eprintln!("{}", said(args, "say-sync-unsupported", "This account also has second steps the vault cannot do: {names}.", &[("names", &unsupported.join(", "))]));
    }
    match providers {
        // One thing on offer: nothing to choose
        [one] if *one != second::RECOVERY => return Ok(*one),
        [] => return Err(1),
        _ => {}
    }
    let typed = if providers.iter().all(|provider| *provider == second::RECOVERY) {
        kept(talk, || plain(&said(args, "say-sync-only-recovery", "None of this account's second steps is one the vault can do. The only way in from here is the recovery code, which turns off all of the account's second steps. Type recovery to use it, or press Enter to stop: ", &[])))
    } else {
        eprintln!("{}", said(args, "say-sync-provider-intro", "Second steps this account has:", &[]));
        for (at, provider) in providers.iter().enumerate() {
            eprintln!("  {}) {}", at + 1, second_step_label(args, *provider));
        }
        kept(talk, || plain(&said(args, "say-sync-provider", "Which one? Type its number or name, or press Enter for the first: ", &[])))
    };
    match second::choose(&typed.unwrap_or_default(), providers) {
        Some(provider) => Ok(provider),
        None => {
            eprintln!("{}", said(args, "say-sync-provider-bad", "That is not one of the choices.", &[]));
            Err(1)
        }
    }
}

/// Starts a second step that needs the server first (the email's code, a security key's request): the same sign-in again,
/// asked to stop there. What it answers, or why not.
fn start_second(args: &Args, talk: &mut Talk, request: &Value, field: &str, value: Value) -> Result<Value, u8> {
    let mut start = request.clone();
    if let Some(map) = start.as_object_mut() {
        map.remove("two_factor");
    }
    start[field] = value;
    let answer = talk.ask(start)?;
    if answer["ok"] != json!(true) {
        eprintln!("{}", problem_text(args, &answer));
        return Err(refusal_code(&answer));
    }
    Ok(answer)
}

/// One of libfido2's tools: what it needs as lines on its standard input, what it printed, or what it said when it failed. Its PIN
/// question goes to the terminal, which it finds itself.
fn run_fido(program: &str, argv: &[&str], lines: &[String]) -> Result<Vec<String>, String> {
    let mut child = Command::new(program).args(argv).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|_| String::from("spawn"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let input: String = lines.iter().map(|line| format!("{line}\n")).collect();
        let _ = stdin.write_all(input.as_bytes());
    }
    let output = child.wait_with_output().map_err(|_| String::from("spawn"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    Ok(String::from_utf8_lossy(&output.stdout).split('\n').map(str::to_string).collect())
}

/// What the server's request for a security key comes to: the key plugged in asked, with `fido2-assert -G`, for each credential the
/// account's keys hold until it knows one. User presence only: the server asks for no verification, and a key that insists on its PIN
/// asks for it on this terminal. The answer is what `second::key_answer` makes of it.
fn security_key_answer(args: &Args, ask: &Value) -> Result<String, u8> {
    use base64::Engine;
    let say = |name: &str, otherwise: &str| eprintln!("{}", said(args, name, otherwise, &[]));
    let (Some(rp_id), Some(hash)) = (ask["rp_id"].as_str(), ask["challenge_hash"].as_str()) else { return Err(1) };
    let credentials: Vec<&str> = ask["credentials"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if credentials.is_empty() || [rp_id, hash].iter().chain(credentials.iter()).any(|text| text.is_empty() || text.chars().any(char::is_control)) {
        return Err(1);
    }
    let listed = match run_fido("/usr/bin/fido2-token", &["-L"], &[]) {
        Ok(listed) => listed,
        Err(said) if said == "spawn" => {
            say("say-sync-key-tools", "The security key's tools (fido2-tools) are not installed.");
            return Err(6);
        }
        Err(_) => {
            say("say-sync-key-failed", "The security key could not do that.");
            return Err(1);
        }
    };
    let devices: Vec<&String> = listed.iter().filter(|line| line.contains(": vendor=0x")).collect();
    let device = match devices.as_slice() {
        [one] => one.split(": vendor=0x").next().unwrap_or_default().to_string(),
        [] => {
            say("say-sync-key-none", "No security key is plugged in.");
            return Err(1);
        }
        _ => {
            say("say-sync-key-many", "More than one security key is plugged in. Leave only the one you mean.");
            return Err(1);
        }
    };
    let mut with_pin = false;
    for credential in credentials {
        let lines = [hash.to_string(), rp_id.to_string(), credential.to_string()];
        let mut printed = run_fido("/usr/bin/fido2-assert", &["-G", "-t", if with_pin { "pin=true" } else { "up=true" }, device.as_str()], &lines);
        if let Err(said) = &printed
            && !with_pin
            && (said.contains("PIN_REQUIRED") || said.contains("PUAT_REQUIRED"))
        {
            with_pin = true;
            printed = run_fido("/usr/bin/fido2-assert", &["-G", "-t", "pin=true", device.as_str()], &lines);
        }
        match printed {
            Ok(printed) => {
                let Some((authenticator_data, signature)) = second::read_assertion(&printed) else {
                    say("say-sync-key-failed", "The security key could not do that.");
                    return Err(1);
                };
                let id = base64::engine::general_purpose::STANDARD.decode(credential).map_err(|_| 1u8)?;
                return Ok(second::key_answer(&id, &authenticator_data, &signature));
            }
            Err(said) if said.contains("NO_CREDENTIALS") => {}
            Err(said) => {
                if said.contains("ACTION_TIMEOUT") || said.contains("KEEPALIVE_CANCEL") {
                    say("say-sync-key-timeout", "The security key was not touched in time.");
                } else if said.contains("PIN_INVALID") || said.contains("PIN_BLOCKED") || said.contains("PIN_AUTH_BLOCKED") {
                    say("say-sync-key-pin", "That is not the PIN of this security key, or it is blocked.");
                } else {
                    say("say-sync-key-failed", "The security key could not do that.");
                }
                return Err(1);
            }
        }
    }
    say("say-sync-key-wrong", "This security key is not one of the account's.");
    Err(1)
}

fn marker() -> Option<std::path::PathBuf> {
    let config = std::env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from).or_else(|| std::env::var_os("HOME").map(|home| std::path::Path::new(&home).join(".config")))?;
    Some(config.join("amethystora").join("vault-sync"))
}

/// What `amethystora-sends` reads to say that the vault sends to a server: the address, and nothing secret
fn write_marker(address: &str) {
    if let Some(file) = marker() {
        if let Some(folder) = file.parent() {
            let _ = std::fs::create_dir_all(folder);
        }
        let _ = std::fs::write(file, format!("{address}\n"));
    }
}

fn remove_marker() {
    if let Some(file) = marker() {
        let _ = std::fs::remove_file(file);
    }
}

pub fn run(args: &Args) -> Result<(), u8> {
    match args.word(1).ok_or(USAGE)? {
        "connect" => connect(args),
        "move" => move_in(args),
        "now" => now(args),
        "status" => status(args),
        "off" => off(),
        "choose" => choose(args),
        "kind" => kind(args),
        _ => Err(USAGE),
    }
}

fn status(args: &Args) -> Result<(), u8> {
    let answer = ask(json!({"op": "sync-status"}))?;
    if answer["ok"] != json!(true) {
        return Err(refusal_code(&answer));
    }
    if args.option("json").is_some() {
        println!("{answer}");
        return Ok(());
    }
    if answer["connected"] != json!(true) {
        remove_marker();
        if answer["note"] == json!("legacy-removed") {
            println!("note\tlegacy-removed");
        }
        println!("connected\tno");
        return Ok(());
    }
    write_marker(answer["address"].as_str().unwrap_or(""));
    println!("connected\tyes");
    println!("address\t{}", data(answer["address"].as_str().unwrap_or("")));
    println!("email\t{}", data(answer["email"].as_str().unwrap_or("")));
    println!("linked\t{}", answer["linked"]);
    println!("running\t{}", if answer["running"] == json!(true) { "yes" } else { "no" });
    if let Some(at) = answer["last_success_ms"].as_i64() {
        println!("last\t{}", at / 1000);
    }
    for (word, _) in amethystora_vault_core::sync::kinds::ALL {
        println!("kind\t{word}\t{}", answer["kinds"][word].as_str().unwrap_or("off"));
    }
    if let Some(problem) = answer["problem"].as_object() {
        let detail = problem.get("detail");
        let said = json!({"problem": problem.get("name"), "count": detail.and_then(|detail| detail.get("count")), "message": detail.and_then(|detail| detail.get("message"))});
        println!("problem\t{}", data(&problem_text(args, &said)));
    }
    Ok(())
}

fn now(args: &Args) -> Result<(), u8> {
    let answer = ask(json!({"op": "sync-now", "accept_gone": args.word(2) == Some("accept")}))?;
    if answer["ok"] != json!(true) && answer.get("report").is_none() {
        eprintln!("{}", problem_text(args, &answer));
        return Err(refusal_code(&answer));
    }
    let report = &answer["report"];
    for (name, label) in [("sent", "sent"), ("received", "received"), ("created_there", "created-there"), ("created_here", "created-here"), ("trashed_there", "trashed-there"), ("trashed_here", "trashed-here"), ("conflicts", "conflicts"), ("left_alone", "left-alone")] {
        if let Some(count) = report[name].as_u64() {
            println!("{label}\t{count}");
        }
    }
    for refused in report["refused"].as_array().into_iter().flatten() {
        println!("refused\t{}", data(refused["why"].as_str().unwrap_or("")));
    }
    if answer["ok"] != json!(true) {
        let problem = &answer["problem"];
        eprintln!("{}", problem_text(args, &json!({"problem": problem["name"], "count": problem["detail"]["count"], "message": problem["detail"]["message"]})));
        return Err(1);
    }
    Ok(())
}

fn off() -> Result<(), u8> {
    let answer = ask(json!({"op": "sync-off"}))?;
    if answer["ok"] != json!(true) {
        return Err(refusal_code(&answer));
    }
    remove_marker();
    Ok(())
}

fn choose(args: &Args) -> Result<(), u8> {
    let answer = ask(json!({"op": "sync-choose", "kind": args.word(2).ok_or(USAGE)?, "id": args.word(3).ok_or(USAGE)?, "choice": args.word(4).ok_or(USAGE)?}))?;
    if answer["ok"] != json!(true) {
        eprintln!("{}", problem_text(args, &answer));
        return Err(refusal_code(&answer));
    }
    Ok(())
}

/// `kind KIND off|on`: the one switch of a kind, in the words a person types (`passwords`, `codes`, `backup-codes`, `keys`, `certificates`, `files`)
fn kind(args: &Args) -> Result<(), u8> {
    let (word, choice) = (args.word(2).ok_or(USAGE)?, args.word(3).ok_or(USAGE)?);
    if amethystora_vault_core::sync::kinds::ALL.iter().all(|(name, _)| *name != word) || !matches!(choice, "off" | "on") {
        return Err(USAGE);
    }
    let answer = ask(json!({"op": "sync-kind", "kind": word, "choice": choice}))?;
    if answer["ok"] != json!(true) {
        eprintln!("{}", problem_text(args, &answer));
        return Err(refusal_code(&answer));
    }
    Ok(())
}

/// Whether what the owner gave is this fingerprint, the whole of it: hex, with colons or spaces between the bytes or none
fn same_fingerprint(given: &str, shown: &str) -> bool {
    let given: String = given.chars().filter(|c| !matches!(c, ':' | ' ' | '-')).collect::<String>().to_ascii_lowercase();
    shown.len() == 64 && given.len() == 64 && given.bytes().all(|b| b.is_ascii_hexdigit()) && amethystora_vault_core::seal::same(given.as_bytes(), shown.to_ascii_lowercase().as_bytes())
}

/// The certificate to trust for this connection: the last the server showed if it signed itself (a private CA's root), else
/// the server's own
fn chosen(chain: &[Value]) -> Option<&Value> {
    chain.iter().rev().find(|cert| cert["self_signed"] == json!(true)).or_else(|| chain.first())
}

fn connect(args: &Args) -> Result<(), u8> {
    if args.word(3).is_some() {
        return Err(USAGE);
    }
    sign_in(args, false)
}

/// `move ADDRESS`: the items of an old Vaultwarden server read into the vault, once. Nothing is written to that server and nothing the
/// person types is kept.
fn move_in(args: &Args) -> Result<(), u8> {
    if args.word(3).is_some() {
        return Err(USAGE);
    }
    sign_in(args, true)
}

/// The Secret Key as it was typed, once it reads as one; none for an empty line. A mistyped one is said and asked again here, before
/// anything is asked of the service.
fn typed_secret_key(args: &Args, kept: bool) -> Option<zeroize::Zeroizing<String>> {
    if kept {
        eprintln!("{}", said(args, "say-sync-secret-key-kept", "Leave empty to use the one this vault keeps.", &[]));
    }
    loop {
        let typed = read_secret(&said(args, "say-sync-secret-key", "Secret Key, if your account has one. It's in your Recovery Kit or in Klavidor on another device: ", &[]))?;
        if typed.trim().is_empty() {
            return None;
        }
        if SecretKey::parse(&typed).is_ok() {
            return Some(typed);
        }
        eprintln!("{}", said(args, "say-problem-secret-key-invalid", "That is not a Secret Key. Check it against your Recovery Kit and type it again.", &[]));
    }
}

/// What the person is asked and what is sent are the same for a connection and for a move: the address, the email, the master password, and then
/// whatever the server wants before it goes on (a certificate to trust, a confirmation of the key's cost, a second step, and, for a move, a new
/// device's code). Only the op, the second steps that are offered and what is said at the end differ.
fn sign_in(args: &Args, moving: bool) -> Result<(), u8> {
    let address = args.word(2).ok_or(USAGE)?.to_string();
    let mut request = json!({"op": if moving { "sync-move" } else { "sync-connect" }, "address": address});
    // A connection that exists is signed in to again, which the service asks for by name
    let status = if moving { Value::Null } else { ask(json!({"op": "sync-status"}))? };
    if status["connected"] == json!(true) {
        request["reconnect"] = json!(true);
    }
    if moving {
        eprintln!("{}", said(args, "say-sync-move-intro", "This reads the items of an old Vaultwarden server and adds them to this vault. Nothing is changed on that server, and what you type here is not kept.", &[]));
    } else {
        eprintln!("{}", said(args, "say-sync-intro", "This sends what the vault holds that syncs to the server, encrypted, and keeps it in step. Whoever opens this vault can reach that whole account, so a dedicated account is the better choice.", &[]));
    }
    let email = plain(&said(args, "say-sync-email", "Email address of the account: ", &[])).ok_or(1u8)?;
    request["email"] = json!(email);
    let password = read_secret(&said(args, "say-sync-password", "Master password (it opens the account's key here and is not kept): ", &[])).ok_or(1u8)?;
    request["secret"] = json!(encode(password.as_bytes()));
    let key_kept = request["reconnect"] == json!(true) && status["secret_key_kept"] == json!(true);
    // Some Kemlock accounts have one, and the server does not say which. Asked of a person at a terminal only, so that what is
    // piped in (email, password, codes) is read as before
    if !moving
        && std::io::stdin().is_terminal()
        && let Some(secret_key) = typed_secret_key(args, key_kept)
    {
        // A service from before the key would leave it out and sign in from the password alone
        if status["secret_key_supported"] != json!(true) {
            if status["ok"] != json!(true) {
                eprintln!("{}", problem_text(args, &status));
                return Err(refusal_code(&status));
            }
            eprintln!("{}", said(args, "say-sync-secret-key-service-old", "The vault service that is running is older than this command and would leave the Secret Key out, so nothing was sent. Restart the computer and try again.", &[]));
            return Err(1);
        }
        request["secret_key"] = json!(encode(secret_key.as_bytes()));
    }
    // Only now: what was typed above took longer than the service keeps a quiet connection
    let mut talk = Talk::open()?;
    let mut step = 0;
    let answer = loop {
        step += 1;
        if step > 8 {
            return Err(1);
        }
        let answer = talk.ask(request.clone())?;
        if answer["ok"] == json!(true) {
            break answer;
        }
        match answer["problem"].as_str().unwrap_or("") {
            "untrusted" if request.get("ca").is_none() => {
                let seen = talk.ask(json!({"op": "sync-probe", "address": address}))?;
                let chain: Vec<Value> = seen["chain"].as_array().cloned().unwrap_or_default();
                let Some(cert) = chosen(&chain) else {
                    eprintln!("{}", problem_text(args, &answer));
                    return Err(1);
                };
                let print = |label: &str, value: &str| eprintln!("  {label} {}", data(value));
                eprintln!("{}", said(args, "say-sync-trust", "The server's certificate is not one this machine knows. To trust it for this connection only, give the fingerprint of it that the server's owner gave you:", &[]));
                print(&said(args, "say-sync-subject", "Subject:", &[]), cert["subject"].as_str().unwrap_or(""));
                print(&said(args, "say-sync-issuer", "Issuer:", &[]), cert["issuer"].as_str().unwrap_or(""));
                // Not the one the certificate showed: a fingerprint read off this screen proves that it was read, and nothing about whose it
                // is. The owner's, given whole, has to be the same (the review's L8).
                let fingerprint = cert["sha256"].as_str().unwrap_or("").to_string();
                let typed = kept(&mut talk, || plain(&said(args, "say-sync-trust-type", "SHA-256 fingerprint from the server's owner: ", &[]))).ok_or(1u8)?;
                if !same_fingerprint(&typed, &fingerprint) {
                    eprintln!("{}", said(args, "say-sync-trust-mismatch", "That is not this certificate's fingerprint. Nothing was trusted.", &[]));
                    return Err(1);
                }
                request["ca"] = cert["pem"].clone();
                request["pin"] = json!(fingerprint);
            }
            "kdf-memory-confirm" => {
                let memory = answer["memory"].as_u64().unwrap_or(0);
                let typed = kept(&mut talk, || plain(&said(args, "say-sync-kdf-memory", "This account's key takes {n} MiB of memory to make, which is a lot, and it is made in a program of its own that is gone afterwards. Type yes to go on: ", &[("n", &memory.to_string())]))).ok_or(1u8)?;
                if typed != "yes" {
                    return Err(1);
                }
                request["confirm_kdf"] = json!(memory);
            }
            "kdf-weak-confirm" => {
                let (memory, passes) = (answer["memory"].as_u64().unwrap_or(0) as u32, answer["iterations"].as_u64().unwrap_or(0) as u32);
                let typed = kept(&mut talk, || plain(&said(args, "say-sync-kdf-weak", "This account's key is made with {m} MiB and {n} passes, which is less than Kemlock's own 64 MiB and 3, and makes the master password easier to guess. Type yes to go on: ", &[("m", &memory.to_string()), ("n", &passes.to_string())]))).ok_or(1u8)?;
                if typed != "yes" {
                    return Err(1);
                }
                request["confirm_kdf"] = json!(amethystora_vault_core::kemlock::sync::signin::confirm_token(amethystora_vault_core::kemlock::master::Confirm::Weak { memory_mib: memory, iterations: passes }));
            }
            "kdf-confirm" => {
                let rounds = answer["iterations"].as_u64().unwrap_or(0);
                let typed = kept(&mut talk, || plain(&said(args, "say-sync-kdf", "This account's key is made with only {n} rounds, which is far fewer than is usual and easier to guess a password against. Type yes to go on: ", &[("n", &rounds.to_string())]))).ok_or(1u8)?;
                if typed != "yes" {
                    return Err(1);
                }
                request["confirm_kdf"] = json!(rounds);
            }
            "two-factor" => {
                // A move offers the old server's app and email only: its recovery code and keys are not what a move does
                let providers: Vec<u8> = answer["providers"].as_array().into_iter().flatten().filter_map(Value::as_u64).filter_map(|n| u8::try_from(n).ok()).filter(|n| !moving || matches!(*n, second::TOTP | second::EMAIL)).collect();
                let unsupported: Vec<String> = answer["unsupported"].as_array().into_iter().flatten().filter_map(Value::as_str).map(data).collect();
                let provider = chosen_second_step(args, &mut talk, &providers, &unsupported)?;
                let code = match provider {
                    second::EMAIL => {
                        start_second(args, &mut talk, &request, "send_email_code", json!(true))?;
                        eprintln!("{}", said(args, "say-sync-email-sent", "A code was sent to the account's email.", &[]));
                        loop {
                            let typed = kept(&mut talk, || read_secret(&said(args, "say-sync-code-email", "Code sent to your email, or type resend to send it again: ", &[]))).ok_or(1u8)?;
                            if typed.as_str() != "resend" {
                                break typed;
                            }
                            start_second(args, &mut talk, &request, "send_email_code", json!(true))?;
                            eprintln!("{}", said(args, "say-sync-email-sent", "A code was sent to the account's email.", &[]));
                        }
                    }
                    second::WEBAUTHN if !moving => {
                        let started = start_second(args, &mut talk, &request, "start_second", json!("webauthn"))?;
                        eprintln!("{}", said(args, "say-sync-key-touch", "Plug in the security key and touch it when it blinks. If it asks for its PIN, type it here.", &[]));
                        let ask = started["webauthn"].clone();
                        zeroize::Zeroizing::new(kept(&mut talk, || security_key_answer(args, &ask))?)
                    }
                    other => {
                        let prompt = match other {
                            second::TOTP => said(args, "say-sync-code-app", "Code from your authenticator app: ", &[]),
                            _ => said(args, "say-sync-code-recovery", "Recovery code (it turns off the account's second steps): ", &[]),
                        };
                        kept(&mut talk, || read_secret(&prompt)).ok_or(1u8)?
                    }
                };
                request["two_factor"] = json!({"provider": provider, "code": code.as_str(), "remember": false});
            }
            "new-device" if moving => loop {
                let typed = kept(&mut talk, || read_secret(&said(args, "say-sync-device", "This server checks new devices, and sent a code to the account's email. Code, or type resend: ", &[]))).ok_or(1u8)?;
                if typed.as_str() == "resend" {
                    let mut resend = request.clone();
                    resend["resend_device_code"] = json!(true);
                    talk.ask(resend)?;
                    continue;
                }
                request["new_device"] = json!(typed.as_str());
                break;
            },
            // What weakens the protection is offered to a person at a terminal, once, and the service asks again before it does it
            word @ ("server-changed" | "sign-in-downgrade" | "wrong-password-pinned") if !moving && std::io::stdin().is_terminal() && request.get("server_restored").is_none() && request.get("server_set_up_again").is_none() && request.get("older_keys_accepted").is_none() => {
                let again = word == "server-changed";
                eprintln!("{}", problem_text(args, &answer));
                // Before the question: a wrong Secret Key, or another account, looks the same as a restored server here
                secret_key_hint(args, &answer, &request, moving);
                let typed = if again {
                    kept(&mut talk, || plain(&said(args, "say-sync-set-up-again", "This server was set up again: type yes if you, or the person who runs it, did that, or press Enter to stop: ", &[])))
                } else {
                    eprintln!("{}", said(args, "say-sync-restored-warning", "Only continue if you, or the person who runs this server, restored it. If someone is pretending to be your server, continuing makes your password easier to attack.", &[]));
                    kept(&mut talk, || plain(&said(args, "say-sync-restored", "Server was restored: type yes if it was, or press Enter to stop: ", &[])))
                };
                if typed.as_deref() != Some("yes") {
                    return Err(refusal_code(&answer));
                }
                request[if again { "server_set_up_again" } else { "server_restored" }] = json!(true);
            }
            "keys-older" if !moving && std::io::stdin().is_terminal() && request.get("older_keys_accepted").is_none() => {
                eprintln!("{}", problem_text(args, &answer));
                eprintln!("{}", said(args, "say-sync-older-keys-warning", "Only continue if you know this server was restored from a backup: ask whoever runs it. Going on trusts the older keys again, also ones that were replaced because somebody else got them.", &[]));
                let typed = kept(&mut talk, || plain(&said(args, "say-sync-older-keys", "Go on with the older keys: type yes to do that, or press Enter to stop: ", &[])));
                if typed.as_deref() != Some("yes") {
                    return Err(refusal_code(&answer));
                }
                // What was said yes to before this is done and kept, and a code that was typed is spent
                if let Some(request) = request.as_object_mut() {
                    for done in ["server_restored", "server_set_up_again", "two_factor"] {
                        request.remove(done);
                    }
                }
                request["older_keys_accepted"] = json!(true);
            }
            _ => {
                eprintln!("{}", problem_text(args, &answer));
                secret_key_hint(args, &answer, &request, moving);
                return Err(refusal_code(&answer));
            }
        }
    };
    if moving {
        let moved = &answer["moved"];
        let count = |name: &str| moved[name].as_u64().unwrap_or(0);
        println!("added\t{}", count("added"));
        println!("skipped\t{}", count("skipped"));
        println!("left-alone\t{}", count("left_alone"));
        for (name, label) in [("full", "full"), ("organization", "organization"), ("trashed", "trashed"), ("unreadable", "unreadable")] {
            if count(name) > 0 {
                println!("{label}\t{}", count(name));
            }
        }
        return Ok(());
    }
    write_marker(&address);
    eprintln!("{}", said(args, "say-sync-done", "Connected. While the vault is open, it and the account keep each other up to date.", &[]));
    println!("connected\t{}", data(answer["address"].as_str().unwrap_or("")));
    eprintln!("{}", said(args, "say-sync-kemlock", "This is a Kemlock Server, and the vault synced with its own API: every kind of item goes, and the Kemlock apps open them.", &[]));
    Ok(())
}
