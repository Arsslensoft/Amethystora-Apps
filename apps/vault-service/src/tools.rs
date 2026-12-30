//! The part of the command line that lets tools use a secret without holding it (plans/done/PLAN-vault.md, Using a secret): the SSH agent's
//! switch, `get` for a tool's own settings, `run`, protected files and the helpers' settings. Its words come from `vault.just`, as the rest.
//!
//! More exit numbers than `cli.rs` says: 10 not in the home, through a link or not a plain file, 11 nothing there, 12 holds no secret,
//! 13 a file or a setting of somebody else's is there, 14 another command has it open, 15 it changed meanwhile, 16 no namespace to
//! be had, 17 the tool is not installed, 18 it is protected already, 19 the file has another name, 20 something above it cannot be changed,
//! 21 what a command ran over was taken from under it, 22 a variable that steers programs.

use std::ffi::OsString;
use std::io::{IsTerminal, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use amethystora_vault_core::store::MOST_LINK;
use amethystora_vault_service::protect::{self, Place, Tree, Why, KIND};

use super::{call, Args, USAGE};

const AGENT_SOCKET: &str = "/run/amethystora/vault-ssh.sock";
const NOT_INSTALLED: u8 = 17;
const OURS: u8 = 13;
const REFUSED: u8 = 1;
const CLOSED: u8 = 2;
/// A variable that decides how programs start
const VARIABLE: u8 = 22;

fn why(why: Why) -> u8 {
    why.code()
}

/// The account's home. Its own word, since all it could fool is itself.
fn home() -> Result<PathBuf, u8> {
    std::env::var_os("HOME").map(PathBuf::from).filter(|home| home.is_absolute()).ok_or(6)
}

fn items_of(kind: &str) -> Result<Vec<Value>, u8> {
    Ok(call(json!({"op": "list", "kind": kind}))?["items"].as_array().cloned().unwrap_or_default())
}

/// An item by what a person calls it. Two of the same name are for the person to tell apart, in the window: here, a refusal.
fn named(kind: &str, name: &str) -> Result<Value, u8> {
    let mut found: Vec<Value> = items_of(kind)?.into_iter().filter(|item| item["name"] == json!(name)).collect();
    if found.len() == 1 { Ok(found.remove(0)) } else { Err(REFUSED) }
}

fn id_of(item: &Value) -> Result<String, u8> {
    item["id"].as_str().map(str::to_string).ok_or(6)
}

// --- The SSH agent --------------------------------------------------------------------------------------------------------------

fn agent_socket() -> PathBuf {
    std::env::var_os("AMETHYSTORA_VAULT_SSH_SOCKET").map_or_else(|| PathBuf::from(AGENT_SOCKET), PathBuf::from)
}

/// How many keys the agent lists now: `None` if nothing answers
fn agent_keys() -> Option<u32> {
    let mut stream = UnixStream::connect(agent_socket()).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream.write_all(&[0, 0, 0, 1, 11]).ok()?;
    let mut head = [0u8; 9];
    stream.read_exact(&mut head).ok()?;
    (head[4] == 12).then(|| u32::from_be_bytes([head[5], head[6], head[7], head[8]]))
}

/// Refuses a file that is a link, or whose folder leads out of the home: what is written through one lands somewhere else, and what replaces
/// one is not what the link led to
fn no_links(path: &Path) -> Result<(), u8> {
    if std::fs::symlink_metadata(path).is_ok_and(|stat| stat.file_type().is_symlink()) {
        return Err(OURS);
    }
    let home = home()?;
    let mut above = path.parent().ok_or(6u8)?;
    // The folder may not be made yet: the nearest one that is
    while !above.exists() {
        above = above.parent().ok_or(6u8)?;
    }
    if path.starts_with(&home) && !above.canonicalize().and_then(|above| home.canonicalize().map(|home| above.starts_with(home))).unwrap_or(false) {
        return Err(OURS);
    }
    Ok(())
}

/// What a file holds, if it is a plain file of a size a setting has: not a link, and a pipe is never opened for reading. None if it is not there.
fn read_plain(path: &Path, most: usize) -> Result<Option<Vec<u8>>, u8> {
    let file = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Err(OURS),
        Err(_) => return Err(6),
    };
    if !file.metadata().is_ok_and(|stat| stat.is_file()) {
        return Err(OURS);
    }
    let mut bytes = Vec::new();
    file.take(most as u64 + 1).read_to_end(&mut bytes).map_err(|_| 6u8)?;
    if bytes.len() > most {
        return Err(OURS);
    }
    Ok(Some(bytes))
}

/// A file written whole, for the account alone, or not at all
fn write_private(path: &Path, text: &str) -> Result<(), u8> {
    no_links(path)?;
    let parent = path.parent().ok_or(6u8)?;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent).map_err(|_| 6u8)?;
    // A file that was there keeps the mode it had
    let mode = std::fs::metadata(path).map(|stat| std::os::unix::fs::PermissionsExt::mode(&stat.permissions()) & 0o777).unwrap_or(0o600);
    let temporary = parent.join(format!(".amethystora-vault-{}", std::process::id()));
    let written = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&temporary)?;
        file.write_all(text.as_bytes())?;
        std::fs::set_permissions(&temporary, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
        return Err(6);
    }
    Ok(())
}

fn user_manager(args: &[&str]) {
    let _ = Command::new("/usr/bin/systemctl").arg("--user").args(args).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
}

/// `SSH_AUTH_SOCK` for this account's next login, and nothing while it is off. GNOME's own agent sets that variable as its socket starts,
/// after `environment.d`, which its unit is told not to do for as long as this is on.
pub fn ssh(args: &Args) -> Result<(), u8> {
    let config = home()?.join(".config");
    let variable = config.join("environment.d/60-amethystora-vault-ssh.conf");
    let gcr = config.join("systemd/user/gcr-ssh-agent.socket.d/60-amethystora-vault-ssh.conf");
    match args.word(1).unwrap_or("status") {
        "on" => {
            write_private(&variable, &format!("SSH_AUTH_SOCK={AGENT_SOCKET}\n"))?;
            write_private(&gcr, "[Socket]\nExecStartPost=\n")?;
            user_manager(&["daemon-reload"]);
            user_manager(&["set-environment", &format!("SSH_AUTH_SOCK={AGENT_SOCKET}")]);
        }
        "off" => {
            let _ = std::fs::remove_file(&variable);
            let _ = std::fs::remove_file(&gcr);
            if let Some(folder) = gcr.parent() {
                let _ = std::fs::remove_dir(folder);
            }
            user_manager(&["daemon-reload"]);
            user_manager(&["unset-environment", "SSH_AUTH_SOCK"]);
        }
        "status" => {
            println!("ssh\t{}", if variable.exists() { "on" } else { "off" });
            println!("keys\t{}", agent_keys().map_or_else(|| "-".to_string(), |count| count.to_string()));
            let here = std::env::var_os("SSH_AUTH_SOCK").is_some_and(|socket| Path::new(&socket) == agent_socket());
            println!("this-session\t{}", if here { "yes" } else { "no" });
        }
        _ => return Err(USAGE),
    }
    Ok(())
}

// --- get --------------------------------------------------------------------------------------------------------------------------

/// A password as the tool that asks wants it: as it is for `apiKeyHelper` and a script, or as AWS's `credential_process` and kubectl's
/// `exec` read their answer. For AWS the item's username is the access key's id.
pub fn get(args: &Args) -> Result<(), u8> {
    let item = named("password", args.word(1).ok_or(USAGE)?)?;
    let answer = call(json!({"op": "get", "kind": "password", "id": id_of(&item)?}))?;
    let secret = answer["value"]["password"].as_str().ok_or(6u8)?;
    let out = match args.word(2) {
        None => secret.to_string(),
        Some("aws") => json!({"Version": 1, "AccessKeyId": answer["value"]["username"], "SecretAccessKey": secret}).to_string(),
        Some("kube") => json!({"apiVersion": "client.authentication.k8s.io/v1", "kind": "ExecCredential", "status": {"token": secret}}).to_string(),
        Some(_) => return Err(USAGE),
    };
    let mut stdout = std::io::stdout();
    stdout.write_all(out.as_bytes()).and_then(|()| stdout.write_all(b"\n")).and_then(|()| stdout.flush()).map_err(|_| 6u8)
}

// --- run --------------------------------------------------------------------------------------------------------------------------

/// `run` takes what comes after `--` as it is, so it reads the arguments itself rather than the options `Args` makes of them
fn run_words() -> Option<(OsString, Vec<OsString>)> {
    let raw: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut start = raw.iter().position(|arg| arg == "run")? + 1;
    // run --shared NAME -- COMMAND: several commands on one protected file (run_shared)
    if raw.get(start).is_some_and(|arg| arg == "--shared") {
        start += 1;
    }
    let split = start + raw[start..].iter().position(|arg| arg == "--")?;
    if split != start + 1 || split + 1 >= raw.len() {
        return None;
    }
    Some((raw[start].clone(), raw[split + 1..].to_vec()))
}

fn plain_variable(text: &str) -> bool {
    !text.is_empty() && !text.as_bytes()[0].is_ascii_digit() && text.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// What a variable is called when nobody says: `github token` is `GITHUB_TOKEN`
fn variable_for(name: &str) -> String {
    let mut text: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    if !plain_variable(&text) {
        text.insert(0, '_');
    }
    text
}

/// The item a word names among the protected ones: by the name it has, or the path it came from. A copy a command that did not end well left
/// is only ever named, never found by the path, which belongs to the good one.
fn find_protected(word: &str) -> Result<Option<Value>, u8> {
    let path = home().ok().and_then(|home| protect::under_home(&home, Path::new(word)).ok());
    the_one(items_of(KIND)?, word, path.as_deref())
}

/// The one item of this name or this path. Any program of the account may add an item, by any name and with any path, while the vault
/// is open, so two that match are never told apart here: that is refused, as `named` refuses it.
fn the_one(items: Vec<Value>, word: &str, path: Option<&str>) -> Result<Option<Value>, u8> {
    let from_there = |item: &Value| path.is_some_and(|path| item["meta"]["path"] == json!(path)) && item["meta"]["killed"] != json!(true);
    let mut found: Vec<Value> = items.into_iter().filter(|item| item["name"] == json!(word) || from_there(item)).collect();
    if found.len() > 1 {
        // Which they are, so that the person knows one of them to be somebody else's
        for item in &found {
            let said = |value: &Value| amethystora_vault_service::peer::clean(value.as_str().unwrap_or_default(), 256);
            eprintln!("{}  {}  {}", said(&item["id"]), said(&item["name"]), said(&item["meta"]["path"]));
        }
        return Err(REFUSED);
    }
    Ok(found.pop())
}

/// What `run` says if it never got as far as the command: after that, its exit status is the command's, and a number could mean anything
fn say_why_not(args: &Args, code: u8) {
    let said = match code {
        REFUSED => args.say("say-refused", "No: that was refused, or it did not match."),
        CLOSED => args.say("say-closed", "The vault is closed. Open it with: ame vault open"),
        3 => args.say("say-not-set-up", "There is no vault on this account yet. Set one up with: ame vault setup"),
        13 => args.say("say-file-there", "Something else is already there, and it was left as it is."),
        14 => args.say("say-in-use", "Another command has that file open."),
        16 => args.say("say-no-namespace", "This system gives a command no namespace of its own, so the file stays sealed."),
        VARIABLE => args.say("say-variable", "That variable changes how programs start, so a secret is never put in it. Name another: VARIABLE=NAME"),
        _ => return,
    };
    eprintln!("{said}");
}

pub fn run(args: &Args) -> Result<(), u8> {
    let mut started = false;
    let result = run_started(args, &mut started);
    if let (Err(code), false) = (&result, started) {
        say_why_not(args, *code);
    }
    result
}

/// Variables that decide what a program starts, loads or runs, or where it looks for its settings. A secret is never put in one, whichever way
/// the name came: a variable's name can be an item's, and an item's is anybody's to choose. The list is written out so that adding to it is
/// a decision (a test holds it).
const STEERING: &[&str] = &[
    "PATH", "IFS", "ENV", "BASH_ENV", "CDPATH", "SHELL", "SHELLOPTS", "BASHOPTS", "GLOBIGNORE", "PROMPT_COMMAND", "PS0", "PS1", "PS2", "PS4", "HOME", "USER", "LOGNAME", "TMPDIR", "TZDIR",
    "GCONV_PATH", "LOCPATH", "NLSPATH", "HOSTALIASES", "RESOLV_HOST_CONF", "TERMINFO", "TERMINFO_DIRS", "EDITOR", "VISUAL", "PAGER", "MANPAGER", "BROWSER", "LESSOPEN", "LESSCLOSE",
    "SSH_ASKPASS", "SSH_AUTH_SOCK", "GIT_ASKPASS", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_PROXY_COMMAND", "GIT_EXTERNAL_DIFF", "CLASSPATH", "LUA_PATH", "LUA_CPATH", "GOFLAGS",
    "GOROOT", "CARGO_HOME", "RUSTUP_HOME", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS",
    "CC", "CXX", "CPP", "LD", "AR", "AS", "MAKEFLAGS",
    // Run through a shell, or read as code or startup files, by git, Lua, zsh, vim, PHP, npm, OpenSSL (engines and providers) and .NET
    "GIT_EDITOR", "GIT_PAGER", "GIT_SEQUENCE_EDITOR", "SYSTEMD_EDITOR", "LUA_INIT", "ZDOTDIR", "OPENSSL_CONF", "VIMINIT", "EXINIT", "PHPRC", "NPM_CONFIG_SCRIPT_SHELL", "TCLLIBPATH", "DOTNET_STARTUP_HOOKS",
    // Settings files and folders that name a program to run: git's template hooks, aws's credential_process, kubectl's exec plugins, cargo's compiler, npm's script shell, gpg-agent's pinentry
    "GIT_TEMPLATE_DIR", "AWS_CONFIG_FILE", "KUBECONFIG", "RUSTC", "RUSTC_WRAPPER", "NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG", "GNUPGHOME",
];
const STEERING_STARTS: &[&str] = &["LD_", "DYLD_", "MALLOC_", "BASH_FUNC_", "XDG_", "PYTHON", "PERL", "RUBY", "GIT_CONFIG", "GIT_DIR", "LUA_INIT", "OPENSSL_", "DOTNET_", "CORECLR_", "COR_"];
const STEERING_ENDS: &[&str] = &["_OPTIONS", "_OPTS", "_PATH", "_ENV", "_COMMAND", "_ASKPASS", "_EDITOR", "_PAGER", "_PROXY", "_INIT", "_HOOKS", "_CONFIG_FILE", "_USERCONFIG", "_GLOBALCONFIG", "_WRAPPER", "_TEMPLATE_DIR"];

fn steers(name: &str) -> bool {
    STEERING.contains(&name) || STEERING_STARTS.iter().any(|start| name.starts_with(start)) || STEERING_ENDS.iter().any(|end| name.ends_with(end))
}

fn run_started(args: &Args, started: &mut bool) -> Result<(), u8> {
    let (word, command) = run_words().ok_or(USAGE)?;
    let word = word.into_string().map_err(|_| USAGE)?;
    let (variable, name) = match word.split_once('=') {
        Some((variable, name)) if plain_variable(variable) => (Some(variable.to_string()), name.to_string()),
        Some(_) => return Err(USAGE),
        None => (None, word),
    };
    if variable.is_none()
        && let Some(item) = find_protected(&name)?
    {
        if args.option("shared").is_some() {
            return run_shared(args, &item, &command, started);
        }
        return run_protected(args, &item, &command, started, None, None);
    }
    run_with_variable(args, variable, &name, &command)
}

/// A variable never goes through a namespace. That alone would open the command's memory to every program of the account, which an ordinary
/// process has Yama to keep closed (the spike's question 6). The command takes this process's place, so nothing stays here to hold it.
fn run_with_variable(args: &Args, variable: Option<String>, name: &str, command: &[OsString]) -> Result<(), u8> {
    let variable = variable.unwrap_or_else(|| variable_for(name));
    // Before the vault is asked about anything
    if steers(&variable) {
        return Err(VARIABLE);
    }
    let item = named("password", name)?;
    let answer = call(json!({"op": "get", "kind": "password", "id": id_of(&item)?}))?;
    let secret = Zeroizing::new(answer["value"]["password"].as_str().ok_or(6u8)?.to_string());
    if secret.contains('\0') {
        return Err(REFUSED);
    }
    eprintln!("{}", args.say("say-inherit", "The secret is in {variable} for this command. Every program it starts inherits it, and other programs of this account can read it while it runs.").replace("{variable}", &variable));
    let error = Command::new(&command[0]).args(&command[1..]).env(&variable, secret.as_str()).exec();
    eprintln!("{}: {error}", command[0].to_string_lossy());
    Err(127)
}

fn signals() -> libc::sigset_t {
    // SAFETY: a signal set this function owns
    unsafe {
        let mut set = std::mem::zeroed::<libc::sigset_t>();
        libc::sigemptyset(&raw mut set);
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT, libc::SIGCHLD] {
            libc::sigaddset(&raw mut set, signal);
        }
        set
    }
}

/// How a process ended, as a shell says it
fn exit_code(status: i32) -> i32 {
    if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 128 + libc::WTERMSIG(status) }
}

/// The first process of the command's namespace. It starts the command, passes on what it is sent, and when the command ends it ends too, which
/// takes every process the command started with it: nothing is left holding the file. If this process's own parent goes, so does everything.
fn init_process(command: &[OsString], set: &libc::sigset_t) -> ! {
    // SAFETY: prctl, unshare and mount are given live strings and flags; this process is alone in its namespace and has one thread
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        // A /proc of this namespace, so that the command sees its own processes and not the account's. Where the system refuses it, the old one stays.
        if libc::unshare(libc::CLONE_NEWNS) == 0 {
            libc::mount(std::ptr::null(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null());
            libc::mount(c"proc".as_ptr(), c"/proc".as_ptr(), c"proc".as_ptr(), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, std::ptr::null());
        }
    }
    let mut start = Command::new(&command[0]);
    start.args(&command[1..]);
    // SAFETY: sigprocmask only, which is safe between fork and exec. The command takes the signals it is sent, which this process has been blocking.
    unsafe {
        start.pre_exec(|| {
            let mut none = std::mem::zeroed::<libc::sigset_t>();
            libc::sigemptyset(&raw mut none);
            libc::sigprocmask(libc::SIG_SETMASK, &raw const none, std::ptr::null_mut());
            Ok(())
        });
    }
    let child = match start.spawn() {
        Ok(child) => child.id() as i32,
        Err(error) => {
            eprintln!("{}: {error}", command[0].to_string_lossy());
            // SAFETY: ends this process
            unsafe { libc::_exit(127) }
        }
    };
    loop {
        // SAFETY: a live set, and a value of the type the kernel fills in
        let (signal, code) = unsafe {
            let mut info = std::mem::zeroed::<libc::siginfo_t>();
            (libc::sigwaitinfo(set, &raw mut info), info.si_code)
        };
        if signal == libc::SIGCHLD {
            loop {
                let mut status = 0;
                // SAFETY: a value the kernel fills in
                let done = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
                if done <= 0 {
                    break;
                }
                if done == child {
                    // SAFETY: ends this process, and with it the namespace
                    unsafe { libc::_exit(exit_code(status)) };
                }
            }
        } else if signal > 0 && code != libc::SI_KERNEL {
            // SAFETY: the command has not been waited for, so its number is still its own
            unsafe { libc::kill(child, signal) };
        }
    }
}

/// Runs the command to its end, in the process namespace this one entered, and says how it ended as a shell would. This process stays to
/// seal the file again whatever becomes of the command, so it takes the signals that would otherwise end it too: one sent to it goes on to the
/// command, and one from the terminal has reached the command already.
fn supervise(command: &[OsString]) -> Result<i32, u8> {
    let set = signals();
    // SAFETY: blocked in this one thread, and waited for below; the first process of the namespace is made while they are
    let init = unsafe {
        libc::sigprocmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
        libc::fork()
    };
    match init {
        -1 => Err(why(Why::NoNamespace)),
        0 => init_process(command, &set),
        init => loop {
            // SAFETY: a live set, and a value of the type the kernel fills in
            let (signal, code) = unsafe {
                let mut info = std::mem::zeroed::<libc::siginfo_t>();
                (libc::sigwaitinfo(&raw const set, &raw mut info), info.si_code)
            };
            if signal == libc::SIGCHLD {
                let mut status = 0;
                // SAFETY: a value the kernel fills in
                if unsafe { libc::waitpid(init, &raw mut status, libc::WNOHANG) } == init {
                    return Ok(exit_code(status));
                }
            } else if signal > 0 && code != libc::SI_KERNEL {
                // SAFETY: the first process has not been waited for, so its number is still its own
                unsafe { libc::kill(init, signal) };
            }
        },
    }
}

/// One lock for each protected item, in the account's runtime folder: nowhere a program of the account could take it away by moving the file it
/// protects, and it goes with the process that holds it, however that ends.
fn lock_item(id: &str) -> Result<OwnedFd, u8> {
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(6);
    }
    // SAFETY: getuid cannot fail
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() })));
    let folder = runtime.join("amethystora-vault-run");
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&folder).map_err(|_| 6u8)?;
    let file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(folder.join(id)).map_err(|_| 6u8)?;
    let held = OwnedFd::from(file);
    // SAFETY: a live descriptor
    if unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(why(Why::InUse));
    }
    Ok(held)
}

/// The name of a command's program, which the prompt and the window's File access page say
fn name_of(command: &[OsString]) -> Option<String> {
    let name: String = Path::new(command.first()?).file_name()?.to_string_lossy().chars().take(MOST_LINK).collect();
    Some(name).filter(|name| !name.is_empty())
}

/// The file for this command
fn asking_for(id: &str, command: &[OsString]) -> Value {
    let mut request = json!({"op": "get", "kind": KIND, "id": id});
    if let Some(name) = name_of(command) {
        request["command"] = json!(name);
    }
    request
}

fn run_protected(args: &Args, item: &Value, command: &[OsString], started: &mut bool, held: Option<(OwnedFd, Value)>, shared: Option<&Shared>) -> Result<(), u8> {
    let (id, name) = (id_of(item)?, item["name"].as_str().ok_or(6u8)?.to_string());
    let path = item["meta"]["path"].as_str().ok_or(6u8)?.to_string();
    let home_path = home()?;
    let home_fd = protect::open_home(&home_path).map_err(why)?;
    // Another command running on it, or an unprotect, comes first: nothing is asked
    // The person says yes first: nothing is set up for a no. A shared run asked already, in the process the person started
    let (_lock, answer) = match held {
        Some(held) => held,
        None => {
            let lock = lock_item(&id)?;
            (lock, call(asking_for(&id, command))?)
        }
    };
    // The vault it came from, which what the command leaves goes back to: with several open, the first is not necessarily this one
    let vault = answer["vault"].as_str().ok_or(6u8)?.to_string();
    let tree = Tree::from_value(&answer["value"]).map_err(why)?;
    drop(answer);
    let (before, before_size) = (tree.digest(), tree.size());
    // What the file held, to know a copy of it when the command makes one beside it, and to keep it if the command fails after changing it
    let old_data = Zeroizing::new(tree.files.first().filter(|_| tree.what == protect::What::File).map(|file| file.data.to_vec()).unwrap_or_default());
    let old_mode = tree.files.first().map_or(0o600, |file| file.mode);
    let place = Place::prepare(&home_path, &home_fd, &path, &tree).map_err(why)?;
    let entered = protect::enter_namespace().and_then(|()| place.mount(&tree));
    drop(tree);
    if let Err(trouble) = entered {
        place.leave();
        return Err(why(trouble));
    }
    eprintln!("{}", args.say("say-exposed", "While this command runs, other programs of this account can read this file and the command's memory."));
    if shared.is_some() {
        SHARED_KEEPER.store(true, std::sync::atomic::Ordering::Relaxed);
        eprintln!("{}", args.say("say-shared-open", "Another command of yours on this file shares it, and it is sealed again when the last has ended."));
    }
    *started = true;
    let status = match shared {
        Some(shared) => supervise_shared(command, shared),
        None => supervise(command),
    };
    let status = match shared {
        Some(shared) => {
            // No session comes in from here: what they left is read and sealed, by the worst end of any of them
            let _ = std::fs::remove_file(&shared.door_path);
            // SAFETY: a live descriptor and a value the kernel fills in
            let noted = unsafe {
                let mut meta = std::mem::zeroed::<libc::stat>();
                libc::fstat(shared.sessions.as_raw_fd(), &raw mut meta) == 0 && meta.st_size > 0
            };
            // The keeper's own command's terminal has its prompt back, or is gone: nothing more is written to it (a write to a
            // terminal that hung up would end this process before the place is put back)
            // SAFETY: descriptors of this process
            unsafe {
                if libc::isatty(2) == 1 {
                    let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                    if null >= 0 {
                        libc::dup2(null, 2);
                        libc::close(null);
                    }
                }
            }
            match status {
                Ok(0) if noted => Ok(1),
                other => other,
            }
        }
        None => status,
    };
    // The command has ended, one way or another. The old copy stays sealed until the new one is.
    let code = status.unwrap_or_else(i32::from);
    let mut sealed = Ok(());
    let detached = !place.intact();
    if detached {
        // Something outside took the file's place away, and then the command was writing to the disk, in the open, or could not write at all
        if place.on_disk() {
            eprintln!("{}", args.say("say-detached", "Something took the file's place away while the command ran, so what it wrote went to your disk, not into the vault, and nothing was sealed. The old copy is still sealed."));
        } else {
            eprintln!("{}", args.say("say-detached-gone", "Something took the file's place away while the command ran, so nothing it wrote after that was kept, and nothing was sealed. The old copy is still sealed."));
        }
    } else {
        let mut new_data = Zeroizing::new(Vec::new());
        match place.read_back() {
            Ok(Some(after)) if after.digest() != before => {
                if after.what == protect::What::File {
                    new_data = Zeroizing::new(after.files.first().map(|file| file.data.to_vec()).unwrap_or_default());
                }
                if after.size() == 0 && before_size > 0 {
                    // A tool that fails halfway writes nothing, and a good copy is never replaced by that
                    eprintln!("{}", args.say("say-emptied", "The command left the file empty, so the sealed copy was kept as it was."));
                } else {
                    let old = (after.what == protect::What::File).then(|| Tree::file(&old_data, old_mode));
                    sealed = seal_back(args, &id, &name, &vault, item, &after, code, old.as_ref(), command);
                }
            }
            Ok(_) => {}
            Err(trouble) => {
                eprintln!("{}", args.say("say-unsealable", "What the command left cannot be sealed again, so the file stays as it was before it ran."));
                sealed = Err(why(trouble));
            }
        }
        say_left(args, &place.keep_beside(&old_data, &new_data, code != 0));
    }
    place.leave();
    // What the command ran over being taken from under it is said by the exit, also when the command failed
    if detached {
        return Err(why(Why::Detached));
    }
    match (sealed, code) {
        (Err(trouble), 0) => Err(trouble),
        (_, 0) => Ok(()),
        (_, code) => Err(code.clamp(1, 255) as u8),
    }
}

/// Says what was not kept of what the command made beside the file, and why: nothing is dropped without a word
fn say_left(args: &Args, left: &protect::Left) {
    let list = |names: &[String]| {
        let shown: Vec<String> = names.iter().filter(|name| !name.is_empty()).take(20).map(|name| amethystora_vault_service::peer::clean(name, 100)).collect();
        shown.join(", ")
    };
    if !left.on_purpose.is_empty() {
        let count = left.on_purpose.len().to_string();
        eprintln!("{}", args.say("say-copy-left", "Not kept, since it may be a copy of the protected file, or half of one: its name has the file's in it, it holds its content, or the command did not end well ({count} in all): {names}").replace("{count}", &count).replace("{names}", &list(&left.on_purpose)));
    }
    let count = left.failed.len() + left.unshowable;
    if count > 0 {
        let names = list(&left.failed);
        eprintln!("{}", args.say("say-not-kept", "These could not be kept, and are gone with the command's private space ({count} in all, and any with names that cannot be shown): {names}").replace("{count}", &count.to_string()).replace("{names}", &names));
    }
    if !left.beside.is_empty() {
        eprintln!("{}", args.say("say-changed-outside", "Something else changed these files on your disk while the command changed them too. Yours stay as they are, and what the command made of them is beside each: {names}").replace("{names}", &list(&left.beside)));
    }
}

/// Seals what the command left, in the person's time: the vault may have closed while it ran, and what it wrote exists nowhere else. A command
/// that was killed may have been halfway through writing, so what it left goes beside the good copy and never over it. One that exited with
/// an error after changing its file most likely refreshed its login first (a token the provider has taken back already), so what it left goes
/// in place, and the copy from before beside it. A folder is always kept the first way.
#[allow(clippy::too_many_arguments)]
fn seal_back(args: &Args, id: &str, name: &str, vault: &str, item: &Value, after: &Tree, code: i32, old: Option<&Tree>, command: &[OsString]) -> Result<(), u8> {
    let unsealable = |trouble| {
        eprintln!("{}", args.say("say-unsealable", "What the command left cannot be sealed again, so the file stays as it was before it ran."));
        why(trouble)
    };
    let value = after.to_value().map_err(unsealable)?;
    let mut meta = json!({"path": item["meta"]["path"], "what": after.what.name(), "size": after.size(), "files": after.files.len()});
    let mut request = json!({"op": "put", "kind": KIND, "meta": meta, "value": value, "vault": vault});
    let mut failed = code != 0;
    let mut kept_before = false;
    if let (true, Some(old)) = (failed && code < 128, old) {
        let kept = format!("{name} (from before a command that did not end well)");
        let before_meta = json!({"path": item["meta"]["path"], "what": old.what.name(), "size": old.size(), "files": 1, "killed": true});
        let mut before = json!({"op": "put", "kind": KIND, "name": kept, "meta": before_meta, "value": old.to_value().map_err(unsealable)?, "vault": vault, "approval": "ask"});
        if let Some(other) = find_protected(&kept).unwrap_or(None) {
            before["id"] = other["id"].clone();
        }
        if let Err(code) = put_asking(args, &before) {
            eprintln!("{}", args.say("say-lost", "What the command left is gone. The file is as it was before it ran."));
            return Err(code);
        }
        // The copy from before is safe beside it: what the command left goes in place, as for one that ended well
        (failed, kept_before) = (false, true);
    }
    if failed {
        let kept = format!("{name} (from a command that did not end well)");
        meta["killed"] = json!(true);
        request["meta"] = meta;
        request["approval"] = json!("ask");
        if let Some(other) = find_protected(&kept).unwrap_or(None) {
            request["id"] = other["id"].clone();
        }
        request["name"] = json!(kept);
    } else {
        // A copy kept from a command that did not end well stays marked as one, whatever runs on it next
        if item["meta"]["killed"] == json!(true) {
            request["meta"]["killed"] = json!(true);
        }
        request["id"] = json!(id);
        request["name"] = json!(name);
        // Of a command trusted with the file, this goes in unasked too
        if let Some(command) = name_of(command) {
            request["command"] = json!(command);
        }
    }
    match put_asking(args, &request) {
        Ok(()) if failed => eprintln!("{}", args.say("say-killed", "The command did not end well after changing the file. What it left is sealed beside the old copy, under its own name. See: ame vault protected")),
        Ok(()) if kept_before => eprintln!("{}", args.say("say-kept-before", "The command did not end well, but it changed the file first, as a tool does when it renews its login. What it left is in place, and the copy from before is sealed beside it, under its own name. See: ame vault protected")),
        Ok(()) => {}
        Err(code) => {
            eprintln!("{}", args.say("say-lost", "What the command left is gone. The file is as it was before it ran."));
            return Err(code);
        }
    }
    Ok(())
}

/// One put of what the command left, asked again for as long as the person wants: what it holds exists nowhere else
fn put_asking(args: &Args, request: &Value) -> Result<(), u8> {
    let mut asked = 0;
    loop {
        match call(request.clone()) {
            Ok(_) => return Ok(()),
            Err(code @ (CLOSED | REFUSED)) => {
                let question = if code == CLOSED { "say-reopen" } else { "say-again" };
                let default = if code == CLOSED {
                    "The vault closed while the command ran, and what it left is only here. Open the vault, then press Enter to seal it, or type no to lose it: "
                } else {
                    "That was refused, and what the command left is only here. Press Enter to be asked again, or type no to lose it: "
                };
                // A shared run's keeper seals after its own command's terminal has its prompt back (or is gone): it never reads
                // that terminal, it says so on the desktop and waits
                let again = if SHARED_KEEPER.load(std::sync::atomic::Ordering::Relaxed) {
                    ask_again_shared(args, code == CLOSED, &mut asked)
                } else {
                    ask_again(&args.say(question, default))
                };
                if !again {
                    return Err(code);
                }
            }
            Err(code) => return Err(code),
        }
    }
}

fn ask_again(question: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    eprint!("{question}");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).is_ok_and(|count| count > 0) && line.trim().is_empty()
}

// --- One protected file, several commands at once (plans/done/PLAN-agent-accounts.md, "A protected login, shared") -------------------
//
// `run --shared NAME -- COMMAND`, which amethystora-agent uses for an agent's login: the first command on a protected file makes
// its private place as `run` does, and its keeper stays for as long as any command uses it. A later command finds the lock held,
// is asked for as every use is (a join is a use, never quieter than a first run), enters the keeper's namespaces and starts
// there. What the commands left is read once, at the end, from the one place, and sealed once.
//
//   the shell's process   waits for the first command's end, which is its own, and gives the terminal back
//   the keeper            holds the lock, the place and the door; seals when the last command has ended
//   the first process     of the namespace: starts the first command, then stays until no session holds the sessions file
//   a later command       holds the sessions file shared, enters the namespaces through the door, runs, and lets go
//
// A session that dies lets go of the sessions file with its last process, so the kernel counts it out. Plain `run` is untouched.

/// Whether this process is the keeper of a shared run, which may outlive its terminal
static SHARED_KEEPER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Come back in a moment: the keeper is ending, or not yet at its door
const AGAIN: u8 = 250;

/// What the keeper holds beyond a plain run: where the first command's end is told, the sessions' file and the door
struct Shared {
    report: OwnedFd,
    sessions: OwnedFd,
    door: std::os::unix::net::UnixListener,
    door_path: PathBuf,
}

fn run_folder() -> Result<PathBuf, u8> {
    // SAFETY: getuid cannot fail
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() })));
    let folder = runtime.join("amethystora-vault-run");
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&folder).map_err(|_| 6u8)?;
    Ok(folder)
}

/// The file every session on an item holds shared while it runs, and the first process takes alone when none is left
fn sessions_file(id: &str) -> Result<OwnedFd, u8> {
    let file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(run_folder()?.join(format!("{id}.sessions"))).map_err(|_| 6u8)?;
    Ok(OwnedFd::from(file))
}

fn run_shared(args: &Args, item: &Value, command: &[OsString], started: &mut bool) -> Result<(), u8> {
    let id = id_of(item)?;
    // A keeper that is ending lets go within moments; one that is sealing with the vault closed does not, and that is said
    for _ in 0..40 {
        match lock_item(&id) {
            Ok(lock) => return keep(args, item, command, started, lock, &id),
            Err(14) => match join(args, &id, command, started) {
                Err(AGAIN) => std::thread::sleep(Duration::from_millis(250)),
                other => return other,
            },
            Err(code) => return Err(code),
        }
    }
    Err(why(Why::InUse))
}

/// The first command: this process waits for its end and answers the shell with it; the keeper, its child, does everything a plain run does
/// and stays for the sessions that join.
fn keep(args: &Args, item: &Value, command: &[OsString], started: &mut bool, lock: OwnedFd, id: &str) -> Result<(), u8> {
    let mut ends = [0 as libc::c_int; 2];
    // SAFETY: a live array of two; the descriptors are then owned
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(6);
    }
    // SAFETY: both are open and nobody else's
    let (read_end, write_end) = unsafe { (<OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(ends[0]), <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(ends[1])) };
    let door_path = run_folder()?.join(format!("{id}.door"));
    // The person says yes here, to the process they started: the keeper, its child, is given what the vault answered
    let answer = call(asking_for(id, command))?;
    // SAFETY: this process has one thread
    match unsafe { libc::fork() } {
        -1 => Err(6),
        0 => {
            drop(read_end);
            let _ = std::fs::remove_file(&door_path);
            let result = sessions_file(id).and_then(|sessions| {
                // Empty at the start: a later command that does not end well writes into it
                // SAFETY: a live descriptor
                unsafe { libc::ftruncate(sessions.as_raw_fd(), 0) };
                let door = std::os::unix::net::UnixListener::bind(&door_path).map_err(|_| 6u8)?;
                door.set_nonblocking(true).map_err(|_| 6u8)?;
                let shared = Shared { report: write_end, sessions, door, door_path: door_path.clone() };
                run_protected(args, item, command, started, Some((lock, answer)), Some(&shared))
            });
            let _ = std::fs::remove_file(&door_path);
            if let (Err(code), false) = (&result, *started) {
                say_why_not(args, *code);
            }
            std::process::exit(result.err().map_or(0, i32::from));
        }
        keeper => {
            // What the vault answered is nobody else's to read in this process either. Only here, after the fork: the keeper writes
            // its namespace's maps through /proc, which a process with this flag does not own (enter_namespace sets it after them)
            // SAFETY: a flag of this process
            unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
            drop(write_end);
            drop(lock);
            drop(answer);
            // The terminal's Ctrl+C is the command's to answer: this process only waits for it
            // SAFETY: plain dispositions
            unsafe {
                libc::signal(libc::SIGINT, libc::SIG_IGN);
                libc::signal(libc::SIGQUIT, libc::SIG_IGN);
            }
            let mut code = [0u8; 4];
            let mut from = std::fs::File::from(read_end);
            if from.read_exact(&mut code).is_ok() {
                // The command has ended; the keeper stays for the other sessions, and seals when the last has ended
                std::process::exit(i32::from_le_bytes(code));
            }
            // The keeper ended before any command did: its answer is this one's
            let mut status = 0;
            // SAFETY: a value the kernel fills in
            unsafe { libc::waitpid(keeper, &raw mut status, 0) };
            std::process::exit(exit_code(status));
        }
    }
}

/// The first process of a shared namespace: as `init_process`, but the command's end is told to the shell's process, and this one
/// stays, reaping, until no session holds the sessions file. Its exit is the first command's.
fn init_shared(command: &[OsString], set: &libc::sigset_t, shared: &Shared) -> ! {
    // SAFETY: as init_process
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        if libc::unshare(libc::CLONE_NEWNS) == 0 {
            libc::mount(std::ptr::null(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null());
            libc::mount(c"proc".as_ptr(), c"/proc".as_ptr(), c"proc".as_ptr(), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, std::ptr::null());
        }
    }
    let mut start = Command::new(&command[0]);
    start.args(&command[1..]);
    // SAFETY: sigprocmask only, between fork and exec
    unsafe {
        start.pre_exec(|| {
            let mut none = std::mem::zeroed::<libc::sigset_t>();
            libc::sigemptyset(&raw mut none);
            libc::sigprocmask(libc::SIG_SETMASK, &raw const none, std::ptr::null_mut());
            Ok(())
        });
    }
    let child = match start.spawn() {
        Ok(child) => child.id() as i32,
        Err(error) => {
            eprintln!("{}: {error}", command[0].to_string_lossy());
            // SAFETY: ends this process
            unsafe { libc::_exit(127) }
        }
    };
    let mut ended: Option<i32> = None;
    let wait = libc::timespec { tv_sec: 0, tv_nsec: 500_000_000 };
    loop {
        // SAFETY: a live set, a value the kernel fills in, and a time to wait
        let (signal, code) = unsafe {
            let mut info = std::mem::zeroed::<libc::siginfo_t>();
            (libc::sigtimedwait(set, &raw mut info, &raw const wait), info.si_code)
        };
        if signal == libc::SIGCHLD || signal < 0 {
            loop {
                let mut status = 0;
                // SAFETY: a value the kernel fills in
                let done = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
                if done <= 0 {
                    break;
                }
                if done == child && ended.is_none() {
                    let code = exit_code(status);
                    ended = Some(code);
                    // SAFETY: a live descriptor and four bytes of this function's
                    unsafe {
                        libc::write(shared.report.as_raw_fd(), code.to_le_bytes().as_ptr().cast(), 4);
                        libc::close(shared.report.as_raw_fd());
                    }
                }
            }
        } else if signal > 0 && code != libc::SI_KERNEL && ended.is_none() {
            // SAFETY: the command has not been waited for, so its number is still its own
            unsafe { libc::kill(child, signal) };
        }
        if let Some(code) = ended {
            // No session left: taken alone, so that one arriving now waits for the next keeper
            // SAFETY: a live descriptor
            if unsafe { libc::flock(shared.sessions.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                // SAFETY: ends this process, and with it the namespace
                unsafe { libc::_exit(code) };
            }
        }
    }
}

/// The keeper's wait in a shared run: as `supervise`, and between signals it answers its door, handing a session of this account the
/// namespaces to enter.
fn supervise_shared(command: &[OsString], shared: &Shared) -> Result<i32, u8> {
    let set = signals();
    // SAFETY: as supervise
    let init = unsafe {
        libc::sigprocmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
        libc::fork()
    };
    match init {
        -1 => Err(why(Why::NoNamespace)),
        0 => init_shared(command, &set, shared),
        init => {
            // Only now, with its first process made, is the process namespace one a session can enter without becoming that process
            let spaces: Vec<std::fs::File> = ["user", "mnt", "pid_for_children"].iter().filter_map(|name| std::fs::File::open(format!("/proc/self/ns/{name}")).ok()).collect();
            let wait = libc::timespec { tv_sec: 0, tv_nsec: 200_000_000 };
            loop {
                // SAFETY: a live set, a value the kernel fills in, and a time to wait
                let (signal, code) = unsafe {
                    let mut info = std::mem::zeroed::<libc::siginfo_t>();
                    (libc::sigtimedwait(&raw const set, &raw mut info, &raw const wait), info.si_code)
                };
                if signal == libc::SIGCHLD || signal < 0 {
                    let mut status = 0;
                    // SAFETY: a value the kernel fills in
                    if unsafe { libc::waitpid(init, &raw mut status, libc::WNOHANG) } == init {
                        return Ok(exit_code(status));
                    }
                } else if signal > 0 && code != libc::SI_KERNEL {
                    // SAFETY: the first process has not been waited for
                    unsafe { libc::kill(init, signal) };
                }
                for _ in 0..8 {
                    let Ok((stream, _)) = shared.door.accept() else { break };
                    if spaces.len() == 3 {
                        hand_over(&stream, &spaces);
                    }
                }
            }
        }
    }
}

/// Hands the three namespaces to whoever is at the door, when it is this account: the folder is this account's alone already, and the
/// kernel says who connected
fn hand_over(stream: &UnixStream, spaces: &[std::fs::File]) {
    // SAFETY: a live socket and a value the kernel fills in
    let same = unsafe {
        let mut peer = std::mem::zeroed::<libc::ucred>();
        let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut peer).cast(), &raw mut size) == 0 && peer.uid == libc::getuid()
    };
    if !same {
        return;
    }
    let fds: [libc::c_int; 3] = [spaces[0].as_raw_fd(), spaces[1].as_raw_fd(), spaces[2].as_raw_fd()];
    // SAFETY: a message of one byte with three descriptors beside it, every buffer this function's own
    unsafe {
        let mut byte = [1u8];
        let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
        let mut control = [0u64; 8];
        let mut message = std::mem::zeroed::<libc::msghdr>();
        message.msg_iov = &raw mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = libc::CMSG_SPACE(std::mem::size_of_val(&fds) as u32) as _;
        let header = libc::CMSG_FIRSTHDR(&raw const message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(&fds) as u32) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(header), std::mem::size_of_val(&fds));
        libc::sendmsg(stream.as_raw_fd(), &raw const message, libc::MSG_NOSIGNAL);
    }
}

/// The three namespaces the keeper hands over, in the order it sends them: user, mount, processes
fn take_spaces(stream: &UnixStream) -> Option<[OwnedFd; 3]> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    // SAFETY: a message of one byte with room for three descriptors; what arrives is then owned
    unsafe {
        let mut byte = [0u8];
        let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
        let mut control = [0u64; 8];
        let mut message = std::mem::zeroed::<libc::msghdr>();
        message.msg_iov = &raw mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = std::mem::size_of_val(&control) as _;
        if libc::recvmsg(stream.as_raw_fd(), &raw mut message, libc::MSG_CMSG_CLOEXEC) != 1 {
            return None;
        }
        let header = libc::CMSG_FIRSTHDR(&raw const message);
        if header.is_null() || (*header).cmsg_level != libc::SOL_SOCKET || (*header).cmsg_type != libc::SCM_RIGHTS
            || (*header).cmsg_len as usize != libc::CMSG_LEN(12) as usize
        {
            return None;
        }
        let mut fds = [0 as libc::c_int; 3];
        std::ptr::copy_nonoverlapping(libc::CMSG_DATA(header), fds.as_mut_ptr().cast::<u8>(), 12);
        use std::os::fd::FromRawFd;
        Some([OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]), OwnedFd::from_raw_fd(fds[2])])
    }
}

/// A later command on a file that is open already: counted in, asked for, let into the keeper's namespaces, run, and counted out
fn join(args: &Args, id: &str, command: &[OsString], started: &mut bool) -> Result<(), u8> {
    let sessions = sessions_file(id)?;
    // Held shared for as long as this command runs. A keeper whose sessions have all ended holds it alone: it is ending
    // SAFETY: a live descriptor
    if unsafe { libc::flock(sessions.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return Err(AGAIN);
    }
    let door = run_folder()?.join(format!("{id}.door"));
    // No door yet: the first command is still being asked for, or a plain `run` has the file, which serves one command (the wait
    // then ends as a file in use). The door is no wall of its own: it hands the namespaces to this account's programs, which can reach a
    // running command's already (the manual says so of every run). What asks the person is the vault, below.
    if !door.exists() {
        return Err(AGAIN);
    }
    // The person says yes to this command too, as to every use: a join is never quieter than a first run
    drop(call(asking_for(id, command))?);
    // Asked once: from here a keeper that does not answer is a file in use, never a reason to ask again
    let stream = UnixStream::connect(&door).map_err(|_| why(Why::InUse))?;
    let spaces = take_spaces(&stream).ok_or(why(Why::InUse))?;
    let here = std::env::current_dir().ok();
    // SAFETY: live descriptors of namespaces this account's keeper made; this process has one thread
    let entered = unsafe {
        libc::setns(spaces[0].as_raw_fd(), libc::CLONE_NEWUSER) == 0
            && libc::setns(spaces[1].as_raw_fd(), libc::CLONE_NEWNS) == 0
            && libc::setns(spaces[2].as_raw_fd(), libc::CLONE_NEWPID) == 0
    };
    if !entered {
        return Err(why(Why::NoNamespace));
    }
    // Entering a mount namespace puts a process at its root: back to where the command was started
    if let Some(here) = here {
        let _ = std::env::set_current_dir(here);
    }
    eprintln!("{}", args.say("say-joined", "This file is open for another command too, and this one shares it: other programs of this account can read it and the memory of each command while any of them runs, and it is sealed again when the last has ended."));
    *started = true;
    let code = supervise(command)?;
    if code != 0 {
        // Noted for the keeper, which seals by the worst end of any command: one that did not end well may have left half a file
        let mut note = std::fs::File::from(sessions.try_clone().map_err(|_| 6u8)?);
        let _ = note.write_all(b"x");
    }
    drop(sessions);
    if code == 0 { Ok(()) } else { Err(code.clamp(1, 255) as u8) }
}

/// What the keeper does where a plain run would ask at its terminal and the terminal is gone: says it on the desktop, and waits. With the
/// vault closed, for as long as it takes (what the commands left exists nowhere else); refused, it asks three times more.
fn ask_again_shared(args: &Args, closed: bool, asked: &mut u32) -> bool {
    *asked += 1;
    if *asked == 1 {
        let body = if closed {
            args.say("say-shared-closed", "A protected file is waiting to be sealed again, and the vault is closed. Open it with: ame vault open")
        } else {
            args.say("say-shared-refused", "Sealing a protected file again was refused, and what was left of it is only in memory. You will be asked again.")
        };
        let _ = Command::new("/usr/bin/notify-send").args(["--app-name=Amethystora Vault", "--urgency=critical", "--icon=amethystora-vault", "Amethystora Vault"]).arg(body)
            .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    }
    if !closed && *asked > 3 {
        return false;
    }
    std::thread::sleep(Duration::from_secs(if closed { 5 } else { 20 }));
    true
}

// --- Protected files --------------------------------------------------------------------------------------------------------------

pub fn protect(args: &Args) -> Result<(), u8> {
    let home_path = home()?;
    let path = protect::under_home(&home_path, Path::new(args.word(1).ok_or(USAGE)?)).map_err(why)?;
    // `run` takes a word with an equals sign for a variable's name and an item
    if path.contains('=') {
        return Err(why(Why::NotPlain));
    }
    let home_fd = protect::open_home(&home_path).map_err(why)?;
    let tree = protect::read(&home_fd, &path).map_err(why)?;
    if tree.files.is_empty() {
        return Err(why(Why::Missing));
    }
    // Nothing to protect, and an empty file is what a killed command leaves in a file's place
    if tree.what == protect::What::File && tree.size() == 0 {
        return Err(why(Why::NoSecret));
    }
    // By the path it came from, whatever it is called now: `find_protected` would read the path as typed from the folder this runs in
    let mut there = items_of(KIND)?.into_iter().filter(|item| item["meta"]["path"] == json!(path) && item["meta"]["killed"] != json!(true));
    let existing = there.next();
    if there.next().is_some() {
        return Err(REFUSED);
    }
    // Not while a command is running on it
    let _lock = match &existing {
        Some(item) => Some(lock_item(&id_of(item)?)?),
        None => None,
    };
    let mut request = json!({"op": "put", "kind": KIND, "name": path});
    // What the sealed copy is to hold: this, or for a folder already protected, what it held and this
    let sealed = match &existing {
        None => {
            request["approval"] = json!("ask");
            None
        }
        Some(item) => {
            let folder = tree.what == protect::What::Folder && item["meta"]["what"] == json!("folder");
            // A protect that did not finish (a no at the check, a kill, a folder above that could not change) left the plain copy
            // beside a sealed one that holds the same: only the removal is left to do
            let maybe_same = item["meta"]["what"] == json!(tree.what.name()) && item["meta"]["size"] == json!(tree.size());
            // A file or a folder that is there again is never put over what is sealed: that would lose it, and the person was not told
            if !folder && !maybe_same {
                return Err(why(Why::AlreadyProtected));
            }
            let answer = call(json!({"op": "get", "kind": KIND, "id": id_of(item)?}))?;
            let old = Tree::from_value(&answer["value"]).map_err(why)?;
            if old.same_as(&tree) {
                protect::remove_original(&home_fd, &path, &tree).map_err(why)?;
                println!("{}\t{path}", id_of(item)?);
                return Ok(());
            }
            if !folder {
                return Err(why(Why::AlreadyProtected));
            }
            request["id"] = item["id"].clone();
            request["vault"] = item["vault"].clone();
            Some(old.merged_with(&tree).map_err(why)?)
        }
    };
    let whole = sealed.as_ref().unwrap_or(&tree);
    request["meta"] = json!({"path": path, "what": whole.what.name(), "size": whole.size(), "files": whole.files.len()});
    request["value"] = whole.to_value().map_err(why)?;
    let id = id_of(&call(request)?)?;
    // The sealed copy has to open and hold the same, or the original goes nowhere
    let answer = call(json!({"op": "get", "kind": KIND, "id": id}))?;
    let copy = Tree::from_value(&answer["value"]).map_err(why)?;
    if !copy.same_as(whole) {
        return Err(why(Why::Changed));
    }
    protect::remove_original(&home_fd, &path, &tree).map_err(why)?;
    println!("{id}\t{path}");
    Ok(())
}

pub fn protected(args: &Args) -> Result<(), u8> {
    let as_json = args.option("json").is_some();
    if args.word(1) == Some("usual") {
        let found = protect::usual_places(&home()?);
        if as_json {
            let list: Vec<Value> = found.iter().map(|(path, size)| json!({"path": path, "size": size})).collect();
            println!("{}", json!({"ok": true, "usual": list}));
        } else {
            for (path, size) in found {
                println!("{path}\t{size}");
            }
        }
        return Ok(());
    }
    let items = items_of(KIND)?;
    if as_json {
        println!("{}", json!({"ok": true, "items": items}));
    } else {
        for item in items {
            println!("{}\t{}\t{}\t{}", item["name"].as_str().unwrap_or(""), item["meta"]["path"].as_str().unwrap_or(""), item["meta"]["what"].as_str().unwrap_or(""), item["meta"]["size"]);
        }
    }
    Ok(())
}

pub fn unprotect(args: &Args) -> Result<(), u8> {
    let item = find_protected(args.word(1).ok_or(USAGE)?)?.ok_or(REFUSED)?;
    let id = id_of(&item)?;
    let path = item["meta"]["path"].as_str().ok_or(6u8)?;
    // Not while a command has it: it would be taken from under it
    let _lock = lock_item(&id)?;
    let home_path = home()?;
    let home_fd = protect::open_home(&home_path).map_err(why)?;
    let answer = call(json!({"op": "get", "kind": KIND, "id": id}))?;
    let tree = Tree::from_value(&answer["value"]).map_err(why)?;
    protect::restore(&home_fd, path, &tree).map_err(why)?;
    // Only now, and removing always asks. A no leaves it in both places, which loses nothing.
    call(json!({"op": "remove", "kind": KIND, "id": id})).map(|_| ())
}

// --- The tools' own settings ------------------------------------------------------------------------------------------------------

fn on_path(tool: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| std::env::split_paths(&path).any(|folder| folder.join(tool).is_file()))
}

/// A name that goes into a setting another program reads, some of them through a shell: nothing that needs quoting
fn plain_word(text: &str) -> bool {
    !text.is_empty() && !text.starts_with('-') && text.len() <= 100 && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'@' | b':' | b'+'))
}

fn read_json(path: &Path) -> Result<Value, u8> {
    match read_plain(path, 4 * 1024 * 1024)? {
        Some(bytes) => serde_json::from_slice::<Value>(&bytes).ok().filter(Value::is_object).ok_or(OURS),
        None => Ok(json!({})),
    }
}

/// A text file of the tools', which is left alone if it cannot be read as text
fn read_text(path: &Path) -> Result<String, u8> {
    match read_plain(path, 4 * 1024 * 1024)? {
        Some(bytes) => String::from_utf8(bytes).map_err(|_| OURS),
        None => Ok(String::new()),
    }
}

fn write_json(path: &Path, value: &Value) -> Result<(), u8> {
    let mut text = serde_json::to_string_pretty(value).map_err(|_| 6u8)?;
    text.push('\n');
    write_private(path, &text)
}

/// git, from the home: the folder this was started in may be a repository git will not read
fn git() -> Command {
    let mut command = Command::new("git");
    if let Ok(home) = home() {
        command.current_dir(home);
    }
    command
}

fn git_helpers() -> Vec<String> {
    let output = git().args(["config", "--global", "--get-all", "credential.helper"]).output();
    output.map(|done| String::from_utf8_lossy(&done.stdout).lines().map(str::to_string).collect()).unwrap_or_default()
}

/// Every other credential helper git would call, from every file it reads and in every spelling of the setting. If git cannot say: one.
fn git_helpers_everywhere() -> Vec<String> {
    amethystora_vault_service::credentials::other_helpers(home().ok().as_deref()).unwrap_or_else(|| vec!["(git could not say)".to_string()])
}

const AWS_MARK: &str = "# amethystora-vault";

fn aws_config() -> Result<PathBuf, u8> {
    Ok(std::env::var_os("AWS_CONFIG_FILE").map(PathBuf::from).unwrap_or(home()?.join(".aws/config")))
}

/// A block of `~/.aws/config` between marks of its own, so that taking it away leaves every other line as it was. Ini has no way to say this
/// with the file's own tools, and the `aws` command need not be there.
fn aws_on(item: &str, profile: &str) -> Result<(), u8> {
    if !plain_word(item) || !plain_word(profile) {
        return Err(USAGE);
    }
    let path = aws_config()?;
    // What cannot be read is not replaced
    let text = read_text(&path)?;
    let section = if profile == "default" { "[default]".to_string() } else { format!("[profile {profile}]") };
    if text.lines().any(|line| line.trim() == section) {
        return Err(OURS);
    }
    let mut new = text.clone();
    if !new.is_empty() && !new.ends_with('\n') {
        new.push('\n');
    }
    new.push_str(&format!("{AWS_MARK} {profile} begin\n{section}\ncredential_process = /usr/bin/ame vault get {item} aws\n{AWS_MARK} {profile} end\n"));
    write_private(&path, &new)
}

/// A mark `aws_on` writes, exactly as it writes it: the profile, and whether the block begins there. A comment of the person's that only
/// starts the same way is not one.
fn aws_mark(line: &str) -> Option<(&str, bool)> {
    let (profile, end) = line.trim_end_matches(['\n', '\r']).strip_prefix(AWS_MARK)?.strip_prefix(' ')?.split_once(' ')?;
    match end {
        _ if !plain_word(profile) => None,
        "begin" => Some((profile, true)),
        "end" => Some((profile, false)),
        _ => None,
    }
}

fn aws_off() -> Result<(), u8> {
    let path = aws_config()?;
    let text = read_text(&path)?;
    let mut inside = None;
    let mut found = false;
    let mut kept = String::new();
    // Each line keeps its own ending
    for line in text.split_inclusive('\n') {
        match (inside, aws_mark(line)) {
            (None, Some((profile, true))) => (inside, found) = (Some(profile), true),
            (Some(open), Some((profile, false))) if open == profile => inside = None,
            (Some(_), _) => {}
            (None, _) => kept.push_str(line),
        }
    }
    // A block whose end is gone is not a block this made: everything after it would go with it
    if inside.is_some() {
        return Err(OURS);
    }
    // Nothing of this one's there: nothing is written, and no file is made
    if !found {
        return Ok(());
    }
    write_private(&path, &kept)
}

fn kube_config() -> Result<PathBuf, u8> {
    Ok(home()?.join(".kube/config"))
}

/// Which users of the kube config ask this vault, by the lines kubectl writes for them
fn kube_is_on() -> bool {
    let text = kube_config().and_then(|path| read_text(&path)).unwrap_or_default();
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    lines.windows(2).any(|pair| pair[0] == "- vault" && pair[1] == "- get")
}

const CLAUDE_START: &str = "/usr/bin/ame vault get ";

fn claude_settings() -> Result<PathBuf, u8> {
    Ok(home()?.join(".claude/settings.json"))
}

fn helper_on(tool: &str) -> bool {
    match tool {
        "git" => git_helpers().iter().any(|helper| helper == "amethystora"),
        "docker" => home().ok().and_then(|home| read_json(&home.join(".docker/config.json")).ok()).is_some_and(|config| config["credsStore"] == json!("amethystora")),
        "aws" => aws_config().and_then(|path| read_text(&path)).is_ok_and(|text| text.lines().any(|line| aws_mark(line).is_some_and(|(_, begins)| begins))),
        "kube" => kube_is_on(),
        "claude" => claude_settings().ok().and_then(|path| read_json(&path).ok()).is_some_and(|settings| settings["apiKeyHelper"].as_str().is_some_and(|helper| helper.starts_with(CLAUDE_START))),
        _ => false,
    }
}

const TOOLS: [(&str, &str); 5] = [("git", "git"), ("docker", "docker"), ("aws", "aws"), ("kube", "kubectl"), ("claude", "claude")];

fn status_of_helpers(args: &Args) {
    let rows: Vec<(&str, bool, bool)> = TOOLS.iter().map(|(name, program)| (*name, on_path(program), helper_on(name))).collect();
    if args.option("json").is_some() {
        let list: Vec<Value> = rows.iter().map(|(name, installed, on)| json!({"tool": name, "installed": installed, "on": on})).collect();
        println!("{}", json!({"ok": true, "helpers": list}));
    } else {
        for (name, installed, on) in rows {
            println!("{name}\t{}\t{}", if installed { "installed" } else { "not-installed" }, if on { "on" } else { "off" });
        }
    }
}

/// Says which are set up, and writes a tool's settings only when asked. Each option here was checked with the tool's own help where the
/// build's container has it: see plans/vault/work/secret.md for which.
pub fn helpers(args: &Args) -> Result<(), u8> {
    let Some(tool) = args.word(1) else {
        status_of_helpers(args);
        return Ok(());
    };
    let switch = args.word(2).ok_or(USAGE)?;
    let (item, more) = (args.word(3), args.word(4));
    let succeeded = |command: &mut Command| command.status().map_err(|_| NOT_INSTALLED).and_then(|status| if status.success() { Ok(()) } else { Err(6) });
    match (tool, switch) {
        ("git", "on") => {
            if git_helpers().iter().any(|helper| helper == "amethystora") {
                return Ok(());
            }
            // git hands what worked to every helper it has, and this one answers with a password from the vault: another that stores would keep it
            if let Some(other) = git_helpers_everywhere().into_iter().next() {
                eprintln!("{}", args.say("say-other-helper", "git already asks another credential helper, {helper}, and would hand it what the vault answers. Remove that one from git's settings first, or keep the vault's logins out of git.").replace("{helper}", &other));
                return Err(OURS);
            }
            succeeded(git().args(["config", "--global", "--add", "credential.helper", "amethystora"]))
        }
        ("git", "off") => {
            if !git_helpers().iter().any(|helper| helper == "amethystora") {
                return Ok(());
            }
            succeeded(git().args(["config", "--global", "--unset-all", "credential.helper", "^amethystora$"]))
        }
        ("docker", "on") => {
            let path = home()?.join(".docker/config.json");
            let mut config = read_json(&path)?;
            if config["credsStore"].as_str().is_some_and(|store| store != "amethystora") {
                return Err(OURS);
            }
            config["credsStore"] = json!("amethystora");
            write_json(&path, &config)
        }
        ("docker", "off") => {
            let path = home()?.join(".docker/config.json");
            let mut config = read_json(&path)?;
            if config["credsStore"] == json!("amethystora") {
                config.as_object_mut().ok_or(6u8)?.remove("credsStore");
                write_json(&path, &config)?;
            }
            Ok(())
        }
        ("aws", "on") => aws_on(item.ok_or(USAGE)?, more.unwrap_or("default")),
        ("aws", "off") => aws_off(),
        ("kube", "on") => {
            let item = item.ok_or(USAGE)?;
            let user = more.unwrap_or(item);
            if !plain_word(item) || !plain_word(user) {
                return Err(USAGE);
            }
            if !on_path("kubectl") {
                return Err(NOT_INSTALLED);
            }
            let (user_arg, item_arg) = (user.to_string(), format!("--exec-arg={item}"));
            succeeded(Command::new("kubectl").args(["config", "set-credentials", &user_arg, "--exec-api-version=client.authentication.k8s.io/v1", "--exec-command=/usr/bin/ame", "--exec-arg=vault", "--exec-arg=get", &item_arg, "--exec-arg=kube", "--exec-interactive-mode=Never"]))
        }
        ("kube", "off") => {
            let user = item.ok_or(USAGE)?;
            if !plain_word(user) {
                return Err(USAGE);
            }
            if !on_path("kubectl") {
                return Err(NOT_INSTALLED);
            }
            succeeded(Command::new("kubectl").args(["config", "unset", &format!("users.{user}.exec")]))
        }
        ("claude", "on") => {
            let item = item.ok_or(USAGE)?;
            if !plain_word(item) {
                return Err(USAGE);
            }
            let path = claude_settings()?;
            let mut settings = read_json(&path)?;
            if settings["apiKeyHelper"].as_str().is_some_and(|helper| !helper.starts_with(CLAUDE_START)) {
                return Err(OURS);
            }
            settings["apiKeyHelper"] = json!(format!("{CLAUDE_START}{item}"));
            write_json(&path, &settings)
        }
        ("claude", "off") => {
            let path = claude_settings()?;
            let mut settings = read_json(&path)?;
            if settings["apiKeyHelper"].as_str().is_some_and(|helper| helper.starts_with(CLAUDE_START)) {
                settings.as_object_mut().ok_or(6u8)?.remove("apiKeyHelper");
                write_json(&path, &settings)?;
            }
            Ok(())
        }
        _ => Err(USAGE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_protected_items_that_match_are_refused() {
        let item = |id: &str, name: &str, path: &str| json!({"id": id, "name": name, "meta": {"path": path}});
        let real = item("b", ".aws/credentials", ".aws/credentials");
        let find = |others: &[Value], word: &str| {
            let items = others.iter().cloned().chain([real.clone()]).collect();
            the_one(items, word, Some(".aws/credentials")).map(|found| found.map(|item| item["id"].as_str().unwrap().to_string()))
        };
        // Named as it is, by its path, and by both at once
        assert_eq!(find(&[], ".aws/credentials"), Ok(Some("b".into())));
        assert_eq!(find(&[], "~/.aws/credentials"), Ok(Some("b".into())));
        // Planted: the same name, the same path under another name, and a name that is the path as the person types it
        assert_eq!(find(&[item("a", ".aws/credentials", "elsewhere")], ".aws/credentials"), Err(REFUSED));
        assert_eq!(find(&[item("a", "other", ".aws/credentials")], "~/.aws/credentials"), Err(REFUSED));
        assert_eq!(find(&[item("a", "~/.aws/credentials", "elsewhere")], "~/.aws/credentials"), Err(REFUSED));
        // A copy a command left is only ever named
        let mut left = item("a", ".aws/credentials (from a command that did not end well)", ".aws/credentials");
        left["meta"]["killed"] = json!(true);
        assert_eq!(find(std::slice::from_ref(&left), ".aws/credentials"), Ok(Some("b".into())));
        assert_eq!(the_one(vec![left], "nothing", None), Ok(None));
    }

    #[test]
    fn a_variable_that_steers_programs_is_refused_whatever_its_name_came_from() {
        for name in [
            "PATH", "IFS", "ENV", "BASH_ENV", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "GCONV_PATH", "LOCPATH", "NLSPATH", "NODE_OPTIONS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "RES_OPTIONS",
            "PYTHONPATH", "PYTHONSTARTUP", "PERL5OPT", "PERL5LIB", "RUBYOPT", "RUBYLIB", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_CONFIG_GLOBAL", "SSH_ASKPASS", "PROMPT_COMMAND", "PS4", "HOME", "TMPDIR", "XDG_CONFIG_HOME", "MALLOC_CHECK_",
            "BASH_FUNC_x%%", "SHELL", "EDITOR", "CLASSPATH", "SSL_CERT_FILE", "SSH_AUTH_SOCK", "GIT_EDITOR", "GIT_PAGER", "GIT_SEQUENCE_EDITOR", "SYSTEMD_PAGER", "HTTP_PROXY",
            "HTTPS_PROXY", "ALL_PROXY", "CC", "CXX", "CPP", "LD", "MAKEFLAGS", "LUA_INIT", "LUA_INIT_5_4", "ZDOTDIR", "OPENSSL_CONF", "OPENSSL_MODULES", "DOTNET_STARTUP_HOOKS", "CORECLR_PROFILER_PATH_64", "VIMINIT", "EXINIT",
            "PHPRC", "NPM_CONFIG_SCRIPT_SHELL", "SYSTEMD_EDITOR", "TCLLIBPATH", "SOME_STARTUP_HOOKS", "MY_INIT", "GIT_TEMPLATE_DIR", "AWS_CONFIG_FILE", "KUBECONFIG", "RUSTC", "RUSTC_WRAPPER", "NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG", "GNUPGHOME", "SOME_CONFIG_FILE", "X_USERCONFIG", "X_GLOBALCONFIG", "X_WRAPPER", "X_TEMPLATE_DIR",
        ] {
            assert!(steers(name), "{name} is not refused");
        }
        for name in ["GITHUB_TOKEN", "NPM_TOKEN", "AWS_SECRET_ACCESS_KEY", "MY_VAR", "API_KEY", "ANTHROPIC_API_KEY", "VAULT_TOKEN", "_"] {
            assert!(!steers(name), "{name} is refused");
        }
        // The name an item gives
        assert!(steers(&variable_for("path")) && steers(&variable_for("ld preload")) && steers(&variable_for("Node Options")));
        assert!(!steers(&variable_for("github token")));
    }
}
