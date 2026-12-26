//! What holds an agent's network closer than a list of names does, while its folder holds it to a list (sandbox.rs, start_proxy):
//!
//! - **A site only read, or only for some programs**: `network=HOST[,read][,by=PROGRAM]`. A folder's own rule for a host takes the
//!   shipped list's place for it, so GitHub, which every agent may reach, can be made one that is only read here
//! - **A token the agent never has**: `token=[VARIABLE=]NAME@HOST[,HOST]`. The agent finds a placeholder in the variable. The real
//!   one is taken from the Vault at the start, stays in this process, and is put into the requests to those hosts alone (opened.rs)
//! - **A refusal the person hears of**: a notification with a button that allows the site, a list (`ame agent sandbox blocked`)
//!   and a line when the agent ends. What the person allows holds at once, in the launch that is running
//!
//! The first two need a container held to a list. Its forwarder runs outside it and says which program asks (caller.rs), and
//! what the container trusts is the launch's to choose. The other sandboxes have the forwarder inside, where the agent could
//! speak for it: a launch that cannot keep such a rule does not start (needs).

use std::collections::BTreeMap;
use std::io::Read;
use std::net::TcpStream;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use amethystora_net_proxy::proxy::Way;
use amethystora_net_proxy::{host_matches, valid_host};
use serde_json::{Value, json};

use crate::agents::{self, Map};
use crate::caller::Caller;
use crate::opened::{Authority, Event, Opened, Stand};
use crate::sandbox::Permission;

// --- A site, and what a folder's rule says of it ------------------------------------------------------------------------------

/// `network=HOST[,read][,by=PROGRAM]`: a host, whether it may only be read, and the one program that may reach it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub host: String,
    pub read: bool,
    pub by: Option<String>,
}

impl Site {
    pub fn plain(host: &str) -> Site {
        Site { host: host.to_string(), read: false, by: None }
    }

    pub fn parse(text: &str) -> Result<Site, String> {
        let mut parts = text.split(',');
        let host = parts.next().unwrap_or("");
        // A name, or the subdomains of one: never an address, a port or a path
        if !valid_host(host) {
            return Err(format!("{host} is not a host's name: example.org, or *.example.org for its subdomains"));
        }
        let mut site = Site::plain(host);
        for part in parts {
            match part.split_once('=') {
                None if part == "read" && !site.read => site.read = true,
                Some(("by", name)) if site.by.is_none() => {
                    if !(1..=64).contains(&name.len()) || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte)) {
                        return Err(format!("{name} is not a program's name: git, gh, curl, node"));
                    }
                    site.by = Some(name.to_string());
                }
                _ => return Err(format!("{part} is not something a site's rule says: network=HOST, network=HOST,read or network=HOST,by=PROGRAM")),
            }
        }
        Ok(site)
    }

    pub fn word(&self) -> String {
        format!("{}{}{}", self.host, if self.read { ",read" } else { "" }, self.by.as_ref().map(|by| format!(",by={by}")).unwrap_or_default())
    }

    /// Whether it says more than that the host may be reached
    pub fn closer(&self) -> bool {
        self.read || self.by.is_some()
    }

    pub fn cost(&self) -> String {
        let who = self.by.as_ref().map(|by| format!("the program {by}")).unwrap_or_else(|| "the agent".into());
        let mut said = if self.read {
            format!(
                "While this folder's network is held to a list, {who} can read {} over HTTPS and not change anything there: no git push, no pull request, no comment. It can still send what it reads, inside the address of what it asks for. \
                 The sandbox opens the traffic to that site to look at each request, and seals it again on the way out.",
                self.host
            )
        } else {
            format!("While this folder's network is held to a list, {who} can also reach {} over HTTPS, and send it whatever it can read.", self.host)
        };
        if let Some(by) = &self.by {
            said.push_str(&format!(" No other program can, unless a rule of its own says so. It holds programs, not the agent's intent: the agent can start {by} itself."));
        }
        if self.closer() {
            said.push_str(" Only a container keeps this rule.");
        }
        said
    }
}

/// Where the tokens people make for these names go, for a token given with no site
const KNOWN: &[(&str, &[&str])] = &[
    ("GITHUB_TOKEN", &["api.github.com", "github.com", "uploads.github.com"]),
    ("GH_TOKEN", &["api.github.com", "github.com", "uploads.github.com"]),
    ("GITLAB_TOKEN", &["gitlab.com"]),
    ("NPM_TOKEN", &["registry.npmjs.org"]),
    ("CARGO_REGISTRY_TOKEN", &["crates.io"]),
];

/// `[VARIABLE=]NAME[@HOST[,HOST]]`: the variable, the item's name in the Vault, and the hosts it goes to. What follows the last
/// @ is the hosts where it can be, since a name in the Vault may have one in it
pub fn parse_token(text: &str) -> Result<(String, String, Vec<String>), String> {
    let hosts_of = |text: &str| -> Option<Vec<String>> {
        let hosts: Vec<String> = text.split(',').map(String::from).collect();
        // A name alone, never the subdomains of one: anybody can have a page on some of those
        hosts.iter().all(|host| valid_host(host) && !host.starts_with('*')).then_some(hosts)
    };
    let (secret, hosts) = match text.rsplit_once('@').and_then(|(secret, hosts)| Some((secret, hosts_of(hosts)?))) {
        Some((secret, hosts)) => (secret, Some(hosts)),
        None => (text, None),
    };
    let (variable, item) = crate::secrets::parse(secret)?;
    let hosts = match hosts {
        Some(mut hosts) => {
            hosts.sort();
            hosts.dedup();
            hosts
        }
        None => KNOWN.iter().find(|(name, _)| *name == variable).map(|(_, hosts)| hosts.iter().map(|host| host.to_string()).collect())
            .ok_or_else(|| format!("say which sites {variable} is for, by their whole names: token={text}@api.example.org"))?,
    };
    Ok((variable, item, hosts))
}

pub fn token_word(variable: &str, item: &str, hosts: &[String]) -> String {
    format!("token={variable}={item}@{}", hosts.join(","))
}

pub fn token_cost(variable: &str, item: &str, hosts: &[String]) -> String {
    format!(
        "Each time an agent starts there, the Vault asks you for {item}. The agent finds a placeholder in the variable {variable}, never the token itself: the sandbox puts the real one into its requests to {} and nowhere else. \
         So it cannot leak the token, but it can use it there for all that the token allows: give one with as few rights as it needs. The sandbox opens the traffic to those sites to do it, and seals it again on the way out. \
         Only a container held to a list keeps this rule.",
        hosts.join(", ")
    )
}

/// The first permission that only a container held to a list keeps
pub fn needs(allow: &[Permission]) -> Option<&Permission> {
    allow.iter().find(|permission| match permission {
        Permission::Network(site) => site.closer(),
        Permission::Token { .. } => true,
        _ => false,
    })
}

/// The beginning that says what kind of token one is, which some programs look for. It is no part of the secret
const KINDS: &[&str] = &["github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "glpat-", "npm_", "pypi-", "sk-ant-api03-", "sk-proj-", "sk_test_", "sk_live_", "rk_test_", "rk_live_", "hf_", "xoxb-", "xoxp-"];

/// What stands for a token in the container: worth nothing anywhere, and another one at each start
fn placeholder(real: &str) -> Result<String, String> {
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes)).map_err(|error| format!("no placeholder could be made ({error}), so nothing starts"))?;
    let kind = KINDS.iter().find(|kind| real.starts_with(**kind)).unwrap_or(&"");
    Ok(format!("{kind}amethystora{}", bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>()))
}

/// A token of a launch: its variable, where it goes, and the pair
pub struct Given {
    pub variable: String,
    pub hosts: Vec<String>,
    pub stand: Stand,
}

/// The tokens a launch was allowed, each asked of the Vault now. The Vault's answer stays in this process, which leaves no core
/// file from here on
pub fn fetch_tokens(allow: &[Permission]) -> Result<Vec<Given>, String> {
    let mut found = Vec::new();
    for permission in allow {
        let Permission::Token { variable, item, hosts } = permission else { continue };
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &libc::rlimit { rlim_cur: 0, rlim_max: 0 }) };
        let real = crate::secrets::fetch_one(variable, item, &permission.word())?;
        // It goes into a request's head, where a line break would begin another field
        if real.len() < 8 || real.bytes().any(|byte| !(0x21..0x7f).contains(&byte)) {
            return Err(format!("{variable} does not look like a token (one word of 8 characters or more), so it cannot be sent in a request and nothing starts"));
        }
        found.push(Given { variable: variable.clone(), hosts: hosts.clone(), stand: Stand { placeholder: placeholder(&real)?, real } });
    }
    Ok(found)
}

// --- The rules of a launch --------------------------------------------------------------------------------------------------------

/// What a program may do at a host
#[derive(Debug, Clone, PartialEq, Eq)]
enum Say {
    Full,
    Read,
    /// These programs alone
    Only(Vec<String>),
    Unlisted,
}

/// What the folder's own sites say of a host, else the shipped list. The closest name wins, and for it a rule for the program
/// before the one for every program
fn say(sites: &[Site], shipped: &[String], host: &str, caller: &Caller) -> Say {
    let closest = sites.iter().filter(|site| host_matches(&site.host, host)).max_by_key(|site| (!site.host.starts_with('*'), site.host.len())).map(|site| &site.host);
    let Some(closest) = closest else {
        return if shipped.iter().any(|entry| host_matches(entry, host)) { Say::Full } else { Say::Unlisted };
    };
    let own: Vec<&Site> = sites.iter().filter(|site| site.host == *closest).collect();
    let mine = own.iter().find(|site| site.by.as_ref().is_some_and(|by| caller.is(by))).or_else(|| own.iter().find(|site| site.by.is_none()));
    match mine {
        Some(site) if site.read => Say::Read,
        Some(_) => Say::Full,
        None => Say::Only(own.iter().filter_map(|site| site.by.clone()).collect()),
    }
}

/// Why something was refused
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    List,
    Program,
    Change,
    Distrust,
    Shown,
}

impl Why {
    fn word(self) -> &'static str {
        match self {
            Why::List => "not on the list",
            Why::Program => "not for this program",
            Why::Change => "only read here",
            Why::Distrust => "the program does not take the sandbox's certificate",
            Why::Shown => "its answer had the token in it",
        }
    }
}

struct Times {
    program: String,
    port: u16,
    times: u64,
    last: u64,
}

/// A launch's questions on the screen at once, and in all: past them a refusal is in the list alone
const ASKED_AT_ONCE: usize = 3;
const ASKED_IN_ALL: usize = 12;
/// In the count's place once the launch has ended: nothing is asked any more
const ENDED: usize = usize::MAX;
const MAX_BLOCKED: usize = 200;
/// How long the folder's rule is believed before it is read again
const KEPT: Duration = Duration::from_millis(800);

/// What a launch is held to, and what it was refused
pub struct Keeper {
    /// The forwarder says who asks
    named: bool,
    agent: String,
    project: PathBuf,
    /// The folder where the launch was made, whose rule is read again while it runs
    dir: PathBuf,
    home: PathBuf,
    shipped: Vec<String>,
    sites: Mutex<(Instant, Vec<Site>, Vec<String>)>,
    /// What the person allowed until the launch ends, for the very program that asked (its path, and whether the agent could write
    /// it: a name alone is one that a file of the agent's can have) or for all
    once: Mutex<Vec<(String, Option<Caller>)>>,
    given: Vec<Given>,
    authority: Option<Authority>,
    blocked: Mutex<BTreeMap<(String, Why), Times>>,
    /// Where the list is kept until the person logs out
    record: PathBuf,
    /// The questions: how many there were, and the programs that show the open ones
    asked: Mutex<(usize, Vec<u32>)>,
}

/// What a launch says of itself
pub struct Launch<'a> {
    pub agent: &'a str,
    pub project: &'a Path,
    pub dir: &'a Path,
    pub home: &'a Path,
    pub name: &'a str,
    pub named: bool,
}

fn blocked_dir() -> PathBuf {
    crate::history::sessions_dir().with_file_name("agent-blocked")
}

/// The folder's rule as it is now: its own sites, and the hosts the person does not want to be asked about. None where it cannot
/// be read, or is gone
fn rule_now(dir: &Path, home: &Path) -> Option<(Vec<Site>, Vec<String>)> {
    let map = Map::read(&agents::sandbox_map_path()).ok()?;
    let (folder, rule) = map.find(dir)?;
    let words = |key: &str| rule.get(key).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>();
    let mut sites = Vec::new();
    for word in words("allow").iter().filter(|word| word.starts_with("network=")) {
        match Permission::stored(word, home, folder).ok()? {
            Permission::Network(site) => sites.push(site),
            _ => return None,
        }
    }
    Some((sites, words("quiet")))
}

impl Keeper {
    pub fn new(launch: &Launch, allow: &[Permission], given: Vec<Given>, authority: Option<Authority>) -> Arc<Keeper> {
        let sites = allow.iter().filter_map(|permission| if let Permission::Network(site) = permission { Some(site.clone()) } else { None }).collect();
        let quiet = rule_now(launch.dir, launch.home).map(|(_, quiet)| quiet).unwrap_or_default();
        Arc::new(Keeper {
            named: launch.named,
            agent: launch.agent.to_string(),
            project: launch.project.to_path_buf(),
            dir: launch.dir.to_path_buf(),
            home: launch.home.to_path_buf(),
            shipped: agents::network_hosts(launch.agent),
            sites: Mutex::new((Instant::now(), sites, quiet)),
            once: Mutex::new(Vec::new()),
            given,
            authority,
            blocked: Mutex::new(BTreeMap::new()),
            record: blocked_dir().join(format!("{}.json", launch.name)),
            asked: Mutex::new((0, Vec::new())),
        })
    }

    /// The folder's own sites as the person has them now: what they allow or take away holds in the launch that runs
    fn sites(&self) -> Vec<Site> {
        let mut kept = self.sites.lock().unwrap();
        if kept.0.elapsed() >= KEPT {
            // A rule that cannot be read, or is gone, changes nothing for a launch that has started
            if let Some((sites, quiet)) = rule_now(&self.dir, &self.home) {
                (kept.1, kept.2) = (sites, quiet);
            }
            kept.0 = Instant::now();
        }
        kept.1.clone()
    }

    fn said(&self, host: &str, caller: &Caller) -> Say {
        if self.once.lock().unwrap().iter().any(|(own, by)| own == host && by.as_ref().is_none_or(|by| caller == by)) {
            return Say::Full;
        }
        match say(&self.sites(), &self.shipped, host, caller) {
            // A site a token is for can be reached: the person named it
            Say::Unlisted if self.takes_token(host) => Say::Full,
            said => said,
        }
    }

    fn takes_token(&self, host: &str) -> bool {
        self.given.iter().any(|given| given.hosts.iter().any(|own| own == host))
    }

    /// Every host that may be reached by some program: the proxy's list
    pub fn hosts(&self) -> Vec<String> {
        let mut hosts = self.shipped.clone();
        hosts.extend(self.sites().into_iter().map(|site| site.host));
        hosts.extend(self.given.iter().flat_map(|given| given.hosts.iter().cloned()));
        hosts.extend(self.once.lock().unwrap().iter().map(|(host, _)| host.clone()));
        hosts
    }

    /// Notes a refusal, and asks the person where they can do something about it
    fn note(self: &Arc<Self>, host: &str, port: u16, caller: &Caller, why: Why) {
        // Both are the agent's to choose, and are printed in the person's terminal
        let plain = |text: &str, most: usize| text.chars().filter(char::is_ascii_graphic).take(most).collect::<String>();
        let (host, program) = (&plain(host, 253), plain(caller.name(), 60));
        let new = {
            let mut blocked = self.blocked.lock().unwrap();
            let there = blocked.contains_key(&(host.to_string(), why));
            if !there && blocked.len() >= MAX_BLOCKED {
                return;
            }
            let times = blocked.entry((host.to_string(), why)).or_insert(Times { program: String::new(), port, times: 0, last: 0 });
            times.program = program.clone();
            times.times += 1;
            times.last = crate::history::now();
            // The first few, then now and then: a program that tries for ever writes nothing for ever
            if times.times < 4 || times.times.is_power_of_two() {
                self.write(&blocked);
            }
            !there
        };
        if new && (why == Why::Program || why == Why::Change || (why == Why::List && port == 443 && valid_host(host))) {
            self.ask(host, &program, caller, why);
        }
    }

    fn write(&self, blocked: &BTreeMap<(String, Why), Times>) {
        let rows: Vec<Value> = blocked
            .iter()
            .map(|((host, why), times)| json!({"site": host, "port": times.port, "why": why.word(), "program": times.program, "times": times.times, "last": times.last}))
            .collect();
        let whole = json!({"project": self.project.to_string_lossy(), "agent": self.agent, "blocked": rows});
        let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(blocked_dir());
        let next = self.record.with_extension("new");
        let file = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&next);
        if file.and_then(|mut file| std::io::Write::write_all(&mut file, whole.to_string().as_bytes())).is_ok() {
            let _ = std::fs::rename(&next, &self.record);
        }
    }

    /// The question, and what its buttons do. The agent's names are in it, so it says what they are and nothing they could say
    fn ask(self: &Arc<Self>, host: &str, asker: &str, caller: &Caller, why: Why) {
        if self.sites.lock().unwrap().2.iter().any(|quiet| quiet == host) {
            return;
        }
        {
            let mut asked = self.asked.lock().unwrap();
            if asked.1.len() >= ASKED_AT_ONCE || asked.0 >= ASKED_IN_ALL {
                return;
            }
            asked.0 += 1;
        }
        // A name the agent could have given to a file of its own is said to be that
        let program = &match (asker, caller.fixed) {
            ("", _) => "A program".to_string(),
            (_, true) => asker.to_string(),
            (_, false) => format!("{asker} (a program the agent could have written)"),
        };
        let project = self.project.strip_prefix(&self.home).map(|rest| format!("~/{}", rest.display())).unwrap_or_else(|_| self.project.display().to_string());
        let (title, body) = match why {
            Why::Change => (format!("{host} is only read here"), format!("{program} tried to change something there, in {project}. Allow it only if you asked for that.")),
            Why::Program => (format!("{host} is not for {} here", if asker.is_empty() { "a program" } else { asker }), format!("{program} tried to reach it, in {project}. This folder's rule names another program.")),
            _ => (format!("Blocked: {host}"), format!("{program} tried to reach it, in {project}. It is not on that folder's list. Allow it only if you know the site.")),
        };
        // Only a folder with a rule has a place to keep an answer in, and only a host that is missing is added to it
        let kept = why == Why::List && rule_now(&self.dir, &self.home).is_some();
        let escape = |text: &str| text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let mut command = Command::new("/usr/bin/notify-send");
        command.args(["--app-name=Amethystora", "--icon=amethystora-security-status", "--wait", "--action=once=Allow for now"]);
        if kept {
            command.args(["--action=always=Always allow", "--action=quiet=Stop asking"]);
        }
        command.args(["--", &title, &escape(&body)]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        // Ctrl+C in the agent's terminal is not for it, and an interrupt that comes before it is ready for one does not end it
        // with its notice left on the screen: it hears the next one (end)
        command.process_group(0);
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGINT, libc::SIG_IGN);
                Ok(())
            })
        };
        let (keeper, host, by) = (self.clone(), host.to_string(), (why != Why::List).then(|| caller.clone()));
        let _ = std::thread::Builder::new().spawn(move || {
            let child = {
                let mut asked = keeper.asked.lock().unwrap();
                if asked.0 == ENDED {
                    return;
                }
                let Ok(child) = command.spawn() else { return };
                asked.1.push(child.id());
                child
            };
            let number = child.id();
            let said = child.wait_with_output().map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string()).unwrap_or_default();
            keeper.asked.lock().unwrap().1.retain(|other| *other != number);
            keeper.answered(&said, &host, by);
        });
    }

    fn answered(&self, said: &str, host: &str, by: Option<Caller>) {
        match said {
            "once" => self.once.lock().unwrap().push((host.to_string(), by)),
            "always" | "quiet" => {
                let changed = crate::agentcli::change_rule_of(&self.dir, &|rule| {
                    if said == "always" { crate::agentcli::add_permission(rule, &Permission::Network(Site::plain(host))) } else { crate::agentcli::add_quiet(rule, host) }
                });
                // The person said yes: a rule that cannot be written holds for this launch at least
                if changed.is_err() && said == "always" {
                    self.once.lock().unwrap().push((host.to_string(), None));
                }
                self.sites.lock().unwrap().0 = Instant::now().checked_sub(KEPT).unwrap_or_else(Instant::now);
            }
            _ => {}
        }
    }

    /// The end of the launch: no question stays that nobody would hear the answer of, and what was refused is said
    pub fn end(&self) -> Vec<String> {
        self.asked.lock().unwrap().0 = ENDED;
        // An interrupt is the one signal at which notify-send takes its notice off the screen, whose buttons would do nothing now.
        // Said until each is gone, and off the list, for two seconds; then they are ended with their notices
        for turn in 0..60 {
            {
                let asked = self.asked.lock().unwrap();
                if asked.1.is_empty() {
                    break;
                }
                let signal = if turn < 40 { libc::SIGINT } else { libc::SIGTERM };
                asked.1.iter().for_each(|number| unsafe {
                    libc::kill(*number as i32, signal);
                });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let blocked = self.blocked.lock().unwrap();
        self.write_last(&blocked);
        summary(&blocked, &self.dir, &|host| self.said(host, &Caller::default()) != Say::Unlisted)
    }

    fn write_last(&self, blocked: &BTreeMap<(String, Why), Times>) {
        if blocked.is_empty() {
            return;
        }
        self.write(blocked);
        // The newest launches' lists alone are kept
        let mut files: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(blocked_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| Some((entry.metadata().ok()?.modified().ok()?, entry.path())))
            .collect();
        files.sort();
        for (_, path) in files.iter().rev().skip(20) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// What is said of the refusals when an agent ends. A site the person ALLOWED since is no news to them
fn summary(blocked: &BTreeMap<(String, Why), Times>, dir: &Path, allowed: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut lines = Vec::new();
    let one = |host: &str, times: &Times| {
        let port = if times.port == 443 { String::new() } else { format!(":{}", times.port) };
        let program = if times.program.is_empty() { String::new() } else { format!(" ({})", times.program) };
        format!("{host}{port}{program}")
    };
    for (why, begins) in [
        (Why::List, "It was refused sites that are not on its list: "),
        (Why::Program, "It was refused sites that this folder's rule keeps for other programs: "),
        (Why::Change, "It tried to change something at sites it may only read here: "),
        (Why::Distrust, "Programs could not use sites the sandbox opens, since they do not take its certificate: "),
        (Why::Shown, "Sites sent the token itself back, which was cut: "),
    ] {
        let mut rows: Vec<(&String, &Times)> = blocked.iter().filter(|((host, own), _)| *own == why && !(why == Why::List && allowed(host))).map(|((host, _), times)| (host, times)).collect();
        if rows.is_empty() {
            continue;
        }
        rows.sort_by_key(|(_, times)| std::cmp::Reverse(times.times));
        let more = if rows.len() > 6 { format!(" and {} more (ame agent sandbox blocked)", rows.len() - 6) } else { String::new() };
        lines.push(format!("{begins}{}{more}.", rows.iter().take(6).map(|(host, times)| one(host, times)).collect::<Vec<_>>().join(", ")));
        if let (Why::List, Some((host, _))) = (why, rows.iter().find(|(host, times)| times.port == 443 && valid_host(host))) {
            lines.push(format!("To allow one: ame agent sandbox allow {} network={host}", crate::history::quote(&dir.to_string_lossy())));
        }
    }
    lines
}

/// The proxy's guard: the keeper, which it shares with the launch
pub struct Held(pub Arc<Keeper>);

impl amethystora_net_proxy::proxy::Guard for Held {
    fn named(&self) -> bool {
        self.0.named
    }

    fn way(&self, host: &str, program: &str) -> Way {
        let keeper = &self.0;
        match keeper.said(host, &Caller::parse(program)) {
            Say::Full if keeper.takes_token(host) => Way::Open,
            Say::Full => Way::Through,
            // One that the person only reads since this launch started, which has nothing to open it with
            Say::Read if keeper.authority.is_none() => Way::Refused,
            Say::Read => Way::Open,
            // Off the list is the proxy's own answer
            Say::Only(_) => Way::Refused,
            Say::Unlisted => Way::Refused,
        }
    }

    fn refused(&self, host: &str, port: u16, program: &str) {
        let caller = Caller::parse(program);
        let why = match self.0.said(host, &caller) {
            Say::Only(_) => Why::Program,
            Say::Read => Why::Change,
            _ => Why::List,
        };
        self.0.note(host, port, &caller, why);
    }

    fn open(&self, host: &str, program: &str, client: UnixStream, first: TcpStream, dial: &dyn Fn() -> std::io::Result<TcpStream>) {
        let keeper = &self.0;
        let Some(authority) = &keeper.authority else { return };
        let caller = Caller::parse(program);
        let stands: Vec<Stand> = keeper.given.iter().filter(|given| given.hosts.iter().any(|own| own == host)).map(|given| given.stand.clone()).collect();
        let opened = Opened {
            authority,
            host,
            // Anything but a plain yes only reads
            read: &|| keeper.said(host, &caller) != Say::Full,
            stands: &stands,
            told: &|event| {
                keeper.note(host, 443, &caller, match event {
                    Event::Change => Why::Change,
                    Event::Distrust => Why::Distrust,
                    Event::Shown => Why::Shown,
                })
            },
        };
        opened.relay(client, first, dial);
    }
}

// --- What the container trusts ------------------------------------------------------------------------------------------------------

/// The machine's own authorities, where Fedora keeps them in one file
const TRUSTED: &str = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";

/// The machine's authorities and the launch's own, in one file for the container
pub fn trust(authority: &Authority) -> Result<Vec<u8>, String> {
    let failed = |why: String| format!("what the container trusts could not be put together ({why}), so nothing starts");
    let mut all = std::fs::read(TRUSTED).map_err(|error| failed(format!("{TRUSTED}: {error}")))?;
    all.extend_from_slice(b"\n");
    all.extend(authority.pem().map_err(|error| failed(error.to_string()))?);
    Ok(all)
}

/// The variables by which programs find it: OpenSSL's and Go's, curl's, git's, Python's, Node's, Cargo's, pip's, the AWS tools' and Deno's
pub const TRUST_VARIABLES: &[&str] =
    &["SSL_CERT_FILE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "CARGO_HTTP_CAINFO", "PIP_CERT", "AWS_CA_BUNDLE", "DENO_CERT"];

// --- The list ------------------------------------------------------------------------------------------------------------------------

/// What the launches since the login were refused, the newest first: `ame agent sandbox blocked [FOLDER]`
pub fn blocked(folder: Option<&Path>) -> Vec<Value> {
    let mut rows = Vec::new();
    for entry in std::fs::read_dir(blocked_dir()).into_iter().flatten().flatten() {
        let Some(whole) = std::fs::read_to_string(entry.path()).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok()) else { continue };
        let project = whole["project"].as_str().unwrap_or("").to_string();
        if folder.is_some_and(|folder| !Path::new(&project).starts_with(folder)) {
            continue;
        }
        for row in whole["blocked"].as_array().into_iter().flatten() {
            let mut row = row.clone();
            row["project"] = json!(project);
            row["agent"] = whole["agent"].clone();
            rows.push(row);
        }
    }
    rows.sort_by_key(|row| std::cmp::Reverse(row["last"].as_u64().unwrap_or(0)));
    let mut seen = std::collections::BTreeSet::new();
    rows.retain(|row| seen.insert((row["project"].to_string(), row["site"].to_string(), row["why"].to_string())));
    rows
}

pub fn blocked_words(rows: &[Value]) -> String {
    if rows.is_empty() {
        return "No sandbox held to a list was refused anything since you logged in.".into();
    }
    rows.iter()
        .map(|row| {
            let word = |key: &str| row[key].as_str().unwrap_or("").to_string();
            let times = row["times"].as_u64().unwrap_or(1);
            format!(
                "{}{}: {}{}{}, in {}",
                word("site"),
                match row["port"].as_u64() { Some(443) | None => String::new(), Some(port) => format!(":{port}") },
                word("why"),
                if word("program").is_empty() { String::new() } else { format!(", asked by {}", word("program")) },
                if times > 1 { format!(", {times} times") } else { String::new() },
                word("project")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
