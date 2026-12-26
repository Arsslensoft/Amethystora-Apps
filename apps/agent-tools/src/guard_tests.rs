use super::*;

fn site(text: &str) -> Site {
    Site::parse(text).unwrap()
}

fn caller(line: &str) -> Caller {
    Caller::parse(line)
}

const GIT: &str = "fixed /usr/libexec/git-core/git-remote-http";
const CURL: &str = "fixed /usr/bin/curl";

#[test]
fn a_sites_rule_is_read_strictly_and_says_itself_back() {
    for word in ["example.org", "*.example.org", "github.com,read", "github.com,by=git", "github.com,read,by=gh"] {
        assert_eq!(site(word).word(), word);
    }
    assert_eq!(site("github.com,by=git,read"), Site { host: "github.com".into(), read: true, by: Some("git".into()) });
    assert!(!site("example.org").closer() && site("example.org,read").closer() && site("example.org,by=git").closer());
    for bad in ["", "example.org,", "example.org,write", "example.org,read,read", "example.org,by=", "example.org,by=a b", "example.org,by=/usr/bin/git", "example.org,by=git,by=gh", "example.org:443", "1.2.3.4,read", "https://example.org", "example.org,read=yes"] {
        assert!(Site::parse(bad).is_err(), "{bad:?}");
    }
    let said = site("github.com,read,by=git").cost();
    assert!(said.contains("the program git can read github.com") && said.contains("no git push") && said.contains("Only a container"), "{said}");
}

#[test]
fn a_tokens_rule_names_whole_sites_and_an_item_may_have_an_at_in_it() {
    let parsed = |text: &str| parse_token(text).unwrap();
    assert_eq!(parsed("GITHUB_TOKEN=my item@github.com"), ("GITHUB_TOKEN".into(), "my item".into(), vec!["github.com".into()]));
    // The ones people have are known, and a site given is the whole of it
    assert_eq!(parsed("github token").2, ["api.github.com", "github.com", "uploads.github.com"]);
    assert_eq!(parsed("KEY=me@home@b.example.org,a.example.org,a.example.org"), ("KEY".into(), "me@home".into(), vec!["a.example.org".into(), "b.example.org".into()]));
    // No site and none known, or anybody's subdomain, or no whole name
    for bad in ["KEY=item", "KEY=item@*.github.io", "KEY=item@localhost", "KEY=item@10.0.0.1", "KEY=@a.example.org", "key=item@a.example.org", "AMETHYSTORA_X=item@a.example.org"] {
        assert!(parse_token(bad).is_err(), "{bad:?}");
    }
    let permission = Permission::parse("token=GH_TOKEN=an item@api.github.com", Path::new("/home/a")).unwrap();
    assert_eq!(permission.word(), "token=GH_TOKEN=an item@api.github.com");
    assert_eq!(Permission::stored(&permission.word(), Path::new("/home/a"), "/home/a/code").unwrap(), permission);
    assert!(permission.cost().contains("never the token itself"));
}

#[test]
fn a_placeholder_says_what_kind_of_token_it_stands_for_and_nothing_of_it() {
    let real = "ghp_R3alR3alR3alR3alR3al";
    let (one, two) = (placeholder(real).unwrap(), placeholder(real).unwrap());
    assert!(one.starts_with("ghp_amethystora") && one != two && !one.contains("R3al"));
    assert!(placeholder("0123456789abcdef").unwrap().starts_with("amethystora"));
}

#[test]
fn a_folders_own_rule_takes_the_lists_place_and_the_closest_one_wins() {
    let shipped = vec!["github.com".to_string(), "*.anthropic.com".to_string()];
    let ask = |sites: &[&str], host: &str, line: &str| say(&sites.iter().map(|text| site(text)).collect::<Vec<_>>(), &shipped, host, &caller(line));
    // Nothing of the folder's own: the list
    assert_eq!(ask(&[], "github.com", CURL), Say::Full);
    assert_eq!(ask(&[], "api.anthropic.com", ""), Say::Full);
    assert_eq!(ask(&[], "example.org", CURL), Say::Unlisted);
    // GitHub, that every agent may reach, only read, for everyone
    assert_eq!(ask(&["github.com,read"], "github.com", CURL), Say::Read);
    // One program alone, and no other: not a copy the agent made, nor one that is not known
    assert_eq!(ask(&["github.com,by=git"], "github.com", GIT), Say::Full);
    for other in [CURL, "own /tmp/git", "own /home/a/git-core/git-remote-http", ""] {
        assert_eq!(ask(&["github.com,by=git"], "github.com", other), Say::Only(vec!["git".into()]), "{other}");
    }
    // A rule for the program before the one for all, in whatever order they were given
    for sites in [["github.com,read", "github.com,by=git"], ["github.com,by=git", "github.com,read"]] {
        assert_eq!((ask(&sites, "github.com", GIT), ask(&sites, "github.com", CURL)), (Say::Full, Say::Read));
    }
    // A name before the subdomains it is one of, and the longer of two of those
    let sites = ["*.example.org", "a.example.org,read", "*.b.example.org,read"];
    assert_eq!((ask(&sites, "a.example.org", CURL), ask(&sites, "c.example.org", CURL), ask(&sites, "x.b.example.org", CURL)), (Say::Read, Say::Full, Say::Read));
    assert_eq!(ask(&sites, "example.org", CURL), Say::Unlisted);
}

#[test]
fn what_only_a_container_keeps_is_found() {
    let parse = |text: &str| Permission::parse(text, Path::new("/home/a")).unwrap();
    assert!(needs(&[parse("network=example.org"), parse("gpu"), parse("secret=A=b")]).is_none());
    for closer in ["network=example.org,read", "network=example.org,by=git", "token=A=b@example.org"] {
        assert_eq!(needs(&[parse("gpu"), parse(closer)]).unwrap().word(), closer);
    }
}

fn keeper(sites: &[&str], given: Vec<Given>, authority: bool) -> Arc<Keeper> {
    let nowhere = Path::new("/nowhere/at/all");
    let launch = Launch { agent: "none", project: Path::new("/home/a/code"), dir: nowhere, home: Path::new("/home/a"), name: "0-test", named: true };
    let allow: Vec<Permission> = sites.iter().map(|text| Permission::Network(site(text))).collect();
    let keeper = Keeper::new(&launch, &allow, given, authority.then(|| Authority::new().unwrap()));
    // No question on anybody's screen, and nothing written in the account's runtime folder
    keeper.asked.lock().unwrap().0 = ASKED_IN_ALL;
    let mut keeper = Arc::into_inner(keeper).unwrap();
    keeper.record = std::env::temp_dir().join("amethystora-no-such-folder/x.json");
    Arc::new(keeper)
}

fn token(host: &str) -> Given {
    Given { variable: "T".into(), hosts: vec![host.into()], stand: Stand { placeholder: "amethystora0".into(), real: "real-token".into() } }
}

#[test]
fn a_site_is_opened_only_where_something_in_it_must_be_seen() {
    use amethystora_net_proxy::proxy::Guard;
    let held = Held(keeper(&["read.example.org,read", "git.example.org,by=git", "plain.example.org"], vec![token("api.example.org")], true));
    assert!(held.named());
    assert_eq!(held.way("plain.example.org", CURL), Way::Through);
    assert_eq!(held.way("read.example.org", CURL), Way::Open);
    assert_eq!((held.way("git.example.org", GIT), held.way("git.example.org", CURL)), (Way::Through, Way::Refused));
    // Naming a site for a token is naming it, and no site beside it
    assert_eq!((held.way("api.example.org", CURL), held.way("x.api.example.org", CURL)), (Way::Open, Way::Refused));
    assert!(held.0.hosts().contains(&"api.example.org".to_string()));
    // With nothing to open it with, a site that is only read is not reached at all
    let held = Held(keeper(&["read.example.org,read"], Vec::new(), false));
    assert_eq!(held.way("read.example.org", CURL), Way::Refused);
}

#[test]
fn a_refusal_is_kept_counted_and_said_and_an_answer_holds_at_once() {
    use amethystora_net_proxy::proxy::Guard;
    let held = Held(keeper(&["git.example.org,by=git", "read.example.org,read"], Vec::new(), true));
    for _ in 0..3 {
        held.refused("new.example.org", 443, CURL);
    }
    held.refused("git.example.org", 443, CURL);
    held.refused("\x1b]0;x\x07evil", 25, "own /tmp/\x1b[31mred");
    held.0.note("read.example.org", 443, &caller(GIT), Why::Change);
    let lines = summary(&held.0.blocked.lock().unwrap(), Path::new("/home/a/my code"), &|_| false);
    assert_eq!(lines, [
        "It was refused sites that are not on its list: new.example.org (curl), ]0;xevil:25 ([31mred).",
        "To allow one: ame agent sandbox allow '/home/a/my code' network=new.example.org",
        "It was refused sites that this folder's rule keeps for other programs: git.example.org (curl).",
        "It tried to change something at sites it may only read here: read.example.org (git-remote-http).",
    ]);
    // Until it ends, for all; and for the one program that asked, where the rule names programs
    assert_eq!(held.way("new.example.org", CURL), Way::Refused);
    held.0.answered("once", "new.example.org", None);
    assert!(held.way("new.example.org", "") == Way::Through && held.0.hosts().contains(&"new.example.org".to_string()));
    held.0.answered("once", "git.example.org", Some(caller(CURL)));
    assert_eq!((held.way("git.example.org", CURL), held.way("git.example.org", "fixed /usr/bin/node")), (Way::Through, Way::Refused));
    // The program that asked, and not a file of the agent's with its name, nor one that is not known (audit 2026-12-26, A-5)
    for other in ["own /home/a/curl", "own /usr/bin/curl", "fixed /opt/x/curl", ""] {
        assert_eq!(held.way("git.example.org", other), Way::Refused, "{other}");
    }
    // An answer to one that was not known is not an answer for all
    let unknown = Held(keeper(&["git.example.org,by=git"], Vec::new(), true));
    unknown.0.answered("once", "git.example.org", Some(caller("")));
    assert_eq!(unknown.way("git.example.org", CURL), Way::Refused);
    // What was allowed since is not said again at the end. The question's own kill is of nobody here
    let said = held.0.end();
    assert!(said.len() == 3 && said[0].contains("]0;xevil:25") && !said.iter().any(|line| line.contains("new.example.org")), "{said:?}");
    // A notification that was closed, or gone, allows nothing
    held.0.answered("", "other.example.org", None);
    assert_eq!(held.way("other.example.org", CURL), Way::Refused);
}

#[test]
fn many_refusals_are_not_kept_for_ever() {
    let held = keeper(&[], Vec::new(), false);
    for number in 0..MAX_BLOCKED + 50 {
        held.note(&format!("h{number}.example.org"), 443, &caller(CURL), Why::List);
    }
    assert_eq!(held.blocked.lock().unwrap().len(), MAX_BLOCKED);
    assert!(summary(&held.blocked.lock().unwrap(), Path::new("/x"), &|_| false)[0].contains(&format!("and {} more", MAX_BLOCKED - 6)));
}

#[test]
fn the_list_says_each_refusal_in_one_line() {
    let row = json!({"site": "example.org", "port": 443, "why": "not on the list", "program": "curl", "times": 3, "last": 5, "project": "/home/a/code", "agent": "claude"});
    assert_eq!(blocked_words(&[row]), "example.org: not on the list, asked by curl, 3 times, in /home/a/code");
    assert!(blocked_words(&[]).starts_with("No sandbox"));
}
