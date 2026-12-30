//! Reads another password manager's export: a CSV, by the names of its columns. Written from the columns the managers' own help pages and
//! exports use, with no code of theirs or of anyone's importer.
//!
//! Whatever it cannot turn into a login it counts, by kind, for the panel to say: nothing is left out in silence. A value a manager
//! marks as hidden is never put in a note, where it would be shown as plain text.

use std::collections::{BTreeMap, BTreeSet};

use amethystora_vault_core::items::{Password, Secret, MAX_NAME, MAX_NOTE, MAX_SECRET_CHARS};
use serde_json::Value;

/// The largest export read, and the most rows and columns of one
pub const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_ROWS: usize = 50_000;
const MAX_COLUMNS: usize = 128;
/// The names kept of each kind that is left out, as many as the panel shows
const MOST_NAMED: usize = 20;
/// KeePass 1's first line: it writes a quote and a backslash inside a value with a backslash before it
const KEEPASS_1: &str = "\"Account\",\"Login Name\",\"Password\"";
/// Keeper writes no names of columns. These are its columns, in their order, with a pair of name and value for each field after them.
const KEEPER: [&str; 7] = ["folder", "title", "login", "password", "website address", "notes", "shared folder"];
/// Columns with nothing in them that is lost: times, marks of the program's own, and an address said twice
const KNOWN_USELESS: [&str; 14] = ["favorite", "fav", "reprompt", "httprealm", "formactionorigin", "guid", "timecreated", "timelastused", "timepasswordchanged", "createtime", "modifytime", "matchurl", "archived", "collections"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    TooLarge,
    /// Not text, or not in rows and columns
    NotCsv,
    /// Files packed into one, as Dashlane writes its export
    Zip,
    /// No column for a password beside one for a name, an address or a username
    NotLogins,
}

/// What is not in the logins, by kind
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum What {
    Card,
    Identity,
    Note,
    Passkey,
    /// The set-up key of a login's one-time codes
    Code,
    /// A login's further fields that were hidden, or may have been
    Hidden,
    /// A login's values in a column of a name this does not know
    Unread,
    /// No password, longer than the Vault takes, or with more values than there are columns
    Other,
}

/// How many entries, and what the first of them are called
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Group {
    pub count: usize,
    pub names: Vec<String>,
}

/// What the Vault has no place for, or what this could not make out
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Left {
    pub groups: BTreeMap<What, Group>,
    /// The names of the columns behind `What::Unread`
    pub columns: BTreeSet<String>,
}

impl Left {
    pub fn nothing(&self) -> bool {
        self.groups.is_empty()
    }

    fn add(&mut self, what: What, name: &str) {
        let group = self.groups.entry(what).or_default();
        group.count += 1;
        if group.names.len() < MOST_NAMED && !name.is_empty() {
            group.names.push(name.to_string());
        }
    }
}

#[derive(Debug, Default)]
pub struct Export {
    pub logins: Vec<Password>,
    pub left: Left,
}

/// The rows of a CSV: commas, or semicolons where the first line has no comma, and quotes doubled inside quotes
fn rows(text: &str) -> Result<Vec<Vec<String>>, Problem> {
    let first = text.lines().next().unwrap_or_default();
    let backslash = text.starts_with(KEEPASS_1);
    let comma = if first.contains(',') || !first.contains(';') { ',' } else { ';' };
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let (mut quoted, mut was_quoted) = (false, false);
    let mut letters = text.chars().peekable();
    let end_field = |row: &mut Vec<String>, field: &mut String| {
        row.push(std::mem::take(field));
        if row.len() > MAX_COLUMNS { Err(Problem::NotCsv) } else { Ok(()) }
    };
    while let Some(c) = letters.next() {
        if quoted {
            match c {
                '\\' if backslash && matches!(letters.peek(), Some('"' | '\\')) => field.extend(letters.next()),
                '"' if letters.peek() == Some(&'"') => {
                    letters.next();
                    field.push('"');
                }
                '"' => quoted = false,
                _ => field.push(c),
            }
        } else if c == '"' && field.is_empty() && !was_quoted {
            (quoted, was_quoted) = (true, true);
        } else if c == comma {
            end_field(&mut row, &mut field)?;
            was_quoted = false;
        } else if c == '\n' || c == '\r' {
            if c == '\r' && letters.peek() == Some(&'\n') {
                letters.next();
            }
            if !row.is_empty() || !field.is_empty() || was_quoted {
                end_field(&mut row, &mut field)?;
                rows.push(std::mem::take(&mut row));
                if rows.len() > MAX_ROWS + 1 {
                    return Err(Problem::TooLarge);
                }
            }
            was_quoted = false;
        } else {
            field.push(c);
        }
    }
    // A file cut off inside a field: what is there of the last row is not to be trusted
    if quoted {
        return Err(Problem::NotCsv);
    }
    if !row.is_empty() || !field.is_empty() || was_quoted {
        end_field(&mut row, &mut field)?;
        rows.push(row);
    }
    Ok(rows)
}

#[derive(Default)]
struct Columns {
    title: Option<usize>,
    address: Option<usize>,
    more_addresses: Option<usize>,
    username: Option<usize>,
    email: Option<usize>,
    password: Option<usize>,
    note: Option<usize>,
    folder: Option<usize>,
    kind: Option<usize>,
    code: Option<usize>,
    /// NordPass's, which says of each whether it is hidden
    custom: Option<usize>,
    /// Bitwarden's, which does not
    fields: Option<usize>,
    card: Option<usize>,
    /// RoboForm's last column, which goes on over as many more as it needs
    endless: bool,
    /// How many there are
    width: usize,
    /// Any other, by its name as the file has it
    unknown: Vec<(usize, String)>,
}

impl Columns {
    fn of(header: &[String]) -> Columns {
        let mut columns = Columns { width: header.len(), ..Columns::default() };
        for (at, name) in header.iter().enumerate() {
            let said = name.trim().trim_start_matches('\u{feff}');
            let name = said.to_lowercase().replace([' ', '-'], "_");
            let place = match name.as_str() {
                "name" | "title" | "item_name" | "account" => &mut columns.title,
                "url" | "website" | "login_uri" | "login_url" | "web_site" | "website_url" | "uri" | "website_address" => &mut columns.address,
                "additional_urls" => &mut columns.more_addresses,
                "username" | "login_username" | "user_name" | "login" | "user" | "login_name" => &mut columns.username,
                "email" => &mut columns.email,
                "password" | "login_password" | "pwd" => &mut columns.password,
                "note" | "notes" | "extra" | "comments" => &mut columns.note,
                "folder" | "grouping" | "group" | "category" | "vault" => &mut columns.folder,
                "type" => &mut columns.kind,
                "totp" | "login_totp" | "otpauth" | "otp" | "otpsecret" | "otpurl" => &mut columns.code,
                "custom_fields" => &mut columns.custom,
                "fields" => &mut columns.fields,
                "cardnumber" => &mut columns.card,
                known if KNOWN_USELESS.contains(&known) => continue,
                other => {
                    columns.endless |= other == "rffieldsv2" && at + 1 == header.len();
                    columns.unknown.push((at, plain(said, 60)));
                    continue;
                }
            };
            // A second column of the same meaning is not dropped for the first
            if place.is_some() { columns.unknown.push((at, plain(said, 60))) } else { *place = Some(at) }
        }
        columns
    }
}

#[derive(PartialEq)]
enum Kind {
    Login,
    Card,
    Identity,
    Note,
    Passkey,
    /// A folder's own row, which holds nothing
    Nothing,
}

fn kind_of(said: &str, address: &str, password: &str, card: &str) -> Kind {
    match said.to_lowercase().replace([' ', '-', '_'], "").as_str() {
        "creditcard" | "card" => Kind::Card,
        "identity" | "personalinfo" | "alias" => Kind::Identity,
        "note" | "securenote" => Kind::Note,
        "passkey" => Kind::Passkey,
        "folder" => Kind::Nothing,
        // LastPass writes a secure note as a login at this address
        _ if address == "http://sn" => Kind::Note,
        _ if password.is_empty() && !card.is_empty() => Kind::Card,
        _ => Kind::Login,
    }
}

fn host_of(address: &str) -> &str {
    let rest = address.split_once("://").map_or(address, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    host.rsplit('@').next().unwrap_or_default().trim_start_matches("www.")
}

/// One line, without what a name cannot hold
fn plain(text: &str, most: usize) -> String {
    let mut out = String::new();
    for c in text.trim().chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > most {
            break;
        }
        out.push(c);
    }
    out
}

/// NordPass's custom fields, a list in JSON: those that are not hidden as lines, and whether any was
fn custom_fields(text: &str) -> (Vec<String>, bool) {
    if text.trim().is_empty() {
        return (Vec::new(), false);
    }
    let Ok(Value::Array(fields)) = serde_json::from_str(text) else { return (Vec::new(), true) };
    let (mut lines, mut hidden) = (Vec::new(), false);
    for field in &fields {
        let word = |name: &str| field[name].as_str().unwrap_or_default();
        match word("type") {
            "text" | "date" => lines.push(format!("{}: {}", plain(word("label"), MAX_NAME), word("value"))),
            // Hidden, or of a kind this does not know, which may be
            _ => hidden = true,
        }
    }
    (lines, hidden)
}

/// A list in JSON, or addresses with commas or new lines between them. A comma may be an address's own, so where the first has a scheme,
/// what has none goes with the one before it.
fn addresses(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    if let Ok(listed) = serde_json::from_str::<Vec<String>>(text) {
        found = listed;
    } else {
        for line in text.lines() {
            let schemes = line.contains("://");
            for (at, part) in line.split(',').enumerate() {
                match found.last_mut() {
                    Some(last) if at > 0 && schemes && !part.contains("://") => last.extend([",", part]),
                    _ => found.push(part.to_string()),
                }
            }
        }
    }
    found.iter().map(|one| one.trim().chars().filter(|c| !c.is_control()).collect::<String>()).filter(|one| !one.is_empty()).collect()
}

/// `also` is the line put before a login's further addresses, in the person's language. `keeper`: the file is Keeper's, if its first line
/// names no columns.
pub fn export(bytes: &[u8], also: &str, keeper: bool) -> Result<Export, Problem> {
    if bytes.starts_with(b"PK\x03\x04") {
        return Err(Problem::Zip);
    }
    if bytes.len() > MAX_BYTES {
        return Err(Problem::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Problem::NotCsv)?;
    if text.contains('\0') {
        return Err(Problem::NotCsv);
    }
    let mut rows = rows(text.trim_start_matches('\u{feff}'))?;
    let mut columns = Columns::of(rows.first().ok_or(Problem::NotLogins)?);
    if columns.password.is_none() && keeper {
        columns = Columns::of(&KEEPER.map(str::to_string));
        columns.endless = true;
    } else {
        rows.remove(0);
    }
    if columns.password.is_none() || (columns.address.is_none() && columns.title.is_none() && columns.username.is_none()) {
        return Err(Problem::NotLogins);
    }
    let mut export = Export::default();
    for mut row in rows {
        // A row cut short has its last cells empty
        row.resize(row.len().max(columns.width), String::new());
        let Some(password) = columns.password.and_then(|at| row.get(at)) else { continue };
        let cell = |column: Option<usize>| column.and_then(|at| row.get(at)).map_or("", String::as_str);
        let left = &mut export.left;
        let name = plain(cell(columns.title), 120);
        let beyond = row.iter().skip(columns.width).any(|value| !value.trim().is_empty());
        // A comma that was not in quotes: every value after it is in the wrong column, the password too
        if beyond && !columns.endless {
            left.add(What::Other, &name);
            continue;
        }
        match kind_of(cell(columns.kind).trim(), cell(columns.address).trim(), password, cell(columns.card)) {
            Kind::Login => {}
            Kind::Nothing => continue,
            Kind::Card => {
                left.add(What::Card, &name);
                continue;
            }
            Kind::Identity => {
                left.add(What::Identity, &name);
                continue;
            }
            Kind::Note => {
                left.add(What::Note, &name);
                continue;
            }
            Kind::Passkey => {
                left.add(What::Passkey, &name);
                continue;
            }
        }
        let mut own = addresses(cell(columns.address));
        own.extend(addresses(cell(columns.more_addresses)));
        let address = match own.first() {
            // Longer than the Vault has an address: the site's alone there, and all of it in the note
            Some(first) if first.len() > MAX_NAME => plain(host_of(first), MAX_NAME),
            Some(_) => own.remove(0),
            None => String::new(),
        };
        let (user, email) = (cell(columns.username).trim(), cell(columns.email).trim());
        let username: String = if user.is_empty() { email } else { user }.chars().filter(|c| !c.is_control()).collect();
        // 256 letters, as the Vault has a name
        let title: String = [name, plain(host_of(&address), 120), plain(&username, 120)].into_iter().find(|name| !name.is_empty()).unwrap_or_default().chars().take(120).collect();
        let (mut lines, mut hidden) = custom_fields(cell(columns.custom));
        hidden |= !cell(columns.fields).trim().is_empty() || beyond;
        if !user.is_empty() && !email.is_empty() && user != email {
            lines.insert(0, email.to_string());
        }
        if !own.is_empty() {
            lines.insert(0, format!("{also} {}", own.join(", ")));
        }
        if !cell(columns.note).trim().is_empty() {
            lines.insert(0, cell(columns.note).to_string());
        }
        let note = lines.join("\n");
        if password.is_empty() || password.chars().count() > MAX_SECRET_CHARS || note.len() > MAX_NOTE || username.len() > MAX_NAME || title.is_empty() {
            left.add(What::Other, &title);
            continue;
        }
        if !cell(columns.code).trim().is_empty() {
            left.add(What::Code, &title);
        }
        if hidden {
            left.add(What::Hidden, &title);
        }
        // What it means nobody told this program, and it may be a secret: said by the column's name, and never shown
        let unread: Vec<&String> = columns.unknown.iter().filter(|(at, _)| !cell(Some(*at)).trim().is_empty()).map(|(_, name)| name).collect();
        if !unread.is_empty() {
            left.columns.extend(unread.into_iter().cloned());
            left.add(What::Unread, &title);
        }
        let folder: String = plain(cell(columns.folder), 120);
        export.logins.push(Password {
            title,
            username,
            address,
            password: Secret::new(password),
            note: (!note.is_empty()).then(|| Secret::new(note)),
            tags: (!folder.is_empty()).then(|| vec![folder]),
            ..Password::default()
        });
    }
    Ok(export)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NordPass's columns, with made-up entries
    const NORDPASS: &str = "name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields\n\
        Shop,https://shop.example/login,\"[\"\"https://m.shop.example\"\"]\",ada,\"p,w\"\"1\",\"two\nlines\",,,,,,Home,,,,,,,,,password,\"[{\"\"label\"\":\"\"Branch\"\",\"\"type\"\":\"\"text\"\",\"\"value\"\":\"\"12\"\"},{\"\"label\"\":\"\"PIN\"\",\"\"type\"\":\"\"hidden\"\",\"\"value\"\":\"\"9999\"\"}]\"\n\
        Visa,,,,,,Ada,4111111111111111,123,12/30,,,,,,,,,,,credit_card,\n\
        Me,,,,,,,,,,,,Ada L,1,a@b.example,,,,,,identity,\n\
        Door,,,,,the code is 1,,,,,,,,,,,,,,,note,\n\
        Home,,,,,,,,,,,Home,,,,,,,,,folder,\n\
        Key,https://k.example,,,,,,,,,,,,,,,,,,,passkey,\n";

    fn read(text: &str) -> Export {
        export(text.as_bytes(), "Also:", false).unwrap()
    }

    /// Each kind left out, once, and the name of it
    fn said(left: &Left) -> Vec<(What, &str)> {
        left.groups.iter().inspect(|(_, group)| assert_eq!(group.count, 1)).map(|(what, group)| (*what, group.names[0].as_str())).collect()
    }

    #[test]
    fn a_nordpass_export_is_read_and_what_is_left_out_is_counted() {
        let export = read(NORDPASS);
        assert_eq!(export.logins.len(), 1);
        let login = &export.logins[0];
        assert_eq!((login.title.as_str(), login.username.as_str(), login.address.as_str(), login.password.as_str()), ("Shop", "ada", "https://shop.example/login", "p,w\"1"));
        let note = login.note.as_ref().unwrap().as_str();
        assert_eq!(note, "two\nlines\nAlso: https://m.shop.example\nBranch: 12");
        assert!(!note.contains("9999"));
        assert_eq!(login.tags.as_deref(), Some(&["Home".to_string()][..]));
        assert_eq!(said(&export.left), [(What::Card, "Visa"), (What::Identity, "Me"), (What::Note, "Door"), (What::Passkey, "Key"), (What::Hidden, "Shop")]);
    }

    #[test]
    fn the_other_managers_columns_are_known() {
        for (text, title, username) in [
            ("name,url,username,password,note\nA,https://a.example/,me,pw,\n", "A", "me"),
            ("\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\r\n\"https://www.a.example\",\"me\",\"pw\",,\"\",\"{1}\"\r\n", "a.example", "me"),
            ("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,A,,,0,https://a.example,me,pw,\n", "A", "me"),
            ("url,username,password,totp,extra,name,grouping,fav\nhttps://a.example,me,pw,,,A,,0\n", "A", "me"),
            ("type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,A,https://a.example,me@a.example,,pw,,,1,1,Personal\n", "A", "me@a.example"),
            ("Title;Url;Username;Password\nA;https://a.example;me;pw", "A", "me"),
        ] {
            let export = read(text);
            assert_eq!(export.logins.len(), 1, "{text}");
            assert_eq!((export.logins[0].title.as_str(), export.logins[0].username.as_str(), export.logins[0].password.as_str()), (title, username, "pw"), "{text}");
            assert!(export.left.nothing(), "{text}: {:?}", export.left);
        }
    }

    #[test]
    fn a_column_nobody_knows_is_said_and_never_shown() {
        // Dashlane's, with two more usernames; RoboForm's, whose last column goes on; and a second column of one meaning
        let dashlane = read("username,username2,username3,title,password,note,url,category,otpUrl\nme,other,,A,pw,,https://a.example,Work,otpauth://x\n");
        assert_eq!(said(&dashlane.left), [(What::Code, "A"), (What::Unread, "A")]);
        assert!(dashlane.left.columns.iter().eq(["username2"]) && dashlane.logins[0].note.is_none());
        assert_eq!(dashlane.logins[0].tags.as_deref(), Some(&["Work".to_string()][..]));
        let roboform = read("Url,Name,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2\nhttps://a.example,A,https://a.example,me,pw,,/,\"Pin$,,,txt,1234\",\"More$,,,pwd,x\"\n");
        assert_eq!(said(&roboform.left), [(What::Hidden, "A"), (What::Unread, "A")]);
        assert_eq!(roboform.logins[0].password.as_str(), "pw");
        let twice = read("name,username,login,password\nA,me,you,pw\n");
        assert!(twice.logins[0].username == "me" && twice.left.columns.iter().eq(["login"]));
    }

    #[test]
    fn a_username_and_an_address_for_mail_are_both_kept() {
        let export = read("name,url,email,username,password,note\nA,https://a.example,me@a.example,ada,pw,\n");
        assert_eq!((export.logins[0].username.as_str(), export.logins[0].note.as_ref().unwrap().as_str()), ("ada", "me@a.example"));
    }

    #[test]
    fn keepass_and_keeper_write_in_their_own_way() {
        let keepass = read("\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\r\n\"A\",\"me\",\"p\\\"w\\\\\",\"https://a.example\",\"\"\r\n");
        assert_eq!(keepass.logins[0].password.as_str(), "p\"w\\");
        // Anyone else's backslash is a backslash
        assert_eq!(read("name,password\nA,\"p\\\"\n").logins[0].password.as_str(), "p\\");
        let keeper = "Work,A,me,pw,https://a.example,n,,Pin,1234\n,B,you,pw2,,,\n";
        assert_eq!(export(keeper.as_bytes(), "", false).unwrap_err(), Problem::NotLogins);
        let export = export(keeper.as_bytes(), "", true).unwrap();
        assert_eq!((export.logins.len(), export.logins[1].password.as_str(), said(&export.left)), (2, "pw2", vec![(What::Hidden, "A")]));
    }

    #[test]
    fn a_row_with_more_values_than_columns_is_left_out() {
        let export = read("name,username,password\nA,me,you,pw\nB,me,pw,\n");
        assert_eq!((export.logins.len(), export.logins[0].title.as_str(), said(&export.left)), (1, "B", vec![(What::Other, "A")]));
    }

    #[test]
    fn a_comma_may_be_an_addresses_own() {
        assert_eq!(addresses("https://a.example/?x=1,2, https://b.example"), ["https://a.example/?x=1,2", "https://b.example"]);
        assert_eq!(addresses("a.example,b.example\nc.example"), ["a.example", "b.example", "c.example"]);
        assert_eq!(addresses(r#"["https://a.example/?x=1,2"]"#), ["https://a.example/?x=1,2"]);
        let long = format!("https://a.example/{}", "x".repeat(2000));
        let export = read(&format!("name,url,password\nA,{long},pw\n"));
        assert_eq!((export.logins[0].address.as_str(), export.logins[0].note.as_ref().unwrap().as_str()), ("a.example", format!("Also: {long}").as_str()));
    }

    #[test]
    fn what_may_be_secret_is_never_put_in_a_note() {
        let export = read("type,name,notes,fields,login_password,login_totp\nlogin,A,n,PIN: 1234,pw,otpauth://totp/x?secret=ABC\n");
        assert_eq!(export.logins[0].note.as_ref().unwrap().as_str(), "n");
        assert_eq!(said(&export.left), [(What::Code, "A"), (What::Hidden, "A")]);
        assert_eq!(custom_fields("not json"), (vec![], true));
        assert_eq!(custom_fields(r#"[{"label":"x","type":"new-kind","value":"1"}]"#), (vec![], true));
        assert_eq!(said(&read("url,username,password,extra,name\nhttp://sn,,,secret,N\n").left), [(What::Note, "N")]);
    }

    #[test]
    fn a_file_that_is_no_export_is_refused_by_name() {
        for (bytes, problem) in [
            (&b""[..], Problem::NotLogins),
            (b"a,b\n1,2\n", Problem::NotLogins),
            (b"password\nx\n", Problem::NotLogins),
            (b"\xff\xfe\x00", Problem::NotCsv),
            (b"name,password\nA,\"cut off", Problem::NotCsv),
            (b"PK\x03\x04\0\0", Problem::Zip),
        ] {
            assert_eq!(export(bytes, "", false).unwrap_err(), problem, "{bytes:?}");
        }
        assert_eq!(export(",".repeat(200).as_bytes(), "", false).unwrap_err(), Problem::NotCsv);
        assert_eq!(export(&vec![b'a'; MAX_BYTES + 1], "", false).unwrap_err(), Problem::TooLarge);
        assert_eq!(export(format!("name,password\n{}", "a,b\n".repeat(MAX_ROWS + 1)).as_bytes(), "", false).unwrap_err(), Problem::TooLarge);
    }

    #[test]
    fn a_login_the_vault_would_refuse_is_counted() {
        let export = read(&format!("name,password\nA,\nB,{}\n,pw\nC\nD,ok\n", "x".repeat(2000)));
        assert_eq!((export.logins.len(), export.left.groups[&What::Other].count), (1, 4));
    }

    /// Every way of cutting a real export and of damaging one byte ends in an answer
    #[test]
    fn a_damaged_file_never_stops_the_reader() {
        let bytes = NORDPASS.as_bytes();
        for cut in 0..bytes.len() {
            let _ = export(&bytes[..cut], "Also:", cut % 2 == 0);
            for with in [b'"', b',', b'\n', 0, 0xff, b'['] {
                let mut damaged = bytes.to_vec();
                damaged[cut] = with;
                let _ = export(&damaged, "Also:", false);
            }
        }
    }
}
