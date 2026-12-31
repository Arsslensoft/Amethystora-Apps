//! What could go on reading or typing keys from the person's account while the room is on the screen.
//!
//! logind takes the keyboards themselves from a session that leaves the screen. It also takes back the right to open a raw channel
//! (`/dev/hidraw*`), but not a channel already open. A keyboard whose configuration channel shows its keys (Wooting's analog one) is
//! therefore connected again, which ends every open handle, and so is a security key. What cannot be taken back, a virtual keyboard that
//! is there already or an account that may read every keyboard, is told to the person before the room opens and again inside it. Every
//! other device a program made is silenced for as long as a room is open, whatever keys it says it has, and one that comes while a room
//! is open and can type ends the room (`room::watch`). A real keyboard that is connected meanwhile is told of in the room.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const HIDRAW: &str = "/sys/class/hidraw";
const VIRTUAL: &str = "/sys/devices/virtual/input";
const INPUT: &str = "/sys/class/input";
const USB: &str = "/sys/bus/usb/devices";
/// Tab, Q, left Control, A, Z, left Alt, and a mouse's first button: a keyboard or mouse a person would know as one. This only chooses
/// what is told of. A device without them is not trusted for it: it is silenced.
const TYPING: [usize; 7] = [15, 16, 29, 30, 44, 56, 0x110];
/// `ACL_USER` and the two bits that matter
const ACL_USER: u16 = 0x02;
const READ_OR_WRITE: u16 = 0x06;
/// The first bytes of a FIDO key's report descriptor: usage page 0xF1D0
const SECURITY_KEY: [u8; 3] = [0x06, 0xd0, 0xf1];

/// An account and every group it is in
#[derive(Clone)]
pub struct Account {
    pub uid: u32,
    pub name: String,
    pub home: PathBuf,
    pub groups: Vec<u32>,
}

impl Account {
    pub fn find(uid: u32) -> Option<Account> {
        let line = |found: &str| -> Option<(String, u32, PathBuf)> {
            let fields: Vec<&str> = found.trim_end().split(':').collect();
            (fields.len() >= 7 && fields[2].parse() == Ok(uid)).then(|| Some((fields[0].to_string(), fields[3].parse().ok()?, PathBuf::from(fields[5]))))?
        };
        // Through the name service, as an account may be a domain's or systemd-homed's
        let (name, group, home) = line(&crate::seat::run("/usr/bin/getent", &["passwd", &uid.to_string()])?)?;
        if name.starts_with('-') || !home.is_absolute() {
            return None;
        }
        let mut groups: Vec<u32> = crate::seat::run("/usr/bin/id", &["-G", "--", &name])?.split_ascii_whitespace().filter_map(|id| id.parse().ok()).collect();
        groups.retain(|id| *id != group);
        groups.insert(0, group);
        Some(Account { uid, name, home, groups })
    }

    fn in_group(&self, name: &str) -> bool {
        let Some(line) = crate::seat::run("/usr/bin/getent", &["group", name]) else { return false };
        line.split(':').nth(2).and_then(|id| id.parse().ok()).is_some_and(|id: u32| self.groups.contains(&id))
    }
}

/// Whether an access list, as the kernel keeps it in `system.posix_acl_access`, names the account with a right to read or write
fn listed(list: &[u8], uid: u32) -> bool {
    // A version of four bytes, then entries of eight: the tag, the rights, the id
    list.get(4..).unwrap_or_default().as_chunks::<8>().0.iter().any(|entry| {
        let half = |at: usize| u16::from_le_bytes([entry[at], entry[at + 1]]);
        half(0) == ACL_USER && half(2) & READ_OR_WRITE != 0 && u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]) == uid
    })
}

fn access_list(node: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    let Ok(node) = std::ffi::CString::new(node.as_os_str().as_bytes()) else { return Vec::new() };
    let mut list = vec![0u8; 4096];
    // SAFETY: two NUL-terminated strings, and at most the length given is written
    let got = unsafe { libc::getxattr(node.as_ptr(), c"system.posix_acl_access".as_ptr(), list.as_mut_ptr().cast(), list.len()) };
    list.truncate(usize::try_from(got).unwrap_or(0));
    list
}

/// Whether the account may open a device
fn may_open(node: &Path, account: &Account) -> bool {
    let Ok(about) = fs::metadata(node) else { return false };
    let mode = about.permissions().mode();
    mode & 0o006 != 0 || (about.uid() == account.uid && mode & 0o600 != 0) || (account.groups.contains(&about.gid()) && mode & 0o060 != 0) || listed(&access_list(node), account.uid)
}

/// A raw channel the account may open, as its device's folder in sysfs
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Channel {
    pub device: PathBuf,
    /// A security key's, which types nothing: a program that holds it could take the touch meant for the room
    pub security_key: bool,
}

/// The channels the account may open now. Asked before the switch, which takes the right away.
pub fn open_to(account: &Account) -> Vec<Channel> {
    let Ok(all) = fs::read_dir(HIDRAW) else { return Vec::new() };
    let mut channels: Vec<Channel> = all
        .flatten()
        .filter(|entry| may_open(&Path::new("/dev").join(entry.file_name()), account))
        .filter_map(|entry| fs::canonicalize(entry.path().join("device")).ok())
        .map(|device| Channel { security_key: is_security_key(&device), device })
        .collect();
    channels.sort();
    channels.dedup();
    channels
}

fn is_security_key(device: &Path) -> bool {
    fs::read(device.join("report_descriptor")).is_ok_and(|report| report.starts_with(&SECURITY_KEY))
}

/// Whether `inside` belongs to the USB device `device` itself, through one of its interfaces, and not to one plugged into it
fn is_of(device: &Path, inside: &Path) -> bool {
    inside.strip_prefix(device).ok().and_then(|rest| rest.components().next()).is_some_and(|first| first.as_os_str().to_string_lossy().contains(':'))
}

/// Whether the account may open the USB node of a keyboard. A program that did so before the room can take the keyboard from its driver
/// and read it, and nothing here ends that. A security key with a keyboard in it is left out: seats are given those on purpose.
pub fn usb_keyboard_open_to(account: &Account) -> bool {
    let keyboards = real_keyboards();
    let security_keys: Vec<PathBuf> = fs::read_dir(HIDRAW).into_iter().flatten().flatten().filter_map(|entry| fs::canonicalize(entry.path().join("device")).ok()).filter(|device| is_security_key(device)).collect();
    let number = |device: &Path, name: &str| fs::read_to_string(device.join(name)).ok()?.trim().parse::<u32>().ok();
    fs::read_dir(USB).into_iter().flatten().flatten().filter_map(|entry| fs::canonicalize(entry.path()).ok()).any(|device| {
        // An interface has no numbers of its own
        let (Some(bus), Some(at)) = (number(&device, "busnum"), number(&device, "devnum")) else { return false };
        keyboards.iter().any(|keyboard| is_of(&device, keyboard))
            && !security_keys.iter().any(|key| is_of(&device, key))
            && may_open(&PathBuf::from(format!("/dev/bus/usb/{bus:03}/{at:03}")), account)
    })
}

/// Connects a device again: its driver lets go of it, which ends every handle on it, and takes it back
pub fn connect_again(device: &Path) -> io::Result<()> {
    let name = device.file_name().and_then(|name| name.to_str()).ok_or(io::ErrorKind::InvalidInput)?.to_string();
    // Kept from before, since the link goes with the driver
    let driver = fs::canonicalize(device.join("driver"))?;
    fs::write(driver.join("unbind"), &name)?;
    fs::write(driver.join("bind"), &name)
}

/// What the room cannot keep from the account's programs, by a word the panel has a sentence for. `virtuals` are the devices programs
/// made, listed once by who asks: one that comes after that list is not in it, and so is not taken for one that was told of.
pub fn warnings(account: &Account, virtuals: &BTreeSet<String>) -> Vec<&'static str> {
    let mut words = Vec::new();
    if account.in_group("input") {
        words.push("input-group");
    }
    // Root to anyone in it, and root is outside what a room promises
    if account.in_group("docker") {
        words.push("docker-group");
    }
    if virtuals.iter().any(|name| types(name)) {
        words.push("virtual-keyboard");
    }
    words
}

/// Whether an entry of sysfs is an input device's: `input` and a number
fn is_input(name: &str) -> bool {
    name.strip_prefix("input").is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// The real keyboards and mice, each as the device it is on, which stays the same when its driver is let go and taken again. One made
/// through `/dev/uhid`, as a Bluetooth keyboard is, counts as real: only root makes those.
pub fn real_keyboards() -> BTreeSet<PathBuf> {
    let all = fs::read_dir(INPUT).into_iter().flatten().flatten().filter(|entry| is_input(&entry.file_name().to_string_lossy()));
    all.filter_map(|entry| fs::canonicalize(entry.path()).ok()).filter(|input| !input.starts_with(VIRTUAL) && can_type(input)).filter_map(|input| fs::canonicalize(input.join("device")).ok()).collect()
}

/// The input devices a program made (`/dev/uinput`), by their folders' names. A program that may no longer open `/dev/uinput` goes on
/// holding what it opened before, and can make a new one with it at any time.
pub fn virtual_inputs() -> BTreeSet<String> {
    let all = fs::read_dir(VIRTUAL).into_iter().flatten().flatten();
    all.filter_map(|entry| entry.file_name().into_string().ok()).filter(|name| is_input(name)).collect()
}

/// Whether a list of keys, as sysfs writes one (words of 64 bits, the highest first), has one of these
fn has_key(list: &str, keys: &[usize]) -> bool {
    let words: Vec<u64> = list.split_ascii_whitespace().rev().map(|word| u64::from_str_radix(word, 16).unwrap_or(0)).collect();
    keys.iter().any(|key| words.get(key / 64).is_some_and(|word| word >> (key % 64) & 1 == 1))
}

fn can_type(input: &Path) -> bool {
    has_key(&fs::read_to_string(input.join("capabilities/key")).unwrap_or_default(), &TYPING)
}

/// Whether a device made by a program is a whole keyboard or mouse. A headset's buttons are a device too, with digits and Enter but none
/// of these: that one is silenced and not told of, since a program could make one like it.
pub fn types(name: &str) -> bool {
    can_type(&Path::new(VIRTUAL).join(name))
}

/// Nothing hears this device until it is given back. Whether it was this that silenced it.
pub fn silence(name: &str) -> bool {
    let switch = Path::new(VIRTUAL).join(name).join("inhibited");
    fs::read_to_string(&switch).is_ok_and(|now| now.trim() == "0") && fs::write(&switch, "1").is_ok()
}

/// Silenced by somebody already, or gone since it was listed
pub fn is_silent(name: &str) -> bool {
    fs::read_to_string(Path::new(VIRTUAL).join(name).join("inhibited")).map_or_else(|error| error.kind() == io::ErrorKind::NotFound, |now| now.trim() == "1")
}

pub fn give_back(name: &str) {
    if name.starts_with("input") && name.bytes().all(|b| b.is_ascii_alphanumeric()) {
        let _ = fs::write(Path::new(VIRTUAL).join(name).join("inhibited"), "0");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(tag: u16, rights: u16, id: u32) -> Vec<u8> {
        [&tag.to_le_bytes()[..], &rights.to_le_bytes(), &id.to_le_bytes()].concat()
    }

    #[test]
    fn an_access_list_names_the_account_or_does_not() {
        let list = |entries: &[Vec<u8>]| [&2u32.to_le_bytes()[..], &entries.concat()].concat();
        let owner = entry(1, 6, u32::MAX);
        assert!(listed(&list(&[owner.clone(), entry(ACL_USER, 6, 1000)]), 1000));
        assert!(!listed(&list(&[owner.clone(), entry(ACL_USER, 6, 1001)]), 1000));
        assert!(!listed(&list(&[owner, entry(ACL_USER, 0, 1000)]), 1000));
        // A group of the same number, and lists cut short
        assert!(!listed(&list(&[entry(8, 6, 1000)]), 1000));
        assert!(!listed(&[], 1000) && !listed(&[2, 0, 0], 1000) && !listed(&list(&[entry(ACL_USER, 6, 1000)[..6].to_vec()]), 1000));
    }

    #[test]
    fn a_keyboard_is_told_from_a_headset() {
        // A keyboard's list, and one with only Enter, digits and media keys
        assert!(has_key("10000 7 ff9f207ac14057ff febeffdfffefffff fffffffffffffffe", &TYPING));
        assert!(!has_key("10000ffe", &TYPING) && !has_key("", &TYPING) && !has_key("zz", &TYPING));
        // The first button of a mouse is in the fifth word
        assert!(has_key("10000 0 0 0 0", &TYPING));
        assert!(!types("../../not-there") && !silence("not-there"));
    }

    #[test]
    fn a_device_is_its_usb_devices_and_not_the_hubs() {
        let hub = Path::new("/sys/devices/pci0000:00/0000:00:14.0/usb1/1-1");
        let keyboard = Path::new("/sys/devices/pci0000:00/0000:00:14.0/usb1/1-1/1-1.2/1-1.2:1.0/0003:16C0:27DB.0004");
        assert!(is_of(&hub.join("1-1.2"), keyboard));
        assert!(!is_of(hub, keyboard) && !is_of(hub, hub) && !is_of(Path::new("/sys/devices/other"), keyboard));
    }

    #[test]
    fn an_input_device_is_named_with_a_number() {
        assert!(is_input("input12") && !is_input("input") && !is_input("event3") && !is_input("input1/..") && !is_input("mice"));
    }

    #[test]
    fn a_device_open_to_everyone_is_open_to_the_account() {
        let account = Account { uid: 4_000_000, name: "nobody-here".into(), home: "/".into(), groups: vec![4_000_000] };
        assert!(may_open(Path::new("/dev/null"), &account));
        assert!(!may_open(Path::new("/dev/not-there"), &account));
        assert!(connect_again(Path::new("/sys/not-there")).is_err());
    }
}
