//! pam_amethystora_any.so: polkit's prompt takes the fingerprint, a security key or the password at the same time.
//!
//! system-auth asks for each in turn (pam_fprintd, then pam_u2f, then pam_unix), so GNOME's polkit dialog only takes a password
//! once the reader and the key have each waited and given up. polkit-1 loads this module
//! (system_files/shared/etc/pam.d/polkit-1) in three lines, told apart by their first argument:
//!
//! - `check`: whether system-auth's auth lines are the image's own local setup ([`setup::parse`]). Success, and polkit-1 goes
//!   on to its copy of that setup; anything else, and it jumps to system-auth itself, asked in turn as before.
//! - no argument: the factors that system-auth turns on, each in a child of its own beside the password prompt ([`run`]).
//! - `duress-password-off`: success when system-auth has no duress password's line, which polkit-1 then skips.
//!
//! The login and lock screens' gdm-password-auth-substack (system_files/shared/etc/pam.d) loads it the same way for
//! password-auth, named after the mode (`check password-auth`, `duress-password-off password-auth`), and in one more line:
//!
//! - `security-key password-auth`: pam_u2f with password-auth's arguments, asked after the password, its "touch the key"
//!   line in the system's language ([`key`]).
//!
//! The module runs inside polkit-agent-helper-1, which is setuid root, and GDM's session worker. It reads one small file,
//! never logs or copies what is typed (it goes from the conversation's answer to PAM_AUTHTOK, and that answer is wiped), and
//! no panic crosses into C.

#![allow(clippy::missing_safety_doc)]

pub mod decide;
pub mod key;
pub mod run;
pub mod setup;

use std::ffi::{CStr, c_char, c_int, c_void};

use setup::{Setup, Stack};

pub const PAM_SUCCESS: c_int = 0;
pub const PAM_SERVICE_ERR: c_int = 3;
pub const PAM_SYSTEM_ERR: c_int = 4;
pub const PAM_BUF_ERR: c_int = 5;
pub const PAM_CONV_ERR: c_int = 19;
pub const PAM_IGNORE: c_int = 25;
pub const PAM_CONV: c_int = 5;
pub const PAM_AUTHTOK: c_int = 6;
pub const PAM_PROMPT_ECHO_OFF: c_int = 1;
pub const PAM_ERROR_MSG: c_int = 3;
pub const PAM_TEXT_INFO: c_int = 4;

/// libpam's handle, only ever behind a pointer
#[repr(C)]
pub struct PamHandle {
    _private: [u8; 0],
}

#[repr(C)]
pub struct PamMessage {
    pub msg_style: c_int,
    pub msg: *const c_char,
}

#[repr(C)]
pub struct PamResponse {
    pub resp: *mut c_char,
    pub resp_retcode: c_int,
}

pub type ConvFn = unsafe extern "C" fn(
    c_int,
    *mut *const PamMessage,
    *mut *mut PamResponse,
    *mut c_void,
) -> c_int;

#[repr(C)]
pub struct PamConv {
    pub conv: Option<ConvFn>,
    pub appdata_ptr: *mut c_void,
}

pub type AuthenticateFn =
    unsafe extern "C" fn(*mut PamHandle, c_int, c_int, *const *const c_char) -> c_int;
type CleanupFn = unsafe extern "C" fn(*mut PamHandle, *mut c_void, c_int);

#[link(name = "pam")]
unsafe extern "C" {
    pub fn pam_get_item(
        pamh: *const PamHandle,
        item_type: c_int,
        item: *mut *const c_void,
    ) -> c_int;
    pub fn pam_set_item(pamh: *mut PamHandle, item_type: c_int, item: *const c_void) -> c_int;
    fn pam_get_data(pamh: *const PamHandle, name: *const c_char, data: *mut *const c_void)
    -> c_int;
    fn pam_set_data(
        pamh: *mut PamHandle,
        name: *const c_char,
        data: *mut c_void,
        cleanup: Option<CleanupFn>,
    ) -> c_int;
}

/// The name the `check` line keeps what it read under, so that the lines after it act on the same reading even if the
/// stack changes while the prompt is open
const DATA: &CStr = c"amethystora-any-setup";

/// What a `check` line read, and from which stack
struct Kept {
    stack: Stack,
    setup: Option<Setup>,
}

unsafe extern "C" fn drop_setup(_pamh: *mut PamHandle, data: *mut c_void, _error: c_int) {
    if !data.is_null() {
        drop(unsafe { Box::from_raw(data.cast::<Kept>()) });
    }
}

/// The stack read now, kept on the handle for the lines after
unsafe fn read_and_keep(pamh: *mut PamHandle, stack: Stack) -> Option<Setup> {
    let setup = setup::read_stack(stack)
        .as_deref()
        .and_then(|text| setup::parse_stack(text, stack));
    let data = Box::into_raw(Box::new(Kept {
        stack,
        setup: setup.clone(),
    }))
    .cast::<c_void>();
    if unsafe { pam_set_data(pamh, DATA.as_ptr(), data, Some(drop_setup)) } != PAM_SUCCESS {
        drop(unsafe { Box::from_raw(data.cast::<Kept>()) });
    }
    setup
}

/// What the `check` line read from the stack, or the stack read now when it did not run
unsafe fn kept(pamh: *mut PamHandle, stack: Stack) -> Option<Setup> {
    let mut data: *const c_void = std::ptr::null();
    // `as_ref` is None for a null pointer: what libpam left is read only through it
    if unsafe { pam_get_data(pamh, DATA.as_ptr(), &mut data) } == PAM_SUCCESS
        && let Some(kept) = unsafe { data.cast::<Kept>().as_ref() }
        && kept.stack == stack
    {
        return kept.setup.clone();
    }
    unsafe { read_and_keep(pamh, stack) }
}

/// The stack a mode's line names after it: none for system-auth, or exactly one
fn stack_of(rest: &[&[u8]]) -> Option<Stack> {
    match rest {
        [] => Stack::named(None),
        [name] => Stack::named(Some(name)),
        _ => None,
    }
}

/// A message in the system's language, from Amethystora's own catalog (po/, compiled into
/// /usr/share/locale/LANGUAGE/LC_MESSAGES/amethystora.mo), or the English when it has none. check-translations.js finds
/// each message where this is called, so the English is always a C string literal written in the call.
pub fn tr(english: &'static CStr) -> &'static CStr {
    // gettext gives back the message itself or a string of the catalog it maps, which stays for the process's life
    unsafe { CStr::from_ptr(dgettext(c"amethystora".as_ptr(), english.as_ptr())) }
}

unsafe extern "C" {
    /// glibc's, for this file's messages and run.rs's prompt in PAM's own catalog
    pub(crate) fn dgettext(domain: *const c_char, msgid: *const c_char) -> *mut c_char;
}

unsafe fn authenticate(pamh: *mut PamHandle, flags: c_int, args: &[&[u8]]) -> c_int {
    let Some((mode, rest)) = args.split_first() else {
        // polkit-1 reaches this line only when `check` said yes; anything else here fails rather than guess
        return match unsafe { kept(pamh, Stack::SystemAuth) } {
            Some(setup) => unsafe { run::authenticate(pamh, flags, &setup) },
            None => PAM_SYSTEM_ERR,
        };
    };
    let Some(stack) = stack_of(rest) else {
        return PAM_SERVICE_ERR;
    };
    match *mode {
        b"check" => match unsafe { read_and_keep(pamh, stack) } {
            Some(_) => PAM_SUCCESS,
            None => PAM_IGNORE,
        },
        b"duress-password-off" => match unsafe { kept(pamh, stack) } {
            Some(setup) if !setup.duress_password => PAM_SUCCESS,
            _ => PAM_IGNORE,
        },
        // gdm-password-auth-substack reaches this line only when `check` said yes; a key turned off is not asked, and
        // anything else here fails rather than guess
        b"security-key" => match unsafe { kept(pamh, stack) } {
            Some(Setup {
                security_key: Some(line),
                ..
            }) => unsafe { key::authenticate(pamh, flags, &line) },
            Some(_) => PAM_IGNORE,
            None => PAM_SYSTEM_ERR,
        },
        _ => PAM_SERVICE_ERR,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    if pamh.is_null() || argc < 0 || (argc > 0 && argv.is_null()) {
        return PAM_SERVICE_ERR;
    }
    // The workspace builds with panic=abort, so this only matters in a test build; either way nothing unwinds into libpam
    std::panic::catch_unwind(|| {
        let args: Vec<&[u8]> = (0..argc as usize)
            .map(|i| unsafe { *argv.add(i) })
            .filter(|p| !p.is_null())
            .map(|p| unsafe { CStr::from_ptr(p) }.to_bytes())
            .collect();
        unsafe { authenticate(pamh, flags, &args) }
    })
    .unwrap_or(PAM_SYSTEM_ERR)
}

/// Nothing to set: polkit never asks, and on any other service the module's lines step aside. The key's line answers as
/// pam_u2f itself does, which sets nothing either
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    if argc > 0
        && !argv.is_null()
        && let Some(first) = unsafe { (*argv).as_ref() }
        && unsafe { CStr::from_ptr(first) } == c"security-key"
    {
        return PAM_SUCCESS;
    }
    PAM_IGNORE
}
