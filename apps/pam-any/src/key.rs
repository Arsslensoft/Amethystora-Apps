//! `security-key`: the security key asked after the password, on the login and lock screens (gdm-password-auth-substack).
//!
//! It is pam_u2f itself, loaded from /usr/lib64/security and called in this process with the arguments of the stack's own
//! pam_u2f line, and one more: `cue_prompt=`, the line pam_u2f shows once it has found a registered key and waits for its
//! touch, in the system's language from Amethystora's catalog (pam_u2f's own, "Please touch the FIDO authenticator.", is
//! English only). It shows nothing when no registered key is plugged in, and then gives up at once, as before. The answer
//! is pam_u2f's, unchanged. After a touch that signed in, the password typed before it, which pam_unix refused and nothing
//! else checked, is taken off the handle: GDM would otherwise hand it to the keyring, which it could not open, or which it
//! would make anew with that password.

use std::ffi::{CString, c_char, c_int};
use std::ptr::null;

use crate::decide::Factor;
use crate::{
    AuthenticateFn, PAM_AUTHTOK, PAM_SUCCESS, PAM_SYSTEM_ERR, PamHandle, pam_set_item, tr,
};

/// pam_u2f's arguments: the line's own, then the cue in the system's language, unless the line already names one
pub fn arguments(line: &[String], cue: &[u8]) -> Option<Vec<CString>> {
    let mut args = line
        .iter()
        .map(|a| CString::new(a.as_str()).ok())
        .collect::<Option<Vec<_>>>()?;
    if !line.iter().any(|a| a.starts_with("cue_prompt=")) {
        args.push(CString::new([b"cue_prompt=".as_slice(), cue].concat()).ok()?);
    }
    Some(args)
}

/// The key, asked with the stack's pam_u2f arguments; pam_u2f's own answer, or PAM_SYSTEM_ERR when it cannot be loaded
pub unsafe fn authenticate(pamh: *mut PamHandle, flags: c_int, line: &[String]) -> c_int {
    let cue = tr(c"Touch your security key");
    let Some(args) = arguments(line, cue.to_bytes()) else {
        return PAM_SYSTEM_ERR;
    };
    let argv: Vec<*const c_char> = args.iter().map(|a| a.as_ptr()).collect();
    // Never closed again: libpam keeps the modules it loads for the handle's life, and pam_u2f's libraries may not unload
    let handle = unsafe {
        libc::dlopen(
            Factor::SecurityKey.module().as_ptr(),
            libc::RTLD_NOW | libc::RTLD_LOCAL,
        )
    };
    if handle.is_null() {
        return PAM_SYSTEM_ERR;
    }
    let symbol = unsafe { libc::dlsym(handle, c"pam_sm_authenticate".as_ptr()) };
    if symbol.is_null() {
        return PAM_SYSTEM_ERR;
    }
    let authenticate: AuthenticateFn = unsafe { std::mem::transmute(symbol) };
    let answer = unsafe { authenticate(pamh, flags, argv.len() as c_int, argv.as_ptr()) };
    if answer == PAM_SUCCESS && unsafe { pam_set_item(pamh, PAM_AUTHTOK, null()) } != PAM_SUCCESS {
        return PAM_SYSTEM_ERR;
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn the_cue_comes_after_the_lines_own_arguments() {
        let args = arguments(
            &strings(&["cue", "pinverification=0"]),
            "Touchez la clé".as_bytes(),
        )
        .unwrap();
        assert_eq!(
            args,
            [
                c"cue".to_owned(),
                c"pinverification=0".to_owned(),
                CString::new("cue_prompt=Touchez la clé").unwrap()
            ]
        );
    }

    #[test]
    fn a_cue_the_line_names_is_kept() {
        let line = strings(&["cue", "cue_prompt=Tap"]);
        assert_eq!(arguments(&line, b"Touch").unwrap().len(), 2);
    }

    #[test]
    fn an_argument_libpam_could_not_have_passed_is_refused() {
        assert_eq!(arguments(&strings(&["cu\0e"]), b"Touch"), None);
    }

    #[test]
    fn the_cue_is_english_without_a_catalog() {
        assert_eq!(tr(c"Touch your security key"), c"Touch your security key");
    }
}
