//! What the module answers, once the prompt has come back and every factor's child has been stopped. Kept apart from the
//! processes and the conversation so that the tests can hold each case to it.

use crate::setup::Setup;
use crate::tr;

/// How the password prompt came back
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prompt {
    /// With what was typed
    Answered,
    /// With no answer: the dialog was closed, or a factor's child interrupted it
    Failed,
    /// Never asked, because a factor succeeded before the prompt went out
    NotAsked,
}

/// The module's verdict, which polkit-1's control for its line turns into the stack's next step
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A finger or a key matched: `success=done`
    Success,
    /// A password was typed: handed on as PAM_AUTHTOK, and `ignore=ignore` lets pam_unix check it
    CheckPassword,
    /// Neither: `default=bad`, so that faillock counts it as system-auth would count a closed prompt
    ConversationFailed,
}

/// A factor that succeeded wins over anything typed, which is then dropped
pub fn decide(factor_succeeded: bool, prompt: Prompt) -> Verdict {
    match (factor_succeeded, prompt) {
        (true, _) => Verdict::Success,
        (false, Prompt::Answered) => Verdict::CheckPassword,
        (false, Prompt::Failed | Prompt::NotAsked) => Verdict::ConversationFailed,
    }
}

/// The line above the password prompt, naming only the factors still waiting, or none when only the password is left; in
/// the system's language
pub fn cue(fingerprint: bool, security_key: bool) -> Option<&'static std::ffi::CStr> {
    match (fingerprint, security_key) {
        (true, true) => Some(tr(
            c"Use your fingerprint or security key, or type your password",
        )),
        (true, false) => Some(tr(c"Use your fingerprint, or type your password")),
        (false, true) => Some(tr(c"Use your security key, or type your password")),
        (false, false) => None,
    }
}

/// The factors a setup turns on, in system-auth's order
pub fn factors(setup: &Setup) -> Vec<(Factor, &[String])> {
    let mut on = Vec::new();
    if let Some(args) = &setup.fingerprint {
        on.push((Factor::Fingerprint, args.as_slice()));
    }
    if let Some(args) = &setup.security_key {
        on.push((Factor::SecurityKey, args.as_slice()));
    }
    on
}

/// A factor the module runs beside the password, and the module that checks it, always from the system's own folder
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Factor {
    Fingerprint,
    SecurityKey,
}

impl Factor {
    pub fn module(self) -> &'static std::ffi::CStr {
        match self {
            Factor::Fingerprint => c"/usr/lib64/security/pam_fprintd.so",
            Factor::SecurityKey => c"/usr/lib64/security/pam_u2f.so",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_factor_wins_over_the_password() {
        for prompt in [Prompt::Answered, Prompt::Failed, Prompt::NotAsked] {
            assert_eq!(decide(true, prompt), Verdict::Success);
        }
    }

    #[test]
    fn a_typed_password_goes_to_pam_unix() {
        assert_eq!(decide(false, Prompt::Answered), Verdict::CheckPassword);
    }

    #[test]
    fn a_closed_prompt_with_no_factor_fails() {
        assert_eq!(decide(false, Prompt::Failed), Verdict::ConversationFailed);
        assert_eq!(decide(false, Prompt::NotAsked), Verdict::ConversationFailed);
    }

    #[test]
    fn the_cue_names_only_what_is_on() {
        assert_eq!(cue(false, false), None);
        let both = cue(true, true).unwrap().to_str().unwrap();
        assert!(
            both.contains("fingerprint")
                && both.contains("security key")
                && both.contains("password")
        );
        assert!(!cue(true, false).unwrap().to_str().unwrap().contains("key"));
        assert!(
            !cue(false, true)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("fingerprint")
        );
    }

    #[test]
    fn factors_follow_the_setup() {
        let setup = Setup {
            fingerprint: Some(vec!["timeout=10".into()]),
            security_key: None,
            duress_password: false,
        };
        let on = factors(&setup);
        assert_eq!(on.len(), 1);
        assert_eq!(on[0].0, Factor::Fingerprint);
        assert_eq!(on[0].1, ["timeout=10".to_string()]);
        assert!(factors(&Setup::default()).is_empty());
        assert!(
            Factor::SecurityKey
                .module()
                .to_str()
                .unwrap()
                .starts_with("/usr/lib64/security/")
        );
    }
}
