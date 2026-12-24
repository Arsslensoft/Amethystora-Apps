//! Password strength (contract §5, plan 3): zxcvbn 4.4.2's guess estimation ported, as every Kemlock client has it, held to
//! `tests/vectors/reports/strength.json`, which zxcvbn's own JavaScript made over the same data.
//!
//! The estimator works on UTF-16 code units, as the JavaScript does, and lower-cases as JavaScript's `toLowerCase` does. The
//! matchers and the search are `matching` and `scoring`; the data is `data`.

mod data;
mod matching;
mod scoring;

pub use data::{STRENGTH_DATA_JSON, StrengthData};
pub use scoring::REFERENCE_YEAR;

use data::Dict;
use zeroize::Zeroizing;
use matching::{Matcher, js_lower};

/// A password is cut to its first 100 code points before matching
pub const MAX_PASSWORD_CODE_POINTS: usize = 100;
/// At most 20 words of the user's own are used, each cut to 100 code points
pub const MAX_USER_INPUTS: usize = 20;
pub const MAX_USER_INPUT_CODE_POINTS: usize = 100;

/// What the estimate says
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Strength {
    /// 0 to 4, by zxcvbn's thresholds on the guesses
    pub score: u8,
    /// The base 10 logarithm of the guesses, to 2 decimals
    pub guesses_log10: f64,
}

fn score_of(guesses: f64) -> u8 {
    if guesses < 1e3 + 5.0 {
        0
    } else if guesses < 1e6 + 5.0 {
        1
    } else if guesses < 1e8 + 5.0 {
        2
    } else if guesses < 1e10 + 5.0 {
        3
    } else {
        4
    }
}

/// The first `code_points` of `text` as UTF-16 code units. The copy of a password is the caller's to wipe, and the text it goes by is
/// wiped here.
fn cut(text: &str, code_points: usize) -> Vec<u16> {
    let kept: Zeroizing<String> = Zeroizing::new(text.chars().take(code_points).collect());
    kept.encode_utf16().collect()
}

/// The strength of `password`. `user_inputs` are words the person's own (name, user name, site) that a guess would start
/// from: the first 20 count, in order, so that the earlier ones rank higher.
pub fn strength<S: AsRef<str>>(password: &str, user_inputs: &[S]) -> Strength {
    strength_with(data::data(), password, user_inputs)
}

/// As `strength`, with data other than the bundled one
pub fn strength_with<S: AsRef<str>>(data: &StrengthData, password: &str, user_inputs: &[S]) -> Strength {
    let password = Zeroizing::new(cut(password, MAX_PASSWORD_CODE_POINTS));
    let user = Dict::ranked(user_inputs.iter().take(MAX_USER_INPUTS).map(|w| js_lower(&cut(w.as_ref(), MAX_USER_INPUT_CODE_POINTS))));
    let matcher = Matcher { data, user };
    let matches = if password.is_empty() { Vec::new() } else { matcher.omnimatch(&password) };
    let guesses = scoring::most_guessable_guesses(&matcher, &password, matches);
    let log10 = scoring::log10(guesses);
    Strength { score: score_of(guesses), guesses_log10: (log10 * 100.0).round() / 100.0 }
}
