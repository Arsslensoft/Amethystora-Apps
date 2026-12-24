//! zxcvbn 4.4.2's guess estimation (`scoring.js`): the guesses of each kind of match and `most_guessable_match_sequence`, the
//! search for the cheapest way to cover the password with matches. Feedback and crack times are not here (contract §5).
//!
//! The JavaScript returns the best sequence as well; the result here is only its guesses, which is all the contract uses
//! (the guesses are the least of the last position's, and the sequence only unwinds to them).

use super::matching::{Kind, Match, Matcher};
use std::collections::BTreeMap;

/// The year dates and recent years are measured from, fixed so that every client and every run agree (zxcvbn reads the clock)
pub const REFERENCE_YEAR: i64 = 2026;

const BRUTEFORCE_CARDINALITY: f64 = 10.0;
const MIN_GUESSES_BEFORE_GROWING_SEQUENCE: f64 = 10000.0;
const MIN_SUBMATCH_GUESSES_SINGLE_CHAR: f64 = 10.0;
const MIN_SUBMATCH_GUESSES_MULTI_CHAR: f64 = 50.0;
const MIN_YEAR_SPACE: i64 = 20;

fn n_ck(n: f64, k: f64) -> f64 {
    let (mut n, k) = (n, k);
    if k > n {
        return 0.0;
    }
    if k == 0.0 {
        return 1.0;
    }
    let mut r = 1.0;
    let mut d = 1.0;
    while d <= k {
        r *= n;
        r /= d;
        n -= 1.0;
        d += 1.0;
    }
    r
}

fn factorial(n: usize) -> f64 {
    let mut f = 1.0;
    for i in 2..=n {
        f *= i as f64;
    }
    f
}

pub fn log10(n: f64) -> f64 {
    n.ln() / 10f64.ln()
}

/// What each position's best covering is: for each number of matches, its guesses, and what is needed to extend it
struct Cell {
    g: f64,
    pi: f64,
    bruteforce: bool,
}

/// The guesses of the cheapest covering of `password` by `matches`
pub fn most_guessable_guesses(matcher: &Matcher, password: &[u16], mut matches: Vec<Match>) -> f64 {
    let n = password.len();
    if n == 0 {
        return 1.0;
    }
    let mut by_j: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (index, m) in matches.iter().enumerate() {
        if m.j < n {
            by_j[m.j].push(index);
        }
    }
    for list in &mut by_j {
        list.sort_by_key(|&index| matches[index].i);
    }
    // optimal[k][l]: the covering of 0..=k by l matches with the fewest guesses
    let mut optimal: Vec<BTreeMap<usize, Cell>> = (0..n).map(|_| BTreeMap::new()).collect();

    // `update(m, l)`: `m` ends at `m.j` as the `l`th match of a covering
    fn update(optimal: &mut [BTreeMap<usize, Cell>], i: usize, k: usize, estimate: f64, bruteforce: bool, l: usize) {
        let mut pi = estimate;
        if l > 1 {
            match i.checked_sub(1).and_then(|before| optimal[before].get(&(l - 1))) {
                Some(cell) => pi *= cell.pi,
                None => return,
            }
        }
        let mut g = factorial(l) * pi;
        g += MIN_GUESSES_BEFORE_GROWING_SEQUENCE.powf((l - 1) as f64);
        for (&competing_l, competing) in &optimal[k] {
            if competing_l > l {
                continue;
            }
            if competing.g <= g {
                return;
            }
        }
        optimal[k].insert(l, Cell { g, pi, bruteforce });
    }

    for (k, ending) in by_j.iter().enumerate().take(n) {
        for &index in ending {
            let (i, estimate) = {
                let m = &mut matches[index];
                (m.i, estimate_guesses(matcher, m, n))
            };
            if i > 0 {
                let ls: Vec<usize> = optimal[i - 1].keys().copied().collect();
                for l in ls {
                    update(&mut optimal, i, k, estimate, false, l + 1);
                }
            } else {
                update(&mut optimal, i, k, estimate, false, 1);
            }
        }
        // bruteforce_update(k): the token from i to k, as a match of its own
        update(&mut optimal, 0, k, bruteforce_estimate(k + 1, n), true, 1);
        for i in 1..=k {
            let estimate = bruteforce_estimate(k - i + 1, n);
            let ls: Vec<usize> = optimal[i - 1].iter().filter(|(_, cell)| !cell.bruteforce).map(|(&l, _)| l).collect();
            for l in ls {
                update(&mut optimal, i, k, estimate, true, l + 1);
            }
        }
    }

    // unwind: the covering with the fewest guesses, the smallest number of matches on a tie
    let mut guesses = f64::INFINITY;
    for cell in optimal[n - 1].values() {
        if cell.g < guesses {
            guesses = cell.g;
        }
    }
    guesses
}

/// A bruteforce match's guesses, as `estimate_guesses` makes them
fn bruteforce_estimate(token_len: usize, password_len: usize) -> f64 {
    let mut guesses = BRUTEFORCE_CARDINALITY.powf(token_len as f64);
    if guesses.is_infinite() {
        guesses = f64::MAX;
    }
    let floor = if token_len == 1 { MIN_SUBMATCH_GUESSES_SINGLE_CHAR + 1.0 } else { MIN_SUBMATCH_GUESSES_MULTI_CHAR + 1.0 };
    let guesses = guesses.max(floor);
    guesses.max(min_guesses(token_len, password_len))
}

fn min_guesses(token_len: usize, password_len: usize) -> f64 {
    if token_len < password_len {
        if token_len == 1 { MIN_SUBMATCH_GUESSES_SINGLE_CHAR } else { MIN_SUBMATCH_GUESSES_MULTI_CHAR }
    } else {
        1.0
    }
}

pub fn estimate_guesses(matcher: &Matcher, m: &mut Match, password_len: usize) -> f64 {
    if let Some(guesses) = m.guesses {
        return guesses;
    }
    let guesses = match &m.kind {
        Kind::Dictionary { rank, reversed, l33t, sub, .. } => {
            let base = *rank as f64;
            let uppercase = uppercase_variations(&m.token);
            let l33t_variations = if *l33t { l33t_variations(&m.token, sub) } else { 1.0 };
            base * uppercase * l33t_variations * if *reversed { 2.0 } else { 1.0 }
        }
        Kind::Spatial { keyboard, turns, shifted_count } => spatial_guesses(matcher, m.token.len(), *keyboard, *turns, *shifted_count),
        Kind::Repeat { base_guesses, repeat_count } => base_guesses * repeat_count,
        Kind::Sequence { ascending } => sequence_guesses(&m.token, *ascending),
        Kind::RecentYear { year } => (year - REFERENCE_YEAR).abs().max(MIN_YEAR_SPACE) as f64,
        Kind::Date { year, separator } => {
            let year_space = (year - REFERENCE_YEAR).abs().max(MIN_YEAR_SPACE);
            let guesses = year_space as f64 * 365.0;
            if *separator { guesses * 4.0 } else { guesses }
        }
    };
    let guesses = guesses.max(min_guesses(m.token.len(), password_len));
    m.guesses = Some(guesses);
    guesses
}

fn sequence_guesses(token: &[u16], ascending: bool) -> f64 {
    let first = token.first().copied().unwrap_or(0);
    let is = |c: char| first == c as u16;
    let mut base = if ['a', 'A', 'z', 'Z', '0', '1', '9'].iter().any(|&c| is(c)) {
        4.0
    } else if (b'0' as u16..=b'9' as u16).contains(&first) {
        10.0
    } else {
        26.0
    };
    if !ascending {
        base *= 2.0;
    }
    base * token.len() as f64
}

fn spatial_guesses(matcher: &Matcher, token_len: usize, keyboard: bool, turns: u32, shifted_count: u32) -> f64 {
    let (s, d) = if keyboard {
        (matcher.data.keyboard_starting_positions, matcher.data.keyboard_average_degree)
    } else {
        (matcher.data.keypad_starting_positions, matcher.data.keypad_average_degree)
    };
    let mut guesses = 0.0;
    let l = token_len;
    let t = turns as usize;
    for i in 2..=l {
        let possible_turns = t.min(i - 1);
        for j in 1..=possible_turns {
            guesses += n_ck((i - 1) as f64, (j - 1) as f64) * s * d.powf(j as f64);
        }
    }
    if shifted_count > 0 {
        let s_count = shifted_count as usize;
        let unshifted = token_len.saturating_sub(s_count);
        if unshifted == 0 {
            guesses *= 2.0;
        } else {
            let mut shifted_variations = 0.0;
            for i in 1..=s_count.min(unshifted) {
                shifted_variations += n_ck((s_count + unshifted) as f64, i as f64);
            }
            guesses *= shifted_variations;
        }
    }
    guesses
}

fn is_upper(c: u16) -> bool {
    (b'A' as u16..=b'Z' as u16).contains(&c)
}

fn is_lower(c: u16) -> bool {
    (b'a' as u16..=b'z' as u16).contains(&c)
}

fn uppercase_variations(word: &[u16]) -> f64 {
    // ALL_LOWER, /^[^A-Z]+$/, or a word that is its own lower case
    let all_lower = !word.is_empty() && !word.iter().any(|&c| is_upper(c));
    if all_lower || super::matching::js_lower(word) == word {
        return 1.0;
    }
    let len = word.len();
    // START_UPPER /^[A-Z][^A-Z]+$/, END_UPPER /^[^A-Z]+[A-Z]$/, ALL_UPPER /^[^a-z]+$/
    let start_upper = len >= 2 && is_upper(word[0]) && !word[1..].iter().any(|&c| is_upper(c));
    let end_upper = len >= 2 && is_upper(word[len - 1]) && !word[..len - 1].iter().any(|&c| is_upper(c));
    let all_upper = len >= 1 && !word.iter().any(|&c| is_lower(c));
    if start_upper || end_upper || all_upper {
        return 2.0;
    }
    let upper = word.iter().filter(|&&c| is_upper(c)).count();
    let lower = word.iter().filter(|&&c| is_lower(c)).count();
    let mut variations = 0.0;
    for i in 1..=upper.min(lower) {
        variations += n_ck((upper + lower) as f64, i as f64);
    }
    variations
}

fn l33t_variations(token: &[u16], sub: &[(u16, u16)]) -> f64 {
    let mut variations = 1.0;
    let chars = super::matching::js_lower(token);
    for &(subbed, unsubbed) in sub {
        let s = chars.iter().filter(|&&c| c == subbed).count();
        let u = chars.iter().filter(|&&c| c == unsubbed).count();
        if s == 0 || u == 0 {
            variations *= 2.0;
        } else {
            let p = u.min(s);
            let mut possibilities = 0.0;
            for i in 1..=p {
                possibilities += n_ck((u + s) as f64, i as f64);
            }
            variations *= possibilities;
        }
    }
    variations
}
