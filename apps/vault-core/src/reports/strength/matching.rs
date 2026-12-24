//! zxcvbn 4.4.2's matchers (`matching.js`), on UTF-16 code units as the JavaScript works: dictionary, reversed dictionary,
//! l33t, spatial, repeat, sequence, regex (recent year) and date. The order matches are made in, the stable sorts and the
//! places the JavaScript's loops and objects decide a result are kept, so that the same input finds the same matches.

use super::data::{Dict, Graph, StrengthData};
use super::scoring;
use std::collections::HashSet;
use zeroize::{Zeroize, Zeroizing};

pub type Units = Vec<u16>;

/// `a..b` of `v`, as JavaScript's `slice` clamps it
pub fn slice(v: &[u16], a: usize, b: usize) -> &[u16] {
    let b = b.min(v.len());
    let a = a.min(b);
    &v[a..b]
}

/// JavaScript's `toLowerCase` of a string of code units: full Unicode case mapping, with the final sigma, and a lone surrogate
/// left as it is
pub fn js_lower(units: &[u16]) -> Units {
    if units.iter().all(|&u| u < 0x80) {
        return units.iter().map(|&u| (u as u8).to_ascii_lowercase() as u16).collect();
    }
    // The text of a password is wiped where it stands: `clear` leaves it behind
    fn flush(run: &mut Zeroizing<String>, out: &mut Units) {
        if !run.is_empty() {
            let lowered = Zeroizing::new(run.to_lowercase());
            out.extend(lowered.encode_utf16());
            run.zeroize();
        }
    }
    let mut out = Vec::with_capacity(units.len());
    let mut run = Zeroizing::new(String::new());
    for decoded in char::decode_utf16(units.iter().copied()) {
        match decoded {
            Ok(c) => run.push(c),
            Err(lone) => {
                flush(&mut run, &mut out);
                out.push(lone.unpaired_surrogate());
            }
        }
    }
    flush(&mut run, &mut out);
    out
}

fn u(c: char) -> u16 {
    c as u16
}

fn is_digit(c: u16) -> bool {
    (u('0')..=u('9')).contains(&c)
}

/// What a regular expression's `.` does not match
fn is_line_terminator(c: u16) -> bool {
    matches!(c, 0x0a | 0x0d | 0x2028 | 0x2029)
}

/// What `\s` matches in JavaScript
fn is_space(c: u16) -> bool {
    matches!(c, 0x09..=0x0d | 0x20 | 0xa0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000 | 0xfeff)
}

#[derive(Clone, Debug)]
pub enum Kind {
    Dictionary { matched_word: Units, rank: u32, reversed: bool, l33t: bool, sub: Vec<(u16, u16)> },
    Spatial { keyboard: bool, turns: u32, shifted_count: u32 },
    Repeat { base_guesses: f64, repeat_count: f64 },
    Sequence { ascending: bool },
    RecentYear { year: i64 },
    Date { year: i64, separator: bool },
}

/// A pattern found in the password, from `i` to `j` inclusive
#[derive(Clone, Debug)]
pub struct Match {
    pub i: usize,
    pub j: usize,
    pub token: Units,
    /// Worked out by the scoring once, as zxcvbn keeps it on the match
    pub guesses: Option<f64>,
    pub kind: Kind,
}

impl Drop for Match {
    /// The token is the password's own text, and a dictionary match holds the word it matched: both are wiped where they stand
    fn drop(&mut self) {
        self.token.zeroize();
        if let Kind::Dictionary { matched_word, sub, .. } = &mut self.kind {
            matched_word.zeroize();
            sub.zeroize();
        }
    }
}

impl Match {
    fn new(i: usize, j: usize, token: Units, kind: Kind) -> Match {
        Match { i, j, token, guesses: None, kind }
    }
}

/// zxcvbn's `sorted`: by `i`, then `j`; the sort is stable, as V8's is
pub fn sorted(mut matches: Vec<Match>) -> Vec<Match> {
    matches.sort_by(|a, b| a.i.cmp(&b.i).then(a.j.cmp(&b.j)));
    matches
}

/// `L33T_TABLE`, in the object's order
const L33T_TABLE: [(char, &str); 12] = [
    ('a', "4@"),
    ('b', "8"),
    ('c', "({[<"),
    ('e', "3"),
    ('g', "69"),
    ('i', "1!|"),
    ('l', "1|7"),
    ('o', "0"),
    ('s', "$5"),
    ('t', "+7"),
    ('x', "%"),
    ('z', "2"),
];

const SHIFTED: &str = "~!@#$%^&*()_+QWERTYUIOP{}|ASDFGHJKL:\"ZXCVBNM<>?";

const DATE_MAX_YEAR: i64 = 2050;
const DATE_MIN_YEAR: i64 = 1000;
const MAX_DELTA: i32 = 5;

/// The data and the user's own words (the login's name, user name and sites), searched last, as zxcvbn's `user_inputs` is
pub struct Matcher<'a> {
    pub data: &'a StrengthData,
    pub user: Dict,
}

impl<'a> Matcher<'a> {
    fn dicts(&self) -> impl Iterator<Item = &Dict> {
        self.data.dicts.iter().chain(std::iter::once(&self.user))
    }

    pub fn omnimatch(&self, password: &[u16]) -> Vec<Match> {
        let mut matches = Vec::new();
        matches.extend(self.dictionary_match(password));
        matches.extend(self.reverse_dictionary_match(password));
        matches.extend(self.l33t_match(password));
        matches.extend(self.spatial_match(password));
        matches.extend(self.repeat_match(password));
        matches.extend(sequence_match(password));
        matches.extend(regex_match(password));
        matches.extend(date_match(password));
        sorted(matches)
    }

    pub fn dictionary_match(&self, password: &[u16]) -> Vec<Match> {
        let len = password.len();
        let lower = Zeroizing::new(js_lower(password));
        let mut matches = Vec::new();
        for dict in self.dicts() {
            if dict.words.is_empty() {
                continue;
            }
            for i in 0..len {
                for j in i..len {
                    let word = slice(&lower, i, j + 1);
                    if word.len() > dict.max_len {
                        break;
                    }
                    if word.is_empty() {
                        continue;
                    }
                    if let Some(&rank) = dict.words.get(word) {
                        matches.push(Match::new(
                            i,
                            j,
                            slice(password, i, j + 1).to_vec(),
                            Kind::Dictionary { matched_word: word.to_vec(), rank, reversed: false, l33t: false, sub: Vec::new() },
                        ));
                    }
                }
            }
        }
        sorted(matches)
    }

    pub fn reverse_dictionary_match(&self, password: &[u16]) -> Vec<Match> {
        let len = password.len();
        let reversed: Zeroizing<Units> = Zeroizing::new(password.iter().rev().copied().collect());
        let mut matches = self.dictionary_match(&reversed);
        for m in &mut matches {
            m.token.reverse();
            if let Kind::Dictionary { reversed, .. } = &mut m.kind {
                *reversed = true;
            }
            let (i, j) = (len - 1 - m.j, len - 1 - m.i);
            m.i = i;
            m.j = j;
        }
        sorted(matches)
    }

    pub fn l33t_match(&self, password: &[u16]) -> Vec<Match> {
        let mut matches = Vec::new();
        for sub in enumerate_l33t_subs(&relevant_l33t_subtable(password)) {
            if sub.is_empty() {
                break;
            }
            let subbed_password: Zeroizing<Units> = Zeroizing::new(password.iter().map(|c| sub.iter().find(|(l, _)| l == c).map_or(*c, |(_, letter)| *letter)).collect());
            for mut m in self.dictionary_match(&subbed_password) {
                let mut token = Zeroizing::new(slice(password, m.i, m.j + 1).to_vec());
                let Kind::Dictionary { matched_word, .. } = &m.kind else { continue };
                if *Zeroizing::new(js_lower(&token)) == *matched_word {
                    continue;
                }
                let match_sub: Vec<(u16, u16)> = sub.iter().filter(|(subbed, _)| token.contains(subbed)).copied().collect();
                if let Kind::Dictionary { l33t, sub, .. } = &mut m.kind {
                    *l33t = true;
                    *sub = match_sub;
                }
                // What the match held (the substituted text) is wiped, not just dropped
                m.token.zeroize();
                m.token = std::mem::take(&mut *token);
                matches.push(m);
            }
        }
        sorted(matches.into_iter().filter(|m| m.token.len() > 1).collect())
    }

    pub fn spatial_match(&self, password: &[u16]) -> Vec<Match> {
        let mut matches = Vec::new();
        for graph in &self.data.graphs {
            matches.extend(spatial_match_helper(password, graph));
        }
        sorted(matches)
    }

    pub fn repeat_match(&self, password: &[u16]) -> Vec<Match> {
        let mut matches = Vec::new();
        let mut last_index = 0;
        while last_index < password.len() {
            let Some(found) = find_repeat(password, last_index) else { break };
            let (total, base_len) = if found.greedy_total > found.lazy_total {
                (found.greedy_total, anchored_base_len(&password[found.start..found.start + found.greedy_total]))
            } else {
                (found.lazy_total, found.lazy_base)
            };
            let i = found.start;
            let j = i + total - 1;
            let base_token = Zeroizing::new(password[i..i + base_len].to_vec());
            let base_guesses = scoring::most_guessable_guesses(self, &base_token, self.omnimatch(&base_token));
            matches.push(Match::new(
                i,
                j,
                password[i..=j].to_vec(),
                Kind::Repeat { base_guesses, repeat_count: (total / base_len) as f64 },
            ));
            last_index = j + 1;
        }
        matches
    }
}

/// What the table has for the characters the password has: letter and its substitutes in it
fn relevant_l33t_subtable(password: &[u16]) -> Vec<(u16, Vec<u16>)> {
    let chars: HashSet<u16> = password.iter().copied().collect();
    let mut table = Vec::new();
    for (letter, subs) in L33T_TABLE {
        let relevant: Vec<u16> = subs.chars().map(u).filter(|c| chars.contains(c)).collect();
        if !relevant.is_empty() {
            table.push((u(letter), relevant));
        }
    }
    table
}

/// Every way the substitutes can stand for letters, each as pairs (substitute, letter), as zxcvbn builds them, including the
/// order, which decides the order of the matches before the stable sort
fn enumerate_l33t_subs(table: &[(u16, Vec<u16>)]) -> Vec<Vec<(u16, u16)>> {
    let mut subs: Vec<Vec<(u16, u16)>> = vec![Vec::new()];
    for (first_key, l33t_chars) in table {
        let mut next_subs: Vec<Vec<(u16, u16)>> = Vec::new();
        for &l33t_chr in l33t_chars {
            for sub in &subs {
                match sub.iter().position(|(c, _)| *c == l33t_chr) {
                    None => {
                        let mut extension = sub.clone();
                        extension.push((l33t_chr, *first_key));
                        next_subs.push(extension);
                    }
                    Some(dup) => {
                        let mut alternative = sub.clone();
                        alternative.remove(dup);
                        alternative.push((l33t_chr, *first_key));
                        next_subs.push(sub.clone());
                        next_subs.push(alternative);
                    }
                }
            }
        }
        // dedup: two subs are one when they hold the same pairs
        let mut members: HashSet<Vec<(u16, u16)>> = HashSet::new();
        let mut deduped = Vec::new();
        for sub in next_subs {
            let mut label = sub.clone();
            label.sort_unstable();
            if members.insert(label) {
                deduped.push(sub);
            }
        }
        subs = deduped;
    }
    // A JavaScript object lists its integer-like keys first, ascending, and the others in the order they were added
    subs.into_iter()
        .map(|sub| {
            let mut digits: Vec<(u16, u16)> = sub.iter().filter(|(c, _)| is_digit(*c)).copied().collect();
            digits.sort_by_key(|(c, _)| *c);
            digits.extend(sub.iter().filter(|(c, _)| !is_digit(*c)).copied());
            digits
        })
        .collect()
}

fn spatial_match_helper(password: &[u16], graph: &Graph) -> Vec<Match> {
    let keyboard = graph.name == "qwerty" || graph.name == "dvorak";
    let shifted: Vec<u16> = SHIFTED.encode_utf16().collect();
    let mut matches = Vec::new();
    let mut i = 0;
    while i + 1 < password.len() {
        let mut j = i + 1;
        let mut last_direction: Option<i32> = None;
        let mut turns: u32 = 0;
        let mut shifted_count: u32 = if keyboard && shifted.contains(&password[i]) { 1 } else { 0 };
        loop {
            let prev_char = password[j - 1];
            let mut found = false;
            let adjacents: &[Option<Units>] = graph.keys.get(&prev_char).map(|v| v.as_slice()).unwrap_or(&[]);
            if j < password.len() {
                let cur_char = password[j];
                let mut cur_direction: i32 = -1;
                for adj in adjacents {
                    cur_direction += 1;
                    let Some(adj) = adj else { continue };
                    if let Some(at) = adj.iter().position(|c| *c == cur_char) {
                        found = true;
                        if at == 1 {
                            shifted_count += 1;
                        }
                        if last_direction != Some(cur_direction) {
                            turns += 1;
                            last_direction = Some(cur_direction);
                        }
                        break;
                    }
                }
            }
            if found {
                j += 1;
            } else {
                if j - i > 2 {
                    matches.push(Match::new(i, j - 1, password[i..j].to_vec(), Kind::Spatial { keyboard, turns, shifted_count }));
                }
                i = j;
                break;
            }
        }
    }
    matches
}

/// What `/(.+)\1+/g` and `/(.+?)\1+/g` find at the first place either does: where, and how long each match is (the greedy one
/// takes the longest group that repeats, the lazy one the shortest, each then taking every repeat)
struct Repeat {
    start: usize,
    greedy_total: usize,
    lazy_total: usize,
    lazy_base: usize,
}

fn find_repeat(password: &[u16], from: usize) -> Option<Repeat> {
    let len = password.len();
    for start in from..len {
        if is_line_terminator(password[start]) {
            continue;
        }
        // The group is made of characters `.` matches, and at least one copy of it follows
        let mut run = 0;
        while start + run < len && !is_line_terminator(password[start + run]) {
            run += 1;
        }
        let longest = run.min((len - start) / 2);
        let total_for = |group: usize| -> Option<usize> {
            let unit = &password[start..start + group];
            if start + 2 * group > len || &password[start + group..start + 2 * group] != unit {
                return None;
            }
            let mut end = start + 2 * group;
            while end + group <= len && &password[end..end + group] == unit {
                end += group;
            }
            Some(end - start)
        };
        let lazy = (1..=longest).find_map(|group| total_for(group).map(|total| (group, total)));
        let Some((lazy_base, lazy_total)) = lazy else { continue };
        let greedy_total = (1..=longest).rev().find_map(&total_for).unwrap_or(lazy_total);
        return Some(Repeat { start, greedy_total, lazy_total, lazy_base });
    }
    None
}

/// `/^(.+?)\1+$/` on a match: the shortest group the whole of it is made of
fn anchored_base_len(token: &[u16]) -> usize {
    let len = token.len();
    for group in 1..=len / 2 {
        if len.is_multiple_of(group) && token.chunks(group).all(|chunk| chunk == &token[..group]) {
            return group;
        }
    }
    len
}

pub fn sequence_match(password: &[u16]) -> Vec<Match> {
    let len = password.len();
    let mut result = Vec::new();
    if len < 2 {
        return result;
    }
    let mut update = |i: usize, j: usize, delta: i32| {
        if (j - i > 1 || delta.abs() == 1) && (1..=MAX_DELTA).contains(&delta.abs()) {
            result.push(Match::new(i, j, password[i..=j].to_vec(), Kind::Sequence { ascending: delta > 0 }));
        }
    };
    let mut i = 0;
    let mut last_delta: Option<i32> = None;
    for k in 1..len {
        let delta = password[k] as i32 - password[k - 1] as i32;
        let last = *last_delta.get_or_insert(delta);
        if delta == last {
            continue;
        }
        let j = k - 1;
        update(i, j, last);
        i = j;
        last_delta = Some(delta);
    }
    update(i, len - 1, last_delta.unwrap_or(0));
    result
}

/// `recent_year`, `/19\d\d|200\d|201\d/g`
pub fn regex_match(password: &[u16]) -> Vec<Match> {
    let mut matches = Vec::new();
    let mut i = 0;
    while i + 4 <= password.len() {
        let w = &password[i..i + 4];
        let digits = |range: std::ops::Range<usize>| w[range].iter().all(|c| is_digit(*c));
        let hit = (w[0] == u('1') && w[1] == u('9') && digits(2..4))
            || (w[0] == u('2') && w[1] == u('0') && w[2] == u('0') && digits(3..4))
            || (w[0] == u('2') && w[1] == u('0') && w[2] == u('1') && digits(3..4));
        if hit {
            let year = w.iter().fold(0i64, |acc, c| acc * 10 + (*c - u('0')) as i64);
            matches.push(Match::new(i, i + 3, w.to_vec(), Kind::RecentYear { year }));
            i += 4;
        } else {
            i += 1;
        }
    }
    matches
}

fn parse_int(digits: &[u16]) -> i64 {
    digits.iter().fold(0i64, |acc, c| acc * 10 + (*c - u('0')) as i64)
}

/// `/^(\d{1,4})([\s\/\\_.-])(\d{1,2})\2(\d{1,4})$/`: the three numbers and the separator
fn date_with_separator(token: &[u16]) -> Option<([i64; 3], u16)> {
    let first_end = token.iter().position(|c| !is_digit(*c))?;
    if !(1..=4).contains(&first_end) {
        return None;
    }
    let separator = token[first_end];
    if !(is_space(separator) || [u('/'), u('\\'), u('_'), u('.'), u('-')].contains(&separator)) {
        return None;
    }
    let rest = &token[first_end + 1..];
    let second_len = rest.iter().position(|c| !is_digit(*c))?;
    if !(1..=2).contains(&second_len) || rest[second_len] != separator {
        return None;
    }
    let last = &rest[second_len + 1..];
    if !(1..=4).contains(&last.len()) || !last.iter().all(|c| is_digit(*c)) {
        return None;
    }
    Some(([parse_int(&token[..first_end]), parse_int(&rest[..second_len]), parse_int(last)], separator))
}

pub fn date_match(password: &[u16]) -> Vec<Match> {
    let len = password.len();
    let mut matches: Vec<Match> = Vec::new();
    if len >= 4 {
        for i in 0..=len - 4 {
            for j in i + 3..=i + 7 {
                if j >= len {
                    break;
                }
                let token = &password[i..=j];
                if !token.iter().all(|c| is_digit(*c)) {
                    continue;
                }
                let splits: &[(usize, usize)] = match token.len() {
                    4 => &[(1, 2), (2, 3)],
                    5 => &[(1, 3), (2, 3)],
                    6 => &[(1, 2), (2, 4), (4, 5)],
                    7 => &[(1, 3), (2, 3), (4, 5), (4, 6)],
                    _ => &[(2, 4), (4, 6)],
                };
                let mut candidates = Vec::new();
                for &(k, l) in splits {
                    let ints = [parse_int(&token[..k]), parse_int(&token[k..l]), parse_int(&token[l..])];
                    if let Some(year) = map_ints_to_year(ints) {
                        candidates.push(year);
                    }
                }
                if candidates.is_empty() {
                    continue;
                }
                let metric = |year: i64| (year - scoring::REFERENCE_YEAR).abs();
                let mut best = candidates[0];
                let mut min_distance = metric(best);
                for &candidate in &candidates[1..] {
                    let distance = metric(candidate);
                    if distance < min_distance {
                        best = candidate;
                        min_distance = distance;
                    }
                }
                matches.push(Match::new(i, j, token.to_vec(), Kind::Date { year: best, separator: false }));
            }
        }
    }
    if len >= 6 {
        for i in 0..=len - 6 {
            for j in i + 5..=i + 9 {
                if j >= len {
                    break;
                }
                let token = &password[i..=j];
                let Some((ints, _separator)) = date_with_separator(token) else { continue };
                let Some(year) = map_ints_to_year(ints) else { continue };
                matches.push(Match::new(i, j, token.to_vec(), Kind::Date { year, separator: true }));
            }
        }
    }
    let spans: Vec<(usize, usize)> = matches.iter().map(|m| (m.i, m.j)).collect();
    let kept = matches
        .into_iter()
        .enumerate()
        .filter(|(index, m)| !spans.iter().enumerate().any(|(other, (oi, oj))| other != *index && *oi <= m.i && *oj >= m.j))
        .map(|(_, m)| m)
        .collect();
    sorted(kept)
}

/// zxcvbn's `map_ints_to_dmy`, of which only the year is used: the day and the month decide whether there is a date at all
fn map_ints_to_year(ints: [i64; 3]) -> Option<i64> {
    if ints[1] > 31 || ints[1] <= 0 {
        return None;
    }
    let (mut over_12, mut over_31, mut under_1) = (0, 0, 0);
    for int in ints {
        if (99 < int && int < DATE_MIN_YEAR) || int > DATE_MAX_YEAR {
            return None;
        }
        if int > 31 {
            over_31 += 1;
        }
        if int > 12 {
            over_12 += 1;
        }
        if int <= 0 {
            under_1 += 1;
        }
    }
    if over_31 >= 2 || over_12 == 3 || under_1 >= 2 {
        return None;
    }
    let splits = [(ints[2], [ints[0], ints[1]]), (ints[0], [ints[1], ints[2]])];
    for (y, rest) in splits {
        if (DATE_MIN_YEAR..=DATE_MAX_YEAR).contains(&y) {
            return map_ints_to_dm(rest).map(|_| y);
        }
    }
    for (y, rest) in splits {
        if map_ints_to_dm(rest).is_some() {
            return Some(two_to_four_digit_year(y));
        }
    }
    None
}

/// (day, month)
fn map_ints_to_dm(ints: [i64; 2]) -> Option<(i64, i64)> {
    for (d, m) in [(ints[0], ints[1]), (ints[1], ints[0])] {
        if (1..=31).contains(&d) && (1..=12).contains(&m) {
            return Some((d, m));
        }
    }
    None
}

fn two_to_four_digit_year(year: i64) -> i64 {
    if year > 99 {
        year
    } else if year > 50 {
        year + 1900
    } else {
        year + 2000
    }
}
