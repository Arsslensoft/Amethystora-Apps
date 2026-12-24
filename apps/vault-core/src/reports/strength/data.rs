//! The estimator's data: `assets/reports/strength_data.json` (format `kemlock-strength-data`, version 1), the ranked lists and
//! the keyboard graphs of zxcvbn 4.4.2 (MIT, Dropbox), read once. The file is byte-identical in every Kemlock client; its
//! SHA-256 is checked by `tests/reports_strength.rs` against the commit of kemlock-core that this tree pins.
//!
//! Words and keys are kept as UTF-16 code units, as the estimator works on them.

use serde::de::{Deserializer, MapAccess, Visitor};
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt;
use std::marker::PhantomData;
use std::sync::OnceLock;

/// The file, as bundled
pub const STRENGTH_DATA_JSON: &str = include_str!("../../../assets/reports/strength_data.json");

/// A JSON object read as its pairs in file order: zxcvbn searches its dictionaries in the order the file has them, and a
/// `HashMap` or a sorted map would lose it
struct Ordered<T>(Vec<(String, T)>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Ordered<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Pairs<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Pairs<T> {
            type Value = Ordered<T>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut pairs = Vec::new();
                while let Some(pair) = map.next_entry::<String, T>()? {
                    pairs.push(pair);
                }
                Ok(Ordered(pairs))
            }
        }
        deserializer.deserialize_map(Pairs(PhantomData))
    }
}

#[derive(Deserialize)]
struct Raw {
    format: String,
    version: u32,
    #[serde(rename = "frequencyLists")]
    frequency_lists: Ordered<Vec<String>>,
    #[serde(rename = "adjacencyGraphs")]
    adjacency_graphs: Ordered<HashMap<String, Vec<Option<String>>>>,
}

/// One ranked list: a word's rank is its place, from 1 (a repeated word takes its last place, as zxcvbn's object does)
pub struct Dict {
    pub words: HashMap<Vec<u16>, u32>,
    /// The longest word, so that the search skips the substrings that cannot be in it
    pub max_len: usize,
}

impl Dict {
    /// The ranks of `words`, in order, from 1
    pub fn ranked<I: IntoIterator<Item = Vec<u16>>>(words: I) -> Dict {
        let mut map = HashMap::new();
        let mut max_len = 0;
        for (index, word) in words.into_iter().enumerate() {
            max_len = max_len.max(word.len());
            map.insert(word, index as u32 + 1);
        }
        Dict { words: map, max_len }
    }
}

/// A keyboard or keypad graph: for each key, its neighbours in each direction (a key and its shifted one in one string), or none
pub struct Graph {
    pub name: String,
    pub keys: HashMap<u16, Vec<Option<Vec<u16>>>>,
}

pub struct StrengthData {
    pub dicts: Vec<Dict>,
    /// In the file's order: qwerty, dvorak, keypad, mac_keypad
    pub graphs: Vec<Graph>,
    /// What zxcvbn works out from the qwerty and the keypad graphs
    pub keyboard_average_degree: f64,
    pub keyboard_starting_positions: f64,
    pub keypad_average_degree: f64,
    pub keypad_starting_positions: f64,
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn average_degree(graph: &Graph) -> f64 {
    if graph.keys.is_empty() {
        return 0.0;
    }
    let total: usize = graph.keys.values().map(|neighbours| neighbours.iter().filter(|n| n.as_ref().is_some_and(|n| !n.is_empty())).count()).sum();
    total as f64 / graph.keys.len() as f64
}

impl StrengthData {
    /// Nothing at all, for the day the bundled file would not parse (a test says it does): the estimator then knows only
    /// bruteforce, repeats, sequences and dates, and never panics
    fn empty() -> StrengthData {
        StrengthData {
            dicts: Vec::new(),
            graphs: Vec::new(),
            keyboard_average_degree: 0.0,
            keyboard_starting_positions: 0.0,
            keypad_average_degree: 0.0,
            keypad_starting_positions: 0.0,
        }
    }

    /// Reads a file of the format; `None` when it is not one
    pub fn parse(json: &str) -> Option<StrengthData> {
        let raw: Raw = serde_json::from_str(json).ok()?;
        if raw.format != "kemlock-strength-data" || raw.version != 1 {
            return None;
        }
        let dicts = raw.frequency_lists.0.into_iter().map(|(_, list)| Dict::ranked(list.iter().map(|w| units(w)))).collect();
        let mut graphs = Vec::new();
        for (name, keys) in raw.adjacency_graphs.0 {
            let mut map = HashMap::new();
            for (key, neighbours) in keys {
                let key = units(&key);
                if key.len() != 1 {
                    continue;
                }
                map.insert(key[0], neighbours.into_iter().map(|n| n.map(|n| units(&n))).collect());
            }
            graphs.push(Graph { name, keys: map });
        }
        let by_name = |name: &str| graphs.iter().find(|g| g.name == name);
        let (keyboard_average_degree, keyboard_starting_positions) =
            by_name("qwerty").map_or((0.0, 0.0), |g| (average_degree(g), g.keys.len() as f64));
        let (keypad_average_degree, keypad_starting_positions) =
            by_name("keypad").map_or((0.0, 0.0), |g| (average_degree(g), g.keys.len() as f64));
        Some(StrengthData {
            dicts,
            graphs,
            keyboard_average_degree,
            keyboard_starting_positions,
            keypad_average_degree,
            keypad_starting_positions,
        })
    }
}

/// The bundled data, parsed on first use and kept
pub fn data() -> &'static StrengthData {
    static DATA: OnceLock<StrengthData> = OnceLock::new();
    DATA.get_or_init(|| StrengthData::parse(STRENGTH_DATA_JSON).unwrap_or_else(StrengthData::empty))
}
