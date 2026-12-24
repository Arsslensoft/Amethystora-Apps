//! The password estimator (contract section 5): every case of kemlock-core's `strength.json`, which zxcvbn 4.4.2's own JavaScript made
//! over `strength_data.json`, and the proof that the two copies here are the ones the pinned commit of kemlock-core has.

use amethystora_vault_core::reports::strength::{STRENGTH_DATA_JSON, StrengthData, strength};
use amethystora_vault_core::seal::hex;
use serde_json::Value;
use sha2::{Digest, Sha256};

const VECTORS: &str = include_str!("vectors/reports/strength.json");
/// The cases where lower-casing in Dart and in JavaScript can differ (contract section 5), made the same way
const CASE_VECTORS: &str = include_str!("vectors/reports/strength_case.json");

/// The SHA-256 of kemlock-core's `data/reports/strength_data.json` and `test/vectors/reports/strength.json` at the commit this tree pins
/// (see `assets/reports/README.md`). A change to either is made in kemlock-core and copied here, never made here.
const DATA_SHA256: &str = "e1b2c9988eb5a6c4a74b2b31cb53568c0baf71da74b88af544ba38d8c51c933b";
const VECTORS_SHA256: &str = "4e6554a7be8b27c914e67f6885e88c88abdb8db11e2b5b533002d80ab9cc09fb";
const CASE_VECTORS_SHA256: &str = "67c088451302fed69bc1d0aa2672700864c1652c8e751d56d5f7b22707d617e0";

#[test]
fn the_copies_are_the_files_of_the_pinned_core() {
    assert_eq!(hex(&Sha256::digest(STRENGTH_DATA_JSON.as_bytes())), DATA_SHA256);
    assert_eq!(hex(&Sha256::digest(VECTORS.as_bytes())), VECTORS_SHA256);
    assert_eq!(hex(&Sha256::digest(CASE_VECTORS.as_bytes())), CASE_VECTORS_SHA256);
}

/// The SHA-256 of each phase 2 vector file of kemlock-core at the commit this tree pins, which `every_vector_of_core` of
/// `reports_engine.rs` runs. A change is made in kemlock-core and copied here, never made here.
const PHASE_2_VECTORS_SHA256: [(&str, &str); 12] = [
    ("dated_builder.json", "3dd28b164857d651681104cf2828f936ee27e882d7b4e96c274f7f7d91ef6010"),
    ("dated_duplicates.json", "256d8ab419a8f719eb899cc4188b6aada8012b2b8b2d361be88a964323c0ba93"),
    ("dismissals_phase2.json", "903c5671dd611b4d356a58724cf3e7dbd898aac30b2431f9faba36554d9ed3fc"),
    ("expiry.json", "a0a35689d13509194593ad5297b9fe454ac65a8c88706d89f79444e2e09e3eb5"),
    ("history_reused.json", "147056c0d11269411d95b1c26ff93cf75e55c16c58ec13e7aac8b3c5c44b2464"),
    ("links.json", "68b2cd806d011038cf4296f547f2e1021b3a5f59c41cb93e845df1011c8685fe"),
    ("missing_fields.json", "c86a533658c47add1c88f6efff8bd6623da155b9bcc2331d2ca39edbfbe6256c"),
    ("mixed_phase2.json", "d16e1bf532a7cb6594dc2e2d2fada92a384a9f56eb5bb6372f88b627d3175fe7"),
    ("old.json", "93cb0b4c52821210fb6431fd59708d506a7a109c613ff12ee20df81b3aa7c4f9"),
    ("passkey_available.json", "13fe5aa4ee84b743b70e3737d197398c6cf1db12026881c4cf6017648b6b0480"),
    ("score.json", "cb579631c3769be4ada456dd0e39984294caa1f97ed9d619d6983e1587e7c7ff"),
    ("score_large.json", "ad9e64e0c4b345a7d9e3923f65cceae6deef912630f2bc2decc228829ac9bbc7"),
];

#[test]
fn the_phase_2_vectors_are_the_files_of_the_pinned_core() {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/reports/phase2");
    for (name, sum) in PHASE_2_VECTORS_SHA256 {
        let bytes = std::fs::read(folder.join(name)).unwrap_or_else(|_| panic!("{name} is missing"));
        assert_eq!(hex(&Sha256::digest(&bytes)), sum, "{name}");
    }
    // And no file that is not pinned
    let on_disk = std::fs::read_dir(&folder).unwrap().filter_map(Result::ok).filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json")).count();
    assert_eq!(on_disk, PHASE_2_VECTORS_SHA256.len());
}

#[test]
fn the_data_reads() {
    let data = StrengthData::parse(STRENGTH_DATA_JSON).expect("the bundled data is the format it says");
    assert_eq!(data.dicts.len(), 6);
    assert_eq!(data.graphs.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(), ["qwerty", "dvorak", "keypad", "mac_keypad"]);
    // zxcvbn's own figures for the qwerty keyboard and the keypad
    assert_eq!(data.keyboard_starting_positions, 94.0);
    assert!((data.keyboard_average_degree - 4.595744680851064).abs() < 1e-9, "{}", data.keyboard_average_degree);
    assert_eq!(data.keypad_starting_positions, 15.0);
    assert!((data.keypad_average_degree - 5.066666666666666).abs() < 1e-9, "{}", data.keypad_average_degree);
}

#[test]
fn a_file_of_another_format_is_not_data() {
    assert!(StrengthData::parse("{}").is_none());
    assert!(StrengthData::parse(&STRENGTH_DATA_JSON.replace("kemlock-strength-data", "other")).is_none());
}

/// Every case of a vectors file: the score exactly, `guessesLog10` within 0.01
fn wrong_in(text: &str, least: usize) -> Vec<String> {
    let file: Value = serde_json::from_str(text).unwrap();
    let vectors = file["vectors"].as_array().unwrap();
    assert!(vectors.len() >= least);
    let mut wrong = Vec::new();
    for vector in vectors {
        let password = vector["password"].as_str().unwrap();
        let inputs: Vec<&str> = vector["userInputs"].as_array().unwrap().iter().map(|word| word.as_str().unwrap()).collect();
        let got = strength(password, &inputs);
        let (score, log10) = (vector["score"].as_u64().unwrap(), vector["guessesLog10"].as_f64().unwrap());
        if u64::from(got.score) != score || (got.guesses_log10 - log10).abs() > 0.0101 {
            wrong.push(format!("{password:?} {inputs:?}: got {} {}, want {score} {log10}", got.score, got.guesses_log10));
        }
    }
    wrong
}

#[test]
fn every_vector_of_core() {
    let wrong = wrong_in(VECTORS, 80);
    assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn lower_casing_is_javascripts() {
    let wrong = wrong_in(CASE_VECTORS, 10);
    assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn only_the_first_hundred_characters_count() {
    let long = "x".repeat(150);
    let cut = "x".repeat(100);
    assert_eq!(strength(&long, &[] as &[&str]), strength(&cut, &[] as &[&str]));
    // And the user's own words: twenty of them, in order
    let many: Vec<String> = (0..30).map(|n| format!("word{n}zz")).collect();
    let (inside, outside) = (strength("word5zz", &many), strength("word25zz", &many));
    assert!(inside.guesses_log10 < outside.guesses_log10);
}
