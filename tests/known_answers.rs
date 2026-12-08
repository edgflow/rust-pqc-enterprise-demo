//! Known-answer tests: NIST's ACVP vectors for FIPS 203, ML-KEM-768.
//!
//! Our own tests can only show that the code agrees with itself. These
//! show that it agrees with the standard: fixed inputs, and the exact
//! bytes NIST's reference produced for them.
#![allow(deprecated)] // the vectors use the expanded private key format

use ml_kem::kem::{Decapsulate, FromSeed, KeyExport, TryKeyInit};
use ml_kem::{DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding};
use ml_kem::{MlKem768, Seed};
use rust_pqc_enterprise_demo::kem;
use serde_json::Value;

fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("a hex string");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The tests of one ML-KEM-768 group of a vector file.
fn group(file: &str, function: Option<&str>) -> Vec<Value> {
    let path = format!("{}/tests/vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).expect("the vector file");
    let json: Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(json["revision"], "FIPS203");
    let groups = json["testGroups"].as_array().expect("groups");
    let wanted = groups
        .iter()
        .find(|g| {
            g["parameterSet"] == "ML-KEM-768"
                && function.is_none_or(|f| g["function"] == f)
        })
        .expect("an ML-KEM-768 group");
    wanted["tests"].as_array().expect("tests").clone()
}

fn private_key(test: &Value) -> DecapsulationKey<MlKem768> {
    let bytes = unhex(&test["dk"]);
    let expanded = bytes.as_slice().try_into().expect("2400 bytes");
    DecapsulationKey::from_expanded_bytes(expanded).expect("a valid key")
}

#[test]
fn key_generation_matches_nist() {
    let tests = group("ml-kem-keygen.json", None);
    assert_eq!(tests.len(), 25);
    for test in &tests {
        let mut seed = unhex(&test["d"]);
        seed.extend(unhex(&test["z"]));
        let seed: Seed = seed.as_slice().try_into().expect("64 bytes");
        let (private, public) = MlKem768::from_seed(&seed);
        assert_eq!(public.to_bytes().as_slice(), unhex(&test["ek"]));
        assert_eq!(
            private.to_expanded_bytes().as_slice(),
            unhex(&test["dk"]),
            "tcId {}",
            test["tcId"]
        );
    }
}

#[test]
fn encapsulation_matches_nist() {
    let tests = group("ml-kem-encap-decap.json", Some("encapsulation"));
    assert_eq!(tests.len(), 25);
    for test in &tests {
        let public =
            EncapsulationKey::<MlKem768>::new_from_slice(&unhex(&test["ek"]))
                .expect("a valid key");
        let m = unhex(&test["m"]);
        let m = m.as_slice().try_into().expect("32 bytes");
        // deterministic encapsulation: for known-answer tests only
        let (ciphertext, shared) = public.encapsulate_deterministic(m);
        assert_eq!(ciphertext.as_slice(), unhex(&test["c"]));
        assert_eq!(shared.as_slice(), unhex(&test["k"]));
    }
}

/// Half of these ciphertexts were modified. NIST lists the secret that
/// implicit rejection must return for them, so every case has an
/// expected answer.
#[test]
fn decapsulation_matches_nist_including_implicit_rejection() {
    let tests = group("ml-kem-encap-decap.json", Some("decapsulation"));
    assert_eq!(tests.len(), 10);
    let mut modified = 0;
    for test in &tests {
        let shared = private_key(test)
            .decapsulate_slice(&unhex(&test["c"]))
            .expect("1088 bytes");
        assert_eq!(shared.as_slice(), unhex(&test["k"]));
        if test["reason"] == "modified ciphertext" {
            modified += 1;
        }
    }
    assert!(modified > 0, "the group has no modified ciphertexts");
}

/// Through our own boundary: `kem::encapsulate` accepts exactly the
/// public keys NIST says are valid.
#[test]
fn our_key_check_agrees_with_nist() {
    let tests = group("ml-kem-encap-decap.json", Some("encapsulationKeyCheck"));
    assert_eq!(tests.len(), 10);
    let mut refused = 0;
    for test in &tests {
        let accepted = kem::encapsulate(&unhex(&test["ek"])).is_ok();
        assert_eq!(accepted, test["testPassed"], "tcId {}", test["tcId"]);
        refused += usize::from(!accepted);
    }
    assert!(refused > 0, "the group has no invalid keys");
}
