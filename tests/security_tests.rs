//! Negative tests: what must fail, and must fail quietly.
use rust_pqc_enterprise_demo::errors::Error;
use rust_pqc_enterprise_demo::kem;
use rust_pqc_enterprise_demo::session::{Responder, initiate};

const HEADER: &[u8] = b"harbor-bank\natlas-freight";

/// A fixed sequence of "random-looking" inputs, so a failure can be
/// reproduced. Not randomness.
fn junk(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed;
    (0..length)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect()
}

#[test]
fn garbage_never_panics_and_never_opens() {
    let atlas = Responder::new();
    let (ciphertext, _) = initiate(atlas.public_key()).unwrap();
    let mut session = atlas.accept(&ciphertext).unwrap();
    for seed in 0..2_000 {
        let length = (seed as usize * 7) % 300;
        let input = junk(seed, length);
        assert_eq!(session.open(HEADER, &input), Err(Error::Rejected));
    }
}

#[test]
fn garbage_public_keys_are_errors() {
    for seed in 0..300 {
        let length = [0, 31, 32, 1183, 1184, 1185, 2000][seed as usize % 7];
        let result = kem::encapsulate(&junk(seed, length)).map(|_| ());
        match length {
            // right length: a valid key or not, never a panic
            1184 => assert!(matches!(result, Ok(()) | Err(Error::InvalidKey))),
            _ => assert_eq!(
                result,
                Err(Error::InvalidLength {
                    expected: 1184,
                    got: length
                })
            ),
        }
    }
}

#[test]
fn garbage_kem_ciphertexts_never_give_a_working_session() {
    let atlas = Responder::new();
    let (_, mut bank) = initiate(atlas.public_key()).unwrap();
    let sealed = bank.seal(HEADER, b"pay 100").unwrap();
    for seed in 0..50 {
        let mut session = atlas.accept(&junk(seed, 1088)).unwrap();
        assert_eq!(session.open(HEADER, &sealed), Err(Error::Rejected));
    }
    assert!(atlas.accept(&junk(1, 1087)).is_err());
}

#[test]
fn errors_and_debug_output_contain_no_key_material() {
    let (private, public) = kem::generate();
    let (_, secret) = kem::encapsulate(&public).unwrap();
    let printed = format!("{private:?} {secret:?} {:?}", Error::Rejected);
    assert_eq!(
        printed,
        "kem::PrivateKey(redacted) Secret(32 bytes, redacted) Rejected"
    );
}

#[test]
fn every_failure_to_open_looks_the_same() {
    let atlas = Responder::new();
    let (ciphertext, mut bank) = initiate(atlas.public_key()).unwrap();
    let mut atlas = atlas.accept(&ciphertext).unwrap();
    let sealed = bank.seal(HEADER, b"pay 100").unwrap();
    let mut wrong_tag = sealed.clone();
    *wrong_tag.last_mut().unwrap() ^= 1;
    let mut wrong_counter = sealed.clone();
    wrong_counter[7] ^= 1;
    let failures = [
        atlas.open(HEADER, &wrong_tag),
        atlas.open(HEADER, &wrong_counter),
        atlas.open(b"other header", &sealed),
        atlas.open(HEADER, &sealed[..10]),
        atlas.open(HEADER, &[]),
    ];
    assert!(failures.iter().all(|f| *f == Err(Error::Rejected)));
}
