use crate::errors::Error;
use crate::kem::*;

#[test]
fn both_sides_get_the_same_secret() {
    let (private, public) = generate();
    let (ciphertext, sent) = encapsulate(&public).unwrap();
    assert_eq!(decapsulate(&private, &ciphertext), Ok(sent));
}

#[test]
fn sizes_are_those_of_ml_kem_768() {
    let (_, public) = generate();
    let (ciphertext, secret) = encapsulate(&public).unwrap();
    assert_eq!(public.len(), PUBLIC_KEY_BYTES);
    assert_eq!(ciphertext.len(), CIPHERTEXT_BYTES);
    assert_eq!(secret.expose().len(), SHARED_SECRET_BYTES);
}

#[test]
fn every_encapsulation_is_fresh() {
    let (_, public) = generate();
    let (first_ct, first) = encapsulate(&public).unwrap();
    let (second_ct, second) = encapsulate(&public).unwrap();
    assert_ne!(first_ct, second_ct);
    assert!(first != second);
}

/// Implicit rejection (FIPS 203): no error, a different secret.
#[test]
fn a_changed_ciphertext_gives_a_different_secret_not_an_error() {
    let (private, public) = generate();
    let (ciphertext, sent) = encapsulate(&public).unwrap();
    for position in [0, 500, CIPHERTEXT_BYTES - 1] {
        let mut changed = ciphertext.clone();
        changed[position] ^= 1;
        let received = decapsulate(&private, &changed).unwrap();
        assert!(received != sent);
    }
}

/// The wrong secret is the same every time, so the receiver's
/// behaviour does not depend on how the ciphertext was changed.
#[test]
fn the_rejection_secret_is_deterministic() {
    let (private, public) = generate();
    let (mut ciphertext, _) = encapsulate(&public).unwrap();
    ciphertext[7] ^= 0x80;
    let first = decapsulate(&private, &ciphertext).unwrap();
    let second = decapsulate(&private, &ciphertext).unwrap();
    assert!(first == second);
}

#[test]
fn another_private_key_gets_another_secret() {
    let (_, public) = generate();
    let (other_private, _) = generate();
    let (ciphertext, sent) = encapsulate(&public).unwrap();
    assert!(decapsulate(&other_private, &ciphertext).unwrap() != sent);
}

#[test]
fn wrong_lengths_are_errors() {
    let (private, public) = generate();
    let (ciphertext, _) = encapsulate(&public).unwrap();
    assert_eq!(
        decapsulate(&private, &ciphertext[..100]),
        Err(Error::InvalidLength {
            expected: CIPHERTEXT_BYTES,
            got: 100
        })
    );
    assert_eq!(
        encapsulate(&public[..32]).map(|_| ()),
        Err(Error::InvalidLength {
            expected: PUBLIC_KEY_BYTES,
            got: 32
        })
    );
}

/// FIPS 203 requires the modulus check: every coefficient below q.
#[test]
fn a_key_with_coefficients_out_of_range_is_refused() {
    let not_a_key = vec![0xff; PUBLIC_KEY_BYTES];
    assert_eq!(encapsulate(&not_a_key).map(|_| ()), Err(Error::InvalidKey));
}

#[test]
fn the_private_key_does_not_print() {
    let (private, _) = generate();
    assert_eq!(format!("{private:?}"), "kem::PrivateKey(redacted)");
}
