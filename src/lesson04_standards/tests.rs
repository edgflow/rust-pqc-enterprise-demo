use super::*;

/// The sizes FIPS 203 lists for ML-KEM. The decapsulation key is the
/// 64-byte seed here, not the 1632/2400/3168-byte expanded form.
#[test]
fn ml_kem_sizes_match_fips_203() {
    let sizes: Vec<_> = measure_ml_kem()
        .iter()
        .map(|m| (m.public_key, m.private_key, m.on_the_wire))
        .collect();
    assert_eq!(sizes, [(800, 64, 768), (1184, 64, 1088), (1568, 64, 1568)]);
}

/// FIPS 204, table 2. The private key is the 32-byte seed.
#[test]
fn ml_dsa_sizes_match_fips_204() {
    let sizes: Vec<_> = measure_ml_dsa()
        .iter()
        .map(|m| (m.public_key, m.private_key, m.on_the_wire))
        .collect();
    assert_eq!(
        sizes,
        [(1312, 32, 2420), (1952, 32, 3309), (2592, 32, 4627)]
    );
}

/// FIPS 205, table 2.
#[test]
fn slh_dsa_sizes_match_fips_205() {
    let sizes: Vec<_> = measure_slh_dsa()
        .iter()
        .map(|m| (m.public_key, m.private_key, m.on_the_wire))
        .collect();
    assert_eq!(sizes, [(32, 64, 7856), (32, 64, 17088)]);
}

#[test]
fn x25519_is_32_bytes_everywhere() {
    let m = measure_x25519();
    assert_eq!((m.public_key, m.private_key, m.on_the_wire), (32, 32, 32));
}

#[test]
fn a_kem_is_not_a_signature() {
    assert!(
        measure_ml_kem()
            .iter()
            .all(|m| m.kind == Kind::KeyEstablishment)
    );
    assert!(measure_ml_dsa().iter().all(|m| m.kind == Kind::Signature));
}

#[test]
fn the_defaults() {
    assert_eq!(choose(Need::SharedSecret).0, "ML-KEM-768");
    assert_eq!(choose(Need::ProofOfOrigin).0, "ML-DSA-65");
    assert_eq!(choose(Need::LongLivedRootSignature).0, "SLH-DSA-SHA2-128s");
}
