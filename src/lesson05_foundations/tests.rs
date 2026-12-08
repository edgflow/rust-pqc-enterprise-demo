use super::*;

#[test]
fn random_secrets_differ() {
    let a = Secret::<32>::random().unwrap();
    let b = Secret::<32>::random().unwrap();
    assert!(a != b);
    assert!(a.expose().iter().any(|&byte| byte != 0));
}

#[test]
fn debug_never_shows_the_bytes() {
    let key = Secret::<4>::from_bytes([0xde, 0xad, 0xbe, 0xef]);
    let printed = format!("{key:?}");
    assert_eq!(printed, "Secret(4 bytes, redacted)");
    assert!(!printed.contains("de") || printed.contains("redacted"));
    assert!(!printed.to_lowercase().contains("ef]"));
}

#[test]
fn equal_and_unequal_secrets() {
    let a = Secret::<32>::from_bytes([7; 32]);
    let b = Secret::<32>::from_bytes([7; 32]);
    let c = Secret::<32>::from_bytes(guess_matching(&[7; 32], 31));
    assert!(a == b);
    assert!(a != c);
}

#[test]
fn the_early_exit_leaks_the_position() {
    let key = [9; 32];
    for matching in 0..32 {
        let guess = guess_matching(&key, matching);
        assert_eq!(early_exit_eq(&key, &guess), (false, matching + 1));
    }
    assert_eq!(early_exit_eq(&key, &key), (true, 32));
}

#[test]
fn a_wrong_length_is_reported_without_the_bytes() {
    let error = Secret::<32>::from_slice(&[1, 2, 3]).unwrap_err();
    assert_eq!(
        error,
        Error::InvalidLength {
            expected: 32,
            got: 3
        }
    );
    assert_eq!(error.to_string(), "expected 32 bytes, got 3");
}

#[test]
fn the_right_length_is_accepted() {
    let secret = Secret::<3>::from_slice(&[1, 2, 3]).unwrap();
    assert_eq!(secret.expose(), &[1, 2, 3]);
}

#[test]
fn rejected_gives_no_reason() {
    assert_eq!(Error::Rejected.to_string(), "rejected");
}

#[test]
fn zeroize_wipes_a_buffer() {
    let mut buffer = [0x5a_u8; 8];
    buffer.zeroize();
    assert_eq!(buffer, [0; 8]);
}
