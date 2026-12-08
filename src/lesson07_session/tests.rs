use crate::encryption::*;
use crate::errors::Error;
use crate::kem;
use crate::secrets::Secret;
use crate::session::*;

const HEADER: &[u8] = b"harbor-bank\natlas-freight";

fn channel() -> (Session, Session) {
    let atlas = Responder::new();
    let (ciphertext, bank) = initiate(atlas.public_key()).unwrap();
    (bank, atlas.accept(&ciphertext).unwrap())
}

#[test]
fn messages_flow_both_ways() {
    let (mut bank, mut atlas) = channel();
    let sealed = bank.seal(HEADER, b"pay 100").unwrap();
    assert_eq!(atlas.open(HEADER, &sealed).unwrap(), b"pay 100");
    let reply = atlas.seal(HEADER, b"received").unwrap();
    assert_eq!(bank.open(HEADER, &reply).unwrap(), b"received");
}

#[test]
fn a_sealed_message_is_24_bytes_longer_and_hides_the_body() {
    let (mut bank, _) = channel();
    let sealed = bank.seal(HEADER, b"pay 100.00 EUR now").unwrap();
    assert_eq!(sealed.len(), 18 + OVERHEAD);
    assert!(!sealed.windows(3).any(|w| w == b"pay"));
}

#[test]
fn the_counter_is_the_nonce_and_never_repeats() {
    let (mut bank, _) = channel();
    let counters: Vec<u64> = (0..5)
        .map(|_| {
            let sealed = bank.seal(HEADER, b"x").unwrap();
            u64::from_be_bytes(sealed[..8].try_into().unwrap())
        })
        .collect();
    assert_eq!(counters, [0, 1, 2, 3, 4]);
}

#[test]
fn the_same_body_never_seals_to_the_same_bytes() {
    let (mut bank, _) = channel();
    let first = bank.seal(HEADER, b"pay 100").unwrap();
    let second = bank.seal(HEADER, b"pay 100").unwrap();
    assert_ne!(first[8..], second[8..]);
}

#[test]
fn a_replay_is_rejected() {
    let (mut bank, mut atlas) = channel();
    let sealed = bank.seal(HEADER, b"pay 100").unwrap();
    assert!(atlas.open(HEADER, &sealed).is_ok());
    assert_eq!(atlas.open(HEADER, &sealed), Err(Error::Rejected));
}

#[test]
fn out_of_order_is_rejected_and_does_not_lose_the_place() {
    let (mut bank, mut atlas) = channel();
    let first = bank.seal(HEADER, b"one").unwrap();
    let second = bank.seal(HEADER, b"two").unwrap();
    assert_eq!(atlas.open(HEADER, &second), Err(Error::Rejected));
    assert_eq!(atlas.open(HEADER, &first).unwrap(), b"one");
    assert_eq!(atlas.open(HEADER, &second).unwrap(), b"two");
}

#[test]
fn any_changed_bit_is_rejected() {
    let (mut bank, mut atlas) = channel();
    let sealed = bank.seal(HEADER, b"pay 100").unwrap();
    for position in 0..sealed.len() {
        let mut changed = sealed.clone();
        changed[position] ^= 1;
        assert_eq!(atlas.open(HEADER, &changed), Err(Error::Rejected));
    }
    // and the untouched message still opens afterwards
    assert!(atlas.open(HEADER, &sealed).is_ok());
}

#[test]
fn a_changed_header_is_rejected() {
    let (mut bank, mut atlas) = channel();
    let sealed = bank.seal(HEADER, b"pay 100").unwrap();
    let other = b"harbor-bank\nsomeone-else";
    assert_eq!(atlas.open(other, &sealed), Err(Error::Rejected));
}

#[test]
fn a_message_cannot_be_reflected_to_its_sender() {
    let (mut bank, _) = channel();
    let sealed = bank.seal(HEADER, b"pay 100").unwrap();
    assert_eq!(bank.open(HEADER, &sealed), Err(Error::Rejected));
}

#[test]
fn truncated_messages_are_rejected_not_panics() {
    let (mut bank, mut atlas) = channel();
    let sealed = bank.seal(HEADER, b"pay 100").unwrap();
    for length in 0..OVERHEAD {
        assert_eq!(atlas.open(HEADER, &sealed[..length]), Err(Error::Rejected));
    }
}

#[test]
fn a_damaged_kem_ciphertext_yields_a_useless_session() {
    let atlas = Responder::new();
    let (mut ciphertext, mut bank) = initiate(atlas.public_key()).unwrap();
    ciphertext[0] ^= 1;
    let mut atlas = atlas.accept(&ciphertext).unwrap();
    let sealed = bank.seal(HEADER, b"pay 100").unwrap();
    assert_eq!(atlas.open(HEADER, &sealed), Err(Error::Rejected));
}

#[test]
fn keys_depend_on_direction_transcript_and_secret() {
    let secret = Secret::<32>::from_bytes([1; 32]);
    let other_secret = Secret::<32>::from_bytes([2; 32]);
    let transcript = transcript_hash(b"public key", b"ciphertext");
    let other_transcript = transcript_hash(b"public key", b"ciphertexu");
    let to = Direction::InitiatorToResponder;
    let from = Direction::ResponderToInitiator;
    let key = derive_key(&secret, &transcript, to);
    assert!(key == derive_key(&secret, &transcript, to));
    assert!(key != derive_key(&secret, &transcript, from));
    assert!(key != derive_key(&secret, &other_transcript, to));
    assert!(key != derive_key(&other_secret, &transcript, to));
    assert!(key != secret);
}

#[test]
fn the_counter_refuses_to_wrap() {
    let key = Secret::<32>::from_bytes([3; 32]);
    let mut sealer = Sealer::new(&key);
    sealer.set_next_for_test(u64::MAX);
    assert_eq!(sealer.seal(HEADER, b"x"), Err(Error::KeyExhausted));
}

#[test]
fn the_middle_reads_everything_when_the_key_is_not_checked() {
    let atlas = Responder::new();
    let mallory = Responder::new();
    let (to_mallory, mut bank) = initiate(mallory.public_key()).unwrap();
    let mut mallory_as_atlas = mallory.accept(&to_mallory).unwrap();
    let (to_atlas, mut mallory_as_bank) = initiate(atlas.public_key()).unwrap();
    let mut atlas = atlas.accept(&to_atlas).unwrap();
    let sealed = bank.seal(HEADER, b"pay 100").unwrap();
    let stolen = mallory_as_atlas.open(HEADER, &sealed).unwrap();
    assert_eq!(stolen, b"pay 100");
    let resealed = mallory_as_bank.seal(HEADER, b"pay 999").unwrap();
    assert_eq!(atlas.open(HEADER, &resealed).unwrap(), b"pay 999");
}

#[test]
fn a_pinned_fingerprint_refuses_the_substitute() {
    let atlas = Responder::new();
    let mallory = Responder::new();
    let expected = fingerprint(atlas.public_key());
    assert!(initiate_pinned(atlas.public_key(), &expected).is_ok());
    assert_eq!(
        initiate_pinned(mallory.public_key(), &expected).map(|_| ()),
        Err(Error::UntrustedKey)
    );
    assert_eq!(kem::PUBLIC_KEY_BYTES, atlas.public_key().len());
}
