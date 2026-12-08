//! The crate as another program sees it: only the public interface.
use rust_pqc_enterprise_demo::session::{
    Responder, fingerprint, initiate, initiate_pinned,
};

const HEADER: &[u8] = b"harbor-bank\natlas-freight";

#[test]
fn a_whole_conversation() {
    let atlas = Responder::new();
    let pinned = fingerprint(atlas.public_key());
    let (ciphertext, mut bank) =
        initiate_pinned(atlas.public_key(), &pinned).unwrap();
    let mut atlas = atlas.accept(&ciphertext).unwrap();
    for number in 0..100 {
        let body = format!("instruction {number}");
        let sealed = bank.seal(HEADER, body.as_bytes()).unwrap();
        assert_eq!(atlas.open(HEADER, &sealed).unwrap(), body.as_bytes());
        let reply = atlas.seal(HEADER, b"received").unwrap();
        assert_eq!(bank.open(HEADER, &reply).unwrap(), b"received");
    }
}

#[test]
fn two_sessions_with_one_responder_do_not_mix() {
    let atlas = Responder::new();
    let (first_ct, mut first_bank) = initiate(atlas.public_key()).unwrap();
    let (second_ct, _) = initiate(atlas.public_key()).unwrap();
    let mut second_atlas = atlas.accept(&second_ct).unwrap();
    let sealed = first_bank.seal(HEADER, b"for session one").unwrap();
    assert!(second_atlas.open(HEADER, &sealed).is_err());
    let mut first_atlas = atlas.accept(&first_ct).unwrap();
    assert!(first_atlas.open(HEADER, &sealed).is_ok());
}

#[test]
fn empty_and_large_bodies() {
    let atlas = Responder::new();
    let (ciphertext, mut bank) = initiate(atlas.public_key()).unwrap();
    let mut atlas = atlas.accept(&ciphertext).unwrap();
    for size in [0, 1, 1_000, 1_000_000] {
        let body = vec![0xab; size];
        let sealed = bank.seal(HEADER, &body).unwrap();
        assert_eq!(sealed.len(), size + 24);
        assert_eq!(atlas.open(HEADER, &sealed).unwrap(), body);
    }
}
