use super::*;

fn sample() -> Envelope {
    Envelope {
        from: "harbor-bank".to_string(),
        to: "atlas-freight".to_string(),
        body: "pay 100.00 EUR".to_string(),
    }
}

fn atlas() -> (StaticSecret, PublicKey) {
    let private = StaticSecret::random();
    let public = PublicKey::from(&private);
    (private, public)
}

#[test]
fn the_receiver_opens_what_the_sender_sealed() {
    let (private, public) = atlas();
    let wire = seal(&sample(), &public);
    assert_eq!(open(&wire, &private), Ok(sample()));
}

#[test]
fn the_body_is_not_on_the_wire() {
    let (_, public) = atlas();
    let wire = seal(&sample(), &public);
    let body = sample().body.into_bytes();
    assert!(!wire.sealed_body.windows(body.len()).any(|w| w == body));
    // the body plus a 16-byte tag
    assert_eq!(wire.sealed_body.len(), body.len() + 16);
}

#[test]
fn another_private_key_is_rejected() {
    let (_, public) = atlas();
    let (other_private, _) = atlas();
    let wire = seal(&sample(), &public);
    assert_eq!(open(&wire, &other_private), Err(Rejected));
}

#[test]
fn a_changed_body_is_rejected() {
    let (private, public) = atlas();
    let mut wire = seal(&sample(), &public);
    wire.sealed_body[0] ^= 1;
    assert_eq!(open(&wire, &private), Err(Rejected));
}

#[test]
fn a_changed_address_is_rejected() {
    let (private, public) = atlas();
    let mut wire = seal(&sample(), &public);
    wire.to = "someone-else".to_string();
    assert_eq!(open(&wire, &private), Err(Rejected));
}

#[test]
fn sealing_twice_gives_two_different_wires() {
    let (_, public) = atlas();
    let first = seal(&sample(), &public);
    let second = seal(&sample(), &public);
    assert_ne!(first.sender_public, second.sender_public);
    assert_ne!(first.sealed_body, second.sealed_body);
}

#[test]
fn a_recording_opens_once_the_private_key_is_known() {
    let (private, public) = atlas();
    let mut recorder = Recorder::default();
    recorder.sees_public_key("atlas-freight", &public);
    let wire = seal(&sample(), &public);
    recorder.sees(&wire);
    drop(wire);
    // the recorder needs nothing from the sender: only the old copy
    // and the receiver's private key
    assert_eq!(open(&recorder.tape[0], &private), Ok(sample()));
    assert_eq!(recorder.bytes_kept(), 32 + 11 + 13 + 32 + 14 + 16);
}

#[test]
fn moscas_inequality() {
    assert!(exposed(10, 5, 10));
    assert!(!exposed(10, 5, 15));
    assert!(exposed(10, 6, 15));
    assert!(!exposed(1, 1, 30));
}
