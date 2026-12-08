//! Lesson 7 · From a shared secret to a sealed envelope.
//!
//! The whole exchange between Harbor Bank and Atlas Freight: an ML-KEM
//! shared secret, HKDF to one key per direction, ChaCha20-Poly1305 with
//! a counter as the nonce. It rejects changes, replays and reflections.
//! Then someone sits in the middle, and it all still "works".
//!
//! Run it:  cargo run -- 7
use crate::encryption::{Direction, OVERHEAD, derive_key, transcript_hash};
use crate::kem;
use crate::session::{Responder, fingerprint, initiate, initiate_pinned};

#[cfg(test)]
mod tests;

const HEADER: &[u8] = b"harbor-bank\natlas-freight";
const PAYMENT: &[u8] = b"pay 48,200.00 EUR to account 7741, ref INV-2093";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn verdict<T>(result: &crate::errors::Result<T>) -> String {
    match result {
        Ok(_) => "accepted".to_string(),
        Err(error) => format!("Err: {error}"),
    }
}

pub fn run() {
    println!("1. Three messages set up the channel");
    let atlas = Responder::new();
    println!(
        "  atlas -> bank   public key   {} bytes",
        atlas.public_key().len()
    );
    let (ciphertext, mut bank) =
        initiate(atlas.public_key()).expect("a valid public key");
    println!("  bank  -> atlas  ciphertext   {} bytes", ciphertext.len());
    let mut atlas_session = atlas
        .accept(&ciphertext)
        .expect("a ciphertext of the right length");

    println!("\n2. One shared secret, one key per direction");
    let (_, shared) = kem::encapsulate(atlas.public_key()).expect("valid");
    let transcript = transcript_hash(atlas.public_key(), &ciphertext);
    let to_atlas =
        derive_key(&shared, &transcript, Direction::InitiatorToResponder);
    let to_bank =
        derive_key(&shared, &transcript, Direction::ResponderToInitiator);
    println!("  (a throwaway secret, to show the derivation)");
    println!(
        "  the two direction keys are equal: {}",
        to_atlas == to_bank
    );

    println!("\n3. The bank seals the envelope, Atlas Freight opens it");
    let first = bank.seal(HEADER, PAYMENT).expect("counter at 0");
    println!(
        "  body {} bytes, sealed {} bytes (+{OVERHEAD})",
        PAYMENT.len(),
        first.len()
    );
    println!("  counter {}  then ciphertext and tag", hex(&first[..8]));
    let opened = atlas_session.open(HEADER, &first).expect("genuine");
    println!("  atlas reads: {}", text(&opened));

    println!("\n4. A second envelope: the nonce moves on");
    let second = bank.seal(HEADER, PAYMENT).expect("counter at 1");
    println!("  counter {}", hex(&second[..8]));
    println!(
        "  same body, same sealed bytes: {}",
        first[8..] == second[8..]
    );

    println!("\n5. What the receiver refuses");
    let replay = atlas_session.open(HEADER, &first);
    println!("  the first envelope again:    {}", verdict(&replay));
    let mut changed = second.clone();
    changed[20] ^= 1;
    let tampered = atlas_session.open(HEADER, &changed);
    println!("  one bit of the body changed: {}", verdict(&tampered));
    let rerouted = atlas_session.open(b"harbor-bank\nsomeone-else", &second);
    println!("  another address:             {}", verdict(&rerouted));
    let reflected = bank.open(HEADER, &second);
    println!("  sent back to the bank:       {}", verdict(&reflected));
    let genuine = atlas_session.open(HEADER, &second);
    println!("  the genuine second envelope: {}", verdict(&genuine));

    println!("\n6. A changed KEM ciphertext shows up here, not earlier");
    let (mut damaged, mut bank_two) =
        initiate(atlas.public_key()).expect("valid");
    damaged[0] ^= 1;
    let mut atlas_two = atlas.accept(&damaged).expect("right length");
    println!("  accept returned a session (implicit rejection)");
    let sealed = bank_two.seal(HEADER, PAYMENT).expect("counter at 0");
    println!(
        "  first envelope: {}",
        verdict(&atlas_two.open(HEADER, &sealed))
    );

    println!("\n7. Someone in the middle swaps the public key");
    let mallory = Responder::new();
    // the bank asks for Atlas Freight's key and receives Mallory's
    let (to_mallory, mut bank) = initiate(mallory.public_key()).expect("valid");
    let mut mallory_as_atlas = mallory.accept(&to_mallory).expect("valid");
    // Mallory opens her own channel to the real Atlas Freight
    let (to_atlas, mut mallory_as_bank) =
        initiate(atlas.public_key()).expect("valid");
    let mut atlas_session = atlas.accept(&to_atlas).expect("valid");
    let sealed = bank.seal(HEADER, PAYMENT).expect("counter at 0");
    let stolen = mallory_as_atlas.open(HEADER, &sealed).expect("her key");
    println!("  mallory reads: {}", text(&stolen));
    let altered = text(&stolen).replace("7741", "6666");
    let resealed = mallory_as_bank
        .seal(HEADER, altered.as_bytes())
        .expect("ok");
    let delivered = atlas_session.open(HEADER, &resealed).expect("valid");
    println!("  atlas reads:   {}", text(&delivered));
    println!("  every check passed on both sides");

    println!("\n8. The bank knows which key to expect");
    let expected = fingerprint(atlas.public_key());
    println!("  agreed fingerprint {}…", hex(&expected[..8]));
    let honest = initiate_pinned(atlas.public_key(), &expected);
    println!("  Atlas Freight's key: {}", verdict(&honest));
    let swapped = initiate_pinned(mallory.public_key(), &expected);
    println!("  Mallory's key:       {}", verdict(&swapped));
}
