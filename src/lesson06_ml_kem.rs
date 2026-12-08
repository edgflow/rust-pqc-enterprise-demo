//! Lesson 6 · ML-KEM: what it gives, and what it does not.
//!
//! Atlas Freight generates an ML-KEM-768 key pair. Harbor Bank
//! encapsulates to the public key and gets a ciphertext and a shared
//! secret; Atlas Freight decapsulates the ciphertext and gets the same
//! secret. Then we push on it: a changed ciphertext, a malformed key,
//! and a stranger who encapsulates just as well as the bank.
//!
//! Run it:  cargo run -- 6
use crate::errors::Error;
use crate::kem;

#[cfg(test)]
mod tests;

fn short(bytes: &[u8]) -> String {
    let hex: String =
        bytes.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{hex}… ({} bytes)", bytes.len())
}

fn fingerprint(secret: &kem::SharedSecret) -> String {
    // Lesson only: a real program never prints any part of a secret.
    let hex: String = secret.expose()[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{hex}…")
}

pub fn run() {
    println!("1. Atlas Freight generates a key pair");
    let (atlas_private, atlas_public) = kem::generate();
    println!("  public key   {}", short(&atlas_public));
    println!("  private key  {atlas_private:?}");

    println!("\n2. Harbor Bank encapsulates to the public key");
    let (ciphertext, bank_secret) =
        kem::encapsulate(&atlas_public).expect("a valid public key");
    println!("  ciphertext   {}", short(&ciphertext));
    println!("  bank secret  {}", fingerprint(&bank_secret));

    println!("\n3. Atlas Freight decapsulates the ciphertext");
    let atlas_secret = kem::decapsulate(&atlas_private, &ciphertext)
        .expect("a ciphertext of the right length");
    println!("  atlas secret {}", fingerprint(&atlas_secret));
    println!(
        "  the two secrets are equal: {}",
        bank_secret == atlas_secret
    );

    println!("\n4. Encapsulating again gives a new ciphertext and secret");
    let (again, second_secret) =
        kem::encapsulate(&atlas_public).expect("a valid public key");
    println!("  same ciphertext: {}", again == ciphertext);
    println!("  same secret:     {}", second_secret == bank_secret);

    println!("\n5. One bit of the ciphertext is changed on the way");
    let mut changed = ciphertext.clone();
    changed[0] ^= 1;
    let result = kem::decapsulate(&atlas_private, &changed);
    match &result {
        Ok(secret) => {
            println!(
                "  decapsulate returns Ok, secret {}",
                fingerprint(secret)
            );
            println!("  equal to the bank's: {}", *secret == bank_secret);
        }
        Err(error) => println!("  Err: {error}"),
    }

    println!("\n6. Malformed input is refused before any secret exists");
    let truncated = kem::decapsulate(&atlas_private, &ciphertext[..100]);
    println!("  100-byte ciphertext:  {:?}", truncated.map(|_| ()));
    let not_a_key = vec![0xff; kem::PUBLIC_KEY_BYTES];
    let refused = kem::encapsulate(&not_a_key).map(|_| ());
    println!("  1184 bytes of 0xff as a key: {refused:?}");
    let short_key = kem::encapsulate(&atlas_public[..32]).map(|_| ());
    println!("  an X25519-sized key:  {short_key:?}");

    println!("\n7. A stranger encapsulates to the same public key");
    let (strangers_ciphertext, strangers_secret) =
        kem::encapsulate(&atlas_public).expect("a valid public key");
    let accepted = kem::decapsulate(&atlas_private, &strangers_ciphertext);
    let agreed = accepted == Ok::<_, Error>(strangers_secret);
    println!("  Atlas Freight and the stranger share a secret: {agreed}");
    println!("  nothing in ML-KEM says who the sender was");
}
