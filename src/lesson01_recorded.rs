//! Lesson 1 · A message recorded today.
//!
//! Harbor Bank sends Atlas Freight one sealed envelope, protected the way
//! most of the internet is protected today: an elliptic-curve key exchange
//! (X25519), a key derivation (HKDF) and an authenticated cipher
//! (ChaCha20-Poly1305). Someone on the network keeps a copy.
//!
//! Run it:  cargo run -- 1
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

#[cfg(test)]
mod tests;

/// One message between the two organizations: the thing this whole course
/// protects.
#[derive(Debug, Clone, PartialEq)]
pub struct Envelope {
    pub from: String,
    pub to: String,
    pub body: String,
}

/// What travels over the network. Every byte of it is visible to anyone
/// on the path, and can be kept forever.
#[derive(Debug, Clone, PartialEq)]
pub struct Wire {
    pub from: String,
    pub to: String,
    /// The sender's one-time public key.
    pub sender_public: [u8; 32],
    /// The body, encrypted, with a 16-byte authentication tag at the end.
    pub sealed_body: Vec<u8>,
}

/// The envelope did not open: wrong key, or something was changed.
#[derive(Debug, PartialEq)]
pub struct Rejected;

/// Says what the derived key is for. Another purpose, another key.
const PURPOSE: &[u8] = b"rust-pqc-enterprise-demo lesson01 envelope";

/// Turns the raw shared secret of the key exchange into a cipher key.
fn cipher_for(shared_secret: &[u8; 32]) -> ChaCha20Poly1305 {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, shared_secret)
        .expand(PURPOSE, &mut key)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    ChaCha20Poly1305::new(&key.into())
}

/// The addresses are not secret, but they must not be changed either.
fn header(from: &str, to: &str) -> Vec<u8> {
    format!("{from}\n{to}").into_bytes()
}

/// Every envelope gets a fresh one-time key, so its key encrypts exactly
/// one message. Under that rule a fixed nonce is never used twice.
fn only_nonce() -> Nonce {
    Nonce::from([0u8; 12])
}

/// Seals an envelope for the holder of `receiver_public`.
pub fn seal(envelope: &Envelope, receiver_public: &PublicKey) -> Wire {
    let one_time = EphemeralSecret::random();
    let sender_public = PublicKey::from(&one_time);
    let shared = one_time.diffie_hellman(receiver_public);
    let sealed_body = cipher_for(shared.as_bytes())
        .encrypt(
            &only_nonce(),
            Payload {
                msg: envelope.body.as_bytes(),
                aad: &header(&envelope.from, &envelope.to),
            },
        )
        .expect("a short message always fits");
    Wire {
        from: envelope.from.clone(),
        to: envelope.to.clone(),
        sender_public: sender_public.to_bytes(),
        sealed_body,
    }
}

/// Opens a wire message with a private key.
pub fn open(wire: &Wire, private: &StaticSecret) -> Result<Envelope, Rejected> {
    let shared = private.diffie_hellman(&PublicKey::from(wire.sender_public));
    let body = cipher_for(shared.as_bytes())
        .decrypt(
            &only_nonce(),
            Payload {
                msg: &wire.sealed_body,
                aad: &header(&wire.from, &wire.to),
            },
        )
        .map_err(|_| Rejected)?;
    Ok(Envelope {
        from: wire.from.clone(),
        to: wire.to.clone(),
        body: String::from_utf8(body).map_err(|_| Rejected)?,
    })
}

/// Someone on the network path. They change nothing; they keep copies.
#[derive(Default)]
pub struct Recorder {
    /// Public keys seen on the network, by owner.
    pub public_keys: Vec<(String, [u8; 32])>,
    pub tape: Vec<Wire>,
}

impl Recorder {
    pub fn sees_public_key(&mut self, owner: &str, key: &PublicKey) {
        self.public_keys.push((owner.to_string(), key.to_bytes()));
    }

    pub fn sees(&mut self, wire: &Wire) {
        self.tape.push(wire.clone());
    }

    /// Bytes on the tape: the keys and every recorded message.
    pub fn bytes_kept(&self) -> usize {
        let keys = self.public_keys.len() * 32;
        let wires = self
            .tape
            .iter()
            .map(|w| w.from.len() + w.to.len() + 32 + w.sealed_body.len());
        keys + wires.sum::<usize>()
    }
}

/// Mosca's inequality. Data must stay secret for `shelf_life` years, the
/// move to new cryptography takes `migration` years, and a quantum
/// computer that breaks today's keys arrives in `until_quantum` years.
/// If shelf life plus migration is longer, some data is exposed.
pub fn exposed(shelf_life: u32, migration: u32, until_quantum: u32) -> bool {
    shelf_life + migration > until_quantum
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn run() {
    println!("1. Atlas Freight publishes a public key");
    let atlas_private = StaticSecret::random();
    let atlas_public = PublicKey::from(&atlas_private);
    let mut recorder = Recorder::default();
    recorder.sees_public_key("atlas-freight", &atlas_public);
    println!("  public key   {}", hex(atlas_public.as_bytes()));

    println!("\n2. Harbor Bank seals an envelope and sends it");
    let envelope = Envelope {
        from: "harbor-bank".to_string(),
        to: "atlas-freight".to_string(),
        body: "pay 48,200.00 EUR to account 7741, ref INV-2093".to_string(),
    };
    let wire = seal(&envelope, &atlas_public);
    recorder.sees(&wire);
    println!("  from         {}", wire.from);
    println!("  to           {}", wire.to);
    println!("  one-time key {}", hex(&wire.sender_public));
    for (i, row) in wire.sealed_body.chunks(32).enumerate() {
        let label = if i == 0 { "sealed body" } else { "" };
        println!("  {label:<12} {}", hex(row));
    }
    println!(
        "  {} bytes of body became {} sealed bytes",
        envelope.body.len(),
        wire.sealed_body.len()
    );

    println!("\n3. Atlas Freight opens it with its private key");
    let opened = open(&wire, &atlas_private).expect("the right key opens");
    println!("  body         {}", opened.body);

    println!("\n4. The recorder kept a copy of everything on the network");
    println!("  public keys  {}", recorder.public_keys.len());
    println!("  messages     {}", recorder.tape.len());
    println!("  bytes kept   {}", recorder.bytes_kept());
    let guess = StaticSecret::random();
    let today = open(&recorder.tape[0], &guess);
    println!("  opened today with a guessed key: {today:?}");

    println!("\n5. Years later: suppose the private key can be computed");
    println!("  (we hand it over ourselves; lesson 2 shows who could)");
    let later = open(&recorder.tape[0], &atlas_private);
    match later {
        Ok(e) => println!("  the old recording opens: {}", e.body),
        Err(Rejected) => println!("  still sealed"),
    }

    println!("\n6. Is our data exposed? shelf life + migration > years left");
    let (shelf_life, migration) = (10, 8);
    println!("  records kept {shelf_life} years, migration {migration} years");
    for until_quantum in [10, 15, 20, 30] {
        let verdict = if exposed(shelf_life, migration, until_quantum) {
            "EXPOSED"
        } else {
            "in time"
        };
        println!("  quantum computer in {until_quantum:>2} years: {verdict}");
    }
}
