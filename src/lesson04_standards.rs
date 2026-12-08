//! Lesson 4 · Three standards, and which one to pick.
//!
//! NIST published three post-quantum standards in August 2024: FIPS 203
//! (ML-KEM, key establishment), FIPS 204 (ML-DSA, signatures) and FIPS
//! 205 (SLH-DSA, signatures from hash functions only). This lesson
//! generates real keys with each parameter set and measures what they
//! cost in bytes, because size is where they differ most from today's
//! algorithms.
//!
//! Run it:  cargo run -- 4
use getrandom::SysRng;
use ml_dsa::signature::Keypair;
use ml_kem::kem::{Encapsulate, Kem, KeyExport};
use rand_core::UnwrapErr;

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    /// Two parties end up with the same secret. Says nothing about who
    /// they are.
    KeyEstablishment,
    /// One party proves a message is theirs. Hides nothing.
    Signature,
}

/// One parameter set, with sizes measured from real keys.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Measured {
    pub name: &'static str,
    pub standard: &'static str,
    pub kind: Kind,
    /// NIST security category: 1, 3 and 5 are "as hard to break as
    /// AES-128, AES-192, AES-256"; 2 is as hard as a SHA-256 collision.
    pub category: u8,
    pub public_key: usize,
    /// As this library stores it: ML-KEM and ML-DSA keep a short seed
    /// and expand it when needed.
    pub private_key: usize,
    /// What travels per use: a ciphertext, or a signature.
    pub on_the_wire: usize,
}

macro_rules! measure_kem {
    ($params:ty, $name:literal, $category:literal) => {{
        let (private, public) = <$params>::generate_keypair();
        let (ciphertext, _shared_secret) = public.encapsulate();
        Measured {
            name: $name,
            standard: "FIPS 203",
            kind: Kind::KeyEstablishment,
            category: $category,
            public_key: public.to_bytes().len(),
            private_key: private.to_bytes().len(),
            on_the_wire: ciphertext.len(),
        }
    }};
}

macro_rules! measure_ml_dsa {
    ($params:ty, $name:literal, $category:literal) => {{
        use ml_dsa::{Generate, KeyExport, Signer, SigningKey};
        let private = SigningKey::<$params>::generate();
        let signature = private.sign(b"release 4.2.0");
        Measured {
            name: $name,
            standard: "FIPS 204",
            kind: Kind::Signature,
            category: $category,
            public_key: private.verifying_key().to_bytes().len(),
            private_key: private.to_bytes().len(),
            on_the_wire: signature.encode().len(),
        }
    }};
}

macro_rules! measure_slh_dsa {
    ($params:ty, $name:literal, $category:literal) => {{
        use slh_dsa::signature::Signer;
        let private =
            slh_dsa::SigningKey::<$params>::new(&mut UnwrapErr(SysRng));
        let signature = private.sign(b"release 4.2.0");
        Measured {
            name: $name,
            standard: "FIPS 205",
            kind: Kind::Signature,
            category: $category,
            public_key: private.verifying_key().to_bytes().len(),
            private_key: private.to_bytes().len(),
            on_the_wire: signature.to_bytes().len(),
        }
    }};
}

pub fn measure_ml_kem() -> Vec<Measured> {
    vec![
        measure_kem!(ml_kem::MlKem512, "ML-KEM-512", 1),
        measure_kem!(ml_kem::MlKem768, "ML-KEM-768", 3),
        measure_kem!(ml_kem::MlKem1024, "ML-KEM-1024", 5),
    ]
}

pub fn measure_ml_dsa() -> Vec<Measured> {
    vec![
        measure_ml_dsa!(ml_dsa::MlDsa44, "ML-DSA-44", 2),
        measure_ml_dsa!(ml_dsa::MlDsa65, "ML-DSA-65", 3),
        measure_ml_dsa!(ml_dsa::MlDsa87, "ML-DSA-87", 5),
    ]
}

/// Two of the twelve SLH-DSA parameter sets at category 1: "s" for
/// small signatures, "f" for fast signing.
pub fn measure_slh_dsa() -> Vec<Measured> {
    vec![
        measure_slh_dsa!(slh_dsa::Sha2_128s, "SLH-DSA-SHA2-128s", 1),
        measure_slh_dsa!(slh_dsa::Sha2_128f, "SLH-DSA-SHA2-128f", 1),
    ]
}

/// The classical key exchange of lesson 1, measured the same way.
pub fn measure_x25519() -> Measured {
    use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
    let private = StaticSecret::random();
    let public = PublicKey::from(&private);
    let one_time = PublicKey::from(&EphemeralSecret::random());
    Measured {
        name: "X25519",
        standard: "RFC 7748",
        kind: Kind::KeyEstablishment,
        category: 0, // no post-quantum category: Shor breaks it
        public_key: public.as_bytes().len(),
        private_key: private.as_bytes().len(),
        on_the_wire: one_time.as_bytes().len(),
    }
}

/// What an application needs from public-key cryptography.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Need {
    /// Agree on a secret key over a network.
    SharedSecret,
    /// Prove who sent a message or built a release.
    ProofOfOrigin,
    /// A signature that must be trusted for decades and is checked far
    /// more often than it is made, such as a firmware root key.
    LongLivedRootSignature,
}

/// The default choice for each need, and the reason.
pub fn choose(need: Need) -> (&'static str, &'static str) {
    match need {
        Need::SharedSecret => (
            "ML-KEM-768",
            "the KEM of FIPS 203; category 3 is the common default",
        ),
        Need::ProofOfOrigin => (
            "ML-DSA-65",
            "the general-purpose signature; category 3, fast to verify",
        ),
        Need::LongLivedRootSignature => (
            "SLH-DSA-SHA2-128s",
            "rests on hash functions only, if lattices are ever broken",
        ),
    }
}

/// The largest payload of one ordinary Ethernet packet.
pub const ONE_PACKET: usize = 1500;

fn print(rows: &[Measured]) {
    for row in rows {
        let packets = row.on_the_wire.div_ceil(ONE_PACKET);
        let category = match row.category {
            0 => "-".to_string(),
            n => n.to_string(),
        };
        println!(
            "  {:<18} {:>3} {:>7} {:>8} {:>8}  {packets}",
            row.name,
            category,
            row.public_key,
            row.private_key,
            row.on_the_wire
        );
    }
}

pub fn run() {
    println!("1. Key establishment, FIPS 203 (bytes, measured)");
    println!(
        "  {:<18} {:>3} {:>7} {:>8} {:>8}  packets",
        "", "cat", "public", "private", "wire"
    );
    print(&[measure_x25519()]);
    let kems = measure_ml_kem();
    print(&kems);

    println!("\n2. Signatures, FIPS 204");
    let ml_dsa = measure_ml_dsa();
    print(&ml_dsa);

    println!("\n3. Signatures from hash functions only, FIPS 205");
    let slh_dsa = measure_slh_dsa();
    print(&slh_dsa);

    println!("\n4. Against today's key exchange");
    let (old, new) = (measure_x25519(), kems[1]);
    println!(
        "  an ML-KEM-768 public key is {} times an X25519 public key",
        new.public_key / old.public_key
    );
    println!(
        "  one exchange sends {} bytes instead of {}",
        new.public_key + new.on_the_wire,
        old.public_key + old.on_the_wire
    );

    println!("\n5. Which one for which need");
    for need in [
        Need::SharedSecret,
        Need::ProofOfOrigin,
        Need::LongLivedRootSignature,
    ] {
        let (algorithm, reason) = choose(need);
        println!("  {need:?}\n    {algorithm}: {reason}");
    }
}
