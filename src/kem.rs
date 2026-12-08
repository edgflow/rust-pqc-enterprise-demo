//! ML-KEM-768 (FIPS 203) behind three functions and plain bytes.
//!
//! The rest of the crate never names a type of the `ml-kem` library:
//! public keys and ciphertexts cross this boundary as byte slices, and
//! the shared secret comes out as a `Secret`. Changing the library, or
//! the algorithm, changes this file only.
use crate::errors::{Error, Result};
use crate::secrets::Secret;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use zeroize::Zeroize;

pub const PUBLIC_KEY_BYTES: usize = 1184;
pub const CIPHERTEXT_BYTES: usize = 1088;
pub const SHARED_SECRET_BYTES: usize = 32;

/// The private half. It never leaves this module as bytes.
pub struct PrivateKey(DecapsulationKey<MlKem768>);

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "kem::PrivateKey(redacted)")
    }
}

pub type SharedSecret = Secret<SHARED_SECRET_BYTES>;

/// A new key pair: the private key, and the public key as bytes ready
/// to be sent.
pub fn generate() -> (PrivateKey, Vec<u8>) {
    let (private, public) = MlKem768::generate_keypair();
    (PrivateKey(private), public.to_bytes().to_vec())
}

/// Sender's side. Checks that `public_key` really is an ML-KEM-768 key,
/// then returns a ciphertext for its owner and the shared secret.
pub fn encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
    if public_key.len() != PUBLIC_KEY_BYTES {
        return Err(Error::InvalidLength {
            expected: PUBLIC_KEY_BYTES,
            got: public_key.len(),
        });
    }
    let public = EncapsulationKey::<MlKem768>::new_from_slice(public_key)
        .map_err(|_| Error::InvalidKey)?;
    let (ciphertext, mut shared) = public.encapsulate();
    let secret = Secret::from_slice(&shared)?;
    shared.zeroize();
    Ok((ciphertext.to_vec(), secret))
}

/// Receiver's side. A ciphertext of the wrong length is an error. A
/// ciphertext of the right length ALWAYS gives a secret: if it was
/// changed on the way, a different one (see lesson 6).
pub fn decapsulate(
    private: &PrivateKey,
    ciphertext: &[u8],
) -> Result<SharedSecret> {
    let mut shared = private.0.decapsulate_slice(ciphertext).map_err(|_| {
        Error::InvalidLength {
            expected: CIPHERTEXT_BYTES,
            got: ciphertext.len(),
        }
    })?;
    let secret = Secret::from_slice(&shared)?;
    shared.zeroize();
    Ok(secret)
}
