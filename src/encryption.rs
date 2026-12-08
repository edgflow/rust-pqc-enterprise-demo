//! From a shared secret to sealed messages.
//!
//! HKDF-SHA256 turns the KEM's shared secret into one key per
//! direction; ChaCha20-Poly1305 seals each message under a nonce that
//! is a counter and is never used twice.
use crate::errors::{Error, Result};
use crate::kem::SharedSecret;
use crate::secrets::Secret;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

/// Who is speaking. Each direction has its own key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    InitiatorToResponder,
    ResponderToInitiator,
}

impl Direction {
    /// The HKDF label: protocol, version, purpose. A key derived for
    /// one purpose can never be mistaken for another.
    fn label(self) -> &'static [u8] {
        match self {
            Direction::InitiatorToResponder => {
                b"pqc-envelope/v1/key/initiator-to-responder"
            }
            Direction::ResponderToInitiator => {
                b"pqc-envelope/v1/key/responder-to-initiator"
            }
        }
    }
}

/// SHA-256 of everything both sides saw during the key exchange.
pub fn transcript_hash(public_key: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"pqc-envelope/v1/transcript");
    hash.update(public_key);
    hash.update(ciphertext);
    hash.finalize().into()
}

/// One 32-byte key for one direction, bound to this exchange.
pub fn derive_key(
    shared: &SharedSecret,
    transcript: &[u8; 32],
    direction: Direction,
) -> Secret<32> {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(transcript), shared.expose())
        .expand(direction.label(), &mut key)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    Secret::from_bytes(key)
}

/// Bytes a sealed message is longer than its body: an 8-byte counter
/// in front and a 16-byte authentication tag behind.
pub const OVERHEAD: usize = 8 + 16;

fn nonce_for(counter: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::from(nonce)
}

/// Seals messages in one direction. The counter is the nonce.
pub struct Sealer {
    cipher: ChaCha20Poly1305,
    next: u64,
}

impl Sealer {
    pub fn new(key: &Secret<32>) -> Sealer {
        Sealer {
            cipher: ChaCha20Poly1305::new(key.expose().into()),
            next: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_next_for_test(&mut self, next: u64) {
        self.next = next;
    }

    /// `header` is sent in the clear by the caller and only
    /// authenticated here; `body` is encrypted.
    pub fn seal(&mut self, header: &[u8], body: &[u8]) -> Result<Vec<u8>> {
        let counter = self.next;
        self.next = counter.checked_add(1).ok_or(Error::KeyExhausted)?;
        let sealed = self
            .cipher
            .encrypt(
                &nonce_for(counter),
                Payload {
                    msg: body,
                    aad: header,
                },
            )
            .map_err(|_| Error::Rejected)?;
        let mut message = counter.to_be_bytes().to_vec();
        message.extend_from_slice(&sealed);
        Ok(message)
    }
}

/// Opens messages in one direction, each counter exactly once and in
/// order.
pub struct Opener {
    cipher: ChaCha20Poly1305,
    expected: u64,
}

impl Opener {
    pub fn new(key: &Secret<32>) -> Opener {
        Opener {
            cipher: ChaCha20Poly1305::new(key.expose().into()),
            expected: 0,
        }
    }

    pub fn open(&mut self, header: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        if message.len() < OVERHEAD {
            return Err(Error::Rejected);
        }
        let (counter, sealed) = message.split_at(8);
        let counter = u64::from_be_bytes(counter.try_into().expect("8 bytes"));
        if counter != self.expected {
            return Err(Error::Rejected); // a replay, or out of order
        }
        let body = self
            .cipher
            .decrypt(
                &nonce_for(counter),
                Payload {
                    msg: sealed,
                    aad: header,
                },
            )
            .map_err(|_| Error::Rejected)?;
        self.expected += 1; // only after the tag was accepted
        Ok(body)
    }
}
