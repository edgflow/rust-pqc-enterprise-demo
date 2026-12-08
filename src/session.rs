//! The application interface between the two organizations.
//!
//! Three messages cross the network: the responder's public key, the
//! initiator's KEM ciphertext, and then sealed messages either way.
use crate::encryption::{
    Direction, Opener, Sealer, derive_key, transcript_hash,
};
use crate::errors::{Error, Result};
use crate::kem;
use sha2::{Digest, Sha256};

/// One end of an established channel.
pub struct Session {
    send: Sealer,
    receive: Opener,
}

impl Session {
    fn new(
        shared: &kem::SharedSecret,
        public_key: &[u8],
        ciphertext: &[u8],
        sending: Direction,
        receiving: Direction,
    ) -> Session {
        let transcript = transcript_hash(public_key, ciphertext);
        Session {
            send: Sealer::new(&derive_key(shared, &transcript, sending)),
            receive: Opener::new(&derive_key(shared, &transcript, receiving)),
        }
    }

    pub fn seal(&mut self, header: &[u8], body: &[u8]) -> Result<Vec<u8>> {
        self.send.seal(header, body)
    }

    pub fn open(&mut self, header: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        self.receive.open(header, message)
    }
}

/// The side that owns the long-lived key pair (Atlas Freight).
pub struct Responder {
    private: kem::PrivateKey,
    public: Vec<u8>,
}

impl Responder {
    pub fn new() -> Responder {
        let (private, public) = kem::generate();
        Responder { private, public }
    }

    /// Message 1: the public key, for anyone.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Receives message 2 and builds this side's session.
    pub fn accept(&self, ciphertext: &[u8]) -> Result<Session> {
        let shared = kem::decapsulate(&self.private, ciphertext)?;
        Ok(Session::new(
            &shared,
            &self.public,
            ciphertext,
            Direction::ResponderToInitiator,
            Direction::InitiatorToResponder,
        ))
    }
}

impl Default for Responder {
    fn default() -> Responder {
        Responder::new()
    }
}

/// The side that starts (Harbor Bank). Receives message 1, returns
/// message 2 and this side's session.
pub fn initiate(public_key: &[u8]) -> Result<(Vec<u8>, Session)> {
    let (ciphertext, shared) = kem::encapsulate(public_key)?;
    let session = Session::new(
        &shared,
        public_key,
        &ciphertext,
        Direction::InitiatorToResponder,
        Direction::ResponderToInitiator,
    );
    Ok((ciphertext, session))
}

/// A short name for a public key: its SHA-256. Compared out of band
/// (a phone call, a contract annex), it tells a key from a substitute.
pub fn fingerprint(public_key: &[u8]) -> [u8; 32] {
    Sha256::digest(public_key).into()
}

/// `initiate`, but only to the key we were told to expect.
pub fn initiate_pinned(
    public_key: &[u8],
    expected: &[u8; 32],
) -> Result<(Vec<u8>, Session)> {
    if fingerprint(public_key) != *expected {
        return Err(Error::UntrustedKey);
    }
    initiate(public_key)
}
