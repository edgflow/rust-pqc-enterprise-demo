//! One error type for the whole crate.
//!
//! A cryptographic error says what kind of thing failed and never
//! carries key material, plaintext, or the reason a check failed.
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The operating system could not give us random bytes. There is
    /// no safe fallback: stop.
    Randomness,
    /// Bytes of the wrong length where a fixed length is required.
    /// Lengths are public, so they may be reported.
    InvalidLength { expected: usize, got: usize },
    /// Bytes of the right length that are not a valid key.
    InvalidKey,
    /// A valid key, but not the one we were told to expect.
    UntrustedKey,
    /// This key has sealed as many messages as it safely can.
    KeyExhausted,
    /// A decryption or verification did not succeed. Deliberately says
    /// nothing more.
    Rejected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Randomness => write!(f, "no randomness available"),
            Error::InvalidLength { expected, got } => {
                write!(f, "expected {expected} bytes, got {got}")
            }
            Error::InvalidKey => write!(f, "not a valid key"),
            Error::UntrustedKey => write!(f, "not the expected key"),
            Error::KeyExhausted => write!(f, "key exhausted"),
            Error::Rejected => write!(f, "rejected"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
