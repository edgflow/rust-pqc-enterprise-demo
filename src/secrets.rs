//! A place to keep secret bytes.
//!
//! `Secret` cannot be printed, cannot be copied by accident, compares
//! in constant time and wipes its bytes when it is dropped.
use crate::errors::{Error, Result};
use getrandom::SysRng;
use rand_core::TryRng;
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    /// Fresh random bytes from the operating system, or an error.
    pub fn random() -> Result<Secret<N>> {
        let mut bytes = [0u8; N];
        SysRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| Error::Randomness)?;
        Ok(Secret(bytes))
    }

    pub fn from_bytes(bytes: [u8; N]) -> Secret<N> {
        Secret(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Secret<N>> {
        let bytes = bytes.try_into().map_err(|_| Error::InvalidLength {
            expected: N,
            got: bytes.len(),
        })?;
        Ok(Secret(bytes))
    }

    /// The only way to the bytes. Every use of a secret is a call to
    /// `expose`, so every use can be found with a text search.
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({N} bytes, redacted)")
    }
}

/// Looks at every byte, whatever they are.
impl<const N: usize> PartialEq for Secret<N> {
    fn eq(&self, other: &Secret<N>) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
