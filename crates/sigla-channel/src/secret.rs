//! Key material that is wiped on drop and never rendered.
//!
//! [`SecretKey32`] implements neither `PartialEq` nor any serialization: callers write
//! `.expose_secret()` to store a key, and choose a constant-time comparison themselves.

use std::array::TryFromSliceError;
use std::fmt;

use zeroize::{ZeroizeOnDrop, Zeroizing};

/// A 256-bit key.
#[derive(Clone)]
pub struct SecretKey32(Zeroizing<[u8; 32]>);

impl SecretKey32 {
    pub fn new(value: [u8; 32]) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Returns the key. Do not log it or copy it into a buffer that is not wiped.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for SecretKey32 {
    fn from(value: [u8; 32]) -> Self {
        Self::new(value)
    }
}

impl TryFrom<&[u8]> for SecretKey32 {
    type Error = TryFromSliceError;

    /// Copies straight into a wiped buffer, so the key never sits in a plain stack array.
    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let source: &[u8; 32] = value.try_into()?;
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(source);
        Ok(Self(key))
    }
}

impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

// Upheld by the `Zeroizing` field, which wipes the value when it drops.
impl ZeroizeOnDrop for SecretKey32 {}
