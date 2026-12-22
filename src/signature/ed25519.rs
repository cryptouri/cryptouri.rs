//! Ed25519 signatures

use crate::{algorithm::ED25519_ALG_ID, error::Error};

/// Size of an Ed25519 signature
pub const ED25519_SIGNATURE_SIZE: usize = 64;

/// Ed25519 signature
pub struct Ed25519Signature(pub [u8; ED25519_SIGNATURE_SIZE]);

impl TryFrom<&[u8]> for Ed25519Signature {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self, Error> {
        slice.try_into().map(Self).map_err(|_| Error::Length {
            actual: slice.len(),
            expected: ED25519_SIGNATURE_SIZE,
        })
    }
}

impl AsRef<[u8]> for Ed25519Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0[..]
    }
}

impl_encodable!(signature_scheme, Ed25519Signature, ED25519_ALG_ID);
