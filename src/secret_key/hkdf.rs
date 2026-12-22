//! HMAC-based Extract-and-Expand Key Derivation Function (HKDF)

use super::Algorithm;
use crate::{
    algorithm::HKDFSHA256_ALG_ID,
    encoding::{DASHERIZED_ENCODING, Encodable, Encoding, URI_ENCODING},
    error::Error,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Size of an HKDF-SHA-256 secret key
pub const HKDFSHA256_KEY_SIZE: usize = 32;

/// HKDF secret key
#[derive(Clone)]
pub struct HkdfSha256Key {
    /// HKDF input key material
    ikm: Box<[u8; HKDFSHA256_KEY_SIZE]>,

    /// Key type to derive (if specified)
    derived_alg: Option<Algorithm>,
}

impl HkdfSha256Key {
    /// Create a new HKDF-SHA-256 key
    pub fn new(bytes: &[u8], derived_alg: Algorithm) -> Result<Self, Error> {
        Algorithm::HkdfSha256.check_derivation(derived_alg)?;
        let mut key = Self::try_from(bytes)?;
        key.derived_alg = Some(derived_alg);
        Ok(key)
    }

    /// Get the algorithm for the key to derive (if specified)
    pub fn derived_alg(&self) -> Option<Algorithm> {
        self.derived_alg
    }
}

impl AsRef<[u8; HKDFSHA256_KEY_SIZE]> for HkdfSha256Key {
    fn as_ref(&self) -> &[u8; HKDFSHA256_KEY_SIZE] {
        &self.ikm
    }
}

impl Drop for HkdfSha256Key {
    fn drop(&mut self) {
        self.ikm.zeroize();
    }
}

impl HkdfSha256Key {
    fn encode(&self, encoding: &Encoding) -> String {
        let mut algorithm = HKDFSHA256_ALG_ID.to_owned();
        if let Some(derived) = self.derived_alg {
            algorithm.push(encoding.combine);
            algorithm.push_str(&derived.to_string());
        }
        encoding.encode(encoding.secret_key_scheme, &algorithm, self.as_ref())
    }
}

impl Encodable for HkdfSha256Key {
    fn to_uri_string(&self) -> String {
        self.encode(URI_ENCODING)
    }

    fn to_dasherized_string(&self) -> String {
        self.encode(DASHERIZED_ENCODING)
    }
}

impl TryFrom<&[u8]> for HkdfSha256Key {
    type Error = Error;

    fn try_from(slice: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            ikm: super::boxed_key(slice)?,
            derived_alg: None,
        })
    }
}

impl ZeroizeOnDrop for HkdfSha256Key {}
