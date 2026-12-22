//! Secret Key types

mod aesgcm;
mod chacha20poly1305;
mod ed25519;
mod hkdf;
mod mlkem;

pub use self::{
    aesgcm::{Aes128GcmKey, Aes256GcmKey},
    chacha20poly1305::ChaCha20Poly1305Key,
    ed25519::Ed25519SecretKey,
    hkdf::HkdfSha256Key,
    mlkem::{MlKem512Seed, MlKem768Seed, MlKem1024Seed},
};

use crate::{
    algorithm::{
        AES128GCM_ALG_ID, AES256GCM_ALG_ID, CHACHA20POLY1305_ALG_ID, ED25519_ALG_ID,
        HKDFSHA256_ALG_ID, MLKEM512_ALG_ID, MLKEM768_ALG_ID, MLKEM1024_ALG_ID,
    },
    encoding::Encodable,
    error::Error,
};
use std::{
    fmt::{self, Display},
    str::FromStr,
};

/// Copy directly into the allocation that the key type clears on drop.
fn boxed_key<const N: usize>(bytes: &[u8]) -> Result<Box<[u8; N]>, Error> {
    if bytes.len() != N {
        return Err(Error::Length {
            actual: bytes.len(),
            expected: N,
        });
    }

    let mut key = Box::new([0; N]);
    key.copy_from_slice(bytes);
    Ok(key)
}

/// Secret key algorithms
// TODO(tarcieri): factor these apart by algorithm category (AEADs, KDFs, signature etc)
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum Algorithm {
    /// AES-128 in Galois/Counter Mode
    Aes128Gcm,

    /// AES-256 in Galois/Counter Mode
    Aes256Gcm,

    /// ChaCha20Poly1305 AEAD
    ChaCha20Poly1305,

    /// Ed25519
    Ed25519,

    /// HKDF (RFC 5869) instantiated with HMAC-SHA-256
    HkdfSha256,

    /// ML-KEM-512 (FIPS 203)
    MlKem512,

    /// ML-KEM-768 (FIPS 203)
    MlKem768,

    /// ML-KEM-1024 (FIPS 203)
    MlKem1024,
}

impl Algorithm {
    /// Restrict derivation labels to the four outputs in the specification.
    pub(crate) fn check_derivation(self, output: Self) -> Result<(), Error> {
        if self != Self::HkdfSha256 {
            return Err(Error::Algorithm(self.to_string()));
        }
        match output {
            Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305 | Self::Ed25519 => Ok(()),
            _ => Err(Error::Algorithm(output.to_string())),
        }
    }

    /// The payload carries the input key even for a derived algorithm.
    pub(crate) const fn key_size(self) -> usize {
        match self {
            Self::Aes128Gcm => aesgcm::AES128_KEY_SIZE,
            Self::Aes256Gcm => aesgcm::AES256_KEY_SIZE,
            Self::ChaCha20Poly1305 => chacha20poly1305::CHACHA20POLY1305_KEY_SIZE,
            Self::Ed25519 => ed25519::ED25519_SEC_KEY_SIZE,
            Self::HkdfSha256 => hkdf::HKDFSHA256_KEY_SIZE,
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => mlkem::MLKEM_SEED_SIZE,
        }
    }
}

impl Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Algorithm::Aes128Gcm => AES128GCM_ALG_ID,
            Algorithm::Aes256Gcm => AES256GCM_ALG_ID,
            Algorithm::ChaCha20Poly1305 => CHACHA20POLY1305_ALG_ID,
            Algorithm::Ed25519 => ED25519_ALG_ID,
            Algorithm::HkdfSha256 => HKDFSHA256_ALG_ID,
            Algorithm::MlKem512 => MLKEM512_ALG_ID,
            Algorithm::MlKem768 => MLKEM768_ALG_ID,
            Algorithm::MlKem1024 => MLKEM1024_ALG_ID,
        })
    }
}

impl FromStr for Algorithm {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Ok(match s {
            AES128GCM_ALG_ID => Algorithm::Aes128Gcm,
            AES256GCM_ALG_ID => Algorithm::Aes256Gcm,
            CHACHA20POLY1305_ALG_ID => Algorithm::ChaCha20Poly1305,
            ED25519_ALG_ID => Algorithm::Ed25519,
            HKDFSHA256_ALG_ID => Algorithm::HkdfSha256,
            MLKEM512_ALG_ID => Algorithm::MlKem512,
            MLKEM768_ALG_ID => Algorithm::MlKem768,
            MLKEM1024_ALG_ID => Algorithm::MlKem1024,
            _ => return Err(Error::Algorithm(s.to_owned())),
        })
    }
}

/// Secret key types
pub enum SecretKey {
    /// AES-128 in Galois/Counter Mode
    Aes128Gcm(Aes128GcmKey),

    /// AES-256 in Galois/Counter Mode
    Aes256Gcm(Aes256GcmKey),

    /// ChaCha20Poly1305 AEAD
    ChaCha20Poly1305(ChaCha20Poly1305Key),

    /// Ed25519 secret seed
    Ed25519(Ed25519SecretKey),

    /// HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
    /// instantiated with HMAC-SHA-256
    HkdfSha256(HkdfSha256Key),

    /// ML-KEM-512 secret seed
    MlKem512(MlKem512Seed),

    /// ML-KEM-768 secret seed
    MlKem768(MlKem768Seed),

    /// ML-KEM-1024 secret seed
    MlKem1024(MlKem1024Seed),
}

impl SecretKey {
    /// The algorithm of the stored key material. For HKDF, see
    /// [`HkdfSha256Key::derived_alg`] for the intended output.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Aes128Gcm(_) => Algorithm::Aes128Gcm,
            Self::Aes256Gcm(_) => Algorithm::Aes256Gcm,
            Self::ChaCha20Poly1305(_) => Algorithm::ChaCha20Poly1305,
            Self::Ed25519(_) => Algorithm::Ed25519,
            Self::HkdfSha256(_) => Algorithm::HkdfSha256,
            Self::MlKem512(_) => Algorithm::MlKem512,
            Self::MlKem768(_) => Algorithm::MlKem768,
            Self::MlKem1024(_) => Algorithm::MlKem1024,
        }
    }

    /// Create a new `SecretKey` for the given algorithm
    ///
    /// For ML-KEM, supply the 32-byte `d` followed by the 32-byte `z` from
    /// FIPS 203, Algorithm 16. The expanded decapsulation key is invalid here.
    pub fn new(alg: &str, slice: &[u8]) -> Result<Self, Error> {
        Ok(match alg.parse()? {
            Algorithm::Aes128Gcm => Self::Aes128Gcm(slice.try_into()?),
            Algorithm::Aes256Gcm => Self::Aes256Gcm(slice.try_into()?),
            Algorithm::ChaCha20Poly1305 => Self::ChaCha20Poly1305(slice.try_into()?),
            Algorithm::Ed25519 => Self::Ed25519(slice.try_into()?),
            Algorithm::HkdfSha256 => Self::HkdfSha256(slice.try_into()?),
            Algorithm::MlKem512 => Self::MlKem512(slice.try_into()?),
            Algorithm::MlKem768 => Self::MlKem768(slice.try_into()?),
            Algorithm::MlKem1024 => Self::MlKem1024(slice.try_into()?),
        })
    }

    /// Store HKDF input key material with one intended output algorithm.
    pub fn new_combination(algs: &[&str], slice: &[u8]) -> Result<Self, Error> {
        let [kdf, output] = algs else {
            return Err(Error::Parse);
        };
        if *kdf != HKDFSHA256_ALG_ID {
            return Err(Error::Algorithm((*kdf).to_owned()));
        }

        let key = HkdfSha256Key::new(slice, output.parse()?)?;
        Ok(SecretKey::HkdfSha256(key))
    }

    /// Return an `Aes128GcmKey` if the underlying secret key is AES-128-GCM
    pub fn aes128gcm_key(&self) -> Option<&Aes128GcmKey> {
        match self {
            SecretKey::Aes128Gcm(key) => Some(key),
            _ => None,
        }
    }

    /// Is this `SecretKey` an AES-128-GCM secret key?
    pub fn is_aes128gcm_key(&self) -> bool {
        self.aes128gcm_key().is_some()
    }

    /// Return an `Aes256GcmKey` if the underlying secret key is AES-256-GCM
    pub fn aes256gcm_key(&self) -> Option<&Aes256GcmKey> {
        match self {
            SecretKey::Aes256Gcm(key) => Some(key),
            _ => None,
        }
    }

    /// Is this `SecretKey` an AES-256-GCM secret key?
    pub fn is_aes256gcm_key(&self) -> bool {
        self.aes256gcm_key().is_some()
    }

    /// Return an `Ed25519SecretKey` if the underlying secret key is Ed25519
    pub fn ed25519_key(&self) -> Option<&Ed25519SecretKey> {
        match self {
            SecretKey::Ed25519(key) => Some(key),
            _ => None,
        }
    }

    /// Is this `SecretKey` an Ed25519 secret key?
    pub fn is_ed25519_key(&self) -> bool {
        self.ed25519_key().is_some()
    }

    /// Return an `HkdfSha256Key` if the underlying secret key is HKDF-SHA-256
    pub fn hkdfsha256_key(&self) -> Option<&HkdfSha256Key> {
        match self {
            SecretKey::HkdfSha256(key) => Some(key),
            _ => None,
        }
    }

    /// Is this `SecretKey` an HKDF-SHA-256 key?
    pub fn is_hkdfsha256_key(&self) -> bool {
        self.hkdfsha256_key().is_some()
    }
}

impl AsRef<[u8]> for SecretKey {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Aes128Gcm(key) => key.as_ref(),
            Self::Aes256Gcm(key) => key.as_ref(),
            Self::ChaCha20Poly1305(key) => key.as_ref(),
            Self::Ed25519(key) => key.as_ref(),
            Self::HkdfSha256(key) => key.as_ref(),
            Self::MlKem512(key) => key.as_ref(),
            Self::MlKem768(key) => key.as_ref(),
            Self::MlKem1024(key) => key.as_ref(),
        }
    }
}

impl Encodable for SecretKey {
    /// Serialize this `SecretKey` as a URI-encoded `String`
    fn to_uri_string(&self) -> String {
        match self {
            SecretKey::Aes128Gcm(key) => key.to_uri_string(),
            SecretKey::Aes256Gcm(key) => key.to_uri_string(),
            SecretKey::ChaCha20Poly1305(key) => key.to_uri_string(),
            SecretKey::Ed25519(key) => key.to_uri_string(),
            SecretKey::HkdfSha256(key) => key.to_uri_string(),
            SecretKey::MlKem512(key) => key.to_uri_string(),
            SecretKey::MlKem768(key) => key.to_uri_string(),
            SecretKey::MlKem1024(key) => key.to_uri_string(),
        }
    }

    /// Serialize this `SecretKey` as a "dasherized" `String`
    fn to_dasherized_string(&self) -> String {
        match self {
            SecretKey::Aes128Gcm(key) => key.to_dasherized_string(),
            SecretKey::Aes256Gcm(key) => key.to_dasherized_string(),
            SecretKey::ChaCha20Poly1305(key) => key.to_dasherized_string(),
            SecretKey::Ed25519(key) => key.to_dasherized_string(),
            SecretKey::HkdfSha256(key) => key.to_dasherized_string(),
            SecretKey::MlKem512(key) => key.to_dasherized_string(),
            SecretKey::MlKem768(key) => key.to_dasherized_string(),
            SecretKey::MlKem1024(key) => key.to_dasherized_string(),
        }
    }
}
