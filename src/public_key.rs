//! Public key types

use crate::{
    algorithm::{ED25519_ALG_ID, MLKEM512_ALG_ID, MLKEM768_ALG_ID, MLKEM1024_ALG_ID},
    encoding::Encodable,
    error::Error,
};
use std::{
    fmt::{self, Display},
    str::FromStr,
};

/// Ed25519 elliptic curve digital signature algorithm (RFC 8032)
mod ed25519;
mod mlkem;

pub(crate) use self::ed25519::ED25519_PUBKEY_SIZE;
pub use self::{
    ed25519::Ed25519PublicKey,
    mlkem::{MlKem512PublicKey, MlKem768PublicKey, MlKem1024PublicKey},
};

/// Public key algorithms
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum Algorithm {
    /// Ed25519 (RFC 8032)
    Ed25519,
    /// ML-KEM-512 (FIPS 203)
    MlKem512,
    /// ML-KEM-768 (FIPS 203)
    MlKem768,
    /// ML-KEM-1024 (FIPS 203)
    MlKem1024,
}

impl Algorithm {
    /// CryptoURI algorithm name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => ED25519_ALG_ID,
            Self::MlKem512 => MLKEM512_ALG_ID,
            Self::MlKem768 => MLKEM768_ALG_ID,
            Self::MlKem1024 => MLKEM1024_ALG_ID,
        }
    }

    /// Length of the raw public key in bytes.
    pub const fn key_size(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_PUBKEY_SIZE,
            Self::MlKem512 => mlkem::MLKEM512_PUBKEY_SIZE,
            Self::MlKem768 => mlkem::MLKEM768_PUBKEY_SIZE,
            Self::MlKem1024 => mlkem::MLKEM1024_PUBKEY_SIZE,
        }
    }
}

impl Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Algorithm {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        Ok(match s {
            ED25519_ALG_ID => Self::Ed25519,
            MLKEM512_ALG_ID => Self::MlKem512,
            MLKEM768_ALG_ID => Self::MlKem768,
            MLKEM1024_ALG_ID => Self::MlKem1024,
            _ => return Err(Error::Algorithm(s.to_owned())),
        })
    }
}

/// Public key payloads with the length required by the named algorithm.
///
/// Applications must validate the key before use. In particular, apply the
/// encapsulation key check in FIPS 203, Section 7.2 before ML-KEM encapsulation.
pub enum PublicKey {
    /// Ed25519 (RFC 8032) public key
    Ed25519(Ed25519PublicKey),

    /// ML-KEM-512 encapsulation key
    MlKem512(MlKem512PublicKey),

    /// ML-KEM-768 encapsulation key
    MlKem768(MlKem768PublicKey),

    /// ML-KEM-1024 encapsulation key
    MlKem1024(MlKem1024PublicKey),
}

impl PublicKey {
    /// Create a new `PublicKey`, checking the algorithm name and byte length.
    pub fn new(alg: &str, bytes: &[u8]) -> Result<Self, Error> {
        Ok(match alg.parse()? {
            Algorithm::Ed25519 => Self::Ed25519(bytes.try_into()?),
            Algorithm::MlKem512 => Self::MlKem512(bytes.try_into()?),
            Algorithm::MlKem768 => Self::MlKem768(bytes.try_into()?),
            Algorithm::MlKem1024 => Self::MlKem1024(bytes.try_into()?),
        })
    }

    /// Return the public key algorithm, including the ML-KEM parameter set.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Ed25519(_) => Algorithm::Ed25519,
            Self::MlKem512(_) => Algorithm::MlKem512,
            Self::MlKem768(_) => Algorithm::MlKem768,
            Self::MlKem1024(_) => Algorithm::MlKem1024,
        }
    }

    /// Return an `Ed25519PublicKey` if the underlying public key is Ed25519
    pub fn ed25519_key(&self) -> Option<&Ed25519PublicKey> {
        match self {
            PublicKey::Ed25519(key) => Some(key),
            _ => None,
        }
    }

    /// Is this `PublicKey` an Ed25519 public key?
    pub fn is_ed25519_key(&self) -> bool {
        self.ed25519_key().is_some()
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Ed25519(key) => key.as_ref(),
            Self::MlKem512(key) => key.as_ref(),
            Self::MlKem768(key) => key.as_ref(),
            Self::MlKem1024(key) => key.as_ref(),
        }
    }
}

impl Encodable for PublicKey {
    /// Serialize this `PublicKey` as a URI-encoded `String`
    fn to_uri_string(&self) -> String {
        match self {
            PublicKey::Ed25519(key) => key.to_uri_string(),
            PublicKey::MlKem512(key) => key.to_uri_string(),
            PublicKey::MlKem768(key) => key.to_uri_string(),
            PublicKey::MlKem1024(key) => key.to_uri_string(),
        }
    }

    /// Serialize this `PublicKey` as a "dasherized" `String`
    fn to_dasherized_string(&self) -> String {
        match self {
            PublicKey::Ed25519(key) => key.to_dasherized_string(),
            PublicKey::MlKem512(key) => key.to_dasherized_string(),
            PublicKey::MlKem768(key) => key.to_dasherized_string(),
            PublicKey::MlKem1024(key) => key.to_dasherized_string(),
        }
    }
}
