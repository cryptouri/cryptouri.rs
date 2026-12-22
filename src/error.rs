//! Error types

use std::fmt::{self, Display};

/// Kinds of errors
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unknown or unsupported algorithm
    Algorithm(String),

    /// Checksum error
    Checksum,

    /// The key did not match the expected fingerprint target or digest.
    FingerprintMismatch,

    /// The input could not be decoded as a single DER SubjectPublicKeyInfo.
    #[cfg(feature = "spki")]
    InvalidSpki,

    /// Length error
    Length {
        /// Actual length
        actual: usize,

        /// Expected length
        expected: usize,
    },

    /// parse error
    Parse,

    /// unknown URI scheme
    Scheme(String),
}

impl std::error::Error for Error {}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Algorithm(alg) => write!(f, "algorithm invalid: '{}'", alg),
            Error::Checksum => write!(f, "checksum invalid"),
            Error::FingerprintMismatch => f.write_str("public key fingerprint mismatch"),
            #[cfg(feature = "spki")]
            Error::InvalidSpki => f.write_str("invalid DER SubjectPublicKeyInfo"),
            Error::Length { expected, actual } => {
                write!(f, "length invalid: {} (expected {})", actual, expected)
            }
            Error::Parse => write!(f, "parse error"),
            Error::Scheme(scheme) => write!(f, "scheme invalid: '{}'", scheme),
        }
    }
}
