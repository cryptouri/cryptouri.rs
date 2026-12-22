//! Public key fingerprints as defined by the [CryptoURI specification].
//!
//! [CryptoURI specification]: https://github.com/cryptouri/cryptouri-spec/blob/main/cryptouri.md#public-key-fingerprints

use crate::{
    Encodable, Error, PublicKey,
    algorithm::SHA256_ALG_ID,
    encoding::{DASHERIZED_ENCODING, Encoding, URI_ENCODING},
    public_key::Algorithm,
};
use ctutils::CtEq;
use sha2::{Digest, Sha256};
use std::str::FromStr;

/// The representation hashed to produce a fingerprint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FingerprintTarget {
    /// Canonical public key URI for this algorithm.
    PublicKey(Algorithm),

    /// Complete DER SubjectPublicKeyInfo (RFC 7469, Section 2.4).
    Spki,
}

impl FingerprintTarget {
    /// Target label in the fingerprint's human-readable part.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PublicKey(algorithm) => algorithm.as_str(),
            Self::Spki => "spki",
        }
    }
}

impl FromStr for FingerprintTarget {
    type Err = Error;

    fn from_str(label: &str) -> Result<Self, Error> {
        match label {
            "spki" => Ok(Self::Spki),
            _ => label.parse().map(Self::PublicKey),
        }
    }
}

/// A SHA-256 fingerprint of a public key in one specific representation.
///
/// Obtain the expected fingerprint through a trusted channel. A checksum
/// only detects encoding errors. Use [`Self::verify`] for native fingerprints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fingerprint {
    target: FingerprintTarget,
    digest: [u8; 32],
}

impl PublicKey {
    /// Compute the native fingerprint of this public key.
    pub fn fingerprint(&self) -> Fingerprint {
        // Re-encoding binds the algorithm and the URI's Bech32m checksum.
        // This also discards any comment and replaces a token's checksum.
        let canonical = self.to_uri_string();
        Fingerprint::from_sha256(
            FingerprintTarget::PublicKey(self.algorithm()),
            Sha256::digest(canonical.as_bytes()).into(),
        )
    }
}

impl Fingerprint {
    /// Carry a precomputed digest verbatim, including an existing SPKI pin.
    pub const fn from_sha256(target: FingerprintTarget, digest: [u8; 32]) -> Self {
        Self { target, digest }
    }

    /// Which representation is covered by this fingerprint?
    pub const fn target(&self) -> FingerprintTarget {
        self.target
    }

    /// The 32 digest bytes in SHA-256 output order.
    pub const fn sha256_digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Verify a candidate public key against this expected native fingerprint.
    ///
    /// Reject SPKI targets and mismatched algorithms before hashing the key.
    pub fn verify(&self, key: &PublicKey) -> Result<(), Error> {
        if self.target != FingerprintTarget::PublicKey(key.algorithm()) {
            return Err(Error::FingerprintMismatch);
        }
        self.verify_digest(key.fingerprint().sha256_digest())
    }

    /// Hash the complete DER encoding of a single SubjectPublicKeyInfo.
    ///
    /// When using a certificate, supply only its original SPKI field. Parsing
    /// checks the outer structure. Algorithm-specific key validation belongs
    /// to the caller.
    #[cfg(feature = "spki")]
    pub fn from_spki_der(der: &[u8]) -> Result<Self, Error> {
        use spki::{SubjectPublicKeyInfoRef, der::Decode};

        // Check that exactly one SPKI consumes the input, then hash the
        // original bytes to preserve the algorithm parameters and bit string.
        SubjectPublicKeyInfoRef::from_der(der).map_err(|_| Error::InvalidSpki)?;
        Ok(Self::from_sha256(
            FingerprintTarget::Spki,
            Sha256::digest(der).into(),
        ))
    }

    /// Verify one DER SubjectPublicKeyInfo against this expected SPKI fingerprint.
    #[cfg(feature = "spki")]
    pub fn verify_spki_der(&self, der: &[u8]) -> Result<(), Error> {
        if self.target != FingerprintTarget::Spki {
            return Err(Error::FingerprintMismatch);
        }
        self.verify_digest(Self::from_spki_der(der)?.sha256_digest())
    }

    fn verify_digest(&self, candidate: &[u8; 32]) -> Result<(), Error> {
        if self.digest.ct_eq(candidate).into() {
            Ok(())
        } else {
            Err(Error::FingerprintMismatch)
        }
    }

    fn encode(&self, form: &Encoding) -> String {
        let label = format!("{}{}{SHA256_ALG_ID}", self.target.as_str(), form.delimiter);
        form.encode(form.fingerprint_scheme, &label, &self.digest)
    }
}

impl Encodable for Fingerprint {
    fn to_uri_string(&self) -> String {
        self.encode(URI_ENCODING)
    }

    fn to_dasherized_string(&self) -> String {
        self.encode(DASHERIZED_ENCODING)
    }
}
