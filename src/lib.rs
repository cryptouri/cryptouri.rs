//! Typed Bech32m encodings for keys, signatures, digests, and public key fingerprints.
//!
//! Parse the original text with [`CryptoUri::parse_uri`] or
//! [`CryptoUri::parse_dasherized`]. Both check the type, size, and checksum.
//! Check the algorithm and validate the key for the intended operation before use.
//! The optional [`CryptoUri::fragment`] is an unauthenticated comment.
//!
//! ```
//! use cryptouri::{CryptoUri, Encodable, Error, Fingerprint, PublicKey};
//!
//! // Authenticate a candidate against a fingerprint from a trusted source.
//! fn check_key(token: &str, expected: &Fingerprint) -> Result<(), Error> {
//!     let uri = CryptoUri::parse_dasherized(token)?;
//!     let key = uri.public_key().ok_or(Error::Parse)?;
//!     expected.verify(key)
//! }
//!
//! let key = PublicKey::new("ed25519", &[42; 32])?;
//! let expected = key.fingerprint();
//! check_key(&key.to_dasherized_string(), &expected)?;
//! # Ok::<(), Error>(())
//! ```
//!
//! The optional `spki` feature computes fingerprints from a DER
//! SubjectPublicKeyInfo. Precomputed SHA-256 digests work without it.

#![doc(
    html_logo_url = "https://avatars3.githubusercontent.com/u/40766087?u=0267cf8b7fe892bbf35b6114d9eb48adc057d6ff"
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms, unused_qualifications)]

#[macro_use]
mod encoding;
pub mod error;

pub mod algorithm;
pub mod fingerprint;
pub mod hash;
mod parts;
pub mod public_key;
pub mod secret_key;
pub mod signature;

pub use crate::{
    encoding::Encodable,
    error::Error,
    fingerprint::{Fingerprint, FingerprintTarget},
    hash::Hash,
    public_key::PublicKey,
    secret_key::SecretKey,
    signature::Signature,
};

use crate::encoding::{DASHERIZED_ENCODING, URI_ENCODING};

/// `CryptoUri`: URI-based format for encoding cryptographic objects
pub struct CryptoUri {
    /// Kind of `CryptoUri` (e.g. secret key, public key, hashes, signatures)
    kind: CryptoUriKind,

    /// URI fragment (i.e. everything after `#`)
    fragment: Option<String>,
}

/// Kinds of `CryptoUri`s
pub enum CryptoUriKind {
    /// A public key fingerprint with an explicit target.
    Fingerprint(Fingerprint),

    /// Hashes (i.e. cryptographic digests)
    Hash(Hash),

    /// Public keys (always asymmetric)
    PublicKey(PublicKey),

    /// Secret keys (symmetric or asymmetric)
    SecretKey(SecretKey),

    /// Digital signatures (always asymmetric)
    Signature(Signature),
}

impl CryptoUri {
    /// Parse a Bech32m URI. The optional fragment is outside the checksum.
    pub fn parse_uri(uri: &str) -> Result<Self, Error> {
        parts::parse(uri, URI_ENCODING)
    }

    /// Parse a Bech32m dash-separated token, which cannot have a fragment.
    pub fn parse_dasherized(token: &str) -> Result<Self, Error> {
        parts::parse(token, DASHERIZED_ENCODING)
    }

    /// Return the fingerprint carried by a `crypto:fingerprint:` URI.
    ///
    /// To compute a fingerprint for a public key, use [`PublicKey::fingerprint`].
    pub fn fingerprint(&self) -> Option<&Fingerprint> {
        match &self.kind {
            CryptoUriKind::Fingerprint(fingerprint) => Some(fingerprint),
            _ => None,
        }
    }

    /// Does this object carry a public key fingerprint?
    pub fn is_fingerprint(&self) -> bool {
        self.fingerprint().is_some()
    }

    /// Return the `CryptoUriKind` for this URI
    pub fn kind(&self) -> &CryptoUriKind {
        &self.kind
    }

    /// Return a `SecretKey` if the underlying URI is a `crypto:sec:key:`
    pub fn secret_key(&self) -> Option<&SecretKey> {
        match &self.kind {
            CryptoUriKind::SecretKey(key) => Some(key),
            _ => None,
        }
    }

    /// Is this `CryptoUri` a `crypto:sec:key:`?
    pub fn is_secret_key(&self) -> bool {
        self.secret_key().is_some()
    }

    /// Return a `PublicKey` if the underlying URI is a `crypto:pub:key:`
    pub fn public_key(&self) -> Option<&PublicKey> {
        match &self.kind {
            CryptoUriKind::PublicKey(key) => Some(key),
            _ => None,
        }
    }

    /// Is this CryptoUri a `crypto:pub:key:`?
    pub fn is_public_key(&self) -> bool {
        self.public_key().is_some()
    }

    /// Return a `Hash` if the underlying URI is a `crypto:hash:`
    pub fn hash(&self) -> Option<&Hash> {
        match &self.kind {
            CryptoUriKind::Hash(hash) => Some(hash),
            _ => None,
        }
    }

    /// Is this CryptoUri a `crypto:hash:`?
    pub fn is_hash(&self) -> bool {
        self.hash().is_some()
    }

    /// Return a `Signature` if the underlying URI is a `crypto:sig:`
    pub fn signature(&self) -> Option<&Signature> {
        match &self.kind {
            CryptoUriKind::Signature(sig) => Some(sig),
            _ => None,
        }
    }

    /// Is this CryptoUri a `crypto:sig:`?
    pub fn is_signature(&self) -> bool {
        self.signature().is_some()
    }

    /// Obtain the fragment for this URI (i.e. everything after `#`)
    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }
}

impl Encodable for CryptoUri {
    /// Serialize this `CryptoUri` as a URI-encoded `String`
    fn to_uri_string(&self) -> String {
        match &self.kind {
            CryptoUriKind::Fingerprint(fp) => fp.to_uri_string(),
            CryptoUriKind::Hash(hash) => hash.to_uri_string(),
            CryptoUriKind::PublicKey(pk) => pk.to_uri_string(),
            CryptoUriKind::SecretKey(sk) => sk.to_uri_string(),
            CryptoUriKind::Signature(sig) => sig.to_uri_string(),
        }
    }

    /// Serialize this `CryptoUri` as a "dasherized" `String`
    fn to_dasherized_string(&self) -> String {
        match &self.kind {
            CryptoUriKind::Fingerprint(fp) => fp.to_dasherized_string(),
            CryptoUriKind::Hash(hash) => hash.to_dasherized_string(),
            CryptoUriKind::PublicKey(pk) => pk.to_dasherized_string(),
            CryptoUriKind::SecretKey(sk) => sk.to_dasherized_string(),
            CryptoUriKind::Signature(sig) => sig.to_dasherized_string(),
        }
    }
}
