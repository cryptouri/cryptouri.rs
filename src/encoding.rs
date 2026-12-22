//! CryptoURI framing. Both text forms use the same binary payload.

use bech32ct::{Codec, Variant};
use zeroize::Zeroizing;

pub(crate) struct Encoding {
    pub(crate) fingerprint_scheme: &'static str,
    pub(crate) hash_scheme: &'static str,
    pub(crate) public_key_scheme: &'static str,
    pub(crate) secret_key_scheme: &'static str,
    pub(crate) signature_scheme: &'static str,
    pub(crate) delimiter: char,
    pub(crate) combine: char,
}

pub(crate) const URI_ENCODING: &Encoding = &Encoding {
    fingerprint_scheme: "crypto:fingerprint:",
    hash_scheme: "crypto:hash:",
    public_key_scheme: "crypto:pub:key:",
    secret_key_scheme: "crypto:sec:key:",
    signature_scheme: "crypto:sig:",
    delimiter: ':',
    combine: '+',
};

pub(crate) const DASHERIZED_ENCODING: &Encoding = &Encoding {
    fingerprint_scheme: "crypto-fingerprint-",
    hash_scheme: "crypto-hash-",
    public_key_scheme: "crypto-pub-key-",
    secret_key_scheme: "crypto-sec-key-",
    signature_scheme: "crypto-sig-",
    delimiter: '-',
    combine: '_',
};

impl Encoding {
    pub(crate) fn codec(&self) -> Codec {
        Codec::unbounded(self.delimiter as u8).expect("ASCII punctuation")
    }

    /// The human-readable part (HRP) includes the object type and algorithm.
    /// Changing the punctuation inside the HRP requires a new checksum.
    pub(crate) fn encode(&self, scheme: &str, algorithm: &str, bytes: &[u8]) -> String {
        let hrp = format!("{scheme}{algorithm}");
        let codec = self.codec();
        let len = codec
            .encoded_len(hrp.len(), bytes.len())
            .expect("registered type fits in a Rust string");
        let mut buf = Zeroizing::new(vec![0; len]);
        let wire = codec
            .encode(Variant::Bech32m, hrp.as_bytes(), bytes, &mut buf)
            .expect("valid HRP and exact output length");
        std::str::from_utf8(wire)
            .expect("ASCII encoding")
            .to_owned()
    }
}

/// Serialize a cryptographic object with a Bech32m checksum.
///
/// Secret keys produce secret strings. The caller is responsible for clearing
/// those strings after use. Neither representation includes a URI fragment.
pub trait Encodable {
    /// Encode this object as a URI.
    fn to_uri_string(&self) -> String;

    /// Encode this object as a dash-separated token.
    fn to_dasherized_string(&self) -> String;
}

macro_rules! impl_encodable {
    ($scheme:ident, $name:ident, $alg:expr) => {
        impl $crate::Encodable for $name {
            fn to_uri_string(&self) -> String {
                use $crate::encoding::URI_ENCODING;
                URI_ENCODING.encode(URI_ENCODING.$scheme, $alg, self.as_ref())
            }

            fn to_dasherized_string(&self) -> String {
                use $crate::encoding::DASHERIZED_ENCODING;
                DASHERIZED_ENCODING.encode(DASHERIZED_ENCODING.$scheme, $alg, self.as_ref())
            }
        }
    };
}
