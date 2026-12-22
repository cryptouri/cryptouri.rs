//! Read the public type and its size before touching the protected body.

use crate::{
    CryptoUri, CryptoUriKind, Error, Fingerprint, FingerprintTarget, Hash, PublicKey, SecretKey,
    Signature,
    algorithm::{ED25519_ALG_ID, SHA256_ALG_ID},
    encoding::Encoding,
    hash, public_key,
    secret_key::Algorithm,
    signature,
};
use bech32ct::Variant;
use zeroize::Zeroizing;

enum Class {
    Fingerprint(FingerprintTarget),
    Hash,
    PublicKey,
    SecretKey,
    Signature,
}

pub(crate) fn parse(input: &str, encoding: &Encoding) -> Result<CryptoUri, Error> {
    // The scheme determines how many public fields precede the algorithm.
    // Stop at its delimiter. A reverse search would scan the secret body.
    let (class, rest) = if let Some(rest) = input.strip_prefix(encoding.fingerprint_scheme) {
        let (target, rest) = rest.split_once(encoding.delimiter).ok_or(Error::Parse)?;
        (Class::Fingerprint(target.parse()?), rest)
    } else if let Some(rest) = input.strip_prefix(encoding.hash_scheme) {
        (Class::Hash, rest)
    } else if let Some(rest) = input.strip_prefix(encoding.public_key_scheme) {
        (Class::PublicKey, rest)
    } else if let Some(rest) = input.strip_prefix(encoding.secret_key_scheme) {
        (Class::SecretKey, rest)
    } else if let Some(rest) = input.strip_prefix(encoding.signature_scheme) {
        (Class::Signature, rest)
    } else {
        return Err(Error::Parse);
    };
    let (alg, _) = rest.split_once(encoding.delimiter).ok_or(Error::Parse)?;
    let scheme_len = input.len() - rest.len();
    let hrp = &input[..scheme_len + alg.len()];

    // Each registered type supplies its byte count. The optional HKDF
    // suffix describes the derived key, never the bytes stored here.
    let combination = alg.split_once(encoding.combine);
    let size = match (&class, alg) {
        (Class::Hash | Class::Fingerprint(_), SHA256_ALG_ID) => hash::SHA256_HASH_SIZE,
        (Class::PublicKey, _) => alg.parse::<public_key::Algorithm>()?.key_size(),
        (Class::Signature, ED25519_ALG_ID) => signature::ED25519_SIGNATURE_SIZE,
        (Class::SecretKey, _) => {
            let base: Algorithm = combination.map_or(alg, |(base, _)| base).parse()?;
            if let Some((_, output)) = combination {
                base.check_derivation(output.parse()?)?;
            }
            base.key_size()
        }
        _ => return Err(Error::Algorithm(alg.to_owned())),
    };
    let (bytes, fragment) = decode(input, hrp, size, encoding)?;

    let kind = match class {
        Class::Fingerprint(target) => CryptoUriKind::Fingerprint(Fingerprint::from_sha256(
            target,
            bytes.as_slice().try_into().map_err(|_| Error::Parse)?,
        )),
        Class::Hash => CryptoUriKind::Hash(Hash::new(alg, &bytes)?),
        Class::PublicKey => CryptoUriKind::PublicKey(PublicKey::new(alg, &bytes)?),
        Class::Signature => CryptoUriKind::Signature(Signature::new(alg, &bytes)?),
        Class::SecretKey => {
            let key = if let Some((kdf, derived)) = combination {
                SecretKey::new_combination(&[kdf, derived], &bytes)?
            } else {
                SecretKey::new(alg, &bytes)?
            };
            CryptoUriKind::SecretKey(key)
        }
    };

    Ok(CryptoUri {
        kind,
        fragment: fragment.map(str::to_owned),
    })
}

/// The public layout fixes the end of the body. Split bytes so even
/// malformed UTF-8 boundaries inside the body cannot cause a panic.
fn decode<'a>(
    input: &'a str,
    hrp: &str,
    size: usize,
    encoding: &Encoding,
) -> Result<(Zeroizing<Vec<u8>>, Option<&'a str>), Error> {
    let codec = encoding.codec();
    let end = codec.encoded_len(hrp.len(), size).ok_or(Error::Parse)?;
    let (wire, suffix) = input.as_bytes().split_at_checked(end).ok_or(Error::Parse)?;
    let fragment = match suffix {
        [] => None,
        [b'#', comment @ ..] if encoding.delimiter == ':' => {
            let comment = std::str::from_utf8(comment).map_err(|_| Error::Parse)?;
            validate_fragment(comment)?;
            Some(comment)
        }
        _ => return Err(Error::Parse),
    };

    // The selected residue, padding, and all symbols feed one decision.
    // Keep the scratch buffer private and wipe it on all exits.
    let mut bytes = Zeroizing::new(vec![0; size]);
    codec
        .decode_variant(Variant::Bech32m, hrp.as_bytes(), wire, &mut bytes)
        .map_err(|_| Error::Checksum)?;
    Ok((bytes, fragment))
}

/// RFC 3986 sections 2.1 and 3.5 permit pchar, slash, and '?'.
/// Preserve percent escapes as written in this public comment.
fn validate_fragment(fragment: &str) -> Result<(), Error> {
    let mut chars = fragment.bytes();
    while let Some(byte) = chars.next() {
        match byte {
            b'%' => {
                for _ in 0..2 {
                    if !chars.next().is_some_and(|b| b.is_ascii_hexdigit()) {
                        return Err(Error::Parse);
                    }
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => (),
            _ if b"-._~!$&'()*+,;=:@/?".contains(&byte) => (),
            _ => return Err(Error::Parse),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{DASHERIZED_ENCODING, URI_ENCODING};

    #[test]
    fn reject_unsupported_derivations_before_reading_the_body() {
        for label in [
            "hkdfsha256+hkdfsha256",
            "hkdfsha256+mlkem768",
            "aes128gcm+ed25519",
        ] {
            let uri = format!("crypto:sec:key:{label}:");
            assert!(matches!(
                parse(&uri, URI_ENCODING),
                Err(Error::Algorithm(_))
            ));
            let token = uri.replace(':', "-").replace('+', "_");
            assert!(matches!(
                parse(&token, DASHERIZED_ENCODING),
                Err(Error::Algorithm(_))
            ));
        }
    }

    #[test]
    fn framing_is_independent_of_the_registry() {
        // A synthetic type exercises both long labels and a long payload
        // without giving an unregistered algorithm any meaning.
        let label = "x".repeat(90);
        let bytes: Vec<_> = (0u8..=255).cycle().take(8192).collect();
        for form in [URI_ENCODING, DASHERIZED_ENCODING] {
            let hrp = format!("{}{label}", form.signature_scheme);
            let input = form.encode(form.signature_scheme, &label, &bytes);
            assert_eq!(input.len(), 13_216);
            let (out, fragment) = decode(&input, &hrp, bytes.len(), form).unwrap();
            assert_eq!(*out, bytes);
            assert_eq!(fragment, None);
            assert!(matches!(parse(&input, form), Err(Error::Algorithm(_))));
        }
    }
}
