//! Unmodified fixtures from cryptouri/cryptouri-spec at f53fd1b3, PR #1.
//! Each record has a hex payload, a URI, a token, and a blank separator.

use cryptouri::{
    CryptoUri, CryptoUriKind, Encodable, Error, Fingerprint, FingerprintTarget, PublicKey,
    public_key::Algorithm,
};

struct Vector {
    hex: &'static str,
    uri: &'static str,
    token: &'static str,
}

fn vectors() -> impl Iterator<Item = Vector> {
    let mut lines = include_str!("vectors.txt")
        .lines()
        .filter(|l| !l.is_empty());
    std::iter::from_fn(move || {
        Some(Vector {
            hex: lines.next()?,
            uri: lines.next().unwrap(),
            token: lines.next().unwrap(),
        })
    })
}

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn payload(uri: &CryptoUri) -> &[u8] {
    match uri.kind() {
        CryptoUriKind::Fingerprint(fp) => fp.sha256_digest(),
        CryptoUriKind::Hash(hash) => hash.sha256_digest().unwrap().as_ref(),
        CryptoUriKind::PublicKey(key) => key.as_ref(),
        CryptoUriKind::Signature(sig) => sig.ed25519_signature().unwrap().as_ref(),
        CryptoUriKind::SecretKey(key) => key.as_ref(),
    }
}

#[test]
fn round_trip_both_forms() {
    assert_eq!(vectors().count(), 26);
    for Vector { hex, uri, token } in vectors() {
        let bytes = decode_hex(hex);
        for value in [
            CryptoUri::parse_uri(uri).unwrap(),
            CryptoUri::parse_dasherized(token).unwrap(),
        ] {
            assert_eq!(payload(&value), bytes);
            assert_eq!(value.to_uri_string(), uri);
            assert_eq!(value.to_dasherized_string(), token);
        }
        assert!(CryptoUri::parse_uri(token).is_err());
        assert!(CryptoUri::parse_dasherized(uri).is_err());
        assert!(CryptoUri::parse_uri(&uri.to_ascii_uppercase()).is_err());
        assert!(CryptoUri::parse_dasherized(&token.to_ascii_uppercase()).is_err());
        assert!(CryptoUri::parse_dasherized(&format!("{token}#")).is_err());
    }
}

#[test]
fn reject_invalid_encodings() {
    let invalid = include_str!("invalid.txt");
    assert_eq!(invalid.lines().count(), 23);
    for (i, wire) in invalid.lines().enumerate() {
        let result = if wire.starts_with("crypto-") {
            CryptoUri::parse_dasherized(wire)
        } else {
            CryptoUri::parse_uri(wire)
        };
        assert!(result.is_err(), "accepted invalid.txt line {}", i + 1);
    }
}

#[test]
fn fingerprint_vectors() {
    // The final eight records pair each native fingerprint with the SPKI
    // fingerprint for the same key, in public key order.
    let keys: Vec<_> = vectors()
        .filter(|v| v.uri.starts_with("crypto:pub:key:"))
        .collect();
    let mut pins = vectors().filter(|v| v.uri.starts_with("crypto:fingerprint:"));
    assert_eq!(keys.len(), 4);
    for record in keys {
        let native = pins.next().unwrap();
        let spki = pins.next().unwrap();
        let expected = CryptoUri::parse_dasherized(native.token).unwrap();
        let expected = expected.fingerprint().unwrap();
        let spki_digest = decode_hex(spki.hex).try_into().unwrap();
        let pin = Fingerprint::from_sha256(FingerprintTarget::Spki, spki_digest);
        assert_eq!(pin.to_uri_string(), spki.uri);
        assert_eq!(pin.to_dasherized_string(), spki.token);

        for parsed in [
            CryptoUri::parse_uri(record.uri).unwrap(),
            CryptoUri::parse_dasherized(record.token).unwrap(),
            CryptoUri::parse_uri(&format!("{}#example", record.uri)).unwrap(),
        ] {
            let key = parsed.public_key().unwrap();
            assert_eq!(
                expected.target(),
                FingerprintTarget::PublicKey(key.algorithm())
            );
            assert_eq!(key.fingerprint().to_uri_string(), native.uri);
            assert_eq!(key.fingerprint().to_dasherized_string(), native.token);
            expected.verify(key).unwrap();
            assert_eq!(pin.verify(key), Err(Error::FingerprintMismatch));
        }

        #[cfg(feature = "spki")]
        {
            let parsed = CryptoUri::parse_uri(record.uri).unwrap();
            let key = parsed.public_key().unwrap();
            check_spki(key, expected, &pin);
        }
    }
    assert!(pins.next().is_none());
}

#[cfg(feature = "spki")]
fn check_spki(key: &PublicKey, native: &Fingerprint, pin: &Fingerprint) {
    // DER prefixes from the specification's vector reproduction instructions.
    let prefix = match key.algorithm() {
        Algorithm::MlKem512 => "30820332300b06096086480165030404010382032100",
        Algorithm::MlKem768 => "308204b2300b0609608648016503040402038204a100",
        Algorithm::MlKem1024 => "30820632300b06096086480165030404030382062100",
        Algorithm::Ed25519 => "302a300506032b6570032100",
    };
    let mut der = decode_hex(prefix);
    der.extend_from_slice(key.as_ref());
    assert_eq!(Fingerprint::from_spki_der(&der).unwrap(), *pin);
    pin.verify_spki_der(&der).unwrap();
    assert_eq!(
        native.verify_spki_der(&der),
        Err(Error::FingerprintMismatch)
    );

    // This is a checksummed SPKI fingerprint containing the native digest.
    // Verification must never retry with a different representation.
    let wrong = Fingerprint::from_sha256(FingerprintTarget::Spki, *native.sha256_digest());
    let parsed = CryptoUri::parse_uri(&wrong.to_uri_string()).unwrap();
    let expected = parsed.fingerprint().unwrap();
    assert_eq!(expected.verify(key), Err(Error::FingerprintMismatch));
    assert_eq!(
        expected.verify_spki_der(&der),
        Err(Error::FingerprintMismatch)
    );

    for invalid in [key.as_ref(), &der[1..], &der[..der.len() - 1]] {
        assert_eq!(pin.verify_spki_der(invalid), Err(Error::InvalidSpki));
    }
    der.push(0);
    assert_eq!(pin.verify_spki_der(&der), Err(Error::InvalidSpki));
}

#[cfg(feature = "spki")]
#[test]
fn spki_preserves_parameters_for_an_unregistered_algorithm() {
    // Same synthetic OID (1.2.3.4) and BIT STRING. The second AlgorithmIdentifier
    // adds explicit NULL parameters, so the two SPKIs have different DER bytes.
    let absent = decode_hex("300b300506032a030403020001");
    let null = decode_hex("300d300706032a0304050003020001");
    let pin = Fingerprint::from_spki_der(&absent).unwrap();
    pin.verify_spki_der(&absent).unwrap();
    assert_eq!(pin.verify_spki_der(&null), Err(Error::FingerprintMismatch));
}

#[test]
fn verification_checks_kind_target_and_entire_digest() {
    let key = PublicKey::new("ed25519", &[42; 32]).unwrap();
    let native = key.fingerprint();
    let digest = *native.sha256_digest();
    let different = PublicKey::new("ed25519", &[43; 32]).unwrap();
    assert_eq!(native.verify(&different), Err(Error::FingerprintMismatch));

    for target in [
        FingerprintTarget::PublicKey(Algorithm::MlKem768),
        FingerprintTarget::Spki,
    ] {
        let mislabeled = Fingerprint::from_sha256(target, digest);
        assert_eq!(mislabeled.verify(&key), Err(Error::FingerprintMismatch));
    }
    for i in 0..32 {
        let mut changed = digest;
        changed[i] ^= 1;
        let changed = Fingerprint::from_sha256(native.target(), changed);
        assert_eq!(changed.verify(&key), Err(Error::FingerprintMismatch));
    }

    let hash = cryptouri::Hash::new("sha256", &digest).unwrap();
    let parsed = CryptoUri::parse_uri(&hash.to_uri_string()).unwrap();
    assert!(parsed.fingerprint().is_none());
    let uri = native.to_uri_string();
    assert!(!CryptoUri::parse_uri(&uri).unwrap().is_hash());
    assert!(CryptoUri::parse_uri(&uri.replace(":fingerprint:", ":fp:")).is_err());
}

#[test]
fn fragments() {
    let uri = vectors().next().unwrap().uri;
    for comment in ["", "test%20key:/?@", "%2f%2F!$&'()*+,;=-._~"] {
        let parsed = CryptoUri::parse_uri(&format!("{uri}#{comment}")).unwrap();
        assert_eq!(parsed.fragment(), Some(comment));
        assert_eq!(parsed.to_uri_string(), uri);
    }
    for comment in ["%", "%2", "%2g", "#", "test key", "a\n", "\u{e9}", "[x]"] {
        assert!(CryptoUri::parse_uri(&format!("{uri}#{comment}")).is_err());
    }
}

#[test]
fn check_all_body_symbols_as_one_field() {
    let prefix = "crypto:sec:key:aes128gcm:";
    let uri = vectors().find(|v| v.uri.starts_with(prefix)).unwrap().uri;
    assert!(CryptoUri::parse_uri(uri).unwrap().is_secret_key());

    // A delimiter inside the body is an invalid symbol. Keep its position
    // out of the error even when a real URI fragment follows the checksum.
    for offset in prefix.len()..uri.len() {
        for bad in [":", "#", "B", "!"] {
            let mut input = format!("{uri}#test");
            input.replace_range(offset..=offset, bad);
            assert!(matches!(CryptoUri::parse_uri(&input), Err(Error::Checksum)));
        }
    }

    // A Unicode scalar can straddle the expected end of a byte field.
    let mut split = uri.to_owned();
    split.pop();
    split.push('\u{e9}');
    assert!(CryptoUri::parse_uri(&split).is_err());
    assert!(CryptoUri::parse_uri(&format!("{uri}x#test")).is_err());
}
