//! ML-KEM wire types, independent of key generation and encapsulation.

use cryptouri::{
    CryptoUri, Encodable, Error, PublicKey, SecretKey,
    public_key::Algorithm,
    secret_key::{HkdfSha256Key, MlKem512Seed, MlKem768Seed, MlKem1024Seed},
};
use zeroize::ZeroizeOnDrop;

// FIPS 203, Table 3 gives the lengths of ek and expanded dk, in bytes.
const SETS: [(&str, Algorithm, usize, usize); 3] = [
    ("mlkem512", Algorithm::MlKem512, 800, 1632),
    ("mlkem768", Algorithm::MlKem768, 1184, 2400),
    ("mlkem1024", Algorithm::MlKem1024, 1568, 3168),
];

#[test]
fn public_key_parameter_sets() {
    for (name, algorithm, size, _) in SETS {
        assert_eq!(name.parse::<Algorithm>().unwrap(), algorithm);
        assert_eq!(algorithm.as_str(), name);
        assert_eq!(algorithm.key_size(), size);

        let mut bytes = vec![0; size];
        bytes[size - 1] = 1;
        let key = PublicKey::new(name, &bytes).unwrap();
        assert_eq!(key.algorithm(), algorithm);
        assert!(!key.is_ed25519_key());
        let uri = key.to_uri_string();
        let token = key.to_dasherized_string();
        assert!(uri.starts_with(&format!("crypto:pub:key:{name}:")));
        assert!(token.starts_with(&format!("crypto-pub-key-{name}-")));
        for value in [
            CryptoUri::parse_uri(&uri).unwrap(),
            CryptoUri::parse_dasherized(&token).unwrap(),
        ] {
            let decoded = value.public_key().unwrap();
            assert_eq!(decoded.algorithm(), algorithm);
            assert_eq!(decoded.as_ref(), bytes);
        }
    }
}

#[test]
fn seed_order_and_parameter_sets() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<MlKem512Seed>();
    assert_zeroize_on_drop::<MlKem768Seed>();
    assert_zeroize_on_drop::<MlKem1024Seed>();

    // Distinct halves make d and z distinguishable after decoding.
    let mut seed = [0; 64];
    seed[32..].fill(1);
    for (name, _, _, _) in SETS {
        let key = SecretKey::new(name, &seed).unwrap();
        assert_eq!(key.algorithm().to_string(), name);
        assert_eq!(key.as_ref(), seed);
        let uri = key.to_uri_string();
        let token = key.to_dasherized_string();
        assert!(uri.starts_with(&format!("crypto:sec:key:{name}:")));
        assert!(token.starts_with(&format!("crypto-sec-key-{name}-")));
        for value in [
            CryptoUri::parse_uri(&uri).unwrap(),
            CryptoUri::parse_dasherized(&token).unwrap(),
        ] {
            assert_eq!(value.secret_key().unwrap().as_ref(), seed);
            assert_eq!(value.to_uri_string(), uri);
        }
    }
}

#[test]
fn constructors_reject_wrong_lengths_and_expanded_keys() {
    for (name, _, size, expanded) in SETS {
        for actual in [64, size - 1, size + 1, expanded] {
            assert_eq!(
                PublicKey::new(name, &vec![0; actual]).err(),
                Some(Error::Length {
                    actual,
                    expected: size
                })
            );
        }
        for actual in [32, 63, 65, size, expanded] {
            assert_eq!(
                SecretKey::new(name, &vec![0; actual]).err(),
                Some(Error::Length {
                    actual,
                    expected: 64
                })
            );
        }
    }
}

#[test]
fn hkdf_rejects_seed_output_algorithms() {
    for (name, _, _, _) in SETS {
        let expected = Some(Error::Algorithm(name.to_owned()));
        assert_eq!(
            HkdfSha256Key::new(&[0; 32], name.parse().unwrap()).err(),
            expected
        );
        assert_eq!(
            SecretKey::new_combination(&["hkdfsha256", name], &[0; 32]).err(),
            expected
        );
    }
}
