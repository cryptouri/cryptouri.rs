use cryptouri::{CryptoUri, Encodable, Hash};

// SHA-256 of the three ASCII bytes "abc".
const DIGEST: [u8; 32] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];
const URI: &str = "crypto:hash:sha256:hfupd0u0q8875s2pgr09mt3zywcqxcdrjcth4895zrlkrusqzkksdt79al";
const TOKEN: &str = "crypto-hash-sha256-hfupd0u0q8875s2pgr09mt3zywcqxcdrjcth4895zrlkrusqzkks8xn0p7";

#[test]
fn sha256_digest() {
    let hash = Hash::new("sha256", &DIGEST).unwrap();
    assert_eq!(hash.to_uri_string(), URI);
    assert_eq!(hash.to_dasherized_string(), TOKEN);
    for value in [
        CryptoUri::parse_uri(URI),
        CryptoUri::parse_dasherized(TOKEN),
    ] {
        let value = value.unwrap();
        assert_eq!(
            value.hash().unwrap().sha256_digest().unwrap().as_ref(),
            DIGEST
        );
    }
}

#[test]
fn comment_is_outside_the_checksum() {
    let value = CryptoUri::parse_uri(&format!("{URI}#example")).unwrap();
    assert_eq!(value.fragment(), Some("example"));
    assert_eq!(value.to_uri_string(), URI);
    assert!(CryptoUri::parse_dasherized(&format!("{TOKEN}#example")).is_err());
}

#[test]
fn reject_changed_checksum() {
    // Keep the original type and data, changing only the last check symbol.
    let mut uri = URI.to_owned();
    uri.pop();
    uri.push('q');
    assert!(CryptoUri::parse_uri(&uri).is_err());

    let mut token = TOKEN.to_owned();
    token.pop();
    token.push('q');
    assert!(CryptoUri::parse_dasherized(&token).is_err());
}
