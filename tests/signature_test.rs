use cryptouri::{CryptoUri, Encodable, Error, Signature};

// Ed25519 signature of the empty message from RFC 8032, Section 7.1, TEST 1.
const SIGNATURE: [u8; 64] = [
    0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
    0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
    0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
    0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
];
const URI: &str = "crypto:sig:ed25519:u4tyxqxrvzk89yyxutxgqm5z32zgwlc7hrjajaxcw0sx2gjfq924lwyzzkg2xwavcc0rjuqulx6xh5jm7hc9jka7y3j4zs2r3eapqzc62k7c7";
const TOKEN: &str = "crypto-sig-ed25519-u4tyxqxrvzk89yyxutxgqm5z32zgwlc7hrjajaxcw0sx2gjfq924lwyzzkg2xwavcc0rjuqulx6xh5jm7hc9jka7y3j4zs2r3eapqzc4nlkxf";

#[test]
fn ed25519_signature() {
    let sig = Signature::new("ed25519", &SIGNATURE).unwrap();
    assert_eq!(sig.to_uri_string(), URI);
    assert_eq!(sig.to_dasherized_string(), TOKEN);
    assert_eq!(URI.len(), 128);
    for value in [
        CryptoUri::parse_uri(URI),
        CryptoUri::parse_dasherized(TOKEN),
    ] {
        let value = value.unwrap();
        assert_eq!(
            value
                .signature()
                .unwrap()
                .ed25519_signature()
                .unwrap()
                .as_ref(),
            SIGNATURE
        );
    }
}

#[test]
fn rejects_short_signature() {
    assert!(matches!(
        Signature::new("ed25519", &SIGNATURE[..63]),
        Err(Error::Length {
            actual: 63,
            expected: 64
        })
    ));
}
