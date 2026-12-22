## [0.5.0] (2026-12-21)

- Switch URIs and tokens to Bech32m with `bech32ct` ([#58]). Checksums from
  v0.4 are incompatible. Check URI comments against RFC 3986.
- Encode ML-KEM-512, ML-KEM-768, and ML-KEM-1024 public keys and seeds.
- Add native SHA-256 public key fingerprints and SPKI pins. The optional
  `spki` feature supports computing and verifying fingerprints from DER.
- Restrict HKDF output labels to the four specified algorithms.
- Replace `ErrorKind` with variants of `Error` ([#53]).
- Use `AsRef` to access secret key bytes and `zeroize` to clear them on
  drop ([#54]).
- Use Rust 2024 and require Rust 1.85 ([#56]).

## [0.4.0] (2020-02-08)

- Add Clone and Debug impls on key/encoding types ([#32])
- Initial `hkdfsha256` (and alg combination) support ([#30], [#31])

## [0.3.0] (2020-01-29)

- ChaCha20Poly1305 support ([#26], [#27])
- Replace object `::new` methods with `TryFrom<&[u8]>` ([#24])
- Use `anomaly` and `thiserror` for error handling ([#23])
- Use the `secrecy` crate ([#22])
- Update `zeroize` requirement from 1.0.0-pre to 1.0 ([#21])
- Re-export types at toplevel ([#18])
- Update subtle-encoding requirement from 0.4 to 0.5 ([#17])

## [0.2.0] (2019-10-07)

- Remove `failure` ([#15])
- Upgrade `zeroize` to 1.0.0-pre ([#15])
- Redo toplevel namespace with shorter prefixes ([#14])
- Upgrade `subtle-encoding` to 0.4 ([#12])
- Upgrade `generic-array` to 0.13 ([#11])

## [0.1.1] (2019-06-04)

- Upgrade `zeroize` to v0.9.1 ([#8])

## [0.1.0] (2019-03-14)

- Update to Rust 2018 edition ([#4])
- Use `generic-array` to support generic AES key sizes ([#3])

## 0.0.1 (2018-08-28)

- Initial release

[0.5.0]: https://github.com/cryptouri/cryptouri.rs/compare/v0.4.0...v0.5.0
[#58]: https://github.com/cryptouri/cryptouri.rs/pull/58
[#56]: https://github.com/cryptouri/cryptouri.rs/pull/56
[#54]: https://github.com/cryptouri/cryptouri.rs/pull/54
[#53]: https://github.com/cryptouri/cryptouri.rs/pull/53
[0.4.0]: https://github.com/cryptouri/cryptouri.rs/pull/33
[#32]: https://github.com/cryptouri/cryptouri.rs/pull/32
[#31]: https://github.com/cryptouri/cryptouri.rs/pull/31
[#30]: https://github.com/cryptouri/cryptouri.rs/pull/30
[0.3.0]: https://github.com/cryptouri/cryptouri.rs/pull/28
[#27]: https://github.com/cryptouri/cryptouri.rs/pull/27
[#26]: https://github.com/cryptouri/cryptouri.rs/pull/26
[#24]: https://github.com/cryptouri/cryptouri.rs/pull/24
[#23]: https://github.com/cryptouri/cryptouri.rs/pull/23
[#22]: https://github.com/cryptouri/cryptouri.rs/pull/22
[#21]: https://github.com/cryptouri/cryptouri.rs/pull/21
[#18]: https://github.com/cryptouri/cryptouri.rs/pull/18
[#17]: https://github.com/cryptouri/cryptouri.rs/pull/17
[0.2.0]: https://github.com/cryptouri/cryptouri.rs/pull/16
[#15]: https://github.com/cryptouri/cryptouri.rs/pull/15
[#14]: https://github.com/cryptouri/cryptouri.rs/pull/14
[#12]: https://github.com/cryptouri/cryptouri.rs/pull/12
[#11]: https://github.com/cryptouri/cryptouri.rs/pull/11
[0.1.1]: https://github.com/cryptouri/cryptouri.rs/pull/9
[#8]: https://github.com/cryptouri/cryptouri.rs/pull/8
[0.1.0]: https://github.com/cryptouri/cryptouri.rs/pull/5
[#4]: https://github.com/cryptouri/cryptouri.rs/pull/4
[#3]: https://github.com/cryptouri/cryptouri.rs/pull/3
