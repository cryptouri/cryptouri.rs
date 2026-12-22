# CryptoURI.rs

[![Crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
[![Safety Dance][safety-image]][safety-link]
![Apache 2.0+MIT Licensed][license-image]
![MSRV][msrv-image]

This crate implements the [CryptoURI specification] for public keys,
secret keys, signatures, digests, and public key fingerprints.
For example, this [RFC 3986] URI contains an Ed25519 public key.

```
crypto:pub:key:ed25519:6adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydqunp5fw
```

The same key has a different checksum in the dash-separated token form.

```
crypto-pub-key-ed25519-6adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq2q4tl2
```

[Documentation][docs-link]

## About CryptoURI

The prefix identifies the object and algorithm. CryptoURI uses the [Bech32m]
alphabet and checksum with its own separators. The format has no maximum
length. Each supported object type specifies its payload size. Unknown
algorithms and incorrect lengths are rejected. A URI can end in a
`#comment` outside the checksum. Serialization omits this comment.

The parser uses the public type to locate the checksum and the optional
fragment. It passes the entire encoded object to `bech32ct` with the expected
variant. The codec aims for constant-time handling of the payload and
checksum for a fixed public layout. The type, lengths, and fragment are
public. Temporary payload buffers are cleared on drop.

Treat `crypto:sec:key:` strings and their dash-separated equivalents as
secret key material. The encoding provides neither encryption nor authentication.
Keep them out of logs, browser history, and command-line arguments.

## Public key fingerprints

A native fingerprint hashes the canonical public key URI with SHA-256.
The input includes the algorithm and the URI's six Bech32m check symbols.
Starting from the token above or a URI with a comment gives the same result.

For example, suppose a trusted source supplied the following fingerprint
for the Ed25519 key above. Check the kind and target before using the key.

```rust
use cryptouri::{CryptoUri, Error};

let trusted = CryptoUri::parse_uri(
    "crypto:fingerprint:ed25519:sha256:stwzqc7pd8p7y252d09mn5g8ytzshzgprtaqafgz96qt9e7r9uwsyrvqag",
)?;
let candidate = CryptoUri::parse_dasherized(
    "crypto-pub-key-ed25519-6adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq2q4tl2",
)?;

let expected = trusted.fingerprint().ok_or(Error::Parse)?;
let key = candidate.public_key().ok_or(Error::Parse)?;
expected.verify(key)?;
assert_eq!(key.fingerprint(), *expected);
# Ok::<(), Error>(())
```

Use `Fingerprint::from_sha256(FingerprintTarget::Spki, digest)` to carry
an existing 32-byte SPKI pin. Enable the optional `spki` feature to compute
or verify a pin with `Fingerprint::from_spki_der` or
`Fingerprint::verify_spki_der`. Supply the original DER bytes of the
SubjectPublicKeyInfo field alone. Native and SPKI checks are separate.

## Key representations

| Algorithm | Public key bytes | Secret bytes |
| --- | ---: | ---: |
| `mlkem512` | 800 | 64 |
| `mlkem768` | 1184 | 64 |
| `mlkem1024` | 1568 | 64 |
| `ed25519` | 32 | 32 |

For ML-KEM, pass the encapsulation key to `PublicKey::new` and the
64-byte seed `d || z` to `SecretKey::new`. Expanded decapsulation keys
are rejected. Before encapsulation, use your ML-KEM implementation to
apply the key check in FIPS 203, Section 7.2.

The crate also encodes AES-GCM and ChaCha20-Poly1305 keys, HKDF-SHA-256
input key material, Ed25519 signatures, and SHA-256 digests. For HKDF, the
optional output label records the intended use. The caller performs key
derivation and checks that the label matches the application.

The [interop tests](tests/spec.rs) use the specification's
[valid](tests/vectors.txt) and [invalid](tests/invalid.txt) examples.
Run `cargo test --locked --release --all-features` to include DER checks.

## Minimum Supported Rust Version

- Rust **1.85+**

## Code of Conduct

We abide by the [Contributor Covenant][cc] and ask that you do as well.

For more information, please see [CODE_OF_CONDUCT.md].

## Contributing

Bug reports and pull requests are welcome on GitHub.

<https://github.com/cryptouri/cryptouri.rs>

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as noted below, without any additional terms or
conditions.

## License

The **cryptouri** Rust crate offers a choice of two licenses.

- Apache License, Version 2.0, ([LICENSE-APACHE] or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT] or http://opensource.org/licenses/MIT)

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/cryptouri.svg
[crate-link]: https://crates.io/crates/cryptouri
[docs-image]: https://docs.rs/cryptouri/badge.svg
[docs-link]: https://docs.rs/cryptouri/
[build-image]: https://github.com/cryptouri/cryptouri.rs/actions/workflows/cryptouri.yml/badge.svg
[build-link]: https://github.com/cryptouri/cryptouri.rs/actions/workflows/cryptouri.yml
[safety-image]: https://img.shields.io/badge/unsafe-forbidden-success.svg
[safety-link]: https://github.com/rust-secure-code/safety-dance/
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[msrv-image]: https://img.shields.io/badge/rustc-1.85+-blue.svg

[//]: # (links)

[Bech32m]: https://bips.dev/350/
[CryptoURI specification]: https://github.com/cryptouri/cryptouri-spec/blob/main/cryptouri.md
[cc]: https://contributor-covenant.org
[CODE_OF_CONDUCT.md]: CODE_OF_CONDUCT.md
[RFC 3986]: https://www.rfc-editor.org/rfc/rfc3986
[LICENSE-APACHE]: LICENSE-APACHE
[LICENSE-MIT]: LICENSE-MIT
