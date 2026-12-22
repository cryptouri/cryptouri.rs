# CryptoURI.rs

[![Crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
[![Safety Dance][safety-image]][safety-link]
![Apache 2.0+MIT Licensed][license-image]
![MSRV][msrv-image]

CryptoURI encodes keys, signatures, and digests as checksummed text.
This implementation predates the [CryptoURI specification]. It uses
Bech32, which produces different checksums from the draft's Bech32m.

For example, this [RFC 3986] URI contains an Ed25519 public key.

```
crypto:pub:key:ed25519:6adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydqf03cvv
```

The same key has a different checksum in the dash-separated token form.

```
crypto-pub-key-ed25519-6adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydqlu986g
```

[Documentation][docs-link]

## About CryptoURI

The prefix identifies the object and algorithm. This crate uses the [Bech32]
alphabet and checksum with its own separators. The checksum
helps detect transcription errors in the prefix and data. A URI can end in a
`#comment` outside the checksum. Serialization omits this comment.

The preview Bech32 codec in `subtle-encoding` lacks constant-time handling.
Treat `crypto:sec:key:` strings and their dash-separated equivalents as
secret key material. The encoding provides neither encryption nor authentication.
Keep them out of logs, browser history, and command-line arguments.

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

[Bech32]: https://bips.dev/173/
[CryptoURI specification]: https://github.com/cryptouri/cryptouri-spec/blob/main/cryptouri.md
[cc]: https://contributor-covenant.org
[CODE_OF_CONDUCT.md]: CODE_OF_CONDUCT.md
[RFC 3986]: https://www.rfc-editor.org/rfc/rfc3986
[LICENSE-APACHE]: LICENSE-APACHE
[LICENSE-MIT]: LICENSE-MIT
