# tc_ec

A Rust workspace for elliptic-curve cryptography after Bouncy Castle, over the
curves of `tc_ec_core`, `tc_fp_curve` and `tc_f2m_curve`: the keys that every
elliptic-curve algorithm shares, and the suites bound to one curve family,
starting with the CFRG curves and SM2. Each crate is published
separately and keeps its own README and changelog.

[![CI](https://github.com/TomiCheng/tc_ec/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_ec/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

## Crates

| Crate | Version | Description |
| --- | --- | --- |
| [`tc_ec_key`](tc_ec_key) | [![crates.io](https://img.shields.io/crates/v/tc_ec_key.svg)](https://crates.io/crates/tc_ec_key) [![docs.rs](https://docs.rs/tc_ec_key/badge.svg)](https://docs.rs/tc_ec_key) | Elliptic-curve private and public keys and the key-pair generator, after Bouncy Castle's `ECPrivateKeyParameters`, `ECPublicKeyParameters` and `ECKeyPairGenerator`, over any `tc_ec_core` curve. `no_std` with `alloc`, no `unsafe`. Constant time in d over a constant-time curve; the checks of public points are variable time. |
| [`tc_cfrg_curves`](tc_cfrg_curves) | [![crates.io](https://img.shields.io/crates/v/tc_cfrg_curves.svg)](https://crates.io/crates/tc_cfrg_curves) [![docs.rs](https://docs.rs/tc_cfrg_curves/badge.svg)](https://docs.rs/tc_cfrg_curves) | X25519 and X448 key agreement of RFC 7748 and the Ed25519 and Ed448 signatures of RFC 8032, after Bouncy Castle, with the key-pair generators of `tc_asym_cipher`, the `Agreement` of `tc_agreement` and the `Signer` of `tc_signer`. `no_std` with `alloc`; `unsafe` only in the x86 SIMD field code. Constant time in the private keys; verification is variable time. |
| [`tc_sm2`](tc_sm2) | [![crates.io](https://img.shields.io/crates/v/tc_sm2.svg)](https://crates.io/crates/tc_sm2) [![docs.rs](https://docs.rs/tc_sm2/badge.svg)](https://docs.rs/tc_sm2) | SM2 encryption, key exchange and signatures of GM/T 0003, after Bouncy Castle's `SM2Engine`, `SM2KeyExchange` and `SM2Signer`, over the keys of `tc_ec_key` and the `Signer` of `tc_signer`. `no_std` with `alloc`, no `unsafe`. Constant time in the private keys and k over constant-time curves; checks of public values are variable time. |

## Requirements

Rust 1.85 or later, edition 2024. Every crate builds without `std`;
`tc_ec_key` always uses `alloc` for its integers, and `tc_cfrg_curves` for
the messages and contexts of its signers, and `tc_sm2` for its integers,
hashes and user IDs.

Rust 1.85 is the earliest compiler for edition 2024, and it is guaranteed for
every build. Besides `tc_*` crates, the libraries depend only on `num-traits`
and `rand_core`, both of which build on 1.85. Dev-dependencies used only by
tests are exempt. The workspace lock tracks the latest dependency releases,
so CI on stable tests what a user on a current toolchain resolves.

## Workspace checks

```text
cargo test --locked
cargo test --locked --all-features
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo doc --locked --no-deps --all-features
```

CI additionally runs these on Linux x64, i686 and ARM64, macOS ARM64, and
Windows x64, checks the `wasm32-unknown-unknown` and `aarch64-unknown-none`
targets and each crate's dependency set on each target, checks the build on
Rust 1.85.0, and verifies the package archives. See
[.github/workflows/ci.yml](.github/workflows/ci.yml).

Before a release, check each archive and run publication validation from a
committed checkout:

```text
cargo package -p <crate> --list --locked
cargo publish -p <crate> --dry-run --locked
```

The archive must include both license texts, the crate README, the changelog,
the source and the integration tests, and no `target/` or other build
artifacts.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
