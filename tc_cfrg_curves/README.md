# tc_cfrg_curves

[![crates.io](https://img.shields.io/crates/v/tc_cfrg_curves.svg)](https://crates.io/crates/tc_cfrg_curves)
[![docs.rs](https://docs.rs/tc_cfrg_curves/badge.svg)](https://docs.rs/tc_cfrg_curves)
[![CI](https://github.com/TomiCheng/tc_ec/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_ec/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

The CFRG curves after Bouncy Castle: X25519 and X448 key agreement of RFC
7748, and the Ed25519, Ed25519ctx, Ed25519ph, Ed448 and Ed448ph signatures of
RFC 8032. `no_std` with `alloc`, Rust 1.85 or later.

## Types

- `X25519PrivateKey`, `X25519PublicKey`, `X448PrivateKey`, `X448PublicKey` — the RFC 7748 keys.
- `Ed25519PrivateKey`, `Ed25519PublicKey`, `Ed448PrivateKey`, `Ed448PublicKey` — the RFC 8032 keys.
- `KeyGenerationParams` — the parameters of every generator, which carry nothing.
- `X25519KeyPairGenerator`, `X448KeyPairGenerator`, `Ed25519KeyPairGenerator`, `Ed448KeyPairGenerator` — key pairs from a caller's RNG.
- `X25519Agreement`, `X448Agreement` — the shared secret, refusing an all-zero result.
- `Ed25519Signer`, `Ed25519CtxSigner`, `Ed25519PhSigner` — Ed25519, Ed25519ctx and Ed25519ph.
- `Ed448Signer`, `Ed448PhSigner` — Ed448 and Ed448ph.
- `CfrgError` — what the generators, agreements and signers turn down.

## Traits

The generators implement `KeyPairGenerator` and `KeyPairGeneratorInit` of
`tc_asym_cipher`, the agreements `Agreement` and `AgreementInit` of
`tc_agreement`, and the signers `Signer` and `SignerInit` of `tc_signer`, with
the private key to sign and the public key to verify.

## Features

- `x448` — X448 and its keys and generator.
- `ed448` — Ed448 and Ed448ph, with `tc_keccak` for SHAKE256.

## Usage

```rust
let mut generator = Ed25519KeyPairGenerator::new(rand::rng());
generator.init(&KeyGenerationParams::new())?;
let (public_key, private_key) = generator.generate_key_pair()?;
let mut signer = Ed25519Signer::new();
signer.init(&private_key)?;
signer.update(b"attack at dawn")?;
let mut signature = [0; 64];
signer.generate_signature(&mut signature)?;
```

## Security

Key generation, agreement and signing are constant time in the private keys;
an agreement discloses only whether the secret is all zero, which it refuses.
Verification is variable time, for public values. On x86 the X25519 and X448
fields use AVX2 or SSE2 when the CPU has them; that code is the only `unsafe`.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
