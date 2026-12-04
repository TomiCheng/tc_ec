# tc_sm2

[![crates.io](https://img.shields.io/crates/v/tc_sm2.svg)](https://crates.io/crates/tc_sm2)
[![docs.rs](https://docs.rs/tc_sm2/badge.svg)](https://docs.rs/tc_sm2)
[![CI](https://github.com/TomiCheng/tc_ec/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_ec/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

SM2 public-key cryptography of GM/T 0003 after Bouncy Castle: encryption, key
exchange and signatures, over the EC keys of `tc_ec_key`, usually on the
sm2p256v1 curve. `no_std` with `alloc`, no `unsafe`, Rust 1.85 or later.

## Types

- `Sm2Engine` — encryption and decryption, with the ciphertext in C1C2C3 or C1C3C2 order.
- `Sm2Mode` — the order of the ciphertext parts.
- `Sm2KeyExchange` — the key exchange, with optional key confirmation.
- `Sm2KeyExchangePrivateParams`, `Sm2KeyExchangePublicParams` — this party's private keys and the other party's public keys, each with a user ID.
- `Sm2Confirmation` — the confirmation tags, checked in constant time.
- `Sm2Signer` — signing and verification, SM3 and DER by default.
- `Sm2SignerParams` — a key with the user ID that Z is computed from.
- `Sm2Error` — why an operation failed.

## Traits

- `Sm2Curve` — a constant-time curve that decodes SEC 1 points.
- `tc_asym_cipher::AsymmetricBlockCipherInit` — implemented by `Sm2Engine`.
- `tc_signer::Signer`, `SignerInit` — implemented by `Sm2Signer`.

## Features

- None; `alloc` is always used.

## Usage

```toml
[dependencies]
tc_sm2 = "0.1.0"
tc_asym_cipher = "0.2.0"
tc_dsa = "0.1.0"
tc_ec_key = "0.1.0"
tc_fp_custom = "0.1.0"
tc_signer = "0.1.0"
rand = "0.10"
```

```rust
use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
use tc_ec_key::{EcKeyGenerationParams, EcKeyPairGenerator};
use tc_fp_custom::{SM2P256V1FieldElement, SecPCtCurve, named_curves::SM2P256V1};
use tc_signer::{Signer, SignerInit};
use tc_sm2::{Sm2Signer, Sm2SignerParams};

let curve = SM2P256V1.ct_curve();
let mut generator = EcKeyPairGenerator::<&SecPCtCurve<SM2P256V1FieldElement>, _>::new(rand::rng());
generator.init(&EcKeyGenerationParams::new(SM2P256V1.ct_generator(&curve))).expect("a valid generator");
let (_, private_key) = generator.generate_key_pair().expect("initialized");
let mut signer = Sm2Signer::new(tc_dsa::RandomDsaKCalculator::new(rand::rng()));
signer.init(&Sm2SignerParams::new(private_key).with_user_id(b"alice@example.com".to_vec())).expect("a valid key");
signer.update(b"hello").expect("initialized");
let mut signature = vec![0; signer.max_signature_size()];
let length = signer.generate_signature(&mut signature).expect("initialized");
```

## Security

Every algorithm runs over a constant-time curve and is constant time in the
private keys and k. Checks of public keys, ciphertext points and signatures are
variable time, as those values are public. The documentation states the timing
of every function.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
