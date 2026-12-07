# Changelog

All notable changes to `tc_cfrg_curves` are documented in this file.

## 0.1.1 - 2026-12-07

### Added

- `Ed25519CtxSigner`, `Ed25519PhSigner`, `Ed448Signer` and `Ed448PhSigner`
  also take the context at `init`, with the key, in `ParamsWithContextRef` or
  `ParamsWithContextOwned` of `tc_signer` 0.1.1, the Rust form of Bouncy
  Castle's `ParametersWithContext`. A factory that only sees `SignerInit` can
  then give a context. It replaces the context given to `new` and stays for
  later `init`s with a bare key; a failed `init` keeps the previous one.
- The four private keys implement `Zeroize` and `ZeroizeOnDrop` of
  `tc_zeroize`, so a key wrapped with its context can be wiped as a whole.

### Changed

- Requires `tc_signer` 0.1.1 with its `alloc` feature.
- The package ships the benchmark (#4).

## 0.1.0 - 2026-11-30

Initial release.

### Added

- X25519 of RFC 7748: `X25519PrivateKey`, `X25519PublicKey`,
  `X25519KeyPairGenerator` and `X25519Agreement`, after Bouncy Castle's
  classes of the same names.
- Ed25519 of RFC 8032: `Ed25519PrivateKey`, `Ed25519PublicKey`,
  `Ed25519KeyPairGenerator`, and `Ed25519Signer`, `Ed25519CtxSigner` and
  `Ed25519PhSigner`, after Bouncy Castle's `Ed25519Signer`,
  `Ed25519ctxSigner` and `Ed25519phSigner`.
- The `x448` feature: X448 with its keys, generator and `X448Agreement`.
- The `ed448` feature: Ed448 with its keys, generator, `Ed448Signer` and
  `Ed448PhSigner`, hashing with SHAKE256 of `tc_keccak`.
- `KeyGenerationParams`, shared by every generator.
- `CfrgError`, `#[non_exhaustive]`.
- Private keys and the expanded signing keys are wiped on drop. On x86, the
  X25519 and X448 fields use AVX2 or SSE2 when `tc_runtime` detects them.

### Compatibility

- The generators take the random source at construction, so
  `KeyGenerationParams` carries none.
- Agreement refuses an all-zero shared secret with
  `CfrgError::AgreementFailed`, where Bouncy Castle throws.
- Ed signers check the context length at `init`, validate a public key there
  as Bouncy Castle does partially, and expand the private key once. A
  signature of the wrong length does not verify.
