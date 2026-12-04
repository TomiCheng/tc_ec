# Changelog

All notable changes to `tc_sm2` are documented in this file.

## 0.1.0 - Unreleased

### Added

- `Sm2Engine` and `Sm2Mode`, after Bouncy Castle's `SM2Engine`, with SM3 by
  default and any `tc_digest` hash.
- `Sm2KeyExchange`, `Sm2KeyExchangePrivateParams`,
  `Sm2KeyExchangePublicParams` and `Sm2Confirmation`, after
  `SM2KeyExchange`, its parameters and `ParametersWithID`.
- `Sm2Signer` and `Sm2SignerParams`, after `SM2Signer` and
  `ParametersWithID`, implementing `tc_signer`'s `Signer`, with the k of any
  `tc_dsa` calculator and any `tc_dsa` encoding.
- `Sm2Curve`, implemented for `FpCtCurve`, `F2mCtCurve` and the sm2p256v1
  curve of `tc_fp_custom`.
- `Sm2Error`.

### Compatibility

- Matches the vectors of Bouncy Castle's `SM2EngineTest`,
  `SM2KeyExchangeTest` and `SM2SignerTest`.
- Runs only over constant-time curves, so it is constant time in the private
  keys and k.
- The engine does not implement `AsymmetricBlockCipher`, as its ciphertext
  grows with the message; the key exchange does not implement `tc_agreement`'s
  traits, as it takes and returns more than an agreement does.
- `Sm2Confirmation` has no `PartialEq`; its `verify` compares in constant
  time.
- Always uses `alloc`.
