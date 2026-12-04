# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Rules

- Comments and documentation are written in English only — doc comments,
  README, changelog, and inline comments alike.
- Never wire a README into rustdoc (`#![doc = include_str!("../README.md")]`).
  The README's badges and relative links do not survive rustdoc rendering.
  Crate documentation lives in `//!` and `///` comments; the README repeats what
  a reader on crates.io needs.
- No breaking changes. Public API work is additive: adding items, trait
  implementations, or default methods. If a change cannot be made additively,
  stop and raise it rather than altering an existing signature or behavior.
- Every crate README opens with the badge block: crates.io, docs.rs, CI,
  license, and rustc.
- Crate READMEs are short and written for crates.io: the badge block, a
  sentence or two on what the crate is, the "Types", "Traits" and "Features"
  lists, a usage example of ten lines or fewer, a short security note and the
  license. Behaviour belongs in the rustdoc, and validation and release
  commands in the root README.
- Crate READMEs use no Markdown tables; crates.io renders them badly. Traits,
  types and features are flat one-line bullets (`` `Item` — what it does. ``).

The crate list and workspace-wide checks live in the root
[README.md](README.md); read it rather than restating it here. Every crate is
`no_std`. `tc_ec_key` always uses `alloc`, for the integers of `tc_bigint`, and
`tc_cfrg_curves` for the buffered messages and contexts of its signers, and
`tc_sm2` for its integers, hashes and user IDs.

This repository holds what is tied to elliptic curves as a whole: the keys
every elliptic-curve algorithm shares, and later the suites bound to one curve
family. Algorithms that work over any curve, such as ECDH or ECDSA, live with
their contracts in the key-agreement and signer repositories and depend on
`tc_ec_key` from crates.io.

`tc_ec_key` follows Bouncy Castle's `ECPrivateKeyParameters`,
`ECPublicKeyParameters`, `ECKeyGenerationParameters` and `ECKeyPairGenerator`.
The generator G stands for `ECDomainParameters`, since a `tc_ec_core` point
carries its curve and the curve its order and cofactor. The keys are generic
over the curve type, and the curve type decides the timing: a constant-time
curve (`FpCtCurve`, `F2mCtCurve`) makes key generation and every use of d
constant time, while keys of a variable-time curve are for public values.
`EcKeyPairGenerator` builds a `tc_ec_core` base multiplier for G in `init`,
`PerCall` by default. The private scalar is drawn as Bouncy Castle draws it,
rejecting a sparse NAF, with the weight counted in constant time; d is wiped
on drop. Checking a public point is variable time, as the point is public.

`tc_ec_key` has a `tests/documentation.rs` that requires every function outside
the tests to say "constant time" or "variable time", exactly one, matched
without case and across wrapped lines. Keep the timing contract of each item
stated in its doc comment, and extend the file list when adding source files.

`unsafe` code is forbidden at every crate root, with one exception:
`tc_cfrg_curves` denies it at the root and allows it only on the x86 SIMD
modules of its fields (`rfc7748/x25519_field/x86.rs`, `rfc7748/x448_field/x86.rs`),
where each block carries a `SAFETY` comment and runs only after `tc_runtime`
has detected the instruction set. Keep any new `unsafe` inside those modules.

`tc_cfrg_curves` holds the CFRG curves after Bouncy Castle: X25519 and X448 of
RFC 7748 and Ed25519, Ed25519ctx, Ed25519ph, Ed448 and Ed448ph of RFC 8032. The
25519 algorithms are always built; `x448` and `ed448` are opt-in features. Keys
are generated through `tc_asym_cipher`'s `KeyPairGenerator`, agreements implement
`tc_agreement`'s `Agreement` and signers `tc_signer`'s `Signer`. The fields,
ladders, Edwards points and RFC 8032 internals are crate-private. Ed signers
expand the private key once at `init` and verify as Bouncy Castle does, with its
partial public-key validation. Its `tests/documentation.rs` requires every
function of the public API files, of `rfc8032` and of the X25519 and X448 ladders
to state its timing; the field arithmetic states it per module. Do not rustfmt
`src/rfc7748/ed25519_base_table.rs`, an `include!`d data table. The benches use
`criterion`, a dev-dependency outside the 1.85 guarantee.

`tc_sm2` holds SM2 of GM/T 0003 after Bouncy Castle: `Sm2Engine` for
encryption, `Sm2KeyExchange` for the key exchange and `Sm2Signer` for
signatures, over the keys of `tc_ec_key`. It runs only over constant-time
curves, through its `Sm2Curve` trait, which supplies the SEC 1 point decoding
that `tc_ec_core` has no trait for; `Sm2Curve` is implemented for `FpCtCurve`,
`F2mCtCurve` and the sm2p256v1 curve of `tc_fp_custom`. The engine does not
implement `AsymmetricBlockCipher`, since its ciphertext grows with the message,
and the key exchange has its own API rather than `tc_agreement`'s, since it
takes user IDs and returns confirmation tags. The signer takes k from any
`tc_dsa` calculator and encodes with any `tc_dsa` encoding, DER by default. Its
`tests/documentation.rs` requires every function to state its timing, as in
`tc_ec_key`.

Rust 1.85 is guaranteed for every build. Besides `tc_*` crates, the libraries
depend on `num-traits` and `rand_core`, and both build on 1.85;
dev-dependencies such as `rand` are exempt, so tests run on stable.
`.cargo/config.toml` sets `incompatible-rust-versions = "allow"` so
`Cargo.lock` tracks the latest releases. Adding a third-party dependency to a
library hands the 1.85 guarantee to that crate; raise it before doing so.

A crate depends on a workspace sibling through `path` plus `version`, so the
workspace builds and tests against the local crate while the published package
requires the release. When a change needs a sibling API that is not released
yet, raise the `version` requirement to the release that adds it; that release
has to be published first.

## Conventions

Each crate ships its own `README.md`, `CHANGELOG.md`, `LICENSE-MIT`,
`LICENSE-APACHE`, and an explicit `include` list in `Cargo.toml`. Changelog
entries are written as `## <version> - Unreleased` and dated in a separate
commit at release, with `### Added` and `### Compatibility` sections.

Adding a crate to the workspace means five edits beyond the crate itself: the
`members` list, a `-p <crate>` on the single `cargo package --locked` step in
the CI `quality` job (the only place package archives are verified; packaging
the crates in one invocation checks each against its siblings' local sources
rather than their releases), a `cargo tree` check of its dependency set in the
CI `portable` job, a row in the root `README.md`, and
workspace inheritance for `edition`, `rust-version`, `license`, and
`repository`. A missing `rust-version` also leaves clippy suggesting APIs newer
than 1.85.

Documentation is part of the contract: crates use `#![deny(missing_docs)]`,
doctests carry the executable examples, and CI runs `cargo doc` with
`RUSTDOCFLAGS: -D warnings`, with and without `--all-features`. Doc links to
feature-gated items break the build without that feature, so name them in plain
code spans. An additive public API change belongs in the crate README's
contract lists — "Types", "Traits" and "Features" in
each crate's `README.md` — and in the changelog, not only in the code.

Work happens on `feat/*` branches off `develop`; pull requests target `develop`,
which merges to `main`. Commit messages use an imperative subject and a wrapped
body that explains the reasoning, not a bullet list of the diff.
