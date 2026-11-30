//! The CFRG curves after Bouncy Castle: X25519 and X448 key agreement of RFC 7748, and the
//! Ed25519 and Ed448 signatures of RFC 8032.
//!
//! The 25519 algorithms are always built; X448 and Ed448 sit behind the `x448` and `ed448`
//! features. Every algorithm generates keys through `KeyPairGenerator` of `tc_asym_cipher`, as
//! Bouncy Castle does; the X algorithms implement `Agreement` of `tc_agreement`, and the Ed
//! signers `Signer` of `tc_signer`. Private keys are wiped on drop, and their arithmetic is
//! constant time.
//!
//! X25519 key agreement: Alice and Bob each generate a key pair, swap public keys and reach
//! the same shared secret.
//!
//! ```
//! use tc_agreement::{Agreement, AgreementInit};
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_cfrg_curves::{KeyGenerationParams, X25519Agreement, X25519KeyPairGenerator};
//!
//! let mut rng = rand::rng();
//! let mut generator = X25519KeyPairGenerator::new(&mut rng);
//! generator.init(&KeyGenerationParams::new())?;
//! let (alice_public, alice_private) = generator.generate_key_pair()?;
//! let (bob_public, bob_private) = generator.generate_key_pair()?;
//!
//! // With the public keys swapped, each side computes on its own.
//! let mut alice = X25519Agreement::new();
//! alice.init(&alice_private)?;
//! let mut alice_secret = [0; 32];
//! alice.calculate_agreement(&bob_public, &mut alice_secret)?;
//!
//! let mut bob = X25519Agreement::new();
//! bob.init(&bob_private)?;
//! let mut bob_secret = [0; 32];
//! bob.calculate_agreement(&alice_public, &mut bob_secret)?;
//!
//! assert_eq!(alice_secret, bob_secret);
//! # Ok::<(), tc_cfrg_curves::CfrgError>(())
//! ```
//!
//! Ed25519 signatures: Alice signs with her private key and Bob verifies with her public key.
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_cfrg_curves::{Ed25519KeyPairGenerator, Ed25519Signer, KeyGenerationParams};
//! use tc_signer::{Signer, SignerInit};
//!
//! let mut rng = rand::rng();
//! let mut generator = Ed25519KeyPairGenerator::new(&mut rng);
//! generator.init(&KeyGenerationParams::new())?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//!
//! let mut signer = Ed25519Signer::new();
//! signer.init(&private_key)?;
//! signer.update(b"attack at dawn")?;
//! let mut signature = [0; 64];
//! signer.generate_signature(&mut signature)?;
//!
//! // Bob has the message, the signature and Alice's public key.
//! let mut verifier = Ed25519Signer::new();
//! verifier.init(&public_key)?;
//! verifier.update(b"attack at dawn")?;
//! assert!(verifier.verify_signature(&signature)?);
//! # Ok::<(), tc_cfrg_curves::CfrgError>(())
//! ```

#![no_std]
#![deny(missing_docs)]
#![deny(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod agreement;
mod edwards;
mod error;
mod generator;
mod params;
mod rfc7748;
mod rfc8032;
mod signer;

#[cfg(feature = "x448")]
pub use agreement::X448Agreement;
pub use agreement::X25519Agreement;
pub use error::CfrgError;
#[cfg(feature = "ed448")]
pub use generator::Ed448KeyPairGenerator;
#[cfg(feature = "x448")]
pub use generator::X448KeyPairGenerator;
pub use generator::{Ed25519KeyPairGenerator, X25519KeyPairGenerator};
#[cfg(feature = "ed448")]
pub use params::{Ed448PrivateKey, Ed448PublicKey};
pub use params::{
    Ed25519PrivateKey, Ed25519PublicKey, KeyGenerationParams, X25519PrivateKey, X25519PublicKey,
};
#[cfg(feature = "x448")]
pub use params::{X448PrivateKey, X448PublicKey};
#[cfg(feature = "ed448")]
pub use signer::{Ed448PhSigner, Ed448Signer};
pub use signer::{Ed25519CtxSigner, Ed25519PhSigner, Ed25519Signer};
