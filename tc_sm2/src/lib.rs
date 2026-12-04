//! SM2 public-key cryptography of GM/T 0003, after Bouncy Castle: encryption with
//! [`Sm2Engine`], key exchange with [`Sm2KeyExchange`] and signatures with [`Sm2Signer`].
//!
//! SM2 has no key types of its own: it uses the EC keys of `tc_ec_key`, usually over the
//! sm2p256v1 curve. Every algorithm runs over a constant-time curve, chosen through
//! [`Sm2Curve`], so it is constant time in the private keys and k; checks of public values
//! are variable time. The documentation states the timing of every function.
//!
//! # Encryption
//!
//! ```
//! use tc_asym_cipher::{AsymmetricBlockCipherInit, CipherDirection, KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_ec_key::{EcKeyGenerationParams, EcKeyPairGenerator};
//! use tc_fp_custom::named_curves::SM2P256V1;
//! use tc_fp_custom::{SM2P256V1FieldElement, SecPCtCurve};
//! use tc_sm2::{Sm2Engine, Sm2Mode};
//!
//! // The constant-time sm2p256v1 curve and its generator; the recipient makes a key pair.
//! let curve = SM2P256V1.ct_curve();
//! let g = SM2P256V1.ct_generator(&curve);
//! let mut rng = rand::rng();
//! let mut generator = EcKeyPairGenerator::<&SecPCtCurve<SM2P256V1FieldElement>, _>::new(&mut rng);
//! generator.init(&EcKeyGenerationParams::new(g))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//!
//! // The sender encrypts under the public key and the recipient decrypts with the private key.
//! let mut encryptor = Sm2Engine::new(Sm2Mode::C1C3C2, rand::rng());
//! encryptor.init(CipherDirection::Encrypt, &public_key)?;
//! let mut ciphertext = vec![0; encryptor.output_size(5)];
//! encryptor.process_block(b"hello", &mut ciphertext)?;
//!
//! let mut decryptor = Sm2Engine::new(Sm2Mode::C1C3C2, rand::rng());
//! decryptor.init(CipherDirection::Decrypt, &private_key)?;
//! let mut plaintext = vec![0; decryptor.output_size(ciphertext.len())];
//! let length = decryptor.process_block(&ciphertext, &mut plaintext)?;
//! assert_eq!(&plaintext[..length], b"hello");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Key exchange
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_ec_key::{EcKeyGenerationParams, EcKeyPairGenerator};
//! use tc_fp_custom::named_curves::SM2P256V1;
//! use tc_fp_custom::{SM2P256V1FieldElement, SecPCtCurve};
//! use tc_sm2::{Sm2KeyExchange, Sm2KeyExchangePrivateParams, Sm2KeyExchangePublicParams};
//!
//! let curve = SM2P256V1.ct_curve();
//! let g = SM2P256V1.ct_generator(&curve);
//! let mut rng = rand::rng();
//! let mut generator = EcKeyPairGenerator::<&SecPCtCurve<SM2P256V1FieldElement>, _>::new(&mut rng);
//! generator.init(&EcKeyGenerationParams::new(g))?;
//!
//! // Each party has a static key and makes an ephemeral key for every exchange.
//! let (alice_static_public, alice_static) = generator.generate_key_pair()?;
//! let (alice_ephemeral_public, alice_ephemeral) = generator.generate_key_pair()?;
//! let (bob_static_public, bob_static) = generator.generate_key_pair()?;
//! let (bob_ephemeral_public, bob_ephemeral) = generator.generate_key_pair()?;
//! let alice_id = b"alice@example.com".to_vec();
//! let bob_id = b"bob@example.com".to_vec();
//!
//! // Alice initiates. After exchanging public keys and user IDs, each calculates a 128-bit key.
//! let mut alice = Sm2KeyExchange::new();
//! alice.init(
//!     &Sm2KeyExchangePrivateParams::new(true, alice_static, alice_ephemeral)
//!         .with_user_id(alice_id.clone()),
//! )?;
//! let bob_public = Sm2KeyExchangePublicParams::new(bob_static_public, bob_ephemeral_public)
//!     .with_user_id(bob_id.clone());
//! let mut alice_key = [0u8; 16];
//! alice.calculate_key(&bob_public, &mut alice_key)?;
//!
//! let mut bob = Sm2KeyExchange::new();
//! bob.init(&Sm2KeyExchangePrivateParams::new(false, bob_static, bob_ephemeral).with_user_id(bob_id))?;
//! let alice_public = Sm2KeyExchangePublicParams::new(alice_static_public, alice_ephemeral_public)
//!     .with_user_id(alice_id);
//! let mut bob_key = [0u8; 16];
//! bob.calculate_key(&alice_public, &mut bob_key)?;
//!
//! assert_eq!(alice_key, bob_key);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Signatures
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_dsa::RandomDsaKCalculator;
//! use tc_ec_key::{EcKeyGenerationParams, EcKeyPairGenerator};
//! use tc_fp_custom::named_curves::SM2P256V1;
//! use tc_fp_custom::{SM2P256V1FieldElement, SecPCtCurve};
//! use tc_signer::{Signer, SignerInit};
//! use tc_sm2::{Sm2Signer, Sm2SignerParams};
//!
//! let curve = SM2P256V1.ct_curve();
//! let g = SM2P256V1.ct_generator(&curve);
//! let mut rng = rand::rng();
//! let mut generator = EcKeyPairGenerator::<&SecPCtCurve<SM2P256V1FieldElement>, _>::new(&mut rng);
//! generator.init(&EcKeyGenerationParams::new(g))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//!
//! // Signing and verification take the same user ID.
//! let id = b"alice@example.com".to_vec();
//! let mut signer = Sm2Signer::new(RandomDsaKCalculator::new(rand::rng()));
//! signer.init(&Sm2SignerParams::new(private_key).with_user_id(id.clone()))?;
//! signer.update(b"hello")?;
//! let mut signature = vec![0; signer.max_signature_size()];
//! let length = signer.generate_signature(&mut signature)?;
//!
//! let mut verifier = Sm2Signer::new(RandomDsaKCalculator::new(rand::rng()));
//! verifier.init(&Sm2SignerParams::new(public_key).with_user_id(id))?;
//! verifier.update(b"hello")?;
//! assert!(verifier.verify_signature(&signature[..length])?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

extern crate alloc;

mod engine;
mod error;
mod key_exchange;
mod params;
mod signer;
mod traits;
mod user_id;

pub use engine::{Sm2Engine, Sm2Mode};
pub use error::Sm2Error;
pub use key_exchange::{Sm2Confirmation, Sm2KeyExchange};
pub use params::{Sm2KeyExchangePrivateParams, Sm2KeyExchangePublicParams, Sm2SignerParams};
pub use signer::Sm2Signer;
pub use traits::Sm2Curve;
