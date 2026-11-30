use super::ed25519_key::Ed25519Key;
use crate::rfc8032::ed25519::{self, ExpandedKey};
use crate::{CfrgError, Ed25519PrivateKey, Ed25519PublicKey};
use alloc::vec::Vec;
use tc_signer::{Signer, SignerInit};

/// Bouncy Castle's `Ed25519Signer`: Ed25519 of RFC 8032. The message is buffered until the
/// signature, as pure EdDSA hashes it twice.
pub struct Ed25519Signer {
    key: Option<Ed25519Key>,
    message: Vec<u8>,
}

impl Ed25519Signer {
    /// A signer before `init`. Constant time.
    pub fn new() -> Self {
        Self {
            key: None,
            message: Vec::new(),
        }
    }
}

impl Default for Ed25519Signer {
    /// The same as [`new`](Self::new). Constant time.
    fn default() -> Self {
        Self::new()
    }
}

impl SignerInit<Ed25519PrivateKey> for Ed25519Signer {
    type Error = CfrgError;

    /// Expands the private key once, keeping s and the prefix, which are wiped on drop, and starts
    /// a new message. Constant time.
    fn init(&mut self, params: &Ed25519PrivateKey) -> Result<(), CfrgError> {
        self.key = Some(Ed25519Key::Signing(ExpandedKey::new(params.k())));
        self.reset();
        Ok(())
    }
}

impl SignerInit<Ed25519PublicKey> for Ed25519Signer {
    type Error = CfrgError;

    /// Keeps the public key after Bouncy Castle's partial validation, a canonical encoding of a
    /// point not of small order, and starts a new message. Fails on a key that does not pass.
    /// Variable time, only for public values: the key is public.
    fn init(&mut self, params: &Ed25519PublicKey) -> Result<(), CfrgError> {
        self.key = Some(Ed25519Key::for_verifying(params)?);
        self.reset();
        Ok(())
    }
}

impl Signer for Ed25519Signer {
    type Error = CfrgError;

    /// 64, the length of a signature. Constant time.
    fn max_signature_size(&self) -> usize {
        ed25519::SIGNATURE_SIZE
    }

    /// Appends `input` to the buffered message. Constant time: it depends on the length alone.
    fn update(&mut self, input: &[u8]) -> Result<(), CfrgError> {
        self.message.extend_from_slice(input);
        Ok(())
    }

    /// Signs the message into the first 64 bytes of `output` and starts a new message. Fails before
    /// `init` with a private key and when `output` is shorter than 64 bytes. Constant time in the
    /// private key.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, CfrgError> {
        let key = Ed25519Key::signing(&self.key)?;
        let output = output
            .get_mut(..ed25519::SIGNATURE_SIZE)
            .ok_or(CfrgError::OutputTooShort)?;
        let (dom, length) = ed25519::domain(None, false)?;
        output.copy_from_slice(&ed25519::sign(key, &dom[..length], &self.message));
        self.reset();
        Ok(ed25519::SIGNATURE_SIZE)
    }

    /// Whether `signature` signs the message, as Bouncy Castle verifies: canonical R and S, with
    /// the equation checked after multiplying by the cofactor. A signature of another length does
    /// not verify. Starts a new message; fails before `init` with a public key. Variable time, only
    /// for public values: the key, the message and the signature are public.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, CfrgError> {
        let public_key = Ed25519Key::verifying(&self.key)?;
        let (dom, length) = ed25519::domain(None, false)?;
        let valid = signature.try_into().is_ok_and(|signature| {
            ed25519::verify(public_key.a(), &dom[..length], &self.message, signature)
        });
        self.reset();
        Ok(valid)
    }

    /// Clears the buffered message. Constant time.
    fn reset(&mut self) {
        self.message.clear();
    }
}
