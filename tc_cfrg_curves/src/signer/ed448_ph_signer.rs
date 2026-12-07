use super::ed448_key::Ed448Key;
use crate::rfc8032::ed448::{self, ExpandedKey};
use crate::{CfrgError, Ed448PrivateKey, Ed448PublicKey};
use alloc::vec::Vec;
use tc_digest::{Digest, Xof};
use tc_keccak::ShakeDigest;
use tc_signer::{Signer, SignerInit};

/// Bouncy Castle's `Ed448phSigner`: Ed448ph of RFC 8032, signing the 64-byte SHAKE256 of the
/// message. The message streams into the prehash, so nothing is buffered. The context is given at
/// construction and may be empty.
pub struct Ed448PhSigner {
    pub(super) context: Vec<u8>,
    key: Option<Ed448Key>,
    prehash: ShakeDigest,
}

impl Ed448PhSigner {
    /// A signer with `context`, before `init`; `init` refuses a context longer than 255 bytes.
    /// Constant time.
    pub fn new(context: &[u8]) -> Self {
        Self {
            context: context.to_vec(),
            key: None,
            prehash: ShakeDigest::new(256),
        }
    }
}

impl SignerInit<Ed448PrivateKey> for Ed448PhSigner {
    type Error = CfrgError;

    /// Expands the private key once, keeping s and the prefix, which are wiped on drop, and starts
    /// a new message. Fails on a context longer than 255 bytes. Constant time.
    fn init(&mut self, params: &Ed448PrivateKey) -> Result<(), CfrgError> {
        if self.context.len() > 255 {
            return Err(CfrgError::ContextTooLong);
        }
        self.key = Some(Ed448Key::Signing(ExpandedKey::new(params.k())));
        self.reset();
        Ok(())
    }
}

impl SignerInit<Ed448PublicKey> for Ed448PhSigner {
    type Error = CfrgError;

    /// Keeps the public key after Bouncy Castle's partial validation, a canonical encoding of a
    /// point not of small order, and starts a new message. Fails on a key that does not pass. Fails
    /// on a context longer than 255 bytes. Variable time, only for public values: the key is
    /// public.
    fn init(&mut self, params: &Ed448PublicKey) -> Result<(), CfrgError> {
        if self.context.len() > 255 {
            return Err(CfrgError::ContextTooLong);
        }
        self.key = Some(Ed448Key::for_verifying(params)?);
        self.reset();
        Ok(())
    }
}

impl Signer for Ed448PhSigner {
    type Error = CfrgError;

    /// 114, the length of a signature. Constant time.
    fn max_signature_size(&self) -> usize {
        ed448::SIGNATURE_SIZE
    }

    /// Hashes `input` into the prehash. Constant time: it depends on the length alone.
    fn update(&mut self, input: &[u8]) -> Result<(), CfrgError> {
        self.prehash.update(input);
        Ok(())
    }

    /// Signs the message into the first 114 bytes of `output` and starts a new message. Fails
    /// before `init` with a private key and when `output` is shorter than 114 bytes. Constant time
    /// in the private key.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, CfrgError> {
        let key = Ed448Key::signing(&self.key)?;
        let output = output
            .get_mut(..ed448::SIGNATURE_SIZE)
            .ok_or(CfrgError::OutputTooShort)?;
        let (dom, length) = ed448::domain(&self.context, true)?;
        let mut message = [0; 64];
        self.prehash.output_final(&mut message);
        output.copy_from_slice(&ed448::sign(key, &dom[..length], &message));
        self.reset();
        Ok(ed448::SIGNATURE_SIZE)
    }

    /// Whether `signature` signs the message, as Bouncy Castle verifies: canonical R and S, with
    /// the equation checked after multiplying by the cofactor. A signature of another length does
    /// not verify. Starts a new message; fails before `init` with a public key. Variable time, only
    /// for public values: the key, the message and the signature are public.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, CfrgError> {
        let public_key = Ed448Key::verifying(&self.key)?;
        let (dom, length) = ed448::domain(&self.context, true)?;
        let mut message = [0; 64];
        self.prehash.output_final(&mut message);
        let valid = signature.try_into().is_ok_and(|signature| {
            ed448::verify(public_key.a(), &dom[..length], &message, signature)
        });
        self.reset();
        Ok(valid)
    }

    /// Restarts the prehash. Constant time.
    fn reset(&mut self) {
        self.prehash.reset();
    }
}
