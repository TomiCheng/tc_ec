use crate::rfc7748::x448;
use crate::{CfrgError, X448PrivateKey, X448PublicKey};
use tc_agreement::{Agreement, AgreementInit};
use tc_zeroize::Zeroize;

/// Bouncy Castle's `X448Agreement`: the X448 shared secret of RFC 7748, refusing the all-zero
/// result that a low-order public key gives.
pub struct X448Agreement {
    private_key: Option<X448PrivateKey>,
}

impl X448Agreement {
    /// An agreement before `init`. Constant time.
    pub fn new() -> Self {
        Self { private_key: None }
    }
}

impl Default for X448Agreement {
    /// The same as [`new`](Self::new). Constant time.
    fn default() -> Self {
        Self::new()
    }
}

impl AgreementInit<X448PrivateKey> for X448Agreement {
    type Error = CfrgError;

    /// Keeps a copy of the private key, wiped on drop. Constant time.
    fn init(&mut self, params: &X448PrivateKey) -> Result<(), CfrgError> {
        self.private_key = Some(params.clone());
        Ok(())
    }
}

impl Agreement for X448Agreement {
    type PublicKey = X448PublicKey;
    type Error = CfrgError;

    /// 56, the length of the shared secret. Constant time.
    fn agreement_size(&self) -> usize {
        X448PublicKey::SIZE
    }

    /// Writes the 56-byte shared secret to the start of `output`. Fails before `init`, when
    /// `output` is shorter than 56 bytes, and when the secret is all zero, as a low-order public
    /// key makes it. Constant time in the private key, except for whether the secret is all zero.
    fn calculate_agreement(
        &self,
        public_key: &X448PublicKey,
        output: &mut [u8],
    ) -> Result<(), CfrgError> {
        let private_key = self.private_key.as_ref().ok_or(CfrgError::NotInitialized)?;
        let output = output
            .get_mut(..X448PublicKey::SIZE)
            .ok_or(CfrgError::OutputTooShort)?;
        let mut secret = x448::calculate_agreement(private_key.k(), public_key.u())
            .ok_or(CfrgError::AgreementFailed)?;
        output.copy_from_slice(&secret);
        secret.zeroize();
        Ok(())
    }
}
