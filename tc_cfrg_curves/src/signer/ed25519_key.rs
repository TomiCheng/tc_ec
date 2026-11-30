use crate::rfc8032::ed25519::{self, ExpandedKey};
use crate::{CfrgError, Ed25519PublicKey};

// The expanded private key to sign, or the public key to verify.
pub(super) enum Ed25519Key {
    Signing(ExpandedKey),
    Verifying(Ed25519PublicKey),
}

impl Ed25519Key {
    /// The expanded key to sign with; fails before `init` or after `init` with a public key.
    /// Constant time.
    pub(super) fn signing(key: &Option<Self>) -> Result<&ExpandedKey, CfrgError> {
        match key {
            Some(Self::Signing(key)) => Ok(key),
            Some(Self::Verifying(_)) => Err(CfrgError::NotForSigning),
            None => Err(CfrgError::NotInitialized),
        }
    }

    /// The public key to verify with; fails before `init` or after `init` with a private key.
    /// Constant time.
    pub(super) fn verifying(key: &Option<Self>) -> Result<&Ed25519PublicKey, CfrgError> {
        match key {
            Some(Self::Verifying(key)) => Ok(key),
            Some(Self::Signing(_)) => Err(CfrgError::NotForVerifying),
            None => Err(CfrgError::NotInitialized),
        }
    }

    /// The public key after Bouncy Castle's partial validation. Variable time, only for public
    /// values: the key is public.
    pub(super) fn for_verifying(public_key: &Ed25519PublicKey) -> Result<Self, CfrgError> {
        if ed25519::validate_public_key_partial(public_key.a()) {
            Ok(Self::Verifying(public_key.clone()))
        } else {
            Err(CfrgError::InvalidPublicKey)
        }
    }
}
