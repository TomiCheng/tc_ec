use crate::rfc8032::ed448::{self, ExpandedKey};
use crate::{CfrgError, Ed448PublicKey};

// The expanded private key to sign, or the public key to verify.
pub(super) enum Ed448Key {
    Signing(ExpandedKey),
    Verifying(Ed448PublicKey),
}

impl Ed448Key {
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
    pub(super) fn verifying(key: &Option<Self>) -> Result<&Ed448PublicKey, CfrgError> {
        match key {
            Some(Self::Verifying(key)) => Ok(key),
            Some(Self::Signing(_)) => Err(CfrgError::NotForVerifying),
            None => Err(CfrgError::NotInitialized),
        }
    }

    /// The public key after Bouncy Castle's partial validation. Variable time, only for public
    /// values: the key is public.
    pub(super) fn for_verifying(public_key: &Ed448PublicKey) -> Result<Self, CfrgError> {
        if ed448::validate_public_key_partial(public_key.a()) {
            Ok(Self::Verifying(public_key.clone()))
        } else {
            Err(CfrgError::InvalidPublicKey)
        }
    }
}
