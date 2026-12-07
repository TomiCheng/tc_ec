//! `init` with a context string for the signers that sign one: the context of
//! `ParamsWithContextRef` or `ParamsWithContextOwned` replaces the one the
//! signer holds, from `new` or an earlier `init`, and stays for later `init`s
//! with a bare key. A failed `init` leaves the signer as it was.

use crate::{CfrgError, Ed25519CtxSigner, Ed25519PhSigner, Ed25519PrivateKey, Ed25519PublicKey};
#[cfg(feature = "ed448")]
use crate::{Ed448PhSigner, Ed448PrivateKey, Ed448PublicKey, Ed448Signer};
use alloc::vec::Vec;
use tc_signer::{ParamsWithContextOwned, ParamsWithContextRef, SignerInit};

/// Takes `context` and initializes `signer` with `key`, restoring the previous context when either
/// fails. Constant time when the signer's `init` is: the context is public and only its length is
/// checked.
fn init_with_context<S, K>(
    signer: &mut S,
    context: &[u8],
    key: &K,
    slot: impl Fn(&mut S) -> &mut Vec<u8>,
) -> Result<(), CfrgError>
where
    S: SignerInit<K, Error = CfrgError>,
{
    if context.len() > 255 {
        return Err(CfrgError::ContextTooLong);
    }
    let previous = core::mem::replace(slot(signer), context.to_vec());
    let result = signer.init(key);
    if result.is_err() {
        *slot(signer) = previous;
    }
    result
}

macro_rules! with_context {
    ($signer:ty, $private:ty, $public:ty) => {
        impl SignerInit<ParamsWithContextRef<'_, $private>> for $signer {
            type Error = CfrgError;

            /// Takes the context and the private key to sign, as Bouncy Castle's
            /// `ParametersWithContext`. Fails on a context longer than 255 bytes. Constant time.
            fn init(
                &mut self,
                params: &ParamsWithContextRef<'_, $private>,
            ) -> Result<(), CfrgError> {
                init_with_context(self, params.context(), params.params(), |s| &mut s.context)
            }
        }

        impl SignerInit<ParamsWithContextOwned<$private>> for $signer {
            type Error = CfrgError;

            /// Takes the context and the private key to sign, as Bouncy Castle's
            /// `ParametersWithContext`. Fails on a context longer than 255 bytes. Constant time.
            fn init(&mut self, params: &ParamsWithContextOwned<$private>) -> Result<(), CfrgError> {
                init_with_context(self, params.context(), params.params(), |s| &mut s.context)
            }
        }

        impl SignerInit<ParamsWithContextRef<'_, $public>> for $signer {
            type Error = CfrgError;

            /// Takes the context and the public key to verify, as Bouncy Castle's
            /// `ParametersWithContext`. Fails on a context longer than 255 bytes and on a key that
            /// the bare `init` refuses. Variable time, only for public values.
            fn init(
                &mut self,
                params: &ParamsWithContextRef<'_, $public>,
            ) -> Result<(), CfrgError> {
                init_with_context(self, params.context(), params.params(), |s| &mut s.context)
            }
        }

        impl SignerInit<ParamsWithContextOwned<$public>> for $signer {
            type Error = CfrgError;

            /// Takes the context and the public key to verify, as Bouncy Castle's
            /// `ParametersWithContext`. Fails on a context longer than 255 bytes and on a key that
            /// the bare `init` refuses. Variable time, only for public values.
            fn init(&mut self, params: &ParamsWithContextOwned<$public>) -> Result<(), CfrgError> {
                init_with_context(self, params.context(), params.params(), |s| &mut s.context)
            }
        }
    };
}

with_context!(Ed25519CtxSigner, Ed25519PrivateKey, Ed25519PublicKey);
with_context!(Ed25519PhSigner, Ed25519PrivateKey, Ed25519PublicKey);
#[cfg(feature = "ed448")]
with_context!(Ed448Signer, Ed448PrivateKey, Ed448PublicKey);
#[cfg(feature = "ed448")]
with_context!(Ed448PhSigner, Ed448PrivateKey, Ed448PublicKey);
