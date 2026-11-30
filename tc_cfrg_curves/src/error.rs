use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
/// What the CFRG key generators, agreements and signers turn down.
pub enum CfrgError {
    /// Generating, agreeing, signing or verifying was asked for before `init`.
    NotInitialized,
    /// Signing was asked for after `init` with a public key.
    NotForSigning,
    /// Verifying was asked for after `init` with a private key.
    NotForVerifying,
    /// The context of a signer is longer than 255 bytes.
    ContextTooLong,
    /// The output is shorter than the shared secret or the signature.
    OutputTooShort,
    /// The shared secret is all zero: the public key has low order.
    AgreementFailed,
    /// An Ed public key fails Bouncy Castle's partial validation: it is not the canonical encoding
    /// of a point, or the point has small order.
    InvalidPublicKey,
}

impl fmt::Display for CfrgError {
    /// Writes the message. Constant time; the formatter decides how long the writing takes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitialized => "not initialized",
            Self::NotForSigning => "initialized for verifying, not signing",
            Self::NotForVerifying => "initialized for signing, not verifying",
            Self::ContextTooLong => "the context is longer than 255 bytes",
            Self::OutputTooShort => "the output is too short",
            Self::AgreementFailed => "the shared secret is zero",
            Self::InvalidPublicKey => "the public key is not a valid point",
        })
    }
}

impl core::error::Error for CfrgError {}
