use core::fmt;
use tc_dsa::DsaEncodingError;

/// An error of an SM2 key, ciphertext, signature or buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Sm2Error {
    /// An operation was requested before `init`.
    NotInitialized,
    /// Encryption takes a public key and decryption a private key; the other was given.
    WrongKeyForDirection,
    /// The public point Q times the cofactor is the point at infinity.
    InvalidKey,
    /// The curve has no order n.
    MissingOrder,
    /// The input is empty.
    EmptyInput,
    /// The output buffer is shorter than `output_size`.
    OutputTooShort,
    /// The ciphertext is shorter than C1 and C3 together.
    CiphertextTooShort,
    /// C1 is not a point of the curve, or times the cofactor is the point at infinity.
    InvalidPoint,
    /// C3 does not match: the ciphertext was altered or the key is wrong.
    InvalidCiphertext,
    /// The keys of a key exchange are not in the same domain.
    DomainMismatch,
    /// The user ID is 8192 bytes or longer, too long for the 16-bit ENTL.
    InvalidUserId,
    /// The shared point U is the point at infinity.
    InvalidAgreement,
    /// The initiator asked for confirmation without the responder's tag.
    MissingConfirmationTag,
    /// The responder's confirmation tag does not match.
    ConfirmationMismatch,
    /// Signing takes a private key and verification a public key; the other was given.
    WrongKeyForSigning,
    /// The signing key is outside `[1, n - 2]`, so 1 + d has no inverse.
    PrivateKeyOutOfRange,
    /// The signature could not be encoded, for example into a buffer too short.
    Encoding(DsaEncodingError),
}

impl fmt::Display for Sm2Error {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the
    /// time of the output depends on the formatter.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitialized => "SM2 engine not initialised",
            Self::WrongKeyForDirection => {
                "SM2 needs a public key for encryption and a private key for decryption"
            }
            Self::InvalidKey => "invalid key: [h]Q at infinity",
            Self::MissingOrder => "the curve has no order",
            Self::EmptyInput => "input buffer too short",
            Self::OutputTooShort => "output buffer too short",
            Self::CiphertextTooShort => "data too short",
            Self::InvalidPoint => "[h]C1 at infinity or not on the curve",
            Self::InvalidCiphertext => "invalid cipher text",
            Self::DomainMismatch => "the keys have different domain parameters",
            Self::InvalidUserId => "SM2 user ID must be less than 2^16 bits long",
            Self::InvalidAgreement => "the shared point U is infinity",
            Self::MissingConfirmationTag => "if initiating, confirmationTag must be set",
            Self::ConfirmationMismatch => "confirmation tag mismatch",
            Self::WrongKeyForSigning => {
                "SM2 needs a private key for signing and a public key for verification"
            }
            Self::PrivateKeyOutOfRange => "SM2 private key out of range",
            Self::Encoding(error) => return write!(f, "unable to encode signature: {error}"),
        })
    }
}

impl core::error::Error for Sm2Error {}
