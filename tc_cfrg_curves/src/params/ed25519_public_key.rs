#[derive(Clone, Debug, PartialEq, Eq)]
/// The public key of Ed25519, the 32-byte encoding ENC(A) of RFC 8032, after Bouncy Castle's
/// `Ed25519PublicKeyParameters`. A container, not checked here; the signers' `init` makes Bouncy
/// Castle's partial validation.
pub struct Ed25519PublicKey {
    a: [u8; 32],
}

impl Ed25519PublicKey {
    /// The length of the encoding in bytes, 32.
    pub const SIZE: usize = 32;

    /// Wraps the encoding, unchecked. Constant time.
    pub fn new(a: [u8; 32]) -> Self {
        Self { a }
    }

    /// The encoding ENC(A). Constant time.
    pub fn a(&self) -> &[u8; 32] {
        &self.a
    }
}
