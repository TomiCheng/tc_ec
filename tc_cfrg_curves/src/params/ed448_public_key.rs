#[derive(Clone, Debug, PartialEq, Eq)]
/// The public key of Ed448, the 57-byte encoding ENC(A) of RFC 8032, after Bouncy Castle's
/// `Ed448PublicKeyParameters`. A container, not checked here; the signers' `init` makes Bouncy
/// Castle's partial validation.
pub struct Ed448PublicKey {
    a: [u8; 57],
}

impl Ed448PublicKey {
    /// The length of the encoding in bytes, 57.
    pub const SIZE: usize = 57;

    /// Wraps the encoding, unchecked. Constant time.
    pub fn new(a: [u8; 57]) -> Self {
        Self { a }
    }

    /// The encoding ENC(A). Constant time.
    pub fn a(&self) -> &[u8; 57] {
        &self.a
    }
}
