#[derive(Clone, Debug, PartialEq, Eq)]
/// The public key of X25519, the 32-byte little-endian u-coordinate of RFC 7748, after Bouncy
/// Castle's `X25519PublicKeyParameters`. A container: any 32 bytes are taken, and the agreement
/// refuses a low-order point by its all-zero result.
pub struct X25519PublicKey {
    u: [u8; 32],
}

impl X25519PublicKey {
    /// The length of the encoding in bytes, 32.
    pub const SIZE: usize = 32;

    /// Wraps the encoded u-coordinate, unchecked. Constant time.
    pub fn new(u: [u8; 32]) -> Self {
        Self { u }
    }

    /// The encoded u-coordinate. Constant time.
    pub fn u(&self) -> &[u8; 32] {
        &self.u
    }
}
