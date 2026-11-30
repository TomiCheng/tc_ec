#[derive(Clone, Debug, PartialEq, Eq)]
/// The public key of X448, the 56-byte little-endian u-coordinate of RFC 7748, after Bouncy
/// Castle's `X448PublicKeyParameters`. A container: any 56 bytes are taken, and the agreement
/// refuses a low-order point by its all-zero result.
pub struct X448PublicKey {
    u: [u8; 56],
}

impl X448PublicKey {
    /// The length of the encoding in bytes, 56.
    pub const SIZE: usize = 56;

    /// Wraps the encoded u-coordinate, unchecked. Constant time.
    pub fn new(u: [u8; 56]) -> Self {
        Self { u }
    }

    /// The encoded u-coordinate. Constant time.
    pub fn u(&self) -> &[u8; 56] {
        &self.u
    }
}
