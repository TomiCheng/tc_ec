use crate::X448PublicKey;
use crate::rfc7748::x448;
use tc_zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone)]
/// The private key of X448, the 56 bytes k of RFC 7748, after Bouncy Castle's
/// `X448PrivateKeyParameters`. k is wiped on drop.
///
/// No `Debug` or `PartialEq`, so that k is neither printed nor compared in variable time.
pub struct X448PrivateKey {
    k: [u8; 56],
}

impl X448PrivateKey {
    /// The length of k in bytes, 56.
    pub const SIZE: usize = 56;

    /// Wraps k, unchecked: any 56 bytes are a private key. Constant time.
    pub fn new(k: [u8; 56]) -> Self {
        Self { k }
    }

    /// The private k. Constant time.
    pub fn k(&self) -> &[u8; 56] {
        &self.k
    }

    /// The public key: the X448 of k and the base point u = 5. Constant time.
    pub fn generate_public_key(&self) -> X448PublicKey {
        X448PublicKey::new(x448::generate_public_key(&self.k))
    }
}

impl Zeroize for X448PrivateKey {
    /// Wipes k. Constant time.
    fn zeroize(&mut self) {
        self.k.zeroize();
    }
}

impl Drop for X448PrivateKey {
    /// Wipes k. Constant time.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for X448PrivateKey {}
