use crate::X25519PublicKey;
use crate::rfc7748::x25519;
use tc_zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone)]
/// The private key of X25519, the 32 bytes k of RFC 7748, after Bouncy Castle's
/// `X25519PrivateKeyParameters`. k is wiped on drop.
///
/// No `Debug` or `PartialEq`, so that k is neither printed nor compared in variable time.
pub struct X25519PrivateKey {
    k: [u8; 32],
}

impl X25519PrivateKey {
    /// The length of k in bytes, 32.
    pub const SIZE: usize = 32;

    /// Wraps k, unchecked: any 32 bytes are a private key. Constant time.
    pub fn new(k: [u8; 32]) -> Self {
        Self { k }
    }

    /// The private k. Constant time.
    pub fn k(&self) -> &[u8; 32] {
        &self.k
    }

    /// The public key: the X25519 of k and the base point u = 9. Constant time.
    pub fn generate_public_key(&self) -> X25519PublicKey {
        X25519PublicKey::new(x25519::generate_public_key(&self.k))
    }
}

impl Zeroize for X25519PrivateKey {
    /// Wipes k. Constant time.
    fn zeroize(&mut self) {
        self.k.zeroize();
    }
}

impl Drop for X25519PrivateKey {
    /// Wipes k. Constant time.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for X25519PrivateKey {}
