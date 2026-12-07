use crate::Ed25519PublicKey;
use crate::rfc8032::ed25519::ExpandedKey;
use tc_zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone)]
/// The private key of Ed25519, the 32 bytes k of RFC 8032, after Bouncy Castle's
/// `Ed25519PrivateKeyParameters`. k is wiped on drop.
///
/// No `Debug` or `PartialEq`, so that k is neither printed nor compared in variable time.
pub struct Ed25519PrivateKey {
    k: [u8; 32],
}

impl Ed25519PrivateKey {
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

    /// The public key `ENC([s]B)`, with s pruned from the hash of k. Constant time.
    pub fn generate_public_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey::new(*ExpandedKey::new(&self.k).public_key())
    }
}

impl Zeroize for Ed25519PrivateKey {
    /// Wipes k. Constant time.
    fn zeroize(&mut self) {
        self.k.zeroize();
    }
}

impl Drop for Ed25519PrivateKey {
    /// Wipes k. Constant time.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Ed25519PrivateKey {}
