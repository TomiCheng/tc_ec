use crate::Ed448PublicKey;
use crate::rfc8032::ed448::ExpandedKey;
use tc_zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone)]
/// The private key of Ed448, the 57 bytes k of RFC 8032, after Bouncy Castle's
/// `Ed448PrivateKeyParameters`. k is wiped on drop.
///
/// No `Debug` or `PartialEq`, so that k is neither printed nor compared in variable time.
pub struct Ed448PrivateKey {
    k: [u8; 57],
}

impl Ed448PrivateKey {
    /// The length of k in bytes, 57.
    pub const SIZE: usize = 57;

    /// Wraps k, unchecked: any 57 bytes are a private key. Constant time.
    pub fn new(k: [u8; 57]) -> Self {
        Self { k }
    }

    /// The private k. Constant time.
    pub fn k(&self) -> &[u8; 57] {
        &self.k
    }

    /// The public key `ENC([s]B)`, with s pruned from the hash of k. Constant time.
    pub fn generate_public_key(&self) -> Ed448PublicKey {
        Ed448PublicKey::new(*ExpandedKey::new(&self.k).public_key())
    }
}

impl Zeroize for Ed448PrivateKey {
    /// Wipes k. Constant time.
    fn zeroize(&mut self) {
        self.k.zeroize();
    }
}

impl Drop for Ed448PrivateKey {
    /// Wipes k. Constant time.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Ed448PrivateKey {}
