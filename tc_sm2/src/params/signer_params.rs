use crate::user_id::DEFAULT_USER_ID;
use alloc::vec::Vec;

/// An EC key with the user ID that Z is computed from, Bouncy Castle's key wrapped in
/// `ParametersWithID`: a private key to sign, a public key to verify. A plain container;
/// `Sm2Signer::init` checks it.
#[derive(Clone)]
pub struct Sm2SignerParams<K> {
    key: K,
    user_id: Vec<u8>,
}

impl<K> Sm2SignerParams<K> {
    /// The key with Bouncy Castle's default user ID, "1234567812345678". Constant time.
    pub fn new(key: K) -> Self {
        Self {
            key,
            user_id: DEFAULT_USER_ID.to_vec(),
        }
    }

    /// Sets the user ID. Constant time.
    pub fn with_user_id(mut self, user_id: Vec<u8>) -> Self {
        self.user_id = user_id;
        self
    }

    /// The key. Constant time.
    pub fn key(&self) -> &K {
        &self.key
    }

    /// The user ID. Constant time.
    pub fn user_id(&self) -> &[u8] {
        &self.user_id
    }
}
