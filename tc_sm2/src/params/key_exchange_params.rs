use crate::Sm2Curve;
use alloc::vec::Vec;
use tc_ec_key::{EcPrivateKey, EcPublicKey};

/// Bouncy Castle's `SM2KeyExchangePrivateParameters` with the user ID of
/// `ParametersWithID`: whether this party initiates, its static private key and the
/// ephemeral private key of this exchange. A plain container; `Sm2KeyExchange::init` checks
/// it. Bouncy Castle computes both public points on construction, this crate in `init`.
#[derive(Clone)]
pub struct Sm2KeyExchangePrivateParams<C: Sm2Curve> {
    initiator: bool,
    static_key: EcPrivateKey<C>,
    ephemeral_key: EcPrivateKey<C>,
    user_id: Vec<u8>,
}

impl<C: Sm2Curve> Sm2KeyExchangePrivateParams<C> {
    /// Parameters with an empty user ID, as in Bouncy Castle without `ParametersWithID`.
    /// Constant time.
    pub fn new(
        initiator: bool,
        static_key: EcPrivateKey<C>,
        ephemeral_key: EcPrivateKey<C>,
    ) -> Self {
        Self {
            initiator,
            static_key,
            ephemeral_key,
            user_id: Vec::new(),
        }
    }

    /// Sets this party's user ID. Constant time.
    pub fn with_user_id(mut self, user_id: Vec<u8>) -> Self {
        self.user_id = user_id;
        self
    }

    /// Whether this party initiates. Constant time.
    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// The static private key. Constant time.
    pub fn static_key(&self) -> &EcPrivateKey<C> {
        &self.static_key
    }

    /// The ephemeral private key. Constant time.
    pub fn ephemeral_key(&self) -> &EcPrivateKey<C> {
        &self.ephemeral_key
    }

    /// This party's user ID. Constant time.
    pub fn user_id(&self) -> &[u8] {
        &self.user_id
    }
}

/// Bouncy Castle's `SM2KeyExchangePublicParameters` with the user ID of
/// `ParametersWithID`: the other party's static and ephemeral public keys. A plain
/// container, checked when the key is calculated.
#[derive(Clone)]
pub struct Sm2KeyExchangePublicParams<C: Sm2Curve> {
    static_key: EcPublicKey<C>,
    ephemeral_key: EcPublicKey<C>,
    user_id: Vec<u8>,
}

impl<C: Sm2Curve> Sm2KeyExchangePublicParams<C> {
    /// Parameters with an empty user ID. Constant time.
    pub fn new(static_key: EcPublicKey<C>, ephemeral_key: EcPublicKey<C>) -> Self {
        Self {
            static_key,
            ephemeral_key,
            user_id: Vec::new(),
        }
    }

    /// Sets the other party's user ID. Constant time.
    pub fn with_user_id(mut self, user_id: Vec<u8>) -> Self {
        self.user_id = user_id;
        self
    }

    /// The other party's static public key. Constant time.
    pub fn static_key(&self) -> &EcPublicKey<C> {
        &self.static_key
    }

    /// The other party's ephemeral public key. Constant time.
    pub fn ephemeral_key(&self) -> &EcPublicKey<C> {
        &self.ephemeral_key
    }

    /// The other party's user ID. Constant time.
    pub fn user_id(&self) -> &[u8] {
        &self.user_id
    }
}
