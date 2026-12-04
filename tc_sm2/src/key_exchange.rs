use crate::user_id::{MAX_USER_ID_LENGTH, coordinate, z};
use crate::{Sm2Curve, Sm2Error, Sm2KeyExchangePrivateParams, Sm2KeyExchangePublicParams};
use alloc::vec;
use alloc::vec::Vec;
use tc_bigint::{ArrayEncoding, BigUint, PaddedBigUint};
use tc_constant_time::fixed_time_eq;
use tc_digest::Digest;
use tc_ec_core::{FieldElement, Point};
use tc_ec_key::EcPrivateKey;
use tc_modular::{ModAdd, ModMul, NonZero};
use tc_sm3::Sm3Digest;
use tc_zeroize::Zeroizing;

/// The key-confirmation tags, the second half of what Bouncy Castle's
/// `CalculateKeyWithConfirmation` returns.
///
/// For the initiator, `to_send` is S_A for the responder (Bouncy Castle's S2); the
/// responder's S_B was already checked during the calculation, and `expected` is `None`. For
/// the responder, `to_send` is S_B for the initiator (S1), and `expected` is the S_A (S2) to
/// check later against the initiator's, through [`verify`](Self::verify).
///
/// It does not implement `PartialEq`, as `==` compares in variable time.
#[derive(Clone, Debug)]
pub struct Sm2Confirmation {
    to_send: Vec<u8>,
    expected: Option<Vec<u8>>,
}

impl Sm2Confirmation {
    /// The tag to send to the other party. Constant time.
    pub fn to_send(&self) -> &[u8] {
        &self.to_send
    }

    /// The tag the responder checks later; `None` for the initiator. Constant time.
    pub fn expected(&self) -> Option<&[u8]> {
        self.expected.as_deref()
    }

    /// Checks the tag the other party sent in constant time; the initiator has no tag left to
    /// check and always gets `false`. Constant time, revealing only the length.
    pub fn verify(&self, received: &[u8]) -> bool {
        self.expected
            .as_deref()
            .is_some_and(|expected| fixed_time_eq(expected, received))
    }
}

/// SM2 key exchange, Bouncy Castle's `SM2KeyExchange`. Each party holds a static and an
/// ephemeral key; after exchanging public keys and user IDs, both compute the same shared
/// point U and derive a key from it through the KDF, and may confirm it to each other with
/// S_A and S_B. The hash defaults to SM3.
///
/// The caller carries the public keys and confirmation tags between the parties, as in
/// Bouncy Castle, so the exchange does not implement `tc_agreement`'s traits: the caller
/// picks the key length, and confirmation takes one more input and gives more outputs.
pub struct Sm2KeyExchange<C: Sm2Curve, D = Sm3Digest> {
    digest: D,
    state: Option<State<C>>,
}

/// The state after `init`.
struct State<C: Sm2Curve> {
    initiator: bool,
    static_key: EcPrivateKey<C>,
    ephemeral_key: EcPrivateKey<C>,
    static_point: C::Point,
    ephemeral_point: C::Point,
    user_id: Vec<u8>,
    w: u32,
}

impl<C: Sm2Curve> Sm2KeyExchange<C, Sm3Digest> {
    /// A key exchange hashing with SM3, not yet initialized. Constant time.
    pub fn new() -> Self {
        Self::with_digest(Sm3Digest::new())
    }
}

impl<C: Sm2Curve> Default for Sm2KeyExchange<C, Sm3Digest> {
    /// The same as [`new`](Sm2KeyExchange::new). Constant time.
    fn default() -> Self {
        Self::new()
    }
}

impl<C: Sm2Curve, D: Digest + Clone> Sm2KeyExchange<C, D> {
    /// A key exchange hashing with `digest`, Bouncy Castle's `SM2KeyExchange(IDigest)`.
    /// Constant time.
    pub fn with_digest(digest: D) -> Self {
        Self {
            digest,
            state: None,
        }
    }

    /// Bouncy Castle's `Init`: both private keys must be in the same domain and the user ID
    /// shorter than 8192 bytes; computes both public points. w is ⌈⌈log₂ n⌉ / 2⌉ − 1 as in
    /// GM/T 0003; Bouncy Castle uses the bit length of the field instead, which is the same on
    /// the SM2 curves. Constant time in both private keys, as the curve is constant time.
    pub fn init(&mut self, params: &Sm2KeyExchangePrivateParams<C>) -> Result<(), Sm2Error> {
        self.state = None;
        let g = params.static_key().g();
        if params.ephemeral_key().g() != g {
            return Err(Sm2Error::DomainMismatch);
        }
        if params.user_id().len() >= MAX_USER_ID_LENGTH {
            return Err(Sm2Error::InvalidUserId);
        }
        let n = g.curve().order().ok_or(Sm2Error::MissingOrder)?.clone();
        self.state = Some(State {
            initiator: params.is_initiator(),
            static_point: C::multiply(g, params.static_key().d()).normalize(),
            ephemeral_point: C::multiply(g, params.ephemeral_key().d()).normalize(),
            static_key: params.static_key().clone(),
            ephemeral_key: params.ephemeral_key().clone(),
            user_id: params.user_id().to_vec(),
            w: n.bits().div_ceil(2) - 1,
        });
        Ok(())
    }

    /// Bouncy Castle's `CalculateKey`: derives a shared key of `key.len()` bytes into `key`.
    /// Constant time in both private keys and the shared point; the public keys and IDs are
    /// handled by value.
    pub fn calculate_key(
        &self,
        public: &Sm2KeyExchangePublicParams<C>,
        key: &mut [u8],
    ) -> Result<(), Sm2Error> {
        let state = self.state.as_ref().ok_or(Sm2Error::NotInitialized)?;
        let shared = self.shared(state, public)?;
        self.kdf(&shared, key);
        Ok(())
    }

    /// Bouncy Castle's `CalculateKeyWithConfirmation`: derives the key into `key` and computes
    /// the confirmation tags. The initiator passes the S_B the responder sent, checked in
    /// constant time, and on a mismatch `key` is wiped and an error returned; the responder
    /// passes none. Constant time in both private keys and the shared point; the error
    /// reveals the result of the check.
    pub fn calculate_key_with_confirmation(
        &self,
        confirmation_tag: Option<&[u8]>,
        public: &Sm2KeyExchangePublicParams<C>,
        key: &mut [u8],
    ) -> Result<Sm2Confirmation, Sm2Error> {
        let state = self.state.as_ref().ok_or(Sm2Error::NotInitialized)?;
        if state.initiator && confirmation_tag.is_none() {
            return Err(Sm2Error::MissingConfirmationTag);
        }
        let shared = self.shared(state, public)?;
        self.kdf(&shared, key);

        let field_length = shared.y.len();
        let own = &state.ephemeral_point;
        let other = &public.ephemeral_key().q().normalize();
        let (first, second) = if state.initiator {
            (own, other)
        } else {
            (other, own)
        };
        let mut inner = self.digest.clone();
        inner.reset();
        inner.update(&shared.x);
        inner.update(&shared.z_initiator);
        inner.update(&shared.z_responder);
        for point in [first, second] {
            inner.update(&coordinate(point.x(), field_length));
            inner.update(&coordinate(point.y(), field_length));
        }
        let mut inner_hash = Zeroizing::new(vec![0u8; self.digest.digest_size()]);
        inner.do_final(&mut inner_hash);
        let s1 = self.tag(0x02, &shared.y, &inner_hash);
        let s2 = self.tag(0x03, &shared.y, &inner_hash);

        if let Some(tag) = confirmation_tag.filter(|_| state.initiator) {
            if !fixed_time_eq(&s1, tag) {
                key.fill(0);
                return Err(Sm2Error::ConfirmationMismatch);
            }
            return Ok(Sm2Confirmation {
                to_send: s2,
                expected: None,
            });
        }
        Ok(Sm2Confirmation {
            to_send: s1,
            expected: Some(s2),
        })
    }

    /// Bouncy Castle's `CalculateU` and `GetZ`: both public keys of the other party must be
    /// in the same domain; tA = d_A + x̄₁·r_A and U = h·tA·(P_B + x̄₂·R_B) mod n, computed as
    /// the sum of two constant-time multiplications, with an error when U is the point at
    /// infinity; the Zs are ordered initiator first. Constant time in the private keys and U:
    /// tA, k₁ and k₂ come from modular additions and multiplications; x̄ and Z depend only on
    /// public points and IDs.
    fn shared(
        &self,
        state: &State<C>,
        public: &Sm2KeyExchangePublicParams<C>,
    ) -> Result<Shared, Sm2Error> {
        let g = state.static_key.g();
        if public.static_key().g() != g || public.ephemeral_key().g() != g {
            return Err(Sm2Error::DomainMismatch);
        }
        if public.user_id().len() >= MAX_USER_ID_LENGTH {
            return Err(Sm2Error::InvalidUserId);
        }
        let curve = g.curve();
        let field_length = curve.one().encoded_length();
        let n = NonZero::new(curve.order().ok_or(Sm2Error::MissingOrder)?.clone())
            .ok_or(Sm2Error::MissingOrder)?;
        let h = curve
            .cofactor()
            .cloned()
            .unwrap_or_else(|| PaddedBigUint::from(1u8));

        let other_static = public.static_key().q().normalize();
        let other_ephemeral = public.ephemeral_key().q().normalize();
        let x1 = reduce::<C>(&state.ephemeral_point, state.w, field_length);
        let x2 = reduce::<C>(&other_ephemeral, state.w, field_length);
        let product = Zeroizing::new(x1.mod_mul(state.ephemeral_key.d(), &n));
        let t = Zeroizing::new(state.static_key.d().mod_add(&product, &n));
        let k1 = Zeroizing::new(h.mod_mul(&t, &n));
        let k2 = Zeroizing::new(k1.mod_mul(&x2, &n));
        let u = C::multiply(&other_static, &k1)
            .add(&C::multiply(&other_ephemeral, &k2))
            .normalize();
        if u.is_infinity() {
            return Err(Sm2Error::InvalidAgreement);
        }

        let own_z = z::<C, D>(
            &self.digest,
            &state.user_id,
            g,
            &state.static_point,
            field_length,
        );
        let other_z = z::<C, D>(
            &self.digest,
            public.user_id(),
            g,
            &other_static,
            field_length,
        );
        let (z_initiator, z_responder) = if state.initiator {
            (own_z, other_z)
        } else {
            (other_z, own_z)
        };
        Ok(Shared {
            x: coordinate(u.x(), field_length),
            y: coordinate(u.y(), field_length),
            z_initiator,
            z_responder,
        })
    }

    /// Bouncy Castle's `Kdf`: H(x_U ‖ y_U ‖ Z_A ‖ Z_B ‖ ct), with ct a big-endian 32-bit
    /// counter from 1, concatenated until `key` is full. Constant time in U and the key.
    fn kdf(&self, shared: &Shared, key: &mut [u8]) {
        let mut base = self.digest.clone();
        base.reset();
        base.update(&shared.x);
        base.update(&shared.y);
        base.update(&shared.z_initiator);
        base.update(&shared.z_responder);
        let mut block = Zeroizing::new(vec![0u8; self.digest.digest_size()]);
        for (counter, chunk) in (1u32..).zip(key.chunks_mut(block.len())) {
            let mut round = base.clone();
            round.update(&counter.to_be_bytes());
            round.do_final(&mut block);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }

    /// Bouncy Castle's `S1` and `S2`: H(prefix ‖ y_U ‖ inner). Constant time in U.
    fn tag(&self, prefix: u8, y: &[u8], inner: &[u8]) -> Vec<u8> {
        let mut digest = self.digest.clone();
        digest.reset();
        digest.update(&[prefix]);
        digest.update(y);
        digest.update(inner);
        let mut tag = vec![0u8; self.digest.digest_size()];
        digest.do_final(&mut tag);
        tag
    }
}

/// The coordinates of the shared point U and the Zs of both parties; the coordinates of U
/// are wiped after use.
struct Shared {
    x: Zeroizing<Vec<u8>>,
    y: Zeroizing<Vec<u8>>,
    z_initiator: Vec<u8>,
    z_responder: Vec<u8>,
}

/// Bouncy Castle's `Reduce`: x̄ = 2^w + (x mod 2^w), where x is the x-coordinate of the
/// point. Variable time: public ephemeral keys only.
fn reduce<C: Sm2Curve>(point: &C::Point, w: u32, field_length: usize) -> PaddedBigUint {
    let bytes = coordinate(point.x(), field_length);
    let Ok(x) = BigUint::from_be(&bytes);
    let mut bound = BigUint::from(0u8);
    bound.set_bit(w, true);
    let mut reduced = x % &bound;
    reduced.set_bit(w, true);
    PaddedBigUint::from(reduced)
}
