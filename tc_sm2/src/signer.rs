use crate::user_id::{MAX_USER_ID_LENGTH, coordinate, z};
use crate::{Sm2Curve, Sm2Error, Sm2SignerParams};
use alloc::vec;
use alloc::vec::Vec;
use tc_bigint::{ArrayEncoding, PaddedBigUint};
use tc_digest::Digest;
use tc_dsa::{DsaEncoding, DsaKCalculator, StandardDsaEncoding};
use tc_ec_core::{FieldElement, Point};
use tc_ec_key::{EcPrivateKey, EcPublicKey};
use tc_modular::{ModAdd, ModInverse, ModMul, ModSub, NonZero};
use tc_signer::{Signer, SignerInit};
use tc_sm3::Sm3Digest;
use tc_zeroize::Zeroizing;

/// SM2 signatures of GM/T 0003, Bouncy Castle's `SM2Signer`. The message is prefixed with
/// Z = H(ENTL ‖ ID ‖ a ‖ b ‖ G ‖ P), and e = H(Z ‖ M); the signature is
/// r = (e + x₁) mod n and s = (1 + d)⁻¹ · (k − r·d) mod n, encoded by `N`, DER by default.
/// `K` supplies k: Bouncy Castle always draws it at random with `RandomDsaKCalculator`, and
/// this signer also takes the deterministic k of RFC 6979. The hash defaults to SM3.
///
/// See the [crate documentation](crate#signatures) for an example.
pub struct Sm2Signer<C: Sm2Curve, K, D = Sm3Digest, N = StandardDsaEncoding> {
    k_calculator: K,
    digest: D,
    encoding: N,
    state: Option<State<C>>,
}

/// The key, group order and Z taken by `init`, and whether the current message has Z
/// prefixed yet.
struct State<C: Sm2Curve> {
    key: Key<C>,
    n: NonZero<PaddedBigUint>,
    field_length: usize,
    z: Vec<u8>,
    started: bool,
}

/// A private key to sign or a public key to verify.
enum Key<C: Sm2Curve> {
    Private(EcPrivateKey<C>),
    Public(EcPublicKey<C>),
}

impl<C: Sm2Curve, K> Sm2Signer<C, K> {
    /// Bouncy Castle's `SM2Signer()`: SM3 and DER, with k from `k_calculator`. Constant
    /// time.
    pub fn new(k_calculator: K) -> Self {
        Self::with_digest(k_calculator, Sm3Digest::new())
    }
}

impl<C: Sm2Curve, K, D> Sm2Signer<C, K, D> {
    /// Bouncy Castle's `SM2Signer(digest)`: another hash, still DER. Constant time.
    pub fn with_digest(k_calculator: K, digest: D) -> Self {
        Self {
            k_calculator,
            digest,
            encoding: StandardDsaEncoding,
            state: None,
        }
    }
}

impl<C: Sm2Curve, K, D, N> Sm2Signer<C, K, D, N> {
    /// Bouncy Castle's `SM2Signer(encoding, digest)`: replaces the signature encoding, for
    /// example with `tc_dsa::PlainDsaEncoding`. Constant time.
    pub fn with_encoding<M>(self, encoding: M) -> Sm2Signer<C, K, D, M> {
        Sm2Signer {
            k_calculator: self.k_calculator,
            digest: self.digest,
            encoding,
            state: None,
        }
    }
}

impl<C: Sm2Curve, K, D: Digest + Clone, N> Sm2Signer<C, K, D, N> {
    /// The shared part of `init`: checks the user ID, computes Z and starts a new message.
    /// Variable time: public values only; the caller computes the public point of a private
    /// key beforehand.
    fn start(&mut self, key: Key<C>, user_id: &[u8], point: &C::Point) -> Result<(), Sm2Error> {
        if user_id.len() >= MAX_USER_ID_LENGTH {
            return Err(Sm2Error::InvalidUserId);
        }
        let g = match &key {
            Key::Private(key) => key.g(),
            Key::Public(key) => key.g(),
        };
        let curve = g.curve();
        let n = NonZero::new(curve.order().ok_or(Sm2Error::MissingOrder)?.clone())
            .ok_or(Sm2Error::MissingOrder)?;
        let field_length = curve.one().encoded_length();
        let z = z::<C, D>(&self.digest, user_id, g, point, field_length);
        self.digest.reset();
        self.state = Some(State {
            key,
            n,
            field_length,
            z,
            started: false,
        });
        Ok(())
    }

    /// Bouncy Castle's `CheckData`: prefixes Z before the first byte of the message. An error
    /// before `init`. Constant time: Z is public.
    fn begin(&mut self) -> Result<&mut State<C>, Sm2Error> {
        let state = self.state.as_mut().ok_or(Sm2Error::NotInitialized)?;
        if !state.started {
            self.digest.update(&state.z);
            state.started = true;
        }
        Ok(state)
    }

    /// e = H(Z ‖ M), ending the message. Constant time as far as the hash is.
    fn finish(&mut self) -> Result<(PaddedBigUint, Vec<u8>), Sm2Error> {
        self.begin()?;
        let mut hash = vec![0u8; self.digest.digest_size()];
        self.digest.do_final(&mut hash);
        if let Some(state) = self.state.as_mut() {
            state.started = false;
        }
        let Ok(e) = PaddedBigUint::from_be(&hash);
        Ok((e, hash))
    }
}

/// The x-coordinate of a finite point as an integer. Constant time in the coordinate.
fn x_coordinate<P: Point>(point: &P, field_length: usize) -> PaddedBigUint {
    let bytes = coordinate(point.x(), field_length);
    let Ok(x) = PaddedBigUint::from_be(&bytes);
    x
}

impl<C: Sm2Curve, K, D: Digest + Clone, N> SignerInit<Sm2SignerParams<EcPrivateKey<C>>>
    for Sm2Signer<C, K, D, N>
{
    type Error = Sm2Error;

    /// Bouncy Castle's `Init(true, …)`: d must be in `[1, n - 2]`; computes the public point
    /// and Z. On failure the signer stays uninitialized. Constant time in d: the
    /// multiplication runs on a constant-time curve, and the range check reveals only
    /// whether it passed.
    fn init(&mut self, params: &Sm2SignerParams<EcPrivateKey<C>>) -> Result<(), Sm2Error> {
        self.state = None;
        let key = params.key();
        let curve = key.g().curve();
        let n = curve.order().ok_or(Sm2Error::MissingOrder)?;
        if *key.d() >= n - 1u32 {
            return Err(Sm2Error::PrivateKeyOutOfRange);
        }
        let point = C::multiply(key.g(), key.d()).normalize();
        self.start(Key::Private(key.clone()), params.user_id(), &point)
    }
}

impl<C: Sm2Curve, K, D: Digest + Clone, N> SignerInit<Sm2SignerParams<EcPublicKey<C>>>
    for Sm2Signer<C, K, D, N>
{
    type Error = Sm2Error;

    /// Bouncy Castle's `Init(false, …)`: computes Z. On failure the signer stays
    /// uninitialized. Variable time: public values only.
    fn init(&mut self, params: &Sm2SignerParams<EcPublicKey<C>>) -> Result<(), Sm2Error> {
        self.state = None;
        let key = params.key();
        let point = key.q().normalize();
        self.start(Key::Public(key.clone()), params.user_id(), &point)
    }
}

impl<C: Sm2Curve, K, D: Digest + Clone, N> SignerInit<EcPrivateKey<C>> for Sm2Signer<C, K, D, N> {
    type Error = Sm2Error;

    /// Signs under Bouncy Castle's default user ID. Constant time in d, as the `init` of
    /// [`Sm2SignerParams`].
    fn init(&mut self, key: &EcPrivateKey<C>) -> Result<(), Sm2Error> {
        SignerInit::init(self, &Sm2SignerParams::new(key.clone()))
    }
}

impl<C: Sm2Curve, K, D: Digest + Clone, N> SignerInit<EcPublicKey<C>> for Sm2Signer<C, K, D, N> {
    type Error = Sm2Error;

    /// Verifies under Bouncy Castle's default user ID. Variable time: public values only.
    fn init(&mut self, key: &EcPublicKey<C>) -> Result<(), Sm2Error> {
        SignerInit::init(self, &Sm2SignerParams::new(key.clone()))
    }
}

impl<C, K, D, N> Signer for Sm2Signer<C, K, D, N>
where
    C: Sm2Curve,
    K: DsaKCalculator<PaddedBigUint>,
    D: Digest + Clone,
    N: DsaEncoding,
{
    type Error = Sm2Error;

    /// The most bytes the encoding takes for the group order. Panics before `init`. Variable
    /// time, for public values only: the order is public.
    fn max_signature_size(&self) -> usize {
        let state = self.state.as_ref().expect("the signer is initialized");
        self.encoding.max_encoding_size(&state.n)
    }

    /// Adds `input` to the hash, prefixing Z the first time. An error before `init`. Constant
    /// time as far as the hash is.
    fn update(&mut self, input: &[u8]) -> Result<(), Self::Error> {
        self.begin()?;
        self.digest.update(input);
        Ok(())
    }

    /// Bouncy Castle's `GenerateSignature`: draws k and sets r = (e + x₁) mod n, drawing
    /// again when r is zero or r + k = n; sets s = (1 + d)⁻¹ · (k − r·d) mod n, drawing again
    /// when it is zero; and encodes into `output`. An error when initialized with a public
    /// key. Constant time in d and k: the multiplication runs on a constant-time curve and the
    /// modular operations and inverse are constant time; only the number of redraws shows in
    /// the timing, and it is independent of the final k.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        if !matches!(
            self.state.as_ref().ok_or(Sm2Error::NotInitialized)?.key,
            Key::Private(_)
        ) {
            return Err(Sm2Error::WrongKeyForSigning);
        }
        let (e, hash) = self.finish()?;
        let state = self.state.as_ref().expect("checked above");
        let Key::Private(key) = &state.key else {
            unreachable!("checked above");
        };
        let n = &state.n;
        let zero = PaddedBigUint::from(0u8);
        let one = PaddedBigUint::from(1u8);
        let inverse = Zeroizing::new(
            key.d()
                .mod_add(&one, n)
                .mod_inverse(n)
                .ok_or(Sm2Error::PrivateKeyOutOfRange)?,
        );
        self.k_calculator.init(n, key.d(), &hash);
        let (r, s) = loop {
            let (k, r) = loop {
                let k = Zeroizing::new(self.k_calculator.next_k());
                let p = C::multiply(key.g(), &k).normalize();
                let r = e.mod_add(&x_coordinate(&p, state.field_length), n);
                if r != zero && r.mod_add(&k, n) != zero {
                    break (k, r);
                }
            };
            let rd = Zeroizing::new(r.mod_mul(key.d(), n));
            let difference = Zeroizing::new(k.mod_sub(&rd, n));
            let s = inverse.mod_mul(&difference, n);
            if s != zero {
                break (r, s);
            }
        };
        self.encoding
            .encode(n, &r, &s, output)
            .map_err(Sm2Error::Encoding)
    }

    /// Bouncy Castle's `VerifySignature`: r and s must be in `[1, n)`, t = (r + s) mod n
    /// nonzero, (x₁, y₁) = s·G + t·P not the point at infinity, and (e + x₁) mod n equal to r;
    /// a signature that does not decode does not verify. An error when initialized with a
    /// private key. Variable time, for public values only: the signature and message are
    /// public.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, Self::Error> {
        if !matches!(
            self.state.as_ref().ok_or(Sm2Error::NotInitialized)?.key,
            Key::Public(_)
        ) {
            return Err(Sm2Error::WrongKeyForSigning);
        }
        let (e, _) = self.finish()?;
        let state = self.state.as_ref().expect("checked above");
        let Key::Public(key) = &state.key else {
            unreachable!("checked above");
        };
        let n = &state.n;
        let Ok((r, s)) = self.encoding.decode(n, signature) else {
            return Ok(false);
        };
        let zero = PaddedBigUint::from(0u8);
        if r == zero || s == zero {
            return Ok(false);
        }
        let t = r.mod_add(&s, n);
        if t == zero {
            return Ok(false);
        }
        let point = C::multiply(key.g(), &s)
            .add(&C::multiply(key.q(), &t))
            .normalize();
        if point.is_infinity() {
            return Ok(false);
        }
        Ok(e.mod_add(&x_coordinate(&point, state.field_length), n) == r)
    }

    /// Bouncy Castle's `Reset`: drops the message and keeps the key and Z. Constant time.
    fn reset(&mut self) {
        self.digest.reset();
        if let Some(state) = self.state.as_mut() {
            state.started = false;
        }
    }
}
