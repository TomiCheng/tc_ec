use crate::{Sm2Curve, Sm2Error};
use alloc::vec;
use alloc::vec::Vec;
use rand_core::CryptoRng;
use tc_asym_cipher::{AsymmetricBlockCipherInit, CipherDirection};
use tc_bigint::{PaddedBigUint, RandomBits};
use tc_digest::Digest;
use tc_ec_core::{FieldElement, Point};
use tc_ec_key::{EcPrivateKey, EcPublicKey};
use tc_sm3::Sm3Digest;
use tc_zeroize::{Zeroize, Zeroizing};

/// The order of the three parts of a ciphertext, Bouncy Castle's `SM2Engine.Mode`. C1 is
/// the point kG, C2 the encrypted message and C3 the hash. GM/T 0003-2012 uses C1C3C2;
/// Bouncy Castle defaults to C1C2C3, after an earlier draft.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sm2Mode {
    /// C1 ‖ C2 ‖ C3.
    C1C2C3,
    /// C1 ‖ C3 ‖ C2.
    C1C3C2,
}

/// SM2 public-key encryption, Bouncy Castle's `SM2Engine`. Encryption draws a random k,
/// sets C1 = kG, derives a key stream from the coordinates of kQ through the KDF and XORs it
/// into the message for C2, and sets C3 = H(x₂ ‖ M ‖ y₂); decryption computes dC1 = kQ with
/// d, runs the same steps backwards and checks C3. The hash defaults to SM3.
///
/// The ciphertext grows with the message rather than being a fixed block, so, as in Bouncy
/// Castle, the engine does not implement `AsymmetricBlockCipher`; it works through
/// [`output_size`](Self::output_size) and [`process_block`](Self::process_block), and is
/// initialized through `tc_asym_cipher`'s `AsymmetricBlockCipherInit`.
///
/// Encryption needs a random source; decryption takes one too but does not use it.
pub struct Sm2Engine<C: Sm2Curve, R, D = Sm3Digest> {
    digest: D,
    mode: Sm2Mode,
    rng: R,
    state: Option<State<C>>,
}

/// The state after `init`: the direction and its key.
enum State<C: Sm2Curve> {
    Encrypt(EcPublicKey<C>),
    Decrypt(EcPrivateKey<C>),
}

impl<C: Sm2Curve> State<C> {
    /// The generator G of the key. Constant time.
    fn g(&self) -> &C::Point {
        match self {
            Self::Encrypt(key) => key.g(),
            Self::Decrypt(key) => key.g(),
        }
    }
}

impl<C: Sm2Curve, R> Sm2Engine<C, R, Sm3Digest> {
    /// An engine hashing with SM3 and drawing k from `rng`, not yet initialized. Constant
    /// time.
    pub fn new(mode: Sm2Mode, rng: R) -> Self {
        Self::with_digest(Sm3Digest::new(), mode, rng)
    }
}

impl<C: Sm2Curve, R, D: Digest + Clone> Sm2Engine<C, R, D> {
    /// An engine hashing with `digest`, Bouncy Castle's `SM2Engine(IDigest, Mode)`. Constant
    /// time.
    pub fn with_digest(digest: D, mode: Sm2Mode, rng: R) -> Self {
        Self {
            digest,
            mode,
            rng,
            state: None,
        }
    }

    /// The byte length of one coordinate, Bouncy Castle's `FieldElementEncodingLength`.
    /// Constant time.
    fn field_length(state: &State<C>) -> usize {
        state.g().curve().one().encoded_length()
    }

    /// The output length for `input_len` bytes of input: the length of C1, C2 and C3 together
    /// when encrypting, and of C2 when decrypting, or 0 for a ciphertext too short; 0 before
    /// `init`. Bouncy Castle's `GetOutputSize` covers only encryption. Constant time.
    pub fn output_size(&self, input_len: usize) -> usize {
        let Some(state) = &self.state else {
            return 0;
        };
        let overhead = 1 + 2 * Self::field_length(state) + self.digest.digest_size();
        match state {
            State::Encrypt(_) => overhead + input_len,
            State::Decrypt(_) => input_len.saturating_sub(overhead),
        }
    }

    /// Encrypts or decrypts into the start of `output` and returns the number of bytes
    /// written. Encryption is constant time in k and the message; decryption is constant time
    /// in d and the message, and compares C3 in constant time. Only decoding the public C1
    /// branches on its value.
    pub fn process_block(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize, Sm2Error>
    where
        R: CryptoRng,
    {
        let state = self.state.as_ref().ok_or(Sm2Error::NotInitialized)?;
        if input.is_empty() {
            return Err(Sm2Error::EmptyInput);
        }
        let field_length = Self::field_length(state);
        let digest_size = self.digest.digest_size();
        match state {
            State::Encrypt(key) => {
                let length = 1 + 2 * field_length + input.len() + digest_size;
                if output.len() < length {
                    return Err(Sm2Error::OutputTooShort);
                }
                encrypt(
                    key,
                    &self.digest,
                    self.mode,
                    field_length,
                    input,
                    &mut self.rng,
                    &mut output[..length],
                )?;
                Ok(length)
            }
            State::Decrypt(key) => {
                let c1_length = 1 + 2 * field_length;
                if input.len() < c1_length + digest_size {
                    return Err(Sm2Error::CiphertextTooShort);
                }
                let c2_length = input.len() - c1_length - digest_size;
                if output.len() < c2_length {
                    return Err(Sm2Error::OutputTooShort);
                }
                decrypt(
                    key,
                    &self.digest,
                    self.mode,
                    field_length,
                    input,
                    &mut output[..c2_length],
                )?;
                Ok(c2_length)
            }
        }
    }
}

impl<C: Sm2Curve, R, D> AsymmetricBlockCipherInit<EcPublicKey<C>> for Sm2Engine<C, R, D> {
    type Error = Sm2Error;

    /// Prepares encryption under a public key: the direction must be encryption and hQ must
    /// not be the point at infinity, as in Bouncy Castle. Variable time: the key is public.
    fn init(&mut self, direction: CipherDirection, key: &EcPublicKey<C>) -> Result<(), Sm2Error> {
        self.state = None;
        if direction != CipherDirection::Encrypt {
            return Err(Sm2Error::WrongKeyForDirection);
        }
        let curve = key.g().curve();
        curve.order().ok_or(Sm2Error::MissingOrder)?;
        if let Some(h) = curve.cofactor() {
            if C::multiply(key.q(), h).is_infinity() {
                return Err(Sm2Error::InvalidKey);
            }
        }
        self.state = Some(State::Encrypt(key.clone()));
        Ok(())
    }
}

impl<C: Sm2Curve, R, D> AsymmetricBlockCipherInit<EcPrivateKey<C>> for Sm2Engine<C, R, D> {
    type Error = Sm2Error;

    /// Prepares decryption under a private key: the direction must be decryption. The range of
    /// the key was checked by `EcPrivateKey::new`. Constant time.
    fn init(&mut self, direction: CipherDirection, key: &EcPrivateKey<C>) -> Result<(), Sm2Error> {
        self.state = None;
        if direction != CipherDirection::Decrypt {
            return Err(Sm2Error::WrongKeyForDirection);
        }
        self.state = Some(State::Decrypt(key.clone()));
        Ok(())
    }
}

/// Bouncy Castle's `Encrypt`: draws k, computes kQ and encrypts the message into C2 through
/// the KDF, drawing again when the key stream is all zero (C2 equals the message), as
/// Bouncy Castle's `NotEncrypted` does but compared in constant time. Then writes the
/// uncompressed C1 = kG and C3 = H(x₂ ‖ M ‖ y₂). Constant time in k and the message: the
/// curve is constant time, and a redraw happens only for an all-zero key stream, with
/// negligible probability.
fn encrypt<C: Sm2Curve, D: Digest + Clone>(
    key: &EcPublicKey<C>,
    digest: &D,
    mode: Sm2Mode,
    field_length: usize,
    input: &[u8],
    rng: &mut dyn CryptoRng,
    output: &mut [u8],
) -> Result<(), Sm2Error> {
    let n = key
        .g()
        .curve()
        .order()
        .ok_or(Sm2Error::MissingOrder)?
        .clone();
    let c1_length = 1 + 2 * field_length;
    let digest_size = digest.digest_size();
    let (c1, rest) = output.split_at_mut(c1_length);
    let (c2, c3) = match mode {
        Sm2Mode::C1C2C3 => {
            let (c2, c3) = rest.split_at_mut(input.len());
            (c2, c3)
        }
        Sm2Mode::C1C3C2 => {
            let (c3, c2) = rest.split_at_mut(digest_size);
            (c2, c3)
        }
    };

    let (k, x2, y2) = loop {
        let k = next_k(&n, rng);
        let (x2, y2) = coordinates::<C>(&C::multiply(key.q(), &k), field_length);
        c2.copy_from_slice(input);
        kdf(digest, &x2, &y2, c2);
        let changed = c2
            .iter()
            .zip(input)
            .fold(0u8, |changed, (c, m)| changed | (c ^ m));
        if changed != 0 {
            break (k, x2, y2);
        }
    };

    encode_uncompressed::<C>(&C::multiply(key.g(), &k), field_length, c1);
    let mut hash = digest.clone();
    hash.reset();
    hash.update(&x2);
    hash.update(input);
    hash.update(&y2);
    let mut tag = Zeroizing::new(vec![0u8; digest_size]);
    hash.do_final(&mut tag);
    c3.copy_from_slice(&tag);
    Ok(())
}

/// Bouncy Castle's `Decrypt`: decodes C1 and checks that hC1 is not the point at infinity,
/// computes dC1, decrypts C2 through the KDF and checks C3 in constant time, wiping the
/// plaintext written on a mismatch. Decoding C1 branches on public values; dC1, the KDF and
/// the check are constant time in d and the message, and the error reveals whether C3
/// matched.
fn decrypt<C: Sm2Curve, D: Digest + Clone>(
    key: &EcPrivateKey<C>,
    digest: &D,
    mode: Sm2Mode,
    field_length: usize,
    input: &[u8],
    output: &mut [u8],
) -> Result<(), Sm2Error> {
    let c1_length = 1 + 2 * field_length;
    let digest_size = digest.digest_size();
    let curve = key.g().curve();
    let c1 = curve
        .decode_point(&input[..c1_length])
        .ok_or(Sm2Error::InvalidPoint)?;
    let h = curve
        .cofactor()
        .cloned()
        .unwrap_or(PaddedBigUint::from(1u8));
    if c1.is_infinity() || C::multiply(&c1, &h).is_infinity() {
        return Err(Sm2Error::InvalidPoint);
    }

    let (x2, y2) = coordinates::<C>(&C::multiply(&c1, key.d()), field_length);
    let (c2, c3) = match mode {
        Sm2Mode::C1C2C3 => {
            let rest = &input[c1_length..];
            rest.split_at(rest.len() - digest_size)
        }
        Sm2Mode::C1C3C2 => {
            let (c3, c2) = input[c1_length..].split_at(digest_size);
            (c2, c3)
        }
    };
    output.copy_from_slice(c2);
    kdf(digest, &x2, &y2, output);

    let mut hash = digest.clone();
    hash.reset();
    hash.update(&x2);
    hash.update(output);
    hash.update(&y2);
    let mut tag = Zeroizing::new(vec![0u8; digest_size]);
    hash.do_final(&mut tag);
    let difference = tag.iter().zip(c3).fold(0u8, |d, (a, b)| d | (a ^ b));
    if difference != 0 {
        output.zeroize();
        return Err(Sm2Error::InvalidCiphertext);
    }
    Ok(())
}

/// Bouncy Castle's `NextK`: a random value of the bit length of n, drawn again when it is 0
/// or not below n. Constant time in k: the comparisons do not branch on k, a discarded value
/// is wiped, and the number of redraws is independent of the k kept.
fn next_k(n: &PaddedBigUint, rng: &mut dyn CryptoRng) -> Zeroizing<PaddedBigUint> {
    let one = PaddedBigUint::from(1u8);
    loop {
        let mut k = PaddedBigUint::random_bits(rng, n.bits());
        if k >= one && k < *n {
            return Zeroizing::new(k);
        }
        k.zeroize();
    }
}

/// The affine coordinates of a finite point, each in `field_length` bytes and wiped after
/// use. Constant time in the coordinates.
fn coordinates<C: Sm2Curve>(
    point: &C::Point,
    field_length: usize,
) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
    let point = point.normalize();
    let mut x = Zeroizing::new(vec![0u8; field_length]);
    let mut y = Zeroizing::new(vec![0u8; field_length]);
    point.x().expect("kQ and dC1 are finite").encode_to(&mut x);
    point.y().expect("kQ and dC1 are finite").encode_to(&mut y);
    (x, y)
}

/// The uncompressed SEC 1 encoding 04 ‖ x ‖ y, Bouncy Castle's `GetEncoded(false)`.
/// Constant time in the coordinates.
fn encode_uncompressed<C: Sm2Curve>(point: &C::Point, field_length: usize, output: &mut [u8]) {
    let point = point.normalize();
    output[0] = 0x04;
    point
        .x()
        .expect("kG is finite")
        .encode_to(&mut output[1..1 + field_length]);
    point
        .y()
        .expect("kG is finite")
        .encode_to(&mut output[1 + field_length..]);
}

/// Bouncy Castle's `Kdf`: XORs into `data` the key stream of hashes of `x₂ ‖ y₂ ‖ ct`, where
/// ct is a big-endian 32-bit counter from 1. Absorbs x₂ ‖ y₂ once and copies the state, as
/// Bouncy Castle does with `IMemoable`. Constant time in the coordinates and the data.
fn kdf<D: Digest + Clone>(digest: &D, x2: &[u8], y2: &[u8], data: &mut [u8]) {
    let mut base = digest.clone();
    base.reset();
    base.update(x2);
    base.update(y2);
    let mut block = Zeroizing::new(vec![0u8; digest.digest_size()]);
    for (counter, chunk) in (1u32..).zip(data.chunks_mut(block.len())) {
        let mut round = base.clone();
        round.update(&counter.to_be_bytes());
        round.do_final(&mut block);
        for (byte, key) in chunk.iter_mut().zip(block.iter()) {
            *byte ^= key;
        }
    }
}
