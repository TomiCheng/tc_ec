//! Arithmetic in the field `GF(2^448 - 2^224 - 1)` with 16 radix-2²⁸ limbs.
//!
//! The representation differs entirely from the radix-2²⁵·⁵ of X25519. Every secret path uses loops
//! of fixed count; multiplication is a schoolbook convolution, folded with `2^448 = 2^224 + 1`.
//!
//! X448 and Ed448 share this canonical field representation. Selection and square-root-of-ratio
//! support RFC 8032 point arithmetic and decoding. On x86, AVX2 accelerates the convolution while
//! reusing scalar reduction.
//!
//! The module is crate-private, shared by X448 and RFC 8032. Not every helper is constant time:
//! [`Fe448::sqrt_ratio_var`](crate::rfc7748::x448_field::Fe448::sqrt_ratio_var) is only for
//! decoding public points. Key agreement goes through [`crate::rfc7748::x448`], not the
//! representation.

use tc_constant_time::{Choice, ConditionallySelectable};

/// Number of radix-2^28 limbs in a field element.
pub const SIZE: usize = 16;

// The SIMD leaves are the only unsafe code of the crate.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[allow(unsafe_code)]
mod x86;

const M28: u32 = 0x0FFF_FFFF;
const RADIX_BITS: usize = 28;
const MODULUS: [u32; SIZE] = {
    let mut p = [M28; SIZE];
    p[8] = M28 - 1;
    p
};

/// An X448 field element. Every public operation returns to the canonical `[0, p)` form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fe448([u32; SIZE]);

#[allow(clippy::should_implement_trait)]
impl Fe448 {
    /// Selects `a` for zero and `b` for one, with a fixed limb scan.
    #[cfg(feature = "ed448")]
    pub fn cmov(choice: Choice, mut a: Self, b: Self) -> Self {
        a.0.conditional_assign(&b.0, choice);
        a
    }

    /// Returns a square root of `u/v`, if it exists. Public-input decoding only.
    #[cfg(feature = "ed448")]
    pub fn sqrt_ratio_var(u: Self, v: Self) -> Option<Self> {
        let ratio = u.mul(v.invert());
        let mut root = Self::one();
        // (p+1)/4 = 2^446 - 2^222.
        for bit in (0..446).rev() {
            root = root.sqr();
            if bit >= 222 {
                root = root.mul(ratio);
            }
        }
        (root.sqr().mul(v) == u).then_some(root)
    }
    /// The additive identity.
    pub const fn zero() -> Self {
        Self([0; SIZE])
    }

    /// The multiplicative identity.
    pub const fn one() -> Self {
        let mut limbs = [0; SIZE];
        limbs[0] = 1;
        Self(limbs)
    }

    /// Field addition.
    pub fn add(self, rhs: Self) -> Self {
        let coefficients = core::array::from_fn(|i| self.0[i] as u128 + rhs.0[i] as u128);
        Self::reduce_coefficients(coefficients)
    }

    /// Field subtraction.
    pub fn sub(self, rhs: Self) -> Self {
        let mut difference = [0_u32; SIZE];
        let mut borrow = 0_i64;
        for (i, output) in difference.iter_mut().enumerate() {
            let value = self.0[i] as i64 - rhs.0[i] as i64 - borrow;
            *output = value as u32 & M28;
            borrow = (value >> 63) & 1;
        }

        // On a borrow, add p; the carry out of the top limb takes away one 2^448 and is dropped.
        let mask = 0_u32.wrapping_sub(borrow as u32);
        let mut carry = 0_u64;
        for i in 0..SIZE {
            let value = difference[i] as u64 + (MODULUS[i] & mask) as u64 + carry;
            difference[i] = value as u32 & M28;
            carry = value >> RADIX_BITS;
        }
        Self(difference)
    }

    /// Field negation.
    #[cfg(feature = "ed448")]
    pub fn negate(self) -> Self {
        Self::zero().sub(self)
    }

    /// Both `(self + rhs, self - rhs)`.
    #[cfg(feature = "x448")]
    pub fn apm(self, rhs: Self) -> (Self, Self) {
        (self.add(rhs), self.sub(rhs))
    }

    /// Field multiplication.
    pub fn mul(self, rhs: Self) -> Self {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if let Some(proof) = tc_runtime::intrinsics::x86::Avx2::detect() {
            return x86::multiply(self, rhs, proof);
        }
        self.mul_scalar(rhs)
    }

    fn mul_scalar(self, rhs: Self) -> Self {
        let mut product = [0_u128; SIZE * 2];
        for i in 0..SIZE {
            for j in 0..SIZE {
                product[i + j] += self.0[i] as u128 * rhs.0[j] as u128;
            }
        }
        Self::reduce_wide(product)
    }

    /// Multiplication by a small integer.
    pub fn mul_u32(self, rhs: u32) -> Self {
        let coefficients = core::array::from_fn(|i| self.0[i] as u128 * rhs as u128);
        Self::reduce_coefficients(coefficients)
    }

    /// Field squaring.
    pub fn sqr(self) -> Self {
        let mut product = [0_u128; SIZE * 2];
        for i in 0..SIZE {
            let left = self.0[i] as u128;
            product[i * 2] += left * left;
            for j in i + 1..SIZE {
                product[i + j] += (left * self.0[j] as u128) << 1;
            }
        }
        Self::reduce_wide(product)
    }

    /// The inverse by the fixed exponent `p - 2`; `0` maps to `0`.
    pub fn invert(self) -> Self {
        let mut result = Self::one();
        for bit in (0..448).rev() {
            result = result.sqr();
            // p-2 = 2^448 - 2^224 - 3: every bit is one except bits 224 and 1.
            if bit != 224 && bit != 1 {
                result = result.mul(self);
            }
        }
        result
    }

    /// Swaps the values for a one choice and retains their order for zero.
    #[cfg(feature = "x448")]
    pub fn cswap(swap: Choice, mut a: Self, mut b: Self) -> (Self, Self) {
        <[u32; SIZE]>::conditional_swap(&mut a.0, &mut b.0, swap);
        (a, b)
    }

    /// Reduces a 56-byte little-endian encoding into the field.
    pub fn decode(bytes: &[u8; 56]) -> Self {
        let mut limbs = [0_u32; SIZE];
        for group in 0..8 {
            let mut packed = [0_u8; 8];
            packed[..7].copy_from_slice(&bytes[group * 7..group * 7 + 7]);
            let word = u64::from_le_bytes(packed);
            limbs[group * 2] = word as u32 & M28;
            limbs[group * 2 + 1] = (word >> RADIX_BITS) as u32;
        }
        Self(Self::subtract_modulus_once(limbs))
    }

    /// The canonical 56-byte little-endian encoding.
    pub fn encode(self) -> [u8; 56] {
        let limbs = Self::subtract_modulus_once(self.0);
        let mut output = [0_u8; 56];
        for group in 0..8 {
            let word = limbs[group * 2] as u64 | ((limbs[group * 2 + 1] as u64) << 28);
            let bytes = word.to_le_bytes();
            output[group * 7..group * 7 + 7].copy_from_slice(&bytes[..7]);
        }
        output
    }

    fn reduce_wide(mut product: [u128; SIZE * 2]) -> Self {
        // b^16 == b^8 + 1 (mod p) with b = 2^28. Going from high to low also handles the terms that
        // land in 16..23 again.
        for i in (SIZE..SIZE * 2).rev() {
            let value = product[i];
            product[i] = 0;
            product[i - 16] += value;
            product[i - 8] += value;
        }
        let mut coefficients = [0_u128; SIZE];
        coefficients.copy_from_slice(&product[..SIZE]);
        Self::reduce_coefficients(coefficients)
    }

    fn reduce_coefficients(mut coefficients: [u128; SIZE]) -> Self {
        // Carries of fixed count. The worst bound of multiplication settles after the second round;
        // six rounds let addition and the schoolbook path share one core that is easy to audit.
        for _ in 0..6 {
            for i in 0..SIZE - 1 {
                let carry = coefficients[i] >> RADIX_BITS;
                coefficients[i] &= M28 as u128;
                coefficients[i + 1] += carry;
            }
            let carry = coefficients[SIZE - 1] >> RADIX_BITS;
            coefficients[SIZE - 1] &= M28 as u128;
            coefficients[0] += carry;
            coefficients[8] += carry;
        }
        debug_assert!(coefficients.iter().all(|value| *value <= M28 as u128));
        let limbs = core::array::from_fn(|i| coefficients[i] as u32);
        Self(Self::subtract_modulus_once(limbs))
    }

    fn subtract_modulus_once(limbs: [u32; SIZE]) -> [u32; SIZE] {
        let mut difference = [0_u32; SIZE];
        let mut borrow = 0_i64;
        for i in 0..SIZE {
            let value = limbs[i] as i64 - MODULUS[i] as i64 - borrow;
            difference[i] = value as u32 & M28;
            borrow = (value >> 63) & 1;
        }
        let use_difference = (borrow as u32) ^ 1;
        let mask = 0_u32.wrapping_sub(use_difference);
        core::array::from_fn(|i| (difference[i] & mask) | (limbs[i] & !mask))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tc_bigint::{ArrayEncoding, BigUint};
    use tc_modular::{ModInverse, ModSub, NonZero};

    fn decode(bytes: &[u8]) -> BigUint {
        let Ok(value) = <BigUint as ArrayEncoding<u8>>::from_le(bytes);
        value
    }

    fn modulus() -> BigUint {
        &(&BigUint::from(1_u8) << 448) - &(&BigUint::from(1_u8) << 224) - BigUint::from(1_u8)
    }

    fn value(element: Fe448) -> BigUint {
        decode(&element.encode())
    }

    #[test]
    fn arithmetic_matches_biguint_mod_p() {
        let modulus = modulus();
        let m = NonZero::new(modulus.clone()).unwrap();
        let mut state = 0x9482_53A7_01D4_C6EB_u64;
        let mut random = || {
            let mut bytes = [0_u8; 56];
            for byte in &mut bytes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            bytes
        };

        for _ in 0..40 {
            let a = Fe448::decode(&random());
            let b = Fe448::decode(&random());
            let av = value(a);
            let bv = value(b);
            assert_eq!(value(a.add(b)), &(&av + &bv) % &modulus);
            assert_eq!(value(a.sub(b)), av.mod_sub(&bv, &m));
            assert_eq!(value(a.mul(b)), &(&av * &bv) % &modulus);
            assert_eq!(value(a.sqr()), &(&av * &av) % &modulus);
            if av != BigUint::from(0_u8) {
                assert_eq!(value(a.invert()), av.mod_inverse(&m).unwrap());
                assert_eq!(a.mul(a.invert()), Fe448::one());
            }
        }
    }

    #[test]
    fn noncanonical_modulus_decodes_as_zero() {
        let mut bytes = [0_u8; 56];
        bytes.copy_from_slice(&ArrayEncoding::<u8>::to_le(&modulus()));
        assert_eq!(Fe448::decode(&bytes), Fe448::zero());
    }
}
