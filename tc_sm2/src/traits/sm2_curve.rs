use tc_bigint::PaddedBigUint;
use tc_ec_core::Curve;
use tc_f2m_curve::F2mCtCurve;
use tc_fp_curve::FpCtCurve;
use tc_fp_custom::{SM2P256V1FieldElement, SecPCtCurve};

/// A curve SM2 runs over: a constant-time curve that decodes SEC 1 points, to read the C1
/// of a ciphertext.
///
/// Implemented only for constant-time curves, since SM2 multiplies points by the secret k
/// and d. Each curve's `decode_point` is an inherent method and `tc_ec_core` has no trait
/// for it, so this trait supplies one.
pub trait Sm2Curve: Curve<Scalar = PaddedBigUint> {
    /// Decodes a SEC 1 point and checks that it is on the curve, not that it is in the
    /// subgroup, as Bouncy Castle's `DecodePoint` does. Variable time: public encodings only.
    fn decode_point(&self, encoded: &[u8]) -> Option<Self::Point>;
}

impl<'a> Sm2Curve for &'a FpCtCurve<'a> {
    /// Defers to [`FpCtCurve::decode_point`]. Variable time: public encodings only.
    fn decode_point(&self, encoded: &[u8]) -> Option<Self::Point> {
        FpCtCurve::decode_point(self, encoded).ok()
    }
}

impl Sm2Curve for &SecPCtCurve<SM2P256V1FieldElement> {
    /// Defers to [`SecPCtCurve::decode_point`]. Variable time: public encodings only.
    fn decode_point(&self, encoded: &[u8]) -> Option<Self::Point> {
        SecPCtCurve::decode_point(self, encoded).ok()
    }
}

impl Sm2Curve for &F2mCtCurve {
    /// Defers to [`F2mCtCurve::decode_point`]. Variable time: public encodings only.
    fn decode_point(&self, encoded: &[u8]) -> Option<Self::Point> {
        F2mCtCurve::decode_point(self, encoded).ok()
    }
}
