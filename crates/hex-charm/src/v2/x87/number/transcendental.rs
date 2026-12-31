//! Integer transcendental functions for the x87 stack. The reduction constant comes
//! from the separate native period sweep. All series use fixed-point integer
//! arithmetic. Native low bits depend on the processor's internal rounding.
//! See docs/adaptive-x87.md for measurements and known differences.
use super::*;
use iced_x86::Mnemonic::{self, Fcos, Fptan, Fsin, Fsincos};

const HALF_PI: u128 = 0x3_243f_6a88_85a3_08d3; // units of 2^-65
const ONE: u128 = 1 << 126;

// Unsigned product scaled by 2^-126. Both factors are less than 2 * ONE.
fn product(a: u128, b: u128) -> u128 {
    let (ah, al) = (a >> 64, a as u64 as u128);
    let (bh, bl) = (b >> 64, b as u64 as u128);
    let mid = ah * bl + al * bh + ((al * bl) >> 64);
    (ah * bh << 2) + (mid >> 62)
}

// A positive normalised significand times a power of two. Bit 126 is
// explicit. No intermediate rounding to the guest control word.
#[derive(Clone, Copy)]
struct Magnitude(u128, i32);
impl Magnitude {
    fn normalise(n: u128, e: i32) -> Self {
        debug_assert!(n != 0);
        if n >= 2 * ONE {
            return Self(jam(n, 1), e + 1);
        }
        let shift = n.leading_zeros() - 1;
        Self(n << shift, e - shift as i32)
    }

    fn divide(self, other: Self, bits: u32) -> Self {
        // One integer bit, the requested fraction bits and a sticky bit.
        // Estimate a digit using the top 33 bits of the divisor. Truncating
        // the divisor can only raise the estimate. Since rem < d, the extra
        // fraction is below 2^take / high, so at most one correction is due.
        let d = other.0;
        let high = (d >> 94) as u64;
        let adjust = u32::from(self.0 < other.0);
        let mut rem = (self.0 << adjust) - d;
        let mut q = 1u128;
        let mut left = bits;
        while left != 0 {
            let take = left.min(31);
            let digit = u128::from(((rem >> (94 - take)) as u64) / high);
            // The true difference lies strictly between -d and d. Its low
            // 128 bits therefore retain both the sign and the magnitude.
            let diff = (rem << take).wrapping_sub(d.wrapping_mul(digit));
            let borrow = diff >> 127;
            rem = diff.wrapping_add(if borrow != 0 { d } else { 0 });
            q = (q << take) | (digit - borrow);
            left -= take;
        }
        Self(
            q << (126 - bits) | u128::from(rem != 0),
            self.1 - other.1 - adjust as i32,
        )
    }
}

// Return the quadrant, whether the residual is negative, and its magnitude.
// The largest in-range exponent is 62, so a 64-bit significand shifted by
// e+2 fits u128. HALF_PI is odd and wider than a significand. Thus no
// non-zero in-range input can reduce to zero or to an exact midpoint.
fn reduce(m: u64, e: i32) -> (u8, bool, Magnitude) {
    if e < -1 {
        return (0, false, Magnitude((m as u128) << 63, e));
    }
    let scaled = (m as u128) << (e + 2);
    let q = scaled / HALF_PI;
    let r = scaled % HALF_PI;
    let back = r > HALF_PI / 2;
    let r = if back { HALF_PI - r } else { r };
    (
        ((q as u8).wrapping_add(u8::from(back))) & 3,
        back,
        Magnitude::normalise(r, 61),
    )
}

// For very small arguments the observed tangent is consistent with
// round68(m*K)/K. We only need which side of m the quotient lies on.
// See the native multiplier sweep in hex-omen. The product can be 132
// bits wide, but only the low bits and a carry threshold are needed.
fn tiny_tangent(m: u64, e: i32) -> Magnitude {
    const K: u128 = TAN_P[0].0 >> 59;
    const CROSS: u64 = 0xb038_f8fd_92a8_b3fe; // ceil(2^131 / K)
    let shift = 63 + u32::from(m >= CROSS);
    let low = u128::from(m).wrapping_mul(K);
    let half = 1u128 << (shift - 1);
    let tail = low & (2 * half - 1);
    let exact = u128::from(m) << 63;
    let n = if tail == 0 {
        exact
    } else if tail > half || (tail == half && low & (2 * half) != 0) {
        exact + 1
    } else {
        exact - 1
    };
    Magnitude(n, e)
}

impl Mode {
    pub fn exp2m1(&mut self, x: Ext) -> Ext {
        if let Some(y) = self.special(x, x) {
            return y;
        }
        if x.inf() {
            return if x.sign() { Ext::int(-1) } else { x };
        }
        if x.0 == 0 {
            return x;
        }
        self.flags |= PE;
        let (m, e) = x.parts();
        // Outside [-1, 1] the finite result is architecturally undefined.
        // The reference processor retains the operand. At the endpoints
        // it returns -1/2 exactly or rounds from just below +1.
        if e >= 0 {
            if e != 0 || m != J {
                return x;
            }
            return if x.sign() {
                Ext(J, 0x8000 | (BIAS as u16 - 1))
            } else {
                self.pack(false, ONE - 1, 0, 64, BIAS)
            };
        }
        // A signed rational approximation. The odd term changes sign
        // in the denominator. Internal rounding is independent of the
        // guest PC and RC. Keep the outer exponent separate even for
        // the smallest subnormal. See docs/adaptive-x87.md for the fit.
        let arg = Magnitude(u128::from(m) << 63, e);
        let (p, q) = if e <= -34 {
            // Both polynomials still round to their constant terms.
            (EXP_P[0], EXP_Q[0])
        } else {
            let square = arg.mul68(arg);
            (
                polynomial(square, EXP_P, false),
                polynomial(square, EXP_Q, false),
            )
        };
        let n = arg.mul68(p);
        let part = jam(n.0, (2 - n.1) as u32);
        let den = if x.sign() { q.0 + part } else { q.0 - part };
        // For sufficiently large positive inputs the subtraction drops
        // the denominator below one. Normalise before rounding to 68 bits.
        let d = Magnitude::normalise(den, 0).nearest68();
        let ratio = n.divide(d, 64);
        self.pack(x.sign(), ratio.0, ratio.1 - 1, 64, BIAS)
    }

    // Return the replacement ST(0) and optional new top. A range rejection
    // sets C2 at the call site and leaves both TOP and the input unchanged.
    pub fn trig(&mut self, op: Mnemonic, x: Ext) -> Option<(Ext, Option<Ext>)> {
        let pair = matches!(op, Fsincos | Fptan);
        if let Some(y) = self.special(x, x) {
            return Some((y, pair.then_some(y)));
        }
        if x.inf() {
            return Some((self.invalid(), pair.then_some(INDEF)));
        }
        let one = Ext(J, BIAS as u16);
        if x.0 == 0 {
            return Some((if op == Fcos { one } else { x }, pair.then_some(one)));
        }
        let (m, e) = x.parts();
        if e >= 63 {
            return None;
        }
        // Even when the rounded internal correction subtracts exactly,
        // the measured non-zero, in-range operations signal precision.
        self.flags |= PE;
        if op == Fptan && e < -34 {
            let t = tiny_tangent(m, e);
            return Some((self.pack(x.sign(), t.0, t.1, 64, BIAS), Some(one)));
        }
        let (q, back, r) = reduce(m, e);
        let swapped = q & 1 != 0;
        let sin_sign = x.sign() ^ (q >= 2) ^ (!swapped && back);
        let cos_sign = ((q == 1) || (q == 2)) ^ (swapped && back);
        if op == Fptan {
            let (p, d) = if r.1 < -34 {
                (TAN_P[0], TAN_Q[0])
            } else {
                let z = r.mul68(r);
                (polynomial(z, TAN_P, true), polynomial(z, TAN_Q, true))
            };
            // Odd quadrants use the reciprocal before guest rounding.
            let n = r.mul68(p);
            let t = if swapped {
                d.divide(n, 64)
            } else {
                n.divide(d, 64)
            };
            let value = self.pack(sin_sign ^ cos_sign, t.0, t.1, 64, BIAS);
            return Some((value, Some(one)));
        }
        let (small, large) = if r.1 < -33 {
            // Both corrections are below half an ulp. Retain the direction
            // of the lost tail for C1, directed rounding and underflow.
            (
                Magnitude::normalise(r.0 - 1, r.1),
                Magnitude::normalise(ONE - 1, 0),
            )
        } else {
            // Compute the correction, then subtract it at full precision.
            // Rounding the subtraction here would lose the direction at
            // guest rounding boundaries, including exact powers of two.
            let z = r.mul68(r);
            let small = if (!swapped && op == Fcos) || (swapped && op == Fsin) {
                r
            } else {
                let cube = r.mul68(z);
                r.subtract(cube.mul68(polynomial(z, SIN, true)))
            };
            let large = if (!swapped && op == Fsin) || (swapped && op == Fcos) {
                Magnitude(ONE, 0)
            } else {
                Magnitude(ONE, 0).subtract(z.mul68(polynomial(z, COS, true)))
            };
            (small, large)
        };
        let (sin, cos) = if swapped {
            (large, small)
        } else {
            (small, large)
        };
        let finish = |f: &mut Mode, v: Magnitude, sign| f.pack(sign, v.0, v.1, 64, BIAS);
        Some(match op {
            Fsin => (finish(self, sin, sin_sign), None),
            Fcos => (finish(self, cos, cos_sign), None),
            Fsincos => {
                let c = finish(self, cos, cos_sign);
                self.flags &= !C1;
                (finish(self, sin, sin_sign), Some(c))
            }
            _ => unreachable!(),
        })
    }
}

impl Magnitude {
    fn from_ext(x: Ext) -> Self {
        let (m, e) = x.parts();
        Self(u128::from(m) << 63, e)
    }

    fn fraction(self) -> u128 {
        debug_assert!(self.1 <= 0);
        self.0.checked_shr((-self.1) as u32).unwrap_or(0)
    }
}

const QUARTER_PI: u128 = 0x3243_f6a8_885a_308d_3131_98a2_e037_0734;
const INV_LN2: u128 = 0x5c55_1d94_ae0b_f85d_df43_ff68_348e_9f44;

// The polynomials use ascending powers of the squared ratio.
// P(z) / Q(z) models (r - atan(r)) / r³ with z = r². All terms are
// positive. The native FPATAN sweeps constrain each fitted coefficient
// individually. See docs/adaptive-x87.md for limits of the experiment.
const ATAN_P: [Magnitude; 8] = [
    Magnitude(0xf_b869_24c0_75d9_1ff3 << 59, 8),
    Magnitude(0xb_64fb_eb43_caec_8d47 << 59, 10),
    Magnitude(0xc_99c3_7596_f7bf_0482 << 59, 10),
    Magnitude(0xd_4b6a_e36d_5b8e_3600 << 59, 9),
    Magnitude(0xd_a6e5_6e03_810d_b7bc << 59, 7),
    Magnitude(0xc_4d3a_f2f7_fa83_cdcf << 59, 4),
    Magnitude(0xe_0afb_de8c_5ae3_f30d << 59, -1),
    Magnitude(0xa_2c53_dd69_db54_520a << 59, -11),
];
const ATAN_Q: [Magnitude; 8] = [
    Magnitude(0xb_ca4e_db90_5862_d89d << 59, 10),
    Magnitude(0xa_507b_f7c8_7f0c_f2c9 << 59, 12),
    Magnitude(0xe_6039_18fe_a128_e022 << 59, 12),
    Magnitude(0xa_2c4e_11df_337a_7260 << 59, 12),
    Magnitude(0xf_6d6f_58f5_d554_d666 << 59, 10),
    Magnitude(0xc_1ee8_31d4_e1ef_4356 << 59, 8),
    Magnitude(0x8_ad3b_33eb_2b2e_3522 << 59, 5),
    Magnitude(0x8_0000_0000_0000_0000 << 59, 0),
];

// Unlike the alternating series, the product can exceed the next
// coefficient. Align to the larger exponent and retain any carry.
#[inline(always)]
fn angle_step(square: Magnitude, acc: Magnitude, base: Magnitude) -> Magnitude {
    let product = square.mul68(acc);
    let (hi, lo) = if product.1 > base.1 {
        (product, base)
    } else {
        (base, product)
    };
    // Both terms lie on the 68-bit grid. The 59 unused low
    // bits absorb small exponent differences without loss. Since
    // the sum is positive it can only normalise by carrying once.
    let gap = (hi.1 - lo.1) as u32;
    let aligned = if gap <= 59 {
        lo.0 >> gap
    } else {
        jam(lo.0, gap)
    };
    let sum = hi.0 + aligned;
    let carry = (sum >> 127) as u32;
    Magnitude((sum >> carry) | (sum & 1), hi.1 + carry as i32).nearest68()
}

// Keep both independent Horner chains in flight together.
fn angle_polynomials(square: Magnitude) -> (Magnitude, Magnitude) {
    let (mut p, mut q) = (ATAN_P[7], ATAN_Q[7]);
    for i in (0..7).rev() {
        p = angle_step(square, p, ATAN_P[i]);
        q = angle_step(square, q, ATAN_Q[i]);
    }
    (p, q)
}

fn atan_unit(r: Magnitude) -> Magnitude {
    // Below this threshold the cubic term cannot reach the next
    // half step even at 68 bits. Retain its direction for guest RC.
    if r.1 < -35 {
        return Magnitude::normalise(r.0 - 1, r.1);
    }
    let square = r.mul68(r);
    let cube = square.mul68(r);
    let (p, q) = angle_polynomials(square);
    // Round the numerator before dividing. Keep the subtraction at
    // full precision until the caller has chosen the quadrant.
    r.subtract(cube.mul68(p).divide(q, 68).nearest68())
}

// A 68-bit internal value times a guest significand may need 132 bits.
// A discarded tail matters on a tie or in a directed rounding mode.
fn sticky_product(a: u128, b: u128) -> u128 {
    product(a, b) | u128::from(a.trailing_zeros() + b.trailing_zeros() < 126)
}

impl Magnitude {
    fn subtract(self, smaller: Self) -> Self {
        debug_assert!(self.1 >= smaller.1);
        let aligned = jam(smaller.0, (self.1 - smaller.1) as u32);
        Self::normalise(self.0 - aligned, self.1)
    }

    fn mul68(self, other: Self) -> Self {
        // Inputs carry at most 68 bits. Keep the high 72 product bits
        // explicitly and use the low limb only to distinguish ties.
        debug_assert_eq!((self.0 | other.0) << 69, 0);
        let a = self.0 >> 59;
        let b = other.0 >> 59;
        let al = a as u64 as u128;
        let bl = b as u64 as u128;
        let low = al * bl;
        let high = (a >> 64) * b + al * (b >> 64) + (low >> 64);
        let carry = (high >> 71) as u32;
        let guard = high >> (2 + carry);
        let sticky = low as u64 | (high as u64 & ((4 << carry) - 1));
        let q = guard >> 1;
        let up = guard & (q | u128::from(sticky != 0)) & 1;
        Self::finish68(q + up, self.1 + other.1 + carry as i32)
    }

    fn finish68(q: u128, e: i32) -> Self {
        if q == 1 << 68 {
            Self(ONE, e + 1)
        } else {
            Self(q << 59, e)
        }
    }

    // Empirical working precision from native logarithm and exponential sweeps.
    // Internal rounding does not update guest flags or depend on RC.
    fn nearest68(self) -> Self {
        debug_assert!((ONE..2 * ONE).contains(&self.0));
        let half = 1u128 << 58;
        let q = self.0 >> 59;
        let tail = self.0 & (2 * half - 1);
        let up = tail > half || tail == half && q & 1 != 0;
        Self::finish68(q + u128::from(up), self.1)
    }
}

// Normalised 68-bit significands inferred from native F2XM1 rounding
// intervals. These are coefficients in ascending powers of x squared.
const EXP_P: [Magnitude; 4] = [
    Magnitude(0xe_bed9_07fc_bb85_b9d8 << 59, 0),
    Magnitude(0xe_87d6_bda4_37af_e244 << 59, -6),
    Magnitude(0x9_be60_d47a_553a_74bd << 59, -14),
    Magnitude(0xc_a971_a0ec_1c94_1403 << 59, -26),
];
const EXP_Q: [Magnitude; 4] = [
    Magnitude(0xa_a2fa_223a_d82d_2d2d << 59, 0),
    Magnitude(0x9_6f2c_97dd_df79_01af << 59, -4),
    Magnitude(0xe_a5c0_005e_3c9b_59aa << 59, -12),
    Magnitude(ONE, -21),
];

// Magnitudes of alternating coefficients for (r - sin r)/r³ and
// (1 - cos r)/r², fitted to independent native rounding intervals.
// The last terms are estimates. See docs/adaptive-x87.md.
const SIN: [Magnitude; 7] = [
    Magnitude(0xa_aaaa_aaaa_aaaa_a973 << 59, -3),
    Magnitude(0x8_8888_8888_8885_699c << 59, -7),
    Magnitude(0xd_00d0_0d00_c536_5144 << 59, -13),
    Magnitude(0xb_8ef1_d299_845c_8fa1 << 59, -19),
    Magnitude(0xd_7322_946b_f340_4206 << 59, -26),
    Magnitude(0xb_0904_623e_7069_a224 << 59, -33),
    Magnitude(0xd_5512_389e_1395_8c8d << 59, -41),
];
const COS: [Magnitude; 8] = [
    Magnitude(0x8_0000_0000_0000_0000 << 59, -1),
    Magnitude(0xa_aaaa_aaaa_aaaa_aa48 << 59, -5),
    Magnitude(0xb_60b6_0b60_b609_bca3 << 59, -10),
    Magnitude(0xd_00d0_0d00_cabf_c911 << 59, -16),
    Magnitude(0x9_3f27_dbb3_e4b5_bdbc << 59, -22),
    Magnitude(0x8_f76c_6975_f77e_9283 << 59, -29),
    Magnitude(0xc_9c9e_8ad0_739b_b100 << 59, -37),
    Magnitude(0xd_5845_178e_56b8_4cd7 << 59, -45),
];

// FPTAN uses alternating powers of the squared residual. Both leading
// terms are the multiplier observed independently in the tiny input sweep.
const TAN_P: [Magnitude; 5] = [
    Magnitude(0xb_9f25_a5ee_f7c7_9a2c << 59, 0),
    Magnitude(0xc_c3a3_70aa_4a78_9270 << 59, -3),
    Magnitude(0xb_ae23_c0c0_df90_b4e9 << 59, -8),
    Magnitude(0xa_fa1f_16e6_fb50_0d11 << 59, -15),
    Magnitude(0xb_6a50_3b05_6eb1_3db4 << 59, -25),
];
const TAN_Q: [Magnitude; 5] = [
    TAN_P[0],
    Magnitude(0xa_f057_4ac9_e278_8b64 << 59, -1),
    Magnitude(0xa_36f5_651e_07ee_2670 << 59, -5),
    Magnitude(0x9_978e_ffe4_8a95_ac2f << 59, -11),
    Magnitude(ONE, -19),
];

fn polynomial<const N: usize>(
    square: Magnitude,
    coefficients: [Magnitude; N],
    subtract: bool,
) -> Magnitude {
    let mut acc = coefficients[N - 1];
    for base in coefficients[..N - 1].iter().rev() {
        let term = acc.mul68(square);
        let aligned = jam(term.0, (base.1 - term.1) as u32);
        let sum = if subtract {
            base.0 - aligned
        } else {
            base.0 + aligned
        };
        // For these coefficient sets the leading bit moves by at most
        // one place to the left. Cosine and the log numerator can need it.
        debug_assert!((ONE / 2..2 * ONE).contains(&sum));
        let shift = u32::from(sum < ONE);
        acc = Magnitude(sum << shift, base.1 - shift as i32).nearest68();
    }
    acc
}

// Native logarithm intervals resolve a ratio of a cubic and a monic
// quartic in z = t². The signs alternate from the constant term.
// See docs/adaptive-x87.md for the independent Ryzen measurements.
const LOG_P: [Magnitude; 4] = [
    Magnitude(0xc_26e8_16f1_ba91_69fc << 59, 3),
    Magnitude(0x9_54e2_07fd_49a5_0ec0 << 59, 4),
    Magnitude(0x8_01d4_f197_e473_78a3 << 59, 3),
    Magnitude(0xd_515d_5cad_d2be_6851 << 59, -1),
];
const LOG_Q: [Magnitude; 5] = [
    Magnitude(0x9_1d2e_1135_4bed_126e << 59, 5),
    Magnitude(0x9_bb9d_be5a_c139_0104 << 59, 6),
    Magnitude(0xd_c761_0746_2b92_f7d5 << 59, 5),
    Magnitude(0xe_5930_2478_22cd_feb4 << 59, 3),
    Magnitude(ONE, 0),
];

fn log_tail(t: Magnitude, linear: Magnitude) -> Magnitude {
    let square = t.mul68(t);
    let p = polynomial(square, LOG_P, true);
    let q = polynomial(square, LOG_Q, true);
    // Multiplying by the rounded linear term before dividing is
    // observable even when the final guest precision is only 64 bits.
    linear.mul68(square).mul68(p).divide(q, 68).nearest68()
}

// log2(x) = e + 2*(t + t^3/3 + ...)/ln(2). The Ryzen measurements
// distinguish adding e to the linear term first from rounding the
// combined series just once. Keep the exponent unbounded until ST(1)
// has been multiplied in, even for the smallest subnormal arguments.
fn log_fraction(t: Magnitude, e: i32, negative: bool) -> Magnitude {
    let t = t.nearest68();
    let linear = t.mul68(Magnitude(INV_LN2, 1).nearest68());
    let subtract = e != 0 && (e < 0) != negative;
    let combine = |a: Magnitude, b: Magnitude| {
        let aligned = jam(b.0, (a.1 - b.1) as u32);
        let sum = if subtract {
            a.0 - aligned
        } else {
            a.0 + aligned
        };
        Magnitude::normalise(sum, a.1).nearest68()
    };
    let base = if e == 0 {
        linear
    } else {
        combine(
            Magnitude::normalise(u128::from(e.unsigned_abs()), 126),
            linear,
        )
    };
    if t.1 < -34 {
        return base;
    }
    combine(base, log_tail(t, linear))
}

fn logarithm(x: Ext, plus: bool) -> Magnitude {
    let Magnitude(mut m, mut e) = Magnitude::from_ext(x);
    if plus {
        // The reference CPU uses the direct reduction while
        // |x/(2+x)| <= 1/4. Compare against -2/5 and 2/3 before
        // rounding the quotient. This also covers some inputs outside
        // the architecturally defined interval for FYL2XP1.
        let direct = if x.sign() {
            e < -2 || e == -2 && x.0 <= 0xcccc_cccc_cccc_cccc
        } else {
            e < -1 || e == -1 && x.0 <= 0xaaaa_aaaa_aaaa_aaaa
        };
        if direct {
            // log(1+x) = 2 atanh(x/(2+x)), with no subtraction of 1.
            let half = Magnitude(m, e - 1).fraction();
            let den = if x.sign() { ONE - half } else { ONE + half };
            let den = Magnitude::normalise(den, 0).nearest68();
            let numerator = Magnitude(m, e - 1);
            let t = if den.0 == ONE && den.1 == 0 {
                numerator
            } else {
                numerator.divide(den, 68)
            };
            return log_fraction(t, 0, x.sign());
        }
        if x.sign() {
            let u = Magnitude::normalise(ONE - (m >> -e), 0);
            (m, e) = (u.0, u.1);
        } else {
            if e == -1 {
                m = (m >> 1) + ONE;
                e = 0;
            } else {
                m += ONE.checked_shr(e as u32).unwrap_or(0);
            }
            if m >= 2 * ONE {
                m = jam(m, 1);
                e += 1;
            }
        }
    }
    // Choose a mantissa near one so values immediately below 1
    // retain their full relative precision.
    if m >= 0x5a82_7999_fcef_3242_2cbf_83fa_ce69_d008 {
        // sqrt(2)
        m >>= 1;
        e += 1;
    }
    if m == ONE {
        return Magnitude::normalise(u128::from(e.unsigned_abs()), 126);
    }
    let t = Magnitude::normalise(m.abs_diff(ONE), 0).divide(Magnitude::normalise(m + ONE, 0), 68);
    log_fraction(t, e, m < ONE)
}

impl Mode {
    pub fn atan2(&mut self, x: Ext, y: Ext) -> Ext {
        if let Some(z) = self.special(x, y) {
            return z;
        }
        let angle = if y.0 == 0 || x.inf() && !y.inf() {
            if !x.sign() {
                return Ext::zero(y.sign());
            }
            4 * QUARTER_PI
        } else if x.0 == 0 || y.inf() && !x.inf() {
            2 * QUARTER_PI
        } else if x.inf() {
            if x.sign() { 3 * QUARTER_PI } else { QUARTER_PI }
        } else {
            let (a, b) = (Magnitude::from_ext(x), Magnitude::from_ext(y));
            let swap = (a.1, a.0) < (b.1, b.0);
            let ratio = if swap {
                a.divide(b, 68)
            } else {
                b.divide(a, 68)
            };
            // The native ratio rounds before evaluating the angle, even
            // for operands separated by many thousands of binary places.
            let small = atan_unit(ratio.nearest68());
            self.flags |= PE;
            if !swap && !x.sign() {
                return self.pack(y.sign(), small.0, small.1, 64, BIAS);
            }
            // An additional rounding is observable before adding or
            // subtracting the reduced angle in the other quadrants.
            let angle = small.nearest68().fraction();
            let pi = Magnitude::normalise(QUARTER_PI, 0).nearest68().fraction() * 4;
            if swap {
                if x.sign() {
                    pi / 2 + angle
                } else {
                    pi / 2 - angle
                }
            } else {
                pi - angle
            }
        };
        self.pack(y.sign(), angle, 0, 64, BIAS)
    }

    pub fn ylog(&mut self, x: Ext, y: Ext, plus: bool) -> Ext {
        if let Some(z) = self.special(x, y) {
            return z;
        }
        if x.sign() && x.0 != 0 && (!plus || x.inf()) {
            self.flags &= !DE;
            return self.invalid();
        }
        if !plus && x.0 == 0 {
            if y.0 == 0 {
                return self.invalid();
            }
            if !y.inf() {
                self.flags = ZE;
            }
            return Ext::infinity(!y.sign());
        }
        let negative = if plus { x.sign() } else { x.exp() < BIAS };
        let sign = negative ^ y.sign();
        let zero = if plus { x.0 == 0 } else { x == Ext::int(1) };
        if (zero && y.inf()) || (x.inf() && y.0 == 0) {
            return self.invalid();
        }
        if zero || y.0 == 0 {
            return Ext::zero(sign);
        }
        if x.inf() || y.inf() {
            return Ext::infinity(sign);
        }
        self.flags |= PE;
        if plus && x.sign() && x.exp() >= BIAS {
            return x;
        }
        let a = logarithm(x, plus);
        let b = Magnitude::from_ext(y);
        self.pack(sign, sticky_product(a.0, b.0), a.1 + b.1, 64, BIAS)
    }
}

#[test]
fn quotient_digits_match_bitwise_division() {
    let check = |a: u128, d: u128| {
        let adjust = u32::from(a < d);
        let mut r = (a << adjust) - d;
        let mut q = 1u128;
        for bits in 1..=126 {
            r <<= 1;
            q <<= 1;
            if r >= d {
                r -= d;
                q |= 1;
            }
            if matches!(bits, 31 | 32 | 64 | 68 | 126) {
                let v = Magnitude(a, -2).divide(Magnitude(d, 3), bits);
                assert_eq!(v.0, q << (126 - bits) | u128::from(r != 0));
                assert_eq!(v.1, -5 - adjust as i32);
            }
        }
    };
    for d in [ONE, ONE + 1, ONE + (1 << 94) - 1, 2 * ONE - 1] {
        for a in [ONE, d.max(ONE + 1) - 1, d, 2 * ONE - 1] {
            check(a, d);
        }
    }
    let mut seed = 0x2967c97853237aefu64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        u128::from(seed)
    };
    let mut operand = || ONE | (((next() << 64) | next()) & (ONE - 1));
    for _ in 0..65536 {
        check(operand(), operand());
    }
}

#[test]
fn multiply_matches_full_product() {
    let mut seed = 0x73894fa2c38f0421u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        u128::from(seed)
    };
    let check = |a, b| {
        let x = Magnitude(a, -15);
        let y = Magnitude(b, 3);
        let z = x.mul68(y);
        let full = Magnitude::normalise(sticky_product(a, b), -12);
        let q = full.0 >> 59;
        let tail = full.0 & ((1 << 59) - 1);
        let up = tail > 1 << 58 || tail == 1 << 58 && q & 1 != 0;
        let expected = Magnitude::normalise((q + u128::from(up)) << 59, full.1);
        assert_eq!((z.0, z.1), (expected.0, expected.1));
    };
    // Include unit products, a carry into the next exponent and ties
    // on both sides of an even significand.
    let last = 2 * ONE - (1 << 59);
    for a in [ONE, ONE + (1 << 59), ONE + ONE / 2, last] {
        for b in [ONE, ONE + (1 << 59), ONE + ONE / 2, last] {
            check(a, b);
        }
    }
    for shift in 0..=66 {
        for i in [1, 3, 5, 7] {
            let a = ONE | ((i << (59 + shift)) & (ONE - 1));
            let b = ONE | (1 << (125 - shift));
            check(a, b);
            check(b, a);
        }
    }
    for _ in 0..1_000_000 {
        let a = ONE | ((next() & 7) << 123) | (next() << 59);
        let b = ONE | ((next() & 7) << 123) | (next() << 59);
        check(a, b);
    }
}
