//! Binary80 arithmetic. An intermediate has its leading one at bit 126,
//! leaving a carry bit and 63 low bits for rounding. Bit zero includes
//! everything shifted out. Round only once, at the destination precision.
mod transcendental;
use core::cmp::Ordering;
pub const J: u64 = 1 << 63;
const Q: u64 = J >> 1;
pub const IE: u16 = 1;
pub const DE: u16 = 2;
pub const ZE: u16 = 4;
pub const OE: u16 = 8;
pub const UE: u16 = 16;
pub const PE: u16 = 32;
pub const C1: u16 = 512;
pub const INDEF: Ext = Ext(J | Q, 0xffff);
const BIAS: i32 = 16383;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ext(pub u64, pub u16);
#[derive(Clone, Copy)]
pub struct Mode {
    pub rc: u16,
    pub pc: u32,
    masks: u16,
    pub flags: u16,
}

fn jam(n: u128, s: u32) -> u128 {
    if s == 0 {
        n
    } else if s >= 128 {
        u128::from(n != 0)
    } else {
        (n >> s) | u128::from(n << (128 - s) != 0)
    }
}
impl Ext {
    pub fn sign(self) -> bool {
        self.1 >= 0x8000
    }
    fn exp(self) -> i32 {
        (self.1 & 0x7fff) as i32
    }
    pub fn tag(self) -> u16 {
        if self.exp() == 0 && self.0 == 0 {
            1
        } else if self.exp() == 0 || self.exp() == 32767 || self.0 < J {
            2
        } else {
            0
        }
    }
    pub fn neg(self) -> Self {
        Self(self.0, self.1 ^ 0x8000)
    }
    fn unsupported(self) -> bool {
        self.exp() != 0 && self.0 < J
    }
    pub(super) fn nan(self) -> bool {
        self.exp() == 32767 && self.0 > J
    }
    fn inf(self) -> bool {
        self.exp() == 32767 && self.0 == J
    }
    pub fn zero(sign: bool) -> Self {
        Self(0, (sign as u16) << 15)
    }
    fn infinity(sign: bool) -> Self {
        Self(J, 0x7fff | (sign as u16) << 15)
    }
    fn parts(self) -> (u64, i32) {
        let sh = self.0.leading_zeros().min(63);
        (self.0 << sh, self.exp().max(1) - BIAS - sh as i32)
    }
    pub fn int(n: i64) -> Self {
        if n == 0 {
            return Self::zero(false);
        }
        let v = n.unsigned_abs();
        let s = v.leading_zeros();
        Self(v << s, (16446 - s as u16) | (((n < 0) as u16) << 15))
    }
}
impl Mode {
    pub fn new(cw: u16) -> Self {
        Self {
            rc: (cw >> 10) & 3,
            masks: cw & 63,
            pc: match (cw >> 8) & 3 {
                0 => 24,
                2 => 53,
                _ => 64,
            },
            flags: 0,
        }
    }
    pub fn invalid(&mut self) -> Ext {
        self.flags |= IE;
        INDEF
    }
    fn round(&mut self, sign: bool, n: u128, shift: u32) -> u128 {
        let mut q = n >> shift;
        let tail = n - (q << shift);
        if tail != 0 {
            self.flags |= PE;
            let half = 1u128 << (shift - 1);
            if match self.rc {
                0 => tail > half || tail == half && q & 1 != 0,
                1 => sign,
                2 => !sign,
                _ => false,
            } {
                q += 1;
                self.flags |= C1;
            }
        }
        q
    }
    fn pack(&mut self, sign: bool, n: u128, mut e: i32, p: u32, bias: i32) -> Ext {
        let s = (sign as u16) << 15;
        if n == 0 {
            return Ext(0, s);
        }
        let shift = n.leading_zeros() as i32 - 1;
        let n = if shift < 0 { jam(n, 1) } else { n << shift };
        e -= shift;
        // An unmasked arithmetic range exception writes the significand
        // rounded at unbounded exponent and biases its exponent by 3*2^13.
        if bias == BIAS && self.masks & (OE | UE) != (OE | UE) && (e < 1 - bias || e >= bias) {
            let mut wide = *self;
            let mut q = wide.round(sign, n, 127 - p);
            let carry = q >> p != 0;
            if carry {
                q >>= 1;
            }
            let exponent = e + i32::from(carry);
            let (flag, adjust) = if exponent > bias {
                (OE, -24576)
            } else if exponent < 1 - bias {
                (UE, 24576)
            } else {
                (0, 0)
            };
            if flag & !self.masks != 0 {
                let wrapped = exponent + bias + adjust;
                // Only FSCALE can exceed the range after one adjustment.
                // With the range exception unmasked the reference Ryzen
                // returns infinity or zero independently of rounding mode.
                if wrapped >= 0x7fff {
                    self.flags |= OE | PE | C1;
                    return Ext::infinity(sign);
                }
                if wrapped <= 0 {
                    self.flags |= UE | PE;
                    return Ext::zero(sign);
                }
                self.flags = wide.flags | flag;
                return Ext((q as u64) << (64 - p), s | wrapped as u16);
            }
        }
        // Detect tininess after rounding to PC with an unbounded exponent.
        let tiny = e < 1 - bias;
        let underflows = tiny && (e < -bias || self.clone().round(sign, n, 127 - p) < (1u128 << p));
        let n = if tiny {
            let x = jam(n, (1 - bias - e) as u32);
            e = 1 - bias;
            x
        } else {
            n
        };
        let mut q = self.round(sign, n, 127 - p);
        if q >> p != 0 {
            q >>= 1;
            e += 1
        }
        if e > bias {
            self.flags |= OE | PE;
            if self.rc == 0 || self.rc == 1 && sign || self.rc == 2 && !sign {
                self.flags |= C1;
                return Ext::infinity(sign);
            }
            return Ext(u64::MAX << (64 - p), s | (BIAS + bias) as u16);
        }
        // Masked underflow requires precision loss. An unmasked store
        // also traps on an exact subnormal and must not write or pop.
        if underflows && (self.flags & PE != 0 || self.masks & UE == 0) {
            self.flags |= UE
        }
        let m = (q as u64) << (64 - p);
        if m < J {
            return Ext(m, s);
        }
        Ext(m, s | (e + BIAS) as u16)
    }
    fn finish(&mut self, sign: bool, n: u128, e: i32) -> Ext {
        self.pack(sign, n, e, self.pc, BIAS)
    }
    pub fn load(&mut self, v: u64, w: u32) -> Ext {
        let x = self.operand(v, w);
        if x.nan() && x.0 & Q == 0 {
            self.flags |= IE;
            return Ext(x.0 | Q, x.1);
        }
        x
    }
    // Unlike FLD, memory arithmetic selects a NaN from the original
    // payloads before quieting it. Preserve the signalling bit until then.
    pub fn operand(&mut self, v: u64, w: u32) -> Ext {
        let (f, b) = if w == 32 { (23, 127) } else { (52, 1023) };
        let sign = ((v >> (w - 1)) as u16) << 15;
        let e = ((v >> f) & (2 * b + 1) as u64) as i32;
        let m = v << (63 - f) & !J;
        if e == 2 * b + 1 {
            return Ext(J | m, sign | 32767);
        }
        if e == 0 {
            if m == 0 {
                return Ext(0, sign);
            }
            self.flags |= DE;
            let sh = m.leading_zeros();
            return Ext(m << sh, sign | (BIAS + 1 - b - sh as i32) as u16);
        }
        Ext(J | m, sign | (BIAS + e - b) as u16)
    }
    pub fn store(&mut self, x: Ext, w: u32) -> u64 {
        let (p, b) = if w == 32 { (24, 127) } else { (53, 1023) };
        let y = if let Some(y) = self.special(x, x) {
            y
        } else if x.inf() {
            x
        } else {
            let (m, e) = x.parts();
            self.pack(x.sign(), (m as u128) << 63, e, p, b)
        };
        // FST and FIST do not signal denormal operands.
        self.flags &= !DE;
        Self::encoded(y, w)
    }
    // A packed subnormal retains the destination's significand alignment.
    // Encode it directly, without interpreting it as an x87 subnormal.
    fn encoded(y: Ext, w: u32) -> u64 {
        let (p, b) = if w == 32 { (24, 127) } else { (53, 1023) };
        let e = if y.exp() == 32767 {
            2 * b + 1
        } else if y.0 < J {
            0
        } else {
            y.exp() - BIAS + b
        };
        ((y.sign() as u64) << (w - 1)) | ((e as u64) << (p - 1)) | ((y.0 & !J) >> (64 - p))
    }
    fn special(&mut self, a: Ext, b: Ext) -> Option<Ext> {
        // A memory operand may already have set DE during conversion.
        // NaN propagation and unsupported encodings take precedence.
        // Status from earlier instructions lives in the guest frame.
        if a.unsupported() || b.unsupported() {
            self.flags &= !DE;
            return Some(self.invalid());
        }
        if a.nan() || b.nan() {
            self.flags &= !DE;
            let signalling = |x: Ext| x.nan() && x.0 & Q == 0;
            if signalling(a) || signalling(b) {
                self.flags |= IE
            }
            let x = if !b.nan() || a.nan() && (a.0, !a.sign()) >= (b.0, !b.sign()) {
                a
            } else {
                b
            };
            return Some(Ext(x.0 | Q, x.1));
        }
        if a.exp() == 0 && a.0 != 0 || b.exp() == 0 && b.0 != 0 {
            self.flags |= DE
        }
        None
    }
    pub fn cmp(&mut self, a: Ext, b: Ext, quiet: bool) -> Option<Ordering> {
        if self.special(a, b).is_some() {
            if !quiet {
                self.flags |= IE
            }
            return None;
        }
        if a.0 == 0 && b.0 == 0 {
            return Some(Ordering::Equal);
        }
        if a.sign() != b.sign() {
            return Some(b.sign().cmp(&a.sign()));
        }
        let key = |x: Ext| (x.exp().max(1), x.0);
        let ord = key(a).cmp(&key(b));
        Some(if a.sign() { ord.reverse() } else { ord })
    }
    pub fn add(&mut self, a: Ext, b: Ext, sub: bool) -> Ext {
        if let Some(x) = self.special(a, b) {
            return x;
        }
        let b = if sub { b.neg() } else { b };
        if a.inf() && b.inf() && a.sign() != b.sign() {
            return self.invalid();
        }
        if a.inf() {
            return a;
        }
        if b.inf() {
            return b;
        }
        let (mut x, mut y) = (a, b);
        if (a.exp().max(1), a.0) < (b.exp().max(1), b.0) {
            core::mem::swap(&mut x, &mut y)
        }
        let (m, e) = x.parts();
        let (k, f) = y.parts();
        let u = (m as u128) << 63;
        let v = jam((k as u128) << 63, (e - f) as u32);
        if a.sign() == b.sign() {
            self.finish(x.sign(), u + v, e)
        } else if u == v {
            Ext::zero(self.rc == 1)
        } else {
            self.finish(x.sign(), u - v, e)
        }
    }
    // Round the full product directly to the SSE destination format.
    // Rounding to x87 precision first can double-round a tiny result.
    pub(super) fn scalar_product(&mut self, a: Ext, b: Ext, width: u32) -> u64 {
        let sign = a.sign() != b.sign();
        let result = if let Some(x) = self.special(a, b) {
            if a.nan() { Ext(a.0 | Q, a.1) } else { x }
        } else if a.inf() || b.inf() {
            if a.0 == 0 || b.0 == 0 {
                self.invalid()
            } else {
                Ext::infinity(sign)
            }
        } else {
            let (m, e) = a.parts();
            let (n, f) = b.parts();
            let (p, bias) = if width == 32 { (24, 127) } else { (53, 1023) };
            self.pack(sign, m as u128 * n as u128, e + f, p, bias)
        };
        Self::encoded(result, width)
    }
    pub fn mul(&mut self, a: Ext, b: Ext) -> Ext {
        if let Some(x) = self.special(a, b) {
            return x;
        }
        let sign = a.sign() != b.sign();
        if a.inf() || b.inf() {
            return if a.0 == 0 || b.0 == 0 {
                self.invalid()
            } else {
                Ext::infinity(sign)
            };
        }
        let (m, e) = a.parts();
        let (k, f) = b.parts();
        self.finish(sign, m as u128 * k as u128, e + f)
    }
    pub fn div(&mut self, a: Ext, b: Ext) -> Ext {
        if let Some(x) = self.special(a, b) {
            return x;
        }
        let sign = a.sign() != b.sign();
        if a.inf() && b.inf() || a.0 == 0 && b.0 == 0 {
            return self.invalid();
        }
        if a.inf() {
            return Ext::infinity(sign);
        }
        if b.inf() || a.0 == 0 {
            return Ext::zero(sign);
        }
        if b.0 == 0 {
            self.flags = ZE;
            return Ext::infinity(sign);
        }
        let (m, e) = a.parts();
        let (k, f) = b.parts();
        let adjust = (m < k) as u32;
        let n = (m as u128) << (63 + adjust);
        let d = k as u128;
        let q = n / d;
        let r = (n % d) * 2;
        let tail = ((r >= d) as u128) << 62 | u128::from(r != 0 && r != d);
        self.finish(sign, q << 63 | tail, e - f - adjust as i32)
    }
    pub fn sqrt(&mut self, a: Ext) -> Ext {
        if let Some(x) = self.special(a, a) {
            return x;
        }
        if a.0 == 0 {
            return a;
        }
        if a.sign() {
            // Invalid takes priority over the tentative denormal flag.
            // Earlier sticky flags live in the caller's status word.
            self.flags &= !DE;
            return self.invalid();
        }
        if a.inf() {
            return a;
        }
        let (m, e) = a.parts();
        let n = (m as u128) << (63 + (e & 1));
        let q = n.isqrt();
        let rem = n - q * q;
        // (q + 1/2)^2 = q^2 + q + 1/4. An integer radicand cannot tie.
        let tail = ((rem > q) as u128) << 62 | u128::from(rem != 0);
        self.finish(false, q << 63 | tail, e >> 1)
    }
    pub fn integral(&mut self, a: Ext) -> Ext {
        if let Some(x) = self.special(a, a) {
            return x;
        }
        let (m, e) = a.parts();
        if e >= 63 || m == 0 {
            return a;
        }
        let q = self.round(
            a.sign(),
            jam((m as u128) << 63, (1 - e).max(0) as u32),
            (126 - e).min(125) as u32,
        );
        self.pack(a.sign(), q, 126, 64, BIAS)
    }
    pub fn integer(&mut self, a: Ext, w: u32) -> u64 {
        let x = self.integral(a);
        self.flags &= !DE;
        let (m, e) = x.parts();
        if m == 0 {
            return 0;
        }
        if e < w as i32 - 1 || e == w as i32 - 1 && m == J && x.sign() {
            let n = m >> (63 - e);
            return if x.sign() { n.wrapping_neg() } else { n };
        }
        self.flags = (self.flags & 64) | IE;
        1 << (w - 1)
    }
}

impl Mode {
    // AMD64 APM volume 5. Partial reductions remove 32..63 quotient bits.
    // The integer remainder is exact, regardless of PC or RC.
    pub fn remainder(&mut self, a: Ext, b: Ext, nearest: bool) -> (Ext, u16) {
        if let Some(n) = self.special(a, b) {
            return (n, 0);
        }
        if a.inf() || b.0 == 0 {
            // Invalid remainder takes priority over denormal operands.
            // Older sticky flags live in the guest status word.
            self.flags &= !DE;
            return (self.invalid(), 0);
        }
        // Even a zero quotient returns a canonical finite result. A
        // pseudo-denormal represents the same value at exponent one.
        let a = if a.exp() == 0 && a.0 >= J {
            Ext(a.0, a.1 | 1)
        } else {
            a
        };
        if a.0 == 0 {
            return (a, 0);
        }
        let (x, e) = a.parts();
        let (y, f) = b.parts();
        let diff = e - f;
        if b.inf() || diff < -1 {
            // A zero quotient still produces a result. An exact subnormal
            // needs a wrapped exponent if underflow is unmasked.
            if a.exp() == 0 && self.masks & UE == 0 {
                return (self.pack(a.sign(), (x as u128) << 63, e, 64, BIAS), 0);
            }
            return (a, 0);
        }
        let partial = diff >= 64;
        let shift = if partial {
            32 + (diff & 31)
        } else {
            diff.max(0)
        };
        let num = (x as u128) << shift;
        let den = (y as u128) << u32::from(diff < 0);
        let mut q = num / den;
        let mut rem = num % den;
        let mut sign = a.sign();
        if nearest && !partial && (2 * rem > den || 2 * rem == den && q & 1 != 0) {
            q += 1;
            rem = den - rem;
            sign = !sign;
        }
        let bits = if partial {
            0x400
        } else {
            let q = q as u16;
            (q & 4) << 6 | (q & 2) << 13 | (q & 1) << 9
        };
        (self.pack(sign, rem << 63, e - shift, 64, BIAS), bits)
    }
    pub fn scale(&mut self, a: Ext, b: Ext) -> Ext {
        if let Some(n) = self.special(a, b) {
            return n;
        }
        if b.inf() {
            if (a.inf() && b.sign()) || (a.0 == 0 && !b.sign()) {
                return self.invalid();
            }
            return if b.sign() {
                Ext::zero(a.sign())
            } else {
                Ext::infinity(a.sign())
            };
        }
        if a.inf() || a.0 == 0 {
            return a;
        }
        let (m, e) = a.parts();
        let (k, f) = b.parts();
        let n = if f < 0 {
            0
        } else if f >= 16 {
            65536
        } else {
            (k >> (63 - f)) as i32
        };
        self.pack(
            a.sign(),
            (m as u128) << 63,
            if b.sign() { e - n } else { e + n },
            64,
            BIAS,
        )
    }
    pub fn extract(&mut self, a: Ext) -> (Ext, Ext) {
        if let Some(n) = self.special(a, a) {
            return (n, n);
        }
        if a.0 == 0 {
            self.flags |= ZE;
            return (Ext::infinity(true), a);
        }
        if a.inf() {
            return (Ext::infinity(false), a);
        }
        let (m, e) = a.parts();
        (Ext::int(e as i64), Ext(m, 16383 | (a.1 & 0x8000)))
    }
}
impl Ext {
    pub fn class(self) -> u16 {
        let c = if self.unsupported() {
            0
        } else if self.nan() {
            1
        } else if self.inf() {
            3
        } else if self.0 == 0 {
            4
        } else if self.exp() == 0 {
            6
        } else {
            2
        };
        (c & 1) << 8 | (c & 2) << 9 | (c & 4) << 12 | (self.sign() as u16) << 9
    }
}
