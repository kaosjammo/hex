//! Integer convention: x0 and x1 hold operands, x2 the truncated result.
//! x3..x9 are scratch. No dependence on NZCV across guest instructions.
use crate::arm64::*;
use iced_x86::ConditionCode;
impl Asm {
    /// Merge the sign, zero and even parity of x2 into x9.
    pub fn szp(&mut self, w: u32) {
        self.bit(5, 2, w - 1);
        self.insert(9, 5, 7, 1);
        self.zero(2);
        self.set(5, EQ);
        self.insert(9, 5, 6, 1);
        self.parity();
    }
    /// Merge parity of x2 into x9 without disturbing NZCV.
    pub fn parity(&mut self) {
        self.shr(5, 2, 4);
        self.xor(5, 5, 2);
        for shift in [2, 1] {
            self.shr(6, 5, shift);
            self.xor(5, 5, 6)
        }
        self.not(5, 5);
        self.insert(9, 5, 2, 1);
    }
    pub fn arithmetic(&mut self, w: u32, subtract: bool, preserve_cf: bool) {
        if self.skip_flags {
            return;
        }
        self.read_flags(9);
        self.xor(3, 0, 1);
        self.xor(4, 3, 2);
        // a ^ b ^ result gives the carry (borrow for subtraction) INTO each bit,
        // even for ADC and SBB. OF is carry-in XOR carry-out at the sign bit.
        self.bit(5, 4, 4);
        self.insert(9, 5, 4, 1);
        if !subtract {
            self.not(3, 3)
        }
        self.xor(5, 0, 2);
        self.and(3, 3, 5);
        self.bit(5, 3, w - 1);
        self.insert(9, 5, 11, 1);
        if !preserve_cf {
            self.xor(4, 4, 3);
            self.bit(5, 4, w - 1);
            self.insert(9, 5, 0, 1)
        }
        self.szp(w);
        self.write_flags(9)
    }
    pub fn logical(&mut self, w: u32) {
        if self.skip_flags {
            return;
        }
        self.read_flags(9);
        for k in [0, 4, 11] {
            self.insert(9, ZR, k, 1)
        }
        self.szp(w);
        self.write_flags(9)
    }
    /// Return an A64 condition for the immediately following CSEL/CSET.
    pub fn condition(&mut self, c: ConditionCode) -> u32 {
        if let Some(cond) = self.native_condition.take() {
            return cond;
        }
        let cc = c as u32 - 1;
        self.read_flags(9);
        match cc / 2 {
            0 => self.bit(5, 9, 11),
            1 => self.bit(5, 9, 0),
            2 => self.bit(5, 9, 6),
            3 => {
                self.bit(5, 9, 0);
                self.bit(6, 9, 6);
                self.or(5, 5, 6)
            }
            4 => self.bit(5, 9, 7),
            5 => self.bit(5, 9, 2),
            _ => {
                self.bit(5, 9, 7);
                self.bit(6, 9, 11);
                self.xor(5, 5, 6);
                if cc >= 14 {
                    self.bit(6, 9, 6);
                    self.or(5, 5, 6)
                }
            }
        }
        self.zero(5);
        if cc & 1 == 0 { NE } else { EQ }
    }
}
