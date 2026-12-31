use crate::{arm64::*, lift::Supported};
use hex_state::{ExitKind, RAX, RDX, offsets as off};
use iced_x86::{Instruction as I, Mnemonic::*, OpKind};
impl Asm {
    pub fn alu(&mut self, i: &I, w: u32) -> Supported {
        let m = i.mnemonic();
        let atomic = i.has_lock_prefix() || (m == Xchg && i.op0_kind() == OpKind::Memory);
        if !matches!(w, 8 | 16 | 32 | 64) {
            return Err(());
        }
        match m {
            Inc | Dec => self.imm(1, 1),
            Not | Neg => {}
            _ => self.read(i, 1, 1, w)?,
        }
        if matches!(m, Adc | Sbb) {
            self.read_flags(7);
            self.bit(7, 7, 0)
        }
        if m == Cmpxchg {
            self.load(8, STATE, off::gpr(RAX), w)
        }
        // Keep the exclusive window free of other loads/stores. Compute flags and
        // publish guest registers only after the successful STLXR.
        let unaligned = if atomic && w > 8 {
            self.bits(4, EA, 0, (w / 8).trailing_zeros());
            self.zero(4);
            Some(self.branch(NE))
        } else {
            None
        };
        let start = self.pos();
        if atomic {
            self.emit(Self::size(w) | 0x085ffc00 | EA << 5)
        } else {
            self.read(i, 0, 0, w)?
        }
        self.alu_result(m, w)?;
        if atomic {
            self.emit(Self::size(w) | 0x0800fc00 | 3 << 16 | EA << 5 | 2);
            self.zero(3);
            self.back(NE, start);
            if let Some(unaligned) = unaligned {
                let done = self.branch(14);
                self.patch(unaligned);
                self.unaligned_atomic(i, w)?;
                self.patch(done);
            }
            self.emit(DMB)
        }
        // XADD to readable but write-protected memory may still fault.
        // Commit the source register only after the guest store succeeds.
        let late_source =
            self.virtual_exits && m == Xadd && !atomic && i.op0_kind() == OpKind::Memory;
        if matches!(m, Xadd | Xchg) && !late_source {
            self.write(i, 1, 0, w)?
        }
        if !atomic && !matches!(m, Cmp | Test) {
            // Failed register CMPXCHG leaves the entire destination intact.
            // Rewriting an unchanged low dword would discard the high half.
            if m == Cmpxchg && i.op0_kind() == OpKind::Register {
                self.cmp(8, 0);
                let failed = self.branch(NE);
                self.write(i, 0, 2, w)?;
                self.patch(failed);
            } else {
                self.write(i, 0, 2, w)?
            }
        }
        if late_source {
            self.write(i, 1, 0, w)?
        }
        match m {
            Xchg | Not => (),
            And | Or | Xor | Test => self.logical(w),
            Cmpxchg => {
                self.cmp(8, 0);
                let equal = self.branch(EQ);
                self.write_reg(0, off::gpr(RAX), w);
                self.patch(equal);
                self.mov(1, 0);
                self.mov(0, 8);
                self.sub(2, 0, 1);
                self.bits(2, 2, 0, w);
                self.arithmetic(w, true, false)
            }
            _ => self.arithmetic(
                w,
                matches!(m, Sub | Sbb | Cmp | Dec | Neg),
                matches!(m, Inc | Dec),
            ),
        }
        Ok(())
    }
    fn alu_result(&mut self, m: iced_x86::Mnemonic, w: u32) -> Supported {
        match m {
            Add | Inc | Xadd => self.add(2, 0, 1),
            Sub | Cmp | Dec => self.sub(2, 0, 1),
            Adc => {
                self.add(2, 0, 1);
                self.add(2, 2, 7)
            }
            Sbb => {
                self.sub(2, 0, 1);
                self.sub(2, 2, 7)
            }
            Neg => {
                self.mov(1, 0);
                self.mov(0, ZR);
                self.sub(2, 0, 1)
            }
            Not => self.not(2, 0),
            And | Test => self.and(2, 0, 1),
            Or => self.or(2, 0, 1),
            Xor => self.xor(2, 0, 1),
            Xchg => self.mov(2, 1),
            Cmpxchg => {
                self.cmp(8, 0);
                self.select(2, 1, 0, EQ)
            }
            _ => return Err(()),
        }
        self.bits(2, 2, 0, w);
        Ok(())
    }

    // LDAXR requires natural alignment. For a field contained in one aligned
    // 16-byte granule, update just its changed bits with a pair-exclusive loop.
    // A split granule needs a dispatcher fallback. Never issue a torn store.
    fn unaligned_atomic(&mut self, i: &I, w: u32) -> Supported {
        self.bits(4, EA, 0, 4);
        self.imm(5, (16 - w / 8) as u64);
        self.cmp(5, 4);
        let fits = self.branch(HS);
        self.imm(0, i.ip());
        self.exit(ExitKind::Unimplemented, i.len() as u64);
        self.patch(fits);
        self.sub(EA, EA, 4);
        self.bit(11, 4, 3);
        self.shl(17, 4, 3);
        self.sub(10, ZR, 17);
        let retry = self.pos();
        self.emit(0xc87fc18f); // ldaxp x15,x16,[x12]
        // Variable shifts are modulo 64. Misalignment guarantees a nonzero
        // shift, so -shift gives the exact complementary shift.
        self.op(0x9ac02400, 0, 15, 17);
        self.op(0x9ac02000, 4, 16, 10);
        self.or(0, 0, 4);
        self.op(0x9ac02400, 4, 16, 17);
        self.zero(11);
        self.select(0, 4, 0, NE);
        self.bits(0, 0, 0, w);
        self.mov(6, 0);
        self.alu_result(i.mnemonic(), w)?;
        self.xor(6, 6, 2);
        self.op(0x9ac02000, 4, 6, 17);
        self.op(0x9ac02400, 5, 6, 10);
        self.zero(11);
        self.select(5, 4, 5, NE);
        self.select(4, ZR, 4, NE);
        self.xor(15, 15, 4);
        self.xor(16, 16, 5);
        self.emit(0xc823c18f); // stlxp w3,x15,x16,[x12]
        self.zero(3);
        self.back(NE, retry);
        Ok(())
    }
    pub fn multiply(&mut self, i: &I, w: u32) -> Supported {
        let signed = i.mnemonic() == Imul;
        if i.op_count() == 1 {
            self.load(0, STATE, 0, w);
            self.read(i, 0, 1, w)?
        } else {
            self.read(i, i.op_count() - 2, 0, w)?;
            self.read(i, i.op_count() - 1, 1, w)?
        }
        if signed {
            self.sext(0, 0, w);
            self.sext(1, 1, w)
        }
        self.op(0x9b007c00, 2, 0, 1); // MUL low
        if self.skip_flags && i.op_count() != 1 {
            return self.write(i, 0, 2, w);
        }
        if w == 64 {
            self.op(if signed { 0x9b407c00 } else { 0x9bc07c00 }, 3, 0, 1)
        } else {
            self.bits(3, 2, w, w)
        }
        if !self.skip_flags {
            if signed {
                self.bit(4, 2, w - 1);
                self.sub(4, ZR, 4);
                self.bits(4, 4, 0, w);
                self.cmp(4, 3)
            } else {
                self.zero(3)
            }
            self.set(5, NE);
            self.read_flags(9);
            self.insert(9, 5, 0, 1);
            self.insert(9, 5, 11, 1);
            self.write_flags(9);
        }
        if i.op_count() == 1 {
            self.write_reg(2, 0, w);
            self.write_reg(3, if w == 8 { 1 } else { off::gpr(RDX) }, w)
        } else {
            self.write(i, 0, 2, w)?
        }
        Ok(())
    }
    // Restoring division of the whole 2w-bit dividend. Work in magnitudes,
    // retaining the dividend sign for the remainder and XOR for the quotient.
    pub fn divide(&mut self, i: &I, w: u32) -> Supported {
        let signed = i.mnemonic() == Idiv;
        self.read(i, 0, 0, w)?;
        self.load(1, STATE, 0, w);
        let high = if w == 8 { 1 } else { off::gpr(RDX) };
        self.load(2, STATE, high, w);
        self.imm(3, 1);
        if signed {
            self.bit(8, 2, w - 1);
            self.bit(9, 0, w - 1);
            self.xor(9, 9, 8);
            self.sext(0, 0, w);
            self.sub(4, ZR, 0);
            self.zero(0);
            self.select(0, 4, 0, LT);
            self.zero(8);
            let positive = self.branch(EQ);
            self.sub(1, ZR, 1);
            self.bits(1, 1, 0, w);
            self.zero(1);
            self.set(4, NE);
            self.sub(2, ZR, 2);
            self.sub(2, 2, 4);
            self.bits(2, 2, 0, w);
            self.patch(positive)
        }
        // high >= divisor covers both quotient overflow and divisor zero.
        self.cmp(2, 0);
        let valid = self.branch(LO);
        let trap = self.pos();
        self.imm(0, i.ip());
        self.exit(ExitKind::Trap, 0);
        self.patch(valid);
        self.imm(7, w as u64);
        let next = self.pos();
        self.bit(4, 2, w - 1);
        self.shl(2, 2, 1);
        self.bit(5, 1, w - 1);
        self.or(2, 2, 5);
        self.shl(1, 1, 1);
        self.cmp(2, 0);
        self.set(5, HS);
        self.or(4, 4, 5);
        self.sub(6, 2, 0);
        self.zero(4);
        self.select(2, 6, 2, NE);
        self.or(1, 1, 4);
        self.sub(7, 7, 3);
        self.zero(7);
        self.back(NE, next);
        self.bits(1, 1, 0, w);
        if signed {
            self.imm(4, (1u64 << (w - 1)) - 1);
            self.add(4, 4, 9);
            self.cmp(1, 4);
            self.back(HI, trap);
            for (reg, sign) in [(1, 9), (2, 8)] {
                self.sub(4, ZR, reg);
                self.zero(sign);
                self.select(reg, 4, reg, NE)
            }
        }
        self.write_reg(1, 0, w);
        self.write_reg(2, high, w);
        Ok(())
    }
    pub fn shift(&mut self, i: &I, w: u32) -> Supported {
        let m = i.mnemonic();
        self.read(i, 0, 2, w)?;
        let double = matches!(m, Shld | Shrd);
        if double {
            self.read(i, 1, 1, w)?
        }
        self.read(i, i.op_count() - 1, 3, 8)?;
        self.bits(3, 3, 0, if w == 64 { 6 } else { 5 });
        if self.skip_flags && matches!(m, Shl | Sal | Shr | Sar) {
            if m == Sar {
                self.sext(2, 2, w);
            }
            let op = match m {
                Sar => 0x9ac02800,
                Shr => 0x9ac02400,
                _ => 0x9ac02000,
            };
            self.op(op, 2, 2, 3);
            return self.write(i, 0, 2, w);
        }
        if self.skip_flags && w >= 32 && matches!(m, Rol | Ror) {
            if m == Rol {
                self.sub(3, ZR, 3);
            }
            self.op(if w == 64 { 0x9ac02c00 } else { 0x1ac02c00 }, 2, 2, 3);
            return self.write(i, 0, 2, w);
        }
        // A faulting memory write must still observe the incoming flags.
        let late = self.virtual_exits && i.op0_kind() == OpKind::Memory && !self.skip_flags;
        if late {
            self.read_flags(9)
        }
        self.zero(3);
        let skip = self.branch(EQ);
        self.imm(4, 1);
        if !self.skip_flags && !late {
            self.read_flags(9);
        }
        // Iterate the masked count. This also handles narrow rotates by a multiple
        // of the width (result unchanged, CF updated) and keeps the last bit out.
        let start = self.pos();
        self.bit(6, 2, w - 1);
        if matches!(m, Shl | Sal | Shld | Rol) {
            self.mov(5, 6);
            self.shl(2, 2, 1);
            if m == Rol {
                self.or(2, 2, 5)
            }
            if double {
                self.bit(7, 1, w - 1);
                self.or(2, 2, 7);
                self.shl(1, 1, 1)
            }
            self.bits(2, 2, 0, w)
        } else {
            self.bit(5, 2, 0);
            self.shr(2, 2, 1);
            match m {
                Ror => self.insert(2, 5, w - 1, 1),
                Sar => self.insert(2, 6, w - 1, 1),
                Shrd => {
                    self.insert(2, 1, w - 1, 1);
                    self.shr(1, 1, 1)
                }
                _ => (),
            }
        }
        self.sub(3, 3, 4);
        self.zero(3);
        self.back(NE, start);
        if !self.skip_flags {
            self.insert(9, 5, 0, 1);
            self.bit(7, 2, w - 1);
            self.xor(6, 6, 7);
            self.insert(9, 6, 11, 1);
            if !matches!(m, Rol | Ror) {
                self.szp(w)
            }
            if !late {
                self.write_flags(9)
            }
        }
        self.patch(skip);
        self.write(i, 0, 2, w)?;
        if late {
            self.write_flags(9)
        }
        Ok(())
    }
    pub fn bit_op(&mut self, i: &I, w: u32) -> Supported {
        let m = i.mnemonic();
        if !self.skip_flags {
            self.read_flags(9);
        }
        if matches!(m, Bt | Bts | Btr | Btc) {
            if i.has_lock_prefix() {
                if !matches!(m, Bts | Btr | Btc)
                    || !matches!(w, 32 | 64)
                    || i.op0_kind() != OpKind::Memory
                    || i.try_immediate(1).is_err()
                {
                    return Err(());
                }
                let bit = (i.immediate(1) as u32) & (w - 1);
                self.bits(4, EA, 0, (w / 8).trailing_zeros());
                self.zero(4);
                let aligned = self.branch(EQ);
                self.imm(0, i.ip());
                self.exit(ExitKind::Unimplemented, i.len() as u64);
                self.patch(aligned);
                self.imm(3, 1u64 << bit);
                let start = self.pos();
                self.emit(Self::size(w) | 0x085ffc00 | EA << 5); // ldaxr r0, [EA]
                match m {
                    Bts => self.or(2, 0, 3),
                    Btr => self.op(0x8a200000, 2, 0, 3),
                    Btc => self.xor(2, 0, 3),
                    _ => unreachable!(),
                }
                self.emit(Self::size(w) | 0x0800fc00 | 4 << 16 | EA << 5 | 2); // stlxr w4, r2, [EA]
                self.zero(4);
                self.back(NE, start);
                self.emit(DMB);
                if !self.skip_flags {
                    self.and(4, 0, 3);
                    self.zero(4);
                    self.set(5, NE);
                    self.insert(9, 5, 0, 1);
                    self.write_flags(9);
                }
                return Ok(());
            }
            self.read(i, 1, 1, w)?;
            if i.op0_kind() == OpKind::Memory && i.op1_kind() == OpKind::Register {
                self.sext(3, 1, w);
                self.asr(3, 3, w.trailing_zeros());
                self.shl(3, 3, (w / 8).trailing_zeros());
                self.add(EA, EA, 3)
            }
            self.read(i, 0, 0, w)?;
            self.bits(1, 1, 0, w.trailing_zeros());
            self.imm(3, 1);
            self.op(0x9ac02000, 3, 3, 1);
            if !self.skip_flags {
                self.and(4, 0, 3);
                self.zero(4);
                self.set(5, NE);
                self.insert(9, 5, 0, 1);
            }
            match m {
                Bts => self.or(2, 0, 3),
                Btr => self.op(0x8a200000, 2, 0, 3),
                Btc => self.xor(2, 0, 3),
                _ => (),
            }
            if m != Bt {
                self.write(i, 0, 2, w)?
            }
        } else {
            self.read(i, 1, 0, w)?;
            if !self.skip_flags {
                self.zero(0);
                self.set(4, EQ);
            }
            if m == Popcnt {
                self.emit(0x9e670000); // fmov d0,x0
                self.emit(0x0e205800); // cnt v0.8b,v0.8b
                self.emit(0x0e31b800); // addv b0,v0.8b
                self.emit(0x0e013c02); // umov w2,v0.b[0]
                if !self.skip_flags {
                    for k in [0, 2, 4, 7, 11] {
                        self.insert(9, ZR, k, 1)
                    }
                    self.insert(9, 4, 6, 1)
                }
            } else {
                if matches!(m, Tzcnt | Bsf) {
                    self.emit(0xdac00002);
                    self.emit(0xdac01042); // RBIT + CLZ
                    self.imm(3, w as u64);
                    self.zero(0);
                    self.select(2, 3, 2, EQ)
                } else {
                    self.emit(0xdac01002);
                    self.imm(3, if m == Bsr { 63 } else { 64 - w as u64 });
                    if m == Bsr {
                        self.sub(2, 3, 2)
                    } else {
                        self.sub(2, 2, 3)
                    }
                }
                if matches!(m, Bsr | Bsf) {
                    self.read(i, 0, 3, w)?;
                    self.zero(0);
                    self.select(2, 3, 2, EQ);
                    if !self.skip_flags {
                        self.insert(9, 4, 6, 1)
                    }
                } else if !self.skip_flags {
                    self.insert(9, 4, 0, 1);
                    self.zero(2);
                    self.set(3, EQ);
                    self.insert(9, 3, 6, 1)
                }
            }
            self.write(i, 0, 2, w)?
        }
        if !self.skip_flags {
            self.write_flags(9);
        }
        Ok(())
    }
}
