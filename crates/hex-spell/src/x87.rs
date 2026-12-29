//! x87 FPU lifting on IEEE-754 f64 stack slots in `GuestState::x87_st`.
//! Keeps `fpu_cw`, `fpu_sw` (including TOP in bits 13:11 and C0/C2/C3), and `fpu_tw`
//! consistent for CRT helpers (`fesetround`, `fnstenv`/`fldenv`) and legacy FP code.
use crate::{arm64::*, lift::Supported};
use hex_state::{RAX, offsets as off};
use iced_x86::{Instruction as I, Mnemonic::*, OpKind, Register as R};

fn st_index(r: R) -> Option<u32> {
    if r.is_st() {
        Some(r.number() as u32)
    } else {
        None
    }
}

impl Asm {
    fn x87_get_top(&mut self, dst: u32) {
        self.load(dst, STATE, off::FPU_SW, 16);
        self.bits(dst, dst, 11, 3);
    }

    fn x87_set_top(&mut self, top: u32, tmp: u32) {
        self.load(tmp, STATE, off::FPU_SW, 16);
        self.insert(tmp, top, 11, 3);
        self.store(tmp, STATE, off::FPU_SW, 16);
    }

    fn x87_set_tag(&mut self, phys: u32, tag_val: u64, tmp0: u32, tmp1: u32, tmp2: u32) {
        // fpu_tw has 2-bit tag per physical register: 0b00=valid, 0b11=empty.
        self.load(tmp0, STATE, off::FPU_TW, 16);
        self.shl(tmp1, phys, 1); // shift = phys * 2
        self.imm(tmp2, 3);
        self.op(0x9ac02000, tmp2, tmp2, tmp1); // lslv tmp2, #3, tmp1
        self.op(0x8a200000, tmp0, tmp0, tmp2); // bic tmp0, tmp0, tmp2
        if tag_val != 0 {
            self.imm(tmp2, tag_val);
            self.op(0x9ac02000, tmp2, tmp2, tmp1);
            self.or(tmp0, tmp0, tmp2);
        }
        self.store(tmp0, STATE, off::FPU_TW, 16);
    }

    fn x87_slot_addr(&mut self, dst_addr: u32, phys: u32, tmp: u32) {
        self.imm(tmp, off::X87_ST as u64);
        self.add(dst_addr, STATE, tmp);
        self.op(0x8b000c00, dst_addr, dst_addr, phys); // add dst_addr, dst_addr, phys, lsl #3
    }

    fn x87_load_st(&mut self, v: u32, st_i: u32, tmp0: u32, tmp1: u32) {
        self.x87_get_top(tmp0);
        if st_i != 0 {
            self.imm(tmp1, st_i as u64);
            self.add(tmp0, tmp0, tmp1);
            self.bits(tmp0, tmp0, 0, 3);
        }
        self.x87_slot_addr(tmp1, tmp0, 8);
        self.vload(v, tmp1, 0, 64);
    }

    fn x87_store_st(&mut self, v: u32, st_i: u32, tmp0: u32, tmp1: u32) {
        self.x87_get_top(tmp0);
        if st_i != 0 {
            self.imm(tmp1, st_i as u64);
            self.add(tmp0, tmp0, tmp1);
            self.bits(tmp0, tmp0, 0, 3);
        }
        self.x87_slot_addr(tmp1, tmp0, 8);
        self.vstore(v, tmp1, 0, 64);
    }

    fn x87_push(&mut self, v: u32) {
        self.x87_get_top(4);
        self.imm(5, 1);
        self.sub(4, 4, 5);
        self.bits(4, 4, 0, 3);
        self.x87_set_top(4, 5);
        self.x87_set_tag(4, 0, 5, 6, 7);
        self.x87_slot_addr(5, 4, 8);
        self.vstore(v, 5, 0, 64);
    }

    fn x87_pop(&mut self) {
        self.x87_get_top(4);
        self.x87_set_tag(4, 3, 5, 6, 7);
        self.imm(5, 1);
        self.add(4, 4, 5);
        self.bits(4, 4, 0, 3);
        self.x87_set_top(4, 5);
    }

    /// Configure ARM64 FPCR rounding mode from x87 `fpu_cw[11:10]`, skipping MSR when already matching.
    fn x87_fp_begin(&mut self) {
        self.emit(0xd53b440f); // mrs x15, fpcr
        self.load(3, STATE, off::FPU_CW, 16);
        self.mov(4, ZR);
        // x87 RC[11:10] matches MXCSR[14:13]: bit 10 -> FPCR[23], bit 11 -> FPCR[22].
        self.bit(5, 3, 10);
        self.insert(4, 5, 23, 1);
        self.bit(5, 3, 11);
        self.insert(4, 5, 22, 1);
        self.cmp(4, 15);
        let ok = self.branch(EQ);
        self.emit(0xd51b4404); // msr fpcr, x4
        self.patch(ok);
    }

    fn x87_fp_end(&mut self) {
        self.cmp(4, 15);
        let ok = self.branch(EQ);
        self.emit(0xd51b440f); // msr fpcr, x15
        self.patch(ok);
    }

    /// Convert 80-bit extended x87 float at `[EA]` (64-bit significand + 16-bit sign/exp) to f64 in d0.
    fn x87_load_m80(&mut self) {
        self.load(0, EA, 0, 64); // mantissa (bit 63 is explicit integer bit)
        self.load(1, EA, 8, 16); // sign (bit 15) + biased15 exp (bits 14:0)
        self.bit(2, 1, 15); // sign
        self.bits(3, 1, 0, 15); // exp15
        // Zero / subnormal-in-80b -> signed zero
        self.zero(3);
        let not_zero = self.branch(NE);
        self.shl(0, 2, 63);
        let done_z = self.b_uncond();
        self.patch(not_zero);
        // Inf / NaN (exp15 == 0x7fff)
        self.imm(4, 0x7fff);
        self.cmp(3, 4);
        let not_inf = self.branch(NE);
        self.imm(4, 0x7ff);
        self.shl(4, 4, 52);
        self.shl(5, 2, 63);
        self.or(4, 4, 5);
        self.bits(5, 0, 11, 52);
        self.or(0, 4, 5);
        let done_inf = self.b_uncond();
        self.patch(not_inf);
        // Normal: exp64 = exp15 - 16383 + 1023 = exp15 - 15360
        self.imm(4, 15360);
        self.sub(3, 3, 4);
        // Clamp overflow to infinity and underflow to zero
        self.imm(4, 1);
        self.cmp(3, 4);
        let not_under = self.branch(10); // GE (signed)
        self.shl(0, 2, 63);
        let done_u = self.b_uncond();
        self.patch(not_under);
        self.imm(4, 2046);
        self.cmp(3, 4);
        let not_over = self.branch(13); // LE (signed)
        self.imm(4, 0x7ff);
        self.shl(4, 4, 52);
        self.shl(5, 2, 63);
        self.or(0, 4, 5);
        let done_o = self.b_uncond();
        self.patch(not_over);
        // Pack sign | (exp64 << 52) | ((mant >> 11) & 0xfffffffffffff)
        self.bits(5, 0, 11, 52);
        self.shl(3, 3, 52);
        self.shl(2, 2, 63);
        self.or(0, 2, 3);
        self.or(0, 0, 5);
        self.patch(done_z);
        self.patch(done_inf);
        self.patch(done_u);
        self.patch(done_o);
        self.emit(0x9e670000); // fmov d0, x0
    }

    /// Convert f64 in d0 to 80-bit extended x87 float at `[EA]`.
    fn x87_store_m80(&mut self) {
        self.emit(0x9e660000); // fmov x0, d0
        self.bit(2, 0, 63); // sign
        self.bits(3, 0, 52, 11); // exp64
        self.bits(4, 0, 0, 52); // frac52
        self.zero(3);
        let not_zero = self.branch(NE);
        self.mov(0, ZR);
        self.shl(1, 2, 15);
        let done_z = self.b_uncond();
        self.patch(not_zero);
        self.imm(5, 0x7ff);
        self.cmp(3, 5);
        let not_inf = self.branch(NE);
        self.shl(0, 4, 11);
        self.imm(5, 1u64 << 63);
        self.or(0, 0, 5);
        self.imm(1, 0x7fff);
        self.shl(5, 2, 15);
        self.or(1, 1, 5);
        let done_inf = self.b_uncond();
        self.patch(not_inf);
        // Normal: exp15 = exp64 + 15360, mant = (1 << 63) | (frac52 << 11)
        self.imm(5, 15360);
        self.add(1, 3, 5);
        self.shl(5, 2, 15);
        self.or(1, 1, 5);
        self.shl(0, 4, 11);
        self.imm(5, 1u64 << 63);
        self.or(0, 0, 5);
        self.patch(done_z);
        self.patch(done_inf);
        self.store(0, EA, 0, 64);
        self.store(1, EA, 8, 16);
    }

    fn x87_load_mem_fp(&mut self, i: &I, v: u32) -> Supported {
        match i.memory_size().size() {
            4 => {
                self.vload(v, EA, 0, 32);
                self.emit(0x1e22c000 | (v << 5) | v); // fcvt d_v, s_v
                Ok(())
            }
            8 => {
                self.vload(v, EA, 0, 64);
                Ok(())
            }
            10 => {
                self.x87_load_m80();
                if v != 0 {
                    self.emit(0x1e604000 | v); // fmov d_v, d0
                }
                Ok(())
            }
            _ => Err(()),
        }
    }

    fn x87_load_mem_int(&mut self, i: &I, v: u32) -> Supported {
        let bits = match i.memory_size().size() {
            2 => 16,
            4 => 32,
            8 => 64,
            _ => return Err(()),
        };
        self.load(0, EA, 0, bits);
        if bits < 64 {
            self.sext(0, 0, bits);
        }
        self.emit(0x9e620000 | v); // scvtf d_v, x0
        Ok(())
    }

    pub fn x87(&mut self, i: &I) -> Supported {
        let m = i.mnemonic();
        match m {
            Fnstenv | Fstenv => {
                let sz = i.memory_size().size();
                if sz == 14 {
                    self.load(0, STATE, off::FPU_CW, 16);
                    self.store(0, EA, 0, 16);
                    self.load(1, STATE, off::FPU_SW, 16);
                    self.store(1, EA, 2, 16);
                    self.load(2, STATE, off::FPU_TW, 16);
                    self.store(2, EA, 4, 16);
                    for off in [6, 8, 10, 12] {
                        self.store(ZR, EA, off, 16);
                    }
                } else {
                    self.imm(3, 0xffff_0000);
                    self.load(0, STATE, off::FPU_CW, 16);
                    self.or(1, 0, 3);
                    self.store(1, EA, 0, 32);
                    self.load(1, STATE, off::FPU_SW, 16);
                    self.or(1, 1, 3);
                    self.store(1, EA, 4, 32);
                    self.load(1, STATE, off::FPU_TW, 16);
                    self.or(1, 1, 3);
                    self.store(1, EA, 8, 32);
                    for off in [12, 16, 20, 24] {
                        self.store(ZR, EA, off, 32);
                    }
                }
                // Intel SDM: FNSTENV masks all floating-point exceptions in CW.
                self.imm(1, 0x3f);
                self.or(0, 0, 1);
                self.store(0, STATE, off::FPU_CW, 16);
                Ok(())
            }
            Fldenv => {
                let sz = i.memory_size().size();
                self.load(0, EA, 0, 16);
                self.imm(1, 0x1f3f);
                self.and(0, 0, 1);
                self.imm(1, 0x40);
                self.or(0, 0, 1);
                self.store(0, STATE, off::FPU_CW, 16);
                let (sw_off, tw_off) = if sz == 14 { (2, 4) } else { (4, 8) };
                self.load(0, EA, sw_off, 16);
                self.store(0, STATE, off::FPU_SW, 16);
                self.load(0, EA, tw_off, 16);
                self.store(0, STATE, off::FPU_TW, 16);
                Ok(())
            }
            Fnstsw | Fstsw => {
                self.load(0, STATE, off::FPU_SW, 16);
                if i.op0_kind() == OpKind::Memory {
                    self.store(0, EA, 0, 16);
                } else {
                    self.get(1, off::gpr(RAX));
                    self.insert(1, 0, 0, 16);
                    self.put(1, off::gpr(RAX));
                }
                Ok(())
            }
            Fnclex | Fclex => {
                self.load(0, STATE, off::FPU_SW, 16);
                self.imm(1, 0x7f00);
                self.and(0, 0, 1);
                self.store(0, STATE, off::FPU_SW, 16);
                Ok(())
            }
            Fninit | Finit => {
                self.imm(0, 0x037f);
                self.store(0, STATE, off::FPU_CW, 16);
                self.store(ZR, STATE, off::FPU_SW, 16);
                self.imm(0, 0xffff);
                self.store(0, STATE, off::FPU_TW, 16);
                Ok(())
            }
            Ffree => {
                if let Some(st_i) = st_index(i.op0_register()) {
                    self.x87_get_top(4);
                    if st_i != 0 {
                        self.imm(5, st_i as u64);
                        self.add(4, 4, 5);
                        self.bits(4, 4, 0, 3);
                    }
                    self.x87_set_tag(4, 3, 5, 6, 7);
                    Ok(())
                } else {
                    Err(())
                }
            }
            Fdecstp | Fincstp => {
                self.x87_get_top(4);
                self.imm(5, 1);
                if m == Fdecstp {
                    self.sub(4, 4, 5);
                } else {
                    self.add(4, 4, 5);
                }
                self.bits(4, 4, 0, 3);
                self.x87_set_top(4, 5);
                Ok(())
            }
            Fld => {
                if i.op0_kind() == OpKind::Memory {
                    self.x87_load_mem_fp(i, 0)?;
                } else if let Some(st_i) = st_index(i.op0_register()) {
                    self.x87_load_st(0, st_i, 4, 5);
                } else {
                    return Err(());
                }
                self.x87_push(0);
                Ok(())
            }
            Fild => {
                self.x87_load_mem_int(i, 0)?;
                self.x87_push(0);
                Ok(())
            }
            Fldz | Fld1 | Fldpi | Fldl2t | Fldl2e | Fldlg2 | Fldln2 => {
                let bits: u64 = match m {
                    Fldz => 0.0f64.to_bits(),
                    Fld1 => 1.0f64.to_bits(),
                    Fldpi => core::f64::consts::PI.to_bits(),
                    Fldl2t => core::f64::consts::LOG2_10.to_bits(),
                    Fldl2e => core::f64::consts::LOG2_E.to_bits(),
                    Fldlg2 => core::f64::consts::LOG10_2.to_bits(),
                    Fldln2 => core::f64::consts::LN_2.to_bits(),
                    _ => unreachable!(),
                };
                self.imm(0, bits);
                self.emit(0x9e670000); // fmov d0, x0
                self.x87_push(0);
                Ok(())
            }
            Fst | Fstp => {
                self.x87_load_st(0, 0, 4, 5);
                if i.op0_kind() == OpKind::Memory {
                    match i.memory_size().size() {
                        4 => {
                            self.x87_fp_begin();
                            self.emit(0x1e624000); // fcvt s0, d0
                            self.x87_fp_end();
                            self.vstore(0, EA, 0, 32);
                        }
                        8 => {
                            self.vstore(0, EA, 0, 64);
                        }
                        10 => {
                            self.x87_store_m80();
                        }
                        _ => return Err(()),
                    }
                } else if let Some(st_i) = st_index(i.op0_register()) {
                    self.x87_store_st(0, st_i, 4, 5);
                } else {
                    return Err(());
                }
                if m == Fstp {
                    self.x87_pop();
                }
                Ok(())
            }
            Fist | Fistp | Fisttp => {
                let bits = match i.memory_size().size() {
                    2 => 16u32,
                    4 => 32,
                    8 => 64,
                    _ => return Err(()),
                };
                self.x87_load_st(0, 0, 4, 5);
                self.x87_fp_begin();
                if m != Fisttp {
                    self.emit(0x1e674000); // frintx d0, d0
                }
                self.emit(0x9e780000); // fcvtzs x0, d0
                // Check overflow/invalid for 16/32/64-bit integer indefinite
                if bits < 64 {
                    self.sext(1, 0, bits);
                    self.cmp(0, 1);
                    self.imm(2, 1u64 << (bits - 1));
                    self.select(0, 0, 2, EQ);
                } else {
                    self.emit(0xd53b4425); // mrs x5, fpsr
                    self.bit(5, 5, 0);
                    self.zero(5);
                    self.imm(2, 1u64 << 63);
                    self.select(0, 2, 0, NE);
                }
                self.x87_fp_end();
                self.store(0, EA, 0, bits);
                if matches!(m, Fistp | Fisttp) {
                    self.x87_pop();
                }
                Ok(())
            }
            Fxch => {
                let st_i = if i.op_count() == 0 {
                    1
                } else {
                    st_index(i.op0_register()).ok_or(())?
                };
                if st_i != 0 {
                    self.x87_load_st(0, 0, 4, 5);
                    self.x87_load_st(1, st_i, 4, 5);
                    self.x87_store_st(1, 0, 4, 5);
                    self.x87_store_st(0, st_i, 4, 5);
                }
                Ok(())
            }
            Fchs | Fabs | Fsqrt | Frndint => {
                self.x87_load_st(0, 0, 4, 5);
                match m {
                    Fchs => self.emit(0x1e614000), // fneg d0, d0
                    Fabs => self.emit(0x1e60c000), // fabs d0, d0
                    Fsqrt => {
                        self.x87_fp_begin();
                        self.emit(0x1e61c000); // fsqrt d0, d0
                        self.x87_fp_end();
                    }
                    Frndint => {
                        self.x87_fp_begin();
                        self.emit(0x1e674000); // frintx d0, d0
                        self.x87_fp_end();
                    }
                    _ => unreachable!(),
                }
                self.x87_store_st(0, 0, 4, 5);
                Ok(())
            }
            Fadd | Faddp | Fiadd | Fsub | Fsubp | Fsubr | Fsubrp | Fisub | Fisubr | Fmul
            | Fmulp | Fimul | Fdiv | Fdivp | Fdivr | Fdivrp | Fidiv | Fidivr => {
                let pop = matches!(m, Faddp | Fsubp | Fsubrp | Fmulp | Fdivp | Fdivrp);
                let is_int = matches!(m, Fiadd | Fisub | Fisubr | Fimul | Fidiv | Fidivr);
                let is_rev = matches!(m, Fsubr | Fsubrp | Fisubr | Fdivr | Fdivrp | Fidivr);
                let (dst_st, load_mem) = if i.op0_kind() == OpKind::Memory {
                    (0u32, true)
                } else if i.op_count() == 0 {
                    (1u32, false)
                } else {
                    (st_index(i.op0_register()).ok_or(())?, false)
                };
                self.x87_load_st(0, dst_st, 4, 5);
                if load_mem {
                    if is_int {
                        self.x87_load_mem_int(i, 1)?;
                    } else {
                        self.x87_load_mem_fp(i, 1)?;
                    }
                } else {
                    let src_st = if i.op_count() >= 2 {
                        st_index(i.op1_register()).ok_or(())?
                    } else {
                        0
                    };
                    self.x87_load_st(1, src_st, 4, 5);
                }
                let (rn, rm) = if is_rev { (1u32, 0u32) } else { (0u32, 1u32) };
                let opc = match m {
                    Fadd | Faddp | Fiadd => 0x1e602800u32,
                    Fsub | Fsubp | Fsubr | Fsubrp | Fisub | Fisubr => 0x1e603800,
                    Fmul | Fmulp | Fimul => 0x1e600800,
                    Fdiv | Fdivp | Fdivr | Fdivrp | Fidiv | Fidivr => 0x1e601800,
                    _ => unreachable!(),
                };
                self.x87_fp_begin();
                self.emit(opc | (rm << 16) | (rn << 5)); // fop d0, d_rn, d_rm
                self.x87_fp_end();
                self.x87_store_st(0, dst_st, 4, 5);
                if pop {
                    self.x87_pop();
                }
                Ok(())
            }
            Fcom | Fcomp | Fcompp | Fucom | Fucomp | Fucompp | Fcomi | Fcomip | Fucomi | Fucomip
            | Ftst => {
                let to_eflags = matches!(m, Fcomi | Fcomip | Fucomi | Fucomip);
                let pops = match m {
                    Fcompp | Fucompp => 2,
                    Fcomp | Fucomp | Fcomip | Fucomip => 1,
                    _ => 0,
                };
                self.x87_load_st(0, 0, 4, 5);
                if m == Ftst {
                    self.emit(0x4f00e401); // movi v1.16b, #0 (0.0)
                } else if i.op0_kind() == OpKind::Memory {
                    self.x87_load_mem_fp(i, 1)?;
                } else if to_eflags {
                    let st_i = st_index(i.op1_register()).ok_or(())?;
                    self.x87_load_st(1, st_i, 4, 5);
                } else {
                    let st_i = if i.op_count() == 0 {
                        1
                    } else {
                        st_index(i.op0_register()).ok_or(())?
                    };
                    self.x87_load_st(1, st_i, 4, 5);
                }
                self.emit(0x1e612000); // fcmp d0, d1
                if to_eflags {
                    if !self.skip_flags {
                        self.set(0, EQ);
                        self.set(1, VS);
                        self.set(2, LO);
                        self.or(0, 0, 1); // ZF = EQ | VS
                        self.or(2, 2, 1); // CF = LO | VS
                        self.read_flags(9);
                        for (r, k) in [(0, 6), (1, 2), (2, 0), (ZR, 4), (ZR, 7), (ZR, 11)] {
                            self.insert(9, r, k, 1);
                        }
                        self.write_flags(9);
                    }
                } else {
                    // C3 (bit 14) = ZF = EQ|VS; C2 (bit 10) = PF = VS; C0 (bit 8) = CF = LO|VS; C1 (bit 9) = 0.
                    self.set(0, EQ);
                    self.set(1, VS);
                    self.set(2, LO);
                    self.or(0, 0, 1);
                    self.or(2, 2, 1);
                    self.load(3, STATE, off::FPU_SW, 16);
                    self.insert(3, 2, 8, 1); // C0
                    self.insert(3, ZR, 9, 1); // C1
                    self.insert(3, 1, 10, 1); // C2
                    self.insert(3, 0, 14, 1); // C3
                    self.store(3, STATE, off::FPU_SW, 16);
                }
                for _ in 0..pops {
                    self.x87_pop();
                }
                Ok(())
            }
            Fcmovb | Fcmove | Fcmovbe | Fcmovu | Fcmovnb | Fcmovne | Fcmovnbe | Fcmovnu => {
                let st_i = st_index(i.op1_register()).ok_or(())?;
                self.read_flags(9);
                let (cond_bit, invert) = match m {
                    Fcmovb => (0, false),
                    Fcmovnb => (0, true),
                    Fcmove => (6, false),
                    Fcmovne => (6, true),
                    Fcmovu => (2, false),
                    Fcmovnu => (2, true),
                    Fcmovbe | Fcmovnbe => (99, m == Fcmovnbe),
                    _ => unreachable!(),
                };
                if cond_bit == 99 {
                    self.bit(0, 9, 0);
                    self.bit(1, 9, 6);
                    self.or(0, 0, 1);
                } else {
                    self.bit(0, 9, cond_bit);
                }
                self.zero(0);
                let skip = self.branch(if invert { NE } else { EQ });
                self.x87_load_st(0, st_i, 4, 5);
                self.x87_store_st(0, 0, 4, 5);
                self.patch(skip);
                Ok(())
            }
            _ => Err(()),
        }
    }
}
