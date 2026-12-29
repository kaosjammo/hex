//! Legacy SSE/SSE2. Scalar writes go straight to the low lane in GuestState,
//! preserving all other lanes. MOVSS/MOVSD memory loads instead clear them.
use crate::{
    arm64::*,
    lift::{Supported, reg_off, width},
};
use hex_state::offsets as off;
use iced_x86::{Instruction as I, Mnemonic::*, OpKind};

fn location(i: &I, k: u32) -> Supported<(u32, usize)> {
    let r = i.op_register(k);
    if r.is_xmm() {
        Ok((STATE, off::xmm(r.number())))
    } else if r.is_gpr() {
        Ok((STATE, reg_off(r)))
    } else if i.op_kind(k) == OpKind::Memory {
        Ok((EA, 0))
    } else if i.mnemonic() == Movq2dq && r.is_mm() {
        Ok((STATE, off::X87_ST + 8 * r.number()))
    } else {
        Err(())
    }
}
impl Asm {
    pub fn simd(&mut self, i: &I) -> Supported {
        let m = i.mnemonic();
        // Exclude MMX encodings sharing the same mnemonic.
        if !i.op0_register().is_xmm() && !i.op1_register().is_xmm() {
            return Err(());
        }
        let (dst, o) = location(i, 0)?;
        let (src, s) = if i.op1_kind() == OpKind::Immediate8 {
            (STATE, 0)
        } else {
            location(i, 1)?
        };
        if matches!(m, Movaps | Movapd | Movdqa) && (src == EA || dst == EA) {
            self.bits(4, EA, 0, 4);
            self.zero(4);
            let aligned = self.branch(EQ);
            self.imm(0, i.ip());
            self.exit(hex_state::ExitKind::Trap, 0);
            self.patch(aligned);
        }
        match m {
            Movaps | Movups | Movdqa | Movdqu | Lddqu | Movapd | Movupd | Movss | Movsd | Movd
            | Movq | Movq2dq | Movlhps | Movhlps | Movlpd | Movhpd | Movlps | Movhps => {
                let w = match m {
                    Movaps | Movups | Movdqa | Movdqu | Lddqu | Movapd | Movupd => 128,
                    Movd | Movss => 32,
                    _ => 64,
                };
                let from_high = m == Movhlps || (matches!(m, Movhps | Movhpd) && dst == EA);
                let to_high = m == Movlhps || (matches!(m, Movhps | Movhpd) && src == EA);
                self.vload(0, src, s + 8 * usize::from(from_high), w);
                let clear = i.op0_register().is_xmm()
                    && (matches!(m, Movq | Movd | Movq2dq)
                        || (matches!(m, Movss | Movsd) && src == EA));
                let size = if clear {
                    128
                } else if i.op0_register().is_gpr32() {
                    64
                } else {
                    w
                };
                self.vstore(0, dst, o + 8 * usize::from(to_high), size);
                return Ok(());
            }
            Movddup | Movshdup | Movsldup => {
                let w = if m == Movddup && src == EA { 64 } else { 128 };
                self.vload(1, src, s, w);
                match m {
                    Movddup => self.emit(0x4e080420), // dup v0.2d, v1.d[0]
                    Movshdup => self.emit(0x4e816820), // trn2 v0.4s, v1.4s, v1.4s
                    Movsldup => self.emit(0x4e812820), // trn1 v0.4s, v1.4s, v1.4s
                    _ => unreachable!(),
                }
                self.vstore(0, dst, o, 128);
                return Ok(());
            }
            Addss | Subss | Mulss | Divss | Sqrtss | Minss | Maxss | Addsd | Subsd | Mulsd
            | Divsd | Sqrtsd | Minsd | Maxsd | Addps | Subps | Mulps | Divps | Sqrtps | Minps
            | Maxps | Addpd | Subpd | Mulpd | Divpd | Sqrtpd | Minpd | Maxpd | Haddps | Hsubps
            | Haddpd | Hsubpd | Addsubps | Addsubpd | Ucomiss | Comiss | Ucomisd | Comisd
            | Cvtsi2ss | Cvtsi2sd | Cvtss2si | Cvtsd2si | Cvttss2si | Cvttsd2si | Cvtss2sd
            | Cvtsd2ss => {
                self.fp_begin();
                self.floating(i, o, src, s)?;
                self.fp_end();
                return Ok(());
            }
            Cmpss | Cmpsd | Cmpps | Cmppd => {
                let size = u32::from(matches!(m, Cmpsd | Cmppd));
                let width = if matches!(m, Cmpps | Cmppd) {
                    128
                } else {
                    32 << size
                };
                self.vload(0, dst, o, width);
                self.vload(1, src, s, width);
                self.fp_begin();
                for v in [0, 1] {
                    self.denormals(v, size, width >> (5 + size), true);
                }
                // FCMP sets LO for ordered less, LS for ordered <= and VS for unordered.
                let pred = i.immediate8() & 7;
                let cond = [EQ, LO, HI ^ 1, VS][usize::from(pred & 3)] ^ u32::from(pred >= 4);
                let signal = u32::from(matches!(pred & 3, 1 | 2));
                for lane in 0..(width >> (5 + size)) {
                    let index = (2 * lane + 1) << (18 + size);
                    self.emit(0x5e000402 | index);
                    self.emit(0x5e000423 | index);
                    self.emit(0x1e232040 | size << 22 | signal << 4); // fcmp[e] v2, v3
                    self.set(0, cond);
                    self.sub(0, ZR, 0);
                    self.emit(0x4e001c00 | index);
                }
                self.fp_end();
                self.vstore(0, dst, o, width);
                return Ok(());
            }
            Cvtdq2pd | Cvtdq2ps | Cvtpd2ps | Cvtps2pd | Cvtpd2dq | Cvttpd2dq | Cvtps2dq
            | Cvttps2dq => {
                // Fetch the full source before changing FPCR or writing any lane.
                self.vload(
                    1,
                    src,
                    s,
                    if matches!(m, Cvtdq2pd | Cvtps2pd) {
                        64
                    } else {
                        128
                    },
                );
                self.fp_begin();
                if !matches!(m, Cvtdq2ps | Cvtdq2pd) {
                    let size = u32::from(matches!(m, Cvtpd2ps | Cvtpd2dq | Cvttpd2dq));
                    let convert_float = matches!(m, Cvtpd2ps | Cvtps2pd);
                    self.denormals(
                        1,
                        size,
                        if convert_float { 2 } else { 4 >> size },
                        convert_float,
                    );
                }
                match m {
                    Cvtdq2pd => {
                        self.emit(0x0f20a420); // sxtl v0.2d, v1.2s
                        self.emit(0x4e61d800); // scvtf v0.2d, v0.2d
                    }
                    Cvtdq2ps => self.emit(0x4e21d820), // scvtf
                    Cvtpd2ps => self.emit(0x0e616820), // fcvtn clears high lanes
                    Cvtps2pd => self.emit(0x0e617820), // fcvtl
                    _ => self.packed_to_i32(
                        matches!(m, Cvtpd2dq | Cvttpd2dq),
                        matches!(m, Cvtpd2dq | Cvtps2dq),
                    ),
                }
                self.fp_end();
                self.vstore(0, dst, o, 128);
                return Ok(());
            }
            Pextrb | Pextrw | Pextrd | Pextrq | Pinsrb | Pinsrw | Pinsrd | Pinsrq => {
                let bytes = match m {
                    Pextrb | Pinsrb => 1,
                    Pextrw | Pinsrw => 2,
                    Pextrd | Pinsrd => 4,
                    _ => 8,
                };
                let offset = (i.immediate8() as usize * bytes) & 15;
                let w = bytes as u32 * 8;
                if matches!(m, Pextrb | Pextrw | Pextrd | Pextrq) {
                    self.load(0, src, s + offset, w);
                    self.store(0, dst, o, if dst == STATE { 64 } else { w });
                } else {
                    self.load(0, src, s, w);
                    self.store(0, dst, o + offset, w);
                }
                return Ok(());
            }
            Pmovmskb => {
                self.vload(1, src, s, 128);
                self.emit(0x4e083c20);
                self.emit(0x4e183c21);
                self.mov(2, ZR);
                for k in 0..16 {
                    self.bit(3, k / 8, (k % 8) * 8 + 7);
                    self.insert(2, 3, k, 1)
                }
                self.put(2, o);
                return Ok(());
            }
            Movmskps | Movmskpd => {
                self.vload(1, src, s, 128);
                self.emit(0x4e083c20); // umov x0, v1.d[0]
                self.emit(0x4e183c21); // umov x1, v1.d[1]
                self.mov(2, ZR);
                if m == Movmskps {
                    for (bit_idx, (reg, sh)) in [(0, 31), (0, 63), (1, 31), (1, 63)]
                        .into_iter()
                        .enumerate()
                    {
                        self.bit(3, reg, sh);
                        self.insert(2, 3, bit_idx as u32, 1);
                    }
                } else {
                    self.bit(3, 0, 63);
                    self.insert(2, 3, 0, 1);
                    self.bit(3, 1, 63);
                    self.insert(2, 3, 1, 1);
                }
                self.put(2, o);
                return Ok(());
            }
            _ => (),
        }
        self.vload(0, dst, o, 128);
        if i.op1_kind() != OpKind::Immediate8 {
            self.vload(1, src, s, 128)
        }
        let size = match m {
            Punpckhwd | Punpcklwd | Pcmpeqw | Pcmpgtw | Paddw | Psubw | Psllw | Psrlw | Psraw => 1,
            Unpcklps | Unpckhps | Punpckhdq | Punpckldq | Pcmpeqd | Pcmpgtd | Paddd | Psubd
            | Pslld | Psrld | Psrad => 2,
            Unpcklpd | Unpckhpd | Punpckhqdq | Punpcklqdq | Paddq | Psubq | Psllq | Psrlq => 3,
            _ => 0,
        };
        let lane = size << 22;
        let word = match m {
            Pxor | Xorps | Xorpd => 0x6e211c00,
            Por | Orps | Orpd => 0x4ea11c00,
            Pand | Andps | Andpd => 0x4e211c00,
            Pandn | Andnps | Andnpd => 0x4e601c20,
            Unpcklps | Unpcklpd | Punpcklbw | Punpcklwd | Punpckldq | Punpcklqdq => {
                0x4e013800 | lane
            }
            Unpckhps | Unpckhpd | Punpckhbw | Punpckhwd | Punpckhdq | Punpckhqdq => {
                0x4e017800 | lane
            }
            Pcmpeqb | Pcmpeqw | Pcmpeqd => 0x6e218c00 | lane,
            Pcmpgtb | Pcmpgtw | Pcmpgtd => 0x4e213400 | lane,
            Paddb | Paddw | Paddd | Paddq => 0x4e218400 | lane,
            Psubb | Psubw | Psubd | Psubq => 0x6e218400 | lane,
            Pmullw => 0x4e619c00,
            Pmuludq => {
                self.emit(0x4e801802); // uzp1 v2.4s, v0.4s, v0.4s
                self.emit(0x4e811823); // uzp1 v3.4s, v1.4s, v1.4s
                self.emit(0x2ea3c040); // umull v0.2d, v2.2s, v3.2s
                self.vstore(0, dst, o, 128);
                return Ok(());
            }
            Pmaddwd => {
                self.emit(0x0e61c002); // smull v2.4s, v0.4h, v1.4h
                self.emit(0x4e61c003); // smull2 v3.4s, v0.8h, v1.8h
                self.emit(0x4ea3bc40); // addp v0.4s, v2.4s, v3.4s
                self.vstore(0, dst, o, 128);
                return Ok(());
            }
            Pmulhw | Pmulhuw => {
                let u = u32::from(m == Pmulhuw) << 29;
                self.emit(0x0e61c002 | u); // [su]mull v2.4s, v0.4h, v1.4h
                self.emit(0x4e61c003 | u); // [su]mull2 v3.4s, v0.8h, v1.8h
                self.emit(0x0f108440); // shrn v0.4h, v2.4s, #16
                self.emit(0x4f108460); // shrn2 v0.8h, v3.4s, #16
                self.vstore(0, dst, o, 128);
                return Ok(());
            }
            Pavgb => 0x6e211400, // urhadd v0.16b, v0.16b, v1.16b
            Pavgw => 0x6e611400, // urhadd v0.8h, v0.8h, v1.8h
            Psadbw => {
                self.emit(0x6e217400); // uabd v0.16b, v0.16b, v1.16b
                self.emit(0x6e202800); // uaddlp v0.8h, v0.16b
                self.emit(0x6e602800); // uaddlp v0.4s, v0.8h
                self.emit(0x6ea02800); // uaddlp v0.2d, v0.4s
                self.vstore(0, dst, o, 128);
                return Ok(());
            }
            Paddsb | Paddsw | Paddusb | Paddusw | Psubsb | Psubsw | Psubusb | Psubusw => {
                let word = match m {
                    Paddsb => 0x4e210c00,
                    Paddsw => 0x4e610c00,
                    Paddusb => 0x6e210c00,
                    Paddusw => 0x6e610c00,
                    Psubsb => 0x4e212c00,
                    Psubsw => 0x4e612c00,
                    Psubusb => 0x6e212c00,
                    _ => 0x6e612c00,
                };
                self.emit(0xd53b4425); // preserve host FPSR.QC
                self.emit(word);
                self.emit(0xd51b4425);
                self.vstore(0, dst, o, 128);
                return Ok(());
            }
            Pmaxsw => 0x4e616400,
            Pminsw => 0x4e616c00,
            Pmaxub => 0x6e216400,
            Pminub => 0x6e216c00,
            Packuswb | Packsswb | Packssdw => {
                let narrow = match m {
                    Packuswb => 0x2e212802, // sqxtun
                    Packsswb => 0x0e214802, // sqxtn
                    _ => 0x0e614802,
                };
                self.emit(0xd53b4425); // preserve host FPSR.QC
                self.emit(narrow);
                self.emit(narrow | 0x40000020);
                self.emit(0xd51b4425);
                self.vstore(2, dst, o, 128);
                return Ok(());
            }
            Pshufb => {
                self.emit(0x4f04e5e2); // keep high zeroing bit and low nibble
                self.emit(0x4e221c21);
                0x4e010000 // tbl
            }
            Pshuflw | Pshufhw => {
                self.emit(0x4ea11c22); // copy the unshuffled half
                let half = if m == Pshufhw { 4 } else { 0 };
                for k in 0..4 {
                    let index = (i.immediate8() as u32 >> (2 * k)) & 3;
                    self.emit(0x6e020422 | (half + k) << 18 | (half + index) << 12);
                }
                self.vstore(2, dst, o, 128);
                return Ok(());
            }
            Shufpd => {
                for k in 0..2 {
                    let index = (i.immediate8() as u32 >> k) & 1;
                    self.emit(0x6e080402 | k << 20 | index << 14 | k << 5);
                }
                self.vstore(2, dst, o, 128);
                return Ok(());
            }
            Pshufd | Shufps => {
                for k in 0..4 {
                    let source = u32::from(m == Pshufd || k >= 2);
                    let index = (i.immediate8() as u32 >> (2 * k)) & 3;
                    self.emit(0x6e040402 | k << 19 | index << 13 | source << 5)
                }
                self.vstore(2, dst, o, 128);
                return Ok(());
            }
            Pslldq | Psrldq => {
                let count = i.immediate8() as u32;
                if count == 0 {
                    return Ok(());
                }
                self.emit(0x4f00e401);
                if count >= 16 {
                    self.vstore(1, dst, o, 128);
                    return Ok(());
                }
                if m == Pslldq {
                    0x6e000020 | ((16 - count) << 11)
                } else {
                    0x6e010000 | count << 11
                }
            }
            Psllw | Pslld | Psllq | Psrlw | Psrld | Psrlq | Psraw | Psrad => {
                if i.op1_kind() == OpKind::Immediate8 {
                    self.imm(0, i.immediate8() as u64)
                } else {
                    self.emit(0x4e083c20)
                }
                // Clamp before DUP. NEON uses only the signed low byte of each count.
                self.imm(1, 8 << size);
                self.cmp(0, 1);
                self.select(0, 1, 0, HI);
                if !matches!(m, Psllw | Pslld | Psllq) {
                    self.sub(0, ZR, 0)
                }
                self.emit(0x4e000c01 | 1 << (16 + size));
                if matches!(m, Psraw | Psrad) {
                    0x4e214400 | lane
                } else {
                    0x6e214400 | lane
                }
            }
            _ => return Err(()),
        };
        self.emit(word);
        self.vstore(0, dst, o, 128);
        Ok(())
    }
    // Arm only reports input denormals in flush mode. SSE tracks them even
    // with gradual underflow, except for conversions to integer. DAZ instead
    // substitutes a signed zero without raising the denormal flag.
    fn denormals(&mut self, v: u32, size: u32, lanes: u32, report: bool) {
        let sign = (32 << size) - 1;
        self.imm(7, 1 << if size == 1 { 52 } else { 23 });
        for lane in 0..lanes {
            let index = (2 * lane + 1) << (18 + size);
            self.emit(0x0e003c04 | size << 30 | index | v << 5); // umov
            self.bits(5, 4, 0, sign);
            self.cmp(5, 7);
            let normal = self.branch(HS);
            self.zero(5);
            let zero = self.branch(EQ);
            self.bit(5, 3, 6);
            self.zero(5);
            if report {
                self.set(6, EQ);
                self.shl(6, 6, 1);
                self.or(3, 3, 6);
            }
            let keep = self.branch(EQ);
            self.insert(4, ZR, 0, sign);
            self.emit(0x4e001c80 | index | v); // ins
            self.patch(keep);
            self.patch(zero);
            self.patch(normal);
        }
    }
    fn packed_to_i32(&mut self, double: bool, round: bool) {
        // FCVTZS saturates. Detect invalid conversions per lane and substitute
        // the x86 integer indefinite while accumulating all exception flags.
        let size = u32::from(double);
        self.emit(0x4f00e400); // movi v0.16b, #0
        self.imm(1, 1 << 31);
        self.mov(6, ZR);
        for lane in 0..(4 >> size) {
            self.emit(0xd51b443f); // msr fpsr, xzr
            self.emit(0x5e000422 | ((2 * lane + 1) << (18 + size))); // dup scalar
            if round {
                self.emit(0x1e274042 | size << 22); // frintx
            }
            self.emit(0x1e380040 | size << 22); // fcvtzs w0, s2/d2
            self.emit(0xd53b4425); // mrs x5, fpsr
            self.or(6, 6, 5);
            self.bit(5, 5, 0);
            self.zero(5);
            self.select(0, 1, 0, NE);
            self.emit(0x4e041c00 | lane << 19); // ins v0.s[lane], w0
        }
        self.emit(0xd51b4426); // msr fpsr, x6
    }
    fn fp_begin(&mut self) {
        self.emit(0xd53b440f);
        self.emit(0xd53b4430); // save host FPCR/FPSR
        self.emit(0xd51b443f);
        self.load(3, STATE, off::MXCSR, 32);
        self.mov(4, ZR);
        // Rounding directions +infinity and -infinity have opposite encodings.
        for (from, to) in [(13, 23), (14, 22), (15, 24)] {
            self.bit(5, 3, from);
            self.insert(4, 5, to, 1)
        }
        self.emit(0xd51b4404)
    }
    fn fp_end(&mut self) {
        self.emit(0xd53b4425);
        self.emit(0xd51b440f);
        self.emit(0xd51b4430);
        self.bit(6, 5, 0);
        self.bits(7, 5, 1, 4);
        self.insert(6, 7, 2, 4);
        self.bit(7, 5, 7);
        self.insert(6, 7, 1, 1);
        self.or(3, 3, 6);
        self.store(3, STATE, off::MXCSR, 32)
    }
    fn floating(&mut self, i: &I, o: usize, src: u32, s: usize) -> Supported {
        let m = i.mnemonic();
        let double = matches!(
            m,
            Addsd
                | Subsd
                | Mulsd
                | Divsd
                | Sqrtsd
                | Minsd
                | Maxsd
                | Addpd
                | Subpd
                | Mulpd
                | Divpd
                | Sqrtpd
                | Minpd
                | Maxpd
                | Haddpd
                | Hsubpd
                | Addsubpd
                | Ucomisd
                | Comisd
                | Cvtsi2sd
                | Cvtsd2si
                | Cvttsd2si
                | Cvtsd2ss
        );
        let packed = matches!(
            m,
            Addps
                | Subps
                | Mulps
                | Divps
                | Sqrtps
                | Minps
                | Maxps
                | Addpd
                | Subpd
                | Mulpd
                | Divpd
                | Sqrtpd
                | Minpd
                | Maxpd
                | Haddps
                | Hsubps
                | Haddpd
                | Hsubpd
                | Addsubps
                | Addsubpd
        );
        let ty = u32::from(double) << 22;
        let w = if packed {
            128
        } else if double {
            64
        } else {
            32
        };
        if matches!(m, Cvtsi2ss | Cvtsi2sd) {
            let iw = width(i, 1);
            self.read(i, 1, 0, iw)?;
            self.sext(0, 0, iw);
            self.emit(0x9e220000 | ty);
            self.vstore(0, STATE, o, w);
            return Ok(());
        }
        self.vload(1, src, s, w);
        if matches!(m, Cvtss2si | Cvtsd2si | Cvttss2si | Cvttsd2si) {
            let iw = width(i, 0);
            if matches!(m, Cvtss2si | Cvtsd2si) {
                self.emit(0x1e274021 | ty)
            }
            self.emit(0x1e380020 | ty | u32::from(iw == 64) << 31);
            // x86's masked invalid result is the most negative integer.
            self.emit(0xd53b4425);
            self.bit(5, 5, 0);
            self.zero(5);
            self.imm(1, 1 << (iw - 1));
            self.select(0, 1, 0, NE);
            self.write_reg(0, o, iw);
            return Ok(());
        }
        if matches!(m, Cvtss2sd | Cvtsd2ss) {
            self.emit(if double { 0x1e624020 } else { 0x1e22c020 });
            self.vstore(0, STATE, o, 96 - w);
            return Ok(());
        }
        self.vload(0, STATE, o, w);
        if matches!(
            m,
            Comisd | Comiss | Ucomisd | Ucomiss | Minss | Minsd | Maxss | Maxsd
        ) {
            let quiet = matches!(m, Ucomisd | Ucomiss);
            self.emit(0x1e212000 | ty | if quiet { 0 } else { 16 });
            if matches!(m, Minss | Minsd | Maxss | Maxsd) {
                // Select operand two on ties (including ±0) or unordered.
                self.emit(
                    if matches!(m, Minss | Minsd) {
                        0x1e214c00
                    } else {
                        0x1e21cc00
                    } | ty,
                );
                self.vstore(0, STATE, o, w)
            } else if !self.skip_flags {
                self.set(0, EQ);
                self.set(1, VS);
                self.set(2, LO);
                self.or(0, 0, 1);
                self.or(2, 2, 1);
                self.read_flags(9);
                for (r, k) in [(0, 6), (1, 2), (2, 0), (ZR, 4), (ZR, 7), (ZR, 11)] {
                    self.insert(9, r, k, 1)
                }
                self.write_flags(9)
            }
            return Ok(());
        }
        if matches!(m, Minps | Maxps | Minpd | Maxpd) {
            if matches!(m, Minps | Minpd) {
                self.emit(0x6ea0e422 | ty); // fcmgt v2, v1, v0 (v1 > v0 => v0 < v1)
            } else {
                self.emit(0x6ea1e402 | ty); // fcmgt v2, v0, v1 (v0 > v1)
            }
            // Select v0 where mask v2 is 1, else v1: v1 ^ ((v0 ^ v1) & v2) (max 2 live vectors for v2 lower)
            self.emit(0x6e211c00); // eor v0, v0, v1
            self.emit(0x4e221c00); // and v0, v0, v2
            self.emit(0x6e211c00); // eor v0, v0, v1
            self.vstore(0, STATE, o, 128);
            return Ok(());
        }
        if matches!(m, Haddps | Hsubps | Haddpd | Hsubpd | Addsubps | Addsubpd) {
            let (op_lhs, op_rhs) = if matches!(m, Haddps | Hsubps) {
                self.emit(0x4e811802); // uzp1 v2.4s, v0.4s, v1.4s
                self.emit(0x4e815803); // uzp2 v3.4s, v0.4s, v1.4s
                (2u32, 3u32)
            } else if matches!(m, Haddpd | Hsubpd) {
                self.emit(0x4ec11802); // uzp1 v2.2d, v0.2d, v1.2d
                self.emit(0x4ec15803); // uzp2 v3.2d, v0.2d, v1.2d
                (2u32, 3u32)
            } else {
                // Addsubps / Addsubpd: negate even lanes of v1, then fadd!
                if double {
                    self.imm(4, 1u64 << 63);
                    self.emit(0x4f00e403); // movi v3.16b, #0
                    self.emit(0x4e081c83); // ins v3.d[0], x4
                } else {
                    self.imm(4, 0x8000_0000u64);
                    self.emit(0x4e080c83); // dup v3.2d, x4 -> [0x80000000, 0, 0x80000000, 0]
                }
                self.emit(0x6e231c21); // eor v1.16b, v1.16b, v3.16b
                self.emit(0x4ea01c02); // mov v2, v0
                self.emit(0x4ea11c23); // mov v3, v1
                (2u32, 3u32)
            };
            let is_sub = matches!(m, Hsubps | Hsubpd);
            self.emit(0x4ea01c00 | (op_lhs << 16) | (op_lhs << 5) | 2);
            self.emit(0x4ea01c00 | (op_rhs << 16) | (op_rhs << 5) | 1);
            self.emit(ty | if is_sub { 0x4ea1d440 } else { 0x4e21d440 }); // fsub/fadd v0, v2, v1
            self.indefinite_nan(double, false);
            self.vstore(0, STATE, o, 128);
            return Ok(());
        }
        let sqrt = matches!(m, Sqrtss | Sqrtsd | Sqrtps | Sqrtpd);
        if !sqrt {
            self.emit(0x4ea01c02)
        } // preserve operand one in v2
        self.emit(
            ty | match m {
                Addss | Addsd => 0x1e212800,
                Subss | Subsd => 0x1e213800,
                Mulss | Mulsd => 0x1e210800,
                Divss | Divsd => 0x1e211800,
                Sqrtss | Sqrtsd => 0x1e21c020,
                Addps | Addpd => 0x4e21d400,
                Subps | Subpd => 0x4ea1d400,
                Mulps | Mulpd => 0x6e21dc00,
                Divps | Divpd => 0x6e21fc00,
                Sqrtps | Sqrtpd => 0x6ea1f820,
                _ => return Err(()),
            },
        );
        self.indefinite_nan(double, sqrt);
        self.vstore(0, STATE, o, w);
        Ok(())
    }
    // SSE generates a negative indefinite NaN for invalid arithmetic, whereas
    // Arm generates a positive default NaN. Propagated NaNs keep their sign
    // and payload. Use integer comparisons to classify each lane independently.
    fn indefinite_nan(&mut self, double: bool, sqrt: bool) {
        self.emit(0xd53b4425);
        self.bit(5, 5, 0);
        self.zero(5);
        let valid = self.branch(EQ);
        let ty = u32::from(double) << 22;
        let dup = if double { 0x4e080c83 } else { 0x4e040c83 };
        self.imm(
            4,
            if double {
                f64::INFINITY.to_bits()
            } else {
                f32::INFINITY.to_bits() as u64
            },
        );
        self.emit(dup);
        self.emit(0x4ea0f804 | ty);
        self.emit(0x6ea33484 | ty); // v4 = abs(result) > infinity
        self.emit(0x4ea0f825 | ty);
        self.emit(0x6ea334a5 | ty); // v5 = isnan(rhs)
        self.emit(0x4e651c84); // BIC rhs NaNs
        if !sqrt {
            self.emit(0x4ea0f846 | ty);
            self.emit(0x6ea334c6 | ty); // v6 = isnan(lhs)
            self.emit(0x4e661c84);
            // Prefer a quietened first operand over a signalling second operand.
            self.imm(4, if double { 1 << 51 } else { 1 << 22 });
            self.emit(dup);
            self.emit(0x4ea31c42);
            self.emit(0x6ea61c40)
        }
        self.emit(0x4f3f5484 | ty);
        self.emit(0x4ea41c00);
        self.patch(valid)
    }
}
