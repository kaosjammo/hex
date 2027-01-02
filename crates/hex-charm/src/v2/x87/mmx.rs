//! MMX uses physical x87 registers even with a non-zero TOP. A read
//! makes every slot occupied. A write also replaces the sign and exponent
//! of its destination. On the reference Ryzen only MASKMOVQ transitions before a store fault.
use super::*;
use hex_spell::arm64::{LO, ZR};
mod convert;
pub(super) use convert::exact;

pub(crate) fn handles_mmx(i: &I) -> bool {
    if convert::handles(i.mnemonic()) {
        return true;
    }
    if !(i.op0_register().is_mm() || i.op1_register().is_mm()) {
        return false;
    }
    matches!(
        i.mnemonic(),
        Movd | Movq | Movq2dq | Movdq2q | Movntq | Maskmovq
    ) || packed(i.mnemonic()).is_some()
}

pub(super) fn execute(a: &mut Asm, i: &I, ctx: EmitCtx) {
    let dst = i.op0_register();
    // CVTPI2PS/PD from memory touches no MMX register on the reference
    // Ryzen. Both the pending x87 check and the tag transition are absent.
    let transition = dst.is_mm() || i.op1_register().is_mm();
    if transition {
        check_pending(a);
    }
    if i.mnemonic() == Maskmovq {
        enter_mmx(a, dst);
        masked_store(a, i, ctx);
        return;
    }
    if convert::handles(i.mnemonic()) {
        convert::emit_conversion(a, i, ctx, transition);
        if !transition {
            return;
        }
    } else if let Some(op) = packed(i.mnemonic()) {
        arithmetic(a, i, ctx, op);
    } else {
        transfer(a, i, ctx);
    }
    enter_mmx(a, dst);
}

fn enter_mmx(a: &mut Asm, dst: iced_x86::Register) {
    // The tag word immediately follows SW. Only the written register
    // gets exponent 0xffff (special tag). Any other empty slot must
    // have its stale payload classified before it becomes visible.
    a.ldur(T2, 17, off::FPU_SW as i32, 32);
    if dst.is_mm() {
        a.imm(T3, 0xffff);
        a.str_uimm(T3, 17, off::X87_ST + 64 + 2 * dst.number(), 16);
        a.imm(T3, 2);
        a.insert(T2, T3, 16 + 2 * dst.number() as u32, 2);
    }
    a.emit(0x8a49_0527); // and x7,x9,x9,lsr #1
    a.imm(T3, 0x5555_0000);
    a.and(T1, T1, T3);
    let reclassify = a.cbnz(T1, 32);
    a.insert(T2, ZR, 11, 3);
    a.stur(T2, 17, off::FPU_SW as i32, 32);
    let done = a.b_uncond();
    a.patch(reclassify);
    call(a, Movq2dq as u64);
    a.patch(done);
}

// For a split store the Ryzen reports the first inaccessible byte.
// Probe both pages before writing any selected byte. In the single-page
// case the store itself checks the base, unless MASKMOVQ skips lane 0.
fn probe_stream(a: &mut Asm, ctx: EmitCtx, masked: bool) {
    a.add_imm(T2, EA, 7, false, 64, false);
    a.xor(T3, EA, T2);
    let local = a.tbz(T3, 12);
    image::probe_byte(a, ctx, EA);
    a.insert(T2, ZR, 0, 12);
    image::probe_byte(a, ctx, T2);
    if masked {
        let done = a.b_uncond();
        a.patch(local);
        let first = a.tbnz(T1, 7);
        image::probe_byte(a, ctx, EA);
        a.patch(first);
        a.patch(done);
    } else {
        a.patch(local);
    }
}

// The mask is the sign bit of each byte. Even an empty mask requires
// write access on the tested Ryzen. Avoid read/merge/write on partial
// masks so a concurrent change to a disabled lane cannot be lost.
fn masked_store(a: &mut Asm, i: &I, ctx: EmitCtx) {
    let di = emit::gpr(iced_x86::Register::RDI);
    if i.op0_kind() == OpKind::MemorySegEDI {
        a.bits(EA, di, 0, 32);
    } else {
        a.mov(EA, di);
    }
    emit::add_segment(a, EA, i.segment_prefix(), ctx);
    if emit::is_ordered_mem(i, ctx) {
        a.emit(DMB);
    }
    a.ldr_uimm(T1, 17, off::X87_ST + 8 * i.op2_register().number(), 64);
    probe_stream(a, ctx, true);
    a.imm(T3, 0x8080_8080_8080_8080);
    a.and(T1, T1, T3);
    let empty = a.cbz(T1, 64);
    a.ldr_uimm(T2, 17, off::X87_ST + 8 * i.op1_register().number(), 64);
    a.xor(T3, T1, T3);
    let partial = a.cbnz(T3, 64);
    a.str_uimm(T2, EA, 0, 64);
    let full = a.b_uncond();
    a.patch(partial);
    for lane in 0..8 {
        let skip = a.tbz(T1, 8 * lane + 7);
        if lane == 0 {
            a.str_uimm(T2, EA, 0, 8);
        } else {
            a.lsr_imm(T3, T2, 8 * lane, 64);
            a.str_uimm(T3, EA, lane as usize, 8);
        }
        a.patch(skip);
    }
    a.patch(full);
    a.patch(empty);
}

fn transfer(a: &mut Asm, i: &I, ctx: EmitCtx) {
    let (dst, src) = (i.op0_register(), i.op1_register());
    let w = if i.mnemonic() == Movd { 32 } else { 64 };
    let memory = i.op0_kind() == OpKind::Memory || i.op1_kind() == OpKind::Memory;
    let addr = memory.then(|| emit::mem_addr(a, i, w, ctx));
    let ordered = emit::is_ordered_mem(i, ctx);
    if src.is_mm() {
        a.ldr_uimm(T1, 17, off::X87_ST + 8 * src.number(), w);
    } else if src.is_xmm() {
        if let Some(reg) = emit::xmm_host(src, ctx.xmm_remap) {
            a.emit(0x9e660000 | reg << 5 | T1);
        } else {
            a.ldr_uimm(T1, 17, off::xmm(src.number()), 64);
        }
    } else if src.is_gpr() {
        a.op(
            if w == 32 { 0x2a000000 } else { 0xaa000000 },
            T1,
            hex_spell::arm64::ZR,
            emit::gpr(src),
        );
    } else {
        emit::emit_load(a, T1, addr.unwrap(), w, ordered, ctx);
    }
    if i.mnemonic() == Movntq {
        let base = emit::addr_to_reg(a, addr.unwrap(), w);
        if base != EA {
            a.mov(EA, base);
        }
        if ordered {
            a.emit(DMB);
        }
        probe_stream(a, ctx, false);
        a.str_uimm(T1, EA, 0, 64);
    } else if dst.is_mm() {
        a.str_uimm(T1, 17, off::X87_ST + 8 * dst.number(), 64);
    } else if dst.is_xmm() {
        if let Some(reg) = emit::xmm_host(dst, ctx.xmm_remap) {
            a.emit(0x9e670000 | T1 << 5 | reg);
        } else {
            a.str_uimm(T1, 17, off::xmm(dst.number()), 64);
            a.str_uimm(hex_spell::arm64::ZR, 17, off::xmm(dst.number()) + 8, 64);
        }
    } else if dst.is_gpr() {
        a.mov(emit::gpr(dst), T1);
    } else {
        emit::emit_store(a, T1, addr.unwrap(), w, ordered, ctx);
    }
}

// All vector encodings below use D14 for the old destination and D15 for
// the source. The upper halves are scratch. A saturating NEON operation
// can set FPSR.QC, which is not part of the guest MMX result.
enum Packed {
    Binary(u32),
    Saturate(u32),
    Narrow(u32),
    Shift(u32),
    Product,
    Distance,
    Shuffle,
    Extract,
    Insert,
    Mask,
    // SSSE3 MMX operations (all 16 MMX SSSE3 opcodes)
    PshufbMmx,
    PabsMmx(u32),
    PhsubAddMmx,
    PsignMmx(u32),
    PmulhrswMmx,
    PmaddubswMmx,
    PalignrMmx,
}

fn packed(m: Mnemonic) -> Option<Packed> {
    use Packed::*;
    let lane = match m {
        Paddw | Psubw | Paddsw | Paddusw | Psubsw | Psubusw | Pcmpeqw | Pcmpgtw | Punpcklwd
        | Punpckhwd | Pavgw => 1 << 22,
        Paddd | Psubd | Pcmpeqd | Pcmpgtd | Punpckldq | Punpckhdq => 2 << 22,
        _ => 0,
    };
    Some(match m {
        Paddb | Paddw | Paddd => Binary(0x0e2f85ce | lane),
        Psubb | Psubw | Psubd => Binary(0x2e2f85ce | lane),
        Paddq => Binary(0x5eef85ce),
        Psubq => Binary(0x7eef85ce),
        Paddsb | Paddsw => Saturate(0x0e2f0dce | lane),
        Paddusb | Paddusw => Saturate(0x2e2f0dce | lane),
        Psubsb | Psubsw => Saturate(0x0e2f2dce | lane),
        Psubusb | Psubusw => Saturate(0x2e2f2dce | lane),
        Packsswb => Narrow(0x0e2149ce),
        Packuswb => Narrow(0x2e2129ce),
        Packssdw => Narrow(0x0e6149ce),
        Pcmpeqb | Pcmpeqw | Pcmpeqd => Binary(0x2e2f8dce | lane),
        Pcmpgtb | Pcmpgtw | Pcmpgtd => Binary(0x0e2f35ce | lane),
        Punpcklbw | Punpcklwd | Punpckldq => Binary(0x0e0f39ce | lane),
        Punpckhbw | Punpckhwd | Punpckhdq => Binary(0x0e0f79ce | lane),
        Pand => Binary(0x0e2f1dce),
        Pandn => Binary(0x0e6e1dee), // bic with operands reversed
        Por => Binary(0x0eaf1dce),
        Pxor => Binary(0x2e2f1dce),
        Pmullw => Binary(0x0e6f9dce),
        Pmuludq => Binary(0x2eafc1ce),
        Pmulhw | Pmulhuw | Pmaddwd => Product,
        Psadbw => Distance,
        Pminsw => Binary(0x0e6f6dce),
        Pmaxsw => Binary(0x0e6f65ce),
        Pminub => Binary(0x2e2f6dce),
        Pmaxub => Binary(0x2e2f65ce),
        Pavgb | Pavgw => Binary(0x2e2f15ce | lane),
        Psllw | Psrlw | Psraw => Shift(16),
        Pslld | Psrld | Psrad => Shift(32),
        Psllq | Psrlq => Shift(64),
        Pshufw => Shuffle,
        Pextrw => Extract,
        Pinsrw => Insert,
        Pmovmskb => Mask,
        // SSSE3 MMX
        Pshufb => PshufbMmx,
        Pabsb => PabsMmx(0),
        Pabsw => PabsMmx(1 << 22),
        Pabsd => PabsMmx(2 << 22),
        Phaddw => Binary(0x0e6fbdce), // addp v14.4h, v14.4h, v15.4h
        Phaddd => Binary(0x0eafbdce), // addp v14.2s, v14.2s, v15.2s
        Phaddsw | Phsubw | Phsubd | Phsubsw => PhsubAddMmx,
        Psignb => PsignMmx(0),
        Psignw => PsignMmx(1 << 22),
        Psignd => PsignMmx(2 << 22),
        Pmulhrsw => PmulhrswMmx,
        Pmaddubsw => PmaddubswMmx,
        Palignr => PalignrMmx,
        _ => return None,
    })
}

fn arithmetic(a: &mut Asm, i: &I, ctx: EmitCtx, op: Packed) {
    use Packed::*;
    let m = i.mnemonic();
    let src = i.op1_register();
    let dst = i.op0_register();
    let offset = off::X87_ST + 8 * dst.number();
    // The low unpack instructions read just 32 bits from memory.
    if i.op1_kind() == OpKind::Memory {
        let w = (8 * i.memory_size().size()) as u32;
        let addr = emit::mem_addr(a, i, w, ctx);
        emit::emit_load(a, T1, addr, w, emit::is_ordered_mem(i, ctx), ctx);
    } else if i.op1_kind() == OpKind::Immediate8 {
        a.imm(T1, u64::from(i.immediate8()));
    } else if src.is_gpr() {
        a.mov(T1, emit::gpr(src));
    } else {
        a.ldr_uimm(T1, 17, off::X87_ST + 8 * src.number(), 64);
    }
    match op {
        Extract => {
            a.bits(emit::gpr(dst), T1, u32::from(i.immediate8() & 3) * 16, 16);
            return;
        }
        Insert => {
            a.ldr_uimm(T2, 17, offset, 64);
            a.insert(T2, T1, u32::from(i.immediate8() & 3) * 16, 16);
            a.str_uimm(T2, 17, offset, 64);
            return;
        }
        Mask => {
            // Keep one bit per byte. The high byte of the product has
            // input bit 7 in bit zero through input bit 63 in bit seven.
            a.shr(T1, T1, 7);
            a.imm(T2, 0x0101010101010101);
            a.and(T1, T1, T2);
            a.imm(T2, 0x0102040810204080);
            a.op(0x9b007c00, T1, T1, T2);
            a.shr(emit::gpr(dst), T1, 56);
            return;
        }
        Shift(w) => {
            // x86 examines the entire unsigned count. NEON examines a
            // signed low byte, so clamp before negating right shifts.
            a.imm(T2, u64::from(w));
            a.cmp(T1, T2);
            a.select(T1, T1, T2, LO);
            if !matches!(m, Psllw | Pslld | Psllq) {
                a.sub(T1, ZR, T1);
            }
            a.emit(match w {
                16 => 0x0e020cef, // dup v15.4h,w7
                32 => 0x0e040cef, // dup v15.2s,w7
                _ => 0x9e6700ef,  // fmov d15,x7
            });
        }
        _ => a.emit(0x9e6700ef), // fmov d15,x7
    }
    a.vldr_uimm(14, 17, offset, 64);
    match op {
        Binary(insn) => a.emit(insn),
        Saturate(insn) | Narrow(insn) => {
            if matches!(op, Narrow(_)) {
                a.emit(0x6e1805ee); // ins v14.d[1],v15.d[0]
            }
            a.emit(0xd53b442a); // mrs x10,fpsr
            a.emit(insn);
            a.emit(0xd51b442a); // msr fpsr,x10
        }
        Shift(64) => a.emit(0x7eef45ce),
        Shift(w) => {
            let signed = matches!(m, Psraw | Psrad);
            let base = if signed { 0x0e6f45ce } else { 0x2e6f45ce };
            a.emit(if w == 16 { base } else { base + (1 << 22) });
        }
        Product => {
            a.emit(if m == Pmulhuw { 0x2e6fc1ce } else { 0x0e6fc1ce }); // umull or smull
            a.emit(if m == Pmaddwd { 0x4eaebdce } else { 0x0f1085ce }); // addp or shrn
        }
        Distance => {
            a.emit(0x2e2f71ce); // uabdl v14.8h,v14.8b,v15.8b
            a.emit(0x4e71b9ce); // addv h14,v14.8h
        }
        Shuffle => {
            let mut indices = 0;
            for j in 0..4 {
                let byte = u64::from(i.immediate8() >> (2 * j) & 3) * 2;
                indices |= (byte | ((byte + 1) << 8)) << (16 * j);
            }
            a.imm(T1, indices);
            a.emit(0x9e6700ee); // fmov d14,x7
            a.emit(0x0e0e01ee); // tbl v14.8b,{v15.16b},v14.8b
        }
        PshufbMmx => {
            // MMX PSHUFB uses bits [2:0] as 0..7 index and bit 7 to zero.
            a.imm(T2, 0x8787_8787_8787_8787);
            a.and(T1, T1, T2);
            a.emit(0x9e67_00ef); // fmov d15, x7
            a.emit(0x0e0f_01ce); // tbl v14.8b, {v14.16b}, v15.8b
        }
        PabsMmx(lane) => {
            a.emit(0x0e20_b9ee | lane); // abs v14.{8b,4h,2s}, v15.{8b,4h,2s}
        }
        PhsubAddMmx => {
            a.emit(0x6e18_05ee); // ins v14.d[1], v15.d[0] -> [dst, src]
            if m == Phsubd {
                a.emit(0x4e8e_19cf); // uzp1 v15.4s, v14.4s, v14.4s -> [a0, b0, ...]
                a.emit(0x4e8e_59ce); // uzp2 v14.4s, v14.4s, v14.4s -> [a1, b1, ...]
                a.emit(0x2eae_85ee); // sub v14.2s, v15.2s, v14.2s
            } else {
                a.emit(0x4e4e_19cf); // uzp1 v15.8h, v14.8h, v14.8h -> [a0, a2, b0, b2, ...]
                a.emit(0x4e4e_59ce); // uzp2 v14.8h, v14.8h, v14.8h -> [a1, a3, b1, b3, ...]
                if m == Phsubw {
                    a.emit(0x2e6e_85ee); // sub v14.4h, v15.4h, v14.4h
                } else {
                    let insn = if m == Phaddsw { 0x0e6e_0dee } else { 0x0e6e_2dee }; // sqadd / sqsub .4h
                    a.emit(0xd53b_442a); // mrs x10, fpsr
                    a.emit(insn);
                    a.emit(0xd51b_442a); // msr fpsr, x10
                }
            }
        }
        PsignMmx(lane) => {
            // d15 = src (also still in T1/x7), d14 = dst.
            // Two's complement negate-if-mask: (x ^ mask) - mask.
            a.emit(0x0e2f_8def | lane); // cmtst d15, d15, d15 (src != 0)
            a.emit(0x0e2f_1dce); // and d14, d14, d15 (zero where src == 0)
            a.emit(0x9e67_00ef); // fmov d15, x7 (restore src)
            a.emit(0x0e20_a9ef | lane); // cmlt d15, d15, #0 (src < 0)
            a.emit(0x2e2f_1dce); // eor d14, d14, d15
            a.emit(0x2e2f_85ce | lane); // sub d14, d14, d15
        }
        PmulhrswMmx => {
            // Exact widening smull + add #0x4000 + shrn #15 (wraps (-32768)*(-32768) -> -32768).
            a.emit(0x0e6f_c1ce); // smull v14.4s, v14.4h, v15.4h
            a.imm(T2, 0x4000);
            a.emit(0x4e04_0d2f); // dup v15.4s, w9 (#0x4000)
            a.emit(0x4eaf_85ce); // add v14.4s, v14.4s, v15.4s
            a.emit(0x0f11_85ce); // shrn v14.4h, v14.4s, #15
        }
        PmaddubswMmx => {
            a.emit(0x2f08_a5ce); // uxtl v14.8h, v14.8b (unsigned dst)
            a.emit(0x0f08_a5ef); // sxtl v15.8h, v15.8b (signed src)
            a.emit(0x4e6f_9dce); // mul v14.8h, v14.8h, v15.8h
            a.emit(0x4e4e_19cf); // uzp1 v15.8h, v14.8h, v14.8h -> [p0, p2, p4, p6, ...]
            a.emit(0x4e4e_59ce); // uzp2 v14.8h, v14.8h, v14.8h -> [p1, p3, p5, p7, ...]
            a.emit(0xd53b_442a); // mrs x10, fpsr
            a.emit(0x0e6e_0dee); // sqadd v14.4h, v15.4h, v14.4h
            a.emit(0xd51b_442a); // msr fpsr, x10
        }
        PalignrMmx => {
            let imm = i.immediate8() as u32;
            if imm == 0 {
                a.emit(0x0eaf_1dee); // mov v14.8b, v15.8b
            } else if imm < 8 {
                a.emit(0x2e00_0000 | (14 << 16) | (imm << 11) | (15 << 5) | 14); // ext v14.8b, v15.8b, v14.8b, #imm
            } else if imm == 8 {
                // d14 unchanged
            } else if imm < 16 {
                a.emit(0x0f00_e40f); // movi v15.8b, #0
                a.emit(0x2e00_0000 | (15 << 16) | ((imm - 8) << 11) | (14 << 5) | 14); // ext v14.8b, v14.8b, v15.8b, #(imm-8)
            } else {
                a.emit(0x0f00_e40e); // movi v14.8b, #0
            }
        }
        Extract | Insert | Mask => unreachable!(),
    }
    a.vstr_uimm(14, 17, offset, 64);
}
