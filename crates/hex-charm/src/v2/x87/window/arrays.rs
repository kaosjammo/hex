//! Positive indexed reductions with a live binary80 accumulator.
//! Only the branch back to this instruction can carry a non-zero D14.
//! Every iteration still reads each operand and publishes both MMX aliases.
use super::*;

pub(in crate::v2) fn indexed(i: &I) -> bool {
    i.op0_kind() == OpKind::Memory
        && i.memory_size().size() == 8
        && i.memory_base().is_gpr64()
        && i.memory_index().is_gpr64()
        && i.memory_index_scale() == 8
        && i.segment_prefix() == R::None
        && i.memory_segment() == R::DS
        && i.memory_displacement64() & 7 == 0
}

fn load(a: &mut Asm, i: &I, ctx: EmitCtx) {
    let addr = emit::mem_addr(a, i, 64, ctx);
    let base = emit::addr_to_reg(a, addr, 64);
    if base != EA {
        a.mov(EA, base);
    }
    emit::emit_load(a, T1, emit::Addr::Base(EA), 64, true, ctx);
}

// With e in [-12,13], x is a multiple of 2^-12 iff the low
// 52-e-12 bits are clear. Shifting the encoding left by e+24
// discards the sign and exponent as well as all retained bits.
fn check_input(a: &mut Asm) -> [usize; 2] {
    a.shr(T2, T1, 52);
    a.sub_imm(T2, T2, 1011, false, 64, false);
    a.sub_imm(ZR, T2, 26, false, 64, true);
    let outside = a.branch(hex_spell::arm64::HS);
    a.add_imm(T2, T2, 12, false, 64, false);
    a.op(0x9ac02000, T2, T1, T2); // lslv
    [outside, a.cbnz(T2, 64)]
}

// Restore the proof after ordinary evaluation. Require a canonical,
// positive accumulator below 2^28 with no fraction below 2^-24.
// The dynamic left shift is e+25 for the explicit 64-bit significand.
fn seed(a: &mut Asm) {
    a.emit(0x9e6703ee); // fmov d14,xzr
    a.ldr_uimm(T2, 17, off::FPU_CW, 64);
    a.imm(T3, 0xffff_ba80_023f);
    a.and(T2, T2, T3);
    a.imm(T3, 0x3fff_3800_023f);
    a.xor(T2, T2, T3);
    let env = a.cbnz(T2, 64);
    a.ldr_uimm(T2, 17, off::X87_ST + 78, 16);
    a.imm(T3, 16383 - 24);
    a.sub(T2, T2, T3);
    a.sub_imm(ZR, T2, 52, false, 64, true);
    let range = a.branch(hex_spell::arm64::HS);
    a.ldr_uimm(T1, 17, off::X87_ST + 56, 64);
    let unnormal = a.tbz(T1, 63);
    a.add_imm(T3, T2, 1, false, 64, false);
    a.op(0x9ac02000, T3, T1, T3);
    let fraction = a.cbnz(T3, 64);
    a.shr(T1, T1, 11);
    a.add_imm(T2, T2, 999, false, 64, false);
    a.insert(T1, T2, 52, 12);
    a.emit(0x9e6700ee); // fmov d14,x7
    for at in [env, range, unnormal, fraction] {
        a.patch(at);
    }
}

pub(super) fn reduction(
    a: &mut Asm,
    seq: &[I],
    fop: impl Fn(usize) -> u16,
    can_fuse: impl Fn(usize) -> bool,
    ctx: EmitCtx,
    map: &mut alloc::vec::Vec<(u32, u64, u8)>,
) -> Option<Window> {
    let product = seq[0].mnemonic() == Fld;
    let n = if product { 3 } else { 1 };
    let branch = seq.get(n + 1)?;
    let count = &seq[n];
    if !matches!(seq[0].mnemonic(), Fld | Fadd)
        || !matches!(count.mnemonic(), Dec | Inc)
        || count.op0_kind() != OpKind::Register
        || count.op0_register() != seq[0].memory_index()
        || branch.mnemonic() != Jne
        || branch.near_branch_target() != seq[0].ip()
        || !(1..=n + 1).all(can_fuse)
    {
        return None;
    }
    let dot = product && indexed(&seq[1]);
    if product
        && (seq[1].mnemonic() != Fmul
            || seq[2].mnemonic() != Faddp
            || seq[2].op0_register() != R::ST1
            || seq[2].op1_register() != R::ST0
            || (!dot && (seq[1].op0_register() != R::ST0 || seq[1].op1_register() != R::ST0)))
    {
        return None;
    }
    let ctx = EmitCtx {
        ea: EaCache::None,
        ea_extra_ok: false,
        order_memory: true,
        ..ctx
    };
    let mut boundary =
        |a: &Asm, j: usize| map.push(((a.pos() * 4) as u32, seq[j].ip(), seq[j].len() as u8));
    emit::emit_flush_lazy(a);
    let initial = a.b_uncond();
    let entry = a.pos();
    a.emit(0x9e6601c9); // fmov x9,d14
    let invalid = a.cbz(T2, 64);
    boundary(a, 0);
    load(a, &seq[0], ctx);
    let first = check_input(a);
    a.emit(0x9e6700ef); // fmov d15,x7
    let second = if dot {
        // The next ordered load may fault. Publish FLD and its exact
        // location first so a retry needs neither memory nor SIMD replay.
        save_slot(a, T1, 6, false);
        a.ldr_uimm(T2, 17, off::FPU_SW, 16);
        a.sub_imm(T2, T2, 0x800, false, 64, false);
        a.imm(T3, 0x0fff);
        a.insert(T2, T3, 16, 16);
        a.stur(T2, 17, off::FPU_SW as i32, 32);
        record(a, &seq[0], ctx, fop(0));
        boundary(a, 1);
        load(a, &seq[1], ctx);
        let misses = check_input(a);
        a.emit(0x9e6601c6); // fmov x6,d14
        a.emit(0x9e6700ee); // fmov d14,x7
        a.emit(0x1e6e09ef); // fmul d15,d15,d14
        a.emit(0x9e6700ce); // fmov d14,x6
        a.ldr_uimm(T2, 17, off::FPU_SW, 16);
        a.add_imm(T2, T2, 0x800, false, 64, false);
        a.imm(T3, 0x3fff);
        a.insert(T2, T3, 16, 16);
        a.stur(T2, 17, off::FPU_SW as i32, 32);
        Some(misses)
    } else {
        if product {
            a.emit(0x1e6f09ef);
        } // fmul d15,d15,d15
        None
    };
    // Both terms are multiples of 2^-24 below 2^28. The sum below
    // 2^29 needs at most 53 bits, so both operations are exact.
    a.emit(0x1e6f29ce); // fadd d14,d14,d15
    if product {
        a.emit(0x9e6601e7); // fmov x7,d15
        save_slot(a, T1, 6, false);
    }
    a.emit(0x9e6601c7); // fmov x7,d14
    save_slot(a, T1, 7, false);
    a.str_uimm(EA, 17, off::X87_DP, 64);
    if dot {
        record(a, &seq[2], ctx, fop(2));
    }
    a.shr(T2, T1, 52);
    a.sub_imm(ZR, T2, 1051, false, 64, true);
    let done = a.branch(hex_spell::arm64::LO);
    a.emit(0x9e6703ee); // fmov d14,xzr
    let limit = a.b_uncond();

    // A miss after a read uses the captured bits in x7. A miss before
    // a read performs the ordinary pending exception check first.
    a.patch(initial);
    a.patch(invalid);
    boundary(a, 0);
    check_pending(a);
    load(a, &seq[0], ctx);
    for at in first {
        a.patch(at);
    }
    call(a, descriptor(&seq[0]));
    record(a, &seq[0], ctx, fop(0));
    if let Some(misses) = second {
        boundary(a, 1);
        check_pending(a);
        load(a, &seq[1], ctx);
        for at in misses {
            a.patch(at);
        }
        call(a, descriptor(&seq[1]));
        record(a, &seq[1], ctx, fop(1));
    } else if product {
        boundary(a, 1);
        single(a, &seq[1], ctx, fop(1));
    }
    if product {
        boundary(a, 2);
        single(a, &seq[2], ctx, fop(2));
    }
    seed(a);
    a.patch(done);
    a.patch(limit);
    Some(Window {
        consumed: n,
        repeat: Some((n + 1, entry)),
    })
}
