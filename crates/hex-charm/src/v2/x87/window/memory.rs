//! Expressions with a memory arithmetic operand or a single square root.
use super::*;

// A single FLD, memory arithmetic or FSQRT, then FSTP. The fast
// expression writes only the popped ST(0) payload. On a fault the
// original operands are still in x6 and x7. An unmasked environment
// follows the ordinary instruction path before either guest load.
pub(super) fn memory_window(
    a: &mut Asm,
    seq: &[I],
    fop: impl Fn(usize) -> u16,
    can_fuse: impl Fn(usize) -> bool,
    ctx: EmitCtx,
    map: &mut alloc::vec::Vec<(u32, u64, u8)>,
    recipes: &mut alloc::vec::Vec<(u32, hex_state::FlagRecipe)>,
) -> Option<Window> {
    let kind = match seq[1].mnemonic() {
        Fadd => MEM_ADD,
        Fsub => MEM_SUB,
        Fmul => MEM_MUL,
        Fdiv => MEM_DIV,
        Fsqrt => MEM_ROOT,
        _ => return None,
    };
    let root = kind == MEM_ROOT;
    if (!root && !stack_double(&seq[1]))
        || seq[2].mnemonic() != Fstp
        || !stack_double(&seq[2])
        || !can_fuse(1)
        || !can_fuse(2)
    {
        return None;
    }
    let disp = |j: usize| seq[j].memory_displacement64() as usize;
    let boundary = |a: &Asm, map: &mut alloc::vec::Vec<_>, j: usize| {
        map.push(((a.pos() * 4) as u32, seq[j].ip(), seq[j].len() as u8))
    };
    let meta = |j: usize| {
        let prev = j - 1;
        let last = if root { 0 } else { prev };
        u64::from(fop(prev)) | (seq[prev].len() as u64) << 11 | ((disp(last) as u64 >> 3) << 15)
    };
    boundary(a, map, 0);
    let unaligned = unaligned_stack(a);
    a.ldr_uimm(T2, 17, off::FPU_CW, 64);
    a.imm(T3, 0xffff_0000_027f);
    a.xor(T2, T2, T3);
    a.insert(T2, ZR, 21, 1); // allow sticky PE
    let slow_env = a.cbnz(T2, 64);
    a.ldr_uimm(T2, 17, off::MXCSR, 32);
    a.bits(T2, T2, 13, 2);
    let slow_round = a.cbnz(T2, 32);
    a.ldr_uimm(T0, 15, disp(0), 64);
    if !root {
        boundary(a, map, 1);
        recipes.push(((a.pos() * 4) as u32, register_recipe(meta(1), FIRST_LOAD)));
        a.ldr_uimm(T1, 15, disp(1), 64);
    }

    let op = match kind {
        MEM_ADD => 0x1e602800 | 15 << 16,
        MEM_SUB => 0x1e603800 | 15 << 16,
        MEM_MUL => 0x1e600800 | 15 << 16,
        MEM_DIV => 0x1e601800 | 15 << 16,
        _ => 0x1e61c000,
    };
    // Every positive normal power of four has an exact binary64
    // square root. Halve the unbiased exponent directly.
    let power = root.then(|| {
        a.bits(T2, T0, 0, 53);
        a.imm(T3, 1 << 52);
        a.xor(T2, T2, T3);
        let other = a.cbnz(T2, 64);
        a.shr(T2, T0, 52);
        a.sub_imm(ZR, T2, 2047, false, 32, true);
        let special = a.branch(hex_spell::arm64::HS);
        a.imm(T2, 1023 << 52);
        a.add(EA, T0, T2);
        a.shr(EA, EA, 1);
        let done = a.b_uncond();
        a.patch(other);
        a.patch(special);
        done
    });
    let mut replay = alloc::vec::Vec::new();
    a.ldr_uimm(T2, 17, off::FPU_SW, 16);
    let sticky = a.tbnz(T2, 5);
    // A clear PE requires proof of exactness. Restrict both operands
    // to 21 bits and the sum to a span of at most 52 before carry.
    let exact = if matches!(kind, MEM_ADD | MEM_SUB | MEM_MUL) {
        a.imm(T3, 768 << 20);
        replay.push(guard_input(a, T0));
        replay.push(guard_input(a, T1));
        if kind != MEM_MUL {
            a.bits(T2, T0, 52, 11);
            a.bits(T3, T1, 52, 11);
            a.sub(T2, T2, T3);
            a.add_imm(T2, T2, 31, false, 64, false);
            a.sub_imm(ZR, T2, 63, false, 64, true);
            replay.push(a.branch(hex_spell::arm64::HS));
        }
        a.emit(0x9e670000 | T0 << 5 | 14);
        a.emit(0x9e670000 | T1 << 5 | 15);
        a.emit(op | 14 << 5 | 14);
        Some(a.b_uncond())
    } else {
        replay.push(a.b_uncond());
        None
    };
    a.patch(sticky);
    // Biased exponents 768..1279 keep the sum, product, quotient
    // and even a one-bit cancellation residual normal in binary64.
    for &reg in if root { &[T0][..] } else { &[T0, T1][..] } {
        a.bits(T2, reg, 52, if root { 12 } else { 11 });
        a.sub_imm(T2, T2, 768, false, 32, false);
        a.shr(T2, T2, 9);
        replay.push(a.cbnz(T2, 32));
    }
    a.emit(0x9e670000 | T0 << 5 | 14);
    if !root {
        a.emit(0x9e670000 | T1 << 5 | 15);
    }
    a.emit(0xd53b4420 | T2); // save FPSR
    a.emit(op | 14 << 5 | 14);
    a.emit(0xd51b4420 | T2);
    if let Some(site) = exact {
        a.patch(site);
    }
    a.emit(0x9e660000 | 14 << 5 | EA);
    if matches!(kind, MEM_ADD | MEM_SUB) {
        a.shl(T2, EA, 1);
        replay.push(a.cbz(T2, 64));
    }
    if let Some(site) = power {
        a.patch(site);
    }
    boundary(a, map, 2);
    recipes.push(((a.pos() * 4) as u32, register_recipe(meta(2), kind)));
    a.str_uimm(EA, 15, disp(2), 64);
    save_slot(a, EA, 7, true);
    let fast = a.b_uncond();

    // Reuse the captured operands. The helper leaves a pre-store
    // stack in the frame, with pop and flags staged until STR succeeds.
    for site in replay {
        a.patch(site)
    }
    if !root {
        a.mov(T2, T1);
    }
    a.mov(T1, T0);
    call(a, u64::from(WINDOW | u32::from(kind)));
    a.imm(T2, meta(2));
    a.str_uimm(T2, 17, off::X87_FAULT, 64);
    boundary(a, map, 2);
    a.str_uimm(T0, 15, disp(2), 64);
    a.bits(T1, T1, 16, 32);
    a.stur(T1, 17, off::FPU_SW as i32, 32);
    a.str_uimm(ZR, 17, off::X87_FAULT, 64);
    a.patch(fast);
    let addr = emit::addr_to_reg(
        a,
        emit::Addr::UImm12 {
            base: 15,
            off: disp(2),
        },
        64,
    );
    if addr != EA {
        a.mov(EA, addr)
    }
    record(a, &seq[2], ctx, fop(2));
    let done = a.b_uncond();
    a.patch(unaligned);
    a.patch(slow_env);
    a.patch(slow_round);
    for j in 0..3 {
        boundary(a, map, j);
        single(a, &seq[j], ctx, fop(j));
    }
    a.patch(done);
    Some(Window {
        consumed: 3,
        repeat: None,
    })
}

// Only the sole back edge can use this proof. An external entry must
// execute a full step, including the pending exception check. Every hit
// stores the live binary80 significand before executing the guest count.
pub(super) fn live_loop(
    a: &mut Asm,
    seq: &[I],
    op: u16,
    can_fuse: impl Fn(usize) -> bool,
    ctx: EmitCtx,
    map: &mut alloc::vec::Vec<(u32, u64, u8)>,
) -> Option<Window> {
    let count = seq.get(1)?;
    let branch = seq.get(2)?;
    if !matches!(count.mnemonic(), Dec | Inc)
        || count.op0_kind() != OpKind::Register
        || !matches!(count.op0_register().size(), 4 | 8)
        || count.op0_register().full_register() == R::RSP
        || branch.mnemonic() != Jne
        || branch.near_branch_target() != seq[0].ip()
        || !can_fuse(1)
        || !can_fuse(2)
    {
        return None;
    }
    let disp = seq[0].memory_displacement64() as usize;
    let boundary = |a: &Asm, map: &mut alloc::vec::Vec<_>| {
        map.push(((a.pos() * 4) as u32, seq[0].ip(), seq[0].len() as u8));
    };
    emit::emit_flush_lazy(a);
    let initial = a.b_uncond();
    let entry = a.pos();
    a.emit(0x9e6601c9); // fmov x9,d14
    let invalid = a.cbz(T2, 64);
    boundary(a, map);
    a.ldr_uimm(T1, 15, disp, 64);
    a.ldr_uimm(T3, 17, off::X87_ST + 56, 64);
    a.xor(T2, T2, T1);
    let miss = a.cbnz(T2, 64);
    a.emit(0x9e6601e9); // fmov x9,d15
    a.add(T3, T3, T2);
    // A same-sign increment smaller than 2^63 clears the explicit
    // integer bit on carry. Re-evaluate before changing the register.
    let carry = a.tbz(T3, 63);
    a.str_uimm(T3, 17, off::X87_ST + 56, 64);
    let done = a.b_uncond();
    a.patch(initial);
    a.patch(invalid);
    boundary(a, map);
    check_pending(a);
    a.ldr_uimm(T1, 15, disp, 64);
    a.patch(miss);
    a.patch(carry);
    call(a, u64::from(WINDOW | u32::from(LIVE_ADD)));
    a.emit(0x9e6700ee); // fmov d14,x7
    a.emit(0x9e6700cf); // fmov d15,x6
    let addr = emit::addr_to_reg(
        a,
        emit::Addr::UImm12 {
            base: 15,
            off: disp,
        },
        64,
    );
    if addr != EA {
        a.mov(EA, addr);
    }
    record(a, &seq[0], ctx, op);
    a.patch(done);
    Some(Window {
        consumed: 1,
        repeat: Some((2, entry)),
    })
}
