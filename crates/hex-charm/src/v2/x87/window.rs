//! A proof for short, balanced stack expressions. A 32-bit rotate places
//! the discarded fraction bits above the exponent. A single unsigned range
//! test then establishes both the exponent range and the significand bound.
use super::*;
use hex_spell::arm64::{ZR, encode_logical_imm};
use iced_x86::Register as R;

fn stack_double(i: &I) -> bool {
    i.op0_kind() == OpKind::Memory
        && i.memory_size().size() == 8
        && i.memory_base() == R::RSP
        && i.memory_index() == R::None
        && i.segment_prefix() == R::None
        && i.memory_displacement64() < 32768
        && i.memory_displacement64() & 7 == 0
}

// All accepted displacements are multiples of eight. An aligned RSP
// therefore proves that no fused store can straddle a page boundary.
fn unaligned_stack(a: &mut Asm) -> usize {
    a.bits(T2, 15, 0, 3);
    a.cbnz(T2, 32)
}

// Match two positive values with at most 21 significant bits in the
// same interval of 32 exponents. Only copy raw bits to FP registers
// until the joint range check has succeeded.
fn positive_pair(a: &mut Asm, base: u64) -> usize {
    a.imm(T3, base << 20);
    a.ror_imm(T2, T0, 32, 64);
    a.ror_imm(EA, T1, 32, 64);
    a.sub(T2, T2, T3);
    a.sub(EA, EA, T3);
    a.emit(0x9e6700ce);
    a.emit(0x9e6700ef);
    a.or(T2, T2, EA);
    a.shr(T2, T2, 25);
    a.cbnz(T2, 64)
}

fn guard_input(a: &mut Asm, r: u32) -> usize {
    a.ror_imm(T2, r, 32, 64);
    a.insert(T2, ZR, 31, 1);
    a.sub(T2, T2, T3);
    a.shr(T2, T2, 29);
    a.cbnz(T2, 64)
}

// Round the exact positive normal sum in x12 to PC=24. Add half
// minus one plus the retained low bit, so ties choose even.
fn round_single(a: &mut Asm) {
    a.bit(T2, EA, 29);
    a.imm(T3, (1 << 28) - 1);
    a.add(T2, T2, T3);
    a.add(EA, EA, T2);
    a.insert(EA, ZR, 0, 29);
}

// Expand two positive normal doubles into the empty physical aliases.
// Form the pair of biased exponents together. Neither half can carry.
fn save_pair(a: &mut Asm) {
    a.imm(T2, 1 << 63);
    a.op(0xaa000000 | 11 << 10, T3, T2, T1);
    a.str_uimm(T3, 17, off::X87_ST + 48, 64);
    a.op(0xaa000000 | 11 << 10, T3, T2, EA);
    a.str_uimm(T3, 17, off::X87_ST + 56, 64);
    a.shr(T2, T1, 52);
    a.shr(T3, EA, 52);
    a.insert(T2, T3, 16, 16);
    a.imm(T3, 0x3c003c00);
    a.add(T2, T2, T3);
    a.str_uimm(T2, 17, off::X87_ST + 76, 32);
}

fn save_slot(a: &mut Asm, r: u32, slot: usize, signed: bool) {
    a.shl(T2, r, 11);
    a.emit(0xb2000000 | encode_logical_imm(1 << 63, 64).unwrap() | T2 << 5 | T2);
    a.str_uimm(T2, 17, off::X87_ST + 8 * slot, 64);
    a.bits(T2, r, 52, 11);
    a.imm(T3, 15360);
    a.add(T2, T2, T3);
    if signed {
        a.shr(T3, r, 63);
        a.insert(T2, T3, 15, 1);
    }
    a.str_uimm(T2, 17, off::X87_ST + 64 + 2 * slot, 16);
}

// Only a direct back edge through this short, single-entry tail can keep
// d14 and q15 live. MOVSD uses a resident low XMM register, DEC/INC and
// the lazy carry shim use integer registers, and RSP cannot change.
fn repeat_tail(seq: &[I], end: usize, can_fuse: &impl Fn(usize) -> bool) -> Option<usize> {
    // The addend must be loop-invariant in the guest instruction stream.
    // Continue to reload and check it even for a private guest frame.
    let addend = seq[1].memory_displacement64();
    if seq[end].memory_displacement64() == addend {
        return None;
    }
    let mut j = end + 1;
    while j < end + 5 {
        let i = seq.get(j)?;
        if i.mnemonic() != Movsd {
            break;
        }
        let reg = if i.op0_kind() == OpKind::Memory {
            i.op1_register()
        } else {
            i.op0_register()
        };
        if !matches!(
            (i.op0_kind(), i.op1_kind()),
            (OpKind::Memory, OpKind::Register) | (OpKind::Register, OpKind::Memory)
        ) || !(R::XMM0..=R::XMM13).contains(&reg)
            || i.memory_base() != R::RSP
            || i.memory_index() != R::None
            || i.segment_prefix() != R::None
            || (i.op0_kind() == OpKind::Memory && i.memory_displacement64() == addend)
            || i.memory_displacement64() >= 32768
            || i.memory_displacement64() & 7 != 0
        {
            return None;
        }
        j += 1;
    }
    let count = seq.get(j)?;
    let branch = seq.get(j + 1)?;
    (matches!(count.mnemonic(), Dec | Inc)
        && count.op0_kind() == OpKind::Register
        && matches!(count.op0_register().size(), 4 | 8)
        && count.op0_register().full_register() != R::RSP
        && branch.mnemonic() == Jne
        && branch.near_branch_target() == seq[0].ip()
        && (end + 1..=j + 1).all(can_fuse))
    .then_some(j + 1)
}

mod grid;
pub(in crate::v2) use grid::grid_loop;

pub(in crate::v2) struct Window {
    pub consumed: usize,
    pub repeat: Option<(usize, usize)>,
}

mod arrays;
pub(in crate::v2) use arrays::indexed;
mod memory;
use memory::{live_loop, memory_window};

pub(in crate::v2) fn window(
    a: &mut Asm,
    seq: &[I],
    fop: impl Fn(usize) -> u16,
    can_fuse: impl Fn(usize) -> bool,
    allow_repeat: bool,
    grid: bool,
    ctx: EmitCtx,
    map: &mut alloc::vec::Vec<(u32, u64, u8)>,
    recipes: &mut alloc::vec::Vec<(u32, hex_state::FlagRecipe)>,
) -> Option<Window> {
    if indexed(&seq[0]) {
        return if allow_repeat {
            arrays::reduction(a, seq, fop, can_fuse, ctx, map)
        } else {
            None
        };
    }
    if seq[0].mnemonic() == Fadd {
        if allow_repeat && stack_double(&seq[0]) {
            return live_loop(a, seq, fop(0), can_fuse, ctx, map);
        }
        return None;
    }
    if seq.len() >= 3 && stack_double(&seq[0]) && seq[1].mnemonic() != Fld {
        return memory_window(a, seq, fop, can_fuse, ctx, map, recipes);
    }
    let control = (seq[0].mnemonic() == Fldcw).then_some(&seq[0]);
    if let Some(cw) = control {
        if seq.len() < 5
            || cw.memory_base() != R::RSP
            || cw.memory_index() != R::None
            || cw.segment_prefix() != R::None
            || cw.memory_displacement64() >= 8192
            || cw.memory_displacement64() & 1 != 0
            || seq[1].mnemonic() != Fld
            || seq[3].mnemonic() != Faddp
            || !can_fuse(1)
        {
            return None;
        }
    }
    let prefix = usize::from(control.is_some());
    let seq = &seq[prefix..];
    let can_fuse = |j| can_fuse(j + prefix);
    let fop = |j| fop(j + prefix);
    if seq.len() < 4
        || !stack_double(&seq[0])
        || seq[1].mnemonic() != Fld
        || !stack_double(&seq[1])
        || !matches!(seq[2].mnemonic(), Faddp | Fmulp)
        || seq[2].op0_register() != R::ST1
        || seq[2].op1_register() != R::ST0
    {
        return None;
    }
    let square = seq.len() >= 7
        && seq[3].mnemonic() == Fld
        && seq[3].op0_register() == R::ST0
        && seq[4].mnemonic() == Fmulp
        && seq[4].op0_register() == R::ST1
        && seq[4].op1_register() == R::ST0
        && seq[5].mnemonic() == Fsqrt;
    if square && control.is_some() {
        return None;
    }
    let end = if square { 6 } else { 3 };
    let out = &seq[end];
    if out.mnemonic() != Fstp || !stack_double(out) || !(1..=end).all(&can_fuse) {
        return None;
    }
    let disp = |j: usize| seq[j].memory_displacement64() as usize;
    let boundary = |a: &Asm, map: &mut alloc::vec::Vec<_>, j: usize| {
        map.push(((a.pos() * 4) as u32, seq[j].ip(), seq[j].len() as u8))
    };
    let metadata = |j: usize| {
        let prev = j - 1;
        let load = if j == 1 { 0 } else { 1 };
        u64::from(fop(prev)) | ((seq[prev].len() as u64) << 11) | ((disp(load) as u64 >> 3) << 15)
    };
    let mul = seq[2].mnemonic() == Fmulp;
    let mut captured = |a: &Asm, map: &mut alloc::vec::Vec<_>, j: usize| {
        let kind = if j == 1 {
            FIRST_LOAD
        } else if mul {
            MUL
        } else if square {
            SQUARE
        } else {
            0
        };
        recipes.push(((a.pos() * 4) as u32, register_recipe(metadata(j), kind)));
        boundary(a, map, j);
    };
    let mark = |a: &mut Asm, map: &mut alloc::vec::Vec<_>, j: usize| {
        let temp = if j == 1 { T2 } else { T3 };
        a.imm(temp, metadata(j));
        a.str_uimm(temp, 17, off::X87_FAULT, 64);
        boundary(a, map, j);
    };
    let tail = if control.is_none() && allow_repeat && (!mul || !square) {
        repeat_tail(seq, end, &can_fuse)
    } else {
        None
    };
    if tail.is_some() {
        // Hoist carry materialisation over the single-entry loop.
        // All paths preserve integer flags up to the INC/DEC, which
        // itself preserves CF. An external re-entry always starts here.
        emit::emit_flush_lazy(a);
    }
    let unaligned = unaligned_stack(a);
    // Enter through a complete evaluation. Non-reusable inputs can
    // subsequently take the ordinary guarded paths.
    let seed = tail.map(|_| {
        boundary(a, map, 0);
        check_pending(a);
        a.ldr_uimm(T0, 15, disp(0), 64);
        a.b_uncond()
    });
    // FLDCW followed by a balanced sum. A waiting instruction still
    // observes any pending fault before its own memory operand.
    let mut grid_fail = alloc::vec::Vec::new();
    let mut fast_done = None;
    let control_done = control.map(|cw| {
        map.push(((a.pos() * 4) as u32, cw.ip(), cw.len() as u8));
        // The initial execution established an empty stack, sticky PE,
        // no pending exceptions and a positive sum in the same binade.
        // Reload CW and both operands in guest order. If either input
        // changes, pass both captured values to the full grid check.
        let hot = if grid {
            a.emit(0x9e6601c9); // fmov x9,d14, last addend or zero
            let cold = a.cbz(T2, 64);
            a.ldr_uimm(T1, 15, cw.memory_displacement64() as usize, 16);
            a.sub_imm(T3, T1, 0x7f, false, 32, false);
            a.insert(T3, ZR, 9, 1);
            let wrong = a.cbnz(T3, 32);
            a.str_uimm(T1, 17, off::FPU_CW, 16);
            a.mov(T3, T1);
            boundary(a, map, 0);
            a.ldr_uimm(T0, 15, disp(0), 64);
            captured(a, map, 1);
            a.ldr_uimm(T1, 15, disp(1), 64);
            a.cmp(T1, T2);
            a.emit(0x4e183dcc); // mov x12,v14.d[1]
            a.emit(0x9e6601e9); // fmov x9,d15
            a.emit(0xfa400000 | T2 << 16 | T0 << 5); // ccmp x6,x9,#0,eq
            a.add(EA, T2, EA);
            let changed = a.branch(hex_spell::arm64::NE);
            let exact = a.tbnz(T3, 9);
            round_single(a);
            a.patch(exact);
            a.emit(0x9e67018f); // fmov d15,x12
            a.xor(T2, EA, T0);
            a.shr(T2, T2, 52);
            let carry = a.cbnz(T2, 64);
            captured(a, map, end);
            a.str_uimm(EA, 15, disp(end), 64);
            a.imm(T2, 1 << 63);
            a.op(0xaa000000 | 11 << 10, T3, T2, EA);
            a.str_uimm(T3, 17, off::X87_ST + 56, 64);
            fast_done = Some(a.b_uncond());
            a.patch(cold);
            map.push(((a.pos() * 4) as u32, cw.ip(), cw.len() as u8));
            Some((wrong, changed, carry))
        } else {
            None
        };
        a.ldur(T2, 17, off::FPU_SW as i32, 32);
        let clear = a.tbz(T2, 7);
        a.emit(X87_PENDING_TRAP);
        a.patch(clear);
        a.ldr_uimm(T1, 15, cw.memory_displacement64() as usize, 16);
        a.op(0xaa000000 | 16 << 10, T2, T1, T2);
        a.imm(T3, 0xffff_0020_007f);
        a.xor(T2, T2, T3);
        a.insert(T2, ZR, 9, 1);
        let other = a.cbnz(T2, 64);
        // PC=24 or 53, nearest, all masked, PE already sticky. No
        // summary bit changes. Publish the CW before the first FLD.
        a.str_uimm(T1, 17, off::FPU_CW, 16);
        a.mov(EA, T1);
        boundary(a, map, 0);
        a.ldr_uimm(T0, 15, disp(0), 64);
        captured(a, map, 1);
        a.ldr_uimm(T1, 15, disp(1), 64);
        if let Some((_, changed, carry)) = hot {
            let ready = a.b_uncond();
            a.patch(changed);
            a.patch(carry);
            a.ldr_uimm(EA, 17, off::FPU_CW, 16);
            a.patch(ready);
        }
        // Each operand has at most 26 significant bits and the largest
        // possible exponent gap is 26. The sum fits even with a carry.
        a.emit(0x9e6700ce); // fmov d14,x6
        a.emit(0x9e6700ef); // fmov d15,x7
        for r in [T0, T1] {
            a.imm(T3, 998 << 25);
            a.ror_imm(T2, r, 27, 64);
            a.sub(T2, T2, T3);
            a.imm(T3, 27 << 25);
            a.cmp(T2, T3);
            grid_fail.push(a.branch(hex_spell::arm64::HS));
        }
        a.emit(0x1e602800 | 15 << 16 | 14 << 5 | 14);
        a.mov(T3, EA);
        a.emit(0x9e6601cc);
        if grid {
            // The sum is exact. Within one binade the addend is therefore
            // an integral number of binary64 steps, independent of x.
            a.sub(T2, EA, T0);
            a.emit(0x9e6700ee); // fmov d14,x7
            a.emit(0x4e181d2e); // mov v14.d[1],x9
        }
        let exact = a.tbnz(T3, 9);
        round_single(a);
        a.patch(exact);
        captured(a, map, end);
        a.str_uimm(EA, 15, disp(end), 64);
        save_pair(a);
        if grid {
            a.emit(0x9e67018f); // fmov d15,x12
            // Both addends are positive. A carry in the exact sum cannot
            // disappear when rounding to nearest on the coarser grid.
            a.xor(T2, EA, T0);
            a.shr(T2, T2, 52);
            let valid = a.cbz(T2, 64);
            a.emit(0x9e6703ee);
            a.patch(valid);
        }
        let done = a.b_uncond();
        if let Some((at, _, _)) = hot {
            a.patch(at);
        }
        a.patch(other);
        apply_control(a);
        done
    });
    // Empty stack, TOP=0, clear status, all exceptions masked, PC=53/64.
    // The operations proved exact below are independent of both rounding modes.
    let compact = tail.is_none() && !square && !mul && control.is_none();
    let grid = grid && (compact || control.is_some());
    let predicted = if grid && compact {
        // D14 predicts the next input. A hit also proves the empty
        // environment and final metadata still match the last FSTP.
        a.emit(0x9e6601c9);
        let cold = a.cbz(T2, 64);
        boundary(a, map, 0);
        a.ldr_uimm(T0, 15, disp(0), 64);
        captured(a, map, 1);
        a.ldr_uimm(T1, 15, disp(1), 64);
        a.cmp(T0, T2);
        a.emit(0x9e6700ef);
        let changed = a.branch(hex_spell::arm64::NE);
        a.imm(T3, 1000 << 20);
        a.ror_imm(T2, T2, 32, 64);
        a.ror_imm(EA, T1, 32, 64);
        a.sub(T2, T2, T3);
        a.sub(EA, EA, T3);
        a.or(T2, T2, EA);
        a.shr(T2, T2, 25);
        let wider = a.cbnz(T2, 64);
        a.emit(0x1e602800 | 15 << 16 | 14 << 5 | 14);
        a.emit(0x9e6601cc);
        captured(a, map, end);
        a.str_uimm(EA, 15, disp(end), 64);
        save_pair(a);
        fast_done = Some(a.b_uncond());
        a.patch(cold);
        Some((changed, wider))
    } else {
        None
    };
    let normal = a.pos();
    // The private back edge preserves RSP. A rejected key can also
    // come from a previous unaligned iteration, which cleared D14.
    let retry_unaligned = tail.map(|_| unaligned_stack(a));
    boundary(a, map, 0);
    a.ldr_uimm(T2, 17, off::FPU_CW, 64);
    let clear = a.tbz(T2, 23);
    a.emit(X87_PENDING_TRAP);
    a.patch(clear);
    a.ldr_uimm(T0, 15, disp(0), 64);
    a.imm(T3, 0xffff_0000_027f);
    a.xor(T2, T2, T3);
    a.imm(T3, 0xd00);
    a.op(0x8a200000, T2, T2, T3); // bic x9,x9,x10
    let bad_env = a.cbnz(T2, 64);
    // Two positive 21-bit numbers in a common 32-exponent interval
    // cannot cancel or need more than 53 bits, even with a carry.
    // On a miss the wider signed proof must reuse the second load.
    let compact_done = compact.then(|| {
        captured(a, map, 1);
        a.ldr_uimm(T1, 15, disp(1), 64);
        if let Some((changed, wider)) = predicted {
            a.patch(changed);
            a.patch(wider);
        }
        let other = positive_pair(a, 1000);
        a.emit(0x1e602800 | 15 << 16 | 14 << 5 | 14);
        a.emit(0x9e6601cc);
        captured(a, map, end);
        a.str_uimm(EA, 15, disp(end), 64);
        save_pair(a);
        let done = a.b_uncond();
        a.patch(other);
        done
    });
    let (bad_first, bad_second) = if square {
        // All exceptions are masked. Load in guest order and keep both
        // originals available for fault replay or a joint guard miss.
        captured(a, map, 1);
        a.ldr_uimm(T1, 15, disp(1), 64);
        (None, positive_pair(a, 1008))
    } else {
        a.imm(T3, 768 << 20);
        let first = guard_input(a, T0);
        if !compact {
            captured(a, map, 1);
            a.ldr_uimm(T1, 15, disp(1), 64);
        }
        (Some(first), guard_input(a, T1))
    };
    // The square pattern has positive inputs with exponents -15..16.
    // Other pairs may be signed with exponents -255..256. At most 21
    // significant bits each. Addition needs a span <=31 for 53 bits with
    // carry. Multiplication needs at most 42 bits regardless of the span.
    let span = if !square && seq[2].mnemonic() == Faddp {
        a.bits(T2, T0, 52, 11);
        a.bits(T3, T1, 52, 11);
        a.sub(T2, T2, T3);
        a.add_imm(T2, T2, 31, false, 64, false);
        a.sub_imm(ZR, T2, 63, false, 64, true);
        Some(a.branch(hex_spell::arm64::HS))
    } else {
        None
    };
    if !square {
        a.emit(0x9e670000 | T0 << 5 | 14);
        a.emit(0x9e670000 | T1 << 5 | 15);
    }
    let op = if seq[2].mnemonic() == Faddp {
        0x1e602800
    } else {
        0x1e600800
    };
    a.emit(op | 15 << 16 | 14 << 5 | 14);
    a.emit(0x9e660000 | 14 << 5 | EA);
    let reject_result = if square {
        // With <=26 significant bits, squaring is exact even at PC=53.
        // The positive square root therefore recovers this very same value.
        a.bits(T2, EA, 0, 27);
        a.cbnz(T2, 32)
    } else {
        // Exact cancellation needs the guest rounding mode for the zero sign.
        a.shl(T2, EA, 1);
        a.cbz(T2, 64)
    };
    if seq[2].mnemonic() == Faddp {
        captured(a, map, end);
        a.str_uimm(EA, 15, disp(end), 64);
        if square {
            // The duplicate and the positive exact root have identical
            // payloads. Publish both only after the guest store succeeds.
            a.imm(T2, 1 << 63);
            a.op(0xaa000000 | 11 << 10, T3, T2, EA);
            a.str_uimm(T3, 17, off::X87_ST + 48, 64);
            a.str_uimm(T3, 17, off::X87_ST + 56, 64);
            a.shr(T2, EA, 52);
            a.imm(T3, 15360);
            a.add(T2, T2, T3);
            a.op(0xaa000000 | 16 << 10, T2, T2, T2);
            a.str_uimm(T2, 17, off::X87_ST + 76, 32);
        } else {
            save_slot(a, T1, 6, true);
            save_slot(a, EA, 7, true);
        }
    } else {
        a.str_uimm(EA, 17, off::X87_RESULT, 64);
        save_slot(a, if square { EA } else { T1 }, 6, !square);
        mark(a, map, end);
        a.str_uimm(EA, 15, disp(end), 64);
        a.str_uimm(ZR, 17, off::X87_RESULT, 64);
        save_slot(a, EA, 7, !square);
    }
    let done = a.b_uncond();

    // Replay with captured inputs, never reading either guest address twice.
    let mut slow_first = alloc::vec::Vec::new();
    let mut slow_pair = alloc::vec![bad_second];
    if compact {
        slow_pair.extend(bad_first);
    } else {
        slow_first.extend(bad_first);
    }
    slow_pair.extend(span);

    // For addition, q14 holds the previous input and its comparison mask. q15 holds
    // the second input and the change in the binary64 encoding. Sticky
    // flags, C1 and final metadata are invariant on a hit. Every
    // guest memory access retains its own fault boundary and replay data.
    let mut reused = None;
    let repeat = tail.map(|tail| {
        let entry = a.pos();
        if mul {
            // D14 is the multiplier from a PC=53, PE-sticky evaluation.
            // MM6 already contains its binary80 expansion. The accumulator
            // may change arbitrarily within the safe exponent interval.
            // x12 may still hold the previous product. Compute from
            // that prediction while the guest loads complete. Neither
            // x12 nor the multiplier is trusted until both values match.
            a.emit(0x9e6601c9); // fmov x9,d14
            a.shl(T3, EA, 11);
            a.emit(0xb2000000 | encode_logical_imm(1 << 63, 64).unwrap() | T3 << 5 | T3);
            let invalid = a.cbz(T2, 64);
            a.target(invalid, normal);
            boundary(a, map, 0);
            a.ldr_uimm(T0, 15, disp(0), 64);
            captured(a, map, 1);
            a.ldr_uimm(T1, 15, disp(1), 64);
            a.cmp(EA, T0);
            a.emit(0xfa400000 | T2 << 16 | T1 << 5); // ccmp x7,x9,#0,eq
            // D15 carries the aligned multiplier. The high half of Q14
            // holds its exponent adjustment in binary64 position.
            a.emit(0x9e6601e9); // fmov x9,d15
            a.op(0x9bc07c00, T3, T2, T3);
            a.insert(EA, ZR, 0, 52);
            a.emit(0x4e183dc9); // mov x9,v14.d[1]
            a.add(EA, EA, T2);
            let wrong = a.branch(hex_spell::arm64::NE);
            a.shr(T2, T0, 52);
            a.sub_imm(T2, T2, 768, false, 32, false);
            a.shr(T2, T2, 9);
            slow_pair.push(a.cbnz(T2, 32));
            // For a product in [1,2), bit 62 of the high word
            // is the explicit leading one. Its contribution after
            // shifting by ten completes the exponent bias. Near a
            // midpoint the low word matters, so use protected FMUL.
            let large = a.tbnz(T3, 63);
            a.add_imm(T3, T3, 512, false, 64, false);
            a.bits(T2, T3, 0, 10);
            let tie = a.cbz(T2, 32);
            a.emit(0x8b400000 | T3 << 16 | 10 << 10 | EA << 5 | EA);
            let rounded = a.b_uncond();
            a.patch(wrong);
            a.emit(0x9e6601c9); // fmov x9,d14
            a.shr(T3, T0, 52);
            a.sub_imm(T3, T3, 768, false, 32, false);
            a.shr(T3, T3, 9);
            a.xor(T2, T2, T1);
            a.or(T2, T2, T3);
            slow_pair.push(a.cbnz(T2, 64));
            a.patch(large);
            a.patch(tie);
            a.emit(0x9e6700cf); // fmov d15,x6
            a.emit(0xd53b4420 | T2);
            a.emit(0x1e600800 | 15 << 16 | 14 << 5 | 15);
            a.emit(0xd51b4420 | T2);
            a.emit(0x9e6601ec); // fmov x12,d15
            a.shl(T3, T1, 11);
            a.emit(0xb2000000 | encode_logical_imm(1 << 63, 64).unwrap() | T3 << 5 | T3);
            a.emit(0x9e67014f); // fmov d15,x10
            a.patch(rounded);
            captured(a, map, end);
            a.str_uimm(EA, 15, disp(end), 64);
            save_slot(a, EA, 7, false);
            reused = Some(a.b_uncond());
            return (tail, entry);
        }
        a.emit(0x9e6601c9); // fmov x9,d14
        a.emit(0x4e183dca); // mov x10,v14.d[1]
        a.emit(0x9e6601ec); // fmov x12,d15
        let invalid = a.cbz(T2, 64);
        a.target(invalid, normal);
        boundary(a, map, 0);
        a.ldr_uimm(T0, 15, disp(0), 64);
        captured(a, map, 1);
        a.ldr_uimm(T1, 15, disp(1), 64);
        a.xor(T2, T0, T2);
        a.emit(0xea0a013f); // tst x9,x10
        // CCMP forces NE if the first operand failed the key check.
        a.emit(0xfa400000 | EA << 16 | T1 << 5); // ccmp x7,x12,#0,eq
        a.emit(0x4e183dec); // mov x12,v15.d[1]
        slow_pair.push(a.branch(hex_spell::arm64::NE));
        a.add(EA, T0, EA);
        // Only an all-ones key mask has bit 51 set. It requires both
        // operands to match exactly and leaves the payload unchanged.
        let identical = a.tbnz(T3, 51);
        // Check the sign and exponent of the new result and exclude
        // its binade's lower endpoint before touching the MMX alias.
        a.xor(T2, T0, EA);
        a.shl(T3, EA, 12);
        a.emit(0xf200001f | encode_logical_imm(0xfff0_0000_0000_0000, 64).unwrap() | T2 << 5);
        a.emit(0x9e6601c9); // fmov x9,d14
        slow_pair.push(a.branch(hex_spell::arm64::NE));
        slow_pair.push(a.cbz(T3, 64));
        // Translate the full MM7 payload, including all eleven bits
        // discarded by FSTP. This slot is empty until replay on a fault.
        a.ldr_uimm(T3, 17, off::X87_ST + 56, 64);
        a.sub(T2, T0, T2);
        a.emit(0x4e081cce); // mov v14.d[0],x6
        a.emit(0x8b092d49); // add x9,x10,x9,lsl #11
        a.str_uimm(T2, 17, off::X87_ST + 56, 64);
        if square {
            // The popped duplicate is the rounded sum before squaring.
            a.str_uimm(T2, 17, off::X87_ST + 48, 64);
        }
        a.patch(identical);
        captured(a, map, end);
        a.str_uimm(EA, 15, disp(end), 64);
        reused = Some(a.b_uncond());
        (tail, entry)
    });
    a.patch(bad_env);
    let denormal_done = if !square && seq[2].mnemonic() == Faddp {
        // Bit 17 still holds DE after the clear-status check above.
        let ordinary = a.tbz(T2, 17);
        let done = tiny_denormal(
            a,
            disp,
            |a, j| mark(a, map, j),
            &mut slow_first,
            &mut slow_pair,
        );
        a.patch(ordinary);
        Some(done)
    } else {
        None
    };
    let extended_done = if seq[2].mnemonic() == Faddp {
        a.ldr_uimm(T2, 17, off::FPU_CW, 16);
        let narrow = a.tbz(T2, 8);
        let done = extended_add(
            a,
            disp,
            |a, j| mark(a, map, j),
            square,
            &mut slow_first,
            &mut slow_pair,
        );
        a.patch(narrow);
        Some(done)
    } else {
        None
    };
    let sticky_done = if square {
        None
    } else {
        Some(sticky(
            a,
            disp,
            |a, j| captured(a, map, j),
            mul,
            grid_fail,
            &mut slow_first,
            &mut slow_pair,
        ))
    };
    slow_first.extend(seed);
    for site in slow_first {
        a.patch(site)
    }
    // With any exception unmasked the next waiting instruction can
    // fault. Keep each boundary and delay its guest read until the check.
    a.ldr_uimm(T2, 17, off::FPU_CW, 16);
    a.bits(T2, T2, 0, 6);
    a.sub_imm(T2, T2, 63, false, 32, false);
    let unmasked = a.cbnz(T2, 32);
    // FIRST_LOAD can reconstruct arbitrary inputs including positive zero.
    captured(a, map, 1);
    a.ldr_uimm(T1, 15, disp(1), 64);
    for site in slow_pair {
        a.patch(site)
    }
    a.patch(reject_result);
    if repeat.is_some() {
        // The private step trampoline preserves both scratch vectors.
        a.emit(0x9e6700ce); // fmov d14,x6
        a.emit(0x9e6700ef); // fmov d15,x7
    }
    a.mov(T2, T1);
    a.mov(T1, T0);
    let kind = if repeat.is_some() {
        REPEAT_ADD | if mul { MUL } else { 0 }
    } else if seq[2].mnemonic() == Fmulp {
        MUL
    } else {
        0
    } | if square { SQUARE } else { 0 };
    call(a, u64::from(WINDOW | u32::from(kind)));
    if repeat.is_some() && mul {
        a.emit(0x1e6041ee); // fmov d14,d15
        a.emit(0x9e6601e9); // fmov x9,d15
        a.shl(T3, T2, 11);
        a.emit(0xb2000000 | encode_logical_imm(1 << 63, 64).unwrap() | T3 << 5 | T3);
        a.emit(0x9e67014f); // fmov d15,x10
        a.insert(T2, ZR, 0, 52);
        a.imm(T3, 1024 << 52);
        a.sub(T2, T2, T3);
        a.emit(0x4e181d2e); // mov v14.d[1],x9
        let valid = a.tbnz(T1, 0);
        a.emit(0x9e6703ee); // fmov d14,xzr
        a.patch(valid);
    } else if repeat.is_some() {
        a.emit(0x9e6601c9); // fmov x9,d14
        a.sub(T2, T0, T2);
        a.emit(0x4e181d2f); // mov v15.d[1],x9
        // Proof 0 rejects reuse, 1 requires an identical first operand,
        // 2 compares sign and exponent, and 3 compares parity as well.
        a.bits(T2, T1, 0, 3);
        let invalid = a.cbz(T2, 32);
        a.imm(T3, u64::MAX);
        let grid = square.then(|| a.tbnz(T2, 2));
        let identical = a.tbz(T2, 1);
        a.imm(T3, 0xfff0_0000_0000_0000);
        a.insert(T3, T2, 0, 1);
        if let Some(grid) = grid {
            let skip = a.b_uncond();
            a.patch(grid);
            a.imm(T3, 0xfff0_0000_07ff_ffff);
            a.patch(skip);
        }
        a.patch(identical);
        a.emit(0x4e181d4e); // mov v14.d[1],x10
        let valid = a.b_uncond();
        a.patch(invalid);
        a.emit(0x9e6703ee); // fmov d14,xzr
        a.patch(valid);
    }
    let skip = a.tbnz(T1, 63);
    mark(a, map, end);
    a.str_uimm(T0, 15, disp(end), 64);
    a.bits(T1, T1, 16, 32);
    a.stur(T1, 17, off::FPU_SW as i32, 32);
    a.patch(skip);
    if grid {
        a.emit(0x9e6703ee);
    }
    let batched = a.b_uncond();
    a.patch(unmasked);
    a.mov(T1, T0);
    call(a, u64::from(LOAD_DOUBLE));
    let stack_address = |a: &mut Asm, j| {
        let reg = emit::addr_to_reg(
            a,
            emit::Addr::UImm12 {
                base: 15,
                off: disp(j),
            },
            64,
        );
        if reg != EA {
            a.mov(EA, reg);
        }
    };
    stack_address(a, 0);
    record(a, &seq[0], ctx, fop(0));
    let loaded = a.b_uncond();
    a.patch(unaligned);
    if let Some(site) = retry_unaligned {
        a.patch(site);
    }
    if let Some(cw) = control {
        map.push(((a.pos() * 4) as u32, cw.ip(), cw.len() as u8));
        single(a, cw, ctx, 0); // FLDCW does not record FOP
    }
    boundary(a, map, 0);
    single(a, &seq[0], ctx, fop(0));
    a.patch(loaded);
    for j in 1..=end {
        boundary(a, map, j);
        single(a, &seq[j], ctx, fop(j));
    }
    if repeat.is_some() || grid {
        a.emit(0x9e6703ee); // fmov d14,xzr invalidates the key
    }
    let precise = a.b_uncond();
    if let Some(site) = sticky_done {
        a.patch(site)
    }
    if let Some(site) = extended_done {
        a.patch(site)
    }
    if let Some(site) = denormal_done {
        a.patch(site)
    }
    a.patch(done);
    if grid {
        a.emit(0x9e6703ee);
    }
    if let Some(site) = compact_done {
        a.patch(site);
    }
    if let Some(site) = control_done {
        a.patch(site);
    }
    if repeat.is_some() {
        a.emit(0x9e6703ee); // fmov d14,xzr invalidates the key
    }
    a.patch(batched);
    stack_address(a, end);
    record(a, out, ctx, fop(end));
    a.str_uimm(ZR, 17, off::X87_FAULT, 64);
    a.patch(precise);
    if let Some(at) = fast_done {
        a.patch(at);
    }
    if let Some(site) = reused {
        a.patch(site);
    }
    Some(Window {
        consumed: prefix + end + 1,
        repeat,
    })
}

// DE and PE already set, PC=53 or 64. At biased
// exponent >=66 the magnitude of a binary64 subnormal is strictly
// below 2^-65 times the first operand, even at a power of two where
// the lower neighbour is closer. Nearest rounds back to the input.
// At PC=53 directed rounding may move one binary64 step, then the
// store is exact. At PC=64 directed rounding needs two distinct steps.
// No host FP instructions are used, so DAZ and FTZ cannot change it.
fn tiny_denormal(
    a: &mut Asm,
    disp: impl Fn(usize) -> usize,
    mut mark: impl FnMut(&mut Asm, usize),
    slow_first: &mut alloc::vec::Vec<usize>,
    slow_pair: &mut alloc::vec::Vec<usize>,
) -> usize {
    a.ldr_uimm(T2, 17, off::FPU_CW, 64);
    a.imm(T3, 0xffff_0022_027f);
    a.xor(T2, T2, T3);
    let extended = a.tbnz(T2, 8);
    a.insert(T2, ZR, 10, 2);
    a.patch(extended);
    a.insert(T2, ZR, 8, 1);
    slow_first.push(a.cbnz(T2, 64));
    a.bits(T2, T0, 52, 11);
    a.sub_imm(T2, T2, 66, false, 32, false);
    a.sub_imm(ZR, T2, 2046 - 66, false, 32, true);
    slow_first.push(a.branch(hex_spell::arm64::HS));
    a.str_uimm(T0, 17, off::X87_RESULT, 64);
    mark(a, 1);
    a.ldr_uimm(T1, 15, disp(1), 64);
    a.bits(T2, T1, 0, 63);
    slow_pair.push(a.cbz(T2, 64));
    a.shr(T3, T2, 52);
    slow_pair.push(a.cbnz(T3, 64));
    a.str_uimm(T1, 17, off::X87_RESULT + 8, 64);
    a.ldr_uimm(T2, 17, off::FPU_CW, 16);
    a.bits(T2, T2, 10, 2);
    let nearest = a.cbz(T2, 32);
    // Step in magnitude is +1 for like signs, -1 otherwise. Round
    // towards zero only steps for unlike signs. For round up or down,
    // a step is needed exactly when the addend points that way.
    a.xor(EA, T0, T1);
    a.shr(EA, EA, 63);
    a.sub_imm(ZR, T2, 3, false, 32, true);
    let truncate = a.branch(hex_spell::arm64::EQ);
    a.shr(T3, T1, 63);
    a.bit(T2, T2, 0);
    a.cmp(T2, T3);
    let stay = a.branch(hex_spell::arm64::NE);
    let increase = a.cbz(EA, 32);
    a.patch(truncate);
    a.sub(T0, T0, EA);
    let decreased = a.b_uncond();
    a.patch(increase);
    a.add_imm(T0, T0, 1, false, 64, false);
    a.patch(nearest);
    a.patch(stay);
    a.patch(decreased);
    mark(a, 3);
    a.str_uimm(T0, 15, disp(3), 64);
    a.bits(T2, T1, 0, 63);
    // The popped FLD still aliases MM6. Normalise the raw 52-bit
    // fraction and use exponent (16383 - 1074 + 63) - leading_zeroes.
    a.emit(0xdac01000 | T2 << 5 | T3); // clz
    a.op(0x9ac02000, T2, T2, T3);
    a.str_uimm(T2, 17, off::X87_ST + 48, 64);
    a.imm(T2, 15372);
    a.sub(T2, T2, T3);
    a.shr(T3, T1, 63);
    a.insert(T2, T3, 15, 1);
    a.str_uimm(T2, 17, off::X87_ST + 76, 16);
    save_slot(a, T0, 7, true);
    a.str_uimm(ZR, 17, off::X87_RESULT, 64);
    a.str_uimm(ZR, 17, off::X87_RESULT + 8, 64);
    a.b_uncond()
}

// Once PE is sticky the next rounded operation cannot change it. On a
// successful non-narrowing store C1 is cleared, so its intermediate value
// is needed only for fault repair. Both operands stay available for that.
fn sticky(
    a: &mut Asm,
    disp: impl Fn(usize) -> usize,
    mut mark: impl FnMut(&mut Asm, usize),
    mul: bool,
    loaded: alloc::vec::Vec<usize>,
    slow_first: &mut alloc::vec::Vec<usize>,
    slow_pair: &mut alloc::vec::Vec<usize>,
) -> usize {
    // Require PE as the only set status bit. PC=53 addition can also
    // use integer rounding when the guest requests a directed mode.
    a.ldr_uimm(T2, 17, off::FPU_CW, 64);
    a.imm(T3, 0xffff_0020_007f);
    a.xor(T2, T2, T3);
    a.bits(T3, T2, 8, 2);
    a.insert(T2, ZR, 8, 2);
    if !mul {
        let narrow = a.tbz(T3, 1);
        a.insert(T2, ZR, 10, 2);
        a.patch(narrow);
    }
    slow_first.push(a.cbnz(T2, 64));
    // All exceptions are masked. A control-word shortcut that missed
    // the narrow interval arrives with both inputs already captured.
    mark(a, 1);
    a.ldr_uimm(T1, 15, disp(1), 64);
    if !loaded.is_empty() {
        for site in loaded {
            a.patch(site);
        }
        a.ldr_uimm(T3, 17, off::FPU_CW, 16);
        a.bits(T3, T3, 8, 2);
    }
    a.ldr_uimm(T2, 17, off::MXCSR, 32);
    a.bits(T2, T2, 13, 2);
    slow_pair.push(a.cbnz(T2, 32));
    slow_pair.push(a.tbnz(T3, 0));
    // Positive, normal binary64. Bound the sum below overflow. Products
    // stay in a smaller interval that is safe even for binary32.
    for r in [T0, T1] {
        a.shr(T2, r, 52);
        a.sub_imm(T2, T2, if mul { 992 } else { 1 }, false, 32, false);
        a.sub_imm(ZR, T2, if mul { 64 } else { 2045 }, false, 32, true);
        slow_pair.push(a.branch(hex_spell::arm64::HS));
    }
    a.emit(0x9e670000 | T0 << 5 | 14);
    a.emit(0x9e670000 | T1 << 5 | 15);
    // A change of precision can leave ST inputs off the binary32
    // grid. Two positive 26-bit operands with a gap <=26 have an exact
    // binary64 sum. Keep the sum at PC=53 or round it once at PC=24.
    // Bounds keep the result normal, including any rounding carry.
    let grid = (!mul).then(|| {
        let mut other = alloc::vec::Vec::new();
        a.imm(EA, 960 << 25);
        for r in [T0, T1] {
            a.ror_imm(T2, r, 27, 64);
            a.sub(T2, T2, EA);
            a.shr(T2, T2, 32);
            other.push(a.cbnz(T2, 64));
        }
        a.shr(T2, T0, 52);
        a.shr(EA, T1, 52);
        a.sub(T2, T2, EA);
        a.add_imm(T2, T2, 26, false, 64, false);
        a.sub_imm(ZR, T2, 53, false, 64, true);
        other.push(a.branch(hex_spell::arm64::HS));
        a.emit(0x1e602800 | 15 << 16 | 14 << 5 | 14);
        a.emit(0x9e660000 | 14 << 5 | EA);
        let exact = a.tbnz(T3, 1);
        round_single(a);
        a.patch(exact);
        let done = a.b_uncond();
        for site in other {
            a.patch(site);
        }
        done
    });
    let fp64 = a.tbnz(T3, 1);
    // Otherwise require that both binary64 loads are exactly binary32.
    a.bits(T2, T0, 0, 29);
    slow_pair.push(a.cbnz(T2, 32));
    // If the smaller addend is strictly below half an ulp, RN returns
    // the first operand. Only PE changes, and it was already set.
    let negligible = |a: &mut Asm, precision| {
        a.shr(T2, T0, 52);
        a.shr(T3, T1, 52);
        a.sub(T2, T2, T3);
        a.sub_imm(ZR, T2, precision + 1, false, 64, true);
        a.mov(EA, T0);
        a.branch(hex_spell::arm64::LT ^ 1)
    };
    let tiny24 = (!mul).then(|| negligible(a, 24u32));
    if !mul {
        for r in [T0, T1] {
            a.shr(T2, r, 52);
            a.sub_imm(T2, T2, 960, false, 32, false);
            a.shr(T2, T2, 7);
            slow_pair.push(a.cbnz(T2, 32));
        }
    }
    a.bits(T2, T1, 0, 29);
    slow_pair.push(a.cbnz(T2, 32));
    a.emit(0x1e624000 | 14 << 5 | 14);
    a.emit(0x1e624000 | 15 << 5 | 15);
    a.emit(0xd53b4420 | T2);
    let op = if mul { 0x1e200800 } else { 0x1e202800 };
    a.emit(op | 15 << 16 | 14 << 5 | 14);
    a.emit(0x1e22c000 | 14 << 5 | 14);
    let joined = a.b_uncond();
    a.patch(fp64);
    let sum53 = (!mul).then(|| positive_add53(a, slow_pair));
    a.emit(0xd53b4420 | T2);
    a.emit(op | 1 << 22 | 15 << 16 | 14 << 5 | 14);
    a.patch(joined);
    a.emit(0xd51b4420 | T2);
    a.emit(0x9e660000 | 14 << 5 | EA);
    for site in [tiny24, sum53, grid].into_iter().flatten() {
        a.patch(site)
    }
    mark(a, 3);
    a.str_uimm(EA, 15, disp(3), 64);
    save_slot(a, EA, 7, false);
    save_slot(a, T1, 6, false);
    a.b_uncond()
}

// PC=53, both inputs positive and normal. For 1..53 exponent steps,
// the shifted addend splits into whole ulps and a left-aligned fraction.
// The first operand already encodes the correct biased exponent. If the
// whole part changes it, the spacing doubles and this shortcut cannot apply.
// A carry *after* rounding is fine. The store itself is exact and clears C1.
fn positive_add53(a: &mut Asm, slow_pair: &mut alloc::vec::Vec<usize>) -> usize {
    use hex_spell::arm64::{EQ, HI, LT, NE};
    a.shr(T2, T0, 52);
    a.shr(T3, T1, 52);
    a.sub(T2, T2, T3);
    a.sub_imm(ZR, T2, 1, false, 64, true);
    let reversed = a.branch(LT);
    a.sub_imm(ZR, T2, 54, false, 64, true);
    let align = a.branch(LT);
    // Strictly below half an ulp. Only round-up changes the sum.
    a.mov(EA, T0);
    a.imm(T3, 1);
    let tiny = a.b_uncond();
    a.patch(align);
    a.bits(T3, T1, 0, 52);
    a.emit(0xb2000000 | encode_logical_imm(1 << 52, 64).unwrap() | T3 << 5 | T3);
    a.op(0x9ac02400, EA, T3, T2);
    a.add(EA, EA, T0);
    a.sub(T2, ZR, T2);
    a.op(0x9ac02000, T3, T3, T2);
    a.xor(T2, EA, T0);
    a.shr(T2, T2, 52);
    let carry = a.cbnz(T2, 64);
    a.patch(tiny);
    a.ldr_uimm(T2, 17, off::FPU_CW, 16);
    a.bits(T2, T2, 10, 2);
    let nearest = a.cbz(T2, 32);
    a.sub_imm(ZR, T2, 2, false, 32, true);
    a.select(T3, T3, ZR, EQ);
    a.zero(T3);
    a.op(0x9a800400 | ((NE ^ 1) << 12), EA, EA, EA); // cinc ne
    let directed = a.b_uncond();
    a.patch(nearest);
    a.imm(T2, 1 << 63);
    a.cmp(T3, T2);
    a.bit(T2, EA, 0);
    a.select(T2, T2, ZR, EQ);
    a.op(0x9a800400 | ((HI ^ 1) << 12), EA, EA, EA); // cinc hi
    a.add(EA, EA, T2);
    a.patch(directed);
    let done = a.b_uncond();
    // ARM's rounding must match on the hardware route.
    a.patch(reversed);
    a.patch(carry);
    a.ldr_uimm(T2, 17, off::FPU_CW, 16);
    a.bits(T2, T2, 10, 2);
    slow_pair.push(a.cbnz(T2, 32));
    done
}

// Add two binary64 significands at PC=64, then round independently for
// FSTP. On this path PE was set on entry. With a normal p-bit x > 0,
// RN_p(sqrt(RN_p(x*x))) = x. In [1,sqrt(2)) the square error is at
// most half a unit in the last place of x, and in [sqrt(2),2) it is at
// most one such unit. Neither reaches the squared midpoint to a neighbour.
// Powers of two are exact. For a fault before FSTP we replay for C1.
fn extended_add(
    a: &mut Asm,
    disp: impl Fn(usize) -> usize,
    mut mark: impl FnMut(&mut Asm, usize),
    square: bool,
    slow_first: &mut alloc::vec::Vec<usize>,
    slow_pair: &mut alloc::vec::Vec<usize>,
) -> usize {
    use hex_spell::arm64::{EQ, HI, HS, NE};
    let end = if square { 6 } else { 3 };
    a.ldr_uimm(T2, 17, off::FPU_CW, 64);
    a.imm(T3, 0xffff_0020_037f);
    a.xor(T2, T2, T3);
    a.insert(T2, ZR, 25, 1); // Old C1 will be overwritten.
    if !square {
        a.insert(T2, ZR, 10, 2);
    }
    slow_first.push(a.cbnz(T2, 64));
    for (j, r) in [T0, T1].into_iter().enumerate() {
        if j == 1 {
            a.str_uimm(T0, 17, off::X87_RESULT, 64);
            mark(a, 1);
            a.ldr_uimm(T1, 15, disp(1), 64);
        }
        a.bits(T2, r, 52, if square { 12 } else { 11 });
        a.sub_imm(T2, T2, 512, false, 32, false);
        a.shr(T2, T2, 10);
        let fail = a.cbnz(T2, 32);
        if j == 0 {
            slow_first.push(fail)
        } else {
            slow_pair.push(fail)
        }
    }
    // The signed exponent difference is in -1023..1023. Removing
    // the sign contribution modulo 2048 maps negative gaps above 1024.
    a.shr(T2, T0, 52);
    a.shr(T3, T1, 52);
    a.sub(T2, T2, T3);
    if !square {
        a.bits(T2, T2, 0, 11);
    }
    a.sub_imm(T3, T2, 1, false, 64, false);
    a.sub_imm(ZR, T3, 63, false, 64, true);
    slow_pair.push(a.branch(HS)); // exponent difference outside 1..63
    a.str_uimm(T1, 17, off::X87_RESULT + 8, 64);
    if !square {
        a.xor(EA, T0, T1);
        a.zero(EA); // Preserve N through the non-flag-setting alignment.
    }
    for r in [T0, T1] {
        a.shl(r, r, 11);
        a.emit(0xb2000000 | encode_logical_imm(1 << 63, 64).unwrap() | r << 5 | r);
    }
    // Split Y into an aligned quotient and a left-justified remainder.
    a.op(0x9ac02400, T3, T1, T2);
    a.sub(T2, ZR, T2);
    a.op(0x9ac02000, EA, T1, T2);
    if !square {
        // Two's complement of the entire fixed-point addend. The high
        // half is floor(-Y) and the low half is its positive fraction.
        // Since X has eleven trailing zeroes, the tie parity is unchanged.
        let same_sign = a.branch(5); // b.pl
        a.op(0xeb000000, EA, ZR, EA); // subs
        a.op(0xda000000, T3, ZR, T3); // sbc
        a.patch(same_sign);
    }
    // T1 holds a rounding selector shared by the arithmetic and the
    // store. 0 means nearest-even, 1 truncates, 2 increases magnitude.
    let directed = if square {
        None
    } else {
        a.ldr_uimm(T1, 17, off::FPU_CW, 16);
        a.bits(T1, T1, 10, 2);
        let nearest = a.cbz(T1, 32);
        // Increase magnitude only for round down on a negative sum or
        // round up on a positive sum. RC=3 always truncates.
        a.ldr_uimm(T2, 17, off::X87_RESULT, 64);
        a.shr(T2, T2, 63);
        a.sub_imm(T1, T1, 1, false, 32, false);
        a.xor(T1, T1, T2);
        a.sub_imm(ZR, T1, 1, false, 32, true);
        a.set(T1, EQ);
        a.zero(EA);
        a.select(T2, T1, ZR, NE);
        a.add(T3, T3, T2);
        a.add_imm(T1, T1, 1, false, 32, false);
        let done = a.b_uncond();
        a.patch(nearest);
        Some(done)
    };
    a.imm(T2, 1 << 63);
    a.cmp(EA, T2);
    a.bit(T2, T3, 0);
    a.select(T2, T2, ZR, EQ);
    a.op(0x9a800400 | ((HI ^ 1) << 12), T3, T3, T3); // cinc hi
    a.add(T3, T3, T2);
    if let Some(site) = directed {
        a.patch(site);
        a.mov(EA, T1);
    }
    a.add(T0, T0, T3);
    // With gap >= 1 a carry wraps below 2^63. Subtraction can also
    // cross the lower boundary where the spacing halves. Replay equality
    // too, since a value just below the boundary may have rounded up.
    a.imm(T2, 1 << 63);
    a.cmp(T0, T2);
    let renormalise = a.branch(HI ^ 1);
    a.ldr_uimm(T1, 17, off::X87_RESULT, 64);
    if square {
        a.imm(T2, SQUARE as u64);
        a.str_uimm(T2, 17, off::X87_REPLAY, 16);
    }
    // Binary64 store. The implicit leading one increments the exponent.
    a.shr(T1, T1, 52);
    a.sub_imm(T1, T1, 1, false, 64, false);
    a.bits(T3, T0, 0, 11);
    let directed = if square {
        None
    } else {
        let nearest = a.cbz(EA, 32);
        a.zero(T3);
        a.bit(T2, EA, 1);
        a.select(T2, T2, ZR, NE);
        let done = a.b_uncond();
        a.patch(nearest);
        Some(done)
    };
    a.bit(T2, T0, 11);
    a.add_imm(T2, T2, 1023, false, 64, false);
    a.add(T2, T2, T3);
    a.shr(T2, T2, 11);
    if let Some(site) = directed {
        a.patch(site);
    }
    a.shl(EA, T1, 52);
    a.op(0x8b400000 | (11 << 10), EA, EA, T0); // add x12,x12,x6,lsr #11
    a.add(EA, EA, T2);
    mark(a, end);
    a.str_uimm(EA, 15, disp(end), 64);
    a.shl(T2, T2, 9);
    a.add_imm(T2, T2, 32, false, 32, false);
    a.str_uimm(T2, 17, off::FPU_SW, 16);
    if !square {
        // T1 still includes the binary64 sign in bit 11.
        a.bit(T3, T1, 11);
        a.insert(T1, ZR, 11, 1);
        a.insert(T1, T3, 15, 1);
    }
    a.imm(T2, 15361);
    a.add(T2, T2, T1);
    a.str_uimm(T0, 17, off::X87_ST + 56, 64);
    a.str_uimm(T2, 17, off::X87_ST + 78, 16);
    if square {
        a.str_uimm(ZR, 17, off::X87_REPLAY, 16);
        a.str_uimm(T0, 17, off::X87_ST + 48, 64);
        a.str_uimm(T2, 17, off::X87_ST + 76, 16);
    } else {
        a.ldr_uimm(T1, 17, off::X87_RESULT + 8, 64);
        save_slot(a, T1, 6, true);
    }
    a.str_uimm(ZR, 17, off::X87_RESULT, 64);
    a.str_uimm(ZR, 17, off::X87_RESULT + 8, 64);
    let done = a.b_uncond();
    a.patch(renormalise);
    a.ldr_uimm(T0, 17, off::X87_RESULT, 64);
    a.ldr_uimm(T1, 17, off::X87_RESULT + 8, 64);
    slow_pair.push(a.b_uncond());
    done
}
