//! Wave 7 general-purpose loop transformations for RUNE v2:
//! 1. `PrivStackBitSetFold`: private-stack constant propagation & short counted bit-set loop folding
//!    (honoring `wave6/CONTRACTS.md` "Known private bytes": keeps preamble stores, rejects side
//!    entries, proves private non-observable stack ownership, preserves partial-register high bits
//!    / 32-bit zero-extension, and restores final counter, shifted temporary, pointer, and flags).
//! 2. `CheckedStripMineLoop`: unified contract-checked strip-mining vectorizer for regular
//!    contiguous Integer (`i32x4` / `i64x2`) and FP (`f32x4` / `f64x2`) scalar maps (zero FMA,
//!    zero reassociation, loop-carried store->load hazard rejection, safe lookahead support,
//!    65-bit overflow-safe trip-count & disjointness guards, same-4KiB-page SEH proof, and exact
//!    scalar live-out & flag restoration).

use super::{StackVec, emit};
use crate::liveness;
use crate::trace::Trace;
use hex_spell::arm64::{Asm, HS, LO, NE, ZR, encode_logical_imm};
const LS: u32 = 9; // ARM64 unsigned <= (C==0 || Z==1)
use hex_state::FlagOp;
use iced_x86::{FlowControl, Instruction as I, Mnemonic::*, OpKind, Register};

#[inline]
fn is_high_byte(r: Register) -> bool {
    matches!(r, Register::AH | Register::BH | Register::CH | Register::DH)
}

#[inline]
fn emit_q_load(a: &mut Asm, vt: u32, base: u32, off: i32) {
    if off >= 0 && (off & 15) == 0 && off <= 65520 {
        a.vldr_uimm(vt, base, off as usize, 128);
    } else {
        debug_assert!((-256..=255).contains(&off));
        a.emit(0x3cc0_0000 | (((off as u32) & 0x1ff) << 12) | (base << 5) | vt);
    }
}

#[inline]
fn emit_q_store(a: &mut Asm, vt: u32, base: u32, off: i32) {
    if off >= 0 && (off & 15) == 0 && off <= 65520 {
        a.vstr_uimm(vt, base, off as usize, 128);
    } else {
        debug_assert!((-256..=255).contains(&off));
        a.emit(0x3c80_0000 | (((off as u32) & 0x1ff) << 12) | (base << 5) | vt);
    }
}

#[inline]
pub(super) fn emit_loop_align_nops(a: &mut Asm, loop_align: u8) {
    if loop_align >= 16 {
        let align_w = (loop_align as usize / 4).min(8);
        if align_w.is_power_of_two() {
            while (a.pos() & (align_w - 1)) != 0 {
                a.emit(0xd503_201f); // nop
            }
        }
    }
}

// ============================================================================
// 1. General Private-Stack Constant Propagation & Short Counted Loop Folding
// ============================================================================

pub(super) struct PrivStackBitSetFold {
    /// Earliest preheader instruction that must execute before the folded body.
    pub pre_start: usize,
    /// First instruction of the 7-instruction loop body.
    pub head: usize,
    /// Loop-closing `JNE head` (`head + 6`).
    pub tail: usize,
    pub acc_reg: u8,
    pub acc_width: u8,
    pub tmp_reg: u8,
    pub ptr_reg: u8,
    pub lim_reg: u8,
    pub mask: u64,
    pub last_byte: u8,
    pub last_shift: u64,
}

fn is_inc_ptr64(i: &I, ptr_reg: u8) -> bool {
    if i.has_lock_prefix() || i.op0_kind() != OpKind::Register || !i.op0_register().is_gpr64() {
        return false;
    }
    if i.op0_register().number() as u8 != ptr_reg {
        return false;
    }
    match i.mnemonic() {
        Inc => true,
        Add => i.try_immediate(1).ok() == Some(1),
        Lea => {
            i.segment_prefix() == Register::None
                && i.memory_base() == i.op0_register()
                && i.memory_index() == Register::None
                && i.memory_displacement64() == 1
        }
        _ => false,
    }
}

fn match_or_acc(i: &I, tmp_reg: u8) -> Option<(u8, u8)> {
    if i.mnemonic() != Or
        || i.has_lock_prefix()
        || i.op0_kind() != OpKind::Register
        || i.op1_kind() != OpKind::Register
    {
        return None;
    }
    let r0 = i.op0_register();
    let r1 = i.op1_register();
    if !r0.is_gpr() || !r1.is_gpr() || is_high_byte(r0) || is_high_byte(r1) {
        return None;
    }
    let w = hex_spell::width(i, 0);
    if !matches!(w, 8 | 16 | 32 | 64) {
        return None;
    }
    if r1.full_register().number() as u8 != tmp_reg {
        return None;
    }
    Some((r0.full_register().number() as u8, w as u8))
}

fn writes_mem_op(i: &I) -> bool {
    if matches!(
        i.mnemonic(),
        Maskmovq | Maskmovdqu | Vmaskmovdqu | Movdir64b | Enqcmd | Enqcmds
    ) {
        return true;
    }
    if matches!(
        i.mnemonic(),
        Nop | Lea
            | Cmp
            | Test
            | Bt
            | Prefetch
            | Prefetchw
            | Prefetchwt1
            | Prefetchnta
            | Prefetcht0
            | Prefetcht1
            | Prefetcht2
    ) {
        return false;
    }
    i.is_stack_instruction()
        || i.is_string_instruction()
        || i.op0_kind() == OpKind::Memory
        || (matches!(i.mnemonic(), Xchg | Xadd) && i.op1_kind() == OpKind::Memory)
}

/// Analyze whether trace `t` contains a provably-private preheader feeding the exact
/// 7-instruction bit-set reduction loop (`movzx ecx, byte [ptr]; mov tmp, 1; shl tmp, cl;
/// {inc ptr, or acc, tmp}; cmp ptr, lim; jne head`).
///
/// Honors all `wave6/CONTRACTS.md` "Known private bytes" preconditions:
/// - Straight-line preheader executes all immediate stack stores and both RSP-derived `LEA`s.
/// - No side entry into `(pre_start + 1)..=tail` (caller clears `publish_alt[head..=tail]`).
/// - In MT mode, requires either a freshly allocated `sub rsp, N` frame (`hi <= N`) with
///   stack-frame-only writes and zero calls/non-stack stores, OR `!rsp_escaped[pre_start]`.
#[allow(clippy::too_many_arguments)]
pub(super) fn analyze_priv_stack_fold(
    t: &Trace,
    unique_pred: &[Option<(u16, bool)>],
    publish_alt: &[bool],
    spec_fp_in_win: &[bool],
    spec_fp_start: &[Option<u16>],
    rsp_escaped: &[bool],
    no_tso: bool,
) -> Option<PrivStackBitSetFold> {
    let n = t.insns.len();
    if n < 10 {
        return None;
    }
    for head in 2..n.saturating_sub(6) {
        let tail = head + 6;
        let itail = &t.insns[tail];
        if itail.mnemonic() != Jne
            || !itail.is_jcc_short_or_near()
            || t.target_idx[tail] != Some(head)
        {
            continue;
        }
        // Straight-line 7-instruction loop body, with ONLY fallthrough from `head - 1` + backedge `tail`.
        if t.fall_idx[head - 1] != Some(head) {
            continue;
        }
        if (0..n).any(|p| {
            (p != tail && t.target_idx[p] == Some(head))
                || (p != head - 1 && t.fall_idx[p] == Some(head))
        }) {
            continue;
        }
        let mut body_ok = true;
        for m in head..=tail {
            let im = &t.insns[m];
            if t.unsupported == Some(im.ip())
                || t.leaf_entry_push[m].is_some()
                || t.inlined_ret[m].is_some()
                || spec_fp_in_win[m]
                || spec_fp_start[m].is_some()
                || im.has_lock_prefix()
                || (m > head && unique_pred[m] != Some(((m - 1) as u16, false)))
                || (m < tail
                    && (t.fall_idx[m] != Some(m + 1) || im.flow_control() != FlowControl::Next))
            {
                body_ok = false;
                break;
            }
        }
        if !body_ok {
            continue;
        }

        // Match exact 7-instruction bit-set reduction shape.
        let i0 = &t.insns[head];
        if i0.mnemonic() != Movzx
            || i0.op0_kind() != OpKind::Register
            || !matches!(i0.op0_register(), Register::ECX | Register::RCX)
            || i0.op1_kind() != OpKind::Memory
            || i0.memory_size().size() != 1
            || i0.segment_prefix() != Register::None
            || !i0.memory_base().is_gpr64()
            || i0.memory_index() != Register::None
            || i0.memory_displacement64() != 0
        {
            continue;
        }
        let ptr_reg = i0.memory_base().number() as u8;

        let i1 = &t.insns[head + 1];
        if i1.mnemonic() != Mov
            || i1.op0_kind() != OpKind::Register
            || !matches!(hex_spell::width(i1, 0), 32 | 64)
            || i1.try_immediate(1).ok() != Some(1)
        {
            continue;
        }
        let tmp_reg = i1.op0_register().full_register().number() as u8;

        let i2 = &t.insns[head + 2];
        if i2.mnemonic() != Shl
            || hex_spell::width(i2, 0) != 64
            || i2.op0_kind() != OpKind::Register
            || !i2.op0_register().is_gpr64()
            || i2.op0_register().number() as u8 != tmp_reg
            || i2.op1_kind() != OpKind::Register
            || i2.op1_register() != Register::CL
        {
            continue;
        }

        let i3 = &t.insns[head + 3];
        let i4 = &t.insns[head + 4];
        let (acc_reg, acc_width) = if is_inc_ptr64(i3, ptr_reg) {
            let Some(res) = match_or_acc(i4, tmp_reg) else {
                continue;
            };
            res
        } else if is_inc_ptr64(i4, ptr_reg) {
            let Some(res) = match_or_acc(i3, tmp_reg) else {
                continue;
            };
            res
        } else {
            continue;
        };

        let i5 = &t.insns[head + 5];
        if i5.mnemonic() != Cmp
            || hex_spell::width(i5, 0) != 64
            || i5.op0_kind() != OpKind::Register
            || !i5.op0_register().is_gpr64()
            || i5.op0_register().number() as u8 != ptr_reg
            || i5.op1_kind() != OpKind::Register
            || !i5.op1_register().is_gpr64()
        {
            continue;
        }
        let lim_reg = i5.op1_register().number() as u8;

        // Require 5 pairwise-distinct GPRs, none equal to RSP.
        let regs = [acc_reg, tmp_reg, hex_state::RCX as u8, ptr_reg, lim_reg];
        let mut distinct = true;
        for a in 0..5 {
            if regs[a] == hex_state::RSP as u8 {
                distinct = false;
                break;
            }
            for b in (a + 1)..5 {
                if regs[a] == regs[b] {
                    distinct = false;
                    break;
                }
            }
        }
        if !distinct {
            continue;
        }

        // Walk backward through the straight-line preheader block.
        let mut block_start = head - 1;
        loop {
            let ip = &t.insns[block_start];
            if ip.flow_control() != FlowControl::Next
                || ip.has_lock_prefix()
                || t.leaf_entry_push[block_start].is_some()
                || t.inlined_ret[block_start].is_some()
                || t.unsupported == Some(ip.ip())
            {
                block_start += 1;
                break;
            }
            if block_start == 0 {
                break;
            }
            if t.fall_idx[block_start - 1] != Some(block_start)
                || unique_pred[block_start] != Some(((block_start - 1) as u16, false))
            {
                break;
            }
            block_start -= 1;
        }
        if block_start >= head {
            continue;
        }

        // Locate latest definitions of `ptr_reg` (`lea ptr, [rsp + lo]`) and
        // `lim_reg` (`lea lim, [rsp + hi]`) with zero intervening RSP writes.
        let mut ptr_lea: Option<(usize, i64)> = None;
        let mut lim_lea: Option<(usize, i64)> = None;
        let mut ptr_bad = false;
        let mut lim_bad = false;
        for p in (block_start..head).rev() {
            let ip = &t.insns[p];
            if liveness::clobbers_gpr(ip, hex_state::RSP as u8) {
                break;
            }
            let match_rsp_lea = |reg: u8| -> Option<i64> {
                if ip.mnemonic() == Lea
                    && ip.op0_kind() == OpKind::Register
                    && ip.op0_register().is_gpr64()
                    && ip.op0_register().number() as u8 == reg
                    && ip.segment_prefix() == Register::None
                    && ip.memory_base() == Register::RSP
                    && ip.memory_index() == Register::None
                {
                    let d = ip.memory_displacement64() as i64;
                    if d >= 0 { Some(d) } else { None }
                } else {
                    None
                }
            };
            if ptr_lea.is_none() && !ptr_bad {
                if let Some(d) = match_rsp_lea(ptr_reg) {
                    ptr_lea = Some((p, d));
                } else if liveness::clobbers_gpr(ip, ptr_reg) {
                    ptr_bad = true;
                }
            }
            if lim_lea.is_none() && !lim_bad {
                if let Some(d) = match_rsp_lea(lim_reg) {
                    lim_lea = Some((p, d));
                } else if liveness::clobbers_gpr(ip, lim_reg) {
                    lim_bad = true;
                }
            }
            if (ptr_lea.is_some() || ptr_bad) && (lim_lea.is_some() || lim_bad) {
                break;
            }
        }
        let (Some((ptr_idx, lo)), Some((lim_idx, hi))) = (ptr_lea, lim_lea) else {
            continue;
        };
        if hi <= lo || hi - lo > 64 {
            continue;
        }
        let count = (hi - lo) as usize;

        // Collect all reaching immediate byte stores for `[rsp + lo .. rsp + hi)`.
        let mut known = [None::<u8>; 64];
        let mut filled = 0usize;
        let mut earliest_store = head;
        let mut mem_ok = true;
        for p in (block_start..head).rev() {
            let ip = &t.insns[p];
            if liveness::clobbers_gpr(ip, hex_state::RSP as u8) {
                break;
            }
            if !writes_mem_op(ip) {
                continue;
            }
            // Refuse any opaque/non-RSP store that could alias `[rsp + lo .. rsp + hi)`.
            if ip.is_stack_instruction()
                || ip.is_string_instruction()
                || ip.op0_kind() != OpKind::Memory
                || ip.segment_prefix() != Register::None
                || ip.memory_base() != Register::RSP
                || ip.memory_index() != Register::None
            {
                mem_ok = false;
                break;
            }
            let d = ip.memory_displacement64() as i64;
            let sz = ip.memory_size().size() as i64;
            if sz <= 0 || sz > 8 {
                mem_ok = false;
                break;
            }
            if d >= hi || d + sz <= lo {
                continue;
            }
            if ip.mnemonic() != Mov {
                mem_ok = false;
                break;
            }
            let Ok(imm) = ip.try_immediate(1) else {
                mem_ok = false;
                break;
            };
            earliest_store = p;
            for b in 0..sz {
                let off = d + b;
                if off >= lo && off < hi {
                    let slot = (off - lo) as usize;
                    if known[slot].is_none() {
                        known[slot] = Some(((imm >> (8 * b)) & 0xff) as u8);
                        filled += 1;
                    }
                }
            }
            if filled == count {
                break;
            }
        }
        if !mem_ok || filled != count {
            continue;
        }
        let mut pre_start = ptr_idx.min(lim_idx).min(earliest_store);

        // Reject any `publish_alt` inside `(pre_start + 1)..head` so no external arrival
        // can skip any preheader store or `LEA` (`publish_alt[(pre_start + 1)..=tail]` is cleared by caller).
        if ((pre_start + 1)..head).any(|m| publish_alt[m]) {
            continue;
        }

        // In MT mode (`!no_tso`), prove `[rsp + lo .. rsp + hi)` is unobservable to other threads
        // across the ENTIRE interval from the privacy anchor through `head` (no unchecked gap!):
        //
        // (A) `!rsp_escaped[pre_start]` AND every instruction in `pre_start..head` avoids RSP
        //     writes, locks, stack/string ops, and non-RSP stores (so nothing in `pre_start..head`
        //     can publish any `[rsp+d]` address to another thread before `head`).
        // OR
        // (B) A freshly allocated `sub rsp, frame_size` (`frame_size >= hi`) at `sub_idx < pre_start`
        //     within `block_start..pre_start` where:
        //       - No `publish_alt` exists in `(sub_idx + 1)..head` (and `pre_start` is widened to `sub_idx`).
        //       - Every instruction in `(sub_idx + 1)..head` avoids RSP writes, locks, stack/string ops,
        //         and any memory store outside the strictly fresh frame `[rsp + 0 .. rsp + frame_size)`
        //         (tracking exact `rbp_off = RBP - RSP` across `sub rsp, N` so compiler frame-pointer
        //         cookie stores like `[rbp + 7]` are strictly bounds-checked to `[0, frame_size)`!).
        if !no_tso {
            let mut priv_ok = false;
            if !rsp_escaped[pre_start] {
                let mut clean_tail = true;
                for p in pre_start..head {
                    let ip = &t.insns[p];
                    if liveness::clobbers_gpr(ip, hex_state::RSP as u8)
                        || ip.has_lock_prefix()
                        || ip.is_stack_instruction()
                        || ip.is_string_instruction()
                    {
                        clean_tail = false;
                        break;
                    }
                    if writes_mem_op(ip) {
                        let ok_rsp = ip.op0_kind() == OpKind::Memory
                            && ip.segment_prefix() == Register::None
                            && ip.memory_base() == Register::RSP
                            && ip.memory_index() == Register::None
                            && (1..=8).contains(&ip.memory_size().size());
                        if !ok_rsp {
                            clean_tail = false;
                            break;
                        }
                    }
                }
                priv_ok = clean_tail;
            }
            if !priv_ok {
                // Track forward across the ENTIRE `block_start..head` range for a clean `sub rsp, N`.
                let mut frame: Option<(usize, i64)> = None;
                let mut rbp_off: Option<i64> = None; // exact signed `RBP - RSP`
                for p in block_start..head {
                    let ip = &t.insns[p];
                    let m = ip.mnemonic();
                    if m == Lea
                        && ip.op0_kind() == OpKind::Register
                        && ip.op0_register() == Register::RBP
                        && ip.segment_prefix() == Register::None
                        && ip.memory_base() == Register::RSP
                        && ip.memory_index() == Register::None
                    {
                        rbp_off = Some(ip.memory_displacement64() as i64);
                        continue;
                    }
                    if m == Mov
                        && ip.op0_kind() == OpKind::Register
                        && ip.op0_register() == Register::RBP
                        && ip.op1_kind() == OpKind::Register
                        && ip.op1_register() == Register::RSP
                    {
                        rbp_off = Some(0);
                        continue;
                    }
                    if p < pre_start
                        && m == Sub
                        && ip.op0_kind() == OpKind::Register
                        && ip.op0_register() == Register::RSP
                        && let Ok(imm) = ip.try_immediate(1)
                        && (imm as i64) >= hi
                    {
                        let n = imm as i64;
                        frame = Some((p, n));
                        // `rsp_new = rsp_old - n`, so `rbp - rsp_new = (rbp - rsp_old) + n`.
                        rbp_off = rbp_off.and_then(|o| o.checked_add(n));
                        continue;
                    }
                    if liveness::clobbers_gpr(ip, hex_state::RBP as u8) {
                        rbp_off = None;
                    }
                    if let Some((_, fsz)) = frame {
                        if liveness::clobbers_gpr(ip, hex_state::RSP as u8)
                            || ip.has_lock_prefix()
                            || ip.is_stack_instruction()
                            || ip.is_string_instruction()
                        {
                            frame = None;
                            rbp_off = None;
                            continue;
                        }
                        if writes_mem_op(ip) {
                            let sz = ip.memory_size().size() as i64;
                            let eff_d = if ip.op0_kind() == OpKind::Memory
                                && ip.segment_prefix() == Register::None
                                && ip.memory_index() == Register::None
                                && (1..=64).contains(&sz)
                            {
                                if ip.memory_base() == Register::RSP {
                                    Some(ip.memory_displacement64() as i64)
                                } else if ip.memory_base() == Register::RBP {
                                    rbp_off.and_then(|o| {
                                        o.checked_add(ip.memory_displacement64() as i64)
                                    })
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            let in_fresh_frame = eff_d.is_some_and(|d| {
                                d >= 0 && d.checked_add(sz).is_some_and(|end| end <= fsz)
                            });
                            if !in_fresh_frame {
                                frame = None;
                            }
                        }
                    } else if liveness::clobbers_gpr(ip, hex_state::RSP as u8) {
                        rbp_off = None;
                    }
                }
                if let Some((sub_idx, _)) = frame
                    && !((sub_idx + 1)..head).any(|m| publish_alt[m])
                {
                    pre_start = pre_start.min(sub_idx);
                    priv_ok = true;
                }
            }
            if !priv_ok {
                continue;
            }
        }

        // Compute exact bit-set reduction mask and final iteration state.
        let mut mask = 0u64;
        for &b in &known[..count] {
            let v = b.unwrap();
            mask |= 1u64 << (v & 63);
        }
        let w_mask = if acc_width == 64 {
            u64::MAX
        } else {
            (1u64 << acc_width) - 1
        };
        mask &= w_mask;
        let last_byte = known[count - 1].unwrap();
        let last_shift = 1u64 << (last_byte & 63);

        return Some(PrivStackBitSetFold {
            pre_start,
            head,
            tail,
            acc_reg,
            acc_width,
            tmp_reg,
            ptr_reg,
            lim_reg,
            mask,
            last_byte,
            last_shift,
        });
    }
    None
}

/// Emit the exact 5-6 instruction Z3-proved replacement for `PrivStackBitSetFold`.
/// Returns `(nzcv_set, lazy_written)`.
pub(super) fn emit_priv_stack_fold(
    a: &mut Asm,
    f: &PrivStackBitSetFold,
    need_nzcv: bool,
    live_out_flags: bool,
) -> (bool, bool) {
    let rcx_h = hex_state::V2_GPRS[hex_state::RCX] as u32;
    let tmp_h = hex_state::V2_GPRS[f.tmp_reg as usize] as u32;
    let ptr_h = hex_state::V2_GPRS[f.ptr_reg as usize] as u32;
    let lim_h = hex_state::V2_GPRS[f.lim_reg as usize] as u32;
    let acc_h = hex_state::V2_GPRS[f.acc_reg as usize] as u32;

    // 1. Final loaded byte zero-extended into RCX.
    a.imm(rcx_h, f.last_byte as u64);
    // 2. Final shifted temporary `1 << (last_byte & 63)` (64-bit).
    a.imm(tmp_h, f.last_shift);
    // 3. Final pointer `ptr = limit`.
    a.mov(ptr_h, lim_h);
    // 4. Accumulator OR with constant mask, preserving [63:w) for 8/16-bit and zero-ext for 32-bit!
    match f.acc_width {
        8 | 16 | 64 => {
            if f.mask != 0 {
                if let Some(enc) = encode_logical_imm(f.mask, 64) {
                    a.emit(0xb200_0000 | enc | (acc_h << 5) | acc_h); // orr x_acc, x_acc, #mask
                } else {
                    a.imm(9, f.mask);
                    a.op(0xaa00_0000, acc_h, acc_h, 9); // orr x_acc, x_acc, x9
                }
            }
        }
        32 => {
            let m32 = f.mask as u32 as u64;
            if m32 == 0 {
                a.op(0x2a00_0000, acc_h, ZR, acc_h); // mov w_acc, w_acc (zero-extend!)
            } else if let Some(enc) = encode_logical_imm(m32, 32) {
                a.emit(0x3200_0000 | enc | (acc_h << 5) | acc_h); // orr w_acc, w_acc, #mask
            } else {
                a.imm(9, m32);
                a.op(0x2a00_0000, acc_h, acc_h, 9); // orr w_acc, w_acc, w9
            }
        }
        _ => unreachable!(),
    }
    // 5. Final equal-compare flags (`ptr == limit` -> ZF=1, PF=1, CF/AF/SF/OF=0 = `ZeroConst`).
    if need_nzcv {
        a.cmp(ptr_h, lim_h);
    }
    if live_out_flags {
        emit::emit_store_lazy_logic(a, 8, ZR);
    }
    (need_nzcv, live_out_flags)
}

// ============================================================================
// 2. Unified Z3-Contract-Checked Strip-Mining Vectorizer (Int32/64 & FP32/64)
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum SmKind {
    Fp32,
    Fp64,
    Int32,
    Int64,
}

impl SmKind {
    #[inline]
    pub(super) const fn is_fp(self) -> bool {
        matches!(self, Self::Fp32 | Self::Fp64)
    }
    #[inline]
    pub(super) const fn elem_size(self) -> u32 {
        match self {
            Self::Fp32 | Self::Int32 => 4,
            Self::Fp64 | Self::Int64 => 8,
        }
    }
    #[inline]
    pub(super) const fn lanes(self) -> u32 {
        16 / self.elem_size()
    }
    #[inline]
    pub(super) const fn elem_shift(self) -> u32 {
        match self {
            Self::Fp32 | Self::Int32 => 2,
            Self::Fp64 | Self::Int64 => 3,
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub(super) enum SmBound {
    Imm(i32),
    Reg(u8),
    Zero,
}

#[derive(Copy, Clone, Debug)]
pub(super) struct SmStream {
    pub base: u8,
    pub index: Option<(u8, u8)>, // (idx_reg, scale_shift 0..=3)
    pub min_off: i32,
    pub span_extra: u32,
    pub is_store: bool,
    pub ptr_reg: u32, // scratch GPR (12, 10, 7)
}

#[derive(Copy, Clone, Debug)]
pub(super) struct SmIvInc {
    pub reg: u8,
    pub step: i32, // per scalar iteration
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum SmBinOp {
    Add,
    Sub,
    Mul,
    Div,
    And,
    Or,
    Xor,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum SmShiftOp {
    Shl,
    Shr,
    Sar,
}

#[derive(Copy, Clone, Debug)]
pub(super) enum SmRhs {
    Vec(u8),
    Mem { stream: u8, rel_off: u16 },
    ScalarXmm(u8),
    ScalarGpr(u8),
    Imm(i32),
}

#[derive(Copy, Clone, Debug)]
pub(super) enum SmOp {
    Load { dst_v: u8, stream: u8, rel_off: u16 },
    Store { src_v: u8, stream: u8, rel_off: u16 },
    MovReg { dst_v: u8, src_v: u8 },
    BinOp { op: SmBinOp, dst_v: u8, lhs_v: u8, rhs: SmRhs },
    ShiftImm { op: SmShiftOp, dst_v: u8, src_v: u8, amt: u8 },
    Sqrt { dst_v: u8, src: SmRhs },
}

#[derive(Copy, Clone, Debug)]
pub(super) struct SmLiveOut {
    pub guest_reg: u8, // XMM index (if FP) or GPR index (if Int)
    pub host_v: u8,    // NEON vector reg holding final lanes
}

pub(super) struct CheckedStripMineLoop {
    pub head: usize,
    pub tail: usize,
    pub kind: SmKind,
    pub unroll: u32,
    pub step_iters: u32, // scalar iterations per vector loop iteration
    pub pairs: u32,      // number of 128-bit vector chunks emitted per vector loop iteration
    pub iv_reg: u8,
    pub iv_width: u8, // 32 or 64
    pub iv_step: i32, // per scalar iteration (+d for cmp latch, -d for dec/sub to zero)
    pub bound: SmBound,
    pub is_jb: bool,
    pub cmp_in_latch: bool, // true if `tail - 1` is `cmp iv, bound`, false if `sub/dec iv; jne`
    pub streams: StackVec<SmStream, 3>,
    pub iv_incs: StackVec<SmIvInc, 4>,
    pub ops: StackVec<SmOp, 16>,
    pub live_outs: StackVec<SmLiveOut, 4>,
    /// True if all ops belong to a single repeated group (e.g. `unroll = 3` AXPY) whose
    /// offsets advance by `+16` across `pairs`.
    pub repeat_group: bool,
}

fn match_iv_step(i: &I) -> Option<(u8, u8, i32)> {
    if i.has_lock_prefix() || i.op0_kind() != OpKind::Register || !i.op0_register().is_gpr() {
        return None;
    }
    let w = hex_spell::width(i, 0);
    if !matches!(w, 32 | 64) {
        return None;
    }
    let r = i.op0_register().full_register().number() as u8;
    if r == hex_state::RSP as u8 {
        return None;
    }
    match i.mnemonic() {
        Inc => Some((r, w as u8, 1)),
        Dec => Some((r, w as u8, -1)),
        Add => {
            let v = i.try_immediate(1).ok()? as i64;
            if v != 0 && v.abs() <= 256 {
                Some((r, w as u8, v as i32))
            } else {
                None
            }
        }
        Sub => {
            let v = i.try_immediate(1).ok()? as i64;
            if v != 0 && v.abs() <= 256 {
                Some((r, w as u8, -(v as i32)))
            } else {
                None
            }
        }
        Lea if w == 64 => {
            if i.segment_prefix() == Register::None
                && i.memory_base() == i.op0_register()
                && i.memory_index() == Register::None
            {
                let v = i.memory_displacement64() as i64;
                if v != 0 && v.abs() <= 256 {
                    return Some((r, 64, v as i32));
                }
            }
            None
        }
        _ => None,
    }
}

fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// Unified Z3-contract-checked strip-mining analyzer for regular contiguous Integer
/// (`i32`/`i64`) and FP (`f32`/`f64`) scalar maps.
///
/// Enforces every contract in `wave6/CONTRACTS.md` & `maps6.py`:
/// - Single-threaded (`no_tso`), and for FP maps `!strict_fp_nan && !daz_active`.
/// - Pure lane-independent scalar arithmetic preserving exact x86 operation order (no FMA/reassoc).
/// - Rejects loop-carried scalar register dependencies (every written reg is killed before read
///   in each iteration, and for FP every written XMM starts from a memory load so upper lanes = 0).
/// - Rejects partial overlaps and loop-carried store->load hazards (`lane_s < lane_l`, e.g.
///   AVCodec `8a150`), while permitting safe lookahead (`lane_s > lane_l` with `kl < ks`, e.g.
///   AVCodec `8412c0`).
#[allow(clippy::too_many_arguments)]
pub(super) fn analyze_strip_mine_loop(
    t: &Trace,
    unique_pred: &[Option<(u16, bool)>],
    publish_alt: &[bool],
    spec_fp_in_win: &[bool],
    spec_fp_start: &[Option<u16>],
    allow_fp: bool,
) -> Option<CheckedStripMineLoop> {
    let n = t.insns.len();
    for tail in 3..n {
        let itail = &t.insns[tail];
        if !matches!(itail.mnemonic(), Jne | Jb) || !itail.is_jcc_short_or_near() {
            continue;
        }
        let Some(head) = t.target_idx[tail] else {
            continue;
        };
        if head >= tail || tail - head < 3 || tail - head > 28 {
            continue;
        }
        // Straight-line body `head..=tail` with no internal branches, locks, or spec-FP.
        let mut body_ok = true;
        for m in head..=tail {
            let im = &t.insns[m];
            if t.leaf_entry_push[m].is_some()
                || t.inlined_ret[m].is_some()
                || spec_fp_in_win[m]
                || spec_fp_start[m].is_some()
                || im.has_lock_prefix()
                || (m > head
                    && (publish_alt[m] || unique_pred[m] != Some(((m - 1) as u16, false))))
                || (m < tail
                    && (t.fall_idx[m] != Some(m + 1) || im.flow_control() != FlowControl::Next))
            {
                body_ok = false;
                break;
            }
        }
        if !body_ok {
            continue;
        }

        // Parse latch: either `cmp iv, bound; jne/jb head` OR `sub/dec iv; jne head`.
        let is_jb = itail.mnemonic() == Jb;
        let last = &t.insns[tail - 1];
        let (stop, iv_reg, iv_width, bound, cmp_in_latch) = if last.mnemonic() == Cmp
            && last.op0_kind() == OpKind::Register
            && last.op0_register().is_gpr()
            && matches!(hex_spell::width(last, 0), 32 | 64)
        {
            let w = hex_spell::width(last, 0) as u8;
            let iv = last.op0_register().full_register().number() as u8;
            if iv == hex_state::RSP as u8 {
                continue;
            }
            let bnd = if last.op1_kind() == OpKind::Register
                && last.op1_register().is_gpr()
                && hex_spell::width(last, 1) as u8 == w
            {
                let lr = last.op1_register().full_register().number() as u8;
                if lr == iv || lr == hex_state::RSP as u8 {
                    continue;
                }
                // `bound` must be loop-invariant across `head..(tail - 1)`.
                if (head..(tail - 1)).any(|m| liveness::clobbers_gpr(&t.insns[m], lr)) {
                    continue;
                }
                SmBound::Reg(lr)
            } else if let Ok(v) = last.try_immediate(1) {
                let sv = if w == 32 { v as i32 as i64 } else { v as i64 };
                if !(0..=i32::MAX as i64).contains(&sv) {
                    continue;
                }
                SmBound::Imm(sv as i32)
            } else {
                continue;
            };
            (tail - 1, iv, w, bnd, true)
        } else if !is_jb && last.mnemonic() == Sub && let Some((iv, w, step)) = match_iv_step(last) {
            if step >= 0 {
                continue;
            }
            (tail, iv, w, SmBound::Zero, false)
        } else {
            continue;
        };

        if stop <= head + 1 {
            continue;
        }

        // Collect all memory base/index registers referenced in `head..stop`.
        let mut ptr_mask: u16 = 1u16 << iv_reg;
        for m in head..stop {
            let im = &t.insns[m];
            if im.mnemonic() == Lea {
                continue;
            }
            for op in 0..im.op_count() {
                if im.op_kind(op) == OpKind::Memory {
                    if im.memory_base().is_gpr() {
                        ptr_mask |= 1u16 << (im.memory_base().full_register().number() as u8);
                    }
                    if im.memory_index().is_gpr() {
                        ptr_mask |= 1u16 << (im.memory_index().full_register().number() as u8);
                    }
                }
            }
        }

        // Identify all induction/pointer update instructions in `head..stop`.
        let mut iv_mask: u16 = 0;
        let mut iv_stride = [0i32; 16];
        let mut iv_is_insn = [false; 32];
        let mut iv_incs = StackVec::<SmIvInc, 4>::new();
        let mut iv_ok = true;
        for m in head..stop {
            let im = &t.insns[m];
            if im.mnemonic() == Nop {
                continue;
            }
            let mut touches_ptr = false;
            for r in 0..16u8 {
                if (ptr_mask & (1u16 << r)) != 0 && liveness::clobbers_gpr(im, r) {
                    touches_ptr = true;
                    break;
                }
            }
            if !touches_ptr {
                continue;
            }
            let Some((r, rw, st)) = match_iv_step(im) else {
                iv_ok = false;
                break;
            };
            // Every memory pointer increment must be 64-bit; counter IV may be 32-bit if not a base/index.
            let is_mem_ptr = (head..stop).any(|k| {
                let ik = &t.insns[k];
                ik.mnemonic() != Lea
                    && (0..ik.op_count()).any(|op| {
                        ik.op_kind(op) == OpKind::Memory
                            && ((ik.memory_base().is_gpr()
                                && ik.memory_base().full_register().number() as u8 == r)
                                || (ik.memory_index().is_gpr()
                                    && ik.memory_index().full_register().number() as u8 == r))
                    })
            });
            if (is_mem_ptr && rw != 64) || (r == iv_reg && rw != iv_width) {
                iv_ok = false;
                break;
            }
            if (iv_mask & (1u16 << r)) != 0 || iv_incs.len() >= 4 {
                iv_ok = false;
                break;
            }
            iv_mask |= 1u16 << r;
            iv_stride[r as usize] = st;
            iv_is_insn[m - head] = true;
            iv_incs.push(SmIvInc { reg: r, step: st });
        }
        if !iv_ok || (iv_mask & (1u16 << iv_reg)) == 0 {
            continue;
        }
        let iv_step = iv_stride[iv_reg as usize];
        if cmp_in_latch && iv_step <= 0 {
            continue;
        }
        if !cmp_in_latch && iv_step >= 0 {
            continue;
        }

        // First try fast unrolled repeat-group matching (subsumes Wave 6 `Fp64AxpyLoop` `0x1940`
        // AND generalizes it to FP32/FP64/Int32/Int64 unrolled `U = 1..=4` loops!) and general
        // 1-step contiguous maps (`maps6.py::certify` contract).
        if let Some(res) = classify_and_certify_body(
            t,
            head,
            tail,
            stop,
            iv_reg,
            iv_width,
            iv_step,
            bound,
            is_jb,
            cmp_in_latch,
            ptr_mask,
            &iv_stride,
            &iv_is_insn,
            &iv_incs,
            allow_fp,
        ) {
            return Some(res);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn classify_and_certify_body(
    t: &Trace,
    head: usize,
    tail: usize,
    stop: usize,
    iv_reg: u8,
    iv_width: u8,
    iv_step: i32,
    bound: SmBound,
    is_jb: bool,
    cmp_in_latch: bool,
    ptr_mask: u16,
    iv_stride: &[i32; 16],
    iv_is_insn: &[bool; 32],
    iv_incs: &StackVec<SmIvInc, 4>,
    allow_fp: bool,
) -> Option<CheckedStripMineLoop> {
    // 1. Classify element kind (FP32 / FP64 / Int32 / Int64) and verify every body instruction.
    let mut kind: Option<SmKind> = None;
    let mut maths = 0usize;
    let mut store_count = 0usize;
    let mut body_ops_raw = StackVec::<usize, 28>::new();

    for m in head..stop {
        let im = &t.insns[m];
        if iv_is_insn[m - head] || im.mnemonic() == Nop {
            continue;
        }
        let mn = im.mnemonic();
        let k = match mn {
            Movss | Vmovss | Addss | Vaddss | Subss | Vsubss | Mulss | Vmulss | Divss | Vdivss
            | Sqrtss | Vsqrtss => {
                if !allow_fp {
                    return None;
                }
                SmKind::Fp32
            }
            Movsd | Vmovsd | Addsd | Vaddsd | Subsd | Vsubsd | Mulsd | Vmulsd | Divsd | Vdivsd
            | Sqrtsd | Vsqrtsd => {
                if !allow_fp {
                    return None;
                }
                SmKind::Fp64
            }
            Mov | Add | Sub | And | Or | Xor | Shl | Sal | Shr | Sar | Imul => {
                let w = hex_spell::width(im, 0);
                if mn == Imul && w != 32 {
                    return None; // ARM64 NEON has `mul.4s`, not `mul.2d`
                }
                match w {
                    32 => SmKind::Int32,
                    64 => SmKind::Int64,
                    _ => return None,
                }
            }
            _ => return None,
        };
        if let Some(prev) = kind {
            if prev != k {
                return None;
            }
        } else {
            kind = Some(k);
        }
        body_ops_raw.push(m);
    }
    let kind = kind?;
    if body_ops_raw.is_empty() {
        return None;
    }
    let elem_size = kind.elem_size();
    let lanes = kind.lanes();

    // 2. Discover streams, pre-increment displacements, scalar register dataflow, and
    //    record every `(op_idx, stream_idx, eff_off, is_store)` access for Z3-contract checking.
    #[derive(Copy, Clone, PartialEq, Eq)]
    struct StreamKey {
        base: u8,
        index: Option<(u8, u8)>,
    }
    #[derive(Copy, Clone)]
    struct StreamAcc {
        key: StreamKey,
        delta: i32,
        min_off: i32,
        max_off: i32,
        is_store: bool,
    }
    let mut s_accs = StackVec::<StreamAcc, 3>::new();

    #[derive(Copy, Clone)]
    struct MemAccess {
        op_pos: usize,
        stream: usize,
        eff_off: i32,
        is_store: bool,
    }
    let mut accesses = StackVec::<MemAccess, 24>::new();

    // Track pre-increment offsets of IV/pointer regs as we walk `head..stop`.
    let mut cur_disp = [0i32; 16];
    let mut touched_mask: u16 = 0; // guest regs written in body
    let mut live_in_mask: u16 = 0; // guest regs read BEFORE being written in body
    let mut reg_val_flags = [0u8; 16]; // bit0=from_mem, bit1=from_math
    let mut reg_first_def_is_load = [false; 16];

    // Map guest written regs -> NEON vector regs:
    // - FP: guest XMM `x` (`< 14`) -> host `v_x` (`0..14`).
    // - Int: single live GPR temp -> `v14` (zero guest XMM regs touched!).
    let mut reg_to_vec = [0xffu8; 16];
    let mut written_regs = StackVec::<u8, 4>::new();

    let find_or_add_stream = |im: &I,
                                  is_store: bool,
                                  cur_disp: &[i32; 16],
                                  s_accs: &mut StackVec<StreamAcc, 3>|
     -> Option<(usize, i32)> {
        if im.segment_prefix() != Register::None || im.is_ip_rel_memory_operand() {
            return None;
        }
        if im.memory_size().size() as u32 != elem_size {
            return None;
        }
        if !im.memory_base().is_gpr64() {
            return None;
        }
        let base = im.memory_base().number() as u8;
        if base == hex_state::RSP as u8 {
            return None;
        }
        let index = if im.memory_index() != Register::None {
            if !im.memory_index().is_gpr64() {
                return None;
            }
            let idx_r = im.memory_index().number() as u8;
            if idx_r == hex_state::RSP as u8 {
                return None;
            }
            let sc = im.memory_index_scale();
            let sh = match sc {
                1 => 0u8,
                2 => 1,
                4 => 2,
                8 => 3,
                _ => return None,
            };
            Some((idx_r, sh))
        } else {
            None
        };
        let scale = index.map_or(0i32, |(_, sh)| 1i32 << sh);
        let idx_stride = index.map_or(0i32, |(ir, _)| iv_stride[ir as usize]);
        let idx_disp = index.map_or(0i32, |(ir, _)| cur_disp[ir as usize]);
        let delta = iv_stride[base as usize].checked_add(idx_stride.checked_mul(scale)?)?;
        if delta <= 0 || (delta as u32) % elem_size != 0 || (delta as u32) > elem_size * 4 {
            return None;
        }
        let raw_disp = im.memory_displacement64() as i64;
        if !(-4095..=4095).contains(&raw_disp) {
            return None;
        }
        let eff_off = (raw_disp as i32)
            .checked_add(cur_disp[base as usize])?
            .checked_add(idx_disp.checked_mul(scale)?)?;
        if !(-4095..=4095).contains(&eff_off) {
            return None;
        }
        let key = StreamKey { base, index };
        let s_idx = if let Some(pos) = s_accs.as_slice().iter().position(|s| s.key == key) {
            let sa = &mut s_accs.as_mut_slice()[pos];
            if sa.delta != delta {
                return None;
            }
            sa.min_off = sa.min_off.min(eff_off);
            sa.max_off = sa.max_off.max(eff_off);
            sa.is_store |= is_store;
            pos
        } else {
            if s_accs.len() >= 3 {
                return None;
            }
            let pos = s_accs.len();
            s_accs.push(StreamAcc {
                key,
                delta,
                min_off: eff_off,
                max_off: eff_off,
                is_store,
            });
            pos
        };
        Some((s_idx, eff_off))
    };

    // Temporary decoded ops (offsets finalized relative to each stream's `min_off` in step 4).
    #[derive(Copy, Clone)]
    enum RawOp {
        Load { dst_v: u8, stream: usize, eff_off: i32 },
        Store { src_v: u8, stream: usize, eff_off: i32 },
        MovReg { dst_v: u8, src_v: u8 },
        BinOpMem { op: SmBinOp, dst_v: u8, lhs_v: u8, stream: usize, eff_off: i32 },
        BinOpOther { op: SmBinOp, dst_v: u8, lhs_v: u8, rhs: SmRhs },
        ShiftImm { op: SmShiftOp, dst_v: u8, src_v: u8, amt: u8 },
        SqrtMem { dst_v: u8, stream: usize, eff_off: i32 },
        SqrtVec { dst_v: u8, src_v: u8 },
    }
    let mut raw_ops = StackVec::<RawOp, 24>::new();

    for m in head..stop {
        let im = &t.insns[m];
        if iv_is_insn[m - head] {
            let (r, _, st) = match_iv_step(im)?;
            cur_disp[r as usize] += st;
            continue;
        }
        if im.mnemonic() == Nop {
            continue;
        }
        let mn = im.mnemonic();
        let is_mov = matches!(mn, Mov | Movss | Movsd | Vmovss | Vmovsd);
        let is_sqrt = matches!(mn, Sqrtss | Sqrtsd | Vsqrtss | Vsqrtsd);
        let is_shift = matches!(mn, Shl | Sal | Shr | Sar);
        let is_3op_vex = im.op_count() == 3 && kind.is_fp();

        // Memory-destination instructions must be pure stores (`mov`/`movss`/`movsd`).
        if im.op0_kind() == OpKind::Memory {
            if !is_mov || im.op1_kind() != OpKind::Register {
                return None;
            }
            let src_r = im.op1_register();
            let src_idx = if kind.is_fp() {
                if !src_r.is_xmm() || src_r.number() >= 14 {
                    return None;
                }
                src_r.number() as u8
            } else {
                if !src_r.is_gpr()
                    || is_high_byte(src_r)
                    || hex_spell::width(im, 1) as u32 != elem_size * 8
                {
                    return None;
                }
                src_r.full_register().number() as u8
            };
            if (touched_mask & (1u16 << src_idx)) == 0 {
                return None; // pure store of invariant reg isn't a map
            }
            if reg_val_flags[src_idx as usize] != 3 {
                return None; // must combine memory load + arithmetic
            }
            let (s_idx, eff_off) = find_or_add_stream(im, true, &cur_disp, &mut s_accs)?;
            let op_pos = raw_ops.len();
            if accesses.len() >= 24 || raw_ops.len() >= 24 {
                return None;
            }
            accesses.push(MemAccess {
                op_pos,
                stream: s_idx,
                eff_off,
                is_store: true,
            });
            raw_ops.push(RawOp::Store {
                src_v: reg_to_vec[src_idx as usize],
                stream: s_idx,
                eff_off,
            });
            store_count += 1;
            continue;
        }

        // Register destination.
        if im.op0_kind() != OpKind::Register {
            return None;
        }
        let dst_r = im.op0_register();
        let dst_idx = if kind.is_fp() {
            if !dst_r.is_xmm() || dst_r.number() >= 14 {
                return None;
            }
            dst_r.number() as u8
        } else {
            if !dst_r.is_gpr()
                || is_high_byte(dst_r)
                || hex_spell::width(im, 0) as u32 != elem_size * 8
            {
                return None;
            }
            let g = dst_r.full_register().number() as u8;
            if g == hex_state::RSP as u8 || (ptr_mask & (1u16 << g)) != 0 {
                return None;
            }
            g
        };

        // Check `dst_idx` is not a loop-carried live-in scalar (would create cross-lane reg dep).
        if (live_in_mask & (1u16 << dst_idx)) != 0 {
            return None;
        }

        // Assign NEON vector reg for `dst_idx`.
        let dst_v = if reg_to_vec[dst_idx as usize] != 0xff {
            reg_to_vec[dst_idx as usize]
        } else if kind.is_fp() {
            if written_regs.len() >= 4 {
                return None;
            }
            reg_to_vec[dst_idx as usize] = dst_idx;
            written_regs.push(dst_idx);
            dst_idx
        } else {
            // Integer map: keep all live values in scratch `v14` (touching ZERO guest XMMs!).
            if !written_regs.is_empty() {
                return None;
            }
            reg_to_vec[dst_idx as usize] = 14;
            written_regs.push(dst_idx);
            14
        };

        if is_mov {
            if im.op1_kind() == OpKind::Memory {
                let (s_idx, eff_off) = find_or_add_stream(im, false, &cur_disp, &mut s_accs)?;
                if accesses.len() >= 24 || raw_ops.len() >= 24 {
                    return None;
                }
                accesses.push(MemAccess {
                    op_pos: raw_ops.len(),
                    stream: s_idx,
                    eff_off,
                    is_store: false,
                });
                raw_ops.push(RawOp::Load {
                    dst_v,
                    stream: s_idx,
                    eff_off,
                });
                if (touched_mask & (1u16 << dst_idx)) == 0 {
                    reg_first_def_is_load[dst_idx as usize] = true;
                }
                touched_mask |= 1u16 << dst_idx;
                reg_val_flags[dst_idx as usize] = 1;
                continue;
            } else if im.op1_kind() == OpKind::Register && !kind.is_fp() {
                // Integer reg-to-reg mov from touched reg.
                let sr = im.op1_register();
                if !sr.is_gpr()
                    || is_high_byte(sr)
                    || hex_spell::width(im, 1) as u32 != elem_size * 8
                {
                    return None;
                }
                let s_idx = sr.full_register().number() as u8;
                if (touched_mask & (1u16 << s_idx)) == 0 || reg_to_vec[s_idx as usize] == 0xff {
                    return None;
                }
                if raw_ops.len() >= 24 {
                    return None;
                }
                raw_ops.push(RawOp::MovReg {
                    dst_v,
                    src_v: reg_to_vec[s_idx as usize],
                });
                touched_mask |= 1u16 << dst_idx;
                reg_val_flags[dst_idx as usize] = reg_val_flags[s_idx as usize];
                continue;
            } else {
                // Reject reg-reg SSE `movss`/`movsd` (preserves upper bits of dst) and imm movs.
                return None;
            }
        }

        // For FP maps, require every written XMM to have started from a memory load so upper lanes are 0.
        if kind.is_fp() && (touched_mask & (1u16 << dst_idx)) == 0 && !is_3op_vex && !is_sqrt {
            return None;
        }

        maths += 1;

        if is_sqrt {
            let src_op = if im.op_count() == 3 { 2 } else { 1 };
            // 2-op SSE `sqrtss/sqrtsd xmm, [mem]` preserves upper bits if `dst` wasn't loaded first!
            if im.op_count() == 2 && !reg_first_def_is_load[dst_idx as usize] {
                return None;
            }
            if im.op_count() == 3 {
                // `vsqrtss xmm_d, xmm_n, src`: copies upper bits from `xmm_n`, require `xmm_n` loaded!
                let nr = im.op1_register();
                if !nr.is_xmm() || nr.number() >= 14 || !reg_first_def_is_load[nr.number()] {
                    return None;
                }
            }
            match im.op_kind(src_op) {
                OpKind::Memory => {
                    let (s_idx, eff_off) = find_or_add_stream(im, false, &cur_disp, &mut s_accs)?;
                    if accesses.len() >= 24 || raw_ops.len() >= 24 {
                        return None;
                    }
                    accesses.push(MemAccess {
                        op_pos: raw_ops.len(),
                        stream: s_idx,
                        eff_off,
                        is_store: false,
                    });
                    raw_ops.push(RawOp::SqrtMem {
                        dst_v,
                        stream: s_idx,
                        eff_off,
                    });
                    reg_val_flags[dst_idx as usize] = 3;
                }
                OpKind::Register => {
                    let sr = im.op_register(src_op);
                    if !sr.is_xmm() || sr.number() >= 14 {
                        return None;
                    }
                    let si = sr.number() as u8;
                    if (touched_mask & (1u16 << si)) == 0 {
                        return None;
                    }
                    if raw_ops.len() >= 24 {
                        return None;
                    }
                    raw_ops.push(RawOp::SqrtVec {
                        dst_v,
                        src_v: reg_to_vec[si as usize],
                    });
                    reg_val_flags[dst_idx as usize] = reg_val_flags[si as usize] | 2;
                }
                _ => return None,
            }
            touched_mask |= 1u16 << dst_idx;
            if (touched_mask & (1u16 << dst_idx)) != 0 {
                reg_first_def_is_load[dst_idx as usize] = true;
            }
            continue;
        }

        if is_shift {
            let Ok(imm) = im.try_immediate(1) else {
                return None;
            };
            let bits = elem_size * 8;
            let amt = (imm as u32) & (bits - 1);
            if amt == 0 || (touched_mask & (1u16 << dst_idx)) == 0 {
                return None;
            }
            let sop = match mn {
                Shl | Sal => SmShiftOp::Shl,
                Shr => SmShiftOp::Shr,
                Sar => SmShiftOp::Sar,
                _ => unreachable!(),
            };
            if raw_ops.len() >= 24 {
                return None;
            }
            raw_ops.push(RawOp::ShiftImm {
                op: sop,
                dst_v,
                src_v: dst_v,
                amt: amt as u8,
            });
            reg_val_flags[dst_idx as usize] |= 2;
            continue;
        }

        // Binary op (`add`, `sub`, `mul`/`imul`, `div`, `and`, `or`, `xor`).
        let bin_op = match mn {
            Add | Addss | Vaddss | Addsd | Vaddsd => SmBinOp::Add,
            Sub | Subss | Vsubss | Subsd | Vsubsd => SmBinOp::Sub,
            Imul | Mulss | Vmulss | Mulsd | Vmulsd => SmBinOp::Mul,
            Divss | Vdivss | Divsd | Vdivsd => SmBinOp::Div,
            And => SmBinOp::And,
            Or => SmBinOp::Or,
            Xor => SmBinOp::Xor,
            _ => return None,
        };
        if mn == Imul && im.op_count() != 2 {
            // Also allow 3-op `imul r32, r32, imm` when src == dst or src is touched!
            if im.op_count() != 3 || im.op1_kind() != OpKind::Register {
                return None;
            }
        }
        let (lhs_idx, rhs_op_i) = if is_3op_vex || (mn == Imul && im.op_count() == 3) {
            let lr = im.op1_register();
            let li = if kind.is_fp() {
                if !lr.is_xmm() || lr.number() >= 14 {
                    return None;
                }
                lr.number() as u8
            } else {
                if !lr.is_gpr()
                    || is_high_byte(lr)
                    || hex_spell::width(im, 1) as u32 != elem_size * 8
                {
                    return None;
                }
                lr.full_register().number() as u8
            };
            if (touched_mask & (1u16 << li)) == 0 {
                return None;
            }
            if kind.is_fp() && !reg_first_def_is_load[li as usize] {
                return None;
            }
            (li, 2u32)
        } else {
            if (touched_mask & (1u16 << dst_idx)) == 0 {
                return None;
            }
            (dst_idx, 1u32)
        };
        let lhs_v = reg_to_vec[lhs_idx as usize];
        let mut val = reg_val_flags[lhs_idx as usize] | 2;

        if im.op_kind(rhs_op_i) == OpKind::Memory {
            let (s_idx, eff_off) = find_or_add_stream(im, false, &cur_disp, &mut s_accs)?;
            if accesses.len() >= 24 || raw_ops.len() >= 24 {
                return None;
            }
            accesses.push(MemAccess {
                op_pos: raw_ops.len(),
                stream: s_idx,
                eff_off,
                is_store: false,
            });
            raw_ops.push(RawOp::BinOpMem {
                op: bin_op,
                dst_v,
                lhs_v,
                stream: s_idx,
                eff_off,
            });
            val |= 1;
        } else if im.op_kind(rhs_op_i) == OpKind::Register {
            let rr = im.op_register(rhs_op_i);
            let rhs = if kind.is_fp() {
                if !rr.is_xmm() || rr.number() >= 14 {
                    return None;
                }
                let ri = rr.number() as u8;
                if (touched_mask & (1u16 << ri)) != 0 {
                    val |= reg_val_flags[ri as usize];
                    SmRhs::Vec(reg_to_vec[ri as usize])
                } else {
                    if ri == dst_idx {
                        return None; // loop-carried 3-op VEX recurrence (`dst == op2`)!
                    }
                    live_in_mask |= 1u16 << ri;
                    SmRhs::ScalarXmm(ri)
                }
            } else {
                if !rr.is_gpr()
                    || is_high_byte(rr)
                    || hex_spell::width(im, rhs_op_i) as u32 != elem_size * 8
                {
                    return None;
                }
                let ri = rr.full_register().number() as u8;
                if (ptr_mask & (1u16 << ri)) != 0 || ri == hex_state::RSP as u8 {
                    return None;
                }
                if (touched_mask & (1u16 << ri)) != 0 {
                    val |= reg_val_flags[ri as usize];
                    SmRhs::Vec(reg_to_vec[ri as usize])
                } else {
                    if ri == dst_idx {
                        return None;
                    }
                    live_in_mask |= 1u16 << ri;
                    SmRhs::ScalarGpr(ri)
                }
            };
            if raw_ops.len() >= 24 {
                return None;
            }
            raw_ops.push(RawOp::BinOpOther {
                op: bin_op,
                dst_v,
                lhs_v,
                rhs,
            });
        } else if !kind.is_fp()
            && let Ok(imm) = im.try_immediate(rhs_op_i)
        {
            let sv = if elem_size == 4 {
                imm as i32 as i64
            } else {
                imm as i64
            };
            if !(i32::MIN as i64..=i32::MAX as i64).contains(&sv) {
                return None;
            }
            if raw_ops.len() >= 24 {
                return None;
            }
            raw_ops.push(RawOp::BinOpOther {
                op: bin_op,
                dst_v,
                lhs_v,
                rhs: SmRhs::Imm(sv as i32),
            });
        } else {
            return None;
        }
        touched_mask |= 1u16 << dst_idx;
        if kind.is_fp() && is_3op_vex {
            reg_first_def_is_load[dst_idx as usize] = true;
        }
        reg_val_flags[dst_idx as usize] = val;
    }

    if (live_in_mask & touched_mask) != 0 || store_count == 0 || maths == 0 || s_accs.is_empty() {
        return None;
    }
    // Must have at least one load stream.
    if !accesses.as_slice().iter().any(|a| !a.is_store) {
        return None;
    }
    // Verify every stream has the SAME positive element count `unroll = delta / elem_size` (`1..=4`).
    let unroll = (s_accs.as_slice()[0].delta as u32) / elem_size;
    if !(1..=4).contains(&unroll) {
        return None;
    }
    for s in s_accs.as_slice() {
        if (s.delta as u32) != unroll * elem_size {
            return None;
        }
    }

    let abs_iv = iv_step.unsigned_abs();
    let track_elems = abs_iv == unroll && !abs_iv.is_power_of_two();
    if !track_elems && (!abs_iv.is_power_of_two() || !unroll.is_power_of_two()) {
        return None;
    }

    // 3. Z3-Contract Symbolic Cross-Lane Dependence & Partial-Overlap Check (`maps6.py`)!
    let step_iters = lanes / gcd_u32(unroll, lanes);
    let total_elems = unroll * step_iters;
    let pairs = total_elems / lanes;
    if !(1..=4).contains(&pairs) {
        return None;
    }
    // For every stream, simulate `step_iters` scalar iterations (`lane_iter = 0..step_iters`):
    for (s_idx, sa) in s_accs.as_slice().iter().enumerate() {
        // Verify contiguous store offsets (if any) and contiguous load offsets (if any).
        let check_contig = |want_store: bool| -> bool {
            let mut min_o = i32::MAX;
            let mut max_o = i32::MIN;
            for a in accesses.as_slice() {
                if a.stream == s_idx && a.is_store == want_store {
                    min_o = min_o.min(a.eff_off);
                    max_o = max_o.max(a.eff_off);
                }
            }
            if min_o > max_o {
                return true;
            }
            if (max_o - min_o) as u32 % elem_size != 0 {
                return false;
            }
            // Every accessed offset must align mod `elem_size` with `min_o`.
            accesses.as_slice().iter().all(|a| {
                a.stream != s_idx
                    || a.is_store != want_store
                    || ((a.eff_off - min_o) as u32) % elem_size == 0
            })
        };
        if !check_contig(false) || !check_contig(true) {
            return None;
        }
        // Check EVERY pair of accesses on this stream across `0..step_iters`:
        let sim_iters = step_iters.max(lanes);
        for a in accesses.as_slice() {
            if a.stream != s_idx {
                continue;
            }
            for b in accesses.as_slice() {
                if b.stream != s_idx {
                    continue;
                }
                for la in 0..sim_iters {
                    let addr_a = a.eff_off + (la as i32) * sa.delta;
                    for lb in 0..sim_iters {
                        let addr_b = b.eff_off + (lb as i32) * sa.delta;
                        let diff = (addr_a - addr_b).unsigned_abs();
                        // Reject partial element overlap!
                        if diff > 0 && diff < elem_size {
                            return None;
                        }
                        if diff == 0 {
                            // Store -> Load loop-carried dependency (`la < lb`): REJECT (e.g. AVCodec 8a150)!
                            if a.is_store && !b.is_store && la < lb {
                                return None;
                            }
                            // Load -> later-lane Store (`la < lb`, safe lookahead like AVCodec 8412c0):
                            // valid ONLY when load precedes store in body (`a.op_pos < b.op_pos`)!
                            if !a.is_store && b.is_store && la < lb && a.op_pos >= b.op_pos {
                                return None;
                            }
                            // Reject colliding stores across distinct ops/lanes.
                            if a.is_store && b.is_store && (a.op_pos != b.op_pos || la != lb) {
                                return None;
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. Lower into compact `SmStream` + `SmOp` template!
    let ptr_pool = [12u32, 10u32, 7u32];
    let mut streams = StackVec::<SmStream, 3>::new();
    for (idx, sa) in s_accs.as_slice().iter().enumerate() {
        let span_end = sa.max_off + (elem_size as i32);
        let base_end = sa.min_off + sa.delta;
        let span_extra = (span_end - base_end).max(0) as u32;
        if span_extra > 128 {
            return None;
        }
        streams.push(SmStream {
            base: sa.key.base,
            index: sa.key.index,
            min_off: sa.min_off,
            span_extra,
            is_store: sa.is_store,
            ptr_reg: ptr_pool[idx],
        });
    }
    // 3-stream disjointness check uses `cmp x6, x9, lsl #sh` (requires `span_extra == 0`).
    if streams.len() == 3 && streams.as_slice().iter().any(|s| s.span_extra != 0) {
        return None;
    }

    // If `unroll > 1`, verify that `raw_ops` consists of `unroll` identical consecutive groups
    // advancing by `+elem_size` on every memory op (like `0x1940` 3x-unrolled AXPY!).
    let repeat_group = unroll > 1;
    let group_len = if repeat_group {
        if raw_ops.len() % (unroll as usize) != 0 {
            return None;
        }
        raw_ops.len() / (unroll as usize)
    } else {
        raw_ops.len()
    };
    if group_len == 0 || group_len > 16 {
        return None;
    }
    if repeat_group {
        for g in 1..(unroll as usize) {
            let expected_step = (g as i32) * (elem_size as i32);
            for j in 0..group_len {
                let op0 = raw_ops.as_slice()[j];
                let opg = raw_ops.as_slice()[g * group_len + j];
                let same = match (op0, opg) {
                    (
                        RawOp::Load { dst_v: d0, stream: s0, eff_off: o0 },
                        RawOp::Load { dst_v: dg, stream: sg, eff_off: og },
                    ) => d0 == dg && s0 == sg && og == o0 + expected_step,
                    (
                        RawOp::Store { src_v: d0, stream: s0, eff_off: o0 },
                        RawOp::Store { src_v: dg, stream: sg, eff_off: og },
                    ) => d0 == dg && s0 == sg && og == o0 + expected_step,
                    (
                        RawOp::MovReg { dst_v: d0, src_v: s0 },
                        RawOp::MovReg { dst_v: dg, src_v: sg },
                    ) => d0 == dg && s0 == sg,
                    (
                        RawOp::BinOpMem { op: b0, dst_v: d0, lhs_v: l0, stream: s0, eff_off: o0 },
                        RawOp::BinOpMem { op: bg, dst_v: dg, lhs_v: lg, stream: sg, eff_off: og },
                    ) => b0 == bg && d0 == dg && l0 == lg && s0 == sg && og == o0 + expected_step,
                    (
                        RawOp::BinOpOther { op: b0, dst_v: d0, lhs_v: l0, rhs: r0 },
                        RawOp::BinOpOther { op: bg, dst_v: dg, lhs_v: lg, rhs: rg },
                    ) => {
                        b0 == bg
                            && d0 == dg
                            && l0 == lg
                            && match (r0, rg) {
                                (SmRhs::Vec(a), SmRhs::Vec(b)) => a == b,
                                (SmRhs::ScalarXmm(a), SmRhs::ScalarXmm(b)) => a == b,
                                (SmRhs::ScalarGpr(a), SmRhs::ScalarGpr(b)) => a == b,
                                (SmRhs::Imm(a), SmRhs::Imm(b)) => a == b,
                                _ => false,
                            }
                    }
                    (
                        RawOp::ShiftImm { op: o0, dst_v: d0, src_v: s0, amt: a0 },
                        RawOp::ShiftImm { op: og, dst_v: dg, src_v: sg, amt: ag },
                    ) => o0 == og && d0 == dg && s0 == sg && a0 == ag,
                    (
                        RawOp::SqrtMem { dst_v: d0, stream: s0, eff_off: o0 },
                        RawOp::SqrtMem { dst_v: dg, stream: sg, eff_off: og },
                    ) => d0 == dg && s0 == sg && og == o0 + expected_step,
                    (
                        RawOp::SqrtVec { dst_v: d0, src_v: s0 },
                        RawOp::SqrtVec { dst_v: dg, src_v: sg },
                    ) => d0 == dg && s0 == sg,
                    _ => false,
                };
                if !same {
                    return None;
                }
            }
        }
    }

    let mut ops = StackVec::<SmOp, 16>::new();
    for j in 0..group_len {
        let rop = &raw_ops.as_slice()[j];
        let sm_op = match *rop {
            RawOp::Load { dst_v, stream, eff_off } => {
                let rel = eff_off - streams.as_slice()[stream].min_off;
                if !(0..=192).contains(&rel) {
                    return None;
                }
                SmOp::Load { dst_v, stream: stream as u8, rel_off: rel as u16 }
            }
            RawOp::Store { src_v, stream, eff_off } => {
                let rel = eff_off - streams.as_slice()[stream].min_off;
                if !(0..=192).contains(&rel) {
                    return None;
                }
                SmOp::Store { src_v, stream: stream as u8, rel_off: rel as u16 }
            }
            RawOp::MovReg { dst_v, src_v } => SmOp::MovReg { dst_v, src_v },
            RawOp::BinOpMem { op, dst_v, lhs_v, stream, eff_off } => {
                let rel = eff_off - streams.as_slice()[stream].min_off;
                if !(0..=192).contains(&rel) {
                    return None;
                }
                SmOp::BinOp {
                    op,
                    dst_v,
                    lhs_v,
                    rhs: SmRhs::Mem { stream: stream as u8, rel_off: rel as u16 },
                }
            }
            RawOp::BinOpOther { op, dst_v, lhs_v, rhs } => SmOp::BinOp { op, dst_v, lhs_v, rhs },
            RawOp::ShiftImm { op, dst_v, src_v, amt } => SmOp::ShiftImm { op, dst_v, src_v, amt },
            RawOp::SqrtMem { dst_v, stream, eff_off } => {
                let rel = eff_off - streams.as_slice()[stream].min_off;
                if !(0..=192).contains(&rel) {
                    return None;
                }
                SmOp::Sqrt {
                    dst_v,
                    src: SmRhs::Mem { stream: stream as u8, rel_off: rel as u16 },
                }
            }
            RawOp::SqrtVec { dst_v, src_v } => SmOp::Sqrt {
                dst_v,
                src: SmRhs::Vec(src_v),
            },
        };
        ops.push(sm_op);
    }

    // For `SmStream` with 3 streams, require power-of-two `delta` and `span_extra == 0` so
    // `cmp x6, x9, lsl #shift` checks disjointness without needing an extra temp GPR!
    if streams.len() == 3 {
        let d = unroll * elem_size;
        if !d.is_power_of_two() || streams.as_slice().iter().any(|s| s.span_extra != 0) {
            return None;
        }
    }
    // Check `iv_step` and `delta_bytes` are shift-divisible without needing hardware division:
    // either `delta_bytes` is a power of 2 AND `abs_iv` is a power of 2, OR `abs_iv == unroll`
    // (tracking elements directly in `x9`, e.g. `unroll = 3, iv_step = 3`!).
    let abs_iv = iv_step.unsigned_abs();
    let delta_bytes = unroll * elem_size;
    let shift_ok = (delta_bytes.is_power_of_two() && abs_iv.is_power_of_two())
        || (abs_iv == unroll && !abs_iv.is_power_of_two());
    if !shift_ok {
        return None;
    }

    let mut live_outs = StackVec::<SmLiveOut, 4>::new();
    for &gr in written_regs.as_slice() {
        live_outs.push(SmLiveOut {
            guest_reg: gr,
            host_v: reg_to_vec[gr as usize],
        });
    }

    let mut iv_incs_out = StackVec::<SmIvInc, 4>::new();
    for &inc in iv_incs.as_slice() {
        iv_incs_out.push(inc);
    }
    Some(CheckedStripMineLoop {
        head,
        tail,
        kind,
        unroll,
        step_iters,
        pairs,
        iv_reg,
        iv_width,
        iv_step,
        bound,
        is_jb,
        cmp_in_latch,
        streams,
        iv_incs: iv_incs_out,
        ops,
        live_outs,
        repeat_group,
    })
}

fn emit_stream_ptr(a: &mut Asm, s: &SmStream) {
    let base_h = hex_state::V2_GPRS[s.base as usize] as u32;
    let dst = s.ptr_reg;
    if let Some((idx_r, sh)) = s.index {
        let idx_h = hex_state::V2_GPRS[idx_r as usize] as u32;
        a.op(0x8b00_0000 | ((sh as u32) << 10), dst, base_h, idx_h); // add dst, base, idx, lsl #sh
    } else {
        a.mov(dst, base_h);
    }
    if s.min_off > 0 {
        a.add_imm(dst, dst, s.min_off as u32, false, 64, false);
    } else if s.min_off < 0 {
        a.sub_imm(dst, dst, (-s.min_off) as u32, false, 64, false);
    }
}

fn emit_neon_binop(a: &mut Asm, kind: SmKind, op: SmBinOp, vd: u32, vn: u32, vm: u32) {
    let enc = match (kind, op) {
        (SmKind::Fp32, SmBinOp::Add) => 0x4e20_d400, // fadd.4s
        (SmKind::Fp32, SmBinOp::Sub) => 0x4ea0_d400, // fsub.4s
        (SmKind::Fp32, SmBinOp::Mul) => 0x6e20_dc00, // fmul.4s
        (SmKind::Fp32, SmBinOp::Div) => 0x6e20_fc00, // fdiv.4s
        (SmKind::Fp64, SmBinOp::Add) => 0x4e60_d400, // fadd.2d
        (SmKind::Fp64, SmBinOp::Sub) => 0x4ee0_d400, // fsub.2d
        (SmKind::Fp64, SmBinOp::Mul) => 0x6e60_dc00, // fmul.2d
        (SmKind::Fp64, SmBinOp::Div) => 0x6e60_fc00, // fdiv.2d
        (SmKind::Int32, SmBinOp::Add) => 0x4ea0_8400, // add.4s
        (SmKind::Int32, SmBinOp::Sub) => 0x6ea0_8400, // sub.4s
        (SmKind::Int32, SmBinOp::Mul) => 0x4ea0_9c00, // mul.4s
        (SmKind::Int64, SmBinOp::Add) => 0x4ee0_8400, // add.2d
        (SmKind::Int64, SmBinOp::Sub) => 0x6ee0_8400, // sub.2d
        (SmKind::Int32 | SmKind::Int64, SmBinOp::And) => 0x4e20_1c00, // and.16b
        (SmKind::Int32 | SmKind::Int64, SmBinOp::Or) => 0x4ea0_1c00,  // orr.16b
        (SmKind::Int32 | SmKind::Int64, SmBinOp::Xor) => 0x6e20_1c00, // eor.16b
        _ => unreachable!(),
    };
    a.emit(enc | (vm << 16) | (vn << 5) | vd);
}

fn emit_neon_shift(a: &mut Asm, kind: SmKind, op: SmShiftOp, vd: u32, vn: u32, amt: u8) {
    let enc = match (kind, op) {
        (SmKind::Int32, SmShiftOp::Shl) => 0x4f20_5400 | ((amt as u32) << 16), // shl.4s
        (SmKind::Int32, SmShiftOp::Shr) => 0x6f20_0400 | (((32 - amt) as u32) << 16), // ushr.4s
        (SmKind::Int32, SmShiftOp::Sar) => 0x4f20_0400 | (((32 - amt) as u32) << 16), // sshr.4s
        (SmKind::Int64, SmShiftOp::Shl) => 0x4f40_5400 | ((amt as u32) << 16), // shl.2d
        (SmKind::Int64, SmShiftOp::Shr) => 0x6f40_0400 | (((64 - amt) as u32) << 16), // ushr.2d
        (SmKind::Int64, SmShiftOp::Sar) => 0x4f40_0400 | (((64 - amt) as u32) << 16), // sshr.2d
        _ => unreachable!(),
    };
    a.emit(enc | (vn << 5) | vd);
}

/// Emit the guarded out-of-line NEON strip-mining fast path for `CheckedStripMineLoop`.
/// Uses `x9` for remaining batch units, `x12`/`x10`/`x7` for stream pointers, and `x6` as temp.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_strip_mine_loop(
    a: &mut Asm,
    sm: &CheckedStripMineLoop,
    back_at: usize,
    t: &Trace,
    live: Option<&liveness::V2Live>,
    loop_align: u8,
    branches: &mut StackVec<(usize, usize), 16>,
    internal_sinks: &mut StackVec<(usize, usize, hex_state::FlagRecipe), 8>,
    exits: &mut StackVec<(usize, u64, hex_state::FlagRecipe), 16>,
) {
    let iv_h = hex_state::V2_GPRS[sm.iv_reg as usize] as u32;
    let tail_i = &t.insns[sm.tail];
    let cont_cc = if sm.is_jb { LO } else { NE };
    let abs_iv = sm.iv_step.unsigned_abs();
    let elem_size = sm.kind.elem_size();
    let elem_shift = sm.kind.elem_shift();
    let delta_bytes = sm.unroll * elem_size;
    let step_elems = sm.unroll * sm.step_iters;
    let step_bytes = step_elems * elem_size;

    let cmp_recipe = if sm.cmp_in_latch {
        match sm.bound {
            SmBound::Reg(lr) => hex_state::FlagRecipe {
                op: FlagOp::Cmp,
                width: sm.iv_width,
                lhs_reg: sm.iv_reg,
                rhs_reg: lr,
                imm: 0,
            },
            SmBound::Imm(v) => hex_state::FlagRecipe {
                op: FlagOp::Cmp,
                width: sm.iv_width,
                lhs_reg: sm.iv_reg,
                rhs_reg: 0xff,
                imm: v,
            },
            SmBound::Zero => unreachable!(),
        }
    } else {
        // `sub/dec iv; jne`: reconstruct exact `Sub(iv, abs_iv)` (or `Dec` if step == -1 and CF dead).
        hex_state::FlagRecipe {
            op: FlagOp::Sub,
            width: sm.iv_width,
            lhs_reg: sm.iv_reg,
            rhs_reg: 0xff,
            imm: abs_iv as i32,
        }
    };

    let mut fails = StackVec::<usize, 16>::new();

    // Entry from scalar backedge (`tail` took the loop-continue branch after scalar iter 0).
    let check_pos = a.pos();
    a.target(back_at, check_pos);

    // 1. Overflow-safe trip count in `x9` (64-bit unsigned, `zext64(bound) - zext64(iv)`):
    //    - When `abs_iv == sm.unroll` (e.g. `0x1940` with `unroll=3, iv_step=3`), track remaining
    //      elements directly in `x9` and step by `step_elems`!
    //    - Otherwise (`abs_iv` is power of 2), track remaining scalar iterations in `x9` and step
    //      by `sm.step_iters`!
    let track_elems = abs_iv == sm.unroll && !abs_iv.is_power_of_two();
    let unit_step = if track_elems { step_elems } else { sm.step_iters };

    match sm.bound {
        SmBound::Reg(lr) => {
            let lim_h = hex_state::V2_GPRS[lr as usize] as u32;
            if sm.iv_width == 32 {
                a.op(0x2a00_0000, 6, ZR, iv_h); // zero-ext 32->64
                a.op(0x2a00_0000, 9, ZR, lim_h);
                a.op(0xeb00_0000, 9, 9, 6); // subs x9, zext(lim), zext(iv)
            } else {
                a.op(0xeb00_0000, 9, lim_h, iv_h); // subs x9, lim, iv
            }
            fails.push(a.branch(LS)); // limit <= iv unsigned -> scalar!
        }
        SmBound::Imm(v) => {
            a.imm(9, v as u64);
            if sm.iv_width == 32 {
                a.op(0x2a00_0000, 6, ZR, iv_h);
                a.op(0xeb00_0000, 9, 9, 6);
            } else {
                a.op(0xeb00_0000, 9, 9, iv_h);
            }
            fails.push(a.branch(LS));
        }
        SmBound::Zero => {
            if sm.iv_width == 32 {
                a.op(0x2a00_0000, 9, ZR, iv_h);
            } else {
                a.mov(9, iv_h);
            }
            fails.push(a.cbz(9, 64));
        }
    }
    if !track_elems && abs_iv > 1 {
        let sh = abs_iv.trailing_zeros();
        a.lsr_imm(9, 9, sh, 64); // x9 = rem_iters = (bound - iv) / abs_iv
    }

    // 2. Compute stream pointers `ptr_0 (x12)`, `ptr_1 (x10)` [, `ptr_2 (x7)`].
    for s in sm.streams.as_slice() {
        emit_stream_ptr(a, s);
    }

    // 3. Same-4KiB-page proof + lookahead margin across ALL streams:
    //    Scalar iter 0 just read/wrote `ptr_s - 1` (and for `span_extra > 0` read up to
    //    `ptr_s + span_extra - 1`), so `(ptr_s & 4095) != 0` proves every stream's current
    //    4 KiB page is mapped, readable, and (for stores) writable!
    //    Compute `min_units_left = min_s((4096 - (ptr_s & 4095) - span_extra_s) / unit_bytes)`
    //    and clamp `x9 = min(x9, min_units_left)`.
    let unit_bytes_shift = if track_elems {
        elem_shift
    } else {
        delta_bytes.trailing_zeros()
    };
    for s in sm.streams.as_slice() {
        a.bits(6, s.ptr_reg, 0, 12); // x6 = ptr_s & 4095
        fails.push(a.cbz(6, 64)); // new 4 KiB page -> let 1 scalar iter prove it!
        // bytes_left = 4096 - x6 = (-(x6)) + 4096
        a.op(0xcb00_0000, 6, ZR, 6); // neg x6, x6
        a.add_imm(6, 6, 1, true, 64, false); // add x6, x6, #4096 (1..=4095)
        if s.span_extra > 0 {
            a.sub_imm(6, 6, s.span_extra, false, 64, true); // subs x6, x6, #span_extra
            fails.push(a.branch(LS)); // <= 0 bytes left after lookahead!
        }
        a.lsr_imm(6, 6, unit_bytes_shift, 64); // max_safe_units (0..=1023)
        a.cmp(9, 6);
        a.select(9, 9, 6, LO); // x9 = min(x9, max_safe_units)
    }
    a.sub_imm(ZR, 9, unit_step, false, 64, true);
    fails.push(a.branch(LO)); // fewer than 1 vector chunk fits -> scalar!

    // 4. Exact 65-bit overflow-safe disjointness guard (`a <= b ? m <= b-a : n <= a-b`):
    //    Because every interval `[ptr_s, ptr_s + len_s)` stays strictly inside ONE mapped
    //    4 KiB page (`ptr_s + len_s <= 2^64`), `b - a >= len_a && a - b >= len_b` is exact!
    let streams = sm.streams.as_slice();
    for i in 0..streams.len() {
        for j in (i + 1)..streams.len() {
            if !streams[i].is_store && !streams[j].is_store {
                continue; // read-read never aliases!
            }
            let pa = streams[i].ptr_reg;
            let pb = streams[j].ptr_reg;
            let ea = streams[i].span_extra;
            let eb = streams[j].span_extra;
            if streams.len() < 3 {
                // `x7` is free: compute exact `len_a`, `len_b` cleanly.
                a.lsl_imm(7, 9, unit_bytes_shift, 64);
                if ea > 0 {
                    a.add_imm(7, 7, ea, false, 64, false);
                }
                a.sub(6, pb, pa);
                a.cmp(6, 7);
                fails.push(a.branch(LO));
                if ea != eb {
                    a.lsl_imm(7, 9, unit_bytes_shift, 64);
                    if eb > 0 {
                        a.add_imm(7, 7, eb, false, 64, false);
                    }
                }
                a.sub(6, pa, pb);
                a.cmp(6, 7);
                fails.push(a.branch(LO));
            } else {
                // 3 streams (`x7` holds `ptr_2`, `ea == eb == 0`): use `cmp x6, x9, lsl #sh`!
                a.sub(6, pb, pa);
                a.emit(0xeb09_00df | (unit_bytes_shift << 10)); // cmp x6, x9, lsl #sh
                fails.push(a.branch(LO));
                a.sub(6, pa, pb);
                a.emit(0xeb09_00df | (unit_bytes_shift << 10));
                fails.push(a.branch(LO));
            }
        }
    }

    // 5. Inner NEON loop (opt-in loop-header alignment, ZERO FMA, ZERO reassociation!).
    emit_loop_align_nops(a, loop_align);
    let vec_loop = a.pos();
    let single_fp_tmp =
        sm.repeat_group && sm.kind.is_fp() && sm.live_outs.len() == 1 && sm.pairs > 1;
    let only_v = if single_fp_tmp {
        sm.live_outs.as_slice()[0].host_v
    } else {
        0xff
    };

    for p in 0..sm.pairs {
        let pair_off = if sm.repeat_group { (p * 16) as i32 } else { 0 };
        let remap_v = |v: u8| -> u32 {
            if single_fp_tmp && v == only_v && p + 1 < sm.pairs {
                14
            } else {
                v as u32
            }
        };
        for &op in sm.ops.as_slice() {
            match op {
                SmOp::Load { dst_v, stream, rel_off } => {
                    let s = &streams[stream as usize];
                    emit_q_load(a, remap_v(dst_v), s.ptr_reg, rel_off as i32 + pair_off);
                }
                SmOp::Store { src_v, stream, rel_off } => {
                    let s = &streams[stream as usize];
                    emit_q_store(a, remap_v(src_v), s.ptr_reg, rel_off as i32 + pair_off);
                }
                SmOp::MovReg { dst_v, src_v } => {
                    let d = remap_v(dst_v);
                    let s = remap_v(src_v);
                    if d != s {
                        a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | d); // mov vd.16b, vs.16b
                    }
                }
                SmOp::BinOp { op: bop, dst_v, lhs_v, rhs } => {
                    let vd = remap_v(dst_v);
                    let vn = remap_v(lhs_v);
                    match rhs {
                        SmRhs::Vec(vr) => {
                            emit_neon_binop(a, sm.kind, bop, vd, vn, remap_v(vr));
                        }
                        SmRhs::Mem { stream, rel_off } => {
                            let s = &streams[stream as usize];
                            emit_q_load(a, 15, s.ptr_reg, rel_off as i32 + pair_off);
                            emit_neon_binop(a, sm.kind, bop, vd, vn, 15);
                        }
                        SmRhs::ScalarXmm(va) => {
                            if bop == SmBinOp::Mul {
                                let base = if sm.kind == SmKind::Fp32 {
                                    0x4f80_9000 // fmul.4s, vn.4s, va.s[0]
                                } else {
                                    0x4fc0_9000 // fmul.2d, vn.2d, va.d[0]
                                };
                                a.emit(base | ((va as u32) << 16) | (vn << 5) | vd);
                            } else {
                                let dup = if sm.kind == SmKind::Fp32 {
                                    0x4e04_0400 // dup v15.4s, va.s[0]
                                } else {
                                    0x4e08_0400 // dup v15.2d, va.d[0]
                                };
                                a.emit(dup | ((va as u32) << 5) | 15);
                                emit_neon_binop(a, sm.kind, bop, vd, vn, 15);
                            }
                        }
                        SmRhs::ScalarGpr(gr) => {
                            let gh = hex_state::V2_GPRS[gr as usize] as u32;
                            let dup = if sm.kind == SmKind::Int32 {
                                0x4e04_0c00 // dup v15.4s, w_gh
                            } else {
                                0x4e08_0c00 // dup v15.2d, x_gh
                            };
                            a.emit(dup | (gh << 5) | 15);
                            emit_neon_binop(a, sm.kind, bop, vd, vn, 15);
                        }
                        SmRhs::Imm(imm) => {
                            let v = if sm.kind == SmKind::Int32 {
                                imm as u32 as u64
                            } else {
                                imm as i64 as u64
                            };
                            a.imm(6, v);
                            let dup = if sm.kind == SmKind::Int32 {
                                0x4e04_0c00
                            } else {
                                0x4e08_0c00
                            };
                            a.emit(dup | (6 << 5) | 15);
                            emit_neon_binop(a, sm.kind, bop, vd, vn, 15);
                        }
                    }
                }
                SmOp::ShiftImm { op: sop, dst_v, src_v, amt } => {
                    emit_neon_shift(a, sm.kind, sop, remap_v(dst_v), remap_v(src_v), amt);
                }
                SmOp::Sqrt { dst_v, src } => {
                    let vd = remap_v(dst_v);
                    let vn = match src {
                        SmRhs::Mem { stream, rel_off } => {
                            let s = &streams[stream as usize];
                            emit_q_load(a, 15, s.ptr_reg, rel_off as i32 + pair_off);
                            15
                        }
                        SmRhs::Vec(vr) => remap_v(vr),
                        _ => unreachable!(),
                    };
                    let enc = if sm.kind == SmKind::Fp32 {
                        0x6ea1_f800 // fsqrt.4s
                    } else {
                        0x6ee1_f800 // fsqrt.2d
                    };
                    a.emit(enc | (vn << 5) | vd);
                }
            }
        }
    }

    // Advance stream pointers and ALL induction/pointer guest GPRs by `sm.step_iters` iterations!
    for s in streams {
        a.add_imm(s.ptr_reg, s.ptr_reg, step_bytes, false, 64, false);
    }
    for inc in sm.iv_incs.as_slice() {
        let h = hex_state::V2_GPRS[inc.reg as usize] as u32;
        let aw = if inc.reg == sm.iv_reg {
            sm.iv_width as u32
        } else {
            64
        };
        let total = inc.step * (sm.step_iters as i32);
        if total > 0 {
            a.add_imm(h, h, total as u32, false, aw, false);
        } else if total < 0 {
            a.sub_imm(h, h, (-total) as u32, false, aw, false);
        }
    }
    a.sub_imm(9, 9, unit_step, false, 64, false);
    a.sub_imm(ZR, 9, unit_step, false, 64, true);
    a.back(HS, vec_loop);

    // 6. Restore exact scalar live-outs from final lane (`lanes - 1`):
    //    - FP32: `mov s_v, v.s[3]` (zeros [127:32]!)
    //    - FP64: `mov d_v, v.d[1]` (zeros [127:64]!)
    //    - Int32: `mov w_g, v.s[3]` (zero-extends [63:32]!)
    //    - Int64: `mov x_g, v.d[1]`
    for lo in sm.live_outs.as_slice() {
        let v = lo.host_v as u32;
        match sm.kind {
            SmKind::Fp32 => a.emit(0x5e1c_0400 | (v << 5) | v), // mov sv, vv.s[3]
            SmKind::Fp64 => a.emit(0x5e18_0400 | (v << 5) | v), // mov dv, vv.d[1]
            SmKind::Int32 => {
                let g = hex_state::V2_GPRS[lo.guest_reg as usize] as u32;
                a.emit(0x0e1c_3c00 | (v << 5) | g); // umov wg, vv.s[3]
            }
            SmKind::Int64 => {
                let g = hex_state::V2_GPRS[lo.guest_reg as usize] as u32;
                a.emit(0x4e18_3c00 | (v << 5) | g); // umov xg, vv.d[1]
            }
        }
    }

    // 7. Re-evaluate exact latch condition (`NZCV`) after vector batch!
    if sm.cmp_in_latch {
        match sm.bound {
            SmBound::Reg(lr) => {
                let lim_h = hex_state::V2_GPRS[lr as usize] as u32;
                let sf = u32::from(sm.iv_width == 64) << 31;
                a.op(sf | 0x6b00_0000, ZR, iv_h, lim_h); // subs xzr/wzr, iv, lim
            }
            SmBound::Imm(v) => {
                if (v as u32) < 4096 {
                    a.sub_imm(ZR, iv_h, v as u32, false, sm.iv_width as u32, true);
                } else {
                    a.imm(7, v as u64);
                    let sf = u32::from(sm.iv_width == 64) << 31;
                    a.op(sf | 0x6b00_0000, ZR, iv_h, 7);
                }
            }
            SmBound::Zero => unreachable!(),
        }
    } else {
        // `sub/dec iv; jne`: compute exact `subs xzr/wzr, (iv + abs_iv), #abs_iv` so NZCV matches!
        a.add_imm(6, iv_h, abs_iv, false, sm.iv_width as u32, false);
        a.sub_imm(ZR, 6, abs_iv, false, sm.iv_width as u32, true);
    }
    let to_scalar_after = a.branch(cont_cc);

    // Loop finished: route to post-loop with exact flags!
    let need_done_lazy = live.as_ref().map_or(true, |l| {
        l.mem_out[sm.tail] != 0 || l.fall_recipes[sm.tail].op != FlagOp::None
    });
    let done_er = if need_done_lazy {
        cmp_recipe
    } else {
        hex_state::FlagRecipe::NONE
    };
    if let Some(f) = t.fall_idx[sm.tail] {
        if done_er.op != FlagOp::None {
            internal_sinks.push((a.b_uncond(), f, done_er));
        } else {
            branches.push((a.b_uncond(), f));
        }
    } else {
        exits.push((a.b_uncond(), tail_i.next_ip(), done_er));
    }

    // Batch stopped early (page boundary or remainder): materialize updated latch flags
    // before returning to scalar head.
    a.patch(to_scalar_after);
    let h_rec = live
        .as_ref()
        .map_or(hex_state::FlagRecipe::NONE, |l| l.fault_recipes[sm.head]);
    if h_rec != cmp_recipe {
        emit::emit_recipe_to_lazy(a, cmp_recipe);
    }
    branches.push((a.b_uncond(), sm.head));

    // Pre-batch guard failed (`iv` unmodified): return straight to scalar head!
    for &fbr in fails.as_slice() {
        a.patch(fbr);
    }
    branches.push((a.b_uncond(), sm.head));
}
