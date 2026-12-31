//! Speculative hardware-guarded FP reduction loops.
//!
//! After one ordinary iteration proves access to each input stream's current
//! 4 KiB page, run the remaining page-safe trips with `FPCR.FZ = 1` and a clean
//! `FPSR`. On ARMv8-A, `FPCR.FZ = 1` raises `FPSR.IDC` on any subnormal input
//! and `FPSR.UFC` on any subnormal output (before rounding), while `FPSR.IOC`
//! catches invalid operations and signaling NaNs. Static backward lane
//! reachability proves that any quiet NaN produced by FP arithmetic reaches at
//! least one monotonic accumulator lane checked at chunk exit. On any flag in
//! `IDC | UFC | IOC` or NaN in a checked accumulator lane, the chunk restores
//! `FPCR`, `FPSR`, the loop index and all modified XMM registers and exits via
//! `ExitKind::FpDeopt` so the loop finishes on the exact path without thrashing.
//!
//! This relies on the same single-thread, stable ordinary RAM assumptions as
//! `scaled.rs`. Never enter from a branch into the loop body.
use super::{
    Asm, Trace, ZR,
    emit::{self, gpr},
    emit_exit_br,
};
use alloc::vec::Vec;
use hex_spell::arm64::{HS, LO, NE, VS};
use hex_state::{ExitKind, offsets as off};
use iced_x86::{Instruction, Mnemonic, Mnemonic::*, OpKind, Register};

const MAX_BODY: usize = 64;
const MAX_STREAMS: usize = 8;
const MIN_TRIPS: u32 = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Limit {
    Imm(u32),
    Reg(u32),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stream {
    other_base: Option<u32>,
    disp: i64,
    scale: u32,
    stride: u32,
}

#[derive(Clone, Copy)]
enum LoadAddr {
    Indexed {
        other_base: Option<u32>,
        disp: i64,
        scale: u32,
        bits: u32,
    },
    Invariant {
        base: u32,
        disp: i64,
        bits: u32,
    },
}

#[derive(Clone, Copy)]
enum Op {
    LoadScalar { d: u32, addr: LoadAddr },
    LoadVec { d: u32, addr: LoadAddr },
    MovVec { d: u32, s: u32 },
    MovScalar { d: u32, s: u32, f64: bool },
    ZeroVec { d: u32 },
    Unpck { d: u32, s: u32, high: bool, f64: bool },
    Dup4s { d: u32, s: u32, lane: u32 },
    ScalarBin {
        m: Mnemonic,
        d: u32,
        lhs: u32,
        rhs: Option<u32>,
        addr: Option<LoadAddr>,
        f64: bool,
        preserve_hi: bool,
    },
    ScalarSqrt {
        d: u32,
        src: Option<u32>,
        addr: Option<LoadAddr>,
        f64: bool,
        preserve_hi: bool,
    },
    PackedBin {
        m: Mnemonic,
        d: u32,
        rhs: Option<u32>,
        addr: Option<LoadAddr>,
        f64: bool,
    },
    PackedSqrt {
        d: u32,
        src: Option<u32>,
        addr: Option<LoadAddr>,
        f64: bool,
    },
}

pub(super) struct FpLoop {
    idx: u32,
    step: u32,
    limit: Limit,
    f64: bool,
    streams: Vec<Stream>,
    ops: Vec<Op>,
    saved_xmms: u16,
    mono_acc: u64,
    resume_ip: u64,
}

fn immediate(i: &Instruction) -> Option<u32> {
    match i.op1_kind() {
        OpKind::Immediate8to64 | OpKind::Immediate32to64 => u32::try_from(i.immediate(1)).ok(),
        _ => None,
    }
}

fn is_scalar_f32_arith(m: Mnemonic) -> bool {
    matches!(m, Addss | Subss | Mulss | Divss | Sqrtss)
}
fn is_scalar_f64_arith(m: Mnemonic) -> bool {
    matches!(m, Addsd | Subsd | Mulsd | Divsd | Sqrtsd)
}
fn is_packed_f32_arith(m: Mnemonic) -> bool {
    matches!(m, Addps | Subps | Mulps | Divps | Sqrtps)
}
fn is_packed_f64_arith(m: Mnemonic) -> bool {
    matches!(m, Addpd | Subpd | Mulpd | Divpd | Sqrtpd)
}
fn is_fp_arith(m: Mnemonic) -> bool {
    is_scalar_f32_arith(m)
        || is_scalar_f64_arith(m)
        || is_packed_f32_arith(m)
        || is_packed_f64_arith(m)
}

fn lane_bit(reg: usize, lane: usize, lanes_per_reg: usize) -> u64 {
    1u64 << (reg * lanes_per_reg + lane)
}

fn all_lanes_mask(reg: usize, lanes_per_reg: usize) -> u64 {
    let width = (1u64 << lanes_per_reg) - 1;
    width << (reg * lanes_per_reg)
}

fn classify_mem(i: &Instruction, idx_reg: Register, step: u32) -> Option<(LoadAddr, Option<Stream>)> {
    if i.segment_prefix() != Register::None {
        return None;
    }
    let disp = i.memory_displacement64() as i64;
    if disp.unsigned_abs() >= 4096 {
        return None;
    }
    let access_bytes = i.memory_size().size() as u32;
    if !matches!(access_bytes, 4 | 8 | 16) {
        return None;
    }
    let bits = access_bytes * 8;
    let base = i.memory_base();
    let index = i.memory_index();
    let scale = i.memory_index_scale();
    if index == idx_reg && base.is_gpr64() && base != idx_reg && matches!(scale, 1 | 2 | 4 | 8) {
        let stride = step.checked_mul(scale)?;
        if stride != access_bytes {
            return None;
        }
        let other = Some(gpr(base));
        return Some((
            LoadAddr::Indexed { other_base: other, disp, scale, bits },
            Some(Stream { other_base: other, disp, scale, stride }),
        ));
    }
    if base == idx_reg && index.is_gpr64() && index != idx_reg && scale == 1 {
        if step != access_bytes {
            return None;
        }
        let other = Some(gpr(index));
        return Some((
            LoadAddr::Indexed { other_base: other, disp, scale: 1, bits },
            Some(Stream { other_base: other, disp, scale: 1, stride: step }),
        ));
    }
    if base == idx_reg && index == Register::None {
        if step != access_bytes {
            return None;
        }
        return Some((
            LoadAddr::Indexed { other_base: None, disp, scale: 1, bits },
            Some(Stream { other_base: None, disp, scale: 1, stride: step }),
        ));
    }
    if base.is_gpr64() && base != idx_reg && index == Register::None {
        return Some((LoadAddr::Invariant { base: gpr(base), disp, bits }, None));
    }
    None
}

pub(super) fn recognise(t: &Trace, k: usize, private: impl Fn(usize) -> bool) -> Option<FpLoop> {
    let j = k + 2;
    if t.insns.get(j)?.mnemonic() != Jne {
        return None;
    }
    let h = t.target_idx[j]?;
    if h >= k || k - h < 2 || k - h > MAX_BODY {
        return None;
    }
    let add = &t.insns[k];
    if add.mnemonic() != Add || add.op0_kind() != OpKind::Register {
        return None;
    }
    let idx_reg = add.op0_register();
    if !idx_reg.is_gpr64() || idx_reg == Register::RSP {
        return None;
    }
    let step = immediate(add)?;
    if !matches!(step, 1 | 2 | 4 | 8 | 16) {
        return None;
    }
    let cmp = &t.insns[k + 1];
    if cmp.mnemonic() != Cmp || cmp.op0_kind() != OpKind::Register || cmp.op0_register() != idx_reg
    {
        return None;
    }
    let limit = if let Some(imm) = immediate(cmp) {
        if imm < step.checked_mul(MIN_TRIPS + 1)? || imm % step != 0 {
            return None;
        }
        Limit::Imm(imm)
    } else if cmp.op1_kind() == OpKind::Register {
        let r = cmp.op1_register();
        if !r.is_gpr64() || r == idx_reg || r == Register::RSP {
            return None;
        }
        Limit::Reg(gpr(r))
    } else {
        return None;
    };

    if (h..=j).any(|p| {
        (p != h && !private(p))
            || t.leaf_entry_push[p].is_some()
            || t.inlined_ret[p].is_some()
            || t.insns[p].has_lock_prefix()
            || (p < j && (t.fall_idx[p] != Some(p + 1) || t.target_idx[p].is_some()))
    }) {
        return None;
    }

    let body = &t.insns[h..k];
    let mut has_f32 = false;
    let mut has_f64 = false;
    let mut fp_ops = 0usize;
    let mut guarded_scalar = 0usize;
    let mut streams = Vec::<Stream>::new();
    let mut saved_xmms = 0u16;
    let mut alias: [Option<usize>; 14] = [None; 14];
    let mut shuf_alias: [Option<usize>; MAX_BODY] = [None; MAX_BODY];

    // Pass 1: validate instructions, determine precision width, collect streams & aliases.
    for (pos, insn) in body.iter().enumerate() {
        let m = insn.mnemonic();
        if insn.op0_kind() != OpKind::Register || !insn.op0_register().is_xmm() {
            return None;
        }
        let d = insn.op0_register().number();
        if d >= 14 {
            return None;
        }
        saved_xmms |= 1u16 << d;

        if insn.op1_kind() == OpKind::Register {
            if !insn.op1_register().is_xmm() || insn.op1_register().number() >= 14 {
                return None;
            }
        } else if insn.op1_kind() == OpKind::Memory {
            let (_, stream) = classify_mem(insn, idx_reg, step)?;
            if let Some(st) = stream
                && !streams.contains(&st)
            {
                if streams.len() >= MAX_STREAMS {
                    return None;
                }
                streams.push(st);
            }
        } else {
            return None;
        }

        if is_scalar_f32_arith(m) || is_packed_f32_arith(m) {
            has_f32 = true;
            fp_ops += 1;
        } else if is_scalar_f64_arith(m) || is_packed_f64_arith(m) {
            has_f64 = true;
            fp_ops += 1;
        }
        if matches!(m, Addss | Subss | Addsd | Subsd | Mulsd)
            || (m == Mulss && insn.op1_kind() == OpKind::Register && insn.op0_register() == insn.op1_register())
        {
            guarded_scalar += 1;
        }

        match m {
            Movss | Movsd => {
                if m == Movss {
                    has_f32 = true;
                } else {
                    has_f64 = true;
                }
            }
            Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu => {}
            Xorps | Xorpd | Pxor => {
                if insn.op1_kind() != OpKind::Register || insn.op1_register() != insn.op0_register()
                {
                    return None;
                }
            }
            Unpcklps | Unpckhps => {
                if insn.op1_kind() != OpKind::Register {
                    return None;
                }
                has_f32 = true;
            }
            Unpcklpd | Unpckhpd => {
                if insn.op1_kind() != OpKind::Register {
                    return None;
                }
                has_f64 = true;
            }
            Shufps => {
                if insn.op1_kind() != OpKind::Register {
                    return None;
                }
                let imm = insn.immediate8();
                let lane = imm & 3;
                if imm != lane * 0x55 {
                    return None;
                }
                let s = insn.op1_register().number();
                if d != s && alias[d] != Some(s) {
                    return None;
                }
                shuf_alias[pos] = Some(s);
                has_f32 = true;
            }
            _ if is_fp_arith(m) => {}
            _ => return None,
        }

        // Update exact-copy alias table.
        for a in &mut alias {
            if *a == Some(d) {
                *a = None;
            }
        }
        alias[d] = if matches!(m, Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu)
            && insn.op1_kind() == OpKind::Register
        {
            let s = insn.op1_register().number();
            if s != d { Some(s) } else { None }
        } else {
            None
        };
    }

    if (has_f32 && has_f64) || (!has_f32 && !has_f64) || (guarded_scalar == 0 && fp_ops < 4) {
        return None;
    }
    let f64_mode = has_f64;
    let lanes = if f64_mode { 2 } else { 4 };

    // Pass 2: classify monotonic accumulator lanes.
    // A lane is a monotonic accumulator iff it is written at least once by a
    // binary FP op reading itself (d = op(d, src)) and NEVER overwritten by a
    // non-self-preserving op (load, move, zero, shuffle, unpack, sqrt).
    let mut non_mono = 0u64;
    let mut mono_written = 0u64;
    for insn in body {
        let m = insn.mnemonic();
        let d = insn.op0_register().number();
        let scalar_bit = lane_bit(d, 0, lanes);
        let all_bits = all_lanes_mask(d, lanes);
        match m {
            Addss | Subss | Mulss | Divss | Addsd | Subsd | Mulsd | Divsd => {
                mono_written |= scalar_bit;
            }
            Addps | Subps | Mulps | Divps | Addpd | Subpd | Mulpd | Divpd => {
                mono_written |= all_bits;
            }
            Sqrtss | Sqrtsd => {
                non_mono |= scalar_bit;
            }
            Movss | Movsd if insn.op1_kind() == OpKind::Register => {
                non_mono |= scalar_bit;
            }
            _ => {
                non_mono |= all_bits;
            }
        }
    }
    let mono_acc = mono_written & !non_mono;
    if mono_acc == 0 {
        return None;
    }

    // Pass 3: backward NaN-reachability soundness proof.
    // Every FP arithmetic instruction's written lane(s) MUST reach at least one
    // monotonic accumulator lane in `mono_acc` via NaN-preserving ops.
    let mut reaches = mono_acc;
    for (pos, insn) in body.iter().enumerate().rev() {
        let m = insn.mnemonic();
        let d = insn.op0_register().number();
        let s_reg = (insn.op1_kind() == OpKind::Register).then(|| insn.op1_register().number());
        let d_scalar = lane_bit(d, 0, lanes);
        let d_all = all_lanes_mask(d, lanes);

        if is_fp_arith(m) {
            let written = if is_scalar_f32_arith(m) || is_scalar_f64_arith(m) {
                d_scalar
            } else {
                d_all
            };
            if (written & reaches) != written {
                return None;
            }
        }

        match m {
            Addss | Subss | Mulss | Divss | Addsd | Subsd | Mulsd | Divsd => {
                if (reaches & d_scalar) != 0
                    && let Some(s) = s_reg
                {
                    reaches |= lane_bit(s, 0, lanes);
                }
            }
            Sqrtss | Sqrtsd => {
                let hit = (reaches & d_scalar) != 0;
                reaches &= !d_scalar;
                if hit && let Some(s) = s_reg {
                    reaches |= lane_bit(s, 0, lanes);
                }
            }
            Addps | Subps | Mulps | Divps | Addpd | Subpd | Mulpd | Divpd => {
                if let Some(s) = s_reg {
                    for l in 0..lanes {
                        if (reaches & lane_bit(d, l, lanes)) != 0 {
                            reaches |= lane_bit(s, l, lanes);
                        }
                    }
                }
            }
            Sqrtps | Sqrtpd => {
                let old = reaches;
                reaches &= !d_all;
                if let Some(s) = s_reg {
                    for l in 0..lanes {
                        if (old & lane_bit(d, l, lanes)) != 0 {
                            reaches |= lane_bit(s, l, lanes);
                        }
                    }
                }
            }
            Movss | Movsd => {
                if let Some(s) = s_reg {
                    let hit = (reaches & d_scalar) != 0;
                    reaches &= !d_scalar;
                    if hit {
                        reaches |= lane_bit(s, 0, lanes);
                    }
                } else {
                    reaches &= !d_all;
                }
            }
            Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu => {
                let old = reaches;
                reaches &= !d_all;
                if let Some(s) = s_reg {
                    for l in 0..lanes {
                        if (old & lane_bit(d, l, lanes)) != 0 {
                            reaches |= lane_bit(s, l, lanes);
                        }
                    }
                }
            }
            Xorps | Xorpd | Pxor => {
                reaches &= !d_all;
            }
            Unpcklps | Unpckhps => {
                let s = s_reg?;
                let base = usize::from(m == Unpckhps) * 2;
                let old = reaches;
                reaches &= !d_all;
                let map = [(d, base), (s, base), (d, base + 1), (s, base + 1)];
                for (l, (src_r, src_l)) in map.into_iter().enumerate() {
                    if (old & lane_bit(d, l, lanes)) != 0 {
                        reaches |= lane_bit(src_r, src_l, lanes);
                    }
                }
            }
            Unpcklpd | Unpckhpd => {
                let s = s_reg?;
                let src_l = usize::from(m == Unpckhpd);
                let old = reaches;
                reaches &= !d_all;
                if (old & lane_bit(d, 0, lanes)) != 0 {
                    reaches |= lane_bit(d, src_l, lanes);
                }
                if (old & lane_bit(d, 1, lanes)) != 0 {
                    reaches |= lane_bit(s, src_l, lanes);
                }
            }
            Shufps => {
                let s = shuf_alias[pos]?;
                let lane = (insn.immediate8() & 3) as usize;
                let hit = (reaches & d_all) != 0;
                reaches &= !d_all;
                if hit {
                    reaches |= lane_bit(s, lane, lanes);
                    if d != s {
                        reaches |= lane_bit(d, lane, lanes);
                    }
                }
            }
            _ => return None,
        }
    }

    // Pass 4: upper-lane liveness and dead-copy/fusion lowering.
    // At loop exit, conservatively assume all upper lanes are live.
    let mut hi_live_after = [0u16; MAX_BODY];
    let mut live_hi = 0xffffu16;
    for pos in (0..body.len()).rev() {
        hi_live_after[pos] = live_hi;
        let insn = &body[pos];
        let m = insn.mnemonic();
        let d = insn.op0_register().number();
        let db = 1u16 << d;
        let s_bit = (insn.op1_kind() == OpKind::Register)
            .then(|| 1u16 << insn.op1_register().number())
            .unwrap_or(0);
        match m {
            Movss | Movsd if insn.op1_kind() == OpKind::Memory => {
                live_hi &= !db;
            }
            Movss | Movsd | Addss | Subss | Mulss | Divss | Sqrtss | Addsd | Subsd | Mulsd
            | Divsd | Sqrtsd => {
                // Scalar op only reads lane 0 of src and preserves upper lanes of dst.
            }
            Xorps | Xorpd | Pxor => {
                live_hi &= !db;
            }
            Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu => {
                live_hi &= !db;
                live_hi |= s_bit;
            }
            Shufps => {
                live_hi &= !db;
                let lane = insn.immediate8() & 3;
                if lane != 0 {
                    live_hi |= s_bit | db;
                }
            }
            Unpcklps | Unpckhps | Unpcklpd | Unpckhpd => {
                live_hi |= db | s_bit;
            }
            Addps | Subps | Mulps | Divps | Addpd | Subpd | Mulpd | Divpd => {
                live_hi |= db | s_bit;
            }
            Sqrtps | Sqrtpd => {
                live_hi &= !db;
                live_hi |= s_bit;
            }
            _ => live_hi = 0xffff,
        }
    }

    // Check which `movaps s, d` are exclusively consumed by a subsequent `shufps` broadcast
    // of `s` without `d` being read in between (so the `movaps` can be dropped).
    let mut skip_copy = [false; MAX_BODY];
    for pos in 0..body.len() {
        let insn = &body[pos];
        if matches!(insn.mnemonic(), Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu)
            && insn.op1_kind() == OpKind::Register
        {
            let d = insn.op0_register().number();
            let s = insn.op1_register().number();
            for next in (pos + 1)..body.len() {
                let ni = &body[next];
                let nm = ni.mnemonic();
                let nd = ni.op0_register().number();
                let ns = (ni.op1_kind() == OpKind::Register).then(|| ni.op1_register().number());
                if nm == Shufps && nd == d && shuf_alias[next] == Some(s) {
                    skip_copy[pos] = true;
                    break;
                }
                if nd == d || ns == Some(d) || nd == s {
                    break;
                }
            }
        }
    }

    let mut ops = Vec::with_capacity(body.len());
    let mut hi_zero = 0u16;
    let mut pos = 0;
    while pos < body.len() {
        if skip_copy[pos] {
            pos += 1;
            continue;
        }
        let insn = &body[pos];
        let m = insn.mnemonic();
        let d = insn.op0_register().number() as u32;
        let db = 1u16 << d;

        // Fuse `movaps s, d` + scalar binary `op d, rhs` when upper lanes of `d` are dead.
        if pos + 1 < body.len()
            && matches!(m, Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu)
            && insn.op1_kind() == OpKind::Register
            && (hi_live_after[pos + 1] & db) == 0
        {
            let ni = &body[pos + 1];
            let nm = ni.mnemonic();
            if matches!(nm, Addss | Subss | Mulss | Divss | Addsd | Subsd | Mulsd | Divsd)
                && ni.op0_register().number() as u32 == d
            {
                let lhs = insn.op1_register().number() as u32;
                let (rhs, addr) = if ni.op1_kind() == OpKind::Register {
                    let r = ni.op1_register().number() as u32;
                    (Some(if r == d { lhs } else { r }), None)
                } else {
                    (None, Some(classify_mem(ni, idx_reg, step)?.0))
                };
                ops.push(Op::ScalarBin {
                    m: nm,
                    d,
                    lhs,
                    rhs,
                    addr,
                    f64: f64_mode,
                    preserve_hi: false,
                });
                hi_zero |= db;
                pos += 2;
                continue;
            }
        }

        // Fuse `xorps d, d` + `sqrtss/sqrtsd s, d` directly into scalar `fsqrt` (which zeroes upper bits).
        if pos + 1 < body.len()
            && matches!(m, Xorps | Xorpd | Pxor)
            && matches!(body[pos + 1].mnemonic(), Sqrtss | Sqrtsd)
            && body[pos + 1].op0_register().number() as u32 == d
        {
            let ni = &body[pos + 1];
            let (src, addr) = if ni.op1_kind() == OpKind::Register {
                let s = ni.op1_register().number() as u32;
                if s == d {
                    // sqrt(0) after xorps d,d: don't fuse, let zero run first.
                    (None, None)
                } else {
                    (Some(s), None)
                }
            } else {
                (None, Some(classify_mem(ni, idx_reg, step)?.0))
            };
            if src.is_some() || addr.is_some() {
                ops.push(Op::ScalarSqrt {
                    d,
                    src,
                    addr,
                    f64: f64_mode,
                    preserve_hi: false,
                });
                hi_zero |= db;
                pos += 2;
                continue;
            }
        }

        let preserve_hi = (hi_zero & db) == 0 && (hi_live_after[pos] & db) != 0;
        match m {
            Movss | Movsd if insn.op1_kind() == OpKind::Memory => {
                let (addr, _) = classify_mem(insn, idx_reg, step)?;
                ops.push(Op::LoadScalar { d, addr });
                hi_zero |= db;
            }
            Movss | Movsd => {
                let s = insn.op1_register().number() as u32;
                ops.push(Op::MovScalar { d, s, f64: f64_mode });
            }
            Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu
                if insn.op1_kind() == OpKind::Memory =>
            {
                let (addr, _) = classify_mem(insn, idx_reg, step)?;
                ops.push(Op::LoadVec { d, addr });
                hi_zero &= !db;
            }
            Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu => {
                let s = insn.op1_register().number() as u32;
                ops.push(Op::MovVec { d, s });
                hi_zero = (hi_zero & !db) | if (hi_zero & (1u16 << s)) != 0 { db } else { 0 };
            }
            Xorps | Xorpd | Pxor => {
                ops.push(Op::ZeroVec { d });
                hi_zero |= db;
            }
            Unpcklps | Unpckhps | Unpcklpd | Unpckhpd => {
                let s = insn.op1_register().number() as u32;
                ops.push(Op::Unpck {
                    d,
                    s,
                    high: matches!(m, Unpckhps | Unpckhpd),
                    f64: f64_mode,
                });
                hi_zero &= !db;
            }
            Shufps => {
                let s = shuf_alias[pos]? as u32;
                let lane = u32::from(insn.immediate8() & 3);
                ops.push(Op::Dup4s { d, s, lane });
                hi_zero &= !db;
            }
            Addss | Subss | Mulss | Divss | Addsd | Subsd | Mulsd | Divsd => {
                let (rhs, addr) = if insn.op1_kind() == OpKind::Register {
                    (Some(insn.op1_register().number() as u32), None)
                } else {
                    (None, Some(classify_mem(insn, idx_reg, step)?.0))
                };
                ops.push(Op::ScalarBin {
                    m,
                    d,
                    lhs: d,
                    rhs,
                    addr,
                    f64: f64_mode,
                    preserve_hi,
                });
                if !preserve_hi {
                    hi_zero |= db;
                }
            }
            Sqrtss | Sqrtsd => {
                let (src, addr) = if insn.op1_kind() == OpKind::Register {
                    (Some(insn.op1_register().number() as u32), None)
                } else {
                    (None, Some(classify_mem(insn, idx_reg, step)?.0))
                };
                ops.push(Op::ScalarSqrt {
                    d,
                    src,
                    addr,
                    f64: f64_mode,
                    preserve_hi,
                });
                if !preserve_hi {
                    hi_zero |= db;
                }
            }
            Addps | Subps | Mulps | Divps | Addpd | Subpd | Mulpd | Divpd => {
                let (rhs, addr) = if insn.op1_kind() == OpKind::Register {
                    (Some(insn.op1_register().number() as u32), None)
                } else {
                    (None, Some(classify_mem(insn, idx_reg, step)?.0))
                };
                ops.push(Op::PackedBin { m, d, rhs, addr, f64: f64_mode });
                hi_zero &= !db;
            }
            Sqrtps | Sqrtpd => {
                let (src, addr) = if insn.op1_kind() == OpKind::Register {
                    (Some(insn.op1_register().number() as u32), None)
                } else {
                    (None, Some(classify_mem(insn, idx_reg, step)?.0))
                };
                ops.push(Op::PackedSqrt { d, src, addr, f64: f64_mode });
                hi_zero &= !db;
            }
            _ => return None,
        }
        pos += 1;
    }

    Some(FpLoop {
        idx: gpr(idx_reg),
        step,
        limit,
        f64: f64_mode,
        streams,
        ops,
        saved_xmms,
        mono_acc,
        resume_ip: add.ip(),
    })
}

fn emit_load_addr(a: &mut Asm, v: u32, addr: LoadAddr, idx: u32) {
    match addr {
        LoadAddr::Indexed { other_base: Some(b), disp: 0, scale, bits }
            if scale == 1 || scale * 8 == bits =>
        {
            let s_bit = u32::from(scale != 1) << 12;
            let base_op = match bits {
                32 => 0xbc60_6800,
                64 => 0xfc60_6800,
                128 => 0x3ce0_6800,
                _ => unreachable!(),
            };
            a.emit(base_op | (idx << 16) | s_bit | (b << 5) | v);
        }
        LoadAddr::Indexed { other_base, disp, scale, bits } => {
            if let Some(b) = other_base {
                let sh = scale.trailing_zeros();
                a.emit(0x8b00_0000 | (idx << 16) | (sh << 10) | (b << 5) | 12);
            } else {
                a.mov(12, idx);
            }
            if disp > 0 {
                a.add_imm(12, 12, disp as u32, false, 64, false);
            } else if disp < 0 {
                a.sub_imm(12, 12, (-disp) as u32, false, 64, false);
            }
            a.vldr_uimm(v, 12, 0, bits);
        }
        LoadAddr::Invariant { base, disp, bits } => {
            if disp >= 0 && (disp as usize) % (bits as usize / 8) == 0 {
                a.vldr_uimm(v, base, disp as usize, bits);
            } else {
                if disp > 0 {
                    a.add_imm(12, base, disp as u32, false, 64, false);
                } else {
                    a.sub_imm(12, base, (-disp) as u32, false, 64, false);
                }
                a.vldr_uimm(v, 12, 0, bits);
            }
        }
    }
}

fn emit_xmm_frame(a: &mut Asm, mask: u16, load: bool) {
    let mut regs = [0u32; 14];
    let mut count = 0usize;
    let mut m = mask;
    while m != 0 {
        let r = m.trailing_zeros();
        m &= m - 1;
        regs[count] = r;
        count += 1;
    }
    let mut off = 32usize;
    let mut i = 0usize;
    while i + 1 < count {
        let imm7 = (off / 16) as u32;
        a.emit(
            0xad00_0000
                | (u32::from(load) << 22)
                | (imm7 << 15)
                | (regs[i + 1] << 10)
                | (31 << 5)
                | regs[i],
        );
        off += 32;
        i += 2;
    }
    if i < count {
        if load {
            a.vldr_uimm(regs[i], 31, off, 128);
        } else {
            a.vstr_uimm(regs[i], 31, off, 128);
        }
    }
}

impl FpLoop {
    pub(super) fn emit(&self, a: &mut Asm, guest_rip: u64, img_anchor: u64) {
        let mut skips = Vec::with_capacity(8);

        // 1. Remaining trip count: require idx < limit (unsigned), aligned step, >= MIN_TRIPS.
        match self.limit {
            Limit::Imm(imm) => {
                a.imm(10, u64::from(imm));
                a.cmp(self.idx, 10);
                skips.push(a.branch(HS));
                a.sub(10, 10, self.idx);
            }
            Limit::Reg(r) => {
                a.cmp(self.idx, r);
                skips.push(a.branch(HS));
                a.sub(10, r, self.idx);
            }
        }
        let step_shift = self.step.trailing_zeros();
        if step_shift != 0 {
            a.bits(6, 10, 0, step_shift);
            skips.push(a.cbnz(6, 64));
            a.shr(10, 10, step_shift);
        }
        // Trip `idx` already retired; remaining trips before exit = (limit - idx)/step - 1.
        a.sub_imm(10, 10, 1, false, 64, false);
        a.sub_imm(ZR, 10, MIN_TRIPS, false, 64, true);
        skips.push(a.branch(LO));

        // 2. Runtime MXCSR specialization: require all 6 SIMD exceptions masked, DAZ=0, FTZ=0.
        a.ldr_uimm(6, 17, off::MXCSR, 32);
        a.imm(7, 0x9fc0);
        a.and(6, 6, 7);
        a.imm(7, 0x1f80);
        a.cmp(6, 7);
        skips.push(a.branch(NE));

        // 3. Page-boundary budget across all linear read streams.
        // Trip `idx` already accessed [p0, p0 + stride - 1]. For next_ptr = p0 + stride,
        // `(-next_ptr) & 4095` bytes stay within the already-proven-readable 4 KiB page.
        if !self.streams.is_empty() {
            a.add_imm(6, self.idx, self.step, false, 64, false);
            for st in &self.streams {
                if let Some(b) = st.other_base {
                    let sh = st.scale.trailing_zeros();
                    a.emit(0x8b00_0000 | (6 << 16) | (sh << 10) | (b << 5) | 7);
                } else {
                    a.mov(7, 6);
                }
                if st.disp > 0 {
                    a.add_imm(7, 7, st.disp as u32, false, 64, false);
                } else if st.disp < 0 {
                    a.sub_imm(7, 7, (-st.disp) as u32, false, 64, false);
                }
                a.sub(7, ZR, 7);
                a.bits(7, 7, 0, 12);
                a.shr(7, 7, st.stride.trailing_zeros());
                a.cmp(10, 7);
                a.select(10, 10, 7, LO);
            }
            a.sub_imm(ZR, 10, MIN_TRIPS, false, 64, true);
            skips.push(a.branch(LO));
        }

        // 4. Checkpoint FPCR, FPSR, idx and modified XMMs on host stack.
        let frame_size = 32 + self.saved_xmms.count_ones() * 16;
        a.sub_imm(31, 31, frame_size, false, 64, false);
        a.emit(0xd53b_4406); // mrs x6, fpcr
        a.emit(0xd53b_4427); // mrs x7, fpsr
        a.emit(0xa900_1fe6); // stp x6, x7, [sp, #0]
        a.str_uimm(self.idx, 31, 16, 64);
        emit_xmm_frame(a, self.saved_xmms, false);

        // Enable FPCR.FZ = 1 and clear FPSR so hardware traps any subnormal input (IDC),
        // subnormal output (UFC), or invalid op (IOC) during the speculative chunk.
        a.imm(12, 1 << 24);
        a.or(12, 6, 12);
        a.emit(0xd51b_440c); // msr fpcr, x12
        a.emit(0xd51b_443f); // msr fpsr, xzr

        // 5. Tight unguarded hardware FP loop (`x10` trips, `idx` advances by `step` each trip).
        // Chain consecutive preserve_hi scalar writes to the same destination through s14/d14
        // so only one lane insert (`mov vD.s/d[0], v14.s/d[0]`) is emitted at the end of the chain.
        let top = a.pos();
        a.add_imm(self.idx, self.idx, self.step, false, 64, false);
        let mut pending_s14: Option<(u32, bool)> = None;
        let flush_s14 = |a: &mut Asm, pending: &mut Option<(u32, bool)>| {
            if let Some((reg, f64)) = pending.take() {
                let ins = if f64 { 0x6e08_0400 } else { 0x6e04_0400 };
                a.emit(ins | (14 << 5) | reg);
            }
        };
        for &op in &self.ops {
            let can_chain = matches!(
                op,
                Op::ScalarBin { d, lhs, preserve_hi: true, .. }
                    if pending_s14.is_some_and(|(pr, _)| pr == d && pr == lhs)
            );
            if !can_chain {
                flush_s14(a, &mut pending_s14);
            }
            match op {
                Op::LoadScalar { d, addr } | Op::LoadVec { d, addr } => {
                    emit_load_addr(a, d, addr, self.idx);
                }
                Op::MovVec { d, s } => {
                    a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | d);
                }
                Op::MovScalar { d, s, f64 } => {
                    let ins = if f64 { 0x6e08_0400 } else { 0x6e04_0400 };
                    a.emit(ins | (s << 5) | d);
                }
                Op::ZeroVec { d } => {
                    a.emit(0x6f00_e400 | d);
                }
                Op::Unpck { d, s, high, f64 } => {
                    let base = match (f64, high) {
                        (false, false) => 0x4e80_3800,
                        (false, true) => 0x4e80_7800,
                        (true, false) => 0x4ec0_3800,
                        (true, true) => 0x4ec0_7800,
                    };
                    a.emit(base | (s << 16) | (d << 5) | d);
                }
                Op::Dup4s { d, s, lane } => {
                    let imm5 = (lane << 3) | 4;
                    a.emit(0x4e00_0400 | (imm5 << 16) | (s << 5) | d);
                }
                Op::ScalarBin { m, d, lhs, rhs, addr, f64, preserve_hi } => {
                    let chained = pending_s14.is_some();
                    let actual_lhs = if chained { 14 } else { lhs };
                    let s = if let Some(r) = rhs {
                        if chained && r == d { 14 } else { r }
                    } else {
                        emit_load_addr(a, 15, addr.unwrap(), self.idx);
                        15
                    };
                    let out = if preserve_hi { 14 } else { d };
                    let ty = u32::from(f64) << 22;
                    let base = match m {
                        Addss | Addsd => 0x1e20_2800,
                        Subss | Subsd => 0x1e20_3800,
                        Mulss | Mulsd => 0x1e20_0800,
                        Divss | Divsd => 0x1e20_1800,
                        _ => unreachable!(),
                    };
                    a.emit(base | ty | (s << 16) | (actual_lhs << 5) | out);
                    if preserve_hi {
                        pending_s14 = Some((d, f64));
                    }
                }
                Op::ScalarSqrt { d, src, addr, f64, preserve_hi } => {
                    let s = if let Some(r) = src {
                        r
                    } else {
                        emit_load_addr(a, 15, addr.unwrap(), self.idx);
                        15
                    };
                    let out = if preserve_hi { 14 } else { d };
                    let ty = u32::from(f64) << 22;
                    a.emit(0x1e21_c000 | ty | (s << 5) | out);
                    if preserve_hi {
                        pending_s14 = Some((d, f64));
                    }
                }
                Op::PackedBin { m, d, rhs, addr, f64 } => {
                    let s = if let Some(r) = rhs {
                        r
                    } else {
                        emit_load_addr(a, 15, addr.unwrap(), self.idx);
                        15
                    };
                    let sz = u32::from(f64) << 22;
                    let base = match m {
                        Addps | Addpd => 0x4e20_d400,
                        Subps | Subpd => 0x4ea0_d400,
                        Mulps | Mulpd => 0x6e20_dc00,
                        Divps | Divpd => 0x6e20_fc00,
                        _ => unreachable!(),
                    };
                    a.emit(base | sz | (s << 16) | (d << 5) | d);
                }
                Op::PackedSqrt { d, src, addr, f64 } => {
                    let s = if let Some(r) = src {
                        r
                    } else {
                        emit_load_addr(a, 15, addr.unwrap(), self.idx);
                        15
                    };
                    let sz = u32::from(f64) << 22;
                    a.emit(0x6ea1_f800 | sz | (s << 5) | d);
                }
            }
        }
        flush_s14(a, &mut pending_s14);
        a.sub_imm(10, 10, 1, false, 64, true);
        a.back(NE, top);

        // 6. Post-chunk verification: restore FPCR immediately, check FPSR.IDC|UFC|IOC
        //    and check all monotonic accumulator lanes for quiet NaNs.
        a.emit(0xd53b_4429); // mrs x9, fpsr
        a.emit(0xa940_1fe6); // ldp x6, x7, [sp, #0]
        a.emit(0xd51b_4406); // msr fpcr, x6
        a.imm(12, 0x89);
        a.op(0xea00_0000, ZR, 9, 12); // tst x9, #0x89 (IDC|UFC|IOC)
        let flag_rollback = a.branch(NE);

        // Check every monotonic accumulator lane for NaN.
        let mut first_cmp = true;
        let mut emit_fcmp = |a: &mut Asm, vreg: u32, is_f64: bool| {
            let ty = u32::from(is_f64) << 22;
            if first_cmp {
                a.emit(0x1e20_2000 | ty | (vreg << 16) | (vreg << 5));
                first_cmp = false;
            } else {
                a.emit(0x1e20_0400 | ty | (vreg << 16) | (7 << 12) | (vreg << 5) | 1);
            }
        };
        let lanes = if self.f64 { 2 } else { 4 };
        let mut packed_f32_acc: Option<u32> = None;
        for r in 0..14usize {
            let rmask = (self.mono_acc >> (r * lanes)) & ((1u64 << lanes) - 1);
            if rmask == 0 {
                continue;
            }
            let vr = r as u32;
            if self.f64 {
                if (rmask & 1) != 0 {
                    emit_fcmp(a, vr, true);
                }
                if (rmask & 2) != 0 {
                    a.emit(0x6e00_4000 | (vr << 16) | (vr << 5) | 14); // ext v14.16b, vr, vr, #8
                    emit_fcmp(a, 14, true);
                }
            } else if rmask == 1 {
                emit_fcmp(a, vr, false);
            } else {
                packed_f32_acc = match packed_f32_acc {
                    None => Some(vr),
                    Some(prev) => {
                        a.emit(0x4e20_f400 | (vr << 16) | (prev << 5) | 14); // fmax v14.4s
                        Some(14)
                    }
                };
            }
        }
        if let Some(vr) = packed_f32_acc {
            a.emit(0x6e30_f800 | (vr << 5) | 14); // fmaxv s14, vr.4s
            emit_fcmp(a, 14, false);
        }
        let nan_rollback = (!first_cmp).then(|| a.branch(VS));

        // Success: merge non-trapping sticky flags (DZC/OFC/IXC) into live FPSR and continue.
        a.or(7, 7, 9);
        a.emit(0xd51b_4427); // msr fpsr, x7
        a.add_imm(31, 31, frame_size, false, 64, false);
        let done = a.b_uncond();

        // 7. Rollback: restore old FPSR, old idx, saved XMMs, sp, and deopt to fp_exact.
        a.patch(flag_rollback);
        if let Some(nr) = nan_rollback {
            a.patch(nr);
        }
        a.emit(0xd51b_4427); // msr fpsr, x7
        a.ldr_uimm(self.idx, 31, 16, 64);
        emit_xmm_frame(a, self.saved_xmms, true);
        a.add_imm(31, 31, frame_size, false, 64, false);
        emit::emit_const_anchor(a, 6, self.resume_ip, img_anchor);
        a.imm(7, ExitKind::FpDeopt as u64);
        emit::emit_const_anchor(a, 9, guest_rip, img_anchor);
        emit_exit_br(a);

        a.patch(done);
        for skip in skips {
            a.patch(skip);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{CharmConfig, v2::compile_block};

    // Exact inner loop of bench_fp32_scalar_nbody (0x140001640..0x1400016d2).
    const NBODY_LOOP: &[u8] = &[
        0xf3, 0x41, 0x0f, 0x10, 0x3c, 0x03, 0xf3, 0x45, 0x0f, 0x10, 0x0c, 0x13, 0xf3, 0x45, 0x0f,
        0x10, 0x04, 0x0b, 0xf3, 0x0f, 0x5c, 0xfc, 0x45, 0x0f, 0x14, 0xc1, 0x44, 0x0f, 0x5c, 0xc5,
        0x45, 0x0f, 0x28, 0xc8, 0xf3, 0x45, 0x0f, 0x59, 0xc8, 0x44, 0x0f, 0x28, 0xd7, 0xf3, 0x44,
        0x0f, 0x59, 0xd7, 0x45, 0x0f, 0x28, 0xd8, 0xf3, 0x45, 0x0f, 0x58, 0xd1, 0x45, 0x0f, 0xc6,
        0xd8, 0x55, 0xf3, 0x45, 0x0f, 0x59, 0xdb, 0xf3, 0x45, 0x0f, 0x58, 0xda, 0xf3, 0x44, 0x0f,
        0x58, 0xd8, 0x45, 0x0f, 0x57, 0xc9, 0xf3, 0x45, 0x0f, 0x51, 0xcb, 0xf3, 0x47, 0x0f, 0x10,
        0x14, 0x03, 0xf3, 0x44, 0x0f, 0x59, 0xd1, 0xf3, 0x45, 0x0f, 0x59, 0xcb, 0xf3, 0x45, 0x0f,
        0x5e, 0xd1, 0xf3, 0x41, 0x0f, 0x59, 0xfa, 0x45, 0x0f, 0xc6, 0xd2, 0x00, 0xf3, 0x0f, 0x58,
        0xf7, 0x45, 0x0f, 0x59, 0xd0, 0x41, 0x0f, 0x58, 0xda, 0x49, 0x83, 0xc3, 0x04, 0x49, 0x81,
        0xfb, 0x00, 0x04, 0x00, 0x00, 0x0f, 0x85, 0x6e, 0xff, 0xff, 0xff,
    ];

    fn has_fz_guard(code: &[u32]) -> bool {
        code.contains(&0xd51b_440c) && code.contains(&0xd53b_4429)
    }

    #[test]
    fn fploop_recognises_nbody_and_respects_gates() {
        let cfg = CharmConfig {
            single_thread: true,
            fp_exact: false,
            daz_active: false,
            dead_flags: true,
            trace_fusion: true,
            ..Default::default()
        };
        let blk = compile_block(0x140001640, NBODY_LOOP, cfg, true);
        assert!(has_fz_guard(&blk.code[..blk.cold_offset / 4]));
        // Disabled in multi-thread, fp_exact, or daz_active modes.
        for bad in [
            CharmConfig { single_thread: false, ..cfg },
            CharmConfig { fp_exact: true, ..cfg },
            CharmConfig { daz_active: true, ..cfg },
        ] {
            let blk = compile_block(0x140001640, NBODY_LOOP, bad, true);
            assert!(!has_fz_guard(&blk.code[..blk.cold_offset / 4]));
        }
    }

    #[test]
    fn fploop_rejects_untracked_nan_lane() {
        // A loop that computes addss xmm2, xmm1 into a dead temp xmm2 (never reaches acc xmm0)
        // must be rejected because a quiet NaN in xmm2 would not contaminate xmm0.
        let mut bytes = alloc::vec::Vec::new();
        bytes.extend([0xf3, 0x0f, 0x10, 0x0c, 0x03]); // movss xmm1, [rbx+rax]
        bytes.extend([0xf3, 0x0f, 0x10, 0x14, 0x03]); // movss xmm2, [rbx+rax]
        bytes.extend([0xf3, 0x0f, 0x58, 0xd1]); // addss xmm2, xmm1 (DEAD!)
        bytes.extend([0xf3, 0x0f, 0x58, 0xc1]); // addss xmm0, xmm1 (acc)
        bytes.extend([0x48, 0x83, 0xc0, 0x04]); // add rax, 4
        bytes.extend([0x48, 0x3d, 0x00, 0x04, 0x00, 0x00]); // cmp rax, 0x400
        bytes.extend([0x0f, 0x85]);
        bytes.extend((-(bytes.len() as i32) - 4).to_le_bytes());

        let cfg = CharmConfig {
            single_thread: true,
            fp_exact: false,
            daz_active: false,
            ..Default::default()
        };
        let blk = compile_block(0x1000, &bytes, cfg, true);
        assert!(!has_fz_guard(&blk.code[..blk.cold_offset / 4]));
    }

    #[test]
    fn fploop_accepts_f64_dot_product() {
        // Dot product: sum += a[i] * b[i] (f64, register limit in rcx).
        let mut bytes = alloc::vec::Vec::new();
        bytes.extend([0xf2, 0x0f, 0x10, 0x0c, 0xc3]); // movsd xmm1, [rbx+rax*8]
        bytes.extend([0xf2, 0x0f, 0x59, 0x0c, 0xc2]); // mulsd xmm1, [rdx+rax*8]
        bytes.extend([0xf2, 0x0f, 0x58, 0xc1]); // addsd xmm0, xmm1
        bytes.extend([0x48, 0x83, 0xc0, 0x01]); // add rax, 1
        bytes.extend([0x48, 0x39, 0xc8]); // cmp rax, rcx
        bytes.extend([0x0f, 0x85]);
        bytes.extend((-(bytes.len() as i32) - 4).to_le_bytes());

        let cfg = CharmConfig {
            single_thread: true,
            fp_exact: false,
            daz_active: false,
            ..Default::default()
        };
        let blk = compile_block(0x1000, &bytes, cfg, true);
        assert!(has_fz_guard(&blk.code[..blk.cold_offset / 4]));
    }

    #[test]
    fn fploop_rejects_stores_and_non_contiguous_stride() {
        let cfg = CharmConfig {
            single_thread: true,
            fp_exact: false,
            daz_active: false,
            ..Default::default()
        };
        // Non-contiguous stride: step=2, scale=8 (stride=16 != access_bytes=8).
        let mut bad_stride = alloc::vec::Vec::new();
        bad_stride.extend([0xf2, 0x0f, 0x10, 0x0c, 0xc3]); // movsd xmm1, [rbx+rax*8]
        bad_stride.extend([0xf2, 0x0f, 0x58, 0xc1]); // addsd xmm0, xmm1
        bad_stride.extend([0x48, 0x83, 0xc0, 0x02]); // add rax, 2
        bad_stride.extend([0x48, 0x39, 0xc8]); // cmp rax, rcx
        bad_stride.extend([0x0f, 0x85]);
        bad_stride.extend((-(bad_stride.len() as i32) - 4).to_le_bytes());
        let blk = compile_block(0x1000, &bad_stride, cfg, true);
        assert!(!has_fz_guard(&blk.code[..blk.cold_offset / 4]));

        // Loop with a memory store must be rejected (handled by scaled.rs or ordinary loop).
        let mut with_store = alloc::vec::Vec::new();
        with_store.extend([0xf2, 0x0f, 0x10, 0x0c, 0xc3]); // movsd xmm1, [rbx+rax*8]
        with_store.extend([0xf2, 0x0f, 0x58, 0xc1]); // addsd xmm0, xmm1
        with_store.extend([0xf2, 0x0f, 0x11, 0x04, 0xc2]); // movsd [rdx+rax*8], xmm0
        with_store.extend([0x48, 0x83, 0xc0, 0x01]); // add rax, 1
        with_store.extend([0x48, 0x39, 0xc8]); // cmp rax, rcx
        with_store.extend([0x0f, 0x85]);
        with_store.extend((-(with_store.len() as i32) - 4).to_le_bytes());
        let blk = compile_block(0x1000, &with_store, cfg, true);
        assert!(!has_fz_guard(&blk.code[..blk.cold_offset / 4]));
    }
}
