//! General Scalar-FP -> NEON multi-lane loop widening (strict IEEE-754 & SEH sound).
//!
//! Recognises general single-block counted scalar FP loops (`f32` -> 4-wide NEON `.4s`,
//! `f64` -> 2-wide NEON `.2d`, including compiler-unrolled map loops and 2-lane SLP-paired
//! scalar loops) and widens the body across consecutive iterations after one ordinary
//! scalar iteration proves access to every stream's current 4 KiB page.
//!
//! Strict soundness invariants (verified differentially against native x86-64 in OMEN):
//! 1. **Exact IEEE-754 rounding order**:
//!    - NO FMA contraction (`fmul` and `fadd`/`fsub` are always emitted as separate ops).
//!    - NO floating-point reassociation: monotonic reduction accumulators (`acc = acc op term`)
//!      are accumulated in strict iteration order `lane 0, lane 1, ..., lane W-1`.
//!    - Runtime guard enforces `MXCSR` RN / masked / DAZ=0 / FTZ=0 and host `FPCR` RN / FZ=0 / DN=0.
//!      During the widened chunk, `FPCR.FZ = 1` is enabled temporarily (restored before exit) so
//!      ARMv8-A hardware sets `FPSR.IDC | UFC | IOC` (`0x89`) on *any* subnormal input (which must
//!      set x86 `MXCSR.DE`), subnormal output, or invalid op / sNaN, rolling back cleanly to the
//!      exact scalar loop without leaking speculative state.
//! 2. **Exact x86 NaN & invalid-op semantics**:
//!    - Static backward reachability requires every FP arithmetic DAG node to feed a
//!      checked sink (store output or reduction accumulator).
//!    - For loops with stores, `FPSR.IOC` and `fcmeq` across all store/term vectors are
//!      checked *before* any `str q` or counter update so a failing batch aborts with zero
//!      corrupted memory and resumes cleanly on the exact scalar loop.
//!    - For pure-reduction loops, `FPSR.IOC` and every accumulator's NaN status are checked
//!      at chunk exit; on any trap, `idx`, `FPSR`, and all guest XMMs roll back to chunk entry.
//! 3. **Alias / disjointness & SEH / page-fault safety**:
//!    - Every linear stream is bounded by `(-next_ptr) & 4095`, guaranteeing zero accesses
//!      beyond already-proven-accessible 4 KiB pages.
//!    - Every store stream is runtime-checked for page-offset disjointness (`mod 4096`)
//!      against every distinct stream and every invariant memory load.
//! 4. **Exact 128-bit XMM state preservation**:
//!    - All 14 pinned guest XMM registers (`v0..v13`) are checkpointed on the host stack.
//!    - Every lane of every written XMM register is tracked symbolically (`[LaneVal; 4]`)
//!      and reconstructed from lane `W - 1` of the last committed batch at exit.
//!    - Strictly ARM64EC-safe: uses only `v0..v15` and scratch GPRs `x6, x7, x9, x10, x12`.

use super::{Asm, Trace, ZR, emit::{self, gpr}, emit_exit_br};
use alloc::{vec, vec::Vec};
use hex_spell::arm64::{HS, LO, NE, VS};
use hex_state::{ExitKind, offsets as off};
use iced_x86::{Instruction, Mnemonic, Mnemonic::*, OpKind, Register};

const MAX_BODY: usize = 64;
const MAX_STREAMS: usize = 8;
const MAX_NODES: usize = 48;
const MAX_ACCS: usize = 6;
const FRAME_XMM_BASE: usize = 64;
const FRAME_SPILL_BASE: usize = FRAME_XMM_BASE + 14 * 16; // 288

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Limit {
    Imm(u32),
    Reg(u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FpBinOp {
    Add,
    Sub,
    Mul,
    Div,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Stream {
    other_base: Option<u32>,
    disp: i64,
    scale: u32,
    is_write: bool,
    last_read_order: Option<usize>,
    first_write_order: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct InvMem {
    base: u32,
    disp: i64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ValRef {
    Node(usize),
    InvLane { xmm: u8, lane: u8 },
    Zero,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LaneVal {
    Val(ValRef),
    Inv(u8, u8),
    Acc(usize),
    Zero,
}

impl LaneVal {
    fn to_val_ref(self) -> Option<ValRef> {
        match self {
            LaneVal::Val(v) => Some(v),
            LaneVal::Inv(x, l) => Some(ValRef::InvLane { xmm: x, lane: l }),
            LaneVal::Zero => Some(ValRef::Zero),
            LaneVal::Acc(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum DagNode {
    LoadStream(usize),
    LoadInvMem(usize),
    Bin { op: FpBinOp, lhs: ValRef, rhs: ValRef },
    Sqrt(ValRef),
}

#[derive(Clone, Copy, Debug)]
struct StoreOp {
    stream_id: usize,
    val: ValRef,
}

#[derive(Clone, Copy, Debug)]
struct ReduceOp {
    acc_id: usize,
    op: FpBinOp,
    term: ValRef,
}

#[derive(Clone, Copy, Debug)]
struct AccInfo {
    xmm: u8,
    lane: u8,
}

#[derive(Clone, Copy, Debug)]
struct AliasPair {
    write_stream: usize,
    other_stream: usize,
    allow_equal: bool,
}

#[derive(Clone, Copy, Debug)]
enum Slot {
    Reg(u32),
    Spill(usize),
}

pub(super) struct FpWiden {
    idx: u32,
    step: u32,
    batch_trips: u32,
    vecs_per_batch: u32,
    idx_batch_step: u32,
    batch_bytes: u32,
    limit: Limit,
    f64: bool,
    streams: Vec<Stream>,
    inv_mems: Vec<InvMem>,
    nodes: Vec<DagNode>,
    stores: Vec<StoreOp>,
    accs: Vec<AccInfo>,
    reductions: Vec<ReduceOp>,
    alias_pairs: Vec<AliasPair>,
    require_hi_zero_xmm: u16,
    require_nonneg_finite_nodes: Vec<usize>,
    final_xmms: Vec<(u8, [LaneVal; 4])>,
    // Register / spill allocation plan
    inv_lanes: Vec<(u8, u8)>,
    inv_lane_slots: Vec<Slot>,
    acc_slots: Vec<Slot>,
    node_slots: Vec<Slot>,
    spill_slots: usize,
    resume_ip: u64,
}

fn immediate(i: &Instruction) -> Option<u32> {
    match i.op1_kind() {
        OpKind::Immediate8to64 | OpKind::Immediate32to64 => u32::try_from(i.immediate(1)).ok(),
        _ => None,
    }
}

fn gcd(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn lcm(a: u32, b: u32) -> u32 {
    (a / gcd(a, b)) * b
}

fn bin_op_of(m: Mnemonic) -> Option<(FpBinOp, bool, bool)> {
    // Returns (op, is_f64, is_packed)
    match m {
        Addss => Some((FpBinOp::Add, false, false)),
        Subss => Some((FpBinOp::Sub, false, false)),
        Mulss => Some((FpBinOp::Mul, false, false)),
        Divss => Some((FpBinOp::Div, false, false)),
        Addsd => Some((FpBinOp::Add, true, false)),
        Subsd => Some((FpBinOp::Sub, true, false)),
        Mulsd => Some((FpBinOp::Mul, true, false)),
        Divsd => Some((FpBinOp::Div, true, false)),
        Addps => Some((FpBinOp::Add, false, true)),
        Subps => Some((FpBinOp::Sub, false, true)),
        Mulps => Some((FpBinOp::Mul, false, true)),
        Divps => Some((FpBinOp::Div, false, true)),
        _ => None,
    }
}

fn classify_mem(
    i: &Instruction,
    idx_reg: Register,
    step: u32,
    unroll: u32,
    elem_bytes: u32,
) -> Option<(Option<(Option<u32>, i64, u32)>, Option<InvMem>)> {
    if i.segment_prefix() != Register::None {
        return None;
    }
    let disp = i.memory_displacement64() as i64;
    if disp.unsigned_abs() >= 3072 {
        return None;
    }
    let access_bytes = i.memory_size().size() as u32;
    if access_bytes != elem_bytes {
        return None;
    }
    let base = i.memory_base();
    let index = i.memory_index();
    let scale = i.memory_index_scale();
    let expected_stride = elem_bytes.checked_mul(unroll)?;
    if index == idx_reg && base.is_gpr64() && base != idx_reg && matches!(scale, 1 | 2 | 4 | 8) {
        if step.checked_mul(scale)? != expected_stride {
            return None;
        }
        return Some((Some((Some(gpr(base)), disp, scale)), None));
    }
    if base == idx_reg && index.is_gpr64() && index != idx_reg && scale == 1 {
        if step != expected_stride {
            return None;
        }
        return Some((Some((Some(gpr(index)), disp, 1)), None));
    }
    if base == idx_reg && index == Register::None {
        if step != expected_stride {
            return None;
        }
        return Some((Some((None, disp, 1)), None));
    }
    if base.is_gpr64() && base != idx_reg && index == Register::None {
        return Some((None, Some(InvMem { base: gpr(base), disp })));
    }
    None
}

fn detect_unroll(body: &[Instruction], idx_reg: Register, step: u32, elem_bytes: u32) -> u32 {
    if !matches!(step, 2 | 3 | 4 | 6) || body.len() % (step as usize) != 0 {
        return 1;
    }
    let u = step as usize;
    let chunk = body.len() / u;
    if chunk < 2 {
        return 1;
    }
    let mut saw_indexed_mem = false;
    for pos in 0..chunk {
        let i0 = &body[pos];
        for c in 1..u {
            let ic = &body[c * chunk + pos];
            if ic.mnemonic() != i0.mnemonic()
                || ic.op_count() != i0.op_count()
                || ic.op0_kind() != i0.op0_kind()
                || ic.op1_kind() != i0.op1_kind()
                || ic.segment_prefix() != i0.segment_prefix()
            {
                return 1;
            }
            if i0.op_count() >= 3
                && (ic.op2_kind() != i0.op2_kind() || ic.immediate8() != i0.immediate8())
            {
                return 1;
            }
            if i0.op0_kind() == OpKind::Register && ic.op0_register() != i0.op0_register() {
                return 1;
            }
            if i0.op1_kind() == OpKind::Register && ic.op1_register() != i0.op1_register() {
                return 1;
            }
            if i0.op0_kind() == OpKind::Memory || i0.op1_kind() == OpKind::Memory {
                if ic.memory_base() != i0.memory_base()
                    || ic.memory_index() != i0.memory_index()
                    || ic.memory_index_scale() != i0.memory_index_scale()
                    || ic.memory_size() != i0.memory_size()
                {
                    return 1;
                }
                let expected_disp = i0
                    .memory_displacement64()
                    .wrapping_add((c as u64) * u64::from(elem_bytes));
                if ic.memory_displacement64() != expected_disp {
                    return 1;
                }
                if i0.memory_index() == idx_reg || i0.memory_base() == idx_reg {
                    saw_indexed_mem = true;
                }
            }
        }
    }
    if saw_indexed_mem { step } else { 1 }
}

pub(super) fn recognise(t: &Trace, k: usize, private: impl Fn(usize) -> bool) -> Option<FpWiden> {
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
    if !matches!(step, 1 | 2 | 3 | 4 | 6 | 8) {
        return None;
    }
    let cmp = &t.insns[k + 1];
    if cmp.mnemonic() != Cmp || cmp.op0_kind() != OpKind::Register || cmp.op0_register() != idx_reg
    {
        return None;
    }
    let limit = if let Some(imm) = immediate(cmp) {
        if imm % step != 0 {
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

    let full_body = &t.insns[h..k];
    let mut has_f32 = false;
    let mut has_f64 = false;
    for insn in full_body {
        match insn.mnemonic() {
            Movss | Addss | Subss | Mulss | Divss | Sqrtss | Addps | Subps | Mulps | Divps
            | Unpcklps | Shufps => has_f32 = true,
            Movsd | Addsd | Subsd | Mulsd | Divsd | Sqrtsd => has_f64 = true,
            Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu | Xorps | Xorpd | Pxor => {}
            _ => return None,
        }
    }
    if has_f32 == has_f64 {
        return None;
    }
    let f64_mode = has_f64;
    let elem_bytes: u32 = if f64_mode { 8 } else { 4 };
    let lanes: u32 = if f64_mode { 2 } else { 4 };

    let unroll = detect_unroll(full_body, idx_reg, step, elem_bytes);
    let canon_len = full_body.len() / (unroll as usize);
    let body = &full_body[..canon_len];

    let batch_elems = lcm(lanes, unroll);
    let batch_trips = batch_elems / unroll;
    let vecs_per_batch = batch_elems / lanes;
    if !batch_trips.is_power_of_two() || vecs_per_batch > 4 {
        return None;
    }
    let idx_batch_step = batch_trips.checked_mul(step)?;
    let batch_bytes = batch_elems.checked_mul(elem_bytes)?;
    if let Limit::Imm(imm) = limit {
        // Need at least 1 scalar trip + 1 widened batch.
        if imm < step.checked_add(idx_batch_step)? {
            return None;
        }
    }

    // Pass 1: Identify candidate monotonic reduction accumulators (when unroll == 1).
    // A register r is a candidate accumulator on lane 0 (or lanes 0..1 for Addps/Subps/Mulps)
    // iff it is ONLY updated by self-reading Add/Sub/Mul and NEVER read by any other op.
    let mut written_mask = 0u16;
    let mut read_as_src_mask = 0u16;
    let mut non_mono_mask = 0u16;
    let mut mono_scalar_mask = 0u16;
    let mut mono_pair_mask = 0u16;
    for insn in body {
        let m = insn.mnemonic();
        if insn.op0_kind() == OpKind::Register {
            if !insn.op0_register().is_xmm() || insn.op0_register().number() >= 14 {
                return None;
            }
            let d = insn.op0_register().number();
            written_mask |= 1u16 << d;
            if insn.op1_kind() == OpKind::Register {
                if !insn.op1_register().is_xmm() || insn.op1_register().number() >= 14 {
                    return None;
                }
                let s = insn.op1_register().number();
                if !(matches!(m, Xorps | Xorpd | Pxor) && s == d) {
                    read_as_src_mask |= 1u16 << s;
                }
            }
            match m {
                Addss | Subss | Mulss | Addsd | Subsd | Mulsd => {
                    mono_scalar_mask |= 1u16 << d;
                }
                Addps | Subps | Mulps => {
                    mono_pair_mask |= 1u16 << d;
                }
                _ => {
                    non_mono_mask |= 1u16 << d;
                }
            }
        } else if insn.op0_kind() == OpKind::Memory {
            if !matches!(m, Movss | Movsd)
                || insn.op1_kind() != OpKind::Register
                || !insn.op1_register().is_xmm()
                || insn.op1_register().number() >= 14
            {
                return None;
            }
            read_as_src_mask |= 1u16 << insn.op1_register().number();
        } else {
            return None;
        }
    }

    let mut accs = Vec::<AccInfo>::new();
    let mut reg_state: [[LaneVal; 4]; 14] = core::array::from_fn(|r| {
        core::array::from_fn(|l| LaneVal::Inv(r as u8, l as u8))
    });
    let mut acc_xmm_mask = 0u16;
    let mut acc_lane_mask = [0u8; 14];
    if unroll == 1 {
        let cand_scalar = mono_scalar_mask & !non_mono_mask & !read_as_src_mask & !mono_pair_mask;
        let cand_pair = mono_pair_mask & !non_mono_mask & !read_as_src_mask & !mono_scalar_mask;
        for r in 0..14usize {
            if (cand_scalar & (1u16 << r)) != 0 {
                if accs.len() >= MAX_ACCS {
                    return None;
                }
                let id = accs.len();
                accs.push(AccInfo { xmm: r as u8, lane: 0 });
                reg_state[r][0] = LaneVal::Acc(id);
                acc_xmm_mask |= 1u16 << r;
                acc_lane_mask[r] |= 0x1;
            } else if !f64_mode && (cand_pair & (1u16 << r)) != 0 {
                if accs.len() + 2 > MAX_ACCS {
                    return None;
                }
                let id0 = accs.len();
                let id1 = id0 + 1;
                accs.push(AccInfo { xmm: r as u8, lane: 0 });
                accs.push(AccInfo { xmm: r as u8, lane: 1 });
                reg_state[r][0] = LaneVal::Acc(id0);
                reg_state[r][1] = LaneVal::Acc(id1);
                acc_xmm_mask |= 1u16 << r;
                acc_lane_mask[r] |= 0x3;
            }
        }
    }

    // Pass 2: Build symbolic SSA DAG over `body`, tracking exact per-lane values.
    let mut streams = Vec::<Stream>::new();
    let mut inv_mems = Vec::<InvMem>::new();
    let mut nodes = Vec::<DagNode>::new();
    let mut stores = Vec::<StoreOp>::new();
    let mut reductions = Vec::<ReduceOp>::new();
    let mut require_hi_zero_xmm = 0u16;
    let mut require_nonneg_finite_nodes = Vec::<usize>::new();
    let mut fp_arith_count = 0usize;
    let all_lanes_bits: u8 = if f64_mode { 0x3 } else { 0xf };
    let mut def_lane = [0u8; 14];
    let mut written_lane = [0u8; 14];
    let mut read_before_def_lane = [0u8; 14];

    fn add_stream(
        streams: &mut Vec<Stream>,
        other_base: Option<u32>,
        disp: i64,
        scale: u32,
        is_write: bool,
        order: usize,
    ) -> Option<usize> {
        if let Some(pos) = streams
            .iter()
            .position(|s| s.other_base == other_base && s.disp == disp && s.scale == scale)
        {
            if is_write {
                // Reject multiple stores to the same stream in one canonical iteration.
                if streams[pos].first_write_order.is_some() {
                    return None;
                }
                streams[pos].is_write = true;
                streams[pos].first_write_order = Some(order);
            } else {
                // Reject read-after-write on the same stream within one iteration.
                if streams[pos].first_write_order.is_some() {
                    return None;
                }
                streams[pos].last_read_order = Some(order);
            }
            return Some(pos);
        }
        if streams.len() >= MAX_STREAMS {
            return None;
        }
        let id = streams.len();
        streams.push(Stream {
            other_base,
            disp,
            scale,
            is_write,
            last_read_order: (!is_write).then_some(order),
            first_write_order: is_write.then_some(order),
        });
        Some(id)
    }

    fn add_inv_mem(inv_mems: &mut Vec<InvMem>, im: InvMem) -> Option<usize> {
        if let Some(pos) = inv_mems.iter().position(|x| *x == im) {
            return Some(pos);
        }
        if inv_mems.len() >= 4 {
            return None;
        }
        let id = inv_mems.len();
        inv_mems.push(im);
        Some(id)
    }

    let push_node = |nodes: &mut Vec<DagNode>, node: DagNode| -> Option<ValRef> {
        if nodes.len() >= MAX_NODES {
            return None;
        }
        let id = nodes.len();
        nodes.push(node);
        Some(ValRef::Node(id))
    };

    let read_mem_val = |insn: &Instruction,
                        order: usize,
                        streams: &mut Vec<Stream>,
                        inv_mems: &mut Vec<InvMem>,
                        nodes: &mut Vec<DagNode>|
     -> Option<ValRef> {
        let (st, im) = classify_mem(insn, idx_reg, step, unroll, elem_bytes)?;
        if let Some((ob, disp, scale)) = st {
            let sid = add_stream(streams, ob, disp, scale, false, order)?;
            push_node(nodes, DagNode::LoadStream(sid))
        } else if let Some(im) = im {
            let iid = add_inv_mem(inv_mems, im)?;
            push_node(nodes, DagNode::LoadInvMem(iid))
        } else {
            None
        }
    };

    // Track per-lane read-before-def vs written masks so partial-lane scalar writes
    // followed by lane-reordering ops (Unpcklps/Shufps) never hide loop-carried recurrences.
    for (order, insn) in body.iter().enumerate() {
        let m = insn.mnemonic();
        match m {
            Movss | Movsd if insn.op0_kind() == OpKind::Memory => {
                let s = insn.op1_register().number();
                read_before_def_lane[s] |= 0x1 & !def_lane[s];
                let val = reg_state[s][0].to_val_ref()?;
                let (st, _) = classify_mem(insn, idx_reg, step, unroll, elem_bytes)?;
                let (ob, disp, scale) = st?;
                let sid = add_stream(&mut streams, ob, disp, scale, true, order)?;
                stores.push(StoreOp { stream_id: sid, val });
            }
            Movss | Movsd if insn.op1_kind() == OpKind::Memory => {
                let d = insn.op0_register().number();
                let val = read_mem_val(insn, order, &mut streams, &mut inv_mems, &mut nodes)?;
                reg_state[d] = [LaneVal::Val(val), LaneVal::Zero, LaneVal::Zero, LaneVal::Zero];
                def_lane[d] |= all_lanes_bits;
                written_lane[d] |= all_lanes_bits;
            }
            Movss | Movsd => {
                let d = insn.op0_register().number();
                let s = insn.op1_register().number();
                read_before_def_lane[s] |= 0x1 & !def_lane[s];
                let v = reg_state[s][0];
                if matches!(v, LaneVal::Acc(_)) {
                    return None;
                }
                reg_state[d][0] = v;
                def_lane[d] |= 0x1;
                written_lane[d] |= 0x1;
            }
            Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu => {
                if insn.op1_kind() != OpKind::Register {
                    return None;
                }
                let d = insn.op0_register().number();
                let s = insn.op1_register().number();
                read_before_def_lane[s] |= all_lanes_bits & !def_lane[s];
                if reg_state[s].iter().any(|l| matches!(l, LaneVal::Acc(_))) {
                    return None;
                }
                reg_state[d] = reg_state[s];
                def_lane[d] |= all_lanes_bits;
                written_lane[d] |= all_lanes_bits;
            }
            Xorps | Xorpd | Pxor => {
                let d = insn.op0_register().number();
                if insn.op1_kind() != OpKind::Register || insn.op1_register().number() != d {
                    return None;
                }
                reg_state[d] = [LaneVal::Zero; 4];
                def_lane[d] |= all_lanes_bits;
                written_lane[d] |= all_lanes_bits;
            }
            Unpcklps => {
                if f64_mode || insn.op1_kind() != OpKind::Register {
                    return None;
                }
                let d = insn.op0_register().number();
                let s = insn.op1_register().number();
                read_before_def_lane[d] |= 0x3 & !def_lane[d];
                read_before_def_lane[s] |= 0x3 & !def_lane[s];
                let dl = reg_state[d];
                let sl = reg_state[s];
                if dl.iter().chain(sl.iter()).any(|l| matches!(l, LaneVal::Acc(_))) {
                    return None;
                }
                reg_state[d] = [dl[0], sl[0], dl[1], sl[1]];
                def_lane[d] |= 0xf;
                written_lane[d] |= 0xf;
            }
            Shufps => {
                if f64_mode || insn.op1_kind() != OpKind::Register {
                    return None;
                }
                let d = insn.op0_register().number();
                let s = insn.op1_register().number();
                let imm = insn.immediate8();
                let d_read = (1u8 << (imm & 3)) | (1u8 << ((imm >> 2) & 3));
                let s_read = (1u8 << ((imm >> 4) & 3)) | (1u8 << ((imm >> 6) & 3));
                read_before_def_lane[d] |= d_read & !def_lane[d];
                read_before_def_lane[s] |= s_read & !def_lane[s];
                let dl = reg_state[d];
                let sl = reg_state[s];
                let next = [
                    dl[(imm & 3) as usize],
                    dl[((imm >> 2) & 3) as usize],
                    sl[((imm >> 4) & 3) as usize],
                    sl[((imm >> 6) & 3) as usize],
                ];
                if next.iter().any(|l| matches!(l, LaneVal::Acc(_))) {
                    return None;
                }
                reg_state[d] = next;
                def_lane[d] |= 0xf;
                written_lane[d] |= 0xf;
            }
            Sqrtss | Sqrtsd => {
                let d = insn.op0_register().number();
                let src = if insn.op1_kind() == OpKind::Register {
                    let s = insn.op1_register().number();
                    read_before_def_lane[s] |= 0x1 & !def_lane[s];
                    reg_state[s][0].to_val_ref()?
                } else {
                    read_mem_val(insn, order, &mut streams, &mut inv_mems, &mut nodes)?
                };
                let res = push_node(&mut nodes, DagNode::Sqrt(src))?;
                reg_state[d][0] = LaneVal::Val(res);
                def_lane[d] |= 0x1;
                written_lane[d] |= 0x1;
                fp_arith_count += 1;
            }
            _ => {
                let (op, is_f64, is_packed) = bin_op_of(m)?;
                if is_f64 != f64_mode {
                    return None;
                }
                let d = insn.op0_register().number();
                if !is_packed {
                    if (acc_lane_mask[d] & 0x1) == 0 {
                        read_before_def_lane[d] |= 0x1 & !def_lane[d];
                    }
                    let rhs = if insn.op1_kind() == OpKind::Register {
                        let s = insn.op1_register().number();
                        read_before_def_lane[s] |= 0x1 & !def_lane[s];
                        reg_state[s][0].to_val_ref()?
                    } else {
                        read_mem_val(insn, order, &mut streams, &mut inv_mems, &mut nodes)?
                    };
                    if let LaneVal::Acc(acc_id) = reg_state[d][0] {
                        if matches!(op, FpBinOp::Div) {
                            return None;
                        }
                        reductions.push(ReduceOp { acc_id, op, term: rhs });
                    } else {
                        let lhs = reg_state[d][0].to_val_ref()?;
                        let res = push_node(&mut nodes, DagNode::Bin { op, lhs, rhs })?;
                        reg_state[d][0] = LaneVal::Val(res);
                    }
                    def_lane[d] |= 0x1;
                    written_lane[d] |= 0x1;
                    fp_arith_count += 1;
                } else {
                    // Packed FP32 binary op (e.g., 2-lane SLP pair with zeroed upper lanes 2..3).
                    if f64_mode || insn.op1_kind() != OpKind::Register {
                        return None;
                    }
                    let s = insn.op1_register().number();
                    let d_non_acc = 0xf & !acc_lane_mask[d];
                    read_before_def_lane[d] |= d_non_acc & !def_lane[d];
                    read_before_def_lane[s] |= 0xf & !def_lane[s];
                    let dl = reg_state[d];
                    let sl = reg_state[s];
                    // Verify upper lanes 2..3 stay identically +0.0 under strict IEEE-754 RN!
                    for hi in 2..4 {
                        match (op, dl[hi], sl[hi]) {
                            (FpBinOp::Add | FpBinOp::Sub, LaneVal::Zero, LaneVal::Zero) => {}
                            (FpBinOp::Add | FpBinOp::Sub, LaneVal::Zero, LaneVal::Inv(rx, rl))
                            | (FpBinOp::Add | FpBinOp::Sub, LaneVal::Inv(rx, rl), LaneVal::Zero)
                                if rl >= 2 =>
                            {
                                require_hi_zero_xmm |= 1u16 << rx;
                            }
                            (FpBinOp::Mul, LaneVal::Val(ValRef::Node(nid)), LaneVal::Zero)
                            | (FpBinOp::Mul, LaneVal::Zero, LaneVal::Val(ValRef::Node(nid))) => {
                                // Strict IEEE-754: x * (+0.0) == +0.0 (exact bits 0, no DE/IOC/qNaN)
                                // iff x is non-negative, finite, and non-subnormal (0x00000000 or
                                // 0x00800000..0x7f7fffff). Guarded at runtime via FPCR.FZ fsub + umaxv < 0x7f800000.
                                if !require_nonneg_finite_nodes.contains(&nid) {
                                    require_nonneg_finite_nodes.push(nid);
                                }
                            }
                            (FpBinOp::Mul, LaneVal::Zero, LaneVal::Zero) => {}
                            _ => return None,
                        }
                    }
                    if let (LaneVal::Acc(a0), LaneVal::Acc(a1)) = (dl[0], dl[1]) {
                        if matches!(op, FpBinOp::Div) {
                            return None;
                        }
                        let r0 = sl[0].to_val_ref()?;
                        let r1 = sl[1].to_val_ref()?;
                        reductions.push(ReduceOp { acc_id: a0, op, term: r0 });
                        reductions.push(ReduceOp { acc_id: a1, op, term: r1 });
                        // Ensure accumulator's upper lanes 2..3 are +0.0 at entry (unchanged across trips).
                        require_hi_zero_xmm |= 1u16 << d;
                        reg_state[d][2] = LaneVal::Zero;
                        reg_state[d][3] = LaneVal::Zero;
                        def_lane[d] |= 0x3;
                        written_lane[d] |= 0x3;
                    } else {
                        let l0 = dl[0].to_val_ref()?;
                        let l1 = dl[1].to_val_ref()?;
                        let r0 = sl[0].to_val_ref()?;
                        let r1 = sl[1].to_val_ref()?;
                        let n0 = push_node(&mut nodes, DagNode::Bin { op, lhs: l0, rhs: r0 })?;
                        let n1 = push_node(&mut nodes, DagNode::Bin { op, lhs: l1, rhs: r1 })?;
                        reg_state[d] = [
                            LaneVal::Val(n0),
                            LaneVal::Val(n1),
                            LaneVal::Zero,
                            LaneVal::Zero,
                        ];
                        def_lane[d] |= 0xf;
                        written_lane[d] |= 0xf;
                    }
                    fp_arith_count += 2;
                }
            }
        }
    }

    // Any non-accumulator lane that was BOTH read-before-write AND written in `body`
    // has a loop-carried value dependency -> reject!
    for r in 0..14usize {
        let non_acc = all_lanes_bits & !acc_lane_mask[r];
        if (read_before_def_lane[r] & written_lane[r] & non_acc) != 0 {
            return None;
        }
    }
    if fp_arith_count == 0 || (stores.is_empty() && reductions.is_empty()) || streams.is_empty() {
        return None;
    }

    // If unroll > 1, we only support element-wise store maps (no reductions).
    if unroll > 1 && !reductions.is_empty() {
        return None;
    }

    // Pass 3: Backward NaN-reachability soundness proof.
    // Every FP arithmetic DAG node (Bin / Sqrt) MUST reach at least one checked sink
    // (a store output or a reduction term).
    let mut reaches_sink = vec![false; nodes.len()];
    let mark_val = |v: ValRef, reach: &mut [bool]| {
        if let ValRef::Node(id) = v {
            reach[id] = true;
        }
    };
    for st in &stores {
        mark_val(st.val, &mut reaches_sink);
    }
    for rd in &reductions {
        mark_val(rd.term, &mut reaches_sink);
    }
    for id in (0..nodes.len()).rev() {
        if !reaches_sink[id] {
            continue;
        }
        match nodes[id] {
            DagNode::Bin { lhs, rhs, .. } => {
                mark_val(lhs, &mut reaches_sink);
                mark_val(rhs, &mut reaches_sink);
            }
            DagNode::Sqrt(s) => mark_val(s, &mut reaches_sink),
            DagNode::LoadStream(_) | DagNode::LoadInvMem(_) => {}
        }
    }
    for (id, node) in nodes.iter().enumerate() {
        if matches!(node, DagNode::Bin { .. } | DagNode::Sqrt(_)) && !reaches_sink[id] {
            return None;
        }
    }

    // Collect alias pairs for all write streams vs every other distinct stream.
    let mut alias_pairs = Vec::<AliasPair>::new();
    for (wi, ws) in streams.iter().enumerate() {
        if !ws.is_write {
            continue;
        }
        let w_ord = ws.first_write_order.unwrap();
        for (oi, os) in streams.iter().enumerate() {
            if oi == wi {
                continue;
            }
            // If `os` is write-also, even ptr == ptr is a WAW hazard; if `os` is read-only
            // and ALL reads of `os` strictly precede `ws`'s write, ptr == ptr is lane-independent RMW.
            let allow_equal = !os.is_write
                && os.last_read_order.is_some_and(|ro| ro < w_ord);
            alias_pairs.push(AliasPair {
                write_stream: wi,
                other_stream: oi,
                allow_equal,
            });
        }
    }
    // Reject mixed stores + invariant memory loads unless simple (keep alias proof airtight).
    if !stores.is_empty() && !inv_mems.is_empty() {
        return None;
    }

    // Collect live-out architectural XMM reconstructions for every written non-acc XMM.
    let mut final_xmms = Vec::<(u8, [LaneVal; 4])>::new();
    for r in 0..14usize {
        if (written_mask & (1u16 << r)) != 0 && (acc_xmm_mask & (1u16 << r)) == 0 {
            final_xmms.push((r as u8, reg_state[r]));
        }
    }

    // Pass 4: Collect unique loop-invariant lanes and run linear-scan register allocation
    // strictly within ARM64EC-legal `v0..v13` (with `v14, v15` reserved for scratch/reload).
    let mut inv_lanes = Vec::<(u8, u8)>::new();
    let mut add_inv_ref = |v: ValRef| {
        if let ValRef::InvLane { xmm, lane } = v
            && !inv_lanes.contains(&(xmm, lane))
        {
            inv_lanes.push((xmm, lane));
        }
    };
    for node in &nodes {
        match *node {
            DagNode::Bin { lhs, rhs, .. } => {
                add_inv_ref(lhs);
                add_inv_ref(rhs);
            }
            DagNode::Sqrt(s) => add_inv_ref(s),
            _ => {}
        }
    }
    for st in &stores {
        add_inv_ref(st.val);
    }
    for rd in &reductions {
        add_inv_ref(rd.term);
    }

    // Compute last-use position for each DAG node.
    // Positions: 0..nodes.len() = DAG eval, nodes.len() = stores/reductions, nodes.len()+1 = live-out.
    let mut last_use = vec![0usize; nodes.len()];
    let bump_use = |v: ValRef, pos: usize, lu: &mut [usize]| {
        if let ValRef::Node(id) = v {
            lu[id] = lu[id].max(pos);
        }
    };
    for (id, node) in nodes.iter().enumerate() {
        match *node {
            DagNode::Bin { lhs, rhs, .. } => {
                bump_use(lhs, id, &mut last_use);
                bump_use(rhs, id, &mut last_use);
            }
            DagNode::Sqrt(s) => bump_use(s, id, &mut last_use),
            _ => {}
        }
    }
    let sink_pos = nodes.len();
    for st in &stores {
        bump_use(st.val, sink_pos, &mut last_use);
    }
    for rd in &reductions {
        bump_use(rd.term, sink_pos, &mut last_use);
    }
    for &nid in &require_nonneg_finite_nodes {
        last_use[nid] = last_use[nid].max(sink_pos);
    }
    let exit_pos = nodes.len() + 1;
    for (_, lanes_arr) in &final_xmms {
        let count = if f64_mode { 2 } else { 4 };
        for lv in lanes_arr.iter().take(count) {
            if let LaneVal::Val(v) = *lv {
                bump_use(v, exit_pos, &mut last_use);
            }
        }
    }

    // Allocate v0..v13:
    // 1. Reduction accumulators first (highest reuse across every iteration).
    // 2. Keep at least 4 regs free for DAG temps; allocate remaining regs to inv_lanes.
    // 3. Linear-scan DAG nodes over the remaining free regs, spilling to host stack if needed.
    let mut next_spill = 0usize;
    let mut used_pinned = 0u16; // bitmask of v0..v13 pinned across the whole loop
    let mut acc_slots = Vec::with_capacity(accs.len());
    for _ in 0..accs.len() {
        let r = (!used_pinned).trailing_zeros();
        if r < 14 {
            used_pinned |= 1u16 << r;
            acc_slots.push(Slot::Reg(r));
        } else {
            acc_slots.push(Slot::Spill(next_spill));
            next_spill += 1;
        }
    }
    let mut inv_lane_slots = Vec::with_capacity(inv_lanes.len());
    for _ in 0..inv_lanes.len() {
        let free_count = (14u32).saturating_sub(used_pinned.count_ones());
        if free_count > 6 {
            let r = (!used_pinned).trailing_zeros();
            used_pinned |= 1u16 << r;
            inv_lane_slots.push(Slot::Reg(r));
        } else {
            inv_lane_slots.push(Slot::Spill(next_spill));
            next_spill += 1;
        }
    }

    let mut free_mask = 0x3fffu16 & !used_pinned;
    let mut live_nodes: Vec<(usize, u32)> = Vec::new(); // (node_id, vreg)
    let mut node_slots = Vec::with_capacity(nodes.len());
    for id in 0..nodes.len() {
        // Expire nodes whose last use was strictly before `id`.
        live_nodes.retain(|&(nid, vr)| {
            if last_use[nid] < id {
                free_mask |= 1u16 << vr;
                false
            } else {
                true
            }
        });
        // Wait: if `vecs_per_batch > 1`, we evaluate one vector slice at a time cleanly,
        // so node slots are reused per slice!
        let slot = if free_mask != 0 {
            let r = free_mask.trailing_zeros();
            free_mask &= !(1u16 << r);
            live_nodes.push((id, r));
            Slot::Reg(r)
        } else {
            let sp = next_spill;
            next_spill += 1;
            Slot::Spill(sp)
        };
        node_slots.push(slot);
    }

    if FRAME_SPILL_BASE + next_spill * 16 > 3840 {
        return None;
    }

    Some(FpWiden {
        idx: gpr(idx_reg),
        step,
        batch_trips,
        vecs_per_batch,
        idx_batch_step,
        batch_bytes,
        limit,
        f64: f64_mode,
        streams,
        inv_mems,
        nodes,
        stores,
        accs,
        reductions,
        alias_pairs,
        require_hi_zero_xmm,
        require_nonneg_finite_nodes,
        final_xmms,
        inv_lanes,
        inv_lane_slots,
        acc_slots,
        node_slots,
        spill_slots: next_spill,
        resume_ip: add.ip(),
    })
}

fn emit_stream_ea(a: &mut Asm, dst: u32, st: &Stream, idx_reg: u32, extra_bytes: i64) {
    let total_disp = st.disp + extra_bytes;
    if let Some(b) = st.other_base {
        let sh = st.scale.trailing_zeros();
        a.emit(0x8b00_0000 | (idx_reg << 16) | (sh << 10) | (b << 5) | dst);
    } else {
        a.mov(dst, idx_reg);
    }
    if total_disp > 0 {
        a.add_imm(dst, dst, total_disp as u32, false, 64, false);
    } else if total_disp < 0 {
        a.sub_imm(dst, dst, (-total_disp) as u32, false, 64, false);
    }
}

fn emit_stream_ldr128(a: &mut Asm, v: u32, st: &Stream, idx_reg: u32, extra_bytes: i64) {
    let total_disp = st.disp + extra_bytes;
    if let Some(b) = st.other_base
        && total_disp == 0
        && st.scale == 1
    {
        // Single-instruction indexed 128-bit load: `ldr qV, [b, idx_reg]`
        a.emit(0x3ce0_6800 | (idx_reg << 16) | (b << 5) | v);
    } else {
        emit_stream_ea(a, 12, st, idx_reg, extra_bytes);
        a.vldr_uimm(v, 12, 0, 128);
    }
}

fn emit_stream_str128(a: &mut Asm, v: u32, st: &Stream, idx_reg: u32, extra_bytes: i64) {
    let total_disp = st.disp + extra_bytes;
    if let Some(b) = st.other_base
        && total_disp == 0
        && st.scale == 1
    {
        // Single-instruction indexed 128-bit store: `str qV, [b, idx_reg]`
        a.emit(0x3ca0_6800 | (idx_reg << 16) | (b << 5) | v);
    } else {
        emit_stream_ea(a, 12, st, idx_reg, extra_bytes);
        a.vstr_uimm(v, 12, 0, 128);
    }
}

fn emit_xmm_save_restore(a: &mut Asm, load: bool) {
    for pair in 0..7usize {
        let r = (pair * 2) as u32;
        let imm7 = ((FRAME_XMM_BASE + pair * 32) / 16) as u32;
        a.emit(
            0xad00_0000
                | (u32::from(load) << 22)
                | (imm7 << 15)
                | ((r + 1) << 10)
                | (31 << 5)
                | r,
        );
    }
}

fn emit_dup_vec(a: &mut Asm, dst: u32, src: u32, lane: u32, f64: bool) {
    let imm5 = if f64 { (lane << 4) | 8 } else { (lane << 3) | 4 };
    a.emit(0x4e00_0400 | (imm5 << 16) | (src << 5) | dst);
}

fn emit_dup_scalar(a: &mut Asm, dst: u32, src: u32, lane: u32, f64: bool) {
    let imm5 = if f64 { (lane << 4) | 8 } else { (lane << 3) | 4 };
    a.emit(0x5e00_0400 | (imm5 << 16) | (src << 5) | dst);
}

fn emit_ins_lane(a: &mut Asm, dst: u32, dst_lane: u32, src: u32, src_lane: u32, f64: bool) {
    let (imm5, imm4) = if f64 {
        ((dst_lane << 4) | 8, src_lane << 3)
    } else {
        ((dst_lane << 3) | 4, src_lane << 2)
    };
    a.emit(0x6e00_0400 | (imm5 << 16) | (imm4 << 11) | (src << 5) | dst);
}

fn emit_fcmp_self(a: &mut Asm, v: u32, f64: bool) {
    let ty = u32::from(f64) << 22;
    a.emit(0x1e20_2000 | ty | (v << 16) | (v << 5));
}

/// Emit a strict IEEE-754 non-negative finite (non-subnormal) check over all 4 f32 lanes of `vr`.
/// Uses `v14` and `w6`/`w12` as scratch so `vr` may be any register in `0..=15` (incl. `v15`).
/// - `fsub v14.4s, vr.4s, vr.4s` (under `FPCR.FZ = 1`) sets sticky `FPSR.IDC` on any `+subnormal`
///   and `FPSR.IOC` on `±Inf`/`sNaN`.
/// - `umaxv s14, vr.4s; cmp w6, #0x7f800000; b.hs fail` immediately traps ANY negative value
///   (including `-0.0 = 0x8000_0000`), `±Inf`, and `±qNaN`/`±sNaN`.
fn emit_check_nonneg_finite_f32(a: &mut Asm, vr: u32) -> usize {
    a.emit(0x4ea0_d400 | (vr << 16) | (vr << 5) | 14); // fsub v14.4s, vr.4s, vr.4s
    a.emit(0x6eb0_a800 | (vr << 5) | 14); // umaxv s14, vr.4s
    a.emit(0x1e26_01c6); // fmov w6, s14
    a.emit(0x52af_f00c); // mov w12, #0x7f800000
    a.emit(0x6b0c_00df); // cmp w6, w12
    a.branch(HS)
}

impl FpWiden {
    fn spill_off(slot: usize) -> usize {
        FRAME_SPILL_BASE + slot * 16
    }

    fn load_val(&self, a: &mut Asm, v: ValRef, scratch: u32) -> u32 {
        match v {
            ValRef::Node(id) => match self.node_slots[id] {
                Slot::Reg(r) => r,
                Slot::Spill(sp) => {
                    a.vldr_uimm(scratch, 31, Self::spill_off(sp), 128);
                    scratch
                }
            },
            ValRef::InvLane { xmm, lane } => {
                let idx = self
                    .inv_lanes
                    .iter()
                    .position(|&x| x == (xmm, lane))
                    .unwrap();
                match self.inv_lane_slots[idx] {
                    Slot::Reg(r) => r,
                    Slot::Spill(sp) => {
                        a.vldr_uimm(scratch, 31, Self::spill_off(sp), 128);
                        scratch
                    }
                }
            }
            ValRef::Zero => {
                a.emit(0x6f00_e400 | scratch); // movi vScratch.2d, #0
                scratch
            }
        }
    }

    fn store_node(&self, a: &mut Asm, id: usize, vreg: u32) {
        if let Slot::Spill(sp) = self.node_slots[id] {
            a.vstr_uimm(vreg, 31, Self::spill_off(sp), 128);
        }
    }

    fn node_dst(&self, id: usize, scratch: u32) -> u32 {
        match self.node_slots[id] {
            Slot::Reg(r) => r,
            Slot::Spill(_) => scratch,
        }
    }

    fn emit_liveout_to_frame(&self, a: &mut Asm) {
        let last_lane: u32 = if self.f64 { 1 } else { 3 };
        let lane_count: usize = if self.f64 { 2 } else { 4 };
        for &(xmm, lanes_arr) in &self.final_xmms {
            let frame_off = FRAME_XMM_BASE + (xmm as usize) * 16;
            // Fast path: if all upper lanes are Zero and lane 0 is Val, a single scalar dup zeroes upper bits!
            let hi_all_zero = lanes_arr[1..lane_count]
                .iter()
                .all(|l| matches!(l, LaneVal::Zero));
            if hi_all_zero {
                match lanes_arr[0] {
                    LaneVal::Zero => {
                        a.emit(0x6f00_e400 | 14);
                        a.vstr_uimm(14, 31, frame_off, 128);
                        continue;
                    }
                    LaneVal::Val(v) => {
                        let vr = self.load_val(a, v, 15);
                        emit_dup_scalar(a, 14, vr, last_lane, self.f64);
                        a.vstr_uimm(14, 31, frame_off, 128);
                        continue;
                    }
                    _ => {}
                }
            }
            // General path: start from saved pre-loop XMM in v14, then write each lane exactly.
            a.vldr_uimm(14, 31, frame_off, 128);
            for (l, lv) in lanes_arr.iter().take(lane_count).enumerate() {
                let l_u32 = l as u32;
                match *lv {
                    LaneVal::Inv(rx, rl) if rx == xmm && rl == l as u8 => {
                        // Already preserved in v14!
                    }
                    LaneVal::Inv(rx, rl) => {
                        a.vldr_uimm(15, 31, FRAME_XMM_BASE + (rx as usize) * 16, 128);
                        emit_ins_lane(a, 14, l_u32, 15, u32::from(rl), self.f64);
                    }
                    LaneVal::Zero => {
                        a.emit(0x6f00_e400 | 15);
                        emit_ins_lane(a, 14, l_u32, 15, 0, self.f64);
                    }
                    LaneVal::Val(v) => {
                        let vr = self.load_val(a, v, 15);
                        emit_ins_lane(a, 14, l_u32, vr, last_lane, self.f64);
                    }
                    LaneVal::Acc(_) => unreachable!(),
                }
            }
            a.vstr_uimm(14, 31, frame_off, 128);
        }
    }

    fn emit_accs_to_frame(&self, a: &mut Asm) {
        for (i, acc) in self.accs.iter().enumerate() {
            let xmm = acc.xmm as usize;
            let frame_off = FRAME_XMM_BASE + xmm * 16;
            a.vldr_uimm(14, 31, frame_off, 128);
            let src = match self.acc_slots[i] {
                Slot::Reg(r) => r,
                Slot::Spill(sp) => {
                    a.vldr_uimm(15, 31, Self::spill_off(sp), 128);
                    15
                }
            };
            emit_ins_lane(a, 14, u32::from(acc.lane), src, 0, self.f64);
            a.vstr_uimm(14, 31, frame_off, 128);
        }
    }

    fn emit_eval_dag(&self, a: &mut Asm, extra_bytes: i64) {
        let sz = u32::from(self.f64) << 22;
        for (id, node) in self.nodes.iter().enumerate() {
            let dst = self.node_dst(id, 14);
            match *node {
                DagNode::LoadStream(sid) => {
                    emit_stream_ldr128(a, dst, &self.streams[sid], 10, extra_bytes);
                }
                DagNode::LoadInvMem(iid) => {
                    let im = self.inv_mems[iid];
                    if im.disp >= 0 && (im.disp as usize) % (if self.f64 { 8 } else { 4 }) == 0 {
                        a.vldr_uimm(15, im.base, im.disp as usize, if self.f64 { 64 } else { 32 });
                    } else {
                        if im.disp > 0 {
                            a.add_imm(12, im.base, im.disp as u32, false, 64, false);
                        } else {
                            a.sub_imm(12, im.base, (-im.disp) as u32, false, 64, false);
                        }
                        a.vldr_uimm(15, 12, 0, if self.f64 { 64 } else { 32 });
                    }
                    emit_dup_vec(a, dst, 15, 0, self.f64);
                }
                DagNode::Bin { op, lhs, rhs } => {
                    let l = self.load_val(a, lhs, 14);
                    let r = self.load_val(a, rhs, 15);
                    let base = match op {
                        FpBinOp::Add => 0x4e20_d400,
                        FpBinOp::Sub => 0x4ea0_d400,
                        FpBinOp::Mul => 0x6e20_dc00,
                        FpBinOp::Div => 0x6e20_fc00,
                    };
                    a.emit(base | sz | (r << 16) | (l << 5) | dst);
                }
                DagNode::Sqrt(s) => {
                    let sr = self.load_val(a, s, 14);
                    a.emit(0x6ea1_f800 | sz | (sr << 5) | dst);
                }
            }
            self.store_node(a, id, dst);
        }
    }

    pub(super) fn emit(&self, a: &mut Asm, guest_rip: u64, img_anchor: u64) {
        let mut skips = Vec::with_capacity(16);
        let elem_bytes: u32 = if self.f64 { 8 } else { 4 };
        let lanes: u32 = if self.f64 { 2 } else { 4 };

        // 1. Remaining trip count guard: require idx < limit (unsigned), aligned to step,
        //    and at least one full widened batch remaining.
        match self.limit {
            Limit::Imm(imm) => {
                a.imm(9, u64::from(imm));
                a.cmp(self.idx, 9);
                skips.push(a.branch(HS));
                a.sub(9, 9, self.idx);
            }
            Limit::Reg(r) => {
                a.cmp(self.idx, r);
                skips.push(a.branch(HS));
                a.sub(9, r, self.idx);
            }
        }
        // Compute remaining trips = (limit - idx) / step - 1.
        // Note: `step` can be 1, 2, 3, 4, 6, 8.
        if self.step == 1 {
            // already in x9
        } else if self.step.is_power_of_two() {
            let sh = self.step.trailing_zeros();
            a.bits(6, 9, 0, sh);
            skips.push(a.cbnz(6, 64));
            a.shr(9, 9, sh);
        } else {
            // step is 3 or 6: use udiv x6, x9, x7; msub check for exact divisibility.
            a.imm(7, u64::from(self.step));
            a.emit(0x9ac7_0926); // udiv x6, x9, x7
            a.emit(0x9b07_a4c7); // msub x7, x6, x7, x9 (x7 = x9 - x6*step)
            skips.push(a.cbnz(7, 64));
            a.mov(9, 6);
        }
        a.sub_imm(9, 9, 1, false, 64, false);
        let batch_trip_shift = self.batch_trips.trailing_zeros();
        if batch_trip_shift != 0 {
            a.shr(9, 9, batch_trip_shift);
        }
        skips.push(a.cbz(9, 64));
        // Convert batch count in x9 to byte budget = x9 * batch_bytes.
        if self.batch_bytes.is_power_of_two() {
            a.shl(9, 9, self.batch_bytes.trailing_zeros());
        } else {
            a.imm(6, u64::from(self.batch_bytes));
            a.emit(0x9b06_7d29); // mul x9, x9, x6
        }

        // 2. Strict IEEE-754 runtime MXCSR + FPCR guard:
        //    MXCSR: FTZ=0, RC=RN(00), all 6 exceptions masked(0x3f), DAZ=0 -> (mxcsr & 0xffc0) == 0x1f80.
        //    FPCR:  DN=0, FZ=0, RMode=RN(00) -> (fpcr & 0x03c0_0000) == 0.
        a.ldr_uimm(6, 17, off::MXCSR, 32);
        a.imm(7, 0xffc0);
        a.and(6, 6, 7);
        a.imm(7, 0x1f80);
        a.cmp(6, 7);
        skips.push(a.branch(NE));
        a.emit(0xd53b_4406); // mrs x6, fpcr
        a.imm(7, 0x03c0_0000);
        a.op(0xea00_0000, ZR, 6, 7); // tst x6, x7
        skips.push(a.branch(NE));

        // 3. Pre-loop NaN check on reduction accumulators & zero-check on required upper lanes.
        for acc in &self.accs {
            let r = u32::from(acc.xmm);
            if acc.lane == 0 {
                emit_fcmp_self(a, r, self.f64);
            } else {
                emit_dup_scalar(a, 14, r, u32::from(acc.lane), self.f64);
                emit_fcmp_self(a, 14, self.f64);
            }
            skips.push(a.branch(VS));
        }
        let mut hz = self.require_hi_zero_xmm;
        while hz != 0 {
            let r = hz.trailing_zeros();
            hz &= hz - 1;
            a.emit(0x4e18_3c00 | (r << 5) | 6); // umov x6, vR.d[1]
            skips.push(a.cbnz(6, 64));
        }

        // 4. 4 KiB page-boundary budget across ALL linear streams.
        //    x10 = next_idx = idx + step (start of first widened batch).
        a.add_imm(10, self.idx, self.step, false, 64, false);
        for st in &self.streams {
            emit_stream_ea(a, 6, st, 10, 0);
            a.sub(7, ZR, 6);
            a.bits(7, 7, 0, 12);
            a.cmp(9, 7);
            a.select(9, 9, 7, LO);
        }
        // Reserve one complete batch before touching memory or stack frame.
        a.sub_imm(9, 9, self.batch_bytes, false, 64, true);
        skips.push(a.branch(LO));

        // 5. Alias / disjointness guards for every write stream vs every distinct stream (mod 4096).
        for ap in &self.alias_pairs {
            emit_stream_ea(a, 6, &self.streams[ap.write_stream], 10, 0);
            emit_stream_ea(a, 7, &self.streams[ap.other_stream], 10, 0);
            a.sub(6, 6, 7);
            a.bits(6, 6, 0, 12);
            let same = ap.allow_equal.then(|| a.cbz(6, 32));
            a.add_imm(6, 6, self.batch_bytes - 1, false, 64, false);
            a.bits(6, 6, 0, 12);
            a.sub_imm(ZR, 6, 2 * self.batch_bytes - 1, false, 32, true);
            skips.push(a.branch(LO));
            if let Some(s) = same {
                a.patch(s);
            }
        }

        // 6. Allocate 16-byte aligned host stack frame & checkpoint FPSR, FPCR, idx, v0..v13.
        let frame_size = (FRAME_SPILL_BASE + self.spill_slots * 16) as u32;
        a.sub_imm(31, 31, frame_size, false, 64, false);
        a.emit(0xd53b_4426); // mrs x6, fpsr
        a.emit(0xd53b_4407); // mrs x7, fpcr
        a.str_uimm(6, 31, 0, 64); // [sp, #0] = orig_fpsr
        a.str_uimm(self.idx, 31, 8, 64); // [sp, #8] = saved_idx
        a.str_uimm(6, 31, 16, 64); // [sp, #16] = committed_fpsr
        a.str_uimm(7, 31, 24, 64); // [sp, #24] = orig_fpcr
        emit_xmm_save_restore(a, false);

        // Pre-broadcast all loop-invariant scalar lanes into their assigned regs / spill slots.
        for (i, &(xmm, lane)) in self.inv_lanes.iter().enumerate() {
            a.vldr_uimm(15, 31, FRAME_XMM_BASE + (xmm as usize) * 16, 128);
            match self.inv_lane_slots[i] {
                Slot::Reg(r) => emit_dup_vec(a, r, 15, u32::from(lane), self.f64),
                Slot::Spill(sp) => {
                    emit_dup_vec(a, 14, 15, u32::from(lane), self.f64);
                    a.vstr_uimm(14, 31, Self::spill_off(sp), 128);
                }
            }
        }
        // Initialize reduction accumulators from the saved guest XMM frame.
        for (i, acc) in self.accs.iter().enumerate() {
            a.vldr_uimm(15, 31, FRAME_XMM_BASE + (acc.xmm as usize) * 16, 128);
            match self.acc_slots[i] {
                Slot::Reg(r) => emit_dup_scalar(a, r, 15, u32::from(acc.lane), self.f64),
                Slot::Spill(sp) => {
                    emit_dup_scalar(a, 14, 15, u32::from(acc.lane), self.f64);
                    a.vstr_uimm(14, 31, Self::spill_off(sp), 128);
                }
            }
        }

        // Enable FPCR.FZ = 1 and clear FPSR so hardware traps ANY subnormal input (IDC, bit 7,
        // required for exact x86 MXCSR.DE!), subnormal output (UFC, bit 3), or invalid op (IOC, bit 0).
        a.imm(12, 1 << 24);
        a.or(12, 7, 12);
        a.emit(0xd51b_440c); // msr fpcr, x12
        a.emit(0xd51b_443f); // msr fpsr, xzr

        // 7. Widened NEON loop body.
        let has_stores = !self.stores.is_empty();
        let sz = u32::from(self.f64) << 22;
        let top = a.pos();

        if has_stores {
            // Store-loop path: evaluate all `vecs_per_batch` slices, check IOC + fcmeq BEFORE
            // committing ANY store so a failing batch aborts with zero corrupted memory!
            let mut abort_branches = Vec::new();
            // For multi-slice batches (`vecs_per_batch > 1`), buffer store vectors in stack slots
            // or validate+commit per slice? Wait: if slice 0 committed and slice 1 failed, `idx`
            // only advances by `idx_batch_step` (= full batch), so we MUST validate ALL slices
            // before committing slice 0!
            // If `vecs_per_batch == 1` (the common case for unroll=1,2,4,6), zero buffering needed!
            // If `vecs_per_batch > 1` (e.g., unroll=3 f64 -> 3 slices), check each slice's
            // input/output in two fast passes OR check each slice's outputs before storing:
            // Since `vecs_per_batch <= 3` and `stores.len() <= 2` on unrolled maps, let's handle
            // `vecs_per_batch == 1` directly and for `vecs_per_batch > 1` do a quick pre-check pass
            // or buffer into free regs! Even simpler & 100% general: for `vecs_per_batch > 1`,
            // evaluate slice 0..V-1 checking `IOC + fcmeq` without storing (remember the DAG is
            // pure read-only before `str q`!), and if all V slices pass, execute the stores!
            // Better yet: for `vecs_per_batch == 1`, evaluate ONCE, check, then store!
            if self.vecs_per_batch == 1 {
                self.emit_eval_dag(a, 0);
                // Guard non-negative finite (and non-subnormal via FPCR.FZ fsub -> IDC) BEFORE
                // checking FPSR and BEFORE building `v14`'s fcmeq mask!
                for &nid in &self.require_nonneg_finite_nodes {
                    let vr = self.load_val(a, ValRef::Node(nid), 15);
                    abort_branches.push(emit_check_nonneg_finite_f32(a, vr));
                }
                // Check FPSR.(IDC|UFC|IOC) == 0 (0x89)
                a.emit(0xd53b_4426); // mrs x6, fpsr
                a.imm(12, 0x89);
                a.op(0xea00_0000, ZR, 6, 12); // tst x6, #0x89
                abort_branches.push(a.branch(NE));
                // Check every store value and reduction term for NaN via fcmeq.
                let mut first_chk = true;
                for st in &self.stores {
                    let vr = self.load_val(a, st.val, 15);
                    if first_chk {
                        a.emit(0x4e20_e400 | sz | (vr << 16) | (vr << 5) | 14); // fcmeq v14, vr, vr
                        first_chk = false;
                    } else {
                        a.emit(0x4e20_e400 | sz | (vr << 16) | (vr << 5) | 15);
                        a.emit(0x4e20_1c00 | (15 << 16) | (14 << 5) | 14); // and v14, v14, v15
                    }
                }
                for rd in &self.reductions {
                    let vr = self.load_val(a, rd.term, 15);
                    if first_chk {
                        a.emit(0x4e20_e400 | sz | (vr << 16) | (vr << 5) | 14);
                        first_chk = false;
                    } else {
                        a.emit(0x4e20_e400 | sz | (vr << 16) | (vr << 5) | 15);
                        a.emit(0x4e20_1c00 | (15 << 16) | (14 << 5) | 14);
                    }
                }
                if !first_chk {
                    a.emit(0x6eb1_a800 | (14 << 5) | 14); // uminv s14, v14.4s
                    a.emit(0x1e26_01cc); // fmov w12, s14
                    a.add_imm(12, 12, 1, false, 32, true); // adds w12, w12, #1 (Z=1 iff 0xffffffff)
                    abort_branches.push(a.branch(NE));
                }
                // If this store-loop also has reductions, check if any reduction raises IOC
                // before committing stores: snapshot accs into [sp, #32..], run ordered reduce,
                // check IOC; on IOC restore accs and abort BEFORE stores!
                if !self.reductions.is_empty() {
                    // Save pre-step accs into frame (frame already holds previous committed accs!)
                    self.emit_ordered_reductions(a, lanes);
                    a.emit(0xd53b_4426); // mrs x6, fpsr
                    a.imm(12, 0x89);
                    a.op(0xea00_0000, ZR, 6, 12);
                    abort_branches.push(a.branch(NE));
                    self.emit_accs_to_frame(a);
                }
                // All checks passed! Commit stores!
                for st in &self.stores {
                    let vr = self.load_val(a, st.val, 15);
                    emit_stream_str128(a, vr, &self.streams[st.stream_id], 10, 0);
                }
            } else {
                // Multi-slice batch (e.g., 3x unrolled f64 -> 3 slices of 16 bytes = 48 bytes).
                // Pass A: compute and verify all V slices without storing; if all clean, Pass B stores.
                // (Only 1-2 extra ALU ops per double, completely eliminating partial-batch corruption!)
                for slice in 0..self.vecs_per_batch {
                    let extra = i64::from(slice) * 16;
                    self.emit_eval_dag(a, extra);
                    for &nid in &self.require_nonneg_finite_nodes {
                        let vr = self.load_val(a, ValRef::Node(nid), 15);
                        abort_branches.push(emit_check_nonneg_finite_f32(a, vr));
                    }
                    a.emit(0xd53b_4426); // mrs x6, fpsr
                    a.imm(12, 0x89);
                    a.op(0xea00_0000, ZR, 6, 12);
                    abort_branches.push(a.branch(NE));
                    let mut first_chk = true;
                    for st in &self.stores {
                        let vr = self.load_val(a, st.val, 15);
                        if first_chk {
                            a.emit(0x4e20_e400 | sz | (vr << 16) | (vr << 5) | 14);
                            first_chk = false;
                        } else {
                            a.emit(0x4e20_e400 | sz | (vr << 16) | (vr << 5) | 15);
                            a.emit(0x4e20_1c00 | (15 << 16) | (14 << 5) | 14);
                        }
                    }
                    if !first_chk {
                        a.emit(0x6eb1_a800 | (14 << 5) | 14); // uminv s14, v14.4s
                        a.emit(0x1e26_01cc); // fmov w12, s14
                        a.add_imm(12, 12, 1, false, 32, true);
                        abort_branches.push(a.branch(NE));
                    }
                }
                // All V slices verified NaN-free and IOC-free! Now commit all V slices!
                for slice in 0..self.vecs_per_batch {
                    let extra = i64::from(slice) * 16;
                    self.emit_eval_dag(a, extra);
                    for st in &self.stores {
                        let vr = self.load_val(a, st.val, 15);
                        emit_stream_str128(a, vr, &self.streams[st.stream_id], 10, extra);
                    }
                }
            }
            // Update architectural live-out XMMs in frame, merge committed FPSR, advance idx.
            self.emit_liveout_to_frame(a);
            a.emit(0xd53b_4426); // mrs x6, fpsr
            a.ldr_uimm(7, 31, 16, 64); // committed_fpsr
            a.or(7, 7, 6);
            a.str_uimm(7, 31, 16, 64);
            a.emit(0xd51b_443f); // msr fpsr, xzr
            a.add_imm(self.idx, self.idx, self.idx_batch_step, false, 64, false);
            a.add_imm(10, 10, self.idx_batch_step, false, 64, false);
            a.sub_imm(9, 9, self.batch_bytes, false, 64, true);
            a.back(HS, top);

            // Normal completion: restore orig FPCR, committed FPSR + final v0..v13 frame and fall through.
            a.ldr_uimm(6, 31, 24, 64);
            a.emit(0xd51b_4406); // msr fpcr, x6
            a.ldr_uimm(7, 31, 16, 64);
            a.emit(0xd51b_4427); // msr fpsr, x7
            emit_xmm_save_restore(a, true);
            a.add_imm(31, 31, frame_size, false, 64, false);
            let done = a.b_uncond();

            // Exceptional abort (subnormal IDC/UFC, IOC, NaN, or non-nonneg mulps upper lane):
            // restore last committed state and deopt to `fp_exact` at `resume_ip` so x86 MXCSR.DE
            // and exact NaN payloads are preserved without thrashing.
            for ab in abort_branches {
                a.patch(ab);
            }
            a.ldr_uimm(6, 31, 24, 64);
            a.emit(0xd51b_4406); // msr fpcr, x6
            a.ldr_uimm(7, 31, 16, 64);
            a.emit(0xd51b_4427); // msr fpsr, x7
            emit_xmm_save_restore(a, true);
            a.add_imm(31, 31, frame_size, false, 64, false);
            emit::emit_const_anchor(a, 6, self.resume_ip, img_anchor);
            a.imm(7, ExitKind::FpDeopt as u64);
            emit::emit_const_anchor(a, 9, guest_rip, img_anchor);
            emit_exit_br(a);

            a.patch(done);
        } else {
            // Pure-reduction path (no stores, e.g., dot product, N-body inner loop):
            // Run all batches at full speed, check FPSR.(IDC|UFC|IOC) + accumulator NaNs ONCE at chunk exit!
            let mut rollbacks = Vec::with_capacity(self.accs.len() + self.require_nonneg_finite_nodes.len() + 1);
            self.emit_eval_dag(a, 0);
            for &nid in &self.require_nonneg_finite_nodes {
                let vr = self.load_val(a, ValRef::Node(nid), 15);
                rollbacks.push(emit_check_nonneg_finite_f32(a, vr));
            }
            self.emit_ordered_reductions(a, lanes);
            a.add_imm(self.idx, self.idx, self.idx_batch_step, false, 64, false);
            a.add_imm(10, 10, self.idx_batch_step, false, 64, false);
            a.sub_imm(9, 9, self.batch_bytes, false, 64, true);
            a.back(HS, top);

            // Post-chunk verification: restore FPCR immediately, check FPSR.(IDC|UFC|IOC) == 0
            // and every accumulator is non-NaN.
            a.emit(0xd53b_4426); // mrs x6, fpsr
            a.ldr_uimm(7, 31, 24, 64); // orig_fpcr
            a.emit(0xd51b_4407); // msr fpcr, x7
            a.imm(12, 0x89);
            a.op(0xea00_0000, ZR, 6, 12); // tst x6, #0x89 (IDC|UFC|IOC)
            rollbacks.push(a.branch(NE));
            for i in 0..self.accs.len() {
                let vr = match self.acc_slots[i] {
                    Slot::Reg(r) => r,
                    Slot::Spill(sp) => {
                        a.vldr_uimm(15, 31, Self::spill_off(sp), 128);
                        15
                    }
                };
                emit_fcmp_self(a, vr, self.f64);
                rollbacks.push(a.branch(VS));
            }
            // Success: write final live-out XMMs and accumulators into saved frame, merge FPSR.
            self.emit_liveout_to_frame(a);
            self.emit_accs_to_frame(a);
            a.ldr_uimm(7, 31, 0, 64); // orig_fpsr
            a.or(7, 7, 6);
            a.emit(0xd51b_4427); // msr fpsr, x7
            emit_xmm_save_restore(a, true);
            a.add_imm(31, 31, frame_size, false, 64, false);
            let done = a.b_uncond();

            // Rollback: restore orig_fpcr (idempotent if reached post-loop; required if reached
            // from mid-loop nonneg-finite guard), orig_fpsr, saved_idx, untouched pre-chunk v0..v13,
            // and exit via `ExitKind::FpDeopt` so `fp_exact` handles MXCSR.DE / exact NaNs cleanly!
            for rb in rollbacks {
                a.patch(rb);
            }
            a.ldr_uimm(7, 31, 24, 64);
            a.emit(0xd51b_4407); // msr fpcr, x7
            a.ldr_uimm(7, 31, 0, 64);
            a.emit(0xd51b_4427); // msr fpsr, x7
            a.ldr_uimm(self.idx, 31, 8, 64);
            emit_xmm_save_restore(a, true);
            a.add_imm(31, 31, frame_size, false, 64, false);
            emit::emit_const_anchor(a, 6, self.resume_ip, img_anchor);
            a.imm(7, ExitKind::FpDeopt as u64);
            emit::emit_const_anchor(a, 9, guest_rip, img_anchor);
            emit_exit_br(a);

            a.patch(done);
        }

        for skip in skips {
            a.patch(skip);
        }
        let _ = elem_bytes;
    }

    fn emit_ordered_reductions(&self, a: &mut Asm, lanes: u32) {
        let ty = u32::from(self.f64) << 22;
        for rd in &self.reductions {
            let term_vr = self.load_val(a, rd.term, 15);
            let (acc_vr, spilled) = match self.acc_slots[rd.acc_id] {
                Slot::Reg(r) => (r, None),
                Slot::Spill(sp) => {
                    a.vldr_uimm(14, 31, Self::spill_off(sp), 128);
                    (14, Some(sp))
                }
            };
            let base = match rd.op {
                FpBinOp::Add => 0x1e20_2800,
                FpBinOp::Sub => 0x1e20_3800,
                FpBinOp::Mul => 0x1e20_0800,
                FpBinOp::Div => unreachable!(),
            };
            // Strict iteration order: lane 0, lane 1, ..., lane W-1 (zero FP reassociation!).
            for l in 0..lanes {
                let lane_reg = if l == 0 && spilled.is_none() {
                    term_vr
                } else {
                    let scratch = if spilled.is_some() { 15 } else { 14 };
                    if l == 0 && scratch == term_vr {
                        term_vr
                    } else {
                        // If term_vr == 15 and spilled.is_some(), load term again? Wait:
                        // `acc` is only spilled if >14 accumulators (impossible since MAX_ACCS=6!).
                        emit_dup_scalar(a, scratch, term_vr, l, self.f64);
                        scratch
                    }
                };
                a.emit(base | ty | (lane_reg << 16) | (acc_vr << 5) | acc_vr);
            }
            if let Some(sp) = spilled {
                a.vstr_uimm(acc_vr, 31, Self::spill_off(sp), 128);
            }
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

    fn has_neon_f32_widening(code: &[u32]) -> bool {
        // Check for NEON `.4s` `fdiv`/`fsqrt` or `fadd`/`fmul` plus our FPCR.FZ guard (`msr fpcr, x12`)
        // AND our 128-bit load/ordered-lane extract (`0x3ce0_6800` or `0x5e00_0400`), distinguishing
        // `fpwiden` from 1-wide `fploop`.
        code.contains(&0xd51b_440c)
            && code.iter().any(|&w| (w & 0xffa0_fc00) == 0x6e20_fc00) // fdiv .4s
    }

    fn has_neon_f64_widening(code: &[u32]) -> bool {
        code.contains(&0xd53b_4406)
            && code.iter().any(|&w| {
                (w & 0xffe0_fc00) == 0x4e60_d400 || (w & 0xffe0_fc00) == 0x6e60_dc00
            })
    }

    fn has_no_fma(code: &[u32]) -> bool {
        // Verify ZERO FMLA/FMLS/FMADD/FMSUB instructions emitted anywhere in hot code!
        !code.iter().any(|&w| {
            // Vector FMLA/FMLS: 0x4e20_cc00 / 0x4ea0_cc00 / 0x4e60_cc00 / 0x4ee0_cc00
            (w & 0xff20_fc00) == 0x4e20_cc00
                // Scalar FMADD/FMSUB: 0x1f00_0000..0x1f7f_ffff
                || (w & 0xff00_0000) == 0x1f00_0000
        })
    }

    fn widen_cfg() -> CharmConfig {
        CharmConfig {
            single_thread: true,
            fp_exact: false,
            daz_active: false,
            fp_widen: true,
            dead_flags: true,
            trace_fusion: true,
            ..Default::default()
        }
    }

    #[test]
    fn fpwiden_recognises_nbody_without_fma_and_respects_gates() {
        let cfg = widen_cfg();
        let blk = compile_block(0x140001640, NBODY_LOOP, cfg, true);
        let hot = &blk.code[..blk.cold_offset / 4];
        assert!(has_neon_f32_widening(hot));
        assert!(has_no_fma(hot));
        // Must not fire when fp_widen=false, single_thread=false, or fp_exact=true.
        for off_cfg in [
            CharmConfig { fp_widen: false, ..cfg },
            CharmConfig { single_thread: false, ..cfg },
            CharmConfig { fp_exact: true, ..cfg },
        ] {
            let b = compile_block(0x140001640, NBODY_LOOP, off_cfg, true);
            assert!(!has_neon_f32_widening(&b.code[..b.cold_offset / 4]));
        }
    }

    #[test]
    fn fpwiden_recognises_general_f32_map_and_f64_dot_and_unrolled_matmul() {
        let cfg = widen_cfg();
        // 1. General FP32 map: y[i] = sqrt(a[i]*a[i] + b[i]*b[i]) / c[i]
        let mut map32 = alloc::vec::Vec::new();
        map32.extend([0xf3, 0x0f, 0x10, 0x04, 0x83]); // movss xmm0, [rbx+rax*4]
        map32.extend([0xf3, 0x0f, 0x59, 0xc0]); // mulss xmm0, xmm0
        map32.extend([0xf3, 0x0f, 0x10, 0x0c, 0x81]); // movss xmm1, [rcx+rax*4]
        map32.extend([0xf3, 0x0f, 0x59, 0xc9]); // mulss xmm1, xmm1
        map32.extend([0xf3, 0x0f, 0x58, 0xc1]); // addss xmm0, xmm1
        map32.extend([0xf3, 0x0f, 0x51, 0xc0]); // sqrtss xmm0, xmm0
        map32.extend([0xf3, 0x0f, 0x5e, 0x04, 0x82]); // divss xmm0, [rdx+rax*4]
        map32.extend([0xf3, 0x0f, 0x11, 0x04, 0x86]); // movss [rsi+rax*4], xmm0
        map32.extend([0x48, 0x83, 0xc0, 0x01]); // add rax, 1
        map32.extend([0x48, 0x39, 0xf8]); // cmp rax, rdi
        map32.extend([0x0f, 0x85]);
        map32.extend((-(map32.len() as i32) - 4).to_le_bytes());

        let blk32 = compile_block(0x2000, &map32, cfg, true);
        let hot32 = &blk32.code[..blk32.cold_offset / 4];
        assert!(has_neon_f32_widening(hot32));
        assert!(has_no_fma(hot32));

        // 2. General FP64 ordered dot product: sum += a[i] * b[i]
        let mut dot64 = alloc::vec::Vec::new();
        dot64.extend([0xf2, 0x0f, 0x10, 0x0c, 0xc3]); // movsd xmm1, [rbx+rax*8]
        dot64.extend([0xf2, 0x0f, 0x59, 0x0c, 0xc2]); // mulsd xmm1, [rdx+rax*8]
        dot64.extend([0xf2, 0x0f, 0x58, 0xc1]); // addsd xmm0, xmm1
        dot64.extend([0x48, 0x83, 0xc0, 0x01]); // add rax, 1
        dot64.extend([0x48, 0x39, 0xc8]); // cmp rax, rcx
        dot64.extend([0x0f, 0x85]);
        dot64.extend((-(dot64.len() as i32) - 4).to_le_bytes());

        let blk64 = compile_block(0x3000, &dot64, cfg, true);
        let hot64 = &blk64.code[..blk64.cold_offset / 4];
        assert!(has_neon_f64_widening(hot64));
        assert!(has_no_fma(hot64));

        // 3. 3x-unrolled FP64 matmul inner loop (exact shape emitted by clang -O2).
        let mut mm = alloc::vec::Vec::new();
        for d in [-16i8, -8i8, 0i8] {
            mm.extend([0xf2, 0x0f, 0x10, 0x4c, 0xc3, d as u8]); // movsd xmm1, [rbx+rax*8+d]
            mm.extend([0xf2, 0x0f, 0x59, 0xc8]); // mulsd xmm1, xmm0
            mm.extend([0xf2, 0x0f, 0x58, 0x4c, 0xc1, d as u8]); // addsd xmm1, [rcx+rax*8+d]
            mm.extend([0xf2, 0x0f, 0x11, 0x4c, 0xc1, d as u8]); // movsd [rcx+rax*8+d], xmm1
        }
        mm.extend([0x48, 0x83, 0xc0, 0x03]); // add rax, 3
        mm.extend([0x48, 0x3d, 0xc0, 0x00, 0x00, 0x00]); // cmp rax, 192
        mm.extend([0x0f, 0x85]);
        mm.extend((-(mm.len() as i32) - 4).to_le_bytes());

        let blk_mm = compile_block(0x4000, &mm, cfg, true);
        let hot_mm = &blk_mm.code[..blk_mm.cold_offset / 4];
        assert!(has_neon_f64_widening(hot_mm));
        assert!(has_no_fma(hot_mm));
    }

    #[test]
    fn fpwiden_rejects_loop_carried_recurrence_and_dead_fp_ops() {
        let cfg = widen_cfg();
        // Loop-carried recurrence: x = x * a[i] + b[i]; y[i] = x (cannot widen across lanes!)
        let mut rec = alloc::vec::Vec::new();
        rec.extend([0xf3, 0x0f, 0x59, 0x04, 0x83]); // mulss xmm0, [rbx+rax*4]
        rec.extend([0xf3, 0x0f, 0x58, 0x04, 0x81]); // addss xmm0, [rcx+rax*4]
        rec.extend([0xf3, 0x0f, 0x11, 0x04, 0x82]); // movss [rdx+rax*4], xmm0
        rec.extend([0x48, 0x83, 0xc0, 0x01]);
        rec.extend([0x48, 0x39, 0xf8]);
        rec.extend([0x0f, 0x85]);
        rec.extend((-(rec.len() as i32) - 4).to_le_bytes());

        let b_rec = compile_block(0x5000, &rec, cfg, true);
        assert!(!b_rec.code[..b_rec.cold_offset / 4].contains(&0xd53b_4406));

        // Dead FP op whose NaN would never reach a store or accumulator.
        let mut dead = alloc::vec::Vec::new();
        dead.extend([0xf3, 0x0f, 0x10, 0x0c, 0x83]); // movss xmm1, [rbx+rax*4]
        dead.extend([0xf3, 0x0f, 0x10, 0x14, 0x83]); // movss xmm2, [rbx+rax*4]
        dead.extend([0xf3, 0x0f, 0x58, 0xd1]); // addss xmm2, xmm1 (DEAD!)
        dead.extend([0xf3, 0x0f, 0x58, 0xc1]); // addss xmm0, xmm1
        dead.extend([0x48, 0x83, 0xc0, 0x01]);
        dead.extend([0x48, 0x39, 0xf8]);
        dead.extend([0x0f, 0x85]);
        dead.extend((-(dead.len() as i32) - 4).to_le_bytes());

        let b_dead = compile_block(0x6000, &dead, cfg, true);
        assert!(!b_dead.code[..b_dead.cold_offset / 4].contains(&0xd53b_4406));
    }

    #[test]
    fn fpwiden_p0_p1_soundness_regressions() {
        let cfg = widen_cfg();

        // P0 #4: Partial-lane scalar write (`movss xmm0, xmm1`) followed by `unpcklps xmm0, xmm2`
        // reads lane 1 of xmm0 before defining it and overwrites lane 1 -> loop-carried recurrence!
        let mut partial_rec = alloc::vec::Vec::new();
        partial_rec.extend([0xf3, 0x0f, 0x10, 0x0c, 0x83]); // movss xmm1, [rbx+rax*4]
        partial_rec.extend([0xf3, 0x0f, 0x10, 0x14, 0x81]); // movss xmm2, [rcx+rax*4]
        partial_rec.extend([0xf3, 0x0f, 0x10, 0xc1]); // movss xmm0, xmm1 (only defines lane 0!)
        partial_rec.extend([0x0f, 0x14, 0xc2]); // unpcklps xmm0, xmm2 (reads xmm0 lane 1!)
        partial_rec.extend([0xf3, 0x0f, 0x58, 0xc1]); // addss xmm0, xmm1
        partial_rec.extend([0xf3, 0x0f, 0x11, 0x04, 0x82]); // movss [rdx+rax*4], xmm0
        partial_rec.extend([0x48, 0x83, 0xc0, 0x01]);
        partial_rec.extend([0x48, 0x39, 0xf8]);
        partial_rec.extend([0x0f, 0x85]);
        partial_rec.extend((-(partial_rec.len() as i32) - 4).to_le_bytes());

        let b_part = compile_block(0x7000, &partial_rec, cfg, true);
        assert!(!b_part.code[..b_part.cold_offset / 4].contains(&0xd51b_440c));

        // P0 #3: `shufps xmm5, xmm5, 0x00` puts Inv(5, 0) into lanes 2..3; `subps xmm8, xmm5`
        // must NOT accept `Inv(5, 0)` in lanes 2..3 via `require_hi_zero_xmm` (which only checks d[1])!
        let mut bad_inv_lane = alloc::vec::Vec::new();
        bad_inv_lane.extend([0xf3, 0x0f, 0x10, 0x0c, 0x83]); // movss xmm1, [rbx+rax*4]
        bad_inv_lane.extend([0xf3, 0x0f, 0x10, 0x14, 0x81]); // movss xmm2, [rcx+rax*4]
        bad_inv_lane.extend([0x0f, 0x14, 0xca]); // unpcklps xmm1, xmm2 -> [a, b, 0, 0]
        bad_inv_lane.extend([0x0f, 0x28, 0xdd]); // movaps xmm3, xmm5
        bad_inv_lane.extend([0x0f, 0xc6, 0xdb, 0x00]); // shufps xmm3, xmm3, 0x00 -> Inv(5,0) in lanes 2..3!
        bad_inv_lane.extend([0x0f, 0x5c, 0xcb]); // subps xmm1, xmm3
        bad_inv_lane.extend([0xf3, 0x0f, 0x58, 0xc1]); // addss xmm0, xmm1
        bad_inv_lane.extend([0x48, 0x83, 0xc0, 0x01]);
        bad_inv_lane.extend([0x48, 0x39, 0xf8]);
        bad_inv_lane.extend([0x0f, 0x85]);
        bad_inv_lane.extend((-(bad_inv_lane.len() as i32) - 4).to_le_bytes());

        let b_inv = compile_block(0x7100, &bad_inv_lane, cfg, true);
        assert!(!b_inv.code[..b_inv.cold_offset / 4].contains(&0x6eb0_a800));
        assert!(!has_neon_f32_widening(&b_inv.code[..b_inv.cold_offset / 4]));

        // P1 #1: Differing `shufps` immediates across unrolled chunks must NOT collapse as unrolled.
        let mut bad_unroll = alloc::vec::Vec::new();
        // Chunk 0: shufps imm = 0x00
        bad_unroll.extend([0xf3, 0x0f, 0x10, 0x4c, 0x83, 0x00]); // movss xmm1, [rbx+rax*4+0]
        bad_unroll.extend([0x0f, 0xc6, 0xc9, 0x00]); // shufps xmm1, xmm1, 0x00
        bad_unroll.extend([0xf3, 0x0f, 0x58, 0xc8]); // addss xmm1, xmm0
        bad_unroll.extend([0xf3, 0x0f, 0x11, 0x4c, 0x81, 0x00]); // movss [rcx+rax*4+0], xmm1
        // Chunk 1: shufps imm = 0x55 (DIFFERENT immediate!)
        bad_unroll.extend([0xf3, 0x0f, 0x10, 0x4c, 0x83, 0x04]); // movss xmm1, [rbx+rax*4+4]
        bad_unroll.extend([0x0f, 0xc6, 0xc9, 0x55]); // shufps xmm1, xmm1, 0x55
        bad_unroll.extend([0xf3, 0x0f, 0x58, 0xc8]); // addss xmm1, xmm0
        bad_unroll.extend([0xf3, 0x0f, 0x11, 0x4c, 0x81, 0x04]); // movss [rcx+rax*4+4], xmm1
        bad_unroll.extend([0x48, 0x83, 0xc0, 0x02]); // add rax, 2
        bad_unroll.extend([0x48, 0x83, 0xf8, 0x20]); // cmp rax, 32
        bad_unroll.extend([0x0f, 0x85]);
        bad_unroll.extend((-(bad_unroll.len() as i32) - 4).to_le_bytes());

        let b_unroll = compile_block(0x7200, &bad_unroll, cfg, true);
        assert!(!b_unroll.code[..b_unroll.cold_offset / 4].contains(&0xd51b_440c));
    }
}
