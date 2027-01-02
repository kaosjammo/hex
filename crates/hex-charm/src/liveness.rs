//! Solve live-in/out to a fixed point. Each missing edge is an observable
//! dispatcher exit. A possible fault observes the input, before any kills.
use crate::trace::{Trace, conditional};
use alloc::{vec, vec::Vec};
use iced_x86::{Instruction as I, Mnemonic::*, OpKind, RflagsBits as F};

pub const ALL: u32 = F::CF | F::PF | F::AF | F::ZF | F::SF | F::OF;

#[inline(always)]
pub(crate) fn may_fault(i: &I) -> bool {
    crate::v2::x87_waits(i.mnemonic())
        || crate::v2::handles_mmx(i)
        || i.is_stack_instruction()
        || i.is_string_instruction()
        || matches!(i.mnemonic(), Div | Idiv)
        || (!matches!(
            i.mnemonic(),
            Lea | Nop
                | Fnop
                | Endbr64
                | Endbr32
                | Pause
                | Prefetcht0
                | Prefetcht1
                | Prefetcht2
                | Prefetchnta
                | Prefetchw
        ) && (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory))
}

#[inline(always)]
pub fn writes(i: &I) -> u32 {
    match i.mnemonic() {
        Mov | Movzx | Movsx | Movsxd | Lea | Push | Pop | Leave | Nop | Fnop | Endbr64
        | Endbr32 | Call | Ret | Jmp | Jo | Jno | Jb | Jae | Je | Jne | Jbe | Ja | Js | Jns
        | Jp | Jnp | Jl | Jge | Jle | Jg | Cmovo | Cmovno | Cmovb | Cmovae | Cmove | Cmovne
        | Cmovbe | Cmova | Cmovs | Cmovns | Cmovp | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg
        | Seto | Setno | Setb | Setae | Sete | Setne | Setbe | Seta | Sets | Setns | Setp
        | Setnp | Setl | Setge | Setle | Setg | Cbw | Cwde | Cdqe | Cwd | Cdq | Cqo | Bswap
        | Not | Xchg | Movss | Movsd | Movups | Movupd | Movaps | Movapd | Movdqu | Movdqa
        | Movd | Movq | Pxor | Xorps | Xorpd | Por | Orps | Orpd | Pand | Andps | Andpd
        | Paddb | Paddw | Paddd | Paddq | Psubb | Psubw | Psubd | Psubq | Pshufd | Addss
        | Addsd | Subss | Subsd | Mulss | Mulsd | Divss | Divsd | Cvtsi2ss | Cvtsi2sd
        | Cvtss2sd | Cvtsd2ss | Cvtss2si | Cvtsd2si | Cvttss2si | Cvttsd2si | Pause
        | Prefetcht0 | Prefetcht1 | Prefetcht2 | Prefetchnta | Prefetchw => 0,
        Add | Sub | Cmp | Neg | Adc | Sbb | And | Or | Xor | Test | Cmpxchg | Xadd => ALL,
        Inc | Dec => ALL & !F::CF,
        _ => (i.rflags_written() | i.rflags_cleared() | i.rflags_set() | i.rflags_undefined())
            & ALL,
    }
}

#[inline(always)]
pub(crate) fn kills(i: &I) -> u32 {
    // Count zero preserves every flag. Architecturally undefined flags (Intel SDM)
    // are killed so dead producers never flush lazy flags solely to preserve undefined bits.
    match i.mnemonic() {
        Add | Sub | Cmp | Neg | Adc | Sbb | And | Or | Xor | Test | Cmpxchg | Xadd
        | Mul | Imul | Div | Idiv | Bsf | Bsr | Andn | Bextr | Blsi | Blsmsk | Blsr | Bzhi
        | Ptest | Vptest | Vtestps | Vtestpd | Vucomiss | Vucomisd | Vcomiss | Vcomisd => {
            return ALL;
        }
        Inc | Dec => return ALL & !F::CF,
        Bt | Bts | Btr | Btc => return ALL & !F::ZF,
        Sal | Shl | Shr | Sar | Shld | Shrd => {
            let mask = if hex_spell::width(i, 0) == 64 { 63 } else { 31 };
            return if matches!(i.try_immediate(i.op_count() - 1), Ok(n) if n & mask != 0) {
                ALL
            } else {
                0
            };
        }
        Rol | Ror => {
            let mask = if hex_spell::width(i, 0) == 64 { 63 } else { 31 };
            return if matches!(i.try_immediate(i.op_count() - 1), Ok(n) if n & mask != 0) {
                F::CF | F::OF
            } else {
                0
            };
        }
        _ => {}
    }
    writes(i) & !i.rflags_undefined()
}

pub(crate) struct Live {
    pub input: Vec<u32>,
    pub out: Vec<u32>,
}

pub(crate) fn analyse(t: &Trace) -> Live {
    let n = t.insns.len();
    let mut live = Live {
        input: vec![0; n],
        out: vec![0; n],
    };
    loop {
        let mut changed = false;
        for (k, i) in t.insns.iter().enumerate().rev() {
            let edge = |target: Option<usize>| target.map_or(ALL, |j| live.input[j]);
            let out = if i.is_jmp_short_or_near() {
                edge(t.target(i))
            } else if conditional(i) {
                edge(t.target(i)) | edge(t.next(k))
            } else if k + 1 == n
                && (t.unsupported.is_some() || i.flow_control() != iced_x86::FlowControl::Next)
            {
                ALL
            } else {
                edge(t.next(k))
            };
            live.out[k] = out;
            let input = if may_fault(i) || t.unsupported == Some(i.ip()) {
                ALL
            } else {
                (out & !kills(i)) | (i.rflags_read() & ALL)
            };
            changed |= live.input[k] != input;
            live.input[k] = input;
        }
        if !changed {
            return live;
        }
    }
}

#[inline(always)]
fn clobbers_gpr_bits_meta(i: &I, meta: crate::trace::InsnMeta, reg: u8, width: u8) -> bool {
    if !meta.clobbers_gpr(reg) {
        return false;
    }
    clobbers_gpr_bits(i, reg, width)
}

#[inline(always)]
/// Like `clobbers_gpr`, but allows same-register `MOVZX`/`MOVSX` that preserves the low `width`
/// bits of `reg` verbatim (e.g. `add r8b, 0xd0; movzx r8d, r8b` keeps `r8[7:0]` intact for
/// downstream 8-bit `FlagRecipe` reconstruction).
fn clobbers_gpr_bits(i: &I, reg: u8, width: u8) -> bool {
    if width <= 16
        && matches!(i.mnemonic(), Movzx | Movsx)
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Register
        && i.op0_register().is_gpr()
        && i.op1_register().is_gpr()
        && !is_high_byte(i.op1_register())
        && i.op0_register().full_register().number() == reg as usize
        && i.op1_register().full_register().number() == reg as usize
        && hex_spell::width(i, 1) >= width as u32
    {
        return false;
    }
    clobbers_gpr(i, reg)
}

pub(crate) fn clobbers_gpr(i: &I, reg: u8) -> bool {
    let r = reg as usize;
    if i.op0_kind() == OpKind::Register
        && i.op0_register().is_gpr()
        && !matches!(i.mnemonic(), Cmp | Test | Bt)
        && i.op0_register().full_register().number() == r
    {
        return true;
    }
    if i.op1_kind() == OpKind::Register
        && i.op1_register().is_gpr()
        && matches!(i.mnemonic(), Xchg | Xadd | Mulx)
        && i.op1_register().full_register().number() == r
    {
        return true;
    }
    if i.is_stack_instruction() && r == hex_state::RSP {
        return true;
    }
    if i.is_string_instruction()
        && matches!(r, hex_state::RSI | hex_state::RDI | hex_state::RCX)
    {
        return true;
    }
    match i.mnemonic() {
        Leave => matches!(r, hex_state::RSP | hex_state::RBP),
        Cbw | Cwde | Cdqe => r == hex_state::RAX,
        Cwd | Cdq | Cqo => r == hex_state::RDX,
        Mul | Imul if i.op_count() == 1 => matches!(r, hex_state::RAX | hex_state::RDX),
        Div | Idiv | Rdtsc | Xgetbv => matches!(r, hex_state::RAX | hex_state::RDX),
        Rdtscp => matches!(r, hex_state::RAX | hex_state::RDX | hex_state::RCX),
        Cpuid => matches!(
            r,
            hex_state::RAX | hex_state::RBX | hex_state::RCX | hex_state::RDX
        ),
        Cmpxchg | Lahf | Xlatb => r == hex_state::RAX,
        Cmpxchg8b | Cmpxchg16b => matches!(r, hex_state::RAX | hex_state::RDX),
        Pcmpestri | Pcmpistri | Vpcmpestri | Vpcmpistri => r == hex_state::RCX,
        Loop | Loope | Loopne => r == hex_state::RCX,
        _ => false,
    }
}

fn is_high_byte(r: iced_x86::Register) -> bool {
    matches!(
        r,
        iced_x86::Register::AH
            | iced_x86::Register::BH
            | iced_x86::Register::CH
            | iced_x86::Register::DH
    )
}

fn preserves_t0_in_v2(i: &I) -> bool {
    if i.has_lock_prefix() {
        return false;
    }
    let w = hex_spell::width(i, 0);
    match i.mnemonic() {
        Nop | Fnop | Endbr64 | Endbr32 | Prefetchw | Prefetchnta | Prefetcht0 | Prefetcht1
        | Prefetcht2 | Pause | Mfence | Lfence | Sfence => true,
        Mov => matches!(w, 8 | 16 | 32 | 64),
        Movzx => matches!(w, 16 | 32 | 64) && i.op0_kind() == OpKind::Register,
        Movsx | Movsxd => matches!(w, 16 | 32 | 64) && i.op0_kind() == OpKind::Register,
        Lea => {
            matches!(w, 16 | 32 | 64)
                && i.op0_kind() == OpKind::Register
                && (i.is_ip_rel_memory_operand()
                    || (!i.memory_base().is_gpr32()
                        && !i.memory_index().is_gpr32()
                        && !(i.memory_base() == iced_x86::Register::None
                            && i.memory_index() == iced_x86::Register::None
                            && i.memory_displ_size() == 4)))
        }
        Push => i.stack_pointer_increment().unsigned_abs() == 8,
        Pop => {
            i.stack_pointer_increment() == 8
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr64()
        }
        Leave => i.code() != iced_x86::Code::Leavew,
        Bswap => matches!(w, 32 | 64),
        Not => matches!(w, 8 | 16 | 32 | 64),
        Cbw | Cwde | Cdqe | Cwd | Cdq | Cqo => true,
        // 128-bit unaligned SIMD loads/stores and reg-reg aligned moves never touch T0 (x6)
        // when using standard 64-bit addressing and non-spilled XMM registers.
        Movups | Movupd | Movdqu => {
            i.segment_prefix() == iced_x86::Register::None
                && !i.memory_base().is_gpr32()
                && !i.memory_index().is_gpr32()
                && !(i.memory_base() == iced_x86::Register::None
                    && i.memory_index() == iced_x86::Register::None
                    && i.memory_displ_size() == 4
                    && !i.is_ip_rel_memory_operand())
                && (!i.op0_register().is_xmm() || i.op0_register().number() < 14)
                && (!i.op1_register().is_xmm() || i.op1_register().number() < 14)
        }
        Movaps | Movapd | Movdqa => {
            i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_register().is_xmm()
                && i.op0_register().number() < 14
                && i.op1_register().number() < 14
        }
        _ => false,
    }
}

fn is_cpsr_cf_recipe(op: hex_state::FlagOp) -> bool {
    matches!(
        op,
        hex_state::FlagOp::IncCpsrC
            | hex_state::FlagOp::IncCpsrCInv
            | hex_state::FlagOp::DecCpsrC
            | hex_state::FlagOp::DecCpsrCInv
    )
}

#[inline]
fn uses_cpsr_recipe(op: hex_state::FlagOp) -> bool {
    is_cpsr_cf_recipe(op) || op == hex_state::FlagOp::FpCmp
}

fn make_flag_recipe(
    i: &I,
    cf_is_canonical: bool,
    cf_known: Option<bool>,
    cur_nzcv: Option<(usize, bool, bool, bool, bool)>,
) -> Option<(hex_state::FlagRecipe, Option<usize>)> {
    use hex_state::{FlagOp, FlagRecipe};
    if i.has_lock_prefix() {
        return None;
    }
    let m = i.mnemonic();
    if matches!(m, Ucomiss | Ucomisd | Comiss | Comisd) {
        return Some((
            FlagRecipe {
                op: FlagOp::FpCmp,
                width: 64,
                lhs_reg: 0xff,
                rhs_reg: 0xff,
                imm: 0,
            },
            None,
        ));
    }
    let w = hex_spell::width(i, 0);
    // Support `BT r32/r64, imm` (updates CF only on top of materialized OF/SF/ZF/AF/PF).
    if m == Bt
        && matches!(w, 32 | 64)
        && i.op0_kind() == OpKind::Register
        && i.op0_register().is_gpr()
        && let Ok(bit) = i.try_immediate(1)
    {
        return Some((
            FlagRecipe {
                op: FlagOp::Bt,
                width: w as u8,
                lhs_reg: i.op0_register().full_register().number() as u8,
                rhs_reg: 0xff,
                imm: (bit as u32 & (w - 1)) as i32,
            },
            None,
        ));
    }
    // Support `ROL/ROR r32/r64, imm` (`imm != 0`) updating CF/OF only on top of materialized ZF/SF/PF/AF.
    if matches!(m, Rol | Ror)
        && cf_is_canonical
        && matches!(w, 32 | 64)
        && i.op0_kind() == OpKind::Register
        && i.op0_register().is_gpr()
        && let Ok(k) = i.try_immediate(1)
        && (k as u32 & (w - 1)) != 0
    {
        return Some((
            FlagRecipe {
                op: if m == Rol { FlagOp::Rol } else { FlagOp::Ror },
                width: w as u8,
                lhs_reg: i.op0_register().full_register().number() as u8,
                rhs_reg: 0xff,
                imm: 0,
            },
            None,
        ));
    }
    if !matches!(w, 8 | 16 | 32 | 64) {
        return None;
    }
    // Support memory LHS for CMP / TEST via host scratch `T0` (`x6`)!
    if matches!(m, Cmp | Test) && i.op0_kind() == OpKind::Memory {
        let op = if m == Cmp { FlagOp::Cmp } else { FlagOp::Test };
        if i.op1_kind() == OpKind::Register
            && i.op1_register().is_gpr()
            && !is_high_byte(i.op1_register())
        {
            return Some((
                FlagRecipe {
                    op,
                    width: w as u8,
                    lhs_reg: hex_state::SCRATCH_T0,
                    rhs_reg: i.op1_register().full_register().number() as u8,
                    imm: 0,
                },
                None,
            ));
        } else if let Ok(v) = i.try_immediate(1) {
            let sv = if w == 32 { v as i32 as i64 } else { v as i64 };
            if sv >= i32::MIN as i64 && sv <= i32::MAX as i64 {
                return Some((
                    FlagRecipe {
                        op,
                        width: w as u8,
                        lhs_reg: hex_state::SCRATCH_T0,
                        rhs_reg: 0xff,
                        imm: sv as i32,
                    },
                    None,
                ));
            }
        }
        return None;
    }
    // Support memory INC / DEC via host scratch `T0` (`x6`) holding `new_val` when `mask == 0`!
    if matches!(m, Inc | Dec) && i.op0_kind() == OpKind::Memory {
        let (op, dep) = if cf_is_canonical {
            (if m == Inc { FlagOp::Inc } else { FlagOp::Dec }, None)
        } else if let Some(cf) = cf_known {
            (
                match (m == Inc, cf) {
                    (true, false) => FlagOp::IncCf0,
                    (true, true) => FlagOp::IncCf1,
                    (false, false) => FlagOp::DecCf0,
                    (false, true) => FlagOp::DecCf1,
                },
                None,
            )
        } else if let Some((prod, sub, false, _, false)) = cur_nzcv {
            (
                match (m == Inc, sub) {
                    (true, false) => FlagOp::IncCpsrC,
                    (true, true) => FlagOp::IncCpsrCInv,
                    (false, false) => FlagOp::DecCpsrC,
                    (false, true) => FlagOp::DecCpsrCInv,
                },
                Some(prod),
            )
        } else {
            return None;
        };
        return Some((
            FlagRecipe {
                op,
                width: w as u8,
                lhs_reg: hex_state::SCRATCH_T0,
                rhs_reg: 0xff,
                imm: 1,
            },
            dep,
        ));
    }
    if i.op0_kind() != OpKind::Register
        || !i.op0_register().is_gpr()
        || is_high_byte(i.op0_register())
    {
        return None;
    }
    let lhs_reg = i.op0_register().full_register().number() as u8;
    match m {
        Inc | Dec => {
            let (op, dep) = if cf_is_canonical {
                (if m == Inc { FlagOp::Inc } else { FlagOp::Dec }, None)
            } else if let Some(cf) = cf_known {
                (
                    match (m == Inc, cf) {
                        (true, false) => FlagOp::IncCf0,
                        (true, true) => FlagOp::IncCf1,
                        (false, false) => FlagOp::DecCf0,
                        (false, true) => FlagOp::DecCf1,
                    },
                    None,
                )
            } else if let Some((prod, sub, false, _, false)) = cur_nzcv {
                (
                    match (m == Inc, sub) {
                        (true, false) => FlagOp::IncCpsrC,
                        (true, true) => FlagOp::IncCpsrCInv,
                        (false, false) => FlagOp::DecCpsrC,
                        (false, true) => FlagOp::DecCpsrCInv,
                    },
                    Some(prod),
                )
            } else {
                return None;
            };
            Some((
                FlagRecipe {
                    op,
                    width: w as u8,
                    lhs_reg,
                    rhs_reg: 0xff,
                    imm: 1,
                },
                dep,
            ))
        }
        Xor | Sub
            if i.op1_kind() == OpKind::Register
                && i.op1_register() == i.op0_register() =>
        {
            Some((
                FlagRecipe {
                    op: FlagOp::ZeroConst,
                    width: w as u8,
                    lhs_reg: 0xff,
                    rhs_reg: 0xff,
                    imm: 0,
                },
                None,
            ))
        }
        And | Or | Xor => Some((
            FlagRecipe {
                op: FlagOp::Logic,
                width: w as u8,
                lhs_reg,
                rhs_reg: 0xff,
                imm: 0,
            },
            None,
        )),
        Add | Sub | Cmp | Test => {
            let op = match m {
                Add => FlagOp::Add,
                Sub => FlagOp::Sub,
                Cmp => FlagOp::Cmp,
                Test => FlagOp::Test,
                _ => unreachable!(),
            };
            if i.op1_kind() == OpKind::Register
                && i.op1_register().is_gpr()
                && !is_high_byte(i.op1_register())
            {
                let rhs_reg = i.op1_register().full_register().number() as u8;
                if matches!(m, Add | Sub) && rhs_reg == lhs_reg {
                    return None;
                }
                Some((
                    FlagRecipe {
                        op,
                        width: w as u8,
                        lhs_reg,
                        rhs_reg,
                        imm: 0,
                    },
                    None,
                ))
            } else if let Ok(v) = i.try_immediate(1) {
                let sv = if w == 32 { v as i32 as i64 } else { v as i64 };
                if sv >= i32::MIN as i64 && sv <= i32::MAX as i64 {
                    Some((
                        FlagRecipe {
                            op,
                            width: w as u8,
                            lhs_reg,
                            rhs_reg: 0xff,
                            imm: sv as i32,
                        },
                        None,
                    ))
                } else {
                    None
                }
            } else if matches!(m, Add | Sub | Cmp | Test)
                && matches!(w, 32 | 64)
                && i.op1_kind() == OpKind::Memory
            {
                Some((
                    FlagRecipe {
                        op,
                        width: w as u8,
                        lhs_reg,
                        rhs_reg: hex_state::SCRATCH_T1,
                        imm: 0,
                    },
                    None,
                ))
            } else {
                None
            }
        }
        // 2-op or 3-op IMUL r32/r64, r32/r64, imm32: defer smulh + CF/OF to fault-time recipe!
        Imul if matches!(w, 32 | 64) && i.op_count() >= 2 => {
            let k_lhs = i.op_count() - 2;
            let k_rhs = i.op_count() - 1;
            if i.op_kind(k_lhs) == OpKind::Register
                && i.op_register(k_lhs).is_gpr()
                && !is_high_byte(i.op_register(k_lhs))
                && let Ok(v) = i.try_immediate(k_rhs)
            {
                let sv = if w == 32 { v as i32 as i64 } else { v as i64 };
                if sv >= i32::MIN as i64 && sv <= i32::MAX as i64 {
                    let src_reg = i.op_register(k_lhs).full_register().number() as u8;
                    let rec_lhs = if src_reg == lhs_reg {
                        hex_state::SCRATCH_T0
                    } else {
                        src_reg
                    };
                    return Some((
                        FlagRecipe {
                            op: FlagOp::Imul,
                            width: w as u8,
                            lhs_reg: rec_lhs,
                            rhs_reg: 0xff,
                            imm: sv as i32,
                        },
                        None,
                    ));
                }
            }
            None
        }
        // 32/64-bit immediate SHL/SAL/SHR/SAR r, imm (nonzero): defer lazy shift flags via SCRATCH_T0!
        Shl | Sal | Shr | Sar if matches!(w, 32 | 64) => {
            if let Ok(v) = i.try_immediate(1) {
                let k = (v as u32) & (w - 1);
                if k != 0 {
                    let op = match m {
                        Shl | Sal => FlagOp::Shl,
                        Shr => FlagOp::Shr,
                        Sar => FlagOp::Sar,
                        _ => unreachable!(),
                    };
                    return Some((
                        FlagRecipe {
                            op,
                            width: w as u8,
                            lhs_reg: hex_state::SCRATCH_T0,
                            rhs_reg: 0xff,
                            imm: k as i32,
                        },
                        None,
                    ));
                }
            }
            None
        }
        _ => None,
    }
}

fn is_nzcv_producer(i: &I) -> Option<(bool, bool, bool, bool)> {
    // Returns (sub, keeps_cf, cf_only, fp_cmp)
    let m = i.mnemonic();
    if matches!(m, Ucomiss | Ucomisd | Comiss | Comisd) && !i.has_lock_prefix() {
        return Some((false, false, false, true));
    }
    let w = hex_spell::width(i, 0);
    if i.has_lock_prefix() {
        if matches!(w, 8 | 16 | 32 | 64)
            && matches!(m, Add | Sub | Inc | Dec | And | Or | Xor | Xadd | Cmpxchg)
            && i.op0_kind() == OpKind::Memory
        {
            let sub = matches!(m, Sub | Dec | Cmpxchg);
            let keeps_cf = matches!(m, Inc | Dec);
            return Some((sub, keeps_cf, false, false));
        }
        if matches!(w, 32 | 64)
            && matches!(m, Bts | Btr | Btc)
            && i.op0_kind() == OpKind::Memory
            && i.try_immediate(1).is_ok()
        {
            return Some((true, false, true, false));
        }
        return None;
    }
    if m == Bt && matches!(w, 32 | 64)
        && (i.op0_kind() == OpKind::Register
            || (i.op0_kind() == OpKind::Memory && i.try_immediate(1).is_ok()))
    {
        return Some((true, false, true, false));
    }
    if !matches!(w, 8 | 16 | 32 | 64) {
        return None;
    }
    match m {
        Add | Inc => Some((false, m == Inc, false, false)),
        Sub | Dec | Cmp | Neg => Some((true, m == Dec, false, false)),
        And | Or | Xor | Test => Some((false, false, false, false)),
        _ => None,
    }
}

fn preserves_nzcv_in_v2(i: &I, fast_fp: bool) -> bool {
    if i.has_lock_prefix() || crate::v2::handles_mmx(i) {
        return false;
    }
    let w = hex_spell::width(i, 0);
    match i.mnemonic() {
        Nop | Fnop | Endbr64 | Endbr32 | Prefetchw | Prefetchnta | Prefetcht0 | Prefetcht1
        | Prefetcht2 | Pause | Mfence | Lfence | Sfence => true,
        Mov => matches!(w, 8 | 16 | 32 | 64),
        Movzx => matches!(w, 16 | 32 | 64) && i.op0_kind() == OpKind::Register,
        Movsx | Movsxd => matches!(w, 16 | 32 | 64) && i.op0_kind() == OpKind::Register,
        Lea => {
            matches!(w, 16 | 32 | 64)
                && i.op0_kind() == OpKind::Register
                && (i.is_ip_rel_memory_operand()
                    || (!i.memory_base().is_gpr32()
                        && !i.memory_index().is_gpr32()
                        && !(i.memory_base() == iced_x86::Register::None
                            && i.memory_index() == iced_x86::Register::None
                            && i.memory_displ_size() == 4)))
        }
        Push => i.stack_pointer_increment().unsigned_abs() == 8,
        Pop => {
            i.stack_pointer_increment() == 8
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr64()
        }
        Leave => i.code() != iced_x86::Code::Leavew,
        Bswap => matches!(w, 32 | 64),
        Cbw | Cwde | Cdqe | Cwd | Cdq | Cqo | Not => true,
        Addss | Subss | Mulss | Divss | Sqrtss | Addsd | Subsd | Mulsd | Divsd | Sqrtsd | Addps
        | Subps | Mulps | Divps | Sqrtps | Addpd | Subpd | Mulpd | Divpd | Sqrtpd => fast_fp,
        Movaps | Movapd | Movdqa | Movups | Movupd | Movdqu | Movss | Movsd | Movlpd | Movhpd
        | Movlps | Movhps | Shufpd | Shufps | Pxor | Xorps | Xorpd | Por | Orps | Orpd | Pand
        | Andps | Andpd | Pandn | Andnps | Andnpd | Paddb | Paddw | Paddd | Paddq | Psubb | Psubw
        | Psubd | Psubq | Pcmpeqb | Pcmpeqw | Pcmpeqd | Pcmpgtb | Pcmpgtw | Pcmpgtd | Pmullw
        | Pmaxsw | Pminsw | Pmaxub | Pminub | Unpcklps | Unpcklpd | Punpcklbw | Punpcklwd
        | Punpckldq | Punpcklqdq | Unpckhps | Unpckhpd | Punpckhbw | Punpckhwd | Punpckhdq
        | Punpckhqdq | Cvtsi2ss | Cvtsi2sd | Cvtss2sd | Cvtsd2ss | Movlhps | Movhlps => true,
        Minps | Minpd | Maxps | Maxpd => {
            (!i.op0_register().is_xmm() || i.op0_register().number() < 14)
                || (i.op1_kind() == OpKind::Register && i.op1_register().number() < 14)
        }
        Movd | Movq | Pmovmskb | Movmskps | Movmskpd | Pmuludq => {
            (!i.op0_register().is_xmm() || i.op0_register().number() < 14)
                && (!i.op1_register().is_xmm() || i.op1_register().number() < 14)
        }
        _ => false,
    }
}

fn is_nzcv_consumer(i: &I) -> bool {
    i.is_jcc_short_or_near()
        || matches!(
            i.mnemonic(),
            Cmovb
                | Cmovae
                | Cmova
                | Cmovbe
                | Cmove
                | Cmovne
                | Cmovo
                | Cmovno
                | Cmovs
                | Cmovns
                | Cmovp
                | Cmovnp
                | Cmovl
                | Cmovge
                | Cmovle
                | Cmovg
                | Setb
                | Setae
                | Seta
                | Setbe
                | Sete
                | Setne
                | Seto
                | Setno
                | Sets
                | Setns
                | Setp
                | Setnp
                | Setl
                | Setge
                | Setle
                | Setg
        )
}

pub(crate) enum SmallArr<T: Copy, const N: usize> {
    Stack([core::mem::MaybeUninit<T>; N], usize),
    Heap(Vec<T>),
}

impl<T: Copy, const N: usize> Default for SmallArr<T, N> {
    #[inline]
    fn default() -> Self {
        Self::Stack([const { core::mem::MaybeUninit::uninit() }; N], 0)
    }
}

impl<T: Copy, const N: usize> SmallArr<T, N> {
    #[inline]
    pub fn filled(val: T, len: usize) -> Self {
        if len <= N {
            // Initialize ONLY `0..len` (avoiding wasteful 128-element stack memset when `len ~ 14`!).
            let mut arr = [const { core::mem::MaybeUninit::uninit() }; N];
            for slot in &mut arr[..len] {
                slot.write(val);
            }
            Self::Stack(arr, len)
        } else {
            Self::Heap(vec![val; len])
        }
    }
}

impl<T: Copy, const N: usize> core::ops::Deref for SmallArr<T, N> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        match self {
            Self::Stack(a, n) => unsafe {
                core::slice::from_raw_parts(a.as_ptr().cast::<T>(), *n)
            },
            Self::Heap(v) => v,
        }
    }
}

impl<T: Copy, const N: usize> core::ops::DerefMut for SmallArr<T, N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        match self {
            Self::Stack(a, n) => unsafe {
                core::slice::from_raw_parts_mut(a.as_mut_ptr().cast::<T>(), *n)
            },
            Self::Heap(v) => v,
        }
    }
}

const NONE_IDX: u16 = u16::MAX;

#[inline(always)]
fn reset_vec<T: Copy>(v: &mut Vec<T>, len: usize, val: T) {
    v.clear();
    v.resize(len, val);
}

#[inline(always)]
fn trim_vec<T>(v: &mut Vec<T>, max_cap: usize, target: usize) {
    if v.capacity() > max_cap {
        v.clear();
        v.shrink_to(target);
    }
}

#[derive(Default)]
pub(crate) struct V2Live {
    /// Flags that must be materialized into `GuestState.rflags` after instruction `k`.
    pub mem_out: Vec<u32>,
    /// True if any fault/push/exit/fall/peel recipe references `SCRATCH_T1`.
    pub has_t1_recipe: bool,
    /// Whether instruction `k` should set hardware NZCV for a downstream consumer.
    pub need_nzcv: Vec<bool>,
    /// Number of downstream instructions consuming hardware NZCV produced by `k`.
    pub nzcv_users: Vec<u8>,
    /// True if a downstream `IncCpsrC`/`DecCpsrC` fault recipe depends on `k`'s hardware `Cpsr.C`.
    pub cpsr_cf_needed: Vec<bool>,
    /// Known incoming CF value at instruction `k` (eliminates `hex_v2_flush_cf` on INC/DEC/ADC/SBB).
    pub cf_known: Vec<Option<bool>>,
    /// Fault-time flag reconstruction recipe at instruction `k` (NONE if canonical).
    pub fault_recipes: Vec<hex_state::FlagRecipe>,
    /// Fault-time flag reconstruction recipe for `leaf_entry_push[k]` (before RSP decrements).
    pub push_recipes: Vec<hex_state::FlagRecipe>,
    /// Number of leading instructions (`0..loop_peel_len`, up to 4) peeled at entry so backedges
    /// to `0` land on a covered/safe reentry copy.
    pub loop_peel_len: u8,
    /// Fault recipe for the peeled loop reentry copy of `insns[0..loop_peel_len]` (`NONE` if loop-invariant RSP).
    pub loop_peel_recipe: hex_state::FlagRecipe,
    /// True if peeled `insns[0]` is a loop-invariant `[rsp+disp]` (already aligned/mapped on reentry).
    pub loop_peel_rsp_safe: bool,
    /// Index of a loop-closing register `DEC`/`INC` whose incoming CF is saved in host `T2` (`x9[0]`)
    /// and whose lazy-flag materialization is sunk onto loop exit (`DecT2Cf`/`IncT2Cf`).
    pub dec_t2_idx: Option<u16>,
    /// When `Some(sub)`, emit a 1-time external-entry CF bridge before `offsets[0]` so a loop
    /// headed at `k = 0` with a leading reg `INC`/`DEC` inherits hardware `NZCV.C` from both
    /// external entry and all backedges (eliminating per-iteration `BLR hex_v2_flush_flags`).
    pub loop_hdr_cf_bridge: Option<bool>,
    /// True if instruction `k`'s hardware NZCV is consumed ONLY by unsigned/equality ops (`Z`/`C`, never `N`/`V`).
    pub unsigned_cmp_only: Vec<bool>,
    /// True if instruction `k` must save its pre-op LHS in `T0` (`x6`) for a downstream fault recipe.
    pub save_t0: Vec<bool>,
    /// Cold-exit lazy-flag recipe to sink into an external taken `Jcc` or `JMP` exit stub.
    pub exit_recipes: Vec<hex_state::FlagRecipe>,
    /// Fall-through lazy-flag recipe to emit after a backward loop-continue `Jcc` when the taken
    /// target kills flags (e.g. `ucomiss; ja loop_head` rejecting pixels before shading).
    pub fall_recipes: Vec<hex_state::FlagRecipe>,
    /// True if instruction `k` may fault (false for RO loads and proven-mapped bracketed stack spans).
    pub may_fault: Vec<bool>,
    /// True at instruction `k` iff incoming `st.nzcv` and `st.recipe` are both `None`
    /// (safe to expose `k` as an independent canonical entry point in WARD).
    pub clean_entry: Vec<bool>,
    /// Merged hardware NZCV state at an internal diamond join `(sub, keeps_cf, cf_only, fp_cmp)`.
    pub join_nzcv: Vec<Option<(bool, bool, bool, bool)>>,
}

impl V2Live {
    pub(crate) fn trim_if_oversized(&mut self) {
        trim_vec(&mut self.mem_out, 256, 128);
        trim_vec(&mut self.need_nzcv, 256, 128);
        trim_vec(&mut self.nzcv_users, 256, 128);
        trim_vec(&mut self.cpsr_cf_needed, 256, 128);
        trim_vec(&mut self.cf_known, 256, 128);
        trim_vec(&mut self.fault_recipes, 256, 128);
        trim_vec(&mut self.push_recipes, 256, 128);
        trim_vec(&mut self.unsigned_cmp_only, 256, 128);
        trim_vec(&mut self.save_t0, 256, 128);
        trim_vec(&mut self.exit_recipes, 256, 128);
        trim_vec(&mut self.fall_recipes, 256, 128);
        trim_vec(&mut self.may_fault, 256, 128);
        trim_vec(&mut self.clean_entry, 256, 128);
        trim_vec(&mut self.join_nzcv, 256, 128);
    }
}

/// Reusable scratch buffers for `analyse_v2_into` (eliminates per-trace stack copies and
/// `malloc`/`free` overflows when `n > 64`).
#[derive(Default)]
pub(crate) struct LiveScratch {
    span_pinned: Vec<bool>,
    inc_cf_nzcv: Vec<Option<NzcvState>>,
    fault_recipe_prod: Vec<u16>,
    fault_cpsr_dep: Vec<u16>,
    push_recipe_prod: Vec<u16>,
    push_cpsr_dep: Vec<u16>,
    exit_recipe_prod: Vec<u16>,
    fall_recipe_prod: Vec<u16>,
    join_nzcv_state: Vec<Option<NzcvState>>,
    fault_covered: Vec<bool>,
    nzcv_consumed: Vec<bool>,
    nzcv_signed_or_ovf: Vec<bool>,
    fall_state: Vec<FwdState>,
    taken_state: Vec<FwdState>,
    loop_hdr_rec: Vec<Option<hex_state::FlagRecipe>>,
    loop_hdr_cf: Vec<Option<bool>>,
    mem_in: Vec<u32>,
}

impl LiveScratch {
    pub(crate) fn trim_if_oversized(&mut self) {
        trim_vec(&mut self.span_pinned, 256, 128);
        trim_vec(&mut self.inc_cf_nzcv, 256, 128);
        trim_vec(&mut self.fault_recipe_prod, 256, 128);
        trim_vec(&mut self.fault_cpsr_dep, 256, 128);
        trim_vec(&mut self.push_recipe_prod, 256, 128);
        trim_vec(&mut self.push_cpsr_dep, 256, 128);
        trim_vec(&mut self.exit_recipe_prod, 256, 128);
        trim_vec(&mut self.fall_recipe_prod, 256, 128);
        trim_vec(&mut self.join_nzcv_state, 256, 128);
        trim_vec(&mut self.fault_covered, 256, 128);
        trim_vec(&mut self.nzcv_consumed, 256, 128);
        trim_vec(&mut self.nzcv_signed_or_ovf, 256, 128);
        trim_vec(&mut self.fall_state, 256, 128);
        trim_vec(&mut self.taken_state, 256, 128);
        trim_vec(&mut self.loop_hdr_rec, 256, 128);
        trim_vec(&mut self.loop_hdr_cf, 256, 128);
        trim_vec(&mut self.mem_in, 256, 128);
    }
}

#[derive(Clone, Copy)]
struct NzcvState {
    prods: [u16; 4],
    count: u8,
    sub: bool,
    keeps_cf: bool,
    cf_only: bool,
    fp_cmp: bool,
}

impl NzcvState {
    #[inline]
    fn single(prod: usize, sub: bool, keeps_cf: bool, cf_only: bool, fp_cmp: bool) -> Self {
        Self {
            prods: [prod as u16, 0, 0, 0],
            count: 1,
            sub,
            keeps_cf,
            cf_only,
            fp_cmp,
        }
    }
    #[inline]
    fn kind(self) -> (bool, bool, bool, bool) {
        (self.sub, self.keeps_cf, self.cf_only, self.fp_cmp)
    }
    #[inline]
    fn single_prod(self) -> Option<(usize, bool, bool, bool, bool)> {
        (self.count == 1).then_some((self.prods[0] as usize, self.sub, self.keeps_cf, self.cf_only, self.fp_cmp))
    }
    fn merge(&mut self, other: Self) -> bool {
        if self.kind() != other.kind() {
            return false;
        }
        for idx in 0..other.count as usize {
            let p = other.prods[idx];
            if !self.prods[..self.count as usize].contains(&p) {
                if self.count as usize >= self.prods.len() {
                    return false;
                }
                self.prods[self.count as usize] = p;
                self.count += 1;
            }
        }
        true
    }
}

#[derive(Clone, Copy)]
struct FwdState {
    recipe: Option<hex_state::FlagRecipe>,
    recipe_prod: u16,
    recipe_cpsr_dep: u16,
    branched_since_recipe: bool,
    cf_stale: bool,
    cf_known: Option<bool>,
    /// If the latest flag producer was `CMP lhs, max_unsigned(w)` (0xff/0xffff/0xffffffff/u64::MAX).
    last_cmp_max_u: bool,
    /// If the latest flag producer was `CMP`/`SUB` (so `ZF == 1` implies `CF == 0`).
    last_was_cmp: bool,
    /// If the latest flag producer was integer `CMP`/`SUB`/`AND`/`OR`/`XOR`/`TEST`
    /// (so `ZF == 1` implies all 6 flags are `ZF|PF` = `FlagRecipe::ZERO_CONST`).
    last_zf_implies_zero_flags: bool,
    nzcv: Option<NzcvState>,
}

impl Default for FwdState {
    #[inline]
    fn default() -> Self {
        Self {
            recipe: None,
            recipe_prod: NONE_IDX,
            recipe_cpsr_dep: NONE_IDX,
            branched_since_recipe: false,
            cf_stale: false,
            cf_known: None,
            last_cmp_max_u: false,
            last_was_cmp: false,
            last_zf_implies_zero_flags: false,
            nzcv: None,
        }
    }
}

fn preserves_t1_before_fault(i: &I) -> bool {
    if i.has_lock_prefix()
        || i.is_string_instruction()
        || i.is_stack_instruction()
        || i.segment_prefix() != iced_x86::Register::None
        || matches!(i.mnemonic(), Div | Idiv | Call | Ret | Jmp)
    {
        return false;
    }
    let disp = i.memory_displacement64() as i64;
    if !(-0xff_ffff..=0xff_ffff).contains(&disp) && !i.is_ip_rel_memory_operand() {
        return false;
    }
    matches!(
        i.mnemonic(),
        Mov | Movzx | Movsx | Movsxd | Add | Sub | And | Or | Xor | Cmp | Test
    ) && matches!(hex_spell::width(i, 0), 8 | 16 | 32 | 64)
}

fn preserves_t1_after(i: &I) -> bool {
    match i.mnemonic() {
        Nop | Fnop | Endbr64 | Endbr32 | Pause | Prefetchw | Prefetchnta | Prefetcht0
        | Prefetcht1 | Prefetcht2 => true,
        Mov if i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && matches!(hex_spell::width(i, 0), 32 | 64) =>
        {
            true
        }
        Mov if i.op0_kind() == OpKind::Memory
            && i.op1_kind() == OpKind::Register
            && i.segment_prefix() == iced_x86::Register::None
            && !i.has_lock_prefix()
            && matches!(hex_spell::width(i, 0), 8 | 16 | 32 | 64)
            && ((-0xff_ffff..=0xff_ffff).contains(&(i.memory_displacement64() as i64))
                || i.is_ip_rel_memory_operand()) =>
        {
            true
        }
        Mov | Movzx | Movsx | Movsxd
            if i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Memory
                && i.segment_prefix() == iced_x86::Register::None
                && !i.has_lock_prefix()
                && !i.memory_base().is_gpr32()
                && !i.memory_index().is_gpr32()
                && matches!(hex_spell::width(i, 0), 32 | 64)
                && ((-0xff_ffff..=0xff_ffff).contains(&(i.memory_displacement64() as i64))
                    || i.is_ip_rel_memory_operand()) =>
        {
            true
        }
        Lea if i.op0_kind() == OpKind::Register
            && matches!(hex_spell::width(i, 0), 32 | 64)
            && (i.is_ip_rel_memory_operand()
                || (!i.memory_base().is_gpr32()
                    && !i.memory_index().is_gpr32()
                    && (-0xff_ffff..=0xff_ffff).contains(&(i.memory_displacement64() as i64)))) =>
        {
            true
        }
        _ => false,
    }
}

fn is_sinkable_recipe(op: hex_state::FlagOp) -> bool {
    matches!(
        op,
        hex_state::FlagOp::Add
            | hex_state::FlagOp::Sub
            | hex_state::FlagOp::Cmp
            | hex_state::FlagOp::CmpImmAdj
            | hex_state::FlagOp::Logic
            | hex_state::FlagOp::Test
            | hex_state::FlagOp::ZeroConst
            | hex_state::FlagOp::FpCmp
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn analyse_v2_into(
    sc: &mut LiveScratch,
    out_live: &mut V2Live,
    t: &Trace,
    unique_pred: &[Option<(u16, bool)>],
    ro_safe: &[bool],
    rsp_escaped: &[bool],
    may_align_fault: bool,
    enable_recipes: bool,
    fast_fp: bool,
    allow_loop_peel: bool,
    allow_dec_t2: bool,
    allow_cf_bridge: bool,
    is_unaligned: &mut impl FnMut(u64) -> bool,
) {
    let n = t.insns.len();
    let linear = t.is_linear;
    let meta = &t.meta;
    // Fast-path: if no instruction in the trace writes arithmetic flags, skip Pass 1 and Pass 2!
    if !t.has_flag_writer {
        reset_vec(&mut out_live.may_fault, n, false);
        for k in 0..n {
            out_live.may_fault[k] = meta[k].may_fault() && !ro_safe.get(k).copied().unwrap_or(false);
        }
        reset_vec(&mut out_live.mem_out, n, ALL);
        out_live.has_t1_recipe = false;
        reset_vec(&mut out_live.need_nzcv, n, false);
        reset_vec(&mut out_live.nzcv_users, n, 0);
        reset_vec(&mut out_live.cpsr_cf_needed, n, false);
        reset_vec(&mut out_live.cf_known, n, None);
        reset_vec(&mut out_live.fault_recipes, n, hex_state::FlagRecipe::NONE);
        reset_vec(&mut out_live.push_recipes, n, hex_state::FlagRecipe::NONE);
        out_live.loop_peel_len = 0;
        out_live.loop_peel_recipe = hex_state::FlagRecipe::NONE;
        out_live.loop_peel_rsp_safe = false;
        out_live.dec_t2_idx = None;
        out_live.loop_hdr_cf_bridge = None;
        reset_vec(&mut out_live.unsigned_cmp_only, n, false);
        reset_vec(&mut out_live.save_t0, n, false);
        reset_vec(&mut out_live.exit_recipes, n, hex_state::FlagRecipe::NONE);
        reset_vec(&mut out_live.fall_recipes, n, hex_state::FlagRecipe::NONE);
        reset_vec(&mut out_live.clean_entry, n, true);
        reset_vec(&mut out_live.join_nzcv, if linear { 0 } else { n }, None);
        return;
    }
    reset_vec(&mut out_live.may_fault, n, false);
    let faults_arr = &mut out_live.may_fault;
    let mut has_adc_sbb_mem_inc_dec = false;
    let mut saw_plain_rsp_fault = false;
    // Page-Span Non-Faulting Access Theorem (within linear basic-block spans):
    // Track per-GPR proven-valid readable and writable [lo, hi) spans (< 4096 bytes).
    // If [reg + a] and [reg + b] succeeded with b - a <= 4096, any access strictly within
    // [a, b] lies on the same OS page(s) and cannot fault!
    let mut r_span = [(i64::MAX, i64::MIN); 16];
    let mut w_span = [(i64::MAX, i64::MIN); 16];
    // Per-GPR proven non-alignment-faulting `(disp & 15)` bitmasks for 2/4/8-byte `LDAPR`/`STLR`
    // (index 0 = 2B, 1 = 4B, 2 = 8B). Only populated from non-`unaligned_site` stores and
    // non-`Mov*` loads (which are never `addr_dep_elided`), sound on both LSE2 and non-LSE2 CPUs.
    let mut proven_mod16 = [[0u16; 3]; 16];
    let mut gpr_max_u = [u64::MAX; 16];
    let mut active_span: u16 = 0; // bitmask of GPRs with active r_span/w_span/proven_mod16
    let mut active_bound: u16 = 0; // bitmask of GPRs with gpr_max_u < u64::MAX
    let mut aligned16: u16 = 0;
    // Proven-mapped 4 KiB RIP-relative page numbers (`(va >> 12, proving_idx)`, non-zero page).
    // Since OS page mappings/permissions apply at 4 KiB granularity and RIP-relative
    // addresses are compile-time constants, any properly aligned access strictly within
    // a proven page cannot page-fault or alignment-fault, provided no alt_entry bypasses `prov`.
    let mut rip_r_pages = [(0u64, 0usize); 4];
    let mut rip_w_pages = [(0u64, 0usize); 4];
    let rip_find = |pages: &[(u64, usize); 4], p: u64| -> Option<usize> {
        if p == 0 {
            return None;
        }
        pages.iter().find_map(|&(ep, prov)| (ep == p).then_some(prov))
    };
    let rip_add = |pages: &mut [(u64, usize); 4], p: u64, prov: usize| {
        if p == 0 || pages.iter().any(|&(ep, _)| ep == p) {
            return;
        }
        for slot in pages.iter_mut() {
            if slot.0 == 0 {
                *slot = (p, prov);
                return;
            }
        }
        pages[3] = (p, prov);
    };
    let is_atomic_mem = |ins: &I| -> bool {
        ins.has_lock_prefix()
            || (ins.mnemonic() == Xchg
                && ins.op_count() >= 2
                && (ins.op0_kind() == OpKind::Memory || ins.op1_kind() == OpKind::Memory))
    };
    reset_vec(&mut sc.span_pinned, n, false);
    let span_pinned = &mut sc.span_pinned;
    for (k, i) in t.insns.iter().enumerate() {
        let mk = meta[k];
        let atomic_k = is_atomic_mem(i);
        if k > 0 && (t.fall_idx[k - 1] != Some(k) || (!linear && unique_pred[k].is_none())) {
            // Preserve proven-valid `r_span`/`w_span`/`aligned16` and `rip_*_pages` across a
            // dominated natural loop header `k`, pinning `clean_entry[1..=max_back] = false`!
            let mut preserved_mask: u16 = 0;
            let live_spans = active_span | aligned16;
            let has_rip_pages = rip_r_pages[0].0 != 0 || rip_w_pages[0].0 != 0;
            let mut kept_rip_r = [(0u64, 0usize); 4];
            let mut kept_rip_w = [(0u64, 0usize); 4];
            if !linear && (live_spans != 0 || has_rip_pages) && t.fall_idx[k - 1] == Some(k) {
                let mut max_back = 0usize;
                for j in k..n {
                    if t.target_idx[j] == Some(k) || t.fall_idx[j] == Some(k) {
                        max_back = j;
                    }
                }
                let no_ext_entry = max_back >= k
                    && !(0..k.saturating_sub(1))
                        .any(|p| t.target_idx[p] == Some(k) || t.fall_idx[p] == Some(k))
                    && !(0..k).any(|p| {
                        t.target_idx[p].is_some_and(|d| d > k && d <= max_back)
                            || t.fall_idx[p].is_some_and(|d| d > k && d <= max_back)
                    })
                    && !(max_back + 1..n).any(|p| {
                        t.target_idx[p].is_some_and(|d| d > k && d <= max_back)
                            || t.fall_idx[p].is_some_and(|d| d > k && d <= max_back)
                    })
                    && !(k..=max_back).any(|j| {
                        matches!(
                            t.insns[j].mnemonic(),
                            Call | Syscall | Sysret | Int | Int1 | Int3 | Ud2 | Leave | Enter
                        )
                    });
                if no_ext_entry {
                    if live_spans != 0 {
                        let mut loop_clob = 0u16;
                        for j in k..=max_back {
                            loop_clob |= meta[j].gpr_write;
                        }
                        let mut cand = live_spans & !loop_clob;
                        if may_align_fault {
                            if rsp_escaped.get(k).copied().unwrap_or(true) {
                                cand = 0;
                            } else {
                                cand &= 1u16 << hex_state::RSP;
                            }
                        }
                        preserved_mask = cand;
                    }
                    let mut kept_any_rip = false;
                    if has_rip_pages
                        && !(k..=max_back).any(|j| t.insns[j].is_string_instruction())
                    {
                        let page_ok = |p: u64| -> bool {
                            p != 0
                                && !(k..=max_back).any(|j| {
                                    let lj = &t.insns[j];
                                    is_atomic_mem(lj)
                                        && !(lj.is_ip_rel_memory_operand()
                                            && lj.segment_prefix() == iced_x86::Register::None
                                            && (lj.memory_displacement64() >> 12) == p)
                                })
                        };
                        for &(p, prov) in &rip_r_pages {
                            if page_ok(p) {
                                rip_add(&mut kept_rip_r, p, prov);
                                kept_any_rip = true;
                            }
                        }
                        for &(p, prov) in &rip_w_pages {
                            if page_ok(p) {
                                rip_add(&mut kept_rip_w, p, prov);
                                kept_any_rip = true;
                            }
                        }
                    }
                    if preserved_mask != 0 || kept_any_rip {
                        // Pin `1..=max_back` so no internal `alt_entry` in `1..k` can bypass
                        // the dominating pre-loop span/page proof!
                        for p in &mut span_pinned[1..=max_back] {
                            *p = true;
                        }
                    }
                }
            }
            rip_r_pages = kept_rip_r;
            rip_w_pages = kept_rip_w;
            let mut to_clear = active_span & !preserved_mask;
            while to_clear != 0 {
                let r = to_clear.trailing_zeros() as usize;
                to_clear &= to_clear - 1;
                r_span[r] = (i64::MAX, i64::MIN);
                w_span[r] = (i64::MAX, i64::MIN);
                proven_mod16[r] = [0; 3];
            }
            // Clear `proven_mod16` even for preserved loop bases (non-escaped RSP doesn't need it).
            if preserved_mask != 0 {
                let mut pm = preserved_mask;
                while pm != 0 {
                    let r = pm.trailing_zeros() as usize;
                    pm &= pm - 1;
                    proven_mod16[r] = [0; 3];
                }
            }
            active_span &= preserved_mask;
            let mut cb = active_bound;
            while cb != 0 {
                let r = cb.trailing_zeros() as usize;
                cb &= cb - 1;
                gpr_max_u[r] = u64::MAX;
            }
            active_bound = 0;
            aligned16 &= preserved_mask;
        }
        if mk.flags_write != 0 {
            let m = i.mnemonic();
            if matches!(m, Adc | Sbb)
                || (matches!(m, Inc | Dec) && i.op0_kind() == OpKind::Memory)
            {
                has_adc_sbb_mem_inc_dec = true;
            }
        }
        let mut mf = mk.may_fault();
        let mut lock_rip_page: u64 = 0;
        if mf && ro_safe.get(k).copied().unwrap_or(false) {
            mf = false;
        }
        if mf
            && t.leaf_entry_push[k].is_none()
            && !mk.is_string()
            && !mk.is_stack()
            && !matches!(
                i.mnemonic(),
                Div | Idiv | Lea | Prefetcht0 | Prefetcht1 | Prefetcht2 | Prefetchnta | Prefetchw
            )
            && !(matches!(i.mnemonic(), Bt | Bts | Btr | Btc) && i.op1_kind() == OpKind::Register)
            && i.segment_prefix() == iced_x86::Register::None
            && i.is_ip_rel_memory_operand()
        {
            let m = i.mnemonic();
            let va = i.memory_displacement64();
            let sz = i.memory_size().size() as u64;
            if sz > 0 && va >= 0x1000 && (va >> 12) == (va.saturating_add(sz - 1) >> 12) {
                let page = va >> 12;
                let fault_suppressed = matches!(
                    m,
                    Vmaskmovps
                        | Vmaskmovpd
                        | Vpmaskmovd
                        | Vpmaskmovq
                        | Maskmovq
                        | Maskmovdqu
                        | Vmaskmovdqu
                        | Vgatherdps
                        | Vgatherdpd
                        | Vgatherqps
                        | Vgatherqpd
                        | Vpgatherdd
                        | Vpgatherdq
                        | Vpgatherqd
                        | Vpgatherqq
                        | Clflush
                        | Clflushopt
                        | Clwb
                );
                let non_mem_fault = fault_suppressed
                    || matches!(
                        m,
                        Ldmxcsr
                            | Vldmxcsr
                            | Fxrstor
                            | Fxrstor64
                            | Xrstor
                            | Xrstor64
                            | Xrstors
                            | Xrstors64
                            | Call
                            | Jmp
                    ) || crate::v2::x87_waits(m)
                        || crate::v2::handles_mmx(i);
                let align_ok = if sz <= 1 {
                    true
                } else if sz < 16 {
                    (va & (sz - 1)) == 0
                } else if matches!(
                    m,
                    Movups | Movupd | Movdqu | Lddqu | Vmovups | Vmovupd | Vmovdqu | Vlddqu
                ) {
                    true
                } else if matches!(
                    m,
                    Xsave | Xsave64 | Xsaveopt | Xsaveopt64 | Xsavec | Xsavec64 | Xrstor | Xrstor64
                        | Xrstors | Xrstors64
                ) {
                    (va & 63) == 0
                } else {
                    // Legacy 128-bit SSE ops (`addps`, `pxor`, `movaps`, etc.), `cmpxchg16b`,
                    // `fxsave`, and 256-bit aligned VEX ops require 16B/32B alignment!
                    (va & (if sz >= 32 { 31 } else { 15 })) == 0
                };
                // Conservative over-approximation for checking whether write permission is required:
                let needs_write_perm = atomic_k
                    || (i.op0_kind() == OpKind::Memory
                        && !matches!(
                            m,
                            Cmp | Test | Bt | Comiss | Comisd | Ucomiss | Ucomisd
                        ))
                    || matches!(
                        m,
                        Vmaskmovps
                            | Vmaskmovpd
                            | Vpmaskmovd
                            | Vpmaskmovq
                            | Maskmovq
                            | Maskmovdqu
                            | Vmaskmovdqu
                            | Fxsave
                            | Fxsave64
                            | Xsave
                            | Xsave64
                            | Xsaveopt
                            | Xsaveopt64
                            | Xsavec
                            | Xsavec64
                            | Stmxcsr
                            | Vstmxcsr
                            | Fstcw
                            | Fnstcw
                            | Fstsw
                            | Fnstsw
                            | Fstenv
                            | Fnstenv
                            | Fsave
                            | Fnsave
                            | Fst
                            | Fstp
                            | Fist
                            | Fistp
                            | Fisttp
                            | Fbstp
                    );
                // Strict under-approximation for proving write permission on `page`:
                // NEVER include read-only `op0 == Memory` ops (`Mul`, `Imul`, `Fld*`, `Fadd*`,
                // `Ldmxcsr`, `Fxrstor`, `Xrstor`, `Clflush*`, `Jmp`) or fault-suppressed stores!
                let proves_write_perm = !fault_suppressed
                    && (atomic_k
                        || (i.op0_kind() == OpKind::Memory
                            && matches!(
                                m,
                                Mov | Movbe
                                    | Movnti
                                    | Add
                                    | Sub
                                    | Adc
                                    | Sbb
                                    | And
                                    | Or
                                    | Xor
                                    | Inc
                                    | Dec
                                    | Neg
                                    | Not
                                    | Xadd
                                    | Cmpxchg
                                    | Cmpxchg8b
                                    | Cmpxchg16b
                                    | Shl
                                    | Sal
                                    | Shr
                                    | Sar
                                    | Rol
                                    | Ror
                                    | Rcl
                                    | Rcr
                                    | Shld
                                    | Shrd
                                    | Bts
                                    | Btr
                                    | Btc
                                    | Setb
                                    | Setae
                                    | Seta
                                    | Setbe
                                    | Sete
                                    | Setne
                                    | Seto
                                    | Setno
                                    | Sets
                                    | Setns
                                    | Setp
                                    | Setnp
                                    | Setl
                                    | Setge
                                    | Setle
                                    | Setg
                                    | Movss
                                    | Movsd
                                    | Movups
                                    | Movupd
                                    | Movdqu
                                    | Movaps
                                    | Movapd
                                    | Movdqa
                                    | Movntps
                                    | Movntpd
                                    | Movntdq
                                    | Movq
                                    | Movd
                                    | Movlps
                                    | Movhps
                                    | Movlpd
                                    | Movhpd
                                    | Vmovss
                                    | Vmovsd
                                    | Vmovups
                                    | Vmovupd
                                    | Vmovdqu
                                    | Vmovaps
                                    | Vmovapd
                                    | Vmovdqa
                                    | Vmovntps
                                    | Vmovntpd
                                    | Vmovntdq
                                    | Vmovq
                                    | Vmovd
                                    | Vmovlps
                                    | Vmovhps
                                    | Vmovlpd
                                    | Vmovhpd
                                    | Fst
                                    | Fstp
                                    | Fist
                                    | Fistp
                                    | Fisttp
                                    | Stmxcsr
                                    | Vstmxcsr
                                    | Fstcw
                                    | Fnstcw
                                    | Fstsw
                                    | Fnstsw
                            )));
                if !non_mem_fault
                    && align_ok
                    && let Some(prov) = rip_find(
                        if needs_write_perm {
                            &rip_w_pages
                        } else {
                            &rip_r_pages
                        },
                        page,
                    )
                {
                    mf = false;
                    // Pin `(prov + 1)..=k` so no internal `alt_entry` can jump past the
                    // proving instruction at `prov` and bypass the page proof!
                    if prov < k {
                        for sp in &mut span_pinned[(prov + 1)..=k] {
                            *sp = true;
                        }
                    }
                }
                if !fault_suppressed && t.unsupported != Some(i.ip()) {
                    rip_add(&mut rip_r_pages, page, k);
                    if proves_write_perm {
                        rip_add(&mut rip_w_pages, page, k);
                    }
                    if atomic_k {
                        lock_rip_page = page;
                    }
                }
            }
        } else if mf
            && t.leaf_entry_push[k].is_none()
            && !mk.is_string()
            && !mk.is_stack()
            && !atomic_k
            && !matches!(i.mnemonic(), Div | Idiv)
            && !crate::v2::x87_waits(i.mnemonic())
            && !crate::v2::handles_mmx(i)
            && i.segment_prefix() == iced_x86::Register::None
            && i.memory_base().is_gpr64()
            && i.memory_index() == iced_x86::Register::None
        {
            let base = i.memory_base().full_register().number();
            if base == hex_state::RSP {
                saw_plain_rsp_fault = true;
            }
            let disp = i.memory_displacement64() as i64;
            let sz = (i.memory_size().size() as i64).max(1);
            let lo = disp;
            let hi = disp.saturating_add(sz);
            let is_aligned_vex = matches!(
                i.mnemonic(),
                Vmovaps | Vmovapd | Vmovdqa | Vmovntdq | Vmovntps | Vmovntpd | Vmovntdqa
            );
            let needs_align32 = is_aligned_vex && sz > 16;
            let needs_align16 = matches!(
                i.mnemonic(),
                Movaps | Movapd | Movdqa | Movntdq | Movntps | Movntpd | Movntdqa
            ) || (is_aligned_vex && sz <= 16);
            let align_ok = !needs_align32
                && (!needs_align16 || ((aligned16 & (1u16 << base)) != 0 && (disp & 15) == 0));
            let is_priv_rsp = base == hex_state::RSP && !rsp_escaped.get(k).copied().unwrap_or(true);
            let sz_cls = match sz {
                2 => Some(0usize),
                4 => Some(1usize),
                8 => Some(2usize),
                _ => None,
            };
            let mod16_bit = 1u16 << ((disp & 15) as u32);
            let mod16_ok = sz_cls.is_some_and(|c| (proven_mod16[base][c] & mod16_bit) != 0);
            // Multi-byte LDAPR/STLR can raise EXCEPTION_DATATYPE_MISALIGNMENT even on a proven-valid
            // page (self-healed via ResetToConsistentState); suppress `mf` only when plain LDR/STR
            // is guaranteed OR the exact same `(base, disp & 15)` alignment was already proven by
            // an earlier non-`unaligned_site` LDAPR/STLR of width >= `sz` (sound on LSE2 & non-LSE2!).
            let no_align_fault = !may_align_fault
                || sz <= 1
                || sz >= 16
                || is_priv_rsp
                || ((aligned16 & (1u16 << base)) != 0 && (disp & (sz - 1)) == 0)
                || mod16_ok;
            let is_write = i.op0_kind() == OpKind::Memory
                && !matches!(
                    i.mnemonic(),
                    Cmp | Test | Bt | Comiss | Comisd | Ucomiss | Ucomisd
                );
            if align_ok && no_align_fault {
                let sp = if is_write { w_span[base] } else { r_span[base] };
                if sp.0 <= lo && hi <= sp.1 && sp.1.saturating_sub(sp.0) <= 4096 {
                    mf = false;
                }
            }
            // Record this access as proven-valid after `i` succeeds:
            if matches!(
                i.mnemonic(),
                Movaps | Movapd | Movdqa | Movntdq | Movntps | Movntpd | Movntdqa
            ) && (disp & 15) == 0
            {
                aligned16 |= 1u16 << base;
            }
            let emits_lrcpc_ordered = match i.mnemonic() {
                Mov => is_write,
                Add | Sub | Cmp | Test | And | Or | Xor | Inc | Dec | Neg | Not => true,
                _ => false,
            };
            if may_align_fault
                && !is_priv_rsp
                && !ro_safe.get(k).copied().unwrap_or(false)
                && t.unsupported != Some(i.ip())
                && emits_lrcpc_ordered
                && (disp & (sz - 1)) == 0
                && let Some(c) = sz_cls
                && !is_unaligned(i.ip())
            {
                for ci in 0..=c {
                    proven_mod16[base][ci] |= mod16_bit;
                }
            }
            active_span |= 1u16 << base;
            let upd = |sp: &mut (i64, i64)| {
                if sp.0 > sp.1 {
                    *sp = (lo, hi);
                } else {
                    let nlo = sp.0.min(lo);
                    let nhi = sp.1.max(hi);
                    if nhi.saturating_sub(nlo) <= 4096 {
                        *sp = (nlo, nhi);
                    } else if hi.saturating_sub(lo) <= 4096 {
                        *sp = (lo, hi);
                    }
                }
            };
            upd(&mut r_span[base]);
            if is_write {
                upd(&mut w_span[base]);
            }
        } else if mf
            && t.leaf_entry_push[k].is_none()
            && !i.is_string_instruction()
            && !i.is_stack_instruction()
            && !atomic_k
            && !matches!(
                i.mnemonic(),
                Div | Idiv
                    | Movaps | Movapd | Movdqa
                    | Movntdq | Movntps | Movntpd | Movntdqa
                    | Vmovaps | Vmovapd | Vmovdqa
                    | Vmovntdq | Vmovntps | Vmovntpd | Vmovntdqa
                    | Ldmxcsr | Vldmxcsr | Fxrstor | Fxrstor64 | Xrstor | Xrstor64 | Xrstors
                    | Xrstors64
            )
            && !crate::v2::x87_waits(i.mnemonic())
            && !crate::v2::handles_mmx(i)
            && i.segment_prefix() == iced_x86::Register::None
            && i.memory_base().is_gpr64()
            && i.memory_index().is_gpr64()
        {
            // Bounded-Index Page-Span Non-Faulting Access Theorem:
            // If `0 <= idx <= max_u` is proven and `[disp .. disp + max_u*scale + sz)` lies
            // strictly within the proven `< 4096 B` mapped span of `base`, this access cannot fault!
            let base = i.memory_base().full_register().number();
            let idx = i.memory_index().full_register().number();
            let scale = i.memory_index_scale() as u64;
            let max_idx = gpr_max_u[idx];
            if max_idx <= 2048 && matches!(scale, 1 | 2 | 4 | 8) {
                let disp = i.memory_displacement64() as i64;
                let sz = (i.memory_size().size() as i64).max(1);
                let lo = disp;
                let hi = disp
                    .saturating_add((max_idx * scale) as i64)
                    .saturating_add(sz);
                let no_align_fault = !may_align_fault
                    || sz <= 1
                    || sz >= 16
                    || (base == hex_state::RSP && !rsp_escaped.get(k).copied().unwrap_or(true));
                let is_write = i.op0_kind() == OpKind::Memory
                    && !matches!(
                        i.mnemonic(),
                        Cmp | Test | Bt | Comiss | Comisd | Ucomiss | Ucomisd
                    );
                if no_align_fault {
                    let sp = if is_write { w_span[base] } else { r_span[base] };
                    if sp.0 <= lo && hi <= sp.1 && sp.1.saturating_sub(sp.0) <= 4096 {
                        mf = false;
                    }
                }
            }
        } else if mf
            && !mk.is_string()
            && !i.has_lock_prefix()
            && ((t.leaf_entry_push[k].is_some()
                && !mk.has_mem_op()
                && t.unsupported != Some(i.ip())
                && i.flow_control() == iced_x86::FlowControl::Next
                && !matches!(
                    i.mnemonic(),
                    Div | Idiv | Push | Pop | Call | Ret | Leave | Enter | Ud2 | Int | Int1 | Int3
                ))
                || (t.leaf_entry_push[k].is_none()
                    && ((i.mnemonic() == Call && i.op0_kind() == OpKind::NearBranch64)
                        || (i.mnemonic() == Push
                            && i.op0_kind() != OpKind::Memory
                            && i.stack_pointer_increment() == -8)
                        || (i.mnemonic() == Pop
                            && i.op0_kind() == OpKind::Register
                            && i.op0_register().is_gpr64()
                            && i.stack_pointer_increment() == 8))))
        {
            // Stack-pointer span theorem for PUSH / POP / direct CALL / inlined leaf push:
            // RSP accesses use plain `LDR`/`STR` (never alignment-faulting); if the exact
            // 8-byte slot lies strictly within the proven `< 4096 B` mapped RSP span, it
            // cannot page-fault!
            let rsp = hex_state::RSP;
            let is_pop = i.mnemonic() == Pop && t.leaf_entry_push[k].is_none();
            let (lo, hi) = if is_pop { (0i64, 8i64) } else { (-8i64, 0i64) };
            let sp = if is_pop { r_span[rsp] } else { w_span[rsp] };
            if sp.0 <= lo && hi <= sp.1 && sp.1.saturating_sub(sp.0) <= 4096 {
                mf = false;
            }
        }
        faults_arr[k] = mf;
        // Update/invalidate spans & unsigned GPR upper bounds for instructions modifying registers:
        let shift_rsp_span = |r_span: &mut [(i64, i64); 16],
                              w_span: &mut [(i64, i64); 16],
                              proven_mod16: &mut [[u16; 3]; 16],
                              aligned16: &mut u16,
                              gpr_max_u: &mut [u64; 16],
                              active_bound: &mut u16,
                              delta: i64| {
            let rsp = hex_state::RSP;
            if r_span[rsp].0 <= r_span[rsp].1 {
                r_span[rsp] = (
                    r_span[rsp].0.wrapping_sub(delta),
                    r_span[rsp].1.wrapping_sub(delta),
                );
            }
            if w_span[rsp].0 <= w_span[rsp].1 {
                w_span[rsp] = (
                    w_span[rsp].0.wrapping_sub(delta),
                    w_span[rsp].1.wrapping_sub(delta),
                );
            }
            let rot = delta.rem_euclid(16) as u32;
            if rot != 0 {
                for m in &mut proven_mod16[rsp] {
                    *m = m.rotate_right(rot);
                }
            }
            if (delta & 15) != 0 {
                *aligned16 &= !(1u16 << rsp);
            }
            gpr_max_u[rsp] = u64::MAX;
            *active_bound &= !(1u16 << rsp);
        };
        let extend_rsp_span = |r_span: &mut [(i64, i64); 16],
                               w_span: &mut [(i64, i64); 16],
                               active_span: &mut u16,
                               lo: i64,
                               hi: i64,
                               is_write: bool| {
            let rsp = hex_state::RSP;
            *active_span |= 1u16 << rsp;
            let upd = |sp: &mut (i64, i64)| {
                if sp.0 > sp.1 {
                    *sp = (lo, hi);
                } else {
                    let nlo = sp.0.min(lo);
                    let nhi = sp.1.max(hi);
                    if nhi.saturating_sub(nlo) <= 4096 {
                        *sp = (nlo, nhi);
                    } else if hi.saturating_sub(lo) <= 4096 {
                        *sp = (lo, hi);
                    }
                }
            };
            upd(&mut r_span[rsp]);
            if is_write {
                upd(&mut w_span[rsp]);
            }
        };
        if let Some(iret) = t.inlined_ret[k] {
            // Inlined leaf RET only adjusts RSP (no opaque call/jump barrier!).
            let extra = if i.op_count() == 0 {
                0i64
            } else {
                i.immediate16() as i64
            };
            let delta = match iret {
                crate::trace::InlinedRet::Unchecked { needs_pop, .. } => {
                    if needs_pop {
                        8i64 + extra
                    } else {
                        extra
                    }
                }
                crate::trace::InlinedRet::Checked { .. } => {
                    extend_rsp_span(&mut r_span, &mut w_span, &mut active_span, 0, 8, false);
                    8i64 + extra
                }
            };
            if delta != 0 {
                shift_rsp_span(
                    &mut r_span,
                    &mut w_span,
                    &mut proven_mod16,
                    &mut aligned16,
                    &mut gpr_max_u,
                    &mut active_bound,
                    delta,
                );
            }
        } else if t.leaf_entry_push[k].is_some() {
            // Inlined leaf entry push writes `[RSP - 8, RSP)` then shifts RSP by -8,
            // AND still executes the instruction `i` itself (fall through to handle `i`!).
            extend_rsp_span(&mut r_span, &mut w_span, &mut active_span, -8, 0, true);
            shift_rsp_span(
                &mut r_span,
                &mut w_span,
                &mut proven_mod16,
                &mut aligned16,
                &mut gpr_max_u,
                &mut active_bound,
                -8,
            );
            // Conservatively invalidate any other GPR clobbered by `i` itself:
            let clob = meta[k].gpr_write & !(1u16 << hex_state::RSP);
            let mut cs = clob & active_span;
            while cs != 0 {
                let r = cs.trailing_zeros() as usize;
                cs &= cs - 1;
                r_span[r] = (i64::MAX, i64::MIN);
                w_span[r] = (i64::MAX, i64::MIN);
                proven_mod16[r] = [0; 3];
            }
            active_span &= !clob;
            aligned16 &= !clob;
            let mut cb = clob & active_bound;
            while cb != 0 {
                let r = cb.trailing_zeros() as usize;
                cb &= cb - 1;
                gpr_max_u[r] = u64::MAX;
            }
            active_bound &= !clob;
            // Re-apply `SUB/ADD RSP, imm` if `i` itself was `sub/add rsp, imm` at leaf entry!
            if matches!(i.mnemonic(), Add | Sub)
                && i.op0_kind() == OpKind::Register
                && i.op0_register() == iced_x86::Register::RSP
                && let Ok(imm) = i.try_immediate(1)
            {
                let delta = if i.mnemonic() == Sub {
                    -(imm as i64)
                } else {
                    imm as i64
                };
                shift_rsp_span(
                    &mut r_span,
                    &mut w_span,
                    &mut proven_mod16,
                    &mut aligned16,
                    &mut gpr_max_u,
                    &mut active_bound,
                    delta,
                );
            } else if i.mnemonic() == Push
                && i.op0_kind() != OpKind::Memory
                && i.stack_pointer_increment() == -8
            {
                extend_rsp_span(&mut r_span, &mut w_span, &mut active_span, -8, 0, true);
                shift_rsp_span(
                    &mut r_span,
                    &mut w_span,
                    &mut proven_mod16,
                    &mut aligned16,
                    &mut gpr_max_u,
                    &mut active_bound,
                    -8,
                );
            } else if i.flow_control() != iced_x86::FlowControl::Next
                || i.is_string_instruction()
                || atomic_k
                || matches!(i.mnemonic(), Call | Ret | Jmp | Leave | Enter)
            {
                if !i.is_jcc_short_or_near() {
                    r_span = [(i64::MAX, i64::MIN); 16];
                    w_span = [(i64::MAX, i64::MIN); 16];
                    proven_mod16 = [[0; 3]; 16];
                    gpr_max_u = [u64::MAX; 16];
                    active_span = 0;
                    active_bound = 0;
                    aligned16 = 0;
                    rip_r_pages = [(0, 0); 4];
                    rip_w_pages = [(0, 0); 4];
                }
            } else if (meta[k].gpr_write & (1u16 << hex_state::RSP)) != 0
                || i.is_stack_instruction()
            {
                let rsp = hex_state::RSP;
                r_span[rsp] = (i64::MAX, i64::MIN);
                w_span[rsp] = (i64::MAX, i64::MIN);
                proven_mod16[rsp] = [0; 3];
                active_span &= !(1u16 << rsp);
                aligned16 &= !(1u16 << rsp);
                gpr_max_u[rsp] = u64::MAX;
                active_bound &= !(1u16 << rsp);
            }
        } else if i.flow_control() != iced_x86::FlowControl::Next
            || i.is_string_instruction()
            || atomic_k
            || matches!(i.mnemonic(), Call | Ret | Jmp | Leave | Enter)
        {
            if !i.is_jcc_short_or_near() {
                r_span = [(i64::MAX, i64::MIN); 16];
                w_span = [(i64::MAX, i64::MIN); 16];
                proven_mod16 = [[0; 3]; 16];
                gpr_max_u = [u64::MAX; 16];
                active_span = 0;
                active_bound = 0;
                aligned16 = 0;
                if atomic_k
                    && i.flow_control() == iced_x86::FlowControl::Next
                    && !i.is_string_instruction()
                    && lock_rip_page != 0
                {
                    rip_r_pages = [(lock_rip_page, k), (0, 0), (0, 0), (0, 0)];
                    rip_w_pages = [(lock_rip_page, k), (0, 0), (0, 0), (0, 0)];
                } else {
                    rip_r_pages = [(0, 0); 4];
                    rip_w_pages = [(0, 0); 4];
                }
            }
        } else if i.mnemonic() == Push
            && i.op0_kind() != OpKind::Memory
            && i.stack_pointer_increment() == -8
        {
            extend_rsp_span(&mut r_span, &mut w_span, &mut active_span, -8, 0, true);
            shift_rsp_span(
                &mut r_span,
                &mut w_span,
                &mut proven_mod16,
                &mut aligned16,
                &mut gpr_max_u,
                &mut active_bound,
                -8,
            );
        } else if i.mnemonic() == Pop
            && i.op0_kind() == OpKind::Register
            && i.op0_register().is_gpr64()
            && i.stack_pointer_increment() == 8
        {
            extend_rsp_span(&mut r_span, &mut w_span, &mut active_span, 0, 8, false);
            shift_rsp_span(
                &mut r_span,
                &mut w_span,
                &mut proven_mod16,
                &mut aligned16,
                &mut gpr_max_u,
                &mut active_bound,
                8,
            );
            let d = i.op0_register().full_register().number();
            r_span[d] = (i64::MAX, i64::MIN);
            w_span[d] = (i64::MAX, i64::MIN);
            proven_mod16[d] = [0; 3];
            active_span &= !(1u16 << d);
            aligned16 &= !(1u16 << d);
            gpr_max_u[d] = u64::MAX;
            active_bound &= !(1u16 << d);
        } else if matches!(i.mnemonic(), Add | Sub)
            && i.op0_kind() == OpKind::Register
            && i.op0_register() == iced_x86::Register::RSP
            && let Ok(imm) = i.try_immediate(1)
        {
            let delta = if i.mnemonic() == Sub {
                -(imm as i64)
            } else {
                imm as i64
            };
            shift_rsp_span(
                &mut r_span,
                &mut w_span,
                &mut proven_mod16,
                &mut aligned16,
                &mut gpr_max_u,
                &mut active_bound,
                delta,
            );
        } else {
            // Compute exact unsigned upper bound for `op0` BEFORE invalidating clobbered regs.
            let m = i.mnemonic();
            let dst_bound: Option<(usize, u64)> = if i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr()
                && !matches!(m, Cmp | Test | Bt)
            {
                let d = i.op0_register().full_register().number();
                let w = hex_spell::width(i, 0);
                let lim = if w == 32 { u32::MAX as u64 } else { u64::MAX };
                let b = if matches!(w, 32 | 64) {
                    match m {
                        Xor | Sub
                            if i.op1_kind() == OpKind::Register
                                && i.op1_register() == i.op0_register() =>
                        {
                            0
                        }
                        And if i.try_immediate(1).is_ok() => {
                            let imm = i.try_immediate(1).unwrap();
                            if w == 32 { (imm as u32) as u64 } else { imm }
                        }
                        Mov if i.op1_kind() == OpKind::Register && i.op1_register().is_gpr() => {
                            let s = i.op1_register().full_register().number();
                            gpr_max_u[s].min(lim)
                        }
                        Mov if i.try_immediate(1).is_ok() => {
                            let imm = i.try_immediate(1).unwrap();
                            if w == 32 { (imm as u32) as u64 } else { imm }
                        }
                        Movzx => {
                            let sz = if i.op1_kind() == OpKind::Memory {
                                i.memory_size().size()
                            } else if i.op1_register().is_gpr8() {
                                1
                            } else if i.op1_register().is_gpr16() {
                                2
                            } else {
                                0
                            };
                            match sz {
                                1 => 255,
                                2 => 65535,
                                _ => u64::MAX,
                            }
                        }
                        Add if i.op1_kind() == OpKind::Register
                            && i.op1_register() == i.op0_register() =>
                        {
                            gpr_max_u[d]
                                .checked_mul(2)
                                .filter(|&v| v <= lim)
                                .unwrap_or(u64::MAX)
                        }
                        Shl | Sal if i.try_immediate(1).is_ok() => {
                            let sh = (i.try_immediate(1).unwrap() as u32) & (w - 1);
                            gpr_max_u[d]
                                .checked_shl(sh)
                                .filter(|&v| v <= lim)
                                .unwrap_or(u64::MAX)
                        }
                        Shr if i.try_immediate(1).is_ok() => {
                            let sh = (i.try_immediate(1).unwrap() as u32) & (w - 1);
                            gpr_max_u[d].min(lim) >> sh
                        }
                        _ => u64::MAX,
                    }
                } else {
                    u64::MAX
                };
                Some((d, b))
            } else {
                None
            };
            let mut cs = mk.gpr_write & active_span;
            while cs != 0 {
                let r = cs.trailing_zeros() as usize;
                cs &= cs - 1;
                r_span[r] = (i64::MAX, i64::MIN);
                w_span[r] = (i64::MAX, i64::MIN);
                proven_mod16[r] = [0; 3];
            }
            active_span &= !mk.gpr_write;
            aligned16 &= !mk.gpr_write;
            let mut cb = mk.gpr_write & active_bound;
            while cb != 0 {
                let r = cb.trailing_zeros() as usize;
                cb &= cb - 1;
                gpr_max_u[r] = u64::MAX;
            }
            active_bound &= !mk.gpr_write;
            if let Some((d, b)) = dst_bound
                && b < u64::MAX
            {
                gpr_max_u[d] = b;
                active_bound |= 1u16 << d;
            }
        }
    }
    // Eliminate spurious `may_fault` on plain `[rsp + disp]` accesses strictly bracketed
    // by earlier dominating `[rsp + lo..hi)` accesses (< 4096 B span) in the same block.
    // Two endpoints within 4096 B cover every intermediate byte on at most two proven pages.
    if saw_plain_rsp_fault {
        use iced_x86::{FlowControl, Register as Reg};
        let mut r_lo: i64 = 0;
        let mut r_hi: i64 = 0;
        let mut w_lo: i64 = 0;
        let mut w_hi: i64 = 0;
        for (k, i) in t.insns.iter().enumerate() {
            if (k > 0 && !linear && unique_pred[k] != Some((k as u16 - 1, false)))
                || t.leaf_entry_push[k].is_some()
            {
                r_lo = 0;
                r_hi = 0;
                w_lo = 0;
                w_hi = 0;
            }
            let m = i.mnemonic();
            let atomic_p2 = is_atomic_mem(i);
            let plain_rsp = faults_arr[k]
                && i.memory_base() == Reg::RSP
                && i.memory_index() == Reg::None
                && i.segment_prefix() == Reg::None
                && !i.is_stack_instruction()
                && !i.is_string_instruction()
                && !atomic_p2
                && !crate::v2::x87_waits(m)
                && !crate::v2::handles_mmx(i)
                && !(matches!(m, Bt | Bts | Btr | Btc) && i.op1_kind() == OpKind::Register)
                && !matches!(
                    m,
                    Div | Idiv
                        | Movaps | Movapd | Movdqa
                        | Vmovaps | Vmovapd | Vmovdqa
                        | Movntdq | Movntps | Movntpd | Movntdqa | Movnti
                        | Vmovntdq | Vmovntps | Vmovntpd | Vmovntdqa
                        | Ldmxcsr | Vldmxcsr
                        | Fxrstor | Fxrstor64
                        | Xrstor | Xrstor64 | Xrstors | Xrstors64
                );
            if plain_rsp {
                let sz = i.memory_size().size() as i64;
                let disp = i.memory_displacement64() as i64;
                let no_align_fault = !may_align_fault
                    || sz <= 1
                    || sz >= 16
                    || !rsp_escaped.get(k).copied().unwrap_or(true);
                if (1..=16).contains(&sz) && (-32768..=32768).contains(&disp) {
                    let end = disp + sz;
                    let is_write = i.op0_kind() == OpKind::Memory
                        && !matches!(
                            m,
                            Cmp | Test | Bt | Fld | Fadd | Fsub | Fsubr | Fmul | Fdiv | Fdivr
                                | Fcom | Fcomp | Ficom | Ficomp | Prefetcht0 | Prefetcht1
                                | Prefetcht2 | Prefetchnta | Prefetchw
                        );
                    if is_write {
                        if no_align_fault && w_lo < w_hi && disp >= w_lo && end <= w_hi {
                            faults_arr[k] = false;
                        } else if w_lo == w_hi {
                            w_lo = disp;
                            w_hi = end;
                        } else {
                            let nlo = w_lo.min(disp);
                            let nhi = w_hi.max(end);
                            if nhi - nlo <= 4096 {
                                w_lo = nlo;
                                w_hi = nhi;
                            }
                        }
                        if r_lo == r_hi {
                            r_lo = disp;
                            r_hi = end;
                        } else {
                            let nlo = r_lo.min(disp);
                            let nhi = r_hi.max(end);
                            if nhi - nlo <= 4096 {
                                r_lo = nlo;
                                r_hi = nhi;
                            }
                        }
                    } else {
                        if no_align_fault
                            && ((r_lo < r_hi && disp >= r_lo && end <= r_hi)
                                || (w_lo < w_hi && disp >= w_lo && end <= w_hi))
                        {
                            faults_arr[k] = false;
                        } else if r_lo == r_hi {
                            r_lo = disp;
                            r_hi = end;
                        } else {
                            let nlo = r_lo.min(disp);
                            let nhi = r_hi.max(end);
                            if nhi - nlo <= 4096 {
                                r_lo = nlo;
                                r_hi = nhi;
                            }
                        }
                    }
                }
            }
            let touches_rsp = i.is_stack_instruction()
                || (i.op0_kind() == OpKind::Register
                    && i.op0_register().is_gpr()
                    && i.op0_register().full_register() == Reg::RSP
                    && !matches!(m, Cmp | Test | Bt))
                || (m == Xchg
                    && i.op1_kind() == OpKind::Register
                    && i.op1_register().is_gpr()
                    && i.op1_register().full_register() == Reg::RSP);
            if touches_rsp
                || i.flow_control() != FlowControl::Next
                || t.unsupported == Some(i.ip())
                || atomic_p2
            {
                r_lo = 0;
                r_hi = 0;
                w_lo = 0;
                w_hi = 0;
            }
        }
    }
    let mut has_cpsr_recipe = false;
    let mut has_any_recipe = false;
    let mut has_exit_recipe = false;
    let mut has_inc_cf_nzcv = false;
    reset_vec(&mut sc.inc_cf_nzcv, n, None);
    let inc_cf_nzcv = &mut sc.inc_cf_nzcv;
    reset_vec(&mut out_live.fault_recipes, n, hex_state::FlagRecipe::NONE);
    let fault_recipes = &mut out_live.fault_recipes;
    reset_vec(&mut sc.fault_recipe_prod, n, NONE_IDX);
    let fault_recipe_prod = &mut sc.fault_recipe_prod;
    reset_vec(&mut sc.fault_cpsr_dep, n, NONE_IDX);
    let fault_cpsr_dep = &mut sc.fault_cpsr_dep;
    reset_vec(&mut out_live.push_recipes, n, hex_state::FlagRecipe::NONE);
    let push_recipes = &mut out_live.push_recipes;
    reset_vec(&mut sc.push_recipe_prod, n, NONE_IDX);
    let push_recipe_prod = &mut sc.push_recipe_prod;
    reset_vec(&mut sc.push_cpsr_dep, n, NONE_IDX);
    let push_cpsr_dep = &mut sc.push_cpsr_dep;
    reset_vec(&mut out_live.exit_recipes, n, hex_state::FlagRecipe::NONE);
    let exit_recipes = &mut out_live.exit_recipes;
    reset_vec(&mut sc.exit_recipe_prod, n, NONE_IDX);
    let exit_recipe_prod = &mut sc.exit_recipe_prod;
    reset_vec(&mut out_live.fall_recipes, n, hex_state::FlagRecipe::NONE);
    let fall_recipes = &mut out_live.fall_recipes;
    reset_vec(&mut sc.fall_recipe_prod, n, NONE_IDX);
    let fall_recipe_prod = &mut sc.fall_recipe_prod;
    reset_vec(&mut out_live.clean_entry, n, false);
    let clean_entry = &mut out_live.clean_entry;
    reset_vec(&mut out_live.cf_known, n, None);
    let cf_known = &mut out_live.cf_known;
    reset_vec(&mut sc.join_nzcv_state, if linear { 0 } else { n }, None);
    let join_nzcv_state = &mut sc.join_nzcv_state;
    reset_vec(&mut sc.fault_covered, n, false);
    let fault_covered = &mut sc.fault_covered;
    reset_vec(&mut sc.nzcv_consumed, n, false);
    let nzcv_consumed = &mut sc.nzcv_consumed;
    reset_vec(&mut out_live.need_nzcv, n, false);
    let need_nzcv = &mut out_live.need_nzcv;
    reset_vec(&mut out_live.nzcv_users, n, 0);
    let nzcv_users = &mut out_live.nzcv_users;
    reset_vec(&mut sc.nzcv_signed_or_ovf, n, false);
    let nzcv_signed_or_ovf = &mut sc.nzcv_signed_or_ovf;
    reset_vec(&mut out_live.cpsr_cf_needed, n, false);
    let cpsr_cf_needed = &mut out_live.cpsr_cf_needed;

    // Pass 1: forward CFG tracking of FlagRecipe, CF knowledge, and hardware NZCV.
    // For linear traces (~70% of compiles), skip allocating/updating `fall_state` & `taken_state`!
    let has_back_edge = !linear
        && (0..n).any(|k| {
            t.target_idx[k].is_some_and(|j| j <= k) || t.fall_idx[k].is_some_and(|j| j <= k)
        });
    reset_vec(&mut sc.fall_state, if linear { 0 } else { n }, FwdState::default());
    let fall_state = &mut sc.fall_state;
    reset_vec(&mut sc.taken_state, if linear { 0 } else { n }, FwdState::default());
    let taken_state = &mut sc.taken_state;
    reset_vec(&mut sc.loop_hdr_rec, if has_back_edge && enable_recipes { n } else { 0 }, None);
    let loop_hdr_rec = &mut sc.loop_hdr_rec;
    reset_vec(&mut sc.loop_hdr_cf, if has_back_edge { n } else { 0 }, None);
    let loop_hdr_cf = &mut sc.loop_hdr_cf;
    // Detect candidate `k = 0` loop-header CF-seeding bridge: straight-line non-faulting prefix
    // `0..inc_idx` leading to a 32/64-bit register `INC`/`DEC` inside a loop targeting `k = 0`.
    let cf_bridge_inc_idx: Option<usize> = if allow_cf_bridge
        && has_back_edge
        && !linear
        && n >= 3
        && !(0..n).any(|p| t.fall_idx[p] == Some(0))
        && (0..n).any(|p| t.target_idx[p] == Some(0))
    {
        let mut found_inc = None;
        for m in 0..n.min(4) {
            let im = &t.insns[m];
            if (m > 0
                && (t.fall_idx[m - 1] != Some(m)
                    || unique_pred[m] != Some(((m - 1) as u16, false))))
                || faults_arr[m]
                || t.unsupported == Some(im.ip())
                || t.leaf_entry_push[m].is_some()
                || t.inlined_ret[m].is_some()
            {
                break;
            }
            if matches!(im.mnemonic(), Inc | Dec)
                && im.op0_kind() == OpKind::Register
                && matches!(hex_spell::width(im, 0), 32 | 64)
                && !im.has_lock_prefix()
            {
                found_inc = Some(m);
                break;
            }
            if meta[m].flags_write != 0
                || meta[m].flags_read != 0
                || im.flow_control() != iced_x86::FlowControl::Next
                || !preserves_nzcv_in_v2(im, fast_fp)
            {
                break;
            }
        }
        found_inc
    } else {
        None
    };
    let mut loop_hdr_cf_bridge: Option<bool> = None;
    let mut pass1_iter = 0u8;
    'pass1: loop {
    if pass1_iter > 0 {
        has_cpsr_recipe = false;
        has_any_recipe = false;
        has_exit_recipe = false;
        has_inc_cf_nzcv = false;
        inc_cf_nzcv.fill(None);
        fault_recipes.fill(hex_state::FlagRecipe::NONE);
        fault_recipe_prod.fill(NONE_IDX);
        fault_cpsr_dep.fill(NONE_IDX);
        push_recipes.fill(hex_state::FlagRecipe::NONE);
        push_recipe_prod.fill(NONE_IDX);
        push_cpsr_dep.fill(NONE_IDX);
        exit_recipes.fill(hex_state::FlagRecipe::NONE);
        exit_recipe_prod.fill(NONE_IDX);
        fall_recipes.fill(hex_state::FlagRecipe::NONE);
        fall_recipe_prod.fill(NONE_IDX);
        clean_entry.fill(false);
        cf_known.fill(None);
        join_nzcv_state.fill(None);
        fault_covered.fill(false);
        nzcv_consumed.fill(false);
        need_nzcv.fill(false);
        nzcv_users.fill(0);
        nzcv_signed_or_ovf.fill(false);
        cpsr_cf_needed.fill(false);
        fall_state.fill(FwdState::default());
        taken_state.fill(FwdState::default());
    }
    let mut st = FwdState::default();
    if let Some(sub) = loop_hdr_cf_bridge {
        st.nzcv = Some(NzcvState {
            sub,
            keeps_cf: false,
            cf_only: true,
            fp_cmp: false,
            prods: [NONE_IDX; 4],
            count: 0,
        });
    }
    for (k, i) in t.insns.iter().enumerate() {
        if k > 0 {
            if linear {
                if t.fall_idx[k - 1] != Some(k) {
                    st = FwdState::default();
                }
            } else if let Some((p, is_taken)) = unique_pred[k] {
                if is_taken {
                    st = taken_state[p as usize];
                } else if p as usize + 1 != k {
                    st = fall_state[p as usize];
                }
            } else {
                st = FwdState::default();
                let mut merged: Option<NzcvState> = None;
                let mut ok = true;
                let mut merged_rec: Option<hex_state::FlagRecipe> = None;
                let mut rec_ok = enable_recipes;
                let mut merged_cf: Option<bool> = None;
                let mut cf_ok = true;
                let mut preds = 0usize;
                let mut saw_back = false;
                for p in 0..n {
                    for (edge_matches, pst) in [
                        (t.fall_idx[p] == Some(k), &fall_state[p]),
                        (t.target_idx[p] == Some(k), &taken_state[p]),
                    ] {
                        if !edge_matches {
                            continue;
                        }
                        if p >= k {
                            saw_back = true;
                            ok = false;
                            rec_ok = false;
                            cf_ok = false;
                            break;
                        }
                        preds += 1;
                        if ok {
                            if let Some(nz) = pst.nzcv {
                                match &mut merged {
                                    None => merged = Some(nz),
                                    Some(m) => {
                                        if !m.merge(nz) {
                                            ok = false;
                                        }
                                    }
                                }
                            } else {
                                ok = false;
                            }
                        }
                        if rec_ok {
                            if let Some(r) = pst.recipe
                                && r.op != hex_state::FlagOp::None
                                && !uses_cpsr_recipe(r.op)
                                && r.lhs_reg != hex_state::SCRATCH_T0
                                && (!r.uses_rhs_reg() || r.rhs_reg != hex_state::SCRATCH_T1)
                            {
                                match merged_rec {
                                    None => merged_rec = Some(r),
                                    Some(prev) if prev == r => {}
                                    _ => rec_ok = false,
                                }
                            } else {
                                rec_ok = false;
                            }
                        }
                        if cf_ok {
                            if let Some(cf) = pst.cf_known {
                                match merged_cf {
                                    None => merged_cf = Some(cf),
                                    Some(prev) if prev == cf => {}
                                    _ => cf_ok = false,
                                }
                            } else {
                                cf_ok = false;
                            }
                        }
                    }
                    if !ok && !rec_ok && !cf_ok {
                        break;
                    }
                }
                if ok && preds >= 2 && let Some(m) = merged {
                    st.nzcv = Some(m);
                    join_nzcv_state[k] = Some(m);
                }
                if rec_ok && preds >= 2 && let Some(r) = merged_rec {
                    st.recipe = Some(r);
                    st.recipe_prod = NONE_IDX;
                    st.recipe_cpsr_dep = NONE_IDX;
                } else if pass1_iter > 0
                    && saw_back
                    && has_back_edge
                    && enable_recipes
                    && let Some(r) = loop_hdr_rec[k]
                {
                    st.recipe = Some(r);
                    st.recipe_prod = NONE_IDX;
                    st.recipe_cpsr_dep = NONE_IDX;
                }
                if cf_ok && preds >= 2 {
                    st.cf_known = merged_cf;
                } else if pass1_iter > 0 && saw_back && has_back_edge && loop_hdr_cf[k].is_some() {
                    st.cf_known = loop_hdr_cf[k];
                }
            }
        }
        // Start optimistically with incoming NZCV-free, recipe-free & CF-unknown entries; after Pass 2 we
        // also clear any `k` crossed by an active fault/push/exit recipe interval from `< k`.
        clean_entry[k] =
            !span_pinned[k] && st.nzcv.is_none() && st.recipe.is_none() && st.cf_known.is_none();
        cf_known[k] = st.cf_known;
        if t.unsupported == Some(i.ip()) {
            st = FwdState::default();
            continue;
        }
        if let Some(iret) = t.inlined_ret[k] {
            match iret {
                crate::trace::InlinedRet::Unchecked { .. } => {
                    if let Some(r) = st.recipe
                        && (r.lhs_reg == hex_state::RSP as u8
                            || (r.uses_rhs_reg() && r.rhs_reg == hex_state::RSP as u8))
                    {
                        st.recipe = None;
                        st.recipe_prod = NONE_IDX;
                        st.recipe_cpsr_dep = NONE_IDX;
                    }
                }
                crate::trace::InlinedRet::Checked { .. } => {
                    st.nzcv = None;
                    if enable_recipes
                        && let Some(r) = st.recipe
                        && is_sinkable_recipe(r.op)
                        && r.op != hex_state::FlagOp::FpCmp
                        && r.lhs_reg != hex_state::RSP as u8
                        && (!r.uses_rhs_reg() || r.rhs_reg != hex_state::RSP as u8)
                        && r.lhs_reg != hex_state::SCRATCH_T0
                        && (!r.uses_rhs_reg() || r.rhs_reg != hex_state::SCRATCH_T1)
                        && !uses_cpsr_recipe(r.op)
                    {
                        exit_recipes[k] = r;
                        exit_recipe_prod[k] = st.recipe_prod;
                        has_exit_recipe = true;
                        has_any_recipe = true;
                    }
                    if let Some(r) = st.recipe
                        && (r.lhs_reg == hex_state::RSP as u8
                            || (r.uses_rhs_reg() && r.rhs_reg == hex_state::RSP as u8)
                            || r.lhs_reg == hex_state::SCRATCH_T0
                            || (r.uses_rhs_reg() && r.rhs_reg == hex_state::SCRATCH_T1)
                            || uses_cpsr_recipe(r.op))
                    {
                        st.recipe = None;
                        st.recipe_prod = NONE_IDX;
                        st.recipe_cpsr_dep = NONE_IDX;
                    }
                }
            }
            if !linear {
                fall_state[k] = st;
            }
            continue;
        }
        let mut entry_push_ok = true;
        if t.leaf_entry_push[k].is_some() {
            if enable_recipes
                && let Some(r) = st.recipe
                && (!r.uses_rhs_reg() || r.rhs_reg != hex_state::SCRATCH_T1)
            {
                push_recipes[k] = r;
                push_recipe_prod[k] = st.recipe_prod;
                push_cpsr_dep[k] = st.recipe_cpsr_dep;
                has_any_recipe = true;
                has_cpsr_recipe |= is_cpsr_cf_recipe(r.op);
            } else {
                entry_push_ok = false;
            }
            // The push modifies RSP and clobbers T0 (x6) / T1 (x7) before `insns[k]` executes.
            if let Some(r) = st.recipe
                && (r.lhs_reg == hex_state::RSP as u8
                    || (r.uses_rhs_reg() && r.rhs_reg == hex_state::RSP as u8)
                    || r.lhs_reg == hex_state::SCRATCH_T0
                    || (r.uses_rhs_reg() && r.rhs_reg == hex_state::SCRATCH_T1))
            {
                st.recipe = None;
                st.recipe_prod = NONE_IDX;
                st.recipe_cpsr_dep = NONE_IDX;
            }
        }
        // A following x87 expression may need both scratch registers
        // for fault replay. Keep the integer flags live at a control
        // change so no earlier recipe spans that expression.
        if i.mnemonic() == Fldcw {
            st.recipe = None;
            st.recipe_prod = NONE_IDX;
            st.recipe_cpsr_dep = NONE_IDX;
            st.nzcv = None;
        }
        if enable_recipes && faults_arr[k] && !matches!(i.mnemonic(), Div | Idiv | Adcx | Adox) {
            if let Some(r) = st.recipe
                && (!r.uses_rhs_reg()
                    || r.rhs_reg != hex_state::SCRATCH_T1
                    || preserves_t1_before_fault(i))
            {
                fault_recipes[k] = r;
                fault_recipe_prod[k] = st.recipe_prod;
                fault_cpsr_dep[k] = st.recipe_cpsr_dep;
                fault_covered[k] = entry_push_ok;
                has_any_recipe = true;
                has_cpsr_recipe |= is_cpsr_cf_recipe(r.op);
            }
        } else if t.leaf_entry_push[k].is_some() {
            fault_covered[k] = entry_push_ok;
        }
        // Unconditional JMP: sink FlagRecipe into external JMP if a branch occurred since producer!
        if i.is_jmp_short_or_near() {
            if enable_recipes
                && st.branched_since_recipe
                && t.target_of(k).is_none()
                && let Some(r) = st.recipe
                && is_sinkable_recipe(r.op)
            {
                let ext_live = t.exit_live_of(i.near_branch_target());
                if ext_live != 0 {
                    exit_recipes[k] = r;
                    exit_recipe_prod[k] = st.recipe_prod;
                    has_exit_recipe = true;
                    has_any_recipe = true;
                }
            }
            if !linear {
                taken_state[k] = st;
            }
            continue;
        }
        // CALL / RET / indirect JMP: sink FlagRecipe right before the exit transfer ONLY when
        // a conditional branch occurred since the producer (moving lazy stores off the sibling arm!).
        if matches!(i.mnemonic(), Call | Ret | Jmp) {
            if enable_recipes
                && st.branched_since_recipe
                && let Some(r) = st.recipe
                && is_sinkable_recipe(r.op)
            {
                let ext_live = if i.mnemonic() == Call && i.op0_kind() == OpKind::NearBranch64 {
                    t.exit_live_of(i.near_branch_target())
                } else if i.mnemonic() == Call
                    && let Some(tgt) = t.ro_call_target_of(i.ip())
                {
                    t.exit_live_of(tgt)
                } else {
                    ALL
                };
                if ext_live != 0 {
                    exit_recipes[k] = r;
                    exit_recipe_prod[k] = st.recipe_prod;
                    fault_recipes[k] = hex_state::FlagRecipe::NONE;
                    fault_recipe_prod[k] = NONE_IDX;
                    fault_cpsr_dep[k] = NONE_IDX;
                    fault_covered[k] = true;
                    has_exit_recipe = true;
                    has_any_recipe = true;
                }
            }
            continue;
        }
        // Check if this instruction consumes hardware NZCV directly!
        if is_nzcv_consumer(i) {
            if enable_recipes
                && i.is_jcc_short_or_near()
                && let Some(r) = st.recipe
                && is_sinkable_recipe(r.op)
            {
                let inv_fast = t.target_of(k) == Some(k + 1) && t.fall_idx[k].is_none();
                if inv_fast {
                    // Inverted fast-taken epilogue inside inlined leaf: the FALL-THROUGH edge
                    // (`i.next_ip()`) is the cold exit! Refine recipe if JNE/JE implies ZeroConst.
                    let ext_live = t.exit_live_of(i.next_ip());
                    if ext_live != 0 {
                        let cold_r = if st.last_zf_implies_zero_flags && i.mnemonic() == Jne {
                            hex_state::FlagRecipe {
                                op: hex_state::FlagOp::ZeroConst,
                                width: 8,
                                lhs_reg: 0xff,
                                rhs_reg: 0xff,
                                imm: 0,
                            }
                        } else {
                            r
                        };
                        exit_recipes[k] = cold_r;
                        exit_recipe_prod[k] = st.recipe_prod;
                        has_exit_recipe = true;
                        has_any_recipe = true;
                    }
                } else if t.target_of(k).is_none() {
                    let ext_live = t.exit_live_of(i.near_branch_target());
                    if ext_live != 0 {
                        let cold_r = if st.last_zf_implies_zero_flags && i.mnemonic() == Je {
                            hex_state::FlagRecipe {
                                op: hex_state::FlagOp::ZeroConst,
                                width: 8,
                                lhs_reg: 0xff,
                                rhs_reg: 0xff,
                                imm: 0,
                            }
                        } else {
                            r
                        };
                        exit_recipes[k] = cold_r;
                        exit_recipe_prod[k] = st.recipe_prod;
                        has_exit_recipe = true;
                        has_any_recipe = true;
                    }
                } else if t.target_of(k).is_some_and(|j| j > k) {
                    // Forward internal Jcc: sink lazy-flag store onto taken edge so hot
                    // fallthrough stays flag-free when only the taken arm needs flags!
                    exit_recipes[k] = r;
                    exit_recipe_prod[k] = st.recipe_prod;
                    has_exit_recipe = true;
                    has_any_recipe = true;
                } else if t.target_of(k).is_some_and(|j| j <= k)
                    && (t.fall_idx[k] == Some(k + 1) || t.fall_idx[k].is_none())
                    && r.lhs_reg != hex_state::SCRATCH_T0
                    && (!r.uses_rhs_reg() || r.rhs_reg != hex_state::SCRATCH_T1)
                    && (r.op != hex_state::FlagOp::FpCmp
                        || st.nzcv.is_some_and(|nz| nz.fp_cmp))
                {
                    // Backward loop-continue Jcc: sink lazy-flag store onto fall-through so the
                    // hot taken back-edge stays flag-free when the loop head kills flags!
                    fall_recipes[k] = r;
                    fall_recipe_prod[k] = st.recipe_prod;
                    has_exit_recipe = true;
                    has_any_recipe = true;
                }
            }
            let used_nzcv = if let Some(nz) = st.nzcv
                && if nz.fp_cmp {
                    crate::alu::native_fp(i).is_some()
                } else {
                    (!nz.cf_only || meta[k].flags_read as u32 == F::CF)
                        && crate::alu::native(i, nz.sub, nz.keeps_cf).is_some()
                }
            {
                nzcv_consumed[k] = true;
                let needs_sign_or_ovf = (meta[k].flags_read as u32 & (F::SF | F::OF)) != 0;
                for idx in 0..nz.count as usize {
                    let prod = nz.prods[idx] as usize;
                    need_nzcv[prod] = true;
                    nzcv_users[prod] = nzcv_users[prod].saturating_add(1);
                    if needs_sign_or_ovf {
                        nzcv_signed_or_ovf[prod] = true;
                    }
                }
                true
            } else {
                // Reading from RFLAGS via condition_from_rflags clobbers NZCV, T0, and T1!
                st.nzcv = None;
                if let Some(r) = st.recipe
                    && (r.lhs_reg == hex_state::SCRATCH_T0
                        || (r.uses_rhs_reg() && r.rhs_reg == hex_state::SCRATCH_T1)
                        || uses_cpsr_recipe(r.op))
                {
                    st.recipe = None;
                    st.recipe_prod = NONE_IDX;
                    st.recipe_cpsr_dep = NONE_IDX;
                }
                false
            };
            // Compute branch-implied CF on taken vs fall-through edges!
            let mut tk = st;
            let mut fl = st;
            if i.is_jcc_short_or_near() {
                tk.branched_since_recipe = true;
                fl.branched_since_recipe = true;
            }
            match i.mnemonic() {
                Jb => {
                    tk.cf_known = Some(true);
                    fl.cf_known = Some(false);
                }
                Jae => {
                    tk.cf_known = Some(false);
                    fl.cf_known = Some(true);
                }
                Ja => {
                    tk.cf_known = Some(false);
                }
                Jbe => {
                    fl.cf_known = Some(false);
                }
                Je if st.last_was_cmp => {
                    tk.cf_known = Some(false);
                    if st.last_cmp_max_u {
                        fl.cf_known = Some(true);
                    }
                }
                Jne if st.last_was_cmp => {
                    fl.cf_known = Some(false);
                    if st.last_cmp_max_u {
                        tk.cf_known = Some(true);
                    }
                }
                _ => {}
            }
            if enable_recipes && st.last_zf_implies_zero_flags {
                let zc = hex_state::FlagRecipe {
                    op: hex_state::FlagOp::ZeroConst,
                    width: 8,
                    lhs_reg: 0xff,
                    rhs_reg: 0xff,
                    imm: 0,
                };
                match i.mnemonic() {
                    Je => {
                        tk.recipe = Some(zc);
                        tk.recipe_prod = k as u16;
                        tk.recipe_cpsr_dep = NONE_IDX;
                    }
                    Jne => {
                        fl.recipe = Some(zc);
                        fl.recipe_prod = k as u16;
                        fl.recipe_cpsr_dep = NONE_IDX;
                    }
                    _ => {}
                }
            }
            // Carry hardware NZCV onto BOTH taken and fall-through targets when `used_nzcv`:
            // if a target consumes it, `nzcv_users[prod] >= 2` disables CBZ/TBZ fusion automatically!
            if i.is_jcc_short_or_near() && !used_nzcv {
                tk.nzcv = None;
                fl.nzcv = None;
            }
            if let Some(r) = fl.recipe
                && ((r.lhs_reg == hex_state::SCRATCH_T0 && !i.is_jcc_short_or_near())
                    || (r.uses_rhs_reg()
                        && r.rhs_reg == hex_state::SCRATCH_T1
                        && !i.is_jcc_short_or_near())
                    || (r.lhs_reg < 16 && clobbers_gpr_bits_meta(i, meta[k], r.lhs_reg, r.width))
                    || (r.uses_rhs_reg()
                        && r.rhs_reg < 16
                        && clobbers_gpr_bits_meta(i, meta[k], r.rhs_reg, r.width)))
            {
                fl.recipe = None;
                fl.recipe_prod = NONE_IDX;
                fl.recipe_cpsr_dep = NONE_IDX;
            }
            if !linear {
                if t.target_idx[k].is_some() {
                    taken_state[k] = tk;
                }
                if t.fall_idx[k].is_some_and(|f| f != k + 1 || unique_pred[f] != Some((k as u16, false))) {
                    fall_state[k] = fl;
                }
            }
            st = fl;
            continue;
        }
        // Check 32/64-bit ADC/SBB consuming hardware CF directly (when not writing flags)!
        if matches!(i.mnemonic(), Adc | Sbb)
            && matches!(hex_spell::width(i, 0), 32 | 64)
            && !i.has_lock_prefix()
        {
            if let Some(nz) = st.nzcv
                && !nz.keeps_cf
                && !nz.fp_cmp
            {
                nzcv_consumed[k] = true;
                for idx in 0..nz.count as usize {
                    let prod = nz.prods[idx] as usize;
                    need_nzcv[prod] = true;
                    nzcv_users[prod] = nzcv_users[prod].saturating_add(1);
                }
            }
            st = FwdState {
                cf_stale: true,
                ..FwdState::default()
            };
            if !linear && t.fall_idx[k].is_some_and(|f| f != k + 1 || unique_pred[f] != Some((k as u16, false))) {
                fall_state[k] = st;
            }
            continue;
        }
        if meta[k].flags_write != 0 {
            let writes_cf = (meta[k].flags_write as u32 & F::CF) != 0;
            // Record incoming NZCV for register INC/DEC so Pass 2 can upgrade the CF producer
            // to set hardware NZCV instead of calling `hex_v2_flush_cf`!
            if matches!(i.mnemonic(), Inc | Dec)
                && i.op0_kind() == OpKind::Register
                && !i.has_lock_prefix()
                && st.cf_known.is_none()
                && let Some(nz) = st.nzcv
                && !nz.keeps_cf
                && !nz.fp_cmp
            {
                inc_cf_nzcv[k] = Some(nz);
                has_inc_cf_nzcv = true;
            }
            let rec = if enable_recipes {
                make_flag_recipe(
                    i,
                    !st.cf_stale,
                    st.cf_known,
                    st.nzcv.and_then(NzcvState::single_prod),
                )
            } else {
                None
            };
            st.recipe = rec.map(|(r, _)| r);
            st.recipe_prod = if rec.is_some() { k as u16 } else { NONE_IDX };
            st.recipe_cpsr_dep = rec.and_then(|(_, dep)| dep).map_or(NONE_IDX, |d| d as u16);
            st.branched_since_recipe = false;
            st.last_zf_implies_zero_flags =
                matches!(i.mnemonic(), Cmp | Sub | And | Or | Xor | Test);
            if writes_cf {
                st.cf_stale = true;
                st.last_was_cmp = matches!(i.mnemonic(), Cmp | Sub);
                let w = hex_spell::width(i, 0);
                let max_u = if matches!(w, 8 | 16 | 32) {
                    (1u64 << w) - 1
                } else {
                    u64::MAX
                };
                st.last_cmp_max_u = i.mnemonic() == Cmp
                    && matches!(w, 8 | 16 | 32 | 64)
                    && matches!(i.try_immediate(1), Ok(v) if (v & max_u) == max_u);
                st.cf_known = if matches!(i.mnemonic(), And | Or | Xor | Test) {
                    Some(false)
                } else if i.mnemonic() == Cmp
                    && matches!(w, 8 | 16 | 32 | 64)
                    && matches!(i.try_immediate(1), Ok(v) if (v & max_u) == 0)
                {
                    Some(false)
                } else {
                    None
                };
            } else {
                st.last_was_cmp = false;
                st.last_cmp_max_u = false;
            }
            st.nzcv = is_nzcv_producer(i)
                .map(|(sub, keeps_cf, cf_only, fp_cmp)| NzcvState::single(k, sub, keeps_cf, cf_only, fp_cmp));
        } else {
            let keep_nzcv = preserves_nzcv_in_v2(i, fast_fp);
            if !keep_nzcv {
                st.nzcv = None;
            }
            if let Some(r) = st.recipe {
                // Preserve `CMP r32/r64, imm` across `LEA r, [r + disp]` (delta in `-128..=127`)
                // via `FlagOp::CmpImmAdj` (`lhs_orig = r - delta`), eliminating hot loop lazy stores!
                let lea_adj = if matches!(r.op, hex_state::FlagOp::Cmp | hex_state::FlagOp::CmpImmAdj)
                    && (r.op == hex_state::FlagOp::CmpImmAdj || r.rhs_reg == 0xff)
                    && matches!(r.width, 32 | 64)
                    && r.lhs_reg < 16
                    && i.mnemonic() == Lea
                    && i.op0_kind() == OpKind::Register
                    && i.segment_prefix() == iced_x86::Register::None
                    && i.memory_index() == iced_x86::Register::None
                    && !i.is_ip_rel_memory_operand()
                    && i.memory_base().is_gpr()
                    && !i.memory_base().is_gpr32()
                    && i.op0_register().full_register() == i.memory_base().full_register()
                    && i.op0_register().full_register().number() as u8 == r.lhs_reg
                    && hex_spell::width(i, 0) >= r.width as u32
                {
                    let prev_delta = if r.op == hex_state::FlagOp::CmpImmAdj {
                        (r.rhs_reg as i8) as i64
                    } else {
                        0i64
                    };
                    let disp = i.memory_displacement64() as i64;
                    prev_delta.checked_add(disp).filter(|&d| (-128..=127).contains(&d))
                } else {
                    None
                };
                if let Some(new_delta) = lea_adj {
                    st.recipe = Some(if new_delta == 0 {
                        hex_state::FlagRecipe {
                            op: hex_state::FlagOp::Cmp,
                            rhs_reg: 0xff,
                            ..r
                        }
                    } else {
                        hex_state::FlagRecipe {
                            op: hex_state::FlagOp::CmpImmAdj,
                            rhs_reg: (new_delta as i8) as u8,
                            ..r
                        }
                    });
                } else if (r.lhs_reg == hex_state::SCRATCH_T0 && !preserves_t0_in_v2(i))
                    || (r.uses_rhs_reg()
                        && r.rhs_reg == hex_state::SCRATCH_T1
                        && !preserves_t1_after(i))
                    || (uses_cpsr_recipe(r.op) && !keep_nzcv)
                    || (r.lhs_reg < 16 && clobbers_gpr_bits_meta(i, meta[k], r.lhs_reg, r.width))
                    || (r.uses_rhs_reg()
                        && r.rhs_reg < 16
                        && clobbers_gpr_bits_meta(i, meta[k], r.rhs_reg, r.width))
                {
                    st.recipe = None;
                    st.recipe_prod = NONE_IDX;
                    st.recipe_cpsr_dep = NONE_IDX;
                }
            }
        }
        if !linear && t.fall_idx[k].is_some_and(|f| f != k + 1 || unique_pred[f] != Some((k as u16, false))) {
            fall_state[k] = st;
        }
    }
    if has_back_edge {
        if pass1_iter == 0 {
            let mut found = false;
            for k in 1..n {
                if unique_pred[k].is_some() {
                    continue;
                }
                let mut saw_back = false;
                let mut preds = 0usize;
                let mut rec_ok = enable_recipes;
                let mut merged_rec: Option<hex_state::FlagRecipe> = None;
                let mut cf_ok = true;
                let mut merged_cf: Option<bool> = None;
                for p in 0..n {
                    for (edge_matches, pst) in [
                        (t.fall_idx[p] == Some(k), &fall_state[p]),
                        (t.target_idx[p] == Some(k), &taken_state[p]),
                    ] {
                        if !edge_matches {
                            continue;
                        }
                        if p >= k {
                            saw_back = true;
                        }
                        preds += 1;
                        if rec_ok {
                            if let Some(r) = pst.recipe
                                && r.op != hex_state::FlagOp::None
                                && !uses_cpsr_recipe(r.op)
                                && r.lhs_reg != hex_state::SCRATCH_T0
                                && (!r.uses_rhs_reg() || r.rhs_reg != hex_state::SCRATCH_T1)
                            {
                                match merged_rec {
                                    None => merged_rec = Some(r),
                                    Some(prev) if prev == r => {}
                                    _ => rec_ok = false,
                                }
                            } else {
                                rec_ok = false;
                            }
                        }
                        if cf_ok {
                            if let Some(cf) = pst.cf_known {
                                match merged_cf {
                                    None => merged_cf = Some(cf),
                                    Some(prev) if prev == cf => {}
                                    _ => cf_ok = false,
                                }
                            } else {
                                cf_ok = false;
                            }
                        }
                    }
                    if !rec_ok && !cf_ok {
                        break;
                    }
                }
                if saw_back && preds >= 2 {
                    if rec_ok && let Some(r) = merged_rec {
                        loop_hdr_rec[k] = Some(r);
                        found = true;
                    }
                    if cf_ok && let Some(cf) = merged_cf {
                        loop_hdr_cf[k] = Some(cf);
                        found = true;
                    }
                }
            }
            if cf_bridge_inc_idx.is_some() {
                let mut sub_opt: Option<bool> = None;
                let mut ok = true;
                for kb in 0..n {
                    if t.target_idx[kb] != Some(0) {
                        continue;
                    }
                    if let Some(nz) = taken_state[kb].nzcv
                        && !nz.keeps_cf
                        && !nz.fp_cmp
                        && nz.count > 0
                    {
                        match sub_opt {
                            None => sub_opt = Some(nz.sub),
                            Some(prev) if prev == nz.sub => {}
                            _ => {
                                ok = false;
                                break;
                            }
                        }
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok && let Some(sub) = sub_opt {
                    loop_hdr_cf_bridge = Some(sub);
                    found = true;
                }
            }
            if found {
                pass1_iter = 1;
                continue 'pass1;
            }
        } else {
            // Fixpoint soundness verification: every seeded loop header MUST still have all
            // predecessors (forward and backedge) agreeing on its seeded recipe / CF value!
            let mut broke = false;
            if let Some(want_sub) = loop_hdr_cf_bridge {
                let mut ok = true;
                for kb in 0..n {
                    if t.target_idx[kb] != Some(0) {
                        continue;
                    }
                    if !(taken_state[kb].nzcv.is_some_and(|nz| {
                        !nz.keeps_cf && !nz.fp_cmp && nz.sub == want_sub && nz.count > 0
                    })) {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    loop_hdr_cf_bridge = None;
                    broke = true;
                }
            }
            for k in 1..n {
                let want_rec = if enable_recipes { loop_hdr_rec[k] } else { None };
                let want_cf = loop_hdr_cf[k];
                if want_rec.is_none() && want_cf.is_none() {
                    continue;
                }
                let mut rec_valid = want_rec.is_some();
                let mut cf_valid = want_cf.is_some();
                for p in 0..n {
                    for (edge_matches, pst) in [
                        (t.fall_idx[p] == Some(k), &fall_state[p]),
                        (t.target_idx[p] == Some(k), &taken_state[p]),
                    ] {
                        if !edge_matches {
                            continue;
                        }
                        if rec_valid && pst.recipe != want_rec {
                            rec_valid = false;
                        }
                        if cf_valid && pst.cf_known != want_cf {
                            cf_valid = false;
                        }
                    }
                }
                if want_rec.is_some() && !rec_valid {
                    loop_hdr_rec[k] = None;
                    broke = true;
                }
                if want_cf.is_some() && !cf_valid {
                    loop_hdr_cf[k] = None;
                    broke = true;
                }
            }
            if broke {
                if pass1_iter >= 2 {
                    if enable_recipes {
                        loop_hdr_rec.fill(None);
                    }
                    loop_hdr_cf.fill(None);
                    loop_hdr_cf_bridge = None;
                }
                pass1_iter = pass1_iter.saturating_add(1);
                continue 'pass1;
            }
        }
    }
    break 'pass1;
    }

    // If `loop_hdr_cf_bridge` succeeded, ensure every backedge producer keeps hardware NZCV
    // live (preventing `cbz`/`cbnz` fusion on backedges) and pin `1..=inc_idx` against alt-entry.
    if loop_hdr_cf_bridge.is_some() {
        if let Some(inc_idx) = cf_bridge_inc_idx
            && inc_cf_nzcv[inc_idx].is_some()
        {
            for kb in 0..n {
                if t.target_idx[kb] != Some(0) {
                    continue;
                }
                if let Some(nz) = taken_state[kb].nzcv {
                    for &p in &nz.prods[..nz.count as usize] {
                        if p != NONE_IDX {
                            let pi = p as usize;
                            need_nzcv[pi] = true;
                            nzcv_users[pi] = nzcv_users[pi].saturating_add(1);
                            cpsr_cf_needed[pi] = true;
                        }
                    }
                }
            }
            for c in &mut clean_entry[1..=inc_idx] {
                *c = false;
            }
        } else {
            loop_hdr_cf_bridge = None;
        }
    }

    // Validate CpsrC fault recipes (skipped for ~99% of traces):
    if has_cpsr_recipe {
        for k in 0..n {
            if is_cpsr_cf_recipe(fault_recipes[k].op) {
                let inc_prod = fault_recipe_prod[k];
                if inc_prod != NONE_IDX && need_nzcv[inc_prod as usize] {
                    fault_recipes[k] = hex_state::FlagRecipe::NONE;
                    fault_covered[k] = false;
                } else if fault_cpsr_dep[k] != NONE_IDX {
                    let cf_prod = fault_cpsr_dep[k] as usize;
                    need_nzcv[cf_prod] = true;
                    cpsr_cf_needed[cf_prod] = true;
                }
            }
            if is_cpsr_cf_recipe(push_recipes[k].op) {
                let inc_prod = push_recipe_prod[k];
                if inc_prod != NONE_IDX && need_nzcv[inc_prod as usize] {
                    push_recipes[k] = hex_state::FlagRecipe::NONE;
                    fault_covered[k] = false;
                } else if push_cpsr_dep[k] != NONE_IDX {
                    let cf_prod = push_cpsr_dep[k] as usize;
                    need_nzcv[cf_prod] = true;
                    cpsr_cf_needed[cf_prod] = true;
                }
            }
        }
    }

    // Pass 2: backward liveness for GuestState.rflags materialisation.
    // Fast scalar sweep for linear traces (~70% of compiles): zero `mem_in` array!

    // Loop-Header Fault Peeling (`loop_peel_len in 1..=4`):
    // When a self-loop targets `k = 0` and a straight-line prefix `0..=kill_idx` (length <= 4)
    // contains faulting memory op(s) before all flags are killed at `kill_idx`, peeling
    // `0..=last_fault` into a 1-time entry copy lets all hot backedges land on a reentry copy
    // that is EITHER proven non-faulting (loop-invariant `[rsp+disp]` for `L = 1`) OR covered
    // by the backedge's `FlagRecipe` (including `CmpImmAdj` and `DecT2Cf`/`IncT2Cf`) — eliminating
    // lazy-flag stores from the loop-closing `CMP/DEC + Jcc` with zero extra loop branches!
    let mut loop_peel_len: u8 = 0;
    let mut loop_peel_recipe = hex_state::FlagRecipe::NONE;
    let mut loop_peel_rsp_safe = false;
    let mut dec_t2_idx: Option<u16> = None;
    let is_peel_op_ok = |idx: usize, ins: &I| -> bool {
        ins.flow_control() == iced_x86::FlowControl::Next
            && !meta[idx].is_string()
            && !meta[idx].is_stack()
            && !ins.has_lock_prefix()
            && meta[idx].flags_read == 0
            && matches!(
                ins.mnemonic(),
                Mov | Movzx
                    | Movsx
                    | Movsxd
                    | Lea
                    | Cmp
                    | Test
                    | Movaps
                    | Movapd
                    | Movups
                    | Movupd
                    | Movdqa
                    | Movdqu
                    | Movss
                    | Movsd
                    | Xor
                    | Add
                    | Sub
                    | Or
                    | And
            )
    };
    if allow_loop_peel
        && enable_recipes
        && has_back_edge
        && n >= 4
        && !(0..n).any(|p| t.fall_idx[p] == Some(0))
    {
        // Scan straight-line prefix `0..n.min(4)` to find the first all-flag killer `kill_idx`
        // and the last faulting instruction `last_fault <= kill_idx`.
        let mut peel_cand: Option<(usize, usize)> = None; // (last_fault, kill_idx)
        let mut last_fault: Option<usize> = None;
        let lim = n.min(4);
        for m in 0..lim {
            let im = &t.insns[m];
            if (m > 0
                && (t.fall_idx[m - 1] != Some(m) || unique_pred[m] != Some(((m - 1) as u16, false))))
                || t.unsupported == Some(im.ip())
                || t.leaf_entry_push[m].is_some()
                || t.inlined_ret[m].is_some()
                || !is_peel_op_ok(m, im)
            {
                break;
            }
            if faults_arr[m] {
                last_fault = Some(m);
            }
            if meta[m].flags_kill as u32 == ALL {
                if let Some(lf) = last_fault {
                    // For single-insn `k = 0` killer (`m == 0`), preserve original `!need_nzcv[0]` guard
                    // unless `m > 0` where `m == lf` joins `NZCV` cleanly right before `m + 1`.
                    if m > 0 || !need_nzcv[0] {
                        peel_cand = Some((lf, m));
                    }
                }
                break;
            }
            if meta[m].flags_write != 0 {
                break;
            }
        }
        if let Some((lf, _kill_idx)) = peel_cand {
            let cand_len = lf + 1;
            let mut back_cnt = 0usize;
            let mut sole_back: usize = 0;
            let mut common_rec: Option<hex_state::FlagRecipe> = None;
            let mut rec_ok = true;
            for kb in 0..n {
                if t.target_idx[kb] != Some(0) {
                    continue;
                }
                back_cnt += 1;
                sole_back = kb;
                if let Some(r) = taken_state[kb].recipe
                    && is_sinkable_recipe(r.op)
                    && r.op != hex_state::FlagOp::FpCmp
                    && r.lhs_reg != hex_state::SCRATCH_T0
                    && (!r.uses_rhs_reg() || r.rhs_reg != hex_state::SCRATCH_T1)
                    && !uses_cpsr_recipe(r.op)
                {
                    match common_rec {
                        None => common_rec = Some(r),
                        Some(prev) if prev == r => {}
                        _ => rec_ok = false,
                    }
                } else {
                    rec_ok = false;
                }
            }
            if back_cnt > 0 {
                // Check Loop-Invariant `[rsp + disp]` Re-Entry Theorem (works even without a recipe!).
                let i0 = &t.insns[0];
                let m0 = i0.mnemonic();
                let sz0 = (i0.memory_size().size() as i64).max(1);
                let disp0 = i0.memory_displacement64() as i64;
                let is_aligned_vex0 = matches!(
                    m0,
                    Vmovaps | Vmovapd | Vmovdqa | Vmovntdq | Vmovntps | Vmovntpd | Vmovntdqa
                );
                let needs_a32 = is_aligned_vex0 && sz0 > 16;
                let needs_a16 = matches!(
                    m0,
                    Movaps | Movapd | Movdqa | Movntdq | Movntps | Movntpd | Movntdqa
                ) || (is_aligned_vex0 && sz0 <= 16);
                let no_align = !may_align_fault
                    || sz0 <= 1
                    || sz0 >= 16
                    || !rsp_escaped.first().copied().unwrap_or(true);
                let plain_rsp0 = cand_len == 1
                    && faults_arr[0]
                    && i0.memory_base() == iced_x86::Register::RSP
                    && i0.memory_index() == iced_x86::Register::None
                    && i0.segment_prefix() == iced_x86::Register::None
                    && !is_atomic_mem(i0)
                    && !crate::v2::x87_waits(m0)
                    && !crate::v2::handles_mmx(i0)
                    && !matches!(
                        m0,
                        Div | Idiv
                            | Ldmxcsr
                            | Vldmxcsr
                            | Fxrstor
                            | Fxrstor64
                            | Xrstor
                            | Xrstor64
                            | Xrstors
                            | Xrstors64
                    )
                    && !needs_a32
                    && (!needs_a16 || (disp0 & 15) == 0)
                    && no_align;
                let rsp_invariant = plain_rsp0
                    && !(0..n).any(|idx| {
                        meta[idx].is_stack()
                            || meta[idx].clobbers_gpr(hex_state::RSP as u8)
                            || t.leaf_entry_push[idx].is_some()
                            || t.inlined_ret[idx].is_some()
                            || matches!(t.insns[idx].mnemonic(), Call | Ret | Leave | Enter)
                    });
                let rec_survives_peel = |r: hex_state::FlagRecipe| -> bool {
                    // None of `0..(cand_len - 1)` may clobber any register read by `r`
                    // (instruction `cand_len - 1` itself faults before writing any GPR!).
                    !(0..(cand_len - 1)).any(|m| {
                        let im = &t.insns[m];
                        (r.lhs_reg < 16 && clobbers_gpr_bits_meta(im, meta[m], r.lhs_reg, r.width))
                            || (r.uses_rhs_reg()
                                && r.rhs_reg < 16
                                && clobbers_gpr_bits_meta(im, meta[m], r.rhs_reg, r.width))
                    })
                };
                if rsp_invariant {
                    loop_peel_len = 1;
                    loop_peel_rsp_safe = true;
                } else if rec_ok && let Some(r) = common_rec && rec_survives_peel(r) {
                    loop_peel_len = cand_len as u8;
                    loop_peel_recipe = r;
                } else if allow_dec_t2 && back_cnt == 1 && sole_back > cand_len {
                    // Deferred `DEC`/`INC` Saved-CF Loop (`DecT2Cf`/`IncT2Cf`):
                    // Single backedge `dec/inc r32/r64; jcc 0` where incoming CF comes from
                    // live hardware NZCV (`inc_cf_nzcv[dec_idx]`) — save CF into `x9[0]`
                    // (`cset x9, lo/hs`), peel `0..cand_len` with `DecT2Cf`/`IncT2Cf`, and
                    // sink lazy-flag materialization ONCE onto `fall_recipes[sole_back]`!
                    let jcc_idx = sole_back;
                    let dec_idx = jcc_idx - 1;
                    let idec = &t.insns[dec_idx];
                    let ijcc = &t.insns[jcc_idx];
                    let dw = hex_spell::width(idec, 0);
                    if matches!(idec.mnemonic(), Dec | Inc)
                        && idec.op0_kind() == OpKind::Register
                        && matches!(dw, 32 | 64)
                        && !idec.has_lock_prefix()
                        && t.fall_idx[dec_idx] == Some(jcc_idx)
                        && unique_pred[jcc_idx] == Some((dec_idx as u16, false))
                        && ijcc.is_jcc_short_or_near()
                        && nzcv_consumed[jcc_idx]
                        && need_nzcv[dec_idx]
                        && cf_known[dec_idx].is_none()
                        && inc_cf_nzcv[dec_idx].is_some()
                        && t.leaf_entry_push[dec_idx].is_none()
                        && t.inlined_ret[dec_idx].is_none()
                        && t.leaf_entry_push[jcc_idx].is_none()
                        && t.inlined_ret[jcc_idx].is_none()
                        && fall_recipes[jcc_idx].op == hex_state::FlagOp::None
                        && !(t.target_of(jcc_idx) == Some(jcc_idx + 1) && t.fall_idx[jcc_idx].is_none())
                    {
                        let r_cnt = idec.op0_register().full_register().number() as u8;
                        let op = if idec.mnemonic() == Dec {
                            hex_state::FlagOp::DecT2Cf
                        } else {
                            hex_state::FlagOp::IncT2Cf
                        };
                        let rec = hex_state::FlagRecipe {
                            op,
                            width: dw as u8,
                            lhs_reg: r_cnt,
                            rhs_reg: 0xff,
                            imm: 0,
                        };
                        if rec_survives_peel(rec) {
                            loop_peel_len = cand_len as u8;
                            loop_peel_recipe = rec;
                            dec_t2_idx = Some(dec_idx as u16);
                            fall_recipes[jcc_idx] = rec;
                            fall_recipe_prod[jcc_idx] = dec_idx as u16;
                            has_exit_recipe = true;
                            has_any_recipe = true;
                        }
                    }
                }
            }
        }
    }

    reset_vec(&mut sc.mem_in, if linear { 0 } else { n }, 0);
    let mem_in = &mut sc.mem_in;
    reset_vec(&mut out_live.mem_out, n, 0);
    let mem_out = &mut out_live.mem_out;
    let has_exit_live = !t.exit_live.is_empty();
    'pass2: loop {
        if linear {
            let mut next_in = 0u32;
            for (k, i) in t.insns.iter().enumerate().rev() {
                let ext_live = |ip: u64| if has_exit_live { t.exit_live_of(ip) } else { ALL };
                let fall_live = |ext_ip: u64| {
                    if t.fall_idx[k].is_some() {
                        next_in
                    } else {
                        ext_live(ext_ip)
                    }
                };
                let out = if let Some(iret) = t.inlined_ret[k] {
                    match iret {
                        crate::trace::InlinedRet::Unchecked { ret_ip, .. } => fall_live(ret_ip),
                        crate::trace::InlinedRet::Checked { ret_ip } => {
                            if exit_recipes[k].op != hex_state::FlagOp::None {
                                fall_live(ret_ip)
                            } else {
                                ALL
                            }
                        }
                    }
                } else if i.is_jmp_short_or_near() {
                    if exit_recipes[k].op != hex_state::FlagOp::None {
                        0
                    } else {
                        ext_live(i.near_branch_target())
                    }
                } else if conditional(i) {
                    let inv_fast = t.target_of(k) == Some(k + 1) && t.fall_idx[k].is_none();
                    if inv_fast {
                        let fall = if exit_recipes[k].op != hex_state::FlagOp::None {
                            0
                        } else {
                            ext_live(i.next_ip())
                        };
                        next_in | fall
                    } else {
                        let taken = if exit_recipes[k].op != hex_state::FlagOp::None {
                            0
                        } else {
                            ext_live(i.near_branch_target())
                        };
                        taken | fall_live(i.next_ip())
                    }
                } else if i.mnemonic() == Call && i.op0_kind() == OpKind::NearBranch64 {
                    if exit_recipes[k].op != hex_state::FlagOp::None {
                        0
                    } else {
                        ext_live(i.near_branch_target())
                    }
                } else if i.mnemonic() == Call
                    && let Some(tgt) = t.ro_call_target_of(i.ip())
                {
                    if exit_recipes[k].op != hex_state::FlagOp::None {
                        0
                    } else {
                        ext_live(tgt)
                    }
                } else if i.mnemonic() == Jmp
                    && let Some(sw_flags) = t.ro_switch_exit_flags(k)
                {
                    if exit_recipes[k].op != hex_state::FlagOp::None {
                        0
                    } else {
                        sw_flags
                    }
                } else if matches!(i.mnemonic(), Call | Ret | Jmp)
                    && exit_recipes[k].op != hex_state::FlagOp::None
                {
                    0
                } else if t.unsupported == Some(i.ip())
                    || i.flow_control() != iced_x86::FlowControl::Next
                {
                    ALL
                } else {
                    fall_live(i.next_ip())
                };
                mem_out[k] = out;
                let reads = if nzcv_consumed[k] || t.inlined_ret[k].is_some() {
                    0
                } else {
                    meta[k].flags_read as u32
                };
                let faults =
                    (faults_arr[k] && t.inlined_ret[k].is_none()) || t.leaf_entry_push[k].is_some();
                let fault_need = if !faults {
                    0
                } else if !fault_covered[k] {
                    ALL
                } else if fault_recipes[k].op == hex_state::FlagOp::Bt
                    || push_recipes[k].op == hex_state::FlagOp::Bt
                {
                    ALL & !F::CF
                } else if matches!(fault_recipes[k].op, hex_state::FlagOp::Rol | hex_state::FlagOp::Ror)
                    || matches!(push_recipes[k].op, hex_state::FlagOp::Rol | hex_state::FlagOp::Ror)
                {
                    ALL & !(F::CF | F::OF)
                } else {
                    0
                };
                let eff_kills = if matches!(i.mnemonic(), Inc | Dec)
                    && i.op0_kind() == OpKind::Register
                    && !i.has_lock_prefix()
                    && !faults
                    && (out & meta[k].flags_write as u32) != 0
                    && (out & F::CF) != 0
                    && (cf_known[k].is_some() || inc_cf_nzcv[k].is_some())
                {
                    ALL
                } else {
                    meta[k].flags_kill as u32
                };
                next_in = if t.unsupported == Some(i.ip()) {
                    ALL
                } else {
                    (out & !eff_kills) | reads | fault_need
                };
            }
        } else {
            loop {
                let mut changed = false;
                for (k, i) in t.insns.iter().enumerate().rev() {
                    let ext_live = |ip: u64| if has_exit_live { t.exit_live_of(ip) } else { ALL };
                    let edge = |target: Option<usize>, ext_ip: u64| {
                        target.map_or_else(|| ext_live(ext_ip), |j| mem_in[j])
                    };
                    let out = if let Some(iret) = t.inlined_ret[k] {
                        match iret {
                            crate::trace::InlinedRet::Unchecked { ret_ip, .. } => {
                                edge(t.fall_idx[k], ret_ip)
                            }
                            crate::trace::InlinedRet::Checked { ret_ip } => {
                                if exit_recipes[k].op != hex_state::FlagOp::None {
                                    edge(t.fall_idx[k], ret_ip)
                                } else {
                                    ALL
                                }
                            }
                        }
                    } else if i.is_jmp_short_or_near() {
                        if exit_recipes[k].op != hex_state::FlagOp::None {
                            0
                        } else {
                            edge(t.target_of(k), i.near_branch_target())
                        }
                    } else if conditional(i) {
                        let inv_fast = t.target_of(k) == Some(k + 1) && t.fall_idx[k].is_none();
                        if inv_fast {
                            let fall = if exit_recipes[k].op != hex_state::FlagOp::None {
                                0
                            } else {
                                ext_live(i.next_ip())
                            };
                            edge(t.target_of(k), i.near_branch_target()) | fall
                        } else {
                            let taken = if exit_recipes[k].op != hex_state::FlagOp::None {
                                0
                            } else {
                                edge(t.target_of(k), i.near_branch_target())
                            };
                            let fall = if fall_recipes[k].op != hex_state::FlagOp::None {
                                0
                            } else {
                                edge(t.next(k), i.next_ip())
                            };
                            taken | fall
                        }
                    } else if i.mnemonic() == Call && i.op0_kind() == OpKind::NearBranch64 {
                        if exit_recipes[k].op != hex_state::FlagOp::None {
                            0
                        } else {
                            ext_live(i.near_branch_target())
                        }
                    } else if i.mnemonic() == Call
                        && let Some(tgt) = t.ro_call_target_of(i.ip())
                    {
                        if exit_recipes[k].op != hex_state::FlagOp::None {
                            0
                        } else {
                            ext_live(tgt)
                        }
                    } else if i.mnemonic() == Jmp
                        && let Some(sw_flags) = t.ro_switch_exit_flags(k)
                    {
                        if exit_recipes[k].op != hex_state::FlagOp::None {
                            0
                        } else {
                            sw_flags
                        }
                    } else if matches!(i.mnemonic(), Call | Ret | Jmp)
                        && exit_recipes[k].op != hex_state::FlagOp::None
                    {
                        0
                    } else if t.unsupported == Some(i.ip())
                        || i.flow_control() != iced_x86::FlowControl::Next
                    {
                        ALL
                    } else {
                        edge(t.next(k), i.next_ip())
                    };
                    mem_out[k] = out;
                    let reads = if nzcv_consumed[k] || t.inlined_ret[k].is_some() {
                        0
                    } else {
                        meta[k].flags_read as u32
                    };
                    let faults =
                        (faults_arr[k] && t.inlined_ret[k].is_none()) || t.leaf_entry_push[k].is_some();
                    let fault_need = if !faults || k < loop_peel_len as usize {
                        0
                    } else if !fault_covered[k] {
                        ALL
                    } else if fault_recipes[k].op == hex_state::FlagOp::Bt
                        || push_recipes[k].op == hex_state::FlagOp::Bt
                    {
                        ALL & !F::CF
                    } else if matches!(
                        fault_recipes[k].op,
                        hex_state::FlagOp::Rol | hex_state::FlagOp::Ror
                    ) || matches!(
                        push_recipes[k].op,
                        hex_state::FlagOp::Rol | hex_state::FlagOp::Ror
                    ) {
                        ALL & !(F::CF | F::OF)
                    } else {
                        0
                    };
                    let eff_kills = if dec_t2_idx == Some(k as u16)
                        || (matches!(i.mnemonic(), Inc | Dec)
                            && i.op0_kind() == OpKind::Register
                            && !i.has_lock_prefix()
                            && !faults
                            && (out & meta[k].flags_write as u32) != 0
                            && (out & F::CF) != 0
                            && (cf_known[k].is_some() || inc_cf_nzcv[k].is_some()))
                    {
                        ALL
                    } else {
                        meta[k].flags_kill as u32
                    };
                    let input = if t.unsupported == Some(i.ip()) {
                        ALL
                    } else {
                        (out & !eff_kills) | reads | fault_need
                    };
                    changed |= mem_in[k] != input;
                    mem_in[k] = input;
                }
                if !changed || !has_back_edge {
                    break;
                }
            }
        }
        // Safety check: ADC/SBB only uses the direct NZCV path when `mem_out[k] & writes(i) == 0`.
        if !has_adc_sbb_mem_inc_dec {
            break 'pass2;
        }
        let mut need_rerun = false;
        for (k, i) in t.insns.iter().enumerate() {
            let m = i.mnemonic();
            if matches!(m, Adc | Sbb)
                && (mem_out[k] & meta[k].flags_write as u32) != 0
                && nzcv_consumed[k]
            {
                nzcv_consumed[k] = false;
                need_rerun = true;
            }
            if matches!(m, Inc | Dec)
                && i.op0_kind() == OpKind::Memory
                && (mem_out[k] & meta[k].flags_write as u32) != 0
            {
                let k16 = k as u16;
                for m_idx in 0..n {
                    if fault_recipe_prod[m_idx] == k16 {
                        fault_recipes[m_idx] = hex_state::FlagRecipe::NONE;
                    }
                    if push_recipe_prod[m_idx] == k16 {
                        push_recipes[m_idx] = hex_state::FlagRecipe::NONE;
                    }
                }
            }
        }
        if !need_rerun {
            break 'pass2;
        }
    }

    // Upgrade CF producers for register INC/DEC whose CF is live (eliminates `hex_v2_flush_cf`!).
    if has_inc_cf_nzcv {
        for k in 0..n {
            if let Some(nz) = inc_cf_nzcv[k]
                && (dec_t2_idx == Some(k as u16)
                    || ((mem_out[k] & meta[k].flags_write as u32) != 0 && (mem_out[k] & F::CF) != 0))
            {
                for idx in 0..nz.count as usize {
                    let prod = nz.prods[idx] as usize;
                    need_nzcv[prod] = true;
                    cpsr_cf_needed[prod] = true;
                    nzcv_users[prod] = nzcv_users[prod].saturating_add(1);
                }
            }
        }
    }

    // Prune redundant exit_recipes when the target doesn't actually need flags OR
    // when the producer already materialized lazy flags on the hot path!
    if has_exit_recipe {
        for k in 0..n {
            if exit_recipes[k].op == hex_state::FlagOp::None {
                continue;
            }
            if !linear
                && !(t.target_of(k) == Some(k + 1) && t.fall_idx[k].is_none())
                && let Some(j) = t.target_of(k)
                && mem_in[j] == 0
            {
                exit_recipes[k] = hex_state::FlagRecipe::NONE;
                continue;
            }
            let prod = exit_recipe_prod[k];
            if prod != NONE_IDX && (mem_out[prod as usize] & meta[prod as usize].flags_write as u32) != 0
            {
                exit_recipes[k] = hex_state::FlagRecipe::NONE;
            }
        }
        for k in 0..n {
            if fall_recipes[k].op == hex_state::FlagOp::None {
                continue;
            }
            if !linear && t.fall_idx[k].is_some_and(|f| mem_in[f] == 0) {
                fall_recipes[k] = hex_state::FlagRecipe::NONE;
                continue;
            }
            let prod = fall_recipe_prod[k];
            if prod != NONE_IDX && (mem_out[prod as usize] & meta[prod as usize].flags_write as u32) != 0
            {
                fall_recipes[k] = hex_state::FlagRecipe::NONE;
            }
        }
    }

    // Clear `clean_entry` for any instruction `idx` strictly inside an active recipe interval.
    if has_any_recipe && t.blocks > 1 {
        for j in 0..n {
            if fault_recipes[j].op != hex_state::FlagOp::None {
                let p = fault_recipe_prod[j];
                if p != NONE_IDX && (p as usize) < j {
                    for c in &mut clean_entry[(p as usize + 1)..=j] {
                        *c = false;
                    }
                }
            }
            if push_recipes[j].op != hex_state::FlagOp::None {
                let p = push_recipe_prod[j];
                if p != NONE_IDX && (p as usize) < j {
                    for c in &mut clean_entry[(p as usize + 1)..=j] {
                        *c = false;
                    }
                }
            }
            if exit_recipes[j].op != hex_state::FlagOp::None {
                let p = exit_recipe_prod[j];
                if p != NONE_IDX && (p as usize) < j {
                    for c in &mut clean_entry[(p as usize + 1)..=j] {
                        *c = false;
                    }
                }
            }
            if fall_recipes[j].op != hex_state::FlagOp::None {
                let p = fall_recipe_prod[j];
                if p != NONE_IDX && (p as usize) < j {
                    for c in &mut clean_entry[(p as usize + 1)..=j] {
                        *c = false;
                    }
                }
            }
        }
    }

    reset_vec(&mut out_live.join_nzcv, if linear { 0 } else { n }, None);
    let join_nzcv = &mut out_live.join_nzcv;
    if !linear {
        for k in 0..n {
            if let Some(nz) = join_nzcv_state[k]
                && nz.prods[..nz.count as usize]
                    .iter()
                    .all(|&p| need_nzcv[p as usize])
            {
                join_nzcv[k] = Some(nz.kind());
            }
        }
    }

    reset_vec(&mut out_live.save_t0, n, false);
    let save_t0 = &mut out_live.save_t0;
    let mut has_t1_recipe =
        loop_peel_recipe.uses_rhs_reg() && loop_peel_recipe.rhs_reg == hex_state::SCRATCH_T1;
    if has_any_recipe {
        let is_t1 = |r: hex_state::FlagRecipe| {
            r.uses_rhs_reg() && r.rhs_reg == hex_state::SCRATCH_T1
        };
        for j in 0..n {
            let fr = fault_recipes[j];
            if fr.op != hex_state::FlagOp::None {
                if fr.lhs_reg == hex_state::SCRATCH_T0 && fault_recipe_prod[j] != NONE_IDX {
                    save_t0[fault_recipe_prod[j] as usize] = true;
                }
                has_t1_recipe |= is_t1(fr);
            }
            let pr = push_recipes[j];
            if pr.op != hex_state::FlagOp::None {
                if pr.lhs_reg == hex_state::SCRATCH_T0 && push_recipe_prod[j] != NONE_IDX {
                    save_t0[push_recipe_prod[j] as usize] = true;
                }
                has_t1_recipe |= is_t1(pr);
            }
            has_t1_recipe |= is_t1(exit_recipes[j]) | is_t1(fall_recipes[j]);
        }
    }

    if loop_peel_len > 1 {
        for c in &mut clean_entry[1..(loop_peel_len as usize).min(n)] {
            *c = false;
        }
    }

    reset_vec(&mut out_live.unsigned_cmp_only, n, false);
    let unsigned_cmp_only = &mut out_live.unsigned_cmp_only;
    for k in 0..n {
        if !nzcv_signed_or_ovf[k] && nzcv_users[k] > 0 && !cpsr_cf_needed[k] {
            unsigned_cmp_only[k] = true;
        }
    }

    if loop_hdr_cf_bridge.is_some()
        && let Some(inc_idx) = cf_bridge_inc_idx
        && ((mem_out[inc_idx] & F::CF) == 0
            || (mem_out[inc_idx] & meta[inc_idx].flags_write as u32) == 0)
    {
        loop_hdr_cf_bridge = None;
    }

    out_live.has_t1_recipe = has_t1_recipe;
    out_live.loop_peel_len = loop_peel_len;
    out_live.loop_peel_recipe = loop_peel_recipe;
    out_live.loop_peel_rsp_safe = loop_peel_rsp_safe;
    out_live.dec_t2_idx = dec_t2_idx;
    out_live.loop_hdr_cf_bridge = loop_hdr_cf_bridge;
}
