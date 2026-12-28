//! Wide scalar register operations. Narrow, memory and carry-in operations
//! use the shared SPELL lifter. CSET, bitfields and ordinary logical ops all
//! preserve NZCV until the adjacent consumer.
use crate::{
    liveness::{self, Live},
    trace::Trace,
};
use hex_spell::{arm64::*, reg_off, width};
use iced_x86::{ConditionCode as C, Instruction as I, Mnemonic::*, OpKind, RflagsBits as F};

pub(crate) fn native(i: &I, sub: bool, keeps_cf: bool) -> Option<u32> {
    if keeps_cf && i.rflags_read() & F::CF != 0 {
        return None;
    }
    Some(match i.condition_code() {
        C::e => EQ,
        C::ne => NE,
        C::s => 4,
        C::ns => 5,
        C::o => VS,
        C::no => VS ^ 1,
        C::l => LT,
        C::ge => LT ^ 1,
        C::le => 13,
        C::g => 12,
        C::b => {
            if sub {
                LO
            } else {
                HS
            }
        }
        C::ae => {
            if sub {
                HS
            } else {
                LO
            }
        }
        C::be if sub => HI ^ 1,
        C::a if sub => HI,
        _ => return None,
    })
}

/// Map x86 condition code directly onto ARM64 `fcmp` NZCV flags for `UCOMIS*`/`COMIS*`.
/// (`E`/`NE` are excluded because ARM64 `fcmp` sets `Z=0, V=1` on NaN while x86 sets `ZF=1`.)
pub(crate) fn native_fp(i: &I) -> Option<u32> {
    Some(match i.condition_code() {
        C::a => 12,  // GT (!Z && N==V) -> CF=0 && ZF=0
        C::ae => 10, // GE (N==V)       -> CF=0
        C::b => LT,  // LT (N!=V)       -> CF=1 (Less || Unordered)
        C::be => 13, // LE (Z || N!=V)  -> CF=1 || ZF=1
        C::p => VS,  // VS (V==1)       -> PF=1 (Unordered)
        C::np => VS ^ 1, // VC (V==0)   -> PF=0 (Ordered)
        _ => return None,
    })
}

pub(crate) struct Flags {
    mask: u32,
    logical: bool,
    sub: bool,
    left: u32,
    right: u32,
}

impl Flags {
    pub fn publish(self, a: &mut Asm) {
        if self.mask == 0 {
            return;
        }
        a.read_flags(9);
        for (flag, bit, cond) in [
            (F::ZF, 6, EQ),
            (F::SF, 7, 4),
            (F::CF, 0, if self.sub { LO } else { HS }),
            (F::OF, 11, VS),
        ] {
            if self.mask & flag != 0 {
                a.set(5, cond);
                a.insert(9, 5, bit, 1);
            }
        }
        if self.mask & F::AF != 0 {
            if self.logical {
                a.insert(9, ZR, 4, 1)
            } else {
                a.xor(4, self.left, self.right);
                a.xor(4, 4, 2);
                a.bit(4, 4, 4);
                a.insert(9, 4, 4, 1)
            }
        }
        if self.mask & F::PF != 0 {
            a.parity()
        }
        a.write_flags(9)
    }
}

fn operand(a: &mut Asm, i: &I, k: u32, w: u32, copy: bool) -> u32 {
    if !copy
        && i.op_kind(k) == OpKind::Register
        && let Some(h) = a.pin(reg_off(i.op_register(k)))
    {
        return h;
    }
    a.read(i, k, k, w)
        .expect("preflighted register or immediate");
    k
}

/// Return false to use SPELL. On a loop whose taken edge kills all produced
/// flags the fall-through path alone pays for reconstructing guest RFLAGS.
pub(crate) fn emit(
    a: &mut Asm,
    t: &Trace,
    k: usize,
    live: &Live,
    joins: &[bool],
    pending: &mut Option<Flags>,
) -> bool {
    let i = &t.insns[k];
    let m = i.mnemonic();
    let w = width(i, 0);
    if !matches!(w, 32 | 64)
        || i.op0_kind() != OpKind::Register
        || i.op1_kind() == OpKind::Memory
        || !matches!(m, Add | Sub | Inc | Dec | Cmp | And | Test | Or | Xor)
    {
        return false;
    }
    let sub = matches!(m, Sub | Dec | Cmp);
    let logical = matches!(m, And | Test | Or | Xor);
    let unit = matches!(m, Inc | Dec);
    let writes = liveness::writes(i);
    let mut mask = live.out[k] & writes;
    let mut defer = false;
    if let Some(next) = t.insns.get(k + 1)
        && !joins[k + 1]
        && t.unsupported != Some(next.ip())
        && !liveness::may_fault(next)
        && let Some(cond) = native(next, sub, unit)
        && (next.is_jcc_short_or_near() || next.op0_kind() == OpKind::Register)
    {
        a.native_condition = Some(cond);
        mask &= live.out[k + 1];
        defer = next.is_jcc_short_or_near()
            && t.target(next)
                .is_some_and(|j| j <= k && live.input[j] & writes == 0);
    }
    let set = mask != 0 || a.native_condition.is_some();
    if !set && matches!(m, Cmp | Test) {
        return true;
    }
    let left = operand(a, i, 0, w, defer);
    let right = if unit {
        a.imm(1, 1);
        1
    } else {
        operand(a, i, 1, w, defer)
    };
    let sf = if w == 64 { 1 << 31 } else { 0 };
    let op = match m {
        Add | Inc => 0x0b000000,
        Sub | Dec | Cmp => 0x4b000000,
        Or => 0x2a000000,
        Xor => 0x4a000000,
        _ => 0x0a000000,
    };
    let offset = reg_off(i.op0_register());
    let write = !matches!(m, Cmp | Test);
    let dest = if mask == 0 && write {
        a.pin(offset).unwrap_or(2)
    } else {
        2
    };
    let flag_bits = if !set || matches!(m, Or | Xor) {
        0
    } else if logical {
        0x60000000
    } else {
        0x20000000
    };
    a.op(sf | op | flag_bits, dest, left, right);
    if set && matches!(m, Or | Xor) {
        a.op(sf | 0x6a000000, ZR, dest, dest); // TST clears C and V
    }
    let flags = Flags {
        mask,
        logical,
        sub,
        left,
        right,
    };
    if defer {
        *pending = Some(flags);
    } else {
        flags.publish(a);
    }
    if write {
        // W-register arithmetic already zero-extends.
        a.put(dest, offset)
    }
    true
}
