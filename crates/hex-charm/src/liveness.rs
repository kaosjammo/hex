//! Solve live-in/out to a fixed point. Each missing edge is an observable
//! dispatcher exit. A possible fault observes the input, before any kills.
use crate::trace::{Trace, conditional};
use alloc::{vec, vec::Vec};
use iced_x86::{Instruction as I, Mnemonic::*, OpKind, RflagsBits as F};

pub const ALL: u32 = F::CF | F::PF | F::AF | F::ZF | F::SF | F::OF;

pub(crate) fn may_fault(i: &I) -> bool {
    i.is_stack_instruction()
        || i.is_string_instruction()
        || matches!(i.mnemonic(), Div | Idiv)
        || (i.mnemonic() != Lea && i.op_kinds().any(|k| k == OpKind::Memory))
}

pub fn writes(i: &I) -> u32 {
    (i.rflags_written() | i.rflags_cleared() | i.rflags_set() | i.rflags_undefined()) & ALL
}

fn kills(i: &I) -> u32 {
    // Count zero preserves every flag. For undefined bits keep SPELL's
    // deterministic result when it leaves a bit untouched (e.g. IMUL).
    match i.mnemonic() {
        Sal | Shl | Shr | Sar | Shld | Shrd | Rol | Ror => {
            let mask = if hex_spell::width(i, 0) == 64 { 63 } else { 31 };
            if !matches!(i.try_immediate(i.op_count()-1),Ok(n) if n & mask != 0) {
                return 0;
            }
        }
        And | Or | Xor | Test => return writes(i),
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
