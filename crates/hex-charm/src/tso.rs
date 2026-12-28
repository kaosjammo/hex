//! The dispatcher must opt into the private-frame assumption. An addressing
//! mode alone cannot prove ownership, nor does RIP-relative imply immutable.
use iced_x86::{Instruction as I, Mnemonic::*, OpKind, Register as R};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Frame,
    RipRelativeLoad,
    Shared,
}

pub fn classify(i: &I) -> Access {
    if i.has_lock_prefix()
        || matches!(i.mnemonic(), Xchg | Xadd | Cmpxchg | Cmpxchg8b | Cmpxchg16b)
        || i.is_string_instruction()
        || i.is_stack_instruction()
        || matches!(i.segment_prefix(), R::FS | R::GS)
        || !i.op_kinds().any(|k| k == OpKind::Memory)
        || i.memory_index() != R::None
        || matches!(i.mnemonic(), Lea | Bt | Btc | Btr | Bts)
    {
        return Access::Shared;
    }
    if matches!(i.memory_base(), R::RSP | R::RBP) {
        return Access::Frame;
    }
    if i.is_ip_rel_memory_operand()
        && i.op1_kind() == OpKind::Memory
        && matches!(
            i.mnemonic(),
            Mov | Movzx | Movsx | Movsxd | Movaps | Movups | Movdqa | Movdqu
        )
    {
        return Access::RipRelativeLoad;
    }
    Access::Shared
}

pub fn is_thread_private(i: &I) -> bool {
    classify(i) == Access::Frame
}

/// Reject the entire trace on a possible frame escape or base reassignment.
/// A later instruction can run before an earlier one via a back edge.
pub(crate) fn frame_escapes(i: &I) -> bool {
    let frame = |r: R| matches!(r.full_register(), R::RSP | R::RBP);
    if matches!(i.mnemonic(), Leave | Enter)
        || (i.mnemonic() == Lea && (frame(i.memory_base()) || frame(i.memory_index())))
    {
        return true;
    }
    if i.mnemonic() == Mov && i.op0_register() == R::RBP && i.op1_register() == R::RSP {
        return false;
    }
    if matches!(i.mnemonic(), Add | Sub) && i.op0_register() == R::RSP && i.try_immediate(1).is_ok()
    {
        return false;
    }
    (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Register && frame(i.op_register(k)))
}
