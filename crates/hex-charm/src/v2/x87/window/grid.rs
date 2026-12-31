use super::*;

// Identify a single-entry loop with one balanced addition. Other instructions
// must preserve RSP, both scratch vectors and the entire x87 environment.
// A jump from outside the interval would bypass entry invalidation.
pub(in crate::v2) fn grid_loop(
    t: &crate::trace::Trace,
    private: impl Fn(usize, usize) -> bool,
) -> Option<(usize, usize)> {
    let low = |r: R| (R::XMM0..=R::XMM13).contains(&r);
    let safe = |i: &I| {
        let dst = i.op0_register();
        match i.mnemonic() {
            Je | Jne | Jmp => i.is_jcc_short_or_near() || i.is_jmp_short_or_near(),
            Movaps | Movapd => low(dst) && low(i.op1_register()),
            Movsd => {
                !i.is_string_instruction()
                    && (stack_double(i) && low(i.op1_register())
                        || low(dst)
                            && i.op1_kind() == OpKind::Memory
                            && i.memory_base() == R::RSP
                            && i.memory_index() == R::None
                            && i.segment_prefix() == R::None
                            && i.memory_displacement64() < 32768
                            && i.memory_displacement64() & 7 == 0)
            }
            Mov if i.op0_kind() == OpKind::Memory => {
                i.memory_base() == R::RSP
                    && i.memory_index() == R::None
                    && i.segment_prefix() == R::None
                    && i.op1_register().is_gpr()
            }
            Mov | Inc | Dec | And | Or | Xor | Shl | Shr | Test | Cmp => {
                dst.is_gpr()
                    && dst.full_register() != R::RSP
                    && (i.op_count() == 1
                        || i.op1_register().is_gpr()
                        || i.try_immediate(1).is_ok())
            }
            _ => false,
        }
    };
    let edges = |k: usize| [t.target_idx[k], t.fall_idx[k]];
    for (start, i) in t.insns.iter().enumerate() {
        let first = start + usize::from(i.mnemonic() == Fldcw);
        if !matches!(i.mnemonic(), Fld | Fldcw)
            || first + 3 >= t.insns.len()
            || t.insns[first].mnemonic() != Fld
            || t.insns[first + 1].mnemonic() != Fld
            || t.insns[first + 2].mnemonic() != Faddp
            || t.insns[first + 3].mnemonic() != Fstp
        {
            continue;
        }
        for tail in first + 4..t.insns.len().min(first + 20) {
            // Limit the search to short loops. Longer loops still
            // use the same guarded window with no loop-carried proof.
            for head in edges(tail)
                .into_iter()
                .flatten()
                .filter(|&h| h < start && start - h <= 12)
            {
                let region = head..=tail;
                if !region.clone().all(|k| {
                    private(k, head)
                        && t.leaf_entry_push[k].is_none()
                        && t.inlined_ret[k].is_none()
                        && ((start..=first + 3).contains(&k) || safe(&t.insns[k]))
                }) {
                    continue;
                }
                // A direct JMP to the very next trace instruction is
                // elided by the emitter, so it enters like fall-through.
                if (0..t.insns.len()).any(|k| {
                    !region.contains(&k)
                        && (t.target_idx[k].is_some_and(|j| {
                            region.contains(&j)
                                && !(j == head
                                    && k + 1 == head
                                    && t.insns[k].is_jmp_short_or_near())
                        }) || t.fall_idx[k]
                            .is_some_and(|j| region.contains(&j) && !(j == head && k + 1 == head)))
                }) {
                    continue;
                }
                return Some((head, start));
            }
        }
    }
    None
}
