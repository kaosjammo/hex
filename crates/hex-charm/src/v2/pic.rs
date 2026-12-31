//! Self-patching 1..=3 target inline polymorphic inline cache (PIC) codegen for RUNE v2.
//!
//! Safety invariants:
//! - Guest target loads and indirect CALL return-address pushes occur strictly BEFORE the
//!   single-word patchable PIC gate (`b .Lpic_train`), preserving exact fault priority and
//!   guaranteeing the guest stack push executes at most once.
//! - Guest arithmetic flags are already materialized/spilled via `exit_recipes` before any
//!   CALL/JMP boundary, so host `cmp` guards never clobber live guest flags.
//! - Each installed 1..=3 way stub is immutable once published; live updates atomically swap
//!   only the single 32-bit `B` gate word (`B` -> `B` or `B` -> `NOP` on megamorphic freeze)
//!   per ARMv8-A B2.2.5 concurrent modification rules.
//! - Target `B`/`BL` branches inside a stub are registered as `hex-ward` edges whose `original`
//!   instructions fall back cleanly to generic IBC (`b ibc_pc` for JMP; `bl .Lcall_unlink` ->
//!   `ldp x30, x9, [sp], #16; b ibc_pc` for CALL), guaranteeing zero double-push and balanced
//!   Hardware RAS on SMC/invalidation.

use crate::PicSiteSpec;
use alloc::vec::Vec;
use hex_spell::arm64::Asm;
use hex_state::ExitKind;

pub const MAX_PIC_TARGETS: usize = 3;

#[derive(Clone, Copy, Debug)]
pub(super) struct ColdPicTrain {
    pub gate_word: usize,
    pub ibc_word: usize,
    pub ret_pad_word: usize,
    pub treg: u32,
    pub is_call: bool,
}

#[derive(Clone, Debug)]
pub struct PicStubPlan {
    pub words: Vec<u32>,
    /// `(byte_offset_in_stub, guest_target_rip)` for `hex-ward` edge registration.
    pub edge_sites: Vec<(u32, u64)>,
}

/// Emit the single-word patchable PIC gate (`b .Lpic_train`) immediately before `.Libc_fast`.
#[inline]
pub(super) fn emit_gate(a: &mut Asm) -> (usize, usize) {
    let gate_word = a.b_uncond();
    let ibc_word = a.pos();
    (gate_word, ibc_word)
}

/// Emit cold training stubs that pass their own runtime host PC (`adr x9, .`) in `state.exit_aux`.
pub(super) fn emit_cold_trainers(
    a: &mut Asm,
    trainers: &[ColdPicTrain],
    out_specs: &mut Vec<PicSiteSpec>,
) {
    for tr in trainers {
        a.patch(tr.gate_word);
        let train_off = (a.pos() * 4) as u32;
        a.emit(0x1000_0009); // adr x9, . (self-identifying host PC, Grimoire-v2 safe)
        if tr.treg != 6 {
            a.mov(6, tr.treg);
        }
        a.imm(
            7,
            if tr.is_call {
                ExitKind::Call as u64
            } else {
                ExitKind::IndirectJump as u64
            },
        );
        a.ldur(10, 16, hex_state::lazy_flags::EXIT_FN_OFF, 64);
        a.emit(0xd61f_0140); // br x10 (&hex_v2_exit)
        out_specs.push(PicSiteSpec {
            gate_off: (tr.gate_word * 4) as u32,
            ibc_off: (tr.ibc_word * 4) as u32,
            ret_pad_off: (tr.ret_pad_word * 4) as u32,
            train_off,
            treg: tr.treg as u8,
            is_call: tr.is_call,
        });
    }
}

/// Exact upper bound (in bytes) of an emitted 1..=3 way PIC stub.
pub const fn max_stub_bytes(ways: usize, is_call: bool) -> usize {
    if is_call {
        (9 + ways * 9) * 4
    } else {
        (1 + ways * 7) * 4
    }
}

fn emit_b_abs(a: &mut Asm, stub_pc: usize, is_bl: bool, dest: usize) -> Option<u32> {
    let off = a.pos() * 4;
    let cur_pc = stub_pc.checked_add(off)?;
    let diff = dest as i128 - cur_pc as i128;
    if diff % 4 != 0 {
        return None;
    }
    let words = diff >> 2;
    if !(-(1i128 << 25)..(1i128 << 25)).contains(&words) {
        return None;
    }
    let opc = if is_bl { 0x9400_0000 } else { 0x1400_0000 };
    a.emit(opc | ((words as u32) & 0x03ff_ffff));
    Some(off as u32)
}

/// Exact allowlist of host registers legal as a PIC indirect target operand (`x6` or a `V2_GPRS` reg).
#[inline]
pub fn is_valid_pic_treg(treg: u8) -> bool {
    treg == 6 || hex_state::V2_GPRS.contains(&treg)
}

/// Emit an immutable 1..=3 target direct-branch PIC stub positioned at `stub_pc`.
/// Returns `None` if any branch exceeds ARM64 ±128 MiB `B`/`BL` range or inputs are invalid.
#[allow(clippy::too_many_arguments)]
pub fn emit_pic_stub(
    stub_pc: usize,
    ibc_pc: usize,
    ret_pad_pc: usize,
    train_pc: usize,
    treg: u8,
    is_call: bool,
    img_anchor: u64,
    targets: &[u64],
) -> Option<PicStubPlan> {
    if targets.is_empty()
        || targets.len() > MAX_PIC_TARGETS
        || !is_valid_pic_treg(treg)
        || stub_pc == 0
        || (stub_pc | ibc_pc | train_pc) & 3 != 0
        || (is_call && (ret_pad_pc == 0 || (ret_pad_pc & 3) != 0))
    {
        return None;
    }
    let mut a = Asm::default();
    let mut edge_sites = Vec::with_capacity(targets.len());

    if !is_call {
        for &target_rip in targets {
            super::emit::emit_const_anchor(&mut a, 9, target_rip, img_anchor);
            a.cmp(treg as u32, 9);
            let miss_br = a.branch(hex_spell::arm64::NE);
            let edge_off = emit_b_abs(&mut a, stub_pc, false, ibc_pc)?;
            edge_sites.push((edge_off, target_rip));
            a.patch(miss_br);
        }
        emit_b_abs(&mut a, stub_pc, false, train_pc)?;
    } else {
        // Reset Hardware RAS ring in-place on depth-64 overflow before pushing any frame.
        a.emit(0x9100_03e9); // mov x9, sp
        let ras_full_br = a.tbz(9, 11);
        let loop_pos = a.pos();
        let mut unlink_bls = [0usize; MAX_PIC_TARGETS];
        let mut unlink_len = 0usize;
        for &target_rip in targets {
            super::emit::emit_const_anchor(&mut a, 9, target_rip, img_anchor);
            a.cmp(treg as u32, 9);
            let miss_br = a.branch(hex_spell::arm64::NE);
            a.stp_pre(30, 7, 31, -16);
            let bl_word = a.pos();
            a.emit(0x9400_0000); // patched below to `bl .Lcall_unlink`
            unlink_bls[unlink_len] = bl_word;
            unlink_len += 1;
            edge_sites.push(((bl_word * 4) as u32, target_rip));
            emit_b_abs(&mut a, stub_pc, false, ret_pad_pc)?;
            a.patch(miss_br);
        }
        emit_b_abs(&mut a, stub_pc, false, train_pc)?;
        a.patch(ras_full_br);
        a.ldur(9, 16, hex_state::lazy_flags::RAS_TOP_SP_OFF, 64);
        a.emit(0x9100_013f); // mov sp, x9
        a.ldur(30, 16, hex_state::lazy_flags::RET_IBC_OFF, 64);
        let back = a.b_uncond();
        a.target(back, loop_pos);
        let unlink_pos = a.pos();
        for &bl_word in &unlink_bls[..unlink_len] {
            let rel = (unlink_pos - bl_word) as u32;
            a.code[bl_word] = 0x9400_0000 | (rel & 0x03ff_ffff);
        }
        // Unlink path restores caller x30 & RAS sp, then falls into generic IBC with zero double-push.
        a.ldp_post(30, 9, 31, 16);
        emit_b_abs(&mut a, stub_pc, false, ibc_pc)?;
    }

    debug_assert!(a.code.len() * 4 <= max_stub_bytes(targets.len(), is_call));
    Some(PicStubPlan {
        words: a.code,
        edge_sites,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pic_stub_sizes_and_edge_encodings_for_1_to_3_ways() {
        let stub_pc = 0x1000_0000usize;
        let ibc_pc = 0x1000_1000usize;
        let ret_pad_pc = 0x1000_1040usize;
        let train_pc = 0x1000_2000usize;
        let anchor = 0x140a0_0000u64;
        let targets = [0x14001_0000u64, 0x14002_0000, 0x7fff_1234_5678];

        for is_call in [false, true] {
            for k in 1..=3 {
                let plan = emit_pic_stub(
                    stub_pc,
                    ibc_pc,
                    if is_call { ret_pad_pc } else { 0 },
                    train_pc,
                    8, // x8 = RAX
                    is_call,
                    anchor,
                    &targets[..k],
                )
                .expect("stub plan");
                assert!(plan.words.len() * 4 <= max_stub_bytes(k, is_call));
                assert_eq!(plan.edge_sites.len(), k);
                for &(off, tgt) in &plan.edge_sites {
                    assert!(targets[..k].contains(&tgt));
                    let w = plan.words[(off / 4) as usize];
                    if is_call {
                        assert_eq!(w & 0xfc00_0000, 0x9400_0000, "CALL edge must be BL");
                    } else {
                        assert_eq!(w & 0xfc00_0000, 0x1400_0000, "JMP edge must be B");
                    }
                }
            }
        }
        // Out-of-range branch (> 128 MiB) must fail cleanly instead of truncating.
        assert!(
            emit_pic_stub(
                0x1000_0000,
                0x3000_0000,
                0,
                0x1000_2000,
                6,
                false,
                anchor,
                &targets[..1]
            )
            .is_none()
        );
        // Reject every non-allowlisted treg (IMG_ANCHOR x11, ARM64EC forbidden 13/14/23/24, scratch, OOB).
        for bad_reg in [7u8, 9, 10, 11, 12, 13, 14, 16, 17, 18, 23, 24, 28, 30, 31, 32, 255] {
            assert!(!is_valid_pic_treg(bad_reg), "expected {bad_reg} rejected");
            assert!(
                emit_pic_stub(
                    stub_pc,
                    ibc_pc,
                    ret_pad_pc,
                    train_pc,
                    bad_reg,
                    true,
                    anchor,
                    &targets[..1]
                )
                .is_none(),
                "emit_pic_stub must reject treg={bad_reg}"
            );
        }
        assert!(is_valid_pic_treg(6));
        for &r in &hex_state::V2_GPRS {
            assert!(is_valid_pic_treg(r));
        }
    }
}
