#![cfg_attr(not(feature = "std"), no_std)]
//! SPELL — Stencil-based Patching Emitter & Low-latency Lifter.
//! Tier 0 x86-64 -> ARM64 basic-block translator emitting ARM64EC-safe code
//! (never clobbering `x18` TEB or ARM64EC-reserved `x13/x14/x23/x24/x28/v16-v31`).

extern crate alloc;

use alloc::vec::Vec;
use hex_state::ExitKind;

/// Result of compiling one x86-64 basic block into AArch64 machine words.
#[derive(Clone, Debug)]
pub struct CompiledSpell {
    pub guest_rip: u64,
    /// Bytes decoded, including the terminating or unsupported instruction.
    pub guest_len: usize,
    pub code: Vec<u32>,
    /// Static block exit. The dispatcher must read GuestState after execution
    /// because a divide fault or an unsupported split atomic may exit early.
    pub exit_kind: ExitKind,
    pub unimplemented_rip: Option<u64>,
    /// Host byte offset, guest address and decoded length for each instruction.
    pub insn_map: Vec<(u32, u64, u8)>,
}

/// Shared low-level encoder for tiers that supply their own control flow.
pub mod arm64;
pub use lift::{reg_off, width};
mod flags;
mod integer;
mod lift;
mod simd;
mod x87;

/// Translate up to and including the first control transfer or dispatcher exit.
/// The emitted code uses the hex_state::BlockFn ABI and direct guest addresses.
/// Copy it to executable storage and flush the instruction cache before use.
pub fn compile_block(guest_rip: u64, bytes: &[u8]) -> CompiledSpell {
    lift::compile(guest_rip, bytes, false)
}

/// Translate at most one instruction, with the same exit contract as a block.
pub fn compile_single_insn(guest_rip: u64, bytes: &[u8]) -> CompiledSpell {
    lift::compile(guest_rip, bytes, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn block_boundaries_and_host_byte_offsets() {
        let bytes = [0x48, 0x89, 0xd8, 0x48, 0xff, 0xc0, 0xeb, 0, 0xf4];
        let block = compile_block(0x1000, &bytes);
        assert_eq!(block.guest_len, 8);
        assert_eq!(block.exit_kind, ExitKind::Continue);
        assert_eq!(block.insn_map.len(), 3);
        assert_eq!(block.insn_map[0], (8, 0x1000, 3));
        for (entry, (ip, size)) in
            block
                .insn_map
                .iter()
                .zip([(0x1000, 3), (0x1003, 3), (0x1006, 2)])
        {
            assert_eq!((entry.1, entry.2), (ip, size));
            assert!((entry.0 as usize) < block.code.len() * 4);
            assert_eq!(entry.0 % 4, 0)
        }
        assert!(block.insn_map.windows(2).all(|pair| pair[0].0 < pair[1].0));
        let single = compile_single_insn(0x1000, &bytes);
        assert_eq!(single.guest_len, 3);
        assert_eq!(single.insn_map, &block.insn_map[..1])
    }
    #[test]
    fn unsupported_instruction_ends_at_its_own_address() {
        for tail in [
            &[0xf4, 0x90][..],
            &[0x0f],
            &[0x0f, 0x20, 0xc0],
            &[0xc5, 0xf8, 0x77],
        ] {
            let mut code = alloc::vec![0x90];
            code.extend_from_slice(tail);
            let block = compile_block(u64::MAX, &code);
            assert_eq!(block.unimplemented_rip, Some(0));
            assert_eq!(block.exit_kind, ExitKind::Unimplemented);
            assert_eq!(block.insn_map.len(), 2);
            assert_eq!(block.guest_len, 1 + block.insn_map[1].2 as usize);
        }
    }
    #[test]
    fn arbitrary_decode_is_total() {
        let mut x = 0x89ab_1234u64;
        for _ in 0..50000 {
            let mut code = [0; 15];
            for b in &mut code {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x as u8
            }
            let block = compile_single_insn(x, &code);
            assert_eq!(block.insn_map.len(), 1);
            assert!((1..=15).contains(&block.guest_len));
            assert_eq!(block.code[0], 0xf81f0ff3);
            assert_eq!(
                &block.code[block.code.len() - 2..],
                &[0xf84107f3, 0xd65f03c0]
            )
        }
    }
}
