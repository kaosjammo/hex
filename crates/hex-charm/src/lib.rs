#![cfg_attr(not(feature = "std"), no_std)]
//! CHARM — Cross-block Hot-trace Adaptive Recompiler & Memory-elider.
//! Tier 1 x86-64 to AArch64. All entries use hex_state::BlockFn.

extern crate alloc;
use alloc::vec::Vec;
pub use hex_spell::arm64::VaReloc;
use hex_spell::arm64::{Asm, STATE, ZR};
use hex_state::{ExitKind, offsets as off};
use iced_x86::{Mnemonic, OpKind};
use trace::{Trace, conditional};

mod alu;
pub mod liveness;
pub mod regalloc;
mod trace;
pub mod tso;
pub mod v2;

#[derive(Copy, Clone, Debug)]
pub struct CharmConfig {
    pub dead_flags: bool,
    pub reg_pinning: bool,
    pub trace_fusion: bool,
    /// Enable only for guest code known to use unshared RSP/RBP frames.
    /// Otherwise order all guest loads and stores, including stack references.
    pub escape_tso: bool,
    /// v2 diagnostics only. Ordinary guest accesses lose TSO ordering.
    pub v2_diag_no_barriers: bool,
    /// Sound single-thread mode: set ONLY while the process has 1 thread (revoked on Thread 2).
    pub single_thread: bool,
    /// True if `MXCSR.DAZ` (bit 6) has ever been observed set in this process.
    /// When false, `cmpss/cmpsd/cmpps/cmppd` and `cvttpd2dq` use fast native NEON paths
    /// with a runtime guard on `ldmxcsr/fxrstor/xrstor`.
    pub daz_active: bool,
    /// True to force per-instruction exact NaN checking instead of `FPSR.IOC`-guarded
    /// speculative hardware FP (set automatically for any site that triggers `ExitKind::FpDeopt`).
    pub fp_exact: bool,
    /// Opt-in general Scalar-FP -> NEON multi-lane loop widening (`HEX_FP_WIDEN=1`).
    /// Strictly preserves IEEE-754 rounding order (no FMA contraction, no FP reassociation).
    pub fp_widen: bool,
    /// Tier-1 fast baseline compilation mode (`HEX_TIERED=1`): single-block zero-alloc decode,
    /// skips multi-block trace analysis, liveness, speculative FP windows, and loop passes.
    pub fast_tier1: bool,
    /// Optional address of a 32-bit countdown counter for Tier-1 -> Tier-2 promotion.
    /// When `Some(addr)`, emits an inline 7–8 instruction countdown (`imm` + `ldr`/`subs`/`b.le`/`str`,
    /// 28–32 bytes) at block entry that exits with `ExitKind::TierPromote` once the counter reaches `<= 0`.
    pub tier1_counter: Option<u64>,
    /// Host supports Armv8.3-A LRCPC (LDAPR/LDAPRB/LDAPRH).
    pub has_lrcpc: bool,
    /// Host supports Armv8.4-A LRCPC2 (LDAPUR/STLUR with ±256-byte signed offset).
    pub has_lrcpc2: bool,
    /// Host supports Armv8.1-A LSE atomics.
    pub has_lse: bool,
    /// Host supports Armv8.4-A LSE2 (unaligned LDAPR/STLR without alignment faults).
    pub has_lse2: bool,
    /// Host supports Armv8.0-A CRC32 instructions (CRC32CB/H/W/X).
    pub has_crc32: bool,
    /// Host supports Armv8.0-A Crypto extensions (AES + PMULL).
    pub has_crypto: bool,
    /// Preserve exact x86 -qNaN sign/payload bits on FP ops (true for OMEN/tests; false in runtime fast-FP).
    pub strict_fp_nan: bool,
    /// On Windows ARM64EC, x18 holds GuestState.gs_base (TEB).
    pub gs_is_x18: bool,
    /// Enable self-patching 1..=3 target inline PIC for indirect CALL/JMP sites.
    pub indirect_pic: bool,
    pub max_trace_blocks: usize,
    pub max_trace_insns: usize,
    /// Page-aligned base anchor held in `x11` during RUNE v2 execution (0 = disabled).
    /// Any guest address within ±16 MiB materializes in 1–2 instructions via `add/sub x11, #hi, lsl #12`.
    pub img_anchor: u64,
    /// Opt-in hot loop-header alignment in bytes (`0` = disabled [default], `16`, or `32`).
    /// Emits NOP padding before internal hot loop headers to probe fetch/MOP-cache placement.
    pub loop_align: u8,
    /// AOT only. Preferred image base and SizeOfImage in bytes.
    pub reloc_range: Option<(u64, u32)>,
}
impl Default for CharmConfig {
    fn default() -> Self {
        Self {
            dead_flags: true,
            reg_pinning: true,
            trace_fusion: true,
            escape_tso: false,
            v2_diag_no_barriers: false,
            single_thread: false,
            daz_active: true,
            fp_exact: true,
            fp_widen: false,
            fast_tier1: false,
            tier1_counter: None,
            has_lrcpc: false,
            has_lrcpc2: false,
            has_lse: false,
            has_lse2: false,
            has_crc32: false,
            has_crypto: false,
            strict_fp_nan: true,
            gs_is_x18: false,
            indirect_pic: false,
            max_trace_blocks: 8,
            max_trace_insns: 128,
            img_anchor: 0,
            loop_align: 0,
            reloc_range: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkSite {
    /// Byte offset of a RET with x0 = GuestState*, SP and LR restored.
    /// Replace with a range-checked B to BlockFn or a nearby trampoline.
    pub host_offset: u32,
    pub target_rip: u64,
    pub is_call: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PicSiteSpec {
    pub gate_off: u32,
    pub ibc_off: u32,
    pub ret_pad_off: u32,
    pub train_off: u32,
    pub treg: u8,
    pub is_call: bool,
}

#[derive(Clone, Debug)]
pub struct CompiledCharm {
    pub guest_rip: u64,
    /// Sum of decoded lengths. Use guest_ranges for non-contiguous invalidation.
    pub guest_len: usize,
    pub guest_ranges: Vec<(u64, usize)>,
    pub code: Vec<u32>,
    /// Byte offset inside `code` where cold footers begin (`code.len() * 4` when unsplit).
    pub cold_offset: usize,
    pub relocs: Vec<VaReloc>,
    /// Static final exit. Side exits and early traps report through GuestState.
    pub exit_kind: ExitKind,
    pub unimplemented_rip: Option<u64>,
    /// Sorted byte offsets for instructions with host code. Elided jumps and
    /// other zero-word instructions still contribute to guest_ranges.
    pub insn_map: Vec<(u32, u64, u8)>,
    /// Optional fault-time flag reconstruction recipes keyed by `insn_map` host_offset.
    pub flag_recipes: Vec<(u32, hex_state::FlagRecipe)>,
    pub link_sites: Vec<LinkSite>,
    /// Secondary canonical entry points `(guest_rip, gate_offset_bytes, direct_offset_bytes)` inside this region.
    pub alt_entries: Vec<(u64, u32, u32)>,
    /// For a fault in guest code, copy X[pins[g]] into gpr[g] for non-zero
    /// entries before recovery. This map is invariant across all trace joins.
    pub pins: [u8; 16],
    /// Trace-local remapping of guest `xmm14`/`xmm15` into unused host `v0..v13` (`0xff` = unremapped).
    pub xmm_remap: [u8; 2],
    pub block_count: usize,
}

/// Compile from a bounded byte window. Branches outside it become link sites.
pub fn compile_block(guest_rip: u64, bytes: &[u8], cfg: CharmConfig) -> CompiledCharm {
    compile_trace(guest_rip, cfg, |ip, out| {
        let Some(rest) = bytes.get(ip.wrapping_sub(guest_rip) as usize..) else {
            return 0;
        };
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        n
    })
}

/// Read up to 15 contiguous bytes starting at each requested address. Return
/// zero at an unmapped boundary. The trace is capped at 512 instructions.
pub fn compile_trace(
    guest_rip: u64,
    cfg: CharmConfig,
    read_guest: impl FnMut(u64, &mut [u8]) -> usize,
) -> CompiledCharm {
    let t = Trace::decode(guest_rip, cfg, read_guest);
    let pins = if cfg.reg_pinning {
        regalloc::allocate(&t)
    } else {
        [0; 16]
    };
    let mut a = Asm {
        reloc_range: cfg.reloc_range,
        pins,
        ..Default::default()
    };
    let mut result = CompiledCharm {
        guest_rip,
        guest_len: 0,
        guest_ranges: Vec::new(),
        code: Vec::new(),
        cold_offset: 0,
        relocs: Vec::new(),
        exit_kind: ExitKind::Continue,
        unimplemented_rip: t.unsupported,
        insn_map: Vec::new(),
        flag_recipes: Vec::new(),
        link_sites: Vec::new(),
        alt_entries: Vec::new(),
        pins,
        xmm_remap: [0xff, 0xff],
        block_count: t.blocks,
    };
    let live = cfg.dead_flags.then(|| liveness::analyse(&t));
    let joins = t.joins();
    let private_frame = cfg.escape_tso && !t.insns.iter().any(tso::frame_escapes);
    let mut offsets = Vec::new();
    let mut internal = Vec::new();
    let mut exits = Vec::new();
    let mut pending: Option<alu::Flags> = None;
    a.begin();
    // A back edge can carry a dirty register to a trap before its first
    // textual write. Only pins written somewhere in this trace need saving.
    a.dirty = t.written;
    let mut fallthrough = Some(guest_rip);
    for (k, i) in t.insns.iter().enumerate() {
        let start = a.pos();
        offsets.push(start);
        result.guest_len += i.len();
        match result.guest_ranges.last_mut() {
            Some((ip, n)) if ip.wrapping_add(*n as u64) == i.ip() => *n += i.len(),
            _ => result.guest_ranges.push((i.ip(), i.len())),
        }
        a.order_memory = !(private_frame && tso::is_thread_private(i));
        a.skip_flags = live
            .as_ref()
            .is_some_and(|l| !i.is_string_instruction() && l.out[k] & liveness::writes(i) == 0);
        fallthrough = Some(i.next_ip());
        if t.unsupported == Some(i.ip()) {
            result.exit_kind = ExitKind::Unimplemented;
            a.imm(0, i.ip());
            a.exit(result.exit_kind, i.len() as u64);
            fallthrough = None;
        } else if i.is_jmp_short_or_near() {
            if let Some(target) = t.target(i) {
                if target != k + 1 {
                    internal.push((a.branch(14), target));
                }
            } else {
                link(&mut a, &mut result, i.near_branch_target(), false);
            }
            fallthrough = None;
        } else if conditional(i) {
            let cond = a.branch_condition(i);
            let at = a.branch(cond);
            if let Some(target) = t.target(i) {
                internal.push((at, target));
            } else {
                exits.push((at, i.near_branch_target()));
            }
            if let Some(flags) = pending.take() {
                flags.publish(&mut a);
            }
        } else if !live
            .as_ref()
            .is_some_and(|l| alu::emit(&mut a, &t, k, l, &joins, &mut pending))
            && let Some((kind, aux)) = a.lift(i).expect("preflighted SPELL instruction")
        {
            result.exit_kind = kind;
            if i.mnemonic() == Mnemonic::Call && i.op0_kind() == OpKind::NearBranch64 {
                link(&mut a, &mut result, i.near_branch_target(), true)
            } else {
                a.exit(kind, aux);
            }
            fallthrough = None;
        }
        if a.pos() != start {
            result
                .insn_map
                .push(((start * 4) as u32, i.ip(), i.len() as u8));
        }
    }
    if let Some(ip) = fallthrough {
        if let Some(&target) = t.labels.get(&ip) {
            internal.push((a.branch(14), target));
        } else {
            link(&mut a, &mut result, ip, false);
        }
    }
    for (at, target) in internal {
        a.target(at, offsets[target]);
    }
    for (at, ip) in exits {
        a.patch(at);
        link(&mut a, &mut result, ip, false);
    }
    result.code = a.code;
    result.relocs = a.relocs;
    result
}

fn link(a: &mut Asm, result: &mut CompiledCharm, target_rip: u64, is_call: bool) {
    // Direct CALL already materialised its target while pushing next_ip.
    if !is_call {
        a.imm(0, target_rip);
    }
    a.put(0, off::RIP);
    if is_call {
        a.imm(1, ExitKind::Call as u64);
    }
    a.store(if is_call { 1 } else { ZR }, STATE, off::EXIT_KIND, 32);
    a.put(ZR, off::EXIT_AUX);
    a.finish(true);
    result.link_sites.push(LinkSite {
        host_offset: ((a.pos() - 1) * 4) as u32,
        target_rip,
        is_call,
    });
}

#[cfg(test)]
mod tests;
