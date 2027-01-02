//! RUNE v2. The entry assembly owns the native frame for a whole chain.
//! Translated code only ever returns to its shared exit, never directly to Rust.
use crate::{
    CharmConfig, CompiledCharm, LinkSite, alu, liveness,
    trace::{StackVec, Trace, conditional},
};
use alloc::{boxed::Box, vec, vec::Vec};
use hex_spell::arm64::{Asm, DMB, DMB_LD, DMB_ST, ZR};
use hex_state::{ExitKind, FlagOp, V2_GPRS};
use iced_x86::{Mnemonic::*, OpKind};
mod avx_ext;
mod emit;
mod fploop;
mod isa;
mod loops;
mod lower;
pub mod pic;
mod pshufd;
mod scaled;
mod simd;
mod x87;
pub use x87::{
    FX_INVALID_TRAP, SIMD_INEXACT_TRAP, SIMD_INVALID_TRAP, X87_PENDING_TRAP, capture_x87_fault,
    recover_x87, recover_x87_location, x87_store_probe,
};
pub(crate) use isa::supports as supports_ext;
pub(crate) use x87::{
    handles as x87_handles, handles_mmx, records as x87_records, waits as x87_waits,
};

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".text",
    ".p2align 2",
    ".globl hex_v2_enter",
    "hex_v2_enter:",
    include_str!("entry.S"),
    "b hex_x87_step"
);

#[cfg(any(target_arch = "aarch64", target_arch = "arm64ec"))]
unsafe extern "C" {
    pub fn hex_v2_enter(
        state: *mut hex_state::GuestState,
        host_pc: usize,
        ibc: *const IbcSlot,
        img_anchor: u64,
    );
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IbcSlot {
    guest: u64,
    host: usize,
}
const EMPTY: IbcSlot = IbcSlot {
    guest: u64::MAX,
    host: 0,
};
pub struct Ibc {
    backing: Box<[IbcSlot]>,
    stamp: (u64, u64),
}
/// 128-byte `V2ThreadCtx` header (8 × 16 B at `[x16, #-0x80..-0x01]`) preceded by
/// 256-byte speculative-FP XMM checkpoint area (16 × 16 B at `[x16, #-0x180..-0x81]`).
const IBC_HEADER_SLOTS: usize = 24;
pub const IBC_SETS: usize = 2048;
const IBC_SLOTS: usize = IBC_SETS * 2;
pub fn index(rip: u64) -> usize {
    ((rip ^ (rip >> 11)) & (IBC_SETS as u64 - 1)) as usize
}
impl Default for Ibc {
    fn default() -> Self {
        // Exact 64 KiB IBC (2048 sets x 2 ways x 16 B) + 128 B V2ThreadCtx header,
        // allocated lazily only on threads that execute JIT code.
        let mut backing = vec![EMPTY; IBC_HEADER_SLOTS + IBC_SLOTS].into_boxed_slice();
        for s in &mut backing[..IBC_HEADER_SLOTS] {
            *s = IbcSlot { guest: 0, host: 0 };
        }
        Self {
            backing,
            stamp: (0, 0),
        }
    }
}
impl Ibc {
    #[inline]
    fn slots_mut(&mut self) -> &mut [IbcSlot] {
        &mut self.backing[IBC_HEADER_SLOTS..]
    }
    pub fn sync(&mut self, epoch: u64, generation: u64) {
        if self.stamp != (epoch, generation) {
            self.slots_mut().fill(EMPTY);
            self.stamp = (epoch, generation);
        }
    }
    pub fn fill(&mut self, rip: u64, pc: usize) {
        if rip == u64::MAX || pc == 0 {
            return;
        }
        let base = index(rip) * 2;
        let slots = self.slots_mut();
        if slots[base].guest == rip {
            slots[base].host = pc;
            return;
        }
        let prev = slots[base];
        slots[base] = IbcSlot {
            guest: rip,
            host: pc,
        };
        if prev.guest != u64::MAX && prev.guest != rip {
            slots[base + 1] = prev;
        }
    }
    pub fn ptr(&self) -> *const IbcSlot {
        // SAFETY: `backing` has length `IBC_HEADER_SLOTS + IBC_SLOTS`.
        unsafe { self.backing.as_ptr().add(IBC_HEADER_SLOTS) }
    }
}

#[inline(always)]
fn emit_exit_br(a: &mut Asm) {
    a.ldur(10, 16, hex_state::lazy_flags::EXIT_FN_OFF, 64);
    a.emit(0xd61f0140); // br x10 (&hex_v2_exit)
}

fn exit_reg(
    a: &mut Asm,
    kind: ExitKind,
    aux: u64,
    ibc: bool,
    target_reg: u32,
    cold_ibc: &mut StackVec<(usize, ExitKind, u64, u32), 8>,
) {
    if ibc
        && matches!(
            kind,
            ExitKind::Ret | ExitKind::Call | ExitKind::IndirectJump
        )
    {
        // Uniform 1-EOR 2048-set hash (`rip ^ (rip >> 11)`) covering bits [21:0] across both
        // 16-byte aligned functions and unaligned targets, saving 1 insn & 1 critical-path cycle!
        // Hash `target_reg` directly and populate `x6` in the 4-cycle `ldp` shadow.
        a.emit(0xca40_2c09 | (target_reg << 16) | (target_reg << 5)); // eor x9, treg, treg, lsr #11
        a.emit(0x9240_2929); // and x9, x9, #0x7ff (2048 sets)
        a.emit(0x8b09_160c); // add x12, x16, x9, lsl #5
        a.emit(0xa940_2989); // ldp x9, x10, [x12]
        if target_reg != 6 {
            a.mov(6, target_reg);
        }
        a.cmp(9, 6);
        cold_ibc.push((a.branch(hex_spell::arm64::NE), kind, aux, 6));
        a.emit(0xd61f0140); // br x10 (way-0 hit falls straight through!)
        return;
    }
    if target_reg != 6 {
        a.mov(6, target_reg);
    }
    a.imm(7, kind as u64);
    a.imm(9, aux);
    emit_exit_br(a);
}

fn exit(
    a: &mut Asm,
    kind: ExitKind,
    aux: u64,
    ibc: bool,
    cold_ibc: &mut StackVec<(usize, ExitKind, u64, u32), 8>,
) {
    exit_reg(a, kind, aux, ibc, 6, cold_ibc);
}

/// Emit a fast inline ARM64EC launch stub for a validated native EC function `target_f`
/// and its entry thunk `entry_thunk`. Caller enters at offset 0 (via IBC) or +4 (direct).
/// Saves caller's RAS LR and outer `(ras_base_sp, ras_top_sp)` on emulator `sp` so
fn emit_ec_stub_body(a: &mut Asm, target_f: u64, entry_thunk: u64) {
    a.ldr_post(12, 15, 8, 64); // ldr x12, [x15], #8 (pop guest return RIP; fault-safe before sp push!)
    a.str_pre(30, 31, -16, 64); // push saved_lr on emulator sp (outer ras_base/top saved by nested hex_v2_enter!)
    a.mov(30, 12); // x30 = guest return RIP (ARM64EC LR)
    a.emit(0x910003ea); // mov x10, sp (add x10, sp, #0)
    a.str_uimm(10, 17, 0xb8, 64); // str x10, [x17, #0xb8] (v2_emu_sp in GuestState._pad1)
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64); // clear lazy_op before EC call
    a.str_uimm(15, 17, 0x20, 64); // str x15, [x17, #0x20] (save post-pop pre-align RSP)
    a.emit(0xad4d3e2e); // ldp q14, q15, [x17, #0x1a0]
    a.mov(4, 15); // x4 = post-pop pre-alignment guest RSP
    let align_enc = hex_spell::arm64::encode_logical_imm(!15u64, 64).unwrap();
    a.emit(0x92000000 | align_enc | (15 << 5) | 7); // and x7, x15, #-16
    a.ldr_uimm(11, 18, 0x1788, 64); // ldr x11, [x18, #0x1788] (CHPE_V2_CPU_AREA_INFO*)
    a.str_uimm(ZR, 11, 0, 8); // strb wzr, [x11] (InSimulation = 0)
    a.emit(0x5800_0089); // ldr x9, .+16 (target_f)
    a.emit(0x5800_00b0); // ldr x16, .+20 (entry_thunk)
    a.emit(0x910000ff); // mov sp, x7 (add sp, x7, #0)
    a.emit(0xd61f0200); // br x16
    a.emit(target_f as u32);
    a.emit((target_f >> 32) as u32);
    a.emit(entry_thunk as u32);
    a.emit((entry_thunk >> 32) as u32);
}

/// `RetToEntryThunk` jumps straight back to the caller's landing pad with zero IBC lookup.
pub fn compile_ec_stub(target_f: u64, entry_thunk: u64) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503201f); // revocable NOP gate (offset 0)
    emit_ec_stub_body(&mut a, target_f, entry_thunk);
    a.code
}

/// Fast inline NEON `memcpy`/`memmove(rcx=dst, rdx=src, r8=len) -> rax=dst` stub directly in JIT
/// code, bypassing the ~60-instruction ARM64EC entry_thunk + RetToEntryThunk round-trip!
/// 100% overlap-safe (handles both forward and backward overlap) and preserves all callee-saved
/// regs plus `x0, x1, x2, x11, x16, x17, x18, x30, sp`.
pub fn compile_inline_memcpy_stub(order_memory: bool) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate (offset 0)
    a.mov(8, 0); // RAX = dst
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    let done_zero = a.cbz(2, 64);
    if order_memory {
        a.emit(DMB_ST);
    }
    a.sub_imm(ZR, 2, 16, false, 64, true); // cmp x2, #16
    let gt16 = a.branch(hex_spell::arm64::HI);

    // 1..=16 bytes (reads all inputs before writing -> automatically overlap-safe!)
    a.sub_imm(ZR, 2, 8, false, 64, true);
    let lt8 = a.branch(hex_spell::arm64::LO);
    a.sub_imm(12, 2, 8, false, 64, false);
    a.ldr_uimm(9, 1, 0, 64);
    a.ldr_reg(10, 1, 12, 64, 3, false);
    a.str_uimm(9, 0, 0, 64);
    a.str_reg(10, 0, 12, 64, 3, false);
    let done1 = a.b_uncond();

    a.patch(lt8);
    a.sub_imm(ZR, 2, 4, false, 64, true);
    let lt4 = a.branch(hex_spell::arm64::LO);
    a.sub_imm(12, 2, 4, false, 64, false);
    a.ldr_uimm(9, 1, 0, 32);
    a.ldr_reg(10, 1, 12, 32, 3, false);
    a.str_uimm(9, 0, 0, 32);
    a.str_reg(10, 0, 12, 32, 3, false);
    let done2 = a.b_uncond();

    a.patch(lt4);
    a.lsr_imm(12, 2, 1, 64);
    a.sub_imm(7, 2, 1, false, 64, false);
    a.ldr_uimm(9, 1, 0, 8);
    a.ldr_reg(10, 1, 12, 8, 3, false);
    a.ldr_reg(6, 1, 7, 8, 3, false);
    a.str_uimm(9, 0, 0, 8);
    a.str_reg(10, 0, 12, 8, 3, false);
    a.str_reg(6, 0, 7, 8, 3, false);
    let done3 = a.b_uncond();

    // > 16 bytes
    a.patch(gt16);
    a.sub_imm(ZR, 2, 32, false, 64, true);
    let gt32 = a.branch(hex_spell::arm64::HI);
    a.sub_imm(12, 2, 16, false, 64, false);
    a.vldr_uimm(14, 1, 0, 128);
    a.vldr_reg(15, 1, 12, 128, 3, false);
    a.vstr_uimm(14, 0, 0, 128);
    a.vstr_reg(15, 0, 12, 128, 3, false);
    let done4 = a.b_uncond();

    // > 32 bytes: overlap check (dst == src -> done; 0 < dst - src < len -> backward)
    a.patch(gt32);
    a.sub(9, 0, 1);
    let done_same = a.cbz(9, 64);
    a.cmp(9, 2);
    let bwd = a.branch(hex_spell::arm64::LO);

    // Forward 64-byte unrolled NEON loop + 32-byte + binary-decomposition tail (16, 8, 4, 2, 1).
    a.mov(6, 0);
    a.mov(7, 1);
    a.mov(12, 2);
    a.sub_imm(ZR, 12, 64, false, 64, true);
    let lt64 = a.branch(hex_spell::arm64::LO);
    let fwd64 = a.pos();
    a.emit(0xacc1_3cee); // ldp q14, q15, [x7], #32
    a.emit(0xac81_3cce); // stp q14, q15, [x6], #32
    a.emit(0xacc1_3cee); // ldp q14, q15, [x7], #32
    a.emit(0xac81_3cce); // stp q14, q15, [x6], #32
    a.sub_imm(12, 12, 64, false, 64, false);
    a.sub_imm(ZR, 12, 64, false, 64, true);
    a.back(hex_spell::arm64::HS, fwd64);
    a.patch(lt64);
    a.sub_imm(ZR, 12, 32, false, 64, true);
    let lt32_tail = a.branch(hex_spell::arm64::LO);
    a.emit(0xacc1_3cee); // ldp q14, q15, [x7], #32
    a.emit(0xac81_3cce); // stp q14, q15, [x6], #32
    a.sub_imm(12, 12, 32, false, 64, false);
    a.patch(lt32_tail);

    let done_fwd0 = a.cbz(12, 64);
    let no16 = a.tbz(12, 4);
    a.vldr_uimm(14, 7, 0, 128);
    a.vstr_uimm(14, 6, 0, 128);
    a.add_imm(7, 7, 16, false, 64, false);
    a.add_imm(6, 6, 16, false, 64, false);
    a.patch(no16);
    let no8 = a.tbz(12, 3);
    a.ldr_post(9, 7, 8, 64);
    a.str_uimm(9, 6, 0, 64);
    a.add_imm(6, 6, 8, false, 64, false);
    a.patch(no8);
    let no4 = a.tbz(12, 2);
    a.ldr_post(9, 7, 4, 32);
    a.str_uimm(9, 6, 0, 32);
    a.add_imm(6, 6, 4, false, 64, false);
    a.patch(no4);
    let no2 = a.tbz(12, 1);
    a.ldr_post(9, 7, 2, 16);
    a.str_uimm(9, 6, 0, 16);
    a.add_imm(6, 6, 2, false, 64, false);
    a.patch(no2);
    let no1 = a.tbz(12, 0);
    a.ldr_uimm(9, 7, 0, 8);
    a.str_uimm(9, 6, 0, 8);
    a.patch(no1);
    let done5 = a.b_uncond();

    // Backward copy (0 < dst - src < len, len > 32)
    a.patch(bwd);
    a.add(6, 0, 2);
    a.add(7, 1, 2);
    a.mov(12, 2);
    let bwd_loop = a.pos();
    a.sub_imm(7, 7, 16, false, 64, false);
    a.sub_imm(6, 6, 16, false, 64, false);
    a.vldr_uimm(14, 7, 0, 128);
    a.vstr_uimm(14, 6, 0, 128);
    a.sub_imm(12, 12, 16, false, 64, false);
    a.sub_imm(ZR, 12, 16, false, 64, true);
    a.back(hex_spell::arm64::HS, bwd_loop);
    let done_bwd0 = a.cbz(12, 64);
    let bwd_tail = a.pos();
    a.sub_imm(7, 7, 1, false, 64, false);
    a.sub_imm(6, 6, 1, false, 64, false);
    a.ldr_uimm(9, 7, 0, 8);
    a.str_uimm(9, 6, 0, 8);
    a.sub_imm(12, 12, 1, false, 64, true);
    a.back(hex_spell::arm64::NE, bwd_tail);

    for p in [done1, done2, done3, done4, done_same, done_fwd0, done5, done_bwd0] {
        a.patch(p);
    }
    if order_memory {
        a.emit(DMB_LD);
    }
    a.patch(done_zero);
    a.ldr_post(6, 15, 8, 64); // pop guest return RIP
    a.emit(0xd65f_03c0); // hardware RAS ret
    a.code
}

/// Fast inline NEON `memset(rcx=dst, rdx=val, r8=len) -> rax=dst` stub directly in JIT code.
pub fn compile_inline_memset_stub(order_memory: bool) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate (offset 0)
    a.mov(8, 0); // RAX = dst
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    let done_zero = a.cbz(2, 64);
    if order_memory {
        a.emit(DMB_ST);
    }
    a.emit(0x4e01_0c2e); // dup v14.16b, w1
    a.emit(0x9e66_01c9); // fmov x9, d14
    a.sub_imm(ZR, 2, 16, false, 64, true);
    let gt16 = a.branch(hex_spell::arm64::HI);

    a.sub_imm(ZR, 2, 8, false, 64, true);
    let lt8 = a.branch(hex_spell::arm64::LO);
    a.sub_imm(12, 2, 8, false, 64, false);
    a.str_uimm(9, 0, 0, 64);
    a.str_reg(9, 0, 12, 64, 3, false);
    let done1 = a.b_uncond();

    a.patch(lt8);
    a.sub_imm(ZR, 2, 4, false, 64, true);
    let lt4 = a.branch(hex_spell::arm64::LO);
    a.sub_imm(12, 2, 4, false, 64, false);
    a.str_uimm(9, 0, 0, 32);
    a.str_reg(9, 0, 12, 32, 3, false);
    let done2 = a.b_uncond();

    a.patch(lt4);
    a.lsr_imm(12, 2, 1, 64);
    a.sub_imm(7, 2, 1, false, 64, false);
    a.str_uimm(9, 0, 0, 8);
    a.str_reg(9, 0, 12, 8, 3, false);
    a.str_reg(9, 0, 7, 8, 3, false);
    let done3 = a.b_uncond();

    a.patch(gt16);
    a.sub_imm(ZR, 2, 32, false, 64, true);
    let gt32 = a.branch(hex_spell::arm64::HI);
    a.sub_imm(12, 2, 16, false, 64, false);
    a.vstr_uimm(14, 0, 0, 128);
    a.vstr_reg(14, 0, 12, 128, 3, false);
    let done4 = a.b_uncond();

    a.patch(gt32);
    a.mov(6, 0);
    a.mov(12, 2);
    a.sub_imm(ZR, 12, 64, false, 64, true);
    let ms_lt64 = a.branch(hex_spell::arm64::LO);
    let loop64 = a.pos();
    a.emit(0xac81_38ce); // stp q14, q14, [x6], #32
    a.emit(0xac81_38ce); // stp q14, q14, [x6], #32
    a.sub_imm(12, 12, 64, false, 64, false);
    a.sub_imm(ZR, 12, 64, false, 64, true);
    a.back(hex_spell::arm64::HS, loop64);
    a.patch(ms_lt64);
    a.sub_imm(ZR, 12, 32, false, 64, true);
    let ms_lt32 = a.branch(hex_spell::arm64::LO);
    a.emit(0xac81_38ce); // stp q14, q14, [x6], #32
    a.sub_imm(12, 12, 32, false, 64, false);
    a.patch(ms_lt32);
    let done_loop0 = a.cbz(12, 64);
    a.sub_imm(12, 2, 32, false, 64, false);
    a.add(6, 0, 12);
    a.emit(0xad00_38ce); // stp q14, q14, [x6]

    for p in [done1, done2, done3, done4, done_loop0] {
        a.patch(p);
    }
    if order_memory {
        a.emit(DMB_ST);
    }
    a.patch(done_zero);
    a.ldr_post(6, 15, 8, 64); // pop guest return RIP
    a.emit(0xd65f_03c0); // hardware RAS ret
    a.code
}

/// Fast inline `memcmp(rcx=a, rdx=b, r8=len) -> eax (-1, 0, +1)` directly in JIT context.
pub fn compile_inline_memcmp_stub(order_memory: bool) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate
    a.mov(8, ZR); // RAX = 0
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    let done_zero = a.cbz(2, 64);
    a.mov(6, 0);
    a.mov(7, 1);
    a.mov(12, 2);
    a.sub_imm(ZR, 12, 8, false, 64, true);
    let lt8 = a.branch(hex_spell::arm64::LO);
    let loop8 = a.pos();
    a.ldr_post(9, 6, 8, 64);
    a.ldr_post(10, 7, 8, 64);
    a.cmp(9, 10);
    let diff8 = a.branch(hex_spell::arm64::NE);
    a.sub_imm(12, 12, 8, false, 64, false);
    a.sub_imm(ZR, 12, 8, false, 64, true);
    a.back(hex_spell::arm64::HS, loop8);

    a.patch(lt8);
    let done_eq = a.cbz(12, 64);
    let loop1 = a.pos();
    a.ldr_post(9, 6, 1, 8);
    a.ldr_post(10, 7, 1, 8);
    a.op(0x6b00_0000, ZR, 9, 10); // cmp w9, w10
    let diff1 = a.branch(hex_spell::arm64::NE);
    a.sub_imm(12, 12, 1, false, 64, true);
    a.back(hex_spell::arm64::NE, loop1);
    let done_eq2 = a.b_uncond();

    a.patch(diff8);
    a.emit(0xdac0_0d29); // rev x9, x9
    a.emit(0xdac0_0d4a); // rev x10, x10
    a.cmp(9, 10);
    a.patch(diff1);
    // HI (8) -> w8 = 1; LO -> w8 = -1 (0xffff_ffff)
    a.emit(0x1a9f_97e8); // cset w8, hi (csinc w8, wzr, wzr, ls)
    a.emit(0x5a9f_2108); // csinv w8, w8, wzr, hs (if hs -> w8=1, else ~0 = -1)

    for p in [done_eq, done_eq2] {
        a.patch(p);
    }
    if order_memory {
        a.emit(DMB_LD);
    }
    a.patch(done_zero);
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    a.code
}

/// Fast inline `strcmp(rcx=a, rdx=b) -> eax (-1, 0, +1)` directly in JIT context.
pub fn compile_inline_strcmp_stub(order_memory: bool) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    a.mov(6, 0);
    a.mov(7, 1);
    let loop1 = a.pos();
    a.ldr_post(9, 6, 1, 8);
    a.ldr_post(10, 7, 1, 8);
    a.op(0x6b00_0000, ZR, 9, 10); // cmp w9, w10
    let diff = a.branch(hex_spell::arm64::NE);
    let done_z = a.cbz(9, 32);
    let back = a.b_uncond();
    a.target(back, loop1);
    a.patch(done_z);
    a.mov(8, ZR);
    let done_eq = a.b_uncond();
    a.patch(diff);
    a.emit(0x1a9f_97e8); // cset w8, hi
    a.emit(0x5a9f_2108); // csinv w8, w8, wzr, hs
    a.patch(done_eq);
    if order_memory {
        a.emit(DMB_LD);
    }
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    a.code
}

/// Fast page-fault-safe inline `strlen(rcx=s) -> rax` using aligned 8-byte SWAR scan.
pub fn compile_inline_strlen_stub(order_memory: bool) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    a.mov(6, 0);
    let align_loop = a.pos();
    let enc7 = hex_spell::arm64::encode_logical_imm(7, 64).unwrap();
    a.emit(0xf200_0000 | enc7 | (6 << 5) | ZR); // tst x6, #7
    let aligned = a.branch(hex_spell::arm64::EQ);
    a.ldr_post(9, 6, 1, 8);
    let found_head = a.cbz(9, 32);
    let back_align = a.b_uncond();
    a.target(back_align, align_loop);

    a.patch(aligned);
    let enc01 = hex_spell::arm64::encode_logical_imm(0x0101_0101_0101_0101u64, 64).unwrap();
    let enc80 = hex_spell::arm64::encode_logical_imm(0x8080_8080_8080_8080u64, 64).unwrap();
    a.emit(0xb200_0000 | enc01 | (ZR << 5) | 10); // mov x10, #0x0101...
    a.emit(0xb200_0000 | enc80 | (ZR << 5) | 12); // mov x12, #0x8080...
    let swar = a.pos();
    a.ldr_post(9, 6, 8, 64);
    a.sub(7, 9, 10); // sub x7, x9, x10 (never clobber x11 = IMG_ANCHOR!)
    a.op(0x8a20_0000, 7, 7, 9); // bic x7, x7, x9
    a.op(0xea00_0000, ZR, 7, 12); // tst x7, x12
    a.back(hex_spell::arm64::EQ, swar);

    a.op(0x8a00_0000, 7, 7, 12); // and x7, x7, x12
    a.emit(0xdac0_00e7); // rbit x7, x7
    a.emit(0xdac0_10e7); // clz x7, x7
    a.sub_imm(6, 6, 8, false, 64, false);
    a.emit(0x8b47_0ccc); // add x12, x6, x7, lsr #3
    a.sub(8, 12, 0);
    let done_swar = a.b_uncond();

    a.patch(found_head);
    a.sub_imm(6, 6, 1, false, 64, false);
    a.sub(8, 6, 0);
    a.patch(done_swar);
    if order_memory {
        a.emit(DMB_LD);
    }
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    a.code
}

/// Fast inline `fabsf(xmm0) -> xmm0` / `fabs(xmm0) -> xmm0` (exact for all IEEE-754 values incl. NaN).
pub fn compile_inline_fabs_stub(is_f64: bool) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate
    a.emit(if is_f64 { 0x1e60_c000 } else { 0x1e20_c000 }); // fabs d0/s0, d0/s0
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    a.code
}

/// Fast inline IEEE-754 rounding (`floorf`/`ceilf`/`truncf`/`roundf`/`floor`/`ceil`/`trunc`/`round`).
/// Falls back to the real ARM64EC CRT export on NaN so NaN payload semantics match 100%.
pub fn compile_inline_fp_round_stub(
    frint_insn: u32,
    is_f64: bool,
    target_f: u64,
    entry_thunk: u64,
) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    a.emit(if is_f64 { 0x1e60_2000 } else { 0x1e20_2000 }); // fcmp d0/s0, d0/s0
    let nan = a.branch(6); // b.vs fallback
    a.emit(frint_insn); // frint{m,p,z,a} d0/s0, d0/s0
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    a.patch(nan);
    emit_ec_stub_body(&mut a, target_f, entry_thunk);
    a.code
}

/// Fast inline IEEE-754 `sqrtf(xmm0)` / `sqrt(xmm0)` with exact EC fallback on `x < 0` (EDOM) or NaN.
pub fn compile_inline_sqrt_stub(is_f64: bool, target_f: u64, entry_thunk: u64) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    a.emit(if is_f64 { 0x1e60_2008 } else { 0x1e20_2008 }); // fcmp d0/s0, #0.0
    let slow = a.branch(11); // b.lt fallback (true iff x < 0.0 || NaN)
    a.emit(if is_f64 { 0x1e61_c000 } else { 0x1e21_c000 }); // fsqrt d0/s0, d0/s0
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    a.patch(slow);
    emit_ec_stub_body(&mut a, target_f, entry_thunk);
    a.code
}

/// Fast inline `lroundf(xmm0) -> eax` matching Win64 ucrtbase.dll (32-bit `long`, EC fallback on ERANGE/NaN).
pub fn compile_inline_lroundf_stub(target_f: u64, entry_thunk: u64) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    a.emit(0x1e26_400e); // frinta s14, s0
    a.emit(0x1e38_01c8); // fcvtzs w8, s14 (guest EAX = w8)
    a.emit(0x4a88_7d09); // eor w9, w8, w8, asr #31 (0x7fff_ffff iff i32::MIN or i32::MAX)
    a.add_imm(ZR, 9, 1, false, 32, true); // adds wzr, w9, #1 (V=1 iff saturated/NaN/Inf/2^31)
    let slow1 = a.branch(6); // b.vs fallback
    a.emit(0x1e22_010f); // scvtf s15, w8
    a.emit(0x1e2f_21c0); // fcmp s14, s15
    let slow2 = a.branch(hex_spell::arm64::NE);
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    a.patch(slow1);
    a.patch(slow2);
    emit_ec_stub_body(&mut a, target_f, entry_thunk);
    a.code
}

/// Fast inline `llround(xmm0) -> rax` matching Win64 ucrtbase.dll (64-bit `long long`, EC fallback on ERANGE/NaN).
pub fn compile_inline_llround_stub(target_f: u64, entry_thunk: u64) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    a.emit(0x1e66_400e); // frinta d14, d0
    a.emit(0x9e78_01c8); // fcvtzs x8, d14 (guest RAX = x8)
    a.emit(0xca88_fd09); // eor x9, x8, x8, asr #63 (0x7fff... iff i64::MIN or i64::MAX)
    a.add_imm(ZR, 9, 1, false, 64, true); // adds xzr, x9, #1 (V=1 iff saturated/NaN/Inf/2^63)
    let slow1 = a.branch(6); // b.vs fallback
    a.emit(0x9e62_010f); // scvtf d15, x8
    a.emit(0x1e6f_21c0); // fcmp d14, d15
    let slow2 = a.branch(hex_spell::arm64::NE);
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    a.patch(slow1);
    a.patch(slow2);
    emit_ec_stub_body(&mut a, target_f, entry_thunk);
    a.code
}

#[inline(always)]
fn update_zext(zext: &mut [u8; 16], i: &iced_x86::Instruction) {
    let m = i.mnemonic();
    if matches!(m, Cmp | Test | Bt | Nop | Fnop | Pause | Mfence | Lfence | Sfence) {
        return;
    }
    if i.is_string_instruction() {
        *zext = [0; 16];
        return;
    }
    if i.op0_kind() == OpKind::Register && i.op0_register().is_gpr() {
        let d = i.op0_register().full_register().number();
        if m == Mulx && i.op1_kind() == OpKind::Register && i.op1_register().is_gpr() {
            let d1 = i.op1_register().full_register().number();
            zext[d] = if hex_spell::width(i, 0) == 32 { 32 } else { 0 };
            zext[d1] = zext[d];
            return;
        }
        let w0 = hex_spell::width(i, 0);
        match m {
            Movzx if w0 >= 32 => {
                zext[d] = hex_spell::width(i, 1) as u8;
                return;
            }
            And if i.try_immediate(1).is_ok() => {
                if w0 <= 16 {
                    if zext[d] > 0 && zext[d] <= w0 as u8 {
                        return;
                    }
                    zext[d] = 0;
                } else {
                    let v = i.immediate(1) & if w0 == 32 { 0xffff_ffff } else { u64::MAX };
                    zext[d] = if v <= 0xff {
                        8
                    } else if v <= 0xffff {
                        16
                    } else if w0 == 32 || v <= 0xffff_ffff {
                        32
                    } else {
                        0
                    };
                }
                return;
            }
            Shr if w0 >= 32 && let Ok(cnt) = i.try_immediate(1) => {
                let k = (cnt as u32) & (w0 - 1);
                let rem = w0 - k;
                zext[d] = if rem <= 8 {
                    8
                } else if rem <= 16 {
                    16
                } else if rem <= 32 {
                    32
                } else {
                    0
                };
                return;
            }
            Shr if matches!(w0, 8 | 16)
                && !matches!(
                    i.op0_register(),
                    iced_x86::Register::AH
                        | iced_x86::Register::BH
                        | iced_x86::Register::CH
                        | iced_x86::Register::DH
                )
                && i.try_immediate(1).is_ok() =>
            {
                if zext[d] > 0 && zext[d] <= w0 as u8 {
                    return;
                }
                zext[d] = 0;
                return;
            }
            Mov if matches!(w0, 8 | 16)
                && !matches!(
                    i.op0_register(),
                    iced_x86::Register::AH
                        | iced_x86::Register::BH
                        | iced_x86::Register::CH
                        | iced_x86::Register::DH
                )
                && let Ok(imm) = i.try_immediate(1) =>
            {
                if zext[d] > 0 && zext[d] <= w0 as u8 {
                    if w0 == 16 && zext[d] == 8 && (imm & 0xff00) != 0 {
                        zext[d] = 16;
                    }
                    return;
                }
                zext[d] = 0;
                return;
            }
            Mov if w0 >= 32 && let Ok(imm) = i.try_immediate(1) => {
                let v = if w0 == 32 { imm & 0xffff_ffff } else { imm };
                zext[d] = if v <= 0xff {
                    8
                } else if v <= 0xffff {
                    16
                } else if w0 == 32 || v <= 0xffff_ffff {
                    32
                } else {
                    0
                };
                return;
            }
            Xor | Sub
                if w0 >= 32
                    && i.op1_kind() == OpKind::Register
                    && i.op1_register() == i.op0_register() =>
            {
                zext[d] = 8;
                return;
            }
            Mov if w0 == 32 => {
                if i.op1_kind() == OpKind::Register && i.op1_register().is_gpr() {
                    let s = i.op1_register().full_register().number();
                    zext[d] = if zext[s] > 0 && zext[s] <= 32 { zext[s] } else { 32 };
                } else {
                    zext[d] = 32;
                }
                return;
            }
            Cmovb | Cmovae | Cmove | Cmovne | Cmovbe | Cmova | Cmovs | Cmovns | Cmovp
            | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg
                if w0 == 16 =>
            {
                // 16-bit CMOVcc never writes bits [63:16]; preserve known <=16-bit zero-extension!
                if zext[d] > 0 && zext[d] <= 16 {
                    if i.op1_kind() == OpKind::Register && i.op1_register().is_gpr() {
                        let s = i.op1_register().full_register().number();
                        zext[d] = if zext[s] > 0 && zext[s] <= 16 {
                            zext[d].max(zext[s])
                        } else {
                            16
                        };
                    } else {
                        zext[d] = 16;
                    }
                } else {
                    zext[d] = 0;
                }
                return;
            }
            Setb | Setae | Seta | Setbe | Sete | Setne | Seto | Setno | Sets | Setns | Setp
            | Setnp | Setl | Setge | Setle | Setg
                if !matches!(
                    i.op0_register(),
                    iced_x86::Register::AH
                        | iced_x86::Register::BH
                        | iced_x86::Register::CH
                        | iced_x86::Register::DH
                ) =>
            {
                if zext[d] > 0 && zext[d] <= 8 {
                    return;
                }
                zext[d] = 0;
                return;
            }
            _ => {
                // On x86-64, low 8/16-bit writes (not AH/BH/CH/DH) never modify bits [63:w0]:
                // if upper bits were already zero (`zext[d] > 0 && zext[d] <= w0`), preserve them!
                if matches!(w0, 8 | 16)
                    && !matches!(
                        i.op0_register(),
                        iced_x86::Register::AH
                            | iced_x86::Register::BH
                            | iced_x86::Register::CH
                            | iced_x86::Register::DH
                    )
                    && matches!(
                        m,
                        Add | Sub
                            | Adc
                            | Sbb
                            | And
                            | Or
                            | Xor
                            | Inc
                            | Dec
                            | Neg
                            | Not
                            | Shl
                            | Sal
                            | Shr
                            | Sar
                            | Ror
                            | Rol
                            | Mov
                    )
                {
                    if zext[d] > 0 && zext[d] <= w0 as u8 {
                        zext[d] = if matches!(m, Xor | Sub)
                            && i.op1_kind() == OpKind::Register
                            && i.op1_register() == i.op0_register()
                        {
                            8
                        } else {
                            w0 as u8
                        };
                    } else {
                        zext[d] = 0;
                    }
                    return;
                }
                // Any 32-bit GPR writer that unconditionally writes the full 32-bit destination
                // zero-extends bits [63:32] on x86-64 (enabling ALCHEMY's `narrow` rule!).
                zext[d] = if w0 == 32
                    && matches!(
                        m,
                        Add | Sub
                            | Adc
                            | Adcx
                            | Adox
                            | Sbb
                            | Or
                            | Xor
                            | Inc
                            | Dec
                            | Neg
                            | Not
                            | Shl
                            | Sal
                            | Sar
                            | Ror
                            | Rol
                            | Lea
                            | Bswap
                            | Popcnt
                            | Lzcnt
                            | Tzcnt
                            | Cmovb
                            | Cmovae
                            | Cmove
                            | Cmovne
                            | Cmovbe
                            | Cmova
                            | Cmovs
                            | Cmovns
                            | Cmovp
                            | Cmovnp
                            | Cmovl
                            | Cmovge
                            | Cmovle
                            | Cmovg
                    ) {
                    32
                } else {
                    0
                };
            }
        }
    }
    if matches!(m, Xchg | Xadd) && i.op1_kind() == OpKind::Register && i.op1_register().is_gpr() {
        zext[i.op1_register().full_register().number()] = 0;
    }
    if matches!(m, Cmpxchg) {
        zext[hex_state::RAX] = 0;
    }
    if matches!(m, Cmpxchg8b | Cmpxchg16b) {
        zext[hex_state::RAX] = 0;
        zext[hex_state::RDX] = 0;
    }
    if matches!(m, Lahf | Xlatb) {
        zext[hex_state::RAX] = 0;
    }
    if matches!(m, Loop | Loope | Loopne | Pcmpestri | Pcmpistri | Vpcmpestri | Vpcmpistri) {
        zext[hex_state::RCX] = 0;
    }
    if matches!(m, Rdtsc | Rdtscp | Xgetbv) {
        zext[hex_state::RAX] = 0;
        zext[hex_state::RDX] = 0;
        if m == Rdtscp {
            zext[hex_state::RCX] = 0;
        }
    }
    if matches!(m, Cpuid) {
        zext[hex_state::RAX] = 0;
        zext[hex_state::RBX] = 0;
        zext[hex_state::RCX] = 0;
        zext[hex_state::RDX] = 0;
    }
    if matches!(m, Mul | Imul | Div | Idiv) && i.op_count() == 1 {
        zext[hex_state::RAX] = 0;
        zext[hex_state::RDX] = 0;
    }
    if matches!(m, Cwd | Cdq | Cqo) {
        zext[hex_state::RDX] = 0;
    }
    if matches!(m, Cbw | Cwde | Cdqe) {
        zext[hex_state::RAX] = 0;
    }
    if matches!(m, Leave) {
        zext[hex_state::RSP] = 0;
        zext[hex_state::RBP] = 0;
    }
    if i.is_stack_instruction() {
        zext[hex_state::RSP] = 0;
    }
}

#[inline(always)]
fn can_fault(i: &iced_x86::Instruction) -> bool {
    x87_waits(i.mnemonic())
        || handles_mmx(i)
        || i.is_string_instruction()
        || i.is_stack_instruction()
        || matches!(
            i.mnemonic(),
            Div | Idiv | Int | Int3 | Into | Ud0 | Ud1 | Ud2 | Syscall | Sysenter | Xlatb
        )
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
fn rsp_escapes(i: &iced_x86::Instruction) -> bool {
    use iced_x86::Register as R;
    let is_rsp = |r: R| r.full_register() == R::RSP;
    if matches!(i.mnemonic(), Leave | Enter) {
        return true;
    }
    if i.mnemonic() == Lea && (is_rsp(i.memory_base()) || is_rsp(i.memory_index())) {
        return true;
    }
    if matches!(i.mnemonic(), Add | Sub)
        && i.op0_kind() == OpKind::Register
        && i.op0_register() == R::RSP
        && i.try_immediate(1).is_ok()
    {
        return false;
    }
    if i.is_stack_instruction() {
        return i.op_count() > 0
            && i.op0_kind() == OpKind::Register
            && is_rsp(i.op0_register());
    }
    (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Register && is_rsp(i.op_register(k)))
}

#[inline(always)]
fn is_rsp_private_mem(i: &iced_x86::Instruction) -> bool {
    use iced_x86::Register as R;
    i.memory_base() == R::RSP
        && i.memory_index() != R::RSP
        && !i.has_lock_prefix()
        && !matches!(
            i.mnemonic(),
            Lea | Bt | Btc | Btr | Bts | Xchg | Xadd | Cmpxchg | Cmpxchg8b | Cmpxchg16b
        )
        && !i.is_string_instruction()
        && !i.is_stack_instruction()
        && !matches!(i.segment_prefix(), R::FS | R::GS)
        && (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory)
}

/// TSO-legal local load-load and store-to-load value forwarding cache (4 slots on stack).
/// - Thread-private `[RSP+disp]` entries (`priv_stack = true`) survive across loads and
///   non-overlapping RSP stores (100% TSO-legal: no other thread can observe/mutate them).
/// - Shared-memory entries (`priv_stack = false`) are cleared on ANY intervening shared
///   memory load (so `Load A; Load B; Load A` never violates x86-TSO Load-Load ordering!)
///   and on any write, call, fence, atomic, join, or `publish_alt`.
#[derive(Clone, Copy)]
struct MemVal {
    base: u8,
    disp: i32,
    width: u8, // 8, 16, 32, or 64
    reg: u8,   // guest GPR index 0..15 holding value
    zext: bool,
    priv_stack: bool,
}

#[derive(Default)]
struct MemValCache {
    slots: [MemVal; 4],
    active: u8, // 4-bit validity mask (0 = empty -> instant O(1) fast-paths!)
    next: u8,
}

impl Default for MemVal {
    fn default() -> Self {
        Self {
            base: 0,
            disp: 0,
            width: 0,
            reg: 0,
            zext: false,
            priv_stack: false,
        }
    }
}

impl MemValCache {
    #[inline(always)]
    fn clear(&mut self) {
        self.active = 0;
        self.next = 0;
    }
    #[inline(always)]
    fn kill_reg(&mut self, reg: u8) {
        let mut m = self.active;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            let v = self.slots[i];
            if v.base == reg || v.reg == reg {
                self.active &= !(1u8 << i);
            }
        }
    }
    #[inline]
    fn kill_rsp_overlap(&mut self, disp: i32, bytes: i32) {
        let lo = disp as i64;
        let hi = lo + bytes as i64;
        let mut m = self.active;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            let v = self.slots[i];
            if !v.priv_stack {
                self.active &= !(1u8 << i);
            } else {
                let vlo = v.disp as i64;
                let vhi = vlo + (v.width as i64 / 8);
                if vlo < hi && lo < vhi {
                    self.active &= !(1u8 << i);
                }
            }
        }
    }
    #[inline(always)]
    fn record(
        &mut self,
        base: u8,
        disp: i32,
        width: u8,
        reg: u8,
        zext: bool,
        priv_stack: bool,
    ) {
        let mut m = self.active;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            let v = self.slots[i];
            if v.base == base && v.disp == disp {
                self.slots[i] = MemVal {
                    base,
                    disp,
                    width,
                    reg,
                    zext,
                    priv_stack,
                };
                return;
            }
        }
        let idx = if self.active != 0b1111 {
            (!self.active).trailing_zeros() as usize
        } else {
            let i = (self.next & 3) as usize;
            self.next = self.next.wrapping_add(1);
            i
        };
        self.slots[idx] = MemVal {
            base,
            disp,
            width,
            reg,
            zext,
            priv_stack,
        };
        self.active |= 1u8 << idx;
    }
    #[inline(always)]
    fn find(&self, base: u8, disp: i32, width: u8) -> Option<MemVal> {
        let mut m = self.active;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            let v = self.slots[i];
            if v.base == base && v.disp == disp && v.width == width {
                return Some(v);
            }
        }
        None
    }
    #[inline(always)]
    fn has_t3(&self) -> bool {
        let mut m = self.active;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[i].reg == 16 {
                return true;
            }
        }
        false
    }
    /// Find a cached private-stack `[RSP+disp]` 32/64-bit register (guest GPR or host `T3`)
    /// usable as the RHS of a binary ALU op (`add/sub/and/or/xor/cmp/test r, [rsp+disp]`).
    #[inline(always)]
    fn find_alu_rhs(&self, i: &iced_x86::Instruction) -> Option<u32> {
        if self.active == 0 {
            return None;
        }
        use iced_x86::Register as R;
        if !matches!(i.mnemonic(), Add | Sub | And | Or | Xor | Cmp | Test)
            || i.has_lock_prefix()
            || i.segment_prefix() != R::None
            || i.op0_kind() != OpKind::Register
            || i.op1_kind() != OpKind::Memory
            || !i.op0_register().is_gpr()
            || i.memory_base() != R::RSP
            || i.memory_index() != R::None
        {
            return None;
        }
        let w = hex_spell::width(i, 0);
        if !matches!(w, 32 | 64) {
            return None;
        }
        let disp64 = i.memory_displacement64() as i64;
        if !(i32::MIN as i64..=i32::MAX as i64).contains(&disp64) {
            return None;
        }
        let hit = self.find(hex_state::RSP as u8, disp64 as i32, w as u8)?;
        Some(if hit.reg == 16 {
            10
        } else {
            V2_GPRS[hit.reg as usize] as u32
        })
    }
    /// Try to forward a clean `MOV`/`MOVZX` load from a previously loaded/stored `[base+disp]`
    /// into a 0- or 1-instruction register move, eliminating redundant `add + ldapr`!
    #[inline(always)]
    fn try_forward(&self, a: &mut Asm, i: &iced_x86::Instruction) -> bool {
        if self.active == 0 {
            return false;
        }
        use iced_x86::Register as R;
        let m = i.mnemonic();
        if !matches!(m, Mov | Movzx)
            || i.has_lock_prefix()
            || i.segment_prefix() != R::None
            || i.op0_kind() != OpKind::Register
            || i.op1_kind() != OpKind::Memory
            || !i.memory_base().is_gpr64()
            || i.memory_index() != R::None
        {
            return false;
        }
        let dst_r = i.op0_register();
        if !dst_r.is_gpr()
            || matches!(dst_r, R::AH | R::BH | R::CH | R::DH)
        {
            return false;
        }
        let disp64 = i.memory_displacement64() as i64;
        if !(i32::MIN as i64..=i32::MAX as i64).contains(&disp64) {
            return false;
        }
        let base = i.memory_base().full_register().number() as u8;
        let disp = disp64 as i32;
        let dst_w = hex_spell::width(i, 0);
        let mem_w = if m == Movzx {
            hex_spell::width(i, 1)
        } else {
            dst_w
        };
        if !matches!(mem_w, 8 | 16 | 32 | 64) {
            return false;
        }
        let Some(hit) = self.find(base, disp, mem_w as u8) else {
            return false;
        };
        let d = V2_GPRS[dst_r.full_register().number()] as u32;
        let s = if hit.reg == 16 {
            10
        } else {
            V2_GPRS[hit.reg as usize] as u32
        };
        match m {
            Mov if dst_w == 64 => {
                if d != s {
                    a.mov(d, s);
                }
                true
            }
            Mov if dst_w == 32 => {
                if d != s || !hit.zext {
                    a.op(0x2a000000, d, ZR, s); // mov wd, ws (zero-extends!)
                }
                true
            }
            Movzx if dst_w >= 32 => {
                if hit.zext {
                    if d != s {
                        a.op(0x2a000000, d, ZR, s);
                    }
                } else {
                    a.bits(d, s, 0, mem_w);
                }
                true
            }
            Mov if matches!(dst_w, 8 | 16) => {
                if d != s {
                    a.insert(d, s, 0, dst_w);
                }
                true
            }
            _ => false,
        }
    }
    /// Update cache after instruction `i` executes.
    /// Tracks ONLY thread-private `[RSP+disp]` stack slots so compile-time cost is near-zero
    /// (~90% of `MOV`s skip `update_slow` completely!) while preserving 100% stack forwarding.
    #[inline(always)]
    fn update(
        &mut self,
        i: &iced_x86::Instruction,
        is_priv_stack: bool,
        _is_ro_load: bool,
        _forwarded: bool,
        zext: &[u8; 16],
    ) {
        if self.active == 0 && (!is_priv_stack || !matches!(i.mnemonic(), Mov | Movzx)) {
            return;
        }
        self.update_slow(i, is_priv_stack, zext);
    }
    fn update_slow(
        &mut self,
        i: &iced_x86::Instruction,
        is_priv_stack: bool,
        zext: &[u8; 16],
    ) {
        use iced_x86::Register as R;
        let m = i.mnemonic();
        if matches!(
            m,
            Nop | Fnop
                | Endbr64
                | Endbr32
                | Prefetchw
                | Prefetchnta
                | Prefetcht0
                | Prefetcht1
                | Prefetcht2
                | Pause
                | Cmp
                | Test
                | Bt
                | Ucomiss
                | Ucomisd
                | Comiss
                | Comisd
        ) || i.is_jcc_short_or_near()
        {
            return;
        }
        if i.has_lock_prefix()
            || i.is_string_instruction()
            || rsp_escapes(i)
            || matches!(
                m,
                Call | Ret
                    | Jmp
                    | Leave
                    | Enter
                    | Mfence
                    | Lfence
                    | Sfence
                    | Xchg
                    | Xadd
                    | Cmpxchg
                    | Cmpxchg8b
                    | Cmpxchg16b
                    | Fxsave
                    | Fxsave64
                    | Fxrstor
                    | Fxrstor64
                    | Xsave
                    | Xsave64
                    | Xsaveopt
                    | Xsaveopt64
                    | Xsavec
                    | Xsavec64
                    | Xrstor
                    | Xrstor64
                    | Xgetbv
                    | Cpuid
                    | Rdtsc
                    | Rdtscp
                    | Stmxcsr
                    | Vstmxcsr
                    | Vmaskmovps
                    | Vmaskmovpd
                    | Vpmaskmovd
                    | Vpmaskmovq
                    | Vgatherdps
                    | Vgatherdpd
                    | Vgatherqps
                    | Vgatherqpd
                    | Vpgatherdd
                    | Vpgatherdq
                    | Vpgatherqd
                    | Vpgatherqq
                    | Maskmovq
                    | Maskmovdqu
                    | Vmaskmovdqu
            )
        {
            self.clear();
            return;
        }
        let writes_mem = i.is_stack_instruction()
            || (i.op0_kind() == OpKind::Memory
                && !matches!(m, Cmp | Test | Bt | Comiss | Comisd | Ucomiss | Ucomisd));
        if writes_mem {
            if is_priv_stack
                && m == Mov
                && i.op0_kind() == OpKind::Memory
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_gpr()
                && !matches!(i.op1_register(), R::AH | R::BH | R::CH | R::DH)
                && i.segment_prefix() == R::None
                && i.memory_base() == R::RSP
                && i.memory_index() == R::None
            {
                let disp64 = i.memory_displacement64() as i64;
                let w = hex_spell::width(i, 0);
                if (i32::MIN as i64..=i32::MAX as i64).contains(&disp64)
                    && matches!(w, 8 | 16 | 32 | 64)
                {
                    let src = i.op1_register().full_register().number() as u8;
                    self.kill_rsp_overlap(disp64 as i32, (w / 8) as i32);
                    let is_zext =
                        w == 64 || (zext[src as usize] > 0 && zext[src as usize] <= w as u8);
                    self.record(
                        hex_state::RSP as u8,
                        disp64 as i32,
                        w as u8,
                        src,
                        is_zext,
                        true,
                    );
                    return;
                }
            }
            if is_priv_stack
                && i.segment_prefix() == R::None
                && i.memory_base() == R::RSP
                && i.memory_index() == R::None
            {
                let disp64 = i.memory_displacement64() as i64;
                let sz = i.memory_size().size() as i32;
                if sz > 0 && (i32::MIN as i64..=i32::MAX as i64).contains(&disp64) {
                    self.kill_rsp_overlap(disp64 as i32, sz);
                } else {
                    self.clear();
                }
            } else {
                // Indexed RSP writes, post-escape RSP writes, stack pushes, or potentially-aliasing
                // pointer writes (`[rcx]`, `[rbp-off]`, etc.) conservatively clear the stack cache.
                self.clear();
            }
            if i.op0_kind() == OpKind::Register && i.op0_register().is_gpr() {
                self.kill_reg(i.op0_register().full_register().number() as u8);
            }
            return;
        }
        // Register-writing instruction: kill modified GPRs, then record if clean `[RSP+disp]` load.
        if i.op0_kind() == OpKind::Register && i.op0_register().is_gpr() {
            let dst = i.op0_register().full_register().number() as u8;
            self.kill_reg(dst);
            if is_priv_stack
                && matches!(m, Mov | Movzx)
                && i.op1_kind() == OpKind::Memory
                && i.segment_prefix() == R::None
                && i.memory_base() == R::RSP
                && i.memory_index() == R::None
                && !matches!(i.op0_register(), R::AH | R::BH | R::CH | R::DH)
            {
                let disp64 = i.memory_displacement64() as i64;
                let dst_w = hex_spell::width(i, 0);
                let mem_w = if m == Movzx {
                    hex_spell::width(i, 1)
                } else {
                    dst_w
                };
                if dst != hex_state::RSP as u8
                    && (i32::MIN as i64..=i32::MAX as i64).contains(&disp64)
                    && matches!(mem_w, 8 | 16 | 32 | 64)
                    && (m == Mov || dst_w >= 32)
                {
                    let is_zext = (m == Mov && dst_w >= 32) || (m == Movzx && dst_w >= 32);
                    self.record(
                        hex_state::RSP as u8,
                        disp64 as i32,
                        mem_w as u8,
                        dst,
                        is_zext,
                        true,
                    );
                }
            }
        }
        if matches!(m, Mul | Imul | Div | Idiv) && i.op_count() == 1 {
            self.kill_reg(hex_state::RAX as u8);
            self.kill_reg(hex_state::RDX as u8);
        } else if matches!(m, Cwd | Cdq | Cqo) {
            self.kill_reg(hex_state::RDX as u8);
        } else if matches!(m, Cbw | Cwde | Cdqe) {
            self.kill_reg(hex_state::RAX as u8);
        } else if matches!(m, Loop | Loope | Loopne | Pcmpestri | Pcmpistri) {
            self.kill_reg(hex_state::RCX as u8);
        } else if m == Mulx && i.op1_kind() == OpKind::Register && i.op1_register().is_gpr() {
            self.kill_reg(i.op1_register().full_register().number() as u8);
        }
    }
}

type EaExtra = [(u32, Option<(u32, u32, u8)>); 2];
const EA_EXTRA_EMPTY: EaExtra = [(10, None), (9, None)];

#[inline]
fn kill_ea_reg(ea: &mut emit::EaCache, ea_extra: &mut EaExtra, reg: u32) {
    match *ea {
        emit::EaCache::BaseDisp(b, _) if b == reg => *ea = emit::EaCache::None,
        emit::EaCache::BaseIdxDisp(b, idx, _, _) if b == reg || idx == reg => {
            *ea = emit::EaCache::None;
        }
        _ => {}
    }
    for slot in ea_extra.iter_mut() {
        if let Some((b, idx, _)) = slot.1
            && (b == reg || idx == reg)
        {
            slot.1 = None;
        }
    }
}

/// Conservative ARM64 check: returns `false` ONLY when `word` is guaranteed NOT to write GPR `reg`.
#[inline]
fn arm64_may_write_gpr(word: u32, reg: u32) -> bool {
    let op0 = (word >> 25) & 0xf;
    match op0 {
        // Branches & system: only BL / BLR / BR / RET / SVC / MRS can clobber scratch GPRs.
        0b1010 | 0b1011 => {
            let top8 = word >> 24;
            if (word >> 26) == 0b100101 || top8 == 0xd4 || top8 == 0xd5 || top8 == 0xd6 {
                // `NOP` (0xd503201f) and `DMB` (0xd50330bf..0xd5033fbf) never write any GPR!
                word != 0xd503_201f && (word & 0xffff_f0ff) != 0xd503_30bf
            } else {
                false
            }
        }
        // Data processing — immediate & register: writes only Rd = word & 31.
        0b1000 | 0b1001 | 0b0101 | 0b1101 => (word & 31) == reg,
        // Loads and stores:
        0b0100 | 0b0110 | 0b1100 | 0b1110 => {
            // FP/SIMD unsigned-offset load/store (no writeback): never writes GPR.
            if (word & 0x3f00_0000) == 0x3d00_0000 {
                return false;
            }
            // FP/SIMD unscaled load/store (LDUR/STUR S/D/Q, no writeback): never writes GPR.
            if (word & 0x3f20_0c00) == 0x3c00_0000
                || (word & 0x3f20_0c00) == 0x3c40_0000
                || (word & 0x3f20_0c00) == 0x3c80_0000
                || (word & 0x3f20_0c00) == 0x3cc0_0000
            {
                return false;
            }
            // FP/SIMD register-offset load/store (LDR/STR S/D/Q [Xn, Xm]): never writes GPR.
            if (word & 0x3f20_0c00) == 0x3c20_0800
                || (word & 0x3f20_0c00) == 0x3c60_0800
                || (word & 0x3f20_0c00) == 0x3ca0_0800
                || (word & 0x3f20_0c00) == 0x3ce0_0800
            {
                return false;
            }
            // FP/SIMD signed-offset LDP/STP (no writeback): never writes GPR.
            if (word & 0x3f80_0000) == 0x2d00_0000 {
                return false;
            }
            // GPR unsigned-offset store (`STRB/STRH/STR W/X`): never writes GPR.
            if (word & 0x3bc0_0000) == 0x3900_0000 {
                return false;
            }
            // GPR unsigned-offset load (`LDRB/LDRH/LDR/LDRSW/etc.`): writes only Rt = word & 31.
            if (word & 0x3b40_0000) == 0x3940_0000 {
                return (word & 31) == reg;
            }
            // GPR unscaled store (`STURB/STURH/STUR`): never writes GPR.
            if (word & 0x3be0_0c00) == 0x3800_0000 {
                return false;
            }
            // GPR unscaled load (`LDURB/LDURH/LDUR/LDURSW`): writes only Rt = word & 31.
            if (word & 0x3b60_0c00) == 0x3840_0000 {
                return (word & 31) == reg;
            }
            // GPR register-offset store (`STR [Xn, Xm]`): never writes GPR.
            if (word & 0x3be0_0c00) == 0x3820_0800 {
                return false;
            }
            // GPR register-offset load (`LDR [Xn, Xm]`): writes only Rt = word & 31.
            if (word & 0x3b60_0c00) == 0x3860_0800 {
                return (word & 31) == reg;
            }
            // GPR signed-offset STP (no writeback): never writes GPR.
            if (word & 0x7fc0_0000) == 0x2900_0000 {
                return false;
            }
            // GPR signed-offset LDP (no writeback): writes Rt and Rt2.
            if (word & 0x7fc0_0000) == 0x2940_0000 {
                return (word & 31) == reg || ((word >> 10) & 31) == reg;
            }
            // Release store (`STLR{B,H,,}` and `STLUR{B,H,,}`): never writes any GPR.
            if (word & 0x3fff_fc00) == 0x089f_fc00 || (word & 0x3fe0_0c00) == 0x1900_0000 {
                return false;
            }
            // Acquire load (`LDAPR{B,H,,}`, `LDAR{B,H,,}`, `LDAPUR{B,H,,}`, `LDAPURS{B,H,W}`): writes only Rt.
            if (word & 0x3fff_fc00) == 0x38bf_c000
                || (word & 0x3fff_fc00) == 0x08df_fc00
                || (word & 0x3fe0_0c00) == 0x1940_0000
                || (word & 0x3fa0_0c00) == 0x1980_0000
            {
                return (word & 31) == reg;
            }
            // LSE `CAS{,A,L,AL}{B,H,,}`: writes only Rs = (word >> 16) & 31.
            if (word & 0x3fa0_7c00) == 0x08a0_7c00 {
                return ((word >> 16) & 31) == reg;
            }
            // LSE atomic memory ops (`LDADD*`/`LDCLR*`/`LDEOR*`/`LDSET*`/`SWP*`): writes only Rt = word & 31.
            if (word & 0x3f20_0c00) == 0x3820_0000 {
                return (word & 31) == reg;
            }
            true
        }
        // Data processing — Scalar/Vector FP & SIMD:
        0b0111 | 0b1111 => {
            if (word & 0x5f20_0c00) == 0x1e20_0800
                || (word & 0x5f20_fc00) == 0x1e20_4000
                || (word & 0x5f20_fc00) == 0x1e21_c000
                || (word & 0x5f20_fc00) == 0x1e20_2000
                || (word & 0x5f20_0c00) == 0x1e20_0400
            {
                return false;
            }
            if (word & 0x1f00_0000) == 0x0e00_0000 || (word & 0x1f00_0000) == 0x0f00_0000 {
                return ((word & 0x3fe0_fc00) == 0x0e00_3c00
                    || (word & 0x3fe0_fc00) == 0x0e00_2c00)
                    && (word & 31) == reg;
            }
            true
        }
        _ => true,
    }
}

/// Instructions whose lowering NEVER writes scratch `T2` (`x9`) or `T3` (`x10`) before using
/// `Addr` returned by `mem_addr`, making secondary `EaExtra` (`x10`/`x9`) slots 100% safe.
#[inline]
fn is_ea_extra_safe(i: &iced_x86::Instruction) -> bool {
    use iced_x86::Mnemonic::*;
    use iced_x86::Register::{AH, BH, CH, DH};
    if i.has_lock_prefix() || i.segment_prefix() != iced_x86::Register::None {
        return false;
    }
    match i.mnemonic() {
        Mov => {
            (i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Memory)
                || (i.op0_kind() == OpKind::Memory
                    && i.op1_kind() == OpKind::Register
                    && !matches!(i.op1_register(), AH | BH | CH | DH))
        }
        Movzx | Movsx | Movsxd | Movss | Movsd | Movups | Movupd | Movaps | Movapd | Movdqu
        | Movdqa | Movd | Movq | Addss | Subss | Mulss | Divss | Addsd | Subsd | Mulsd | Divsd
        | Addps | Subps | Mulps | Divps | Addpd | Subpd | Mulpd | Divpd => true,
        _ => false,
    }
}

fn update_ea_cache(
    ea: &mut emit::EaCache,
    ea_extra: &mut EaExtra,
    i: &iced_x86::Instruction,
    order_this: bool,
    use_lrcpc: bool,
    use_lrcpc2: bool,
    img_anchor: u64,
    emitted: &[u32],
) {
    use iced_x86::Register as R;
    let m = i.mnemonic();
    if emitted.is_empty()
        || matches!(
            m,
            Nop | Fnop
                | Endbr64
                | Endbr32
                | Prefetchw
                | Prefetchnta
                | Prefetcht0
                | Prefetcht1
                | Prefetcht2
                | Pause
                | Mfence
                | Lfence
                | Sfence
        )
    {
        return;
    }
    let may_call_flush = matches!(
        m,
        Inc | Dec
            | Sahf
            | Bt
            | Adc
            | Adcx
            | Adox
            | Sbb
            | Rol
            | Ror
            | Cmovb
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
    );
    if (may_call_flush && (emitted.contains(&0xf858_0209) || emitted.contains(&0xd63f0140)))
        || i.has_lock_prefix()
        || matches!(
            m,
            Div | Idiv
                | Xchg
                | Ucomiss
                | Ucomisd
                | Comiss
                | Comisd
                | Vucomiss
                | Vucomisd
                | Vcomiss
                | Vcomisd
                | Stmxcsr
                | Vstmxcsr
                | Fxsave
                | Fxsave64
                | Fxrstor
                | Fxrstor64
                | Xsave
                | Xsave64
                | Xsaveopt
                | Xsaveopt64
                | Xsavec
                | Xsavec64
                | Xrstor
                | Xrstor64
                | Vmovntdq
                | Vmovntdqa
                | Vmovntps
                | Vmovntpd
                | Vmaskmovps
                | Vmaskmovpd
                | Vpmaskmovd
                | Vpmaskmovq
                | Vpgatherdd
                | Vpgatherdq
                | Vpgatherqd
                | Vpgatherqq
                | Vgatherdps
                | Vgatherdpd
                | Vgatherqps
                | Vgatherqpd
        )
        || i.is_string_instruction()
    {
        *ea = emit::EaCache::None;
        *ea_extra = EA_EXTRA_EMPTY;
        return;
    }
    if m == Lea {
        let disp = i.memory_displacement64() as i64;
        if !(-0xff_ffff..=0xff_ffff).contains(&disp) {
            *ea = emit::EaCache::None;
            *ea_extra = EA_EXTRA_EMPTY;
            return;
        }
    } else if matches!(
        m,
        Fld | Fldz
            | Fld1
            | Fst
            | Fstp
            | Fadd
            | Faddp
            | Fsub
            | Fsubp
            | Fsubr
            | Fsubrp
            | Fmul
            | Fmulp
            | Fdiv
            | Fdivp
            | Fdivr
            | Fdivrp
            | Fsqrt
            | Fchs
            | Fabs
            | Fxch
            | Pcmpestri
            | Pcmpestrm
            | Pcmpistri
            | Pcmpistrm
    ) {
        *ea = emit::EaCache::None;
        *ea_extra = EA_EXTRA_EMPTY;
        return;
    } else if (0..i.op_count()).any(|op| i.op_kind(op) == OpKind::Memory) {
        let is_ymm_mem = i.memory_size().size() >= 32
            || (0..i.op_count()).any(|op| {
                i.op_kind(op) == OpKind::Register && i.op_register(op).is_ymm()
            });
        if is_ymm_mem {
            *ea = emit::EaCache::None;
            *ea_extra = EA_EXTRA_EMPTY;
            return;
        }
        let seg = i.segment_prefix();
        if i.is_ip_rel_memory_operand() {
            if seg == R::None && !matches!(m, Bt | Bts | Btr | Btc) {
                let wrote_x12 = emitted.iter().any(|&w| arm64_may_write_gpr(w, 12));
                if wrote_x12 {
                    let disp = i.memory_displacement64();
                    let access_w = (i.memory_size().size() as u32) * 8;
                    let force_base = use_lrcpc && access_w <= 64 && order_this;
                    if let Some((page, _)) =
                        emit::rip_rel_page_base(disp, access_w, force_base, img_anchor)
                    {
                        *ea = emit::EaCache::Const(page);
                    } else {
                        *ea = emit::EaCache::Const(disp);
                    }
                }
            } else {
                *ea = emit::EaCache::None;
            }
        } else if seg == R::None && i.memory_base().is_gpr64() && i.memory_index() == R::None {
            let disp = i.memory_displacement64() as i64;
            let access_w = (i.memory_size().size() as u32) * 8;
            let bytes = (access_w / 8).max(1) as usize;
            let force_base = use_lrcpc && access_w <= 64 && order_this;
            let wrote_ea = disp != 0
                && !(force_base && use_lrcpc2 && (-256..=255).contains(&disp))
                && (force_base
                    || !((disp >= 0
                        && (disp as usize) % bytes == 0
                        && (disp as usize) / bytes < 4096)
                        || (-256..=255).contains(&disp)));
            let wrote_x12 = emitted.iter().any(|&w| arm64_may_write_gpr(w, 12));
            if wrote_ea && wrote_x12 {
                *ea = emit::EaCache::BaseDisp(emit::gpr(i.memory_base()), disp);
            } else if wrote_x12 {
                *ea = emit::EaCache::None;
            }
        } else if seg == R::None && i.memory_base().is_gpr64() && i.memory_index().is_gpr64() {
            let disp = i.memory_displacement64() as i64;
            let access_w = (i.memory_size().size() as u32) * 8;
            let bytes = (access_w / 8).max(1) as usize;
            let force_base = use_lrcpc && access_w <= 64 && order_this;
            let scale = i.memory_index_scale() as usize;
            let b = emit::gpr(i.memory_base());
            let idx = emit::gpr(i.memory_index());
            let shift = i.memory_index_scale().trailing_zeros() as u8;
            let uses_disp_in_addr = (!force_base
                && (disp == 0
                    || (disp >= 0
                        && (disp as usize) % bytes == 0
                        && (disp as usize) / bytes < 4096)
                    || (-256..=255).contains(&disp)))
                || (force_base && use_lrcpc2 && (-256..=255).contains(&disp));
            let mut filled_extra_idx: Option<(usize, usize)> = None;
            if !force_base && uses_disp_in_addr {
                let add_pat = 0x8b00_0000u32 | ((shift as u32) << 10) | (idx << 16) | (b << 5);
                for (wi, &w) in emitted.iter().enumerate() {
                    if w == (add_pat | 10) {
                        ea_extra[0].1 = Some((b, idx, shift));
                        filled_extra_idx = Some((0, wi));
                        break;
                    } else if w == (add_pat | 9) {
                        ea_extra[1].1 = Some((b, idx, shift));
                        filled_extra_idx = Some((1, wi));
                        break;
                    }
                }
            }
            let direct_reg = !force_base && disp == 0 && (scale == 1 || scale == bytes);
            let folded_hi_uimm = !force_base && disp > 0 && {
                let lo = (disp as usize) & 0xfff;
                let hi = (disp as u64) >> 12;
                hi > 0 && hi < 4096 && lo % bytes == 0
            };
            let wrote_x12 = emitted.iter().any(|&w| arm64_may_write_gpr(w, 12));
            if !direct_reg && filled_extra_idx.is_none() && wrote_x12 {
                let ea_disp = if uses_disp_in_addr {
                    0
                } else if folded_hi_uimm {
                    disp & !0xfff
                } else {
                    disp
                };
                *ea = emit::EaCache::BaseIdxDisp(b, idx, shift, ea_disp);
            }
            for (slot_i, slot) in ea_extra.iter_mut().enumerate() {
                let skip_wi = filled_extra_idx
                    .and_then(|(si, wi)| (si == slot_i).then_some(wi));
                if emitted
                    .iter()
                    .enumerate()
                    .any(|(wi, &w)| Some(wi) != skip_wi && arm64_may_write_gpr(w, slot.0))
                {
                    slot.1 = None;
                }
            }
            let kills_reg = |reg: u32| -> bool {
                (i.op0_kind() == OpKind::Register
                    && !matches!(m, Cmp | Test | Bt)
                    && i.op0_register().is_gpr()
                    && emit::gpr(i.op0_register()) == reg)
                    || (i.is_stack_instruction() && reg == emit::gpr(R::RSP))
            };
            match *ea {
                emit::EaCache::BaseDisp(eb, _) if kills_reg(eb) => *ea = emit::EaCache::None,
                emit::EaCache::BaseIdxDisp(eb, eidx, _, _) if kills_reg(eb) || kills_reg(eidx) => {
                    *ea = emit::EaCache::None
                }
                _ => {}
            }
            for slot in ea_extra.iter_mut() {
                if let Some((eb, eidx, _)) = slot.1
                    && (kills_reg(eb) || kills_reg(eidx))
                {
                    slot.1 = None;
                }
            }
            return;
        } else {
            *ea = emit::EaCache::None;
        }
    }
    for slot in ea_extra.iter_mut() {
        if slot.1.is_some() && emitted.iter().any(|&w| arm64_may_write_gpr(w, slot.0)) {
            slot.1 = None;
        }
    }
    let kills_reg = |reg: u32| -> bool {
        (i.op0_kind() == OpKind::Register
            && !matches!(m, Cmp | Test | Bt)
            && i.op0_register().is_gpr()
            && emit::gpr(i.op0_register()) == reg)
            || (m == Xchg
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_gpr()
                && emit::gpr(i.op1_register()) == reg)
            || (i.is_stack_instruction() && reg == emit::gpr(R::RSP))
            || (m == Leave && (reg == emit::gpr(R::RSP) || reg == emit::gpr(R::RBP)))
            || (matches!(m, Mul | Imul)
                && i.op_count() == 1
                && (reg == emit::gpr(R::RAX) || reg == emit::gpr(R::RDX)))
            || (matches!(m, Cwd | Cdq | Cqo) && reg == emit::gpr(R::RDX))
            || (matches!(m, Cbw | Cwde | Cdqe) && reg == emit::gpr(R::RAX))
            || (m == Cmpxchg && reg == emit::gpr(R::RAX))
            || (m == Xadd
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_gpr()
                && emit::gpr(i.op1_register()) == reg)
            || (m == Mulx
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_gpr()
                && emit::gpr(i.op1_register()) == reg)
    };
    match *ea {
        emit::EaCache::BaseDisp(b, _) if kills_reg(b) => *ea = emit::EaCache::None,
        emit::EaCache::BaseIdxDisp(b, idx, _, _) if kills_reg(b) || kills_reg(idx) => {
            *ea = emit::EaCache::None
        }
        _ => {}
    }
    for slot in ea_extra.iter_mut() {
        if let Some((b, idx, _)) = slot.1
            && (kills_reg(b) || kills_reg(idx))
        {
            slot.1 = None;
        }
    }
}

fn link(
    a: &mut Asm,
    link_sites: &mut Vec<LinkSite>,
    cold_links: &mut StackVec<(usize, u64, bool), 16>,
    target_rip: u64,
    is_call: bool,
    inline: bool,
) {
    if inline {
        link_sites.push(LinkSite {
            host_offset: (a.pos() * 4) as u32,
            target_rip,
            is_call,
        });
        // WARD v2 requires the first word of a link site to be MOVZ x6, #imm16 or B cold_stub.
        a.imm_movz(6, target_rip);
        let mut dummy = StackVec::new();
        exit(
            a,
            if is_call {
                ExitKind::Call
            } else {
                ExitKind::Continue
            },
            0,
            false,
            &mut dummy,
        );
    } else {
        let at = a.b_uncond();
        link_sites.push(LinkSite {
            host_offset: (at * 4) as u32,
            target_rip,
            is_call,
        });
        cold_links.push((at, target_rip, is_call));
    }
}

/// Reusable per-thread scratch buffers for zero-allocation steady-state v2 compilation.
pub struct V2Scratch {
    trace: Trace,
    probe: Asm,
    pub code: Vec<u32>,
    v: Asm,
    pub guest_ranges: Vec<(u64, usize)>,
    pub insn_map: Vec<(u32, u64, u8)>,
    pub flag_recipes: Vec<(u32, hex_state::FlagRecipe)>,
    pub link_sites: Vec<LinkSite>,
    pub links: Vec<(u32, u64)>,
    pub alt_entries: Vec<(u64, u32, u32)>,
    pub pic_sites: Vec<crate::PicSiteSpec>,
    cold_traps: Vec<(usize, u64)>,
    cold_divs: Vec<emit::ColdDiv>,
    cold_fp_nans: Vec<emit::ColdFpNan>,
    scalar_misses: Vec<x87::ScalarMiss>,
    cold_fp_cmps: Vec<emit::ColdFpCmpDenorm>,
    cold_fp_cvts: Vec<emit::ColdFpCvt>,
    cold_fp_daz: Vec<emit::ColdFpCvtPd2DqDaz>,
    out_zext: Vec<[u8; 16]>,
    out_nzcv: Vec<Option<emit::Nzcv>>,
    live_scratch: liveness::LiveScratch,
    live: liveness::V2Live,
}

impl V2Scratch {
    /// Trim abnormally grown temporary buffers after compiling a large trace so per-thread
    /// scratch arenas do not retain peak spike memory permanently.
    pub fn trim_if_oversized(&mut self) {
        fn trim_vec<T>(v: &mut Vec<T>, max_cap: usize, target: usize) {
            if v.capacity() > max_cap {
                v.clear();
                v.shrink_to(target);
            }
        }
        self.trace.trim_if_oversized();
        trim_vec(&mut self.code, 4096, 2048);
        trim_vec(&mut self.v.code, 1024, 256);
        trim_vec(&mut self.probe.code, 1024, 256);
        trim_vec(&mut self.guest_ranges, 64, 16);
        trim_vec(&mut self.insn_map, 512, 256);
        trim_vec(&mut self.flag_recipes, 256, 64);
        trim_vec(&mut self.link_sites, 128, 32);
        trim_vec(&mut self.links, 128, 32);
        trim_vec(&mut self.alt_entries, 128, 32);
        trim_vec(&mut self.pic_sites, 32, 8);
        trim_vec(&mut self.cold_traps, 64, 16);
        trim_vec(&mut self.cold_divs, 32, 8);
        trim_vec(&mut self.cold_fp_nans, 32, 8);
        trim_vec(&mut self.scalar_misses, 32, 8);
        trim_vec(&mut self.cold_fp_cmps, 32, 8);
        trim_vec(&mut self.cold_fp_cvts, 32, 8);
        trim_vec(&mut self.cold_fp_daz, 32, 8);
        trim_vec(&mut self.out_zext, 256, 128);
        trim_vec(&mut self.out_nzcv, 256, 128);
        self.live_scratch.trim_if_oversized();
        self.live.trim_if_oversized();
    }
}

impl Default for V2Scratch {
    fn default() -> Self {
        Self {
            trace: Trace::default(),
            probe: Asm::default(),
            code: Vec::new(),
            v: Asm::default(),
            guest_ranges: Vec::new(),
            insn_map: Vec::new(),
            flag_recipes: Vec::new(),
            link_sites: Vec::new(),
            links: Vec::new(),
            alt_entries: Vec::new(),
            pic_sites: Vec::new(),
            cold_traps: Vec::new(),
            cold_divs: Vec::new(),
            cold_fp_nans: Vec::new(),
            scalar_misses: Vec::new(),
            cold_fp_cmps: Vec::new(),
            cold_fp_cvts: Vec::new(),
            cold_fp_daz: Vec::new(),
            out_zext: Vec::new(),
            out_nzcv: Vec::new(),
            live_scratch: liveness::LiveScratch::default(),
            live: liveness::V2Live::default(),
        }
    }
}

#[inline]
fn xmm_is_ro_sign_or_abs<F>(i: &iced_x86::Instruction, ro_safe: bool, read: &mut F) -> bool
where
    F: FnMut(u64, &mut [u8]) -> usize,
{
    if !ro_safe
        || i.op0_kind() != OpKind::Register
        || !i.op0_register().is_xmm()
        || i.op1_kind() != OpKind::Memory
        || !matches!(i.mnemonic(), Xorpd | Xorps | Andpd | Andps)
    {
        return false;
    }
    let mut buf = [0u8; 16];
    if read(i.memory_displacement64(), &mut buf) != 16 {
        return false;
    }
    let lo = u64::from_le_bytes(buf[0..8].try_into().unwrap());
    let hi = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    match i.mnemonic() {
        Xorpd => (lo & !0x8000_0000_0000_0000u64) == 0 && (hi & !0x8000_0000_0000_0000u64) == 0,
        Xorps => ((lo | hi) & !0x8000_0000_8000_0000u64) == 0,
        Andpd => (lo == 0x7fff_ffff_ffff_ffff || lo == u64::MAX)
            && (hi == 0x7fff_ffff_ffff_ffff || hi == u64::MAX),
        Andps => {
            let ok32 = |w: u32| w == 0x7fff_ffff || w == u32::MAX;
            ok32(lo as u32)
                && ok32((lo >> 32) as u32)
                && ok32(hi as u32)
                && ok32((hi >> 32) as u32)
        }
        _ => false,
    }
}

#[inline]
fn xmm_transfer_insn(
    i: &iced_x86::Instruction,
    on: u16,
    o64: u16,
    o96: u16,
    ro_sign_abs: bool,
) -> (u16, u16, u16) {
    let m = i.mnemonic();
    let mut xn = on;
    let mut x64 = o64;
    let mut x96 = o96;
    let op0_xmm = i.op0_kind() == OpKind::Register && i.op0_register().is_xmm();
    let op1_xmm = i.op_count() >= 2
        && i.op1_kind() == OpKind::Register
        && i.op1_register().is_xmm();
    let op2_xmm = i.op_count() >= 3
        && i.op2_kind() == OpKind::Register
        && i.op2_register().is_xmm();
    if !(op0_xmm || op1_xmm || op2_xmm) {
        return (xn, x64, x96);
    }
    let db = if op0_xmm {
        1u16 << i.op0_register().number()
    } else {
        0
    };
    let sb = if op1_xmm {
        1u16 << i.op1_register().number()
    } else {
        0
    };
    match m {
        Xorps | Xorpd | Pxor if op0_xmm && op1_xmm && i.op0_register() == i.op1_register() => {
            xn &= !db;
            x64 &= !db;
            x96 &= !db;
        }
        Xorpd | Xorps | Andpd | Andps if op0_xmm && ro_sign_abs => {}
        Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu if op0_xmm => {
            if op1_xmm {
                let nl = (on & db) != 0;
                let l64 = (o64 & db) != 0;
                let l96 = (o96 & db) != 0;
                xn &= !db;
                x64 &= !db;
                x96 &= !db;
                if nl { xn |= sb; }
                if l64 { x64 |= sb; }
                if l96 { x96 |= sb; }
            } else {
                xn &= !db;
                x64 &= !db;
                x96 &= !db;
            }
        }
        Movsd => {
            if op0_xmm {
                if op1_xmm {
                    if (on & db) != 0 {
                        if (o64 & db) == 0 {
                            xn &= !db;
                        }
                        xn |= sb;
                    }
                    if (o96 & db) != 0 {
                        x96 |= sb;
                    }
                } else {
                    xn &= !db;
                    x64 &= !db;
                    x96 &= !db;
                }
            } else if op1_xmm {
                // `movsd [mem], xmmS` reads low 64 bits only (never upper 64 bits).
                xn |= sb;
                x96 |= sb;
            }
        }
        Movss => {
            if op0_xmm {
                if op1_xmm {
                    if (on & db) != 0 {
                        if (o96 & db) == 0 {
                            xn &= !db;
                        }
                        xn |= sb;
                    }
                } else {
                    xn &= !db;
                    x64 &= !db;
                    x96 &= !db;
                }
            } else if op1_xmm {
                // `movss [mem], xmmS` reads lane 0 (low 32 bits) only!
                xn |= sb;
            }
        }
        Movq => {
            if op0_xmm {
                if op1_xmm {
                    let nl = (on & db) != 0;
                    let l96 = (o96 & db) != 0;
                    xn &= !db;
                    x64 &= !db;
                    x96 &= !db;
                    if nl { xn |= sb; }
                    if l96 { x96 |= sb; }
                } else {
                    xn &= !db;
                    x64 &= !db;
                    x96 &= !db;
                }
            } else if op1_xmm {
                xn |= sb;
                x96 |= sb;
            }
        }
        Movd => {
            if op0_xmm {
                xn &= !db;
                x64 &= !db;
                x96 &= !db;
            } else if op1_xmm {
                // `movd r32/[mem], xmmS` reads low 32 bits only!
                xn |= sb;
            }
        }
        Movlpd | Movlps => {
            if op0_xmm {
                if (o64 & db) == 0 {
                    xn &= !db;
                }
            } else if op1_xmm {
                xn |= sb;
                x96 |= sb;
            }
        }
        Movhpd | Movhps if op0_xmm => {
            x64 &= !db;
        }
        Addsd | Subsd | Mulsd | Divsd | Sqrtsd | Minsd | Maxsd if op0_xmm => {
            let is_sqrt = m == Sqrtsd;
            if !is_sqrt {
                x96 |= db;
            }
            if op1_xmm {
                x96 |= sb;
            }
            if (on & db) != 0 {
                if is_sqrt && (o64 & db) == 0 {
                    xn &= !db;
                }
                if op1_xmm {
                    xn |= sb;
                }
            }
        }
        Addss | Subss | Mulss | Divss | Sqrtss | Minss | Maxss if op0_xmm => {
            let is_sqrt = m == Sqrtss;
            if (on & db) != 0 {
                if is_sqrt && (o96 & db) == 0 {
                    xn &= !db;
                }
                if op1_xmm {
                    xn |= sb;
                }
            }
        }
        Addpd | Subpd | Mulpd | Divpd | Sqrtpd | Minpd | Maxpd
        | Addps | Subps | Mulps | Divps | Sqrtps | Minps | Maxps
            if op0_xmm =>
        {
            let is_sqrt = matches!(m, Sqrtpd | Sqrtps);
            let dl = (on & db) != 0;
            xn &= !db;
            x64 &= !db;
            x96 &= !db;
            if !is_sqrt {
                x64 |= db;
                x96 |= db;
                if dl {
                    xn |= db;
                }
            }
            if op1_xmm {
                x64 |= sb;
                x96 |= sb;
                if dl {
                    xn |= sb;
                }
            }
        }
        Ucomisd | Comisd => {
            x96 |= db | sb;
        }
        Ucomiss | Comiss => {}
        Cmpsd if op0_xmm => {
            x96 |= db | sb;
            if (o64 & db) == 0 {
                xn &= !db;
            }
        }
        Cmpss if op0_xmm => {
            if (o96 & db) == 0 {
                xn &= !db;
            }
        }
        Cvtsi2sd if op0_xmm => {
            if (o64 & db) == 0 {
                xn &= !db;
            }
        }
        Cvtsi2ss if op0_xmm => {
            if (o96 & db) == 0 {
                xn &= !db;
            }
        }
        Cvttsd2si | Cvtsd2si => {
            x96 |= sb;
        }
        Cvttss2si | Cvtss2si => {}
        Cvttpd2dq | Cvtpd2dq | Cvttps2dq | Cvtps2dq if op0_xmm => {
            xn &= !db;
            x64 &= !db;
            x96 &= !db;
            if op1_xmm {
                x64 |= sb;
                x96 |= sb;
            }
        }
        Cvtss2sd if op0_xmm => {
            if (on & db) != 0 {
                if (o64 & db) == 0 {
                    xn &= !db;
                }
                xn |= sb;
            }
        }
        Cvtsd2ss if op0_xmm => {
            x96 |= sb;
            if (on & db) != 0 {
                if (o96 & db) == 0 {
                    xn &= !db;
                }
                xn |= sb;
            }
        }
        Unpcklpd | Punpcklqdq if op0_xmm => {
            x64 &= !db;
            x96 |= db | sb;
            if (on & db) != 0 {
                xn |= sb;
            }
        }
        Unpckhpd | Punpckhqdq if op0_xmm => {
            x64 |= db | sb;
            x96 |= db | sb;
            if (on & db) != 0 {
                xn |= sb;
            }
        }
        Shufpd if op0_xmm => {
            let imm = i.immediate8();
            x64 &= !db;
            if (imm & 1) != 0 {
                x64 |= db;
            }
            if (imm & 2) != 0 {
                x64 |= sb;
            }
            x96 |= db | sb;
            if (on & db) != 0 {
                xn |= sb;
            }
        }
        Shufps if op0_xmm => {
            let imm = i.immediate8();
            let dl = (on & db) != 0;
            xn &= !db;
            x64 &= !db;
            x96 &= !db;
            let l0 = imm & 3;
            let l1 = (imm >> 2) & 3;
            if l0 >= 2 || l1 >= 2 {
                x64 |= db;
                x96 |= db;
            } else if l0 >= 1 || l1 >= 1 {
                x96 |= db;
            }
            if dl {
                xn |= db;
            }
            if op1_xmm {
                let l2 = (imm >> 4) & 3;
                let l3 = (imm >> 6) & 3;
                if l2 >= 2 || l3 >= 2 {
                    x64 |= sb;
                    x96 |= sb;
                } else if l2 >= 1 || l3 >= 1 {
                    x96 |= sb;
                }
                if dl {
                    xn |= sb;
                }
            }
        }
        Unpcklps | Punpckldq | Punpcklwd | Punpcklbw | Movlhps if op0_xmm => {
            let dl = (on & db) != 0;
            xn &= !db;
            x64 &= !db;
            x96 &= !db;
            x96 |= db;
            if op1_xmm {
                x96 |= sb;
            }
            if dl {
                xn |= db;
                if op1_xmm {
                    xn |= sb;
                }
            }
        }
        Pshufd if op0_xmm => {
            let imm = i.immediate8();
            let dl = (on & db) != 0;
            xn &= !db;
            x64 &= !db;
            x96 &= !db;
            if op1_xmm {
                let max_l = (imm & 3)
                    .max((imm >> 2) & 3)
                    .max((imm >> 4) & 3)
                    .max((imm >> 6) & 3);
                if max_l >= 2 {
                    x64 |= sb;
                    x96 |= sb;
                } else if max_l >= 1 {
                    x96 |= sb;
                }
                if dl {
                    xn |= sb;
                }
            }
        }
        _ => {
            let mut refs = db | sb;
            if op2_xmm {
                refs |= 1u16 << i.op2_register().number();
            }
            xn |= refs;
            x64 |= refs;
            x96 |= refs;
        }
    }
    (xn, x64, x96)
}

/// Returns `true` when an IP-relative read-only load satisfies its required alignment
/// (16B for `MOVAPS/APD/DQA/NTDQA` and 128-bit aligned VEX loads; 32B for 256-bit aligned VEX loads).
#[inline]
fn ro_load_align_ok(ins: &iced_x86::Instruction) -> bool {
    let va = ins.memory_displacement64();
    match ins.mnemonic() {
        Movaps | Movapd | Movdqa | Movntdqa => (va & 15) == 0,
        Vmovaps | Vmovapd | Vmovdqa | Vmovntdqa => {
            let align_mask = if ins.memory_size().size() > 16 { 31 } else { 15 };
            (va & align_mask) == 0
        }
        _ => true,
    }
}

/// Peek up to `max_insns` instructions at a read-only `.text` exit target (following up to
/// `depth` conditional branch splits) to compute exact incoming XMM liveness `(nan, h64, h96)`.
/// Every peeked byte range is recorded into `peek_ranges` for 100% SMC soundness.
fn peek_exit_xmm_live<F, E, R>(
    rip: u64,
    depth: u8,
    read: &mut F,
    is_ec: &mut E,
    is_readonly: &mut R,
    peek_ranges: &mut Vec<(u64, usize)>,
) -> (u16, u16, u16)
where
    F: FnMut(u64, &mut [u8]) -> usize,
    E: FnMut(u64) -> bool,
    R: FnMut(u64) -> bool,
{
    if !is_readonly(rip) || is_ec(rip) {
        return (0xffff, 0xffff, 0xffff);
    }
    let mut buf = [0u8; 160];
    let nbytes = read(rip, &mut buf);
    if nbytes == 0 {
        return (0xffff, 0xffff, 0xffff);
    }
    let mut dec = iced_x86::Decoder::with_ip(64, &buf[..nbytes], rip, iced_x86::DecoderOptions::NONE);
    let mut insns = [iced_x86::Instruction::default(); 24];
    let mut ro_sa = [false; 24];
    let mut cnt = 0usize;
    let mut end_out = (0xffffu16, 0xffffu16, 0xffffu16);
    let mut total_bytes = 0usize;
    while dec.can_decode() && cnt < insns.len() {
        let i = dec.decode();
        if i.is_invalid() {
            break;
        }
        total_bytes += i.len();
        let m = i.mnemonic();
        let i_ro = i.is_ip_rel_memory_operand()
            && (i.op0_kind() != OpKind::Memory || matches!(m, Cmp | Test | Bt | Call | Jmp))
            && !i.is_string_instruction()
            && is_readonly(i.memory_displacement64())
            && ro_load_align_ok(&i)
            && !matches!(
                m,
                Call | Jmp
                    | Ldmxcsr | Vldmxcsr
                    | Fxrstor | Fxrstor64
                    | Xrstor | Xrstor64 | Xrstors | Xrstors64
            );
        let faults = (can_fault(&i) && !i_ro)
            || matches!(
                m,
                Call | Ret
                    | Fxsave
                    | Fxsave64
                    | Fxrstor
                    | Fxrstor64
                    | Xsave
                    | Xsave64
                    | Xsaveopt
                    | Xsaveopt64
                    | Xsavec
                    | Xsavec64
                    | Xrstor
                    | Xrstor64
                    | Cpuid
                    | Syscall
                    | Int
                    | Int3
                    | Ud2
            )
            || i.has_lock_prefix();
        if faults {
            break;
        }
        if i.is_jmp_short_or_near() {
            if depth > 0 {
                end_out = peek_exit_xmm_live(
                    i.near_branch_target(),
                    depth - 1,
                    read,
                    is_ec,
                    is_readonly,
                    peek_ranges,
                );
            }
            break;
        }
        if i.is_jcc_short_or_near() {
            if depth > 0 {
                let tk = peek_exit_xmm_live(
                    i.near_branch_target(),
                    depth - 1,
                    read,
                    is_ec,
                    is_readonly,
                    peek_ranges,
                );
                let fl = peek_exit_xmm_live(
                    i.next_ip(),
                    depth - 1,
                    read,
                    is_ec,
                    is_readonly,
                    peek_ranges,
                );
                end_out = (tk.0 | fl.0, tk.1 | fl.1, tk.2 | fl.2);
            }
            break;
        }
        if i.flow_control() != iced_x86::FlowControl::Next {
            break;
        }
        ro_sa[cnt] = xmm_is_ro_sign_or_abs(&i, i_ro, read);
        insns[cnt] = i;
        cnt += 1;
    }
    if total_bytes > 0 {
        peek_ranges.push((rip, total_bytes));
    }
    let (mut xn, mut x64, mut x96) = end_out;
    for k in (0..cnt).rev() {
        (xn, x64, x96) = xmm_transfer_insn(&insns[k], xn, x64, x96, ro_sa[k]);
    }
    (xn, x64, x96)
}

/// Backward XMM liveness pass over a trace:
/// - `nan_out[k]`: bit `r` is 1 iff `xmm[r]`'s exact NaN sign/payload may be observed after `k`.
/// - `h64_out[k]`: bit `r` is 1 iff `xmm[r][127:64]` may be observed after `k`.
/// - `h96_out[k]`: bit `r` is 1 iff `xmm[r][127:32]` may be observed after `k`.
///
/// 100% OMEN, SMC & SEH sound: uses mini-CFG read-only exit peeks (tracked in `guest_ranges`)
/// and the Ordered FP Comparison NaN-Exclusion Theorem (`ucomisd/comisd + Jcc`).
fn analyse_xmm_liveness<F, E, R>(
    t: &Trace,
    ro_safe: &[bool],
    may_fault: Option<&[bool]>,
    has_back_edge: bool,
    read: &mut F,
    is_ec: &mut E,
    is_readonly: &mut R,
    peek_ranges: &mut Vec<(u64, usize)>,
) -> (
    liveness::SmallArr<u16, 64>,
    liveness::SmallArr<u16, 64>,
    liveness::SmallArr<u16, 64>,
)
where
    F: FnMut(u64, &mut [u8]) -> usize,
    E: FnMut(u64) -> bool,
    R: FnMut(u64) -> bool,
{
    let n = t.insns.len();
    let mut nan_in = liveness::SmallArr::<u16, 64>::filled(0, n);
    let mut nan_out = liveness::SmallArr::<u16, 64>::filled(0xffff, n);
    let mut h64_in = liveness::SmallArr::<u16, 64>::filled(0, n);
    let mut h64_out = liveness::SmallArr::<u16, 64>::filled(0xffff, n);
    let mut h96_in = liveness::SmallArr::<u16, 64>::filled(0, n);
    let mut h96_out = liveness::SmallArr::<u16, 64>::filled(0xffff, n);
    let mut ro_sign_abs = liveness::SmallArr::<bool, 64>::filled(false, n);
    let mut exit_target_live = liveness::SmallArr::<(u16, u16, u16), 64>::filled((0xffff, 0xffff, 0xffff), n);
    let mut dead_jb = liveness::SmallArr::<bool, 64>::filled(false, n);

    let mut any_fp = false;
    for k in 0..n {
        let i = &t.insns[k];
        if (i.op0_kind() == OpKind::Register && i.op0_register().is_xmm())
            || (i.op_count() >= 2 && i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
        {
            any_fp = true;
            if ro_safe[k] {
                ro_sign_abs[k] = xmm_is_ro_sign_or_abs(i, true, read);
            }
        }
    }
    if !any_fp {
        return (nan_out, h64_out, h96_out);
    }

    // Cache mini-CFG exit peeks for RO `.text` branch targets, and detect mathematically dead
    // `ucomisd a,b; jbe X; ...; ucomisd a,b; jb Y` (where `jbe` fall-through already proved `a > b`!).
    let mut peek_cache: [(u64, (u16, u16, u16)); 16] = [(0, (0xffff, 0xffff, 0xffff)); 16];
    let mut peek_cache_len = 0usize;
    for k in 0..n {
        let i = &t.insns[k];
        if i.mnemonic() == Jb
            && k >= 3
            && t.fall_idx[k - 1] == Some(k)
            && matches!(t.insns[k - 1].mnemonic(), Ucomisd | Comisd | Ucomiss | Comiss)
            && t.insns[k - 1].op0_kind() == OpKind::Register
            && t.insns[k - 1].op1_kind() == OpKind::Register
        {
            let cmp2 = &t.insns[k - 1];
            let r0 = cmp2.op0_register();
            let r1 = cmp2.op1_register();
            let mut p = k - 2;
            for _ in 0..5 {
                if p == 0 || t.fall_idx[p] != Some(p + 1) {
                    break;
                }
                let pi = &t.insns[p];
                if matches!(pi.mnemonic(), Jbe | Jb)
                    && t.fall_idx[p - 1] == Some(p)
                    && t.insns[p - 1].mnemonic() == cmp2.mnemonic()
                    && t.insns[p - 1].op0_kind() == OpKind::Register
                    && t.insns[p - 1].op1_kind() == OpKind::Register
                    && t.insns[p - 1].op0_register() == r0
                    && t.insns[p - 1].op1_register() == r1
                {
                    dead_jb[k] = true;
                    break;
                }
                if (pi.op0_kind() == OpKind::Register && (pi.op0_register() == r0 || pi.op0_register() == r1))
                    || pi.flow_control() != iced_x86::FlowControl::Next
                {
                    break;
                }
                p -= 1;
            }
        }
        if (i.is_jcc_short_or_near() || i.is_jmp_short_or_near())
            && t.target_idx[k].is_none()
            && !dead_jb[k]
        {
            let tgt = i.near_branch_target();
            if let Some(&(_, lv)) = peek_cache[..peek_cache_len].iter().find(|&&(a, _)| a == tgt) {
                exit_target_live[k] = lv;
            } else {
                let lv = peek_exit_xmm_live(tgt, 2, read, is_ec, is_readonly, peek_ranges);
                exit_target_live[k] = lv;
                if peek_cache_len < peek_cache.len() {
                    peek_cache[peek_cache_len] = (tgt, lv);
                    peek_cache_len += 1;
                }
            }
        }
    }

    let mut iter = 0u32;
    loop {
        let mut changed = false;
        for k in (0..n).rev() {
            let i = &t.insns[k];
            let m = i.mnemonic();
            let mut on = 0u16;
            let mut o64 = 0u16;
            let mut o96 = 0u16;
            let is_exit_insn = t.unsupported == Some(i.ip())
                || matches!(m, Call | Ret)
                || (m == Jmp && !i.is_jmp_short_or_near())
                || matches!(
                    t.inlined_ret[k],
                    Some(crate::trace::InlinedRet::Checked { .. })
                );
            if is_exit_insn {
                on = 0xffff;
                o64 = 0xffff;
                o96 = 0xffff;
            } else {
                // Ordered FP comparison NaN-Exclusion Theorem:
                // If `k` is Jcc immediately after `ucomisd/comisd/ucomiss/comiss a, b`, the
                // non-NaN edge proves `a` (and `b` if XMM) cannot be NaN in its low lane!
                let fp_non_nan_edge = if i.is_jcc_short_or_near()
                    && k > 0
                    && t.fall_idx[k - 1] == Some(k)
                    && matches!(t.insns[k - 1].mnemonic(), Ucomisd | Comisd | Ucomiss | Comiss)
                {
                    let prev = &t.insns[k - 1];
                    let is_f64 = matches!(prev.mnemonic(), Ucomisd | Comisd);
                    let mut regs = 0u16;
                    if prev.op0_kind() == OpKind::Register && prev.op0_register().is_xmm() {
                        regs |= 1u16 << prev.op0_register().number();
                    }
                    if prev.op1_kind() == OpKind::Register && prev.op1_register().is_xmm() {
                        regs |= 1u16 << prev.op1_register().number();
                    }
                    match m {
                        Jbe | Jb | Je | Jp => Some((false, is_f64, regs)), // fall-through is non-NaN
                        Ja | Jae | Jne | Jnp => Some((true, is_f64, regs)), // taken is non-NaN
                        _ => None,
                    }
                } else {
                    None
                };

                if let Some(j) = t.fall_idx[k] {
                    let mut fn_ = nan_in[j];
                    let f64 = h64_in[j];
                    let f96 = h96_in[j];
                    if let Some((false, is_f64, regs)) = fp_non_nan_edge {
                        let hi_live = if is_f64 { f64 } else { f96 };
                        fn_ &= !(regs & !hi_live);
                    }
                    on |= fn_;
                    o64 |= f64;
                    o96 |= f96;
                } else if !i.is_jmp_short_or_near() {
                    on = 0xffff;
                    o64 = 0xffff;
                    o96 = 0xffff;
                }
                if !dead_jb[k] {
                    if let Some(j) = t.target_idx[k] {
                        let mut tn = nan_in[j];
                        let t64 = h64_in[j];
                        let t96 = h96_in[j];
                        if let Some((true, is_f64, regs)) = fp_non_nan_edge {
                            let hi_live = if is_f64 { t64 } else { t96 };
                            tn &= !(regs & !hi_live);
                        }
                        on |= tn;
                        o64 |= t64;
                        o96 |= t96;
                    } else if i.is_jcc_short_or_near() || i.is_jmp_short_or_near() {
                        let (mut tn, t64, t96) = exit_target_live[k];
                        if let Some((true, is_f64, regs)) = fp_non_nan_edge {
                            let hi_live = if is_f64 { t64 } else { t96 };
                            tn &= !(regs & !hi_live);
                        }
                        on |= tn;
                        o64 |= t64;
                        o96 |= t96;
                    } else if matches!(m, Loop | Loope | Loopne | Jrcxz | Jecxz | Jcxz) {
                        on = 0xffff;
                        o64 = 0xffff;
                        o96 = 0xffff;
                    }
                }
            }
            nan_out[k] = on;
            h64_out[k] = o64;
            h96_out[k] = o96;

            let mf_k = may_fault.map_or(can_fault(i) && !ro_safe[k], |mf| mf[k]);
            let faults_k = mf_k
                || t.leaf_entry_push[k].is_some()
                || t.unsupported == Some(i.ip())
                || matches!(m, Call | Ret | Fxsave | Fxsave64 | Fxrstor | Fxrstor64 | Xsave | Xsave64 | Xsaveopt | Xsaveopt64 | Xsavec | Xsavec64 | Xrstor | Xrstor64 | Cpuid | Syscall | Int | Int3 | Ud2)
                || matches!(
                    t.inlined_ret[k],
                    Some(crate::trace::InlinedRet::Checked { .. })
                )
                || i.has_lock_prefix();
            let (in_n, in_64, in_96) = if faults_k {
                (0xffff, 0xffff, 0xffff)
            } else {
                xmm_transfer_insn(i, on, o64, o96, ro_sign_abs[k])
            };
            if in_n != nan_in[k] || in_64 != h64_in[k] || in_96 != h96_in[k] {
                nan_in[k] = in_n;
                h64_in[k] = in_64;
                h96_in[k] = in_96;
                changed = true;
            }
        }
        iter += 1;
        if !changed || !has_back_edge || iter >= 16 {
            break;
        }
    }
    (nan_out, h64_out, h96_out)
}

#[inline]
/// Track 128-bit XMM register copy aliases (`xmm_alias[dst] = src` iff `xmm[dst] == xmm[src]`).
/// Lets `shufps dst, src, 0x00/0x55/0xaa/0xff` lower to a single `DUP` even when Clang
/// interleaves independent instructions between `movaps dst, src` and `shufps dst, src, imm8`.
fn update_xmm_alias(i: &iced_x86::Instruction, alias: &mut [u8; 16]) {
    use iced_x86::Mnemonic::*;
    if matches!(
        i.mnemonic(),
        Fxrstor
            | Fxrstor64
            | Xrstor
            | Xrstor64
            | Vzeroall
            | Vpgatherdd
            | Vpgatherdq
            | Vpgatherqd
            | Vpgatherqq
            | Vgatherdps
            | Vgatherdpd
            | Vgatherqps
            | Vgatherqpd
    ) {
        *alias = [0xffu8; 16];
        return;
    }
    if i.op0_kind() == OpKind::Register && (i.op0_register().is_xmm() || i.op0_register().is_ymm()) {
        let d = i.op0_register().number();
        if d < 16 {
            for a in alias.iter_mut() {
                if *a == d as u8 {
                    *a = 0xff;
                }
            }
            alias[d] = 0xff;
            if matches!(
                i.mnemonic(),
                Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu
            ) && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
            {
                let s = i.op1_register().number();
                if s < 16 && s != d {
                    alias[d] = s as u8;
                }
            }
        }
    }
}

/// Track which XMM registers are provably all-zero (`0u128`) along straight-line code.
fn update_xmm_all_zero(i: &iced_x86::Instruction, all_zero: &mut u16) {
    let m = i.mnemonic();
    if matches!(
        m,
        Call | Ret
            | Fxrstor
            | Fxrstor64
            | Xrstor
            | Xrstor64
            | Vzeroupper
            | Vzeroall
            | Emms
            | Vpgatherdd
            | Vpgatherdq
            | Vpgatherqd
            | Vpgatherqq
            | Vgatherdps
            | Vgatherdpd
            | Vgatherqps
            | Vgatherqpd
    ) || (m == Jmp && !i.is_jmp_short_or_near())
    {
        *all_zero = 0;
        return;
    }
    if i.op0_kind() != OpKind::Register {
        return;
    }
    if i.op0_register().is_ymm() || i.op0_register().is_zmm() {
        let n = i.op0_register().number();
        if n < 16 {
            *all_zero &= !(1u16 << n);
        }
        return;
    }
    if !i.op0_register().is_xmm() {
        return;
    }
    let db = 1u16 << i.op0_register().number();
    match m {
        Xorps | Xorpd | Pxor
            if i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register() =>
        {
            *all_zero |= db;
        }
        Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu
            if i.op1_kind() == OpKind::Register && i.op1_register().is_xmm() =>
        {
            let sb = 1u16 << i.op1_register().number();
            if (*all_zero & sb) != 0 {
                *all_zero |= db;
            } else {
                *all_zero &= !db;
            }
        }
        Ucomiss | Ucomisd | Comiss | Comisd | Vucomiss | Vucomisd | Vcomiss | Vcomisd => {}
        _ => {
            *all_zero &= !db;
        }
    }
}

fn update_xmm_hi_zero(i: &iced_x86::Instruction, h64_zero: &mut u16, h96_zero: &mut u16) {
    let m = i.mnemonic();
    if matches!(
        m,
        Call | Ret
            | Fxrstor
            | Fxrstor64
            | Xrstor
            | Xrstor64
            | Vzeroupper
            | Vzeroall
            | Vpgatherdd
            | Vpgatherdq
            | Vpgatherqd
            | Vpgatherqq
            | Vgatherdps
            | Vgatherdpd
            | Vgatherqps
            | Vgatherqpd
    ) || (m == Jmp && !i.is_jmp_short_or_near())
    {
        *h64_zero = 0;
        *h96_zero = 0;
        return;
    }
    if i.op0_kind() != OpKind::Register {
        return;
    }
    if i.op0_register().is_ymm() || i.op0_register().is_zmm() {
        let n = i.op0_register().number();
        if n < 16 {
            let db = 1u16 << n;
            *h64_zero &= !db;
            *h96_zero &= !db;
        }
        return;
    }
    if !i.op0_register().is_xmm() {
        return;
    }
    let db = 1u16 << i.op0_register().number();
    match m {
        Xorps | Xorpd | Pxor
            if i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register() =>
        {
            *h64_zero |= db;
            *h96_zero |= db;
        }
        Movss | Movd if i.op1_kind() != OpKind::Register || i.op1_register().is_gpr() => {
            *h64_zero |= db;
            *h96_zero |= db;
        }
        Movsd | Movq if i.op1_kind() != OpKind::Register || i.op1_register().is_gpr() => {
            *h64_zero |= db;
            *h96_zero &= !db;
        }
        Movq if i.op1_kind() == OpKind::Register && i.op1_register().is_xmm() => {
            let sb = 1u16 << i.op1_register().number();
            *h64_zero |= db;
            if (*h96_zero & sb) != 0 {
                *h96_zero |= db;
            } else {
                *h96_zero &= !db;
            }
        }
        Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu
            if i.op1_kind() == OpKind::Register && i.op1_register().is_xmm() =>
        {
            let sb = 1u16 << i.op1_register().number();
            if (*h64_zero & sb) != 0 {
                *h64_zero |= db;
            } else {
                *h64_zero &= !db;
            }
            if (*h96_zero & sb) != 0 {
                *h96_zero |= db;
            } else {
                *h96_zero &= !db;
            }
        }
        Cvttpd2dq | Cvtpd2dq => {
            *h64_zero |= db;
            *h96_zero &= !db;
        }
        // Scalar f64 ops preserve (or zero!) d[127:64], modifying d[63:0].
        Addsd | Subsd | Mulsd | Divsd | Sqrtsd | Minsd | Maxsd | Cvtsi2sd | Cvtss2sd | Cmpsd
        | Movlpd | Movlps | Movsd => {
            *h96_zero &= !db;
        }
        // Scalar f32 ops preserve (or zero!) d[127:32].
        Addss | Subss | Mulss | Divss | Sqrtss | Minss | Maxss | Cvtsi2ss | Cvtsd2ss | Cmpss
        | Movss => {}
        Ucomisd | Comisd | Ucomiss | Comiss => {}
        _ => {
            *h64_zero &= !db;
            *h96_zero &= !db;
        }
    }
}

#[inline]
fn is_xmm_remap_safe_insn(i: &iced_x86::Instruction, daz_active: bool) -> bool {
    let m = i.mnemonic();
    if matches!(
        m,
        Div | Idiv
            | Syscall
            | Cpuid
            | Rdtsc
            | Rdtscp
            | Xgetbv
            | Int
            | Int3
            | Ud2
            | Fxsave
            | Fxsave64
            | Fxrstor
            | Fxrstor64
            | Xsave
            | Xsave64
            | Xsaveopt
            | Xsaveopt64
            | Xsavec
            | Xsavec64
            | Xrstor
            | Xrstor64
            | Ldmxcsr
            | Vldmxcsr
            | Stmxcsr
            | Vstmxcsr
            | Vzeroupper
            | Vzeroall
            | Vpgatherdd
            | Vpgatherdq
            | Vpgatherqd
            | Vpgatherqq
            | Vgatherdps
            | Vgatherdpd
            | Vgatherqps
            | Vgatherqpd
            | Loop
            | Loope
            | Loopne
            | Jrcxz
            | Jecxz
            | Jcxz
    ) {
        return false;
    }
    if m == Call && i.op0_kind() != OpKind::NearBranch64 {
        return false;
    }
    if m == Jmp && !i.is_jmp_short_or_near() {
        return false;
    }
    let mut touches_vec = false;
    for op in 0..i.op_count() {
        if i.op_kind(op) == OpKind::Register {
            let r = i.op_register(op);
            if r.is_ymm() || r.is_zmm() {
                return false;
            }
            if r.is_xmm() {
                touches_vec = true;
            }
        }
    }
    if !touches_vec {
        return true;
    }
    if i.has_lock_prefix() {
        return false;
    }
    match m {
        Movups | Movupd | Movdqu | Movaps | Movapd | Movdqa | Movss | Movsd | Movlpd | Movhpd
        | Movlps | Movhps | Movlhps | Movhlps | Shufpd | Shufps | Movd | Movq | Pmuludq | Pxor
        | Xorps | Xorpd | Por | Orps | Orpd | Pand | Andps | Andpd | Pandn | Andnps | Andnpd
        | Paddb | Paddw | Paddd | Paddq | Psubb | Psubw | Psubd | Psubq | Pcmpeqb | Pcmpeqw
        | Pcmpeqd | Pcmpgtb | Pcmpgtw | Pcmpgtd | Pmullw | Pmaxsw | Pminsw | Pmaxub | Pminub
        | Unpcklps | Unpcklpd | Punpcklbw | Punpcklwd | Punpckldq | Punpcklqdq | Unpckhps
        | Unpckhpd | Punpckhbw | Punpckhwd | Punpckhdq | Punpckhqdq | Pshufd | Pslldq | Psrldq
        | Pmovmskb | Movmskps | Movmskpd | Addss | Subss | Mulss | Divss | Sqrtss | Addsd
        | Subsd | Mulsd | Divsd | Sqrtsd | Addps | Subps | Mulps | Divps | Sqrtps | Addpd
        | Subpd | Mulpd | Divpd | Sqrtpd | Minps | Minpd | Maxps | Maxpd | Minss | Minsd
        | Maxss | Maxsd | Cvtss2sd | Cvtsd2ss | Cvttpd2dq | Cmpss | Cmpsd | Ucomiss | Ucomisd
        | Comiss | Comisd => true,
        Psllw | Pslld | Psllq | Psrlw | Psrld | Psrlq | Psraw | Psrad => {
            i.op1_kind() == OpKind::Immediate8
        }
        Cvtsi2ss | Cvtsi2sd => matches!(hex_spell::width(i, 1), 32 | 64),
        Cvttss2si | Cvttsd2si => matches!(hex_spell::width(i, 0), 32 | 64),
        Cmpps | Cmppd | Cvttps2dq => !daz_active,
        _ => false,
    }
}

/// Trace-local remapping of guest `xmm14`/`xmm15` into unused host `v0..v13` (100% ARM64EC-legal).
/// Eliminates `[x17, #416/432]` memory spills and 15-cycle partial-overlap STLF stalls in hot loops!
fn compute_xmm_remap(t: &Trace, has_back_edge: bool, daz_active: bool) -> [u8; 2] {
    if t.insns.is_empty() || t.unsupported.is_some() {
        return [0xff, 0xff];
    }
    let mut used_xmm = 0u16;
    let mut c14 = 0u32;
    let mut c15 = 0u32;
    for (k, i) in t.insns.iter().enumerate() {
        if t.leaf_entry_push[k].is_some()
            || t.inlined_ret[k].is_some()
            || !is_xmm_remap_safe_insn(i, daz_active)
        {
            return [0xff, 0xff];
        }
        for op in 0..i.op_count() {
            if i.op_kind(op) == OpKind::Register && i.op_register(op).is_xmm() {
                let n = i.op_register(op).number();
                used_xmm |= 1u16 << n;
                if n == 14 {
                    c14 += 1;
                } else if n == 15 {
                    c15 += 1;
                }
            }
        }
    }
    let thresh = if has_back_edge { 2 } else { 4 };
    let want14 = c14 >= thresh;
    let want15 = c15 >= thresh;
    if !want14 && !want15 {
        return [0xff, 0xff];
    }
    // Verify that if an instruction requires a host register (`Pshufd`, `Psll*`, `Pmuludq`,
    // `Addps..Sqrtps` mem, etc.) on xmm14/15, we actually remap it (else fall back cleanly).
    let mut remap = [0xffu8; 2];
    const PREF: [u8; 14] = [4, 5, 3, 2, 1, 0, 6, 7, 8, 9, 10, 11, 12, 13];
    let alloc_free = |used: &mut u16| -> u8 {
        for &cand in &PREF {
            if (*used & (1u16 << cand)) == 0 {
                *used |= 1u16 << cand;
                return cand;
            }
        }
        0xff
    };
    if want15 {
        remap[1] = alloc_free(&mut used_xmm);
    }
    if want14 {
        remap[0] = alloc_free(&mut used_xmm);
    }
    if remap == [0xff, 0xff] {
        return remap;
    }
    // Guard: ensure no instruction in the trace would fall back to SPELL on a remapped or unremapped XMM!
    // (Note: `compile_trace_dedup` also has an ironclad retry loop with `xmm_remap = [0xff, 0xff]` if
    // any unexpected fallback occurs.)
    for i in &t.insns {
        let m = i.mnemonic();
        if i.op0_kind() == OpKind::Register && i.op0_register().is_xmm() {
            let d = emit::xmm_host(i.op0_register(), remap);
            let s_spill = i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && emit::xmm_host(i.op1_register(), remap).is_none();
            if d.is_none()
                && matches!(
                    m,
                    Pmuludq
                        | Pshufd
                        | Psllw
                        | Pslld
                        | Psllq
                        | Psrlw
                        | Psrld
                        | Psrlq
                        | Psraw
                        | Psrad
                        | Pslldq
                        | Psrldq
                )
            {
                return [0xff, 0xff];
            }
            if d.is_none() && s_spill && matches!(m, Shufpd | Minps | Minpd | Maxps | Maxpd) {
                return [0xff, 0xff];
            }
        }
    }
    remap
}

#[inline]
fn emit_xmm_remap_enter(a: &mut Asm, remap: [u8; 2]) {
    for (idx, &slot) in remap.iter().enumerate() {
        if slot < 14 {
            let s = slot as u32;
            a.vstr_uimm(s, 17, hex_state::offsets::xmm(slot as usize), 128);
            a.vldr_uimm(s, 17, hex_state::offsets::xmm(14 + idx), 128);
        }
    }
}

#[inline]
fn emit_xmm_remap_exit(a: &mut Asm, remap: [u8; 2]) {
    for (idx, &slot) in remap.iter().enumerate() {
        if slot < 14 {
            let s = slot as u32;
            a.vstr_uimm(s, 17, hex_state::offsets::xmm(14 + idx), 128);
            a.vldr_uimm(s, 17, hex_state::offsets::xmm(slot as usize), 128);
        }
    }
}

#[derive(Clone, Copy)]
struct ColdFpDeopt {
    br_pos: usize,
    br_pos2: Option<usize>,
    resume_ip: u64,
    save_mask: u16,
    deopt_recipe: hex_state::FlagRecipe,
}

#[derive(Clone, Copy)]
struct SpecFpEnd {
    resume_ip: u64,
    save_mask: u16,
    chk_s32: u16,
    chk_s64: u16,
    chk_p2d: u16,
    chk_p4s: u16,
    deopt_recipe: hex_state::FlagRecipe,
}

/// Detect a single-block counted AES-CTR inner loop `[h..=j]` anywhere in trace `t`.
struct AesCtrLoop {
    head: usize,
    tail_jcc: usize,
    v_tmp: u32,
    v_state: u32,
    v_nonce: u32,
    keys: [u32; 16],
    key_cnt: usize,
    k_final: u32,
    c_reg: u32,
    p_reg: u32,
    limit: u64,
    need_exit_flags: bool,
}

#[derive(Clone, Copy)]
struct PrevStore {
    base: u8,
    disp: i32,
    width: u8,
    is_xmm: bool,
    src: u8,
    zext: bool,
    aligned16: bool,
}

/// General-purpose private-frame self-loop spill elimination plan:
/// - Phase 0 executes iteration 0 in exact guest order (proving RSP alignment & initializing
///   all private-frame `[rsp+D]` slots with zero speculation or fault-order change).
/// - Phase 1 executes steady-state iterations `1..N-1` skipping:
///   (a) loop-invariant 128-bit `[rsp+D], xmmV` spills (`xmmV` never written, `[rsp+D..+16)`
///       never written elsewhere in the loop),
///   (b) loop-carried spill-insert-reload leading `[rsp+D], xmmV` spills, and
///   (c) loop-dead spill-insert-reload trailing `xmmV, [rsp+D]` reloads (deferred once to
///       `exit_reloads` when every steady-state memory access is provably inside a slot
///       written during iteration 0, eliminating partial-overlap STLF replay stalls!).
struct PrivateFrameLoop {
    skip_steady: liveness::SmallArr<bool, 64>,
    exit_reloads: StackVec<(u8, i32), 16>,
    proves_rsp_aligned16: bool,
}

fn analyze_private_frame_loop(
    t: &Trace,
    cfg: CharmConfig,
    rsp_escaped: &[bool],
    publish_alt: &[bool],
    spec_fp_end: &[Option<SpecFpEnd>],
) -> Option<PrivateFrameLoop> {
    use iced_x86::Register as R;
    let n = t.insns.len();
    if !cfg.escape_tso || !cfg.trace_fusion || n < 6 || n > 96 || t.unsupported.is_some() {
        return None;
    }
    let tail = n - 1;
    if !t.insns[tail].is_jcc_short_or_near()
        || t.insns[tail].condition_code() == iced_x86::ConditionCode::None
        || t.target_idx[tail] != Some(0)
        || t.fall_idx[tail].is_some()
        || publish_alt[tail]
        || rsp_escaped[tail]
        || t.leaf_entry_push[tail].is_some()
        || t.inlined_ret[tail].is_some()
    {
        return None;
    }
    // Verify single-entry, single-exit straight-line loop body `0..tail` with constant private RSP.
    for k in 0..tail {
        let i = &t.insns[k];
        let m = i.mnemonic();
        if t.target_idx[k].is_some()
            || t.fall_idx[k] != Some(k + 1)
            || i.flow_control() != iced_x86::FlowControl::Next
            || publish_alt[k]
            || rsp_escaped[k]
            || t.leaf_entry_push[k].is_some()
            || t.inlined_ret[k].is_some()
            || i.has_lock_prefix()
            || i.is_stack_instruction()
            || i.is_string_instruction()
            || matches!(
                m,
                Call | Ret
                    | Jmp
                    | Leave
                    | Enter
                    | Syscall
                    | Sysret
                    | Int
                    | Int1
                    | Int3
                    | Ud2
                    | Div
                    | Idiv
                    | Xchg
                    | Xadd
                    | Cmpxchg
                    | Cmpxchg8b
                    | Cmpxchg16b
                    | Mulx
                    | Cpuid
                    | Rdtsc
                    | Rdtscp
                    | Xgetbv
                    | Lahf
                    | Xlatb
                    | Ldmxcsr
                    | Vldmxcsr
                    | Stmxcsr
                    | Vstmxcsr
                    | Pblendvb
                    | Blendvps
                    | Blendvpd
                    | Pcmpestri
                    | Pcmpestrm
                    | Pcmpistri
                    | Pcmpistrm
                    | Maskmovq
                    | Maskmovdqu
                    | Vmaskmovdqu
                    | Vmaskmovps
                    | Vmaskmovpd
                    | Vpmaskmovd
                    | Vpmaskmovq
                    | Vgatherdps
                    | Vgatherdpd
                    | Vgatherqps
                    | Vgatherqpd
                    | Vpgatherdd
                    | Vpgatherdq
                    | Vpgatherqd
                    | Vpgatherqq
                    | Vzeroall
                    | Vzeroupper
                    | Fxsave
                    | Fxsave64
                    | Fxrstor
                    | Fxrstor64
                    | Xsave
                    | Xsave64
                    | Xsaveopt
                    | Xsaveopt64
                    | Xsavec
                    | Xsavec64
                    | Xrstor
                    | Xrstor64
            )
            || (i.op0_kind() == OpKind::Register
                && i.op0_register().full_register() == R::RSP
                && !matches!(m, Cmp | Test | Bt))
        {
            return None;
        }
    }

    // Forward conservative unsigned upper-bound pass (`reg_max[r]`) for 32/64-bit GPRs.
    let mut reg_max: [Option<u64>; 16] = [None; 16];
    let mut write_intervals = StackVec::<(usize, i64, i64, bool), 32>::new();
    let mut read_intervals = StackVec::<(usize, i64, i64, bool), 32>::new();
    let mut has_unbounded_or_non_rsp_read = false;
    let mut proves_rsp_aligned16 = false;
    // Per-XMM usage summary: (total_uses, writes, first_st_idx, first_st_disp, first_ld_idx, first_ld_disp)
    let mut xmm_uses = [0u16; 16];
    let mut xmm_writes = [0u16; 16];
    let mut xmm_st: [Option<(usize, i32)>; 16] = [None; 16];
    let mut xmm_ld: [Option<(usize, i32)>; 16] = [None; 16];

    for k in 0..tail {
        let i = &t.insns[k];
        let m = i.mnemonic();
        let has_mem = (0..i.op_count()).any(|op| i.op_kind(op) == OpKind::Memory) && m != Lea;
        if has_mem {
            let writes_mem = i.op0_kind() == OpKind::Memory
                && !matches!(
                    m,
                    Cmp | Test
                        | Bt
                        | Comiss
                        | Comisd
                        | Ucomiss
                        | Ucomisd
                        | Vcomiss
                        | Vcomisd
                        | Vucomiss
                        | Vucomisd
                );
            let reads_mem = (1..i.op_count()).any(|op| i.op_kind(op) == OpKind::Memory)
                || (i.op0_kind() == OpKind::Memory
                    && !matches!(
                        m,
                        Mov | Movaps
                            | Movapd
                            | Movups
                            | Movupd
                            | Movdqa
                            | Movdqu
                            | Movss
                            | Movsd
                            | Movd
                            | Movq
                            | Movntps
                            | Movntpd
                            | Movntdq
                            | Movnti
                            | Vmovaps
                            | Vmovapd
                            | Vmovups
                            | Vmovupd
                            | Vmovdqa
                            | Vmovdqu
                            | Vmovss
                            | Vmovsd
                            | Vmovd
                            | Vmovq
                            | Vmovntps
                            | Vmovntpd
                            | Vmovntdq
                    ));
            let is_rsp_mem = i.segment_prefix() == R::None && i.memory_base() == R::RSP;
            let sz = i.memory_size().size() as i64;
            let disp64 = i.memory_displacement64() as i64;
            let interval = if is_rsp_mem && sz > 0 {
                if i.memory_index() == R::None {
                    Some((disp64, disp64.checked_add(sz)?))
                } else if i.memory_index().is_gpr64() {
                    let idx_num = i.memory_index().full_register().number();
                    let scale = i.memory_index_scale() as u64;
                    reg_max[idx_num].and_then(|imax| {
                        let span = imax.checked_mul(scale)?.checked_add(sz as u64)?;
                        if span <= 4096 {
                            Some((disp64, disp64.checked_add(span as i64)?))
                        } else {
                            None
                        }
                    })
                } else {
                    None
                }
            } else {
                None
            };
            let aligned_req = matches!(
                m,
                Movaps
                    | Movapd
                    | Movdqa
                    | Movntps
                    | Movntpd
                    | Movntdq
                    | Movntdqa
                    | Vmovaps
                    | Vmovapd
                    | Vmovdqa
                    | Vmovntps
                    | Vmovntpd
                    | Vmovntdq
                    | Vmovntdqa
            ) || (sz >= 16
                && !matches!(
                    m,
                    Movups | Movupd | Movdqu | Vmovups | Vmovupd | Vmovdqu | Lddqu | Vlddqu
                ));
            if writes_mem {
                let Some((lo, hi)) = interval else {
                    return None;
                };
                if write_intervals.len() == 32 {
                    return None;
                }
                write_intervals.push((k, lo, hi, aligned_req));
            }
            if reads_mem {
                if let Some((lo, hi)) = interval {
                    if read_intervals.len() < 32 {
                        read_intervals.push((k, lo, hi, aligned_req));
                    } else {
                        has_unbounded_or_non_rsp_read = true;
                    }
                } else {
                    has_unbounded_or_non_rsp_read = true;
                }
            }
            if is_rsp_mem
                && i.memory_index() == R::None
                && matches!(m, Movaps | Movapd | Movdqa)
                && (disp64 & 15) == 0
            {
                proves_rsp_aligned16 = true;
            }
        }

        // Track XMM/YMM/ZMM uses & 128-bit constant `[rsp+D]` spills/reloads.
        let is_xmm16_mov = matches!(m, Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu);
        for op in 0..i.op_count() {
            if i.op_kind(op) == OpKind::Register {
                let r = i.op_register(op);
                if r.is_xmm() || r.is_ymm() || r.is_zmm() {
                    let xn = r.number();
                    if xn < 16 {
                        xmm_uses[xn] = xmm_uses[xn].saturating_add(1);
                        if op == 0
                            && !matches!(
                                m,
                                Comiss
                                    | Comisd
                                    | Ucomiss
                                    | Ucomisd
                                    | Vcomiss
                                    | Vcomisd
                                    | Vucomiss
                                    | Vucomisd
                            )
                        {
                            xmm_writes[xn] = xmm_writes[xn].saturating_add(1);
                        }
                    }
                }
            }
        }
        if is_xmm16_mov
            && i.segment_prefix() == R::None
            && i.memory_base() == R::RSP
            && i.memory_index() == R::None
        {
            let disp64 = i.memory_displacement64() as i64;
            if (0..65520).contains(&disp64) && (disp64 & 15) == 0 {
                if i.op0_kind() == OpKind::Memory
                    && i.op1_kind() == OpKind::Register
                    && i.op1_register().is_xmm()
                {
                    let xn = i.op1_register().number();
                    if xmm_st[xn].is_none() {
                        xmm_st[xn] = Some((k, disp64 as i32));
                    }
                } else if i.op0_kind() == OpKind::Register
                    && i.op0_register().is_xmm()
                    && i.op1_kind() == OpKind::Memory
                {
                    let xn = i.op0_register().number();
                    if xmm_ld[xn].is_none() {
                        xmm_ld[xn] = Some((k, disp64 as i32));
                    }
                }
            }
        }

        // Update unsigned GPR upper bounds (`reg_max`).
        if i.op0_kind() == OpKind::Register && i.op0_register().is_gpr() {
            let dst = i.op0_register().full_register().number();
            let w = hex_spell::width(i, 0);
            if !matches!(m, Cmp | Test | Bt) {
                reg_max[dst] = if !matches!(w, 32 | 64) {
                    None
                } else {
                    match m {
                        Mov => {
                            if i.op1_kind() == OpKind::Register && i.op1_register().is_gpr() {
                                reg_max[i.op1_register().full_register().number()]
                            } else if let Ok(v) = i.try_immediate(1) {
                                Some(if w == 32 { v as u32 as u64 } else { v })
                            } else {
                                None
                            }
                        }
                        Movzx => {
                            let mw = hex_spell::width(i, 1);
                            match mw {
                                8 => Some(0xff),
                                16 => Some(0xffff),
                                _ => None,
                            }
                        }
                        And => {
                            if let Ok(v) = i.try_immediate(1) {
                                let v = if w == 32 { v as u32 as u64 } else { v };
                                Some(v)
                            } else {
                                None
                            }
                        }
                        Xor | Sub
                            if i.op1_kind() == OpKind::Register
                                && i.op1_register() == i.op0_register() =>
                        {
                            Some(0)
                        }
                        Add if i.op1_kind() == OpKind::Register
                            && i.op1_register() == i.op0_register() =>
                        {
                            reg_max[dst].and_then(|v| v.checked_mul(2))
                        }
                        Shl | Sal => i.try_immediate(1).ok().and_then(|c| {
                            let shift = (c as u32) & (w - 1);
                            reg_max[dst].and_then(|v| {
                                if shift == 0 {
                                    Some(v)
                                } else if shift < 64 && v.leading_zeros() >= shift {
                                    let res = v << shift;
                                    if w == 32 && res > u32::MAX as u64 {
                                        None
                                    } else {
                                        Some(res)
                                    }
                                } else {
                                    None
                                }
                            })
                        }),
                        Shr => i
                            .try_immediate(1)
                            .ok()
                            .and_then(|c| reg_max[dst].map(|v| v >> ((c as u32) & (w - 1)))),
                        _ => None,
                    }
                };
            }
        }
        if matches!(m, Mul | Imul) && i.op_count() == 1 {
            reg_max[hex_state::RAX] = None;
            reg_max[hex_state::RDX] = None;
        } else if matches!(m, Cwd | Cdq | Cqo) {
            reg_max[hex_state::RDX] = None;
        } else if matches!(m, Cbw | Cwde | Cdqe) {
            reg_max[hex_state::RAX] = None;
        }
    }

    let mut skip_steady = liveness::SmallArr::<bool, 64>::filled(false, n);
    let mut written_iter0_slots = StackVec::<i64, 16>::new();
    let mut reload_candidates = StackVec::<(u8, i32, usize), 16>::new();
    let mut saved_per_iter = 0usize;

    for xn in 0..16usize {
        let Some((k_st, disp)) = xmm_st[xn] else {
            continue;
        };
        let d = disp as i64;
        if xmm_writes[xn] == 0 {
            // Case A: Loop-invariant XMM stack spill (`xmmV` never written, `[rsp+D..+16)` untouched).
            let other_write_overlaps = write_intervals
                .as_slice()
                .iter()
                .any(|&(kw, lo, hi, _)| kw != k_st && lo < d + 16 && d < hi);
            if !other_write_overlaps {
                skip_steady[k_st] = true;
                saved_per_iter += 1;
                if written_iter0_slots.len() < 16 {
                    written_iter0_slots.push(d);
                }
            }
        } else if xmm_uses[xn] == 2
            && xmm_writes[xn] == 1
            && let Some((k_ld, ld_disp)) = xmm_ld[xn]
            && ld_disp == disp
            && k_st < k_ld
        {
            // Case B: Loop-carried spill-insert-reload (`movaps [rsp+D], xmmV; ... [rsp+idx+D]=r ...; movaps xmmV, [rsp+D]`).
            let writes_ok = write_intervals.as_slice().iter().all(|&(kw, lo, hi, _)| {
                if kw == k_st || hi <= d || lo >= d + 16 {
                    true
                } else {
                    kw > k_st && kw < k_ld && lo >= d && hi <= d + 16
                }
            });
            let reads_ok = read_intervals.as_slice().iter().all(|&(kr, lo, hi, _)| {
                if kr == k_ld || hi <= d || lo >= d + 16 {
                    true
                } else {
                    kr > k_st && kr < k_ld
                }
            });
            if writes_ok && reads_ok {
                skip_steady[k_st] = true;
                saved_per_iter += 1;
                if written_iter0_slots.len() < 16 {
                    written_iter0_slots.push(d);
                }
                if reload_candidates.len() < 16 {
                    reload_candidates.push((xn as u8, disp, k_ld));
                }
            }
        }
    }

    // Check whether EVERY remaining memory access in steady state is strictly contained within
    // a 16-byte `[rsp+D..+16)` slot already written in iter 0 (and zero spec_fp/DAZ cold exits)
    // -> zero faults or side-exits possible in steady state!
    let mut exit_reloads = StackVec::<(u8, i32), 16>::new();
    let no_side_deopt = !cfg.daz_active && !spec_fp_end.iter().any(|e| e.is_some());
    if no_side_deopt && !has_unbounded_or_non_rsp_read && !reload_candidates.is_empty() {
        let covered = |lo: i64, hi: i64| -> bool {
            written_iter0_slots
                .as_slice()
                .iter()
                .any(|&d| lo >= d && hi <= d + 16)
        };
        let all_writes_safe = write_intervals.as_slice().iter().all(|&(kw, lo, hi, aligned_req)| {
            skip_steady[kw]
                || (covered(lo, hi)
                    && (!aligned_req
                        || (proves_rsp_aligned16 && (lo & 15) == 0 && (hi - lo) <= 16)))
        });
        let all_reads_safe = read_intervals.as_slice().iter().all(|&(kr, lo, hi, aligned_req)| {
            skip_steady[kr]
                || (covered(lo, hi)
                    && (!aligned_req
                        || (proves_rsp_aligned16 && (lo & 15) == 0 && (hi - lo) <= 16)))
        });
        if all_writes_safe && all_reads_safe {
            for &(xn, disp, k_ld) in reload_candidates.as_slice() {
                skip_steady[k_ld] = true;
                saved_per_iter += 1;
                exit_reloads.push((xn, disp));
            }
        }
    }

    if saved_per_iter < 4 {
        return None;
    }
    Some(PrivateFrameLoop {
        skip_steady,
        exit_reloads,
        proves_rsp_aligned16,
    })
}

/// General-purpose private-frame scalar GPR stack-slot promotion plan (`head..=tail`):
/// Promotes up to 4 disjoint 32/64-bit constant `[rsp+D]` stack slots inside a single-entry,
/// straight-line `!rsp_escaped` self-loop into unused host scratch GPRs (`x7, x9, x12, x6`).
/// - Phase 0 runs `0..=tail` (proving every `[rsp+D]` slot mapped & writable on iter 0!).
/// - Phase 1 loads promoted slots once, executes `head..=tail` with pure register ops (0 stack
///   memory ops in steady state, post-emit verified to never clobber allocated scratch GPRs), and
///   spills dirty slots back to `[rsp+D]` once on loop exit.
#[derive(Copy, Clone)]
struct GprSlot {
    disp: u16,
    width: u8,
    s_reg: u8,
    dirty: bool,
}

struct PrivateFrameGprLoop {
    head: usize,
    slots: StackVec<GprSlot, 4>,
    insn_slot: liveness::SmallArr<u8, 64>,
}

fn analyze_private_frame_gpr_loop(
    t: &Trace,
    cfg: CharmConfig,
    live: Option<&liveness::V2Live>,
    rsp_escaped: &[bool],
    publish_alt: &[bool],
    spec_fp_end: &[Option<SpecFpEnd>],
) -> Option<PrivateFrameGprLoop> {
    use iced_x86::{Mnemonic::*, OpKind, Register as R};
    let live = live?;
    let n = t.insns.len();
    if !cfg.escape_tso
        || cfg.daz_active
        || t.unsupported.is_some()
        || n < 6
        || spec_fp_end.iter().any(|e| e.is_some())
    {
        return None;
    }
    let tail = n - 1;
    if !t.insns[tail].is_jcc_short_or_near()
        || t.insns[tail].condition_code() == iced_x86::ConditionCode::None
        || t.fall_idx[tail].is_some()
        || publish_alt[tail]
        || rsp_escaped[tail]
        || t.leaf_entry_push[tail].is_some()
        || t.inlined_ret[tail].is_some()
        || live.exit_recipes[tail].op != FlagOp::None
        || live.fall_recipes[tail].op != FlagOp::None
    {
        return None;
    }
    let head = t.target_idx[tail]?;
    if head >= tail || tail - head < 5 {
        return None;
    }
    // No branch from before `head` may jump into `(head+1)..=tail`.
    if (0..head).any(|p| {
        t.target_idx[p].is_some_and(|d| d > head && d <= tail)
            || t.fall_idx[p].is_some_and(|d| d > head && d <= tail)
    }) {
        return None;
    }
    const SCRATCH_POOL: [u8; 4] = [7, 9, 12, 6];
    let mut slots = StackVec::<GprSlot, 4>::new();
    let mut insn_slot = liveness::SmallArr::<u8, 64>::filled(0xff, n);
    let mut mem_ops = 0usize;

    for k in head..tail {
        let i = &t.insns[k];
        let m = i.mnemonic();
        if t.target_idx[k].is_some()
            || t.fall_idx[k] != Some(k + 1)
            || i.flow_control() != iced_x86::FlowControl::Next
            || publish_alt[k]
            || rsp_escaped[k]
            || t.leaf_entry_push[k].is_some()
            || t.inlined_ret[k].is_some()
            || i.has_lock_prefix()
            || i.is_stack_instruction()
            || i.is_string_instruction()
            || live.save_t0[k]
            || (live.mem_out[k] & t.meta[k].flags_write as u32) != 0
            || matches!(
                m,
                Call | Ret
                    | Jmp
                    | Leave
                    | Enter
                    | Syscall
                    | Sysret
                    | Int
                    | Int1
                    | Int3
                    | Ud2
                    | Div
                    | Idiv
                    | Xchg
                    | Xadd
                    | Cmpxchg
                    | Cmpxchg8b
                    | Cmpxchg16b
                    | Mulx
                    | Cpuid
                    | Rdtsc
                    | Rdtscp
                    | Xgetbv
                    | Lahf
                    | Xlatb
                    | Ldmxcsr
                    | Vldmxcsr
                    | Stmxcsr
                    | Vstmxcsr
                    | Fxsave
                    | Fxsave64
                    | Fxrstor
                    | Fxrstor64
                    | Xsave
                    | Xsave64
                    | Xsaveopt
                    | Xsaveopt64
                    | Xsavec
                    | Xsavec64
                    | Xrstor
                    | Xrstor64
                    | Vzeroall
                    | Vzeroupper
                    | Pblendvb
                    | Blendvps
                    | Blendvpd
                    | Maskmovq
                    | Maskmovdqu
                    | Vmaskmovdqu
                    | Vmaskmovps
                    | Vmaskmovpd
                    | Vpmaskmovd
                    | Vpmaskmovq
                    | Vgatherdps
                    | Vgatherdpd
                    | Vgatherqps
                    | Vgatherqpd
                    | Vpgatherdd
                    | Vpgatherdq
                    | Vpgatherqd
                    | Vpgatherqq
                    | Pcmpestri
                    | Pcmpestrm
                    | Pcmpistri
                    | Pcmpistrm
                    | Vpcmpestri
                    | Vpcmpestrm
                    | Vpcmpistri
                    | Vpcmpistrm
            )
            || (i.op0_kind() == OpKind::Register
                && i.op0_register().full_register() == R::RSP
                && !matches!(m, Cmp | Test | Bt))
        {
            return None;
        }
        let has_mem = (0..i.op_count()).any(|op| i.op_kind(op) == OpKind::Memory) && m != Lea;
        if !has_mem {
            continue;
        }
        if i.segment_prefix() != R::None
            || i.memory_base() != R::RSP
            || i.memory_index() != R::None
            || !matches!(m, Mov | Add | Sub | Xor | And | Or)
            || i.op_count() != 2
        {
            return None;
        }
        if m != Mov && live.need_nzcv[k] {
            return None;
        }
        let w = hex_spell::width(i, 0);
        if !matches!(w, 32 | 64) {
            return None;
        }
        let is_store = i.op0_kind() == OpKind::Memory
            && i.op1_kind() == OpKind::Register
            && i.op1_register().is_gpr()
            && i.op1_register().full_register() != R::RSP
            && hex_spell::width(i, 1) == w;
        let is_load = i.op0_kind() == OpKind::Register
            && i.op0_register().is_gpr()
            && i.op0_register().full_register() != R::RSP
            && i.op1_kind() == OpKind::Memory;
        if !is_store && !is_load {
            return None;
        }
        let bytes = (w / 8) as i64;
        let disp64 = i.memory_displacement64() as i64;
        if disp64 < 0 || disp64 > 16380 || disp64 % bytes != 0 {
            return None;
        }
        let disp = disp64 as u16;
        let mut found = None;
        for (idx, s) in slots.as_slice().iter().enumerate() {
            let s_lo = s.disp as i64;
            let s_hi = s_lo + (s.width / 8) as i64;
            if s_lo == disp64 && s.width == w as u8 {
                found = Some(idx);
                break;
            }
            if disp64 < s_hi && s_lo < disp64 + bytes {
                return None; // Partial overlap with another slot
            }
        }
        let slot_idx = if let Some(idx) = found {
            if is_store {
                slots.as_mut_slice()[idx].dirty = true;
            }
            idx
        } else {
            if slots.len() == SCRATCH_POOL.len() {
                return None;
            }
            let idx = slots.len();
            slots.push(GprSlot {
                disp,
                width: w as u8,
                s_reg: SCRATCH_POOL[idx],
                dirty: is_store,
            });
            idx
        };
        insn_slot[k] = slot_idx as u8;
        mem_ops += 1;
    }
    if mem_ops < 6 || slots.len() < 2 {
        return None;
    }
    Some(PrivateFrameGprLoop {
        head,
        slots,
        insn_slot,
    })
}

/// Detected general-purpose contiguous byte zero-scan loop:
/// `head: cmp byte [ptr], 0; je latch; ...; latch: inc ptr; [inc idx; [mov [rsp+D], cnt]]; cmp cnt, limit; jb/jne head`.
struct ByteZeroScanLoop {
    head: usize,
    tail: usize,
    /// Guest register number (0..15) holding the byte pointer `ptr`.
    ptr: u8,
    /// Optional separate guest register number (0..15) holding the loop counter `idx`.
    idx: Option<u8>,
    /// Guest register number (0..15) holding the upper limit `limit`.
    limit: u8,
    /// Optional private `[rsp + disp]` 64-bit store of `cnt` (`idx.unwrap_or(ptr)`).
    stack_disp: Option<u16>,
    /// True if `tail` is `Jb` (unsigned `<`), false if `Jne` (`!=`).
    is_jb: bool,
    /// True if safe to run wide probe immediately on iteration 0 (no stack store or
    /// Page-Span already proved the stack store non-faulting before the loop).
    entry_direct: bool,
    /// True if the latch `[rsp + disp]` store requires x86-TSO store-store ordering
    /// (`!no_tso && rsp_escaped[stack_store_idx]`).
    order_stack_store: bool,
}

/// Recognize `+1` increment of a 64-bit non-RSP GPR (`inc r64`, `add r64, 1`, `lea r64, [r64+1]`).
fn match_inc64_gpr(i: &iced_x86::Instruction) -> Option<u8> {
    let m = i.mnemonic();
    if i.has_lock_prefix() || i.op0_kind() != OpKind::Register || !i.op0_register().is_gpr64() {
        return None;
    }
    let r = i.op0_register();
    if r == iced_x86::Register::RSP {
        return None;
    }
    let ok = match m {
        Inc => true,
        Add => i.try_immediate(1).ok() == Some(1),
        Lea => {
            i.op1_kind() == OpKind::Memory
                && i.segment_prefix() == iced_x86::Register::None
                && i.memory_base() == r
                && i.memory_index() == iced_x86::Register::None
                && i.memory_displacement64() == 1
        }
        _ => false,
    };
    ok.then(|| r.number() as u8)
}

fn analyze_byte_zero_scan_loop(
    t: &Trace,
    live: Option<&liveness::V2Live>,
    unique_pred: &[Option<(u16, bool)>],
    publish_alt: &[bool],
    spec_fp_in_win: &[bool],
    spec_fp_start: &[Option<u16>],
    no_tso: bool,
    rsp_escaped: &[bool],
) -> Option<ByteZeroScanLoop> {
    let n = t.insns.len();
    for h in 0..n.saturating_sub(3) {
        if t.leaf_entry_push[h].is_some()
            || t.inlined_ret[h].is_some()
            || t.leaf_entry_push[h + 1].is_some()
            || t.inlined_ret[h + 1].is_some()
            || publish_alt[h + 1]
            || spec_fp_in_win.get(h).copied().unwrap_or(false)
            || spec_fp_start.get(h).copied().flatten().is_some()
            || t.fall_idx[h] != Some(h + 1)
        {
            continue;
        }
        let ih = &t.insns[h];
        if ih.mnemonic() != Cmp
            || ih.has_lock_prefix()
            || ih.op0_kind() != OpKind::Memory
            || hex_spell::width(ih, 0) != 8
            || ih.segment_prefix() != iced_x86::Register::None
            || !ih.memory_base().is_gpr64()
            || ih.memory_base() == iced_x86::Register::RSP
            || ih.memory_index() != iced_x86::Register::None
            || ih.memory_displacement64() != 0
            || ih.try_immediate(1).ok().map(|v| v & 0xff) != Some(0)
        {
            continue;
        }
        let ptr = ih.memory_base().number() as u8;
        let ij = &t.insns[h + 1];
        if ij.mnemonic() != Je || !ij.is_jcc_short_or_near() {
            continue;
        }
        let Some(latch) = t.target_idx[h + 1] else {
            continue;
        };
        if latch <= h + 1 || latch + 2 >= n {
            continue;
        }
        // `latch` must ONLY be entered from `h + 1` (no other fallthrough/branch or alt-entry).
        let latch_sole_pred = !publish_alt[latch]
            && !(0..n).any(|p| {
                t.fall_idx[p] == Some(latch) || (p != h + 1 && t.target_idx[p] == Some(latch))
            });
        if !latch_sole_pred {
            continue;
        }
        // Scan straight-line latch block (length 3..=6) ending in `cmp cnt, lim; jb/jne h`.
        let mut tail = None;
        for k in latch..n.min(latch + 6) {
            if t.leaf_entry_push[k].is_some()
                || t.inlined_ret[k].is_some()
                || publish_alt[k]
                || t.insns[k].has_lock_prefix()
            {
                break;
            }
            if k > latch && unique_pred[k] != Some(((k - 1) as u16, false)) {
                break;
            }
            let ik = &t.insns[k];
            if ik.flow_control() != iced_x86::FlowControl::Next {
                if matches!(ik.mnemonic(), Jb | Jne)
                    && ik.is_jcc_short_or_near()
                    && t.target_idx[k] == Some(h)
                    && k >= latch + 2
                {
                    tail = Some(k);
                }
                break;
            }
            if t.fall_idx[k] != Some(k + 1) {
                break;
            }
        }
        let Some(tail) = tail else {
            continue;
        };
        let icmp = &t.insns[tail - 1];
        if icmp.mnemonic() != Cmp
            || icmp.op0_kind() != OpKind::Register
            || icmp.op1_kind() != OpKind::Register
            || !icmp.op0_register().is_gpr64()
            || !icmp.op1_register().is_gpr64()
        {
            continue;
        }
        let cnt = icmp.op0_register().number() as u8;
        let limit = icmp.op1_register().number() as u8;
        if cnt == iced_x86::Register::RSP.number() as u8
            || limit == iced_x86::Register::RSP.number() as u8
            || limit == cnt
            || limit == ptr
        {
            continue;
        }
        let mut saw_ptr_inc = false;
        let mut saw_idx_inc = false;
        let mut stack_disp: Option<u16> = None;
        let mut stack_store_idx: Option<usize> = None;
        let mut ok = true;
        for k in latch..(tail - 1) {
            let ik = &t.insns[k];
            if let Some(r) = match_inc64_gpr(ik) {
                if r == ptr && !saw_ptr_inc {
                    saw_ptr_inc = true;
                } else if r == cnt && cnt != ptr && !saw_idx_inc {
                    saw_idx_inc = true;
                } else {
                    ok = false;
                    break;
                }
            } else if ik.mnemonic() == Mov
                && stack_disp.is_none()
                && ik.op0_kind() == OpKind::Memory
                && hex_spell::width(ik, 0) == 64
                && ik.segment_prefix() == iced_x86::Register::None
                && ik.memory_base() == iced_x86::Register::RSP
                && ik.memory_index() == iced_x86::Register::None
                && ik.op1_kind() == OpKind::Register
                && ik.op1_register().is_gpr64()
                && ik.op1_register().number() as u8 == cnt
                && ((cnt == ptr && saw_ptr_inc) || (cnt != ptr && saw_idx_inc))
            {
                let d = ik.memory_displacement64();
                if d <= 4088 && (d & 7) == 0 {
                    stack_disp = Some(d as u16);
                    stack_store_idx = Some(k);
                } else {
                    ok = false;
                    break;
                }
            } else {
                ok = false;
                break;
            }
        }
        if !ok || !saw_ptr_inc || (cnt != ptr && !saw_idx_inc) {
            continue;
        }
        // Safe to enter wide path directly on iteration 0 iff there is no stack store OR
        // Page-Span already proved `[rsp+disp]` non-faulting at `stack_store_idx`.
        let entry_direct = match stack_store_idx {
            None => true,
            Some(sk) => !publish_alt[h] && live.is_some_and(|l| !l.may_fault[sk]),
        };
        let order_stack_store = stack_store_idx.is_some_and(|sk| !no_tso && rsp_escaped[sk]);
        return Some(ByteZeroScanLoop {
            head: h,
            tail,
            ptr,
            idx: (cnt != ptr).then_some(cnt),
            limit,
            stack_disp,
            is_jb: t.insns[tail].mnemonic() == Jb,
            entry_direct,
            order_stack_store,
        });
    }
    None
}

/// Emit one guarded wide zero-probe:
/// - ST (`!order_mem`): `W = 16` via `ldp x6,x7` or `W = 4` via `ldr w6` (with same-4KiB-page check).
/// - MT (`order_mem`): strictly naturally-aligned single-register acquire loads (`W = 8` aligned 8B
///   or `W = 4` aligned 4B via `ldapr` when `has_lrcpc`, else aligned `ldr` + `dmb ishld`),
///   guaranteeing single-copy atomicity (zero cache-line split), x86-TSO Load-Load ordering, and
///   same-4KiB-page SEH precision simultaneously!
/// When `reentry` is true, `c < lim` is already proven (for `is_jb`) and `x12` already holds
/// `x15 + disp + 7` (when `stack_disp.is_some()`).
#[allow(clippy::too_many_arguments)]
fn emit_zero_scan_probe(
    a: &mut Asm,
    zs: &ByteZeroScanLoop,
    w: u32,
    reentry: bool,
    head_ip: u64,
    head_len: u8,
    fault_recipe: hex_state::FlagRecipe,
    order_mem: bool,
    has_lrcpc: bool,
    order_stack: bool,
    insn_map: &mut Vec<(u32, u64, u8)>,
    flag_recipes: &mut Vec<(u32, hex_state::FlagRecipe)>,
) -> StackVec<usize, 8> {
    let mut fails = StackVec::<usize, 8>::new();
    let p = hex_state::V2_GPRS[zs.ptr as usize] as u32;
    let c = hex_state::V2_GPRS[zs.idx.unwrap_or(zs.ptr) as usize] as u32;
    let lim = hex_state::V2_GPRS[zs.limit as usize] as u32;

    if zs.is_jb && !reentry {
        // Unsigned remaining count: if lim <= c, only <= 1 iteration; else x9 = lim - c.
        a.op(0xeb00_0000, 9, lim, c); // subs x9, lim, c
        fails.push(a.branch(hex_spell::arm64::HI ^ 1)); // LS (unsigned <=)
    } else {
        a.op(0xcb00_0000, 9, lim, c); // sub x9, lim, c
    }
    a.sub_imm(31, 9, w, false, 64, true); // cmp x9, #w
    fails.push(a.branch(hex_spell::arm64::LO));

    if order_mem {
        // MT: require natural alignment (`(p & (w - 1)) == 0`), which guarantees single-copy
        // atomicity, zero cache-line splitting, strict x86-TSO Load-Load ordering, AND same-4KiB-page!
        debug_assert!(matches!(w, 4 | 8));
        a.bits(10, p, 0, w.trailing_zeros());
        fails.push(a.cbnz(10, 32));
    } else {
        // ST: same 4 KiB page guard (`(p & 4095) <= 4096 - w`) for 100% SEH fault precision!
        a.bits(10, p, 0, 12);
        a.sub_imm(31, 10, 4096 - w, false, 64, true);
        fails.push(a.branch(hex_spell::arm64::HI));
    }

    // Runtime alias guard against `[rsp + disp]` (8-byte slot) if latch writes `[rsp + disp]`:
    // Disjoint iff `(slot + 7 - p) >= w + 7` in unsigned mod-2^64 arithmetic.
    if let Some(disp) = zs.stack_disp {
        if reentry {
            a.op(0xcb00_0000, 9, 12, p); // sub x9, x12, p (x12 = x15 + disp + 7)
        } else {
            a.add_imm(9, 15, disp as u32 + 7, false, 64, false);
            a.op(0xcb00_0000, 9, 9, p);
        }
        a.sub_imm(31, 9, w + 7, false, 64, true);
        fails.push(a.branch(hex_spell::arm64::LO));
    }

    let load_pos = a.pos();
    insn_map.push(((load_pos * 4) as u32, head_ip, head_len));
    if fault_recipe.op != FlagOp::None {
        flag_recipes.push(((load_pos * 4) as u32, fault_recipe));
    }
    if order_mem {
        let bits = w * 8;
        if has_lrcpc {
            a.ldapr(6, p, bits);
        } else {
            a.ldr_uimm(6, p, 0, bits);
            a.emit(DMB_LD);
        }
        fails.push(a.cbnz(6, bits));
    } else if w == 16 {
        a.ldp_off(6, 7, p, 0);
        a.op(0xaa00_0000, 6, 6, 7); // orr x6, x6, x7
        fails.push(a.cbnz(6, 64));
    } else {
        a.ldr_uimm(6, p, 0, 32);
        fails.push(a.cbnz(6, 32));
    }

    // All `w` bytes are proven zero — commit exact advance!
    a.add_imm(p, p, w, false, 64, false);
    if zs.idx.is_some() {
        a.add_imm(c, c, w, false, 64, false);
    }
    if let Some(disp) = zs.stack_disp {
        if order_stack {
            a.emit(DMB_ST);
        }
        a.str_uimm(c, 15, disp as usize, 64);
    }
    a.cmp(c, lim);
    fails
}

fn find_aes_ctr_2x_loop(t: &Trace, live: Option<&liveness::V2Live>, publish_alt: &[bool]) -> Option<AesCtrLoop> {
    let n = t.insns.len();
    for j in 0..n {
        let last = &t.insns[j];
        if last.mnemonic() != Jne {
            continue;
        }
        let Some(h) = t.target_idx[j] else {
            continue;
        };
        if h >= j {
            continue;
        }
        let len = j - h + 1;
        if !(10..=32).contains(&len) {
            continue;
        }
        // Single-block loop: every insn in h..j falls straight to k+1, no internal branches/alt-entries inside (h+1..=j).
        let mut ok = true;
        for k in h..j {
            if t.fall_idx[k] != Some(k + 1)
                || t.target_idx[k].is_some()
                || t.leaf_entry_push[k].is_some()
                || t.inlined_ret[k].is_some()
                || (k > h && publish_alt[k])
            {
                ok = false;
                break;
            }
        }
        if !ok || publish_alt[j] || t.leaf_entry_push[j].is_some() || t.inlined_ret[j].is_some() {
            continue;
        }
        // h+0: movq c_gpr, tmp_xmm
        let i0 = &t.insns[h];
        if i0.mnemonic() != Movq
            || i0.op0_kind() != OpKind::Register
            || !i0.op0_register().is_xmm()
            || i0.op1_kind() != OpKind::Register
            || !i0.op1_register().is_gpr64()
        {
            continue;
        }
        let tmp_xmm = i0.op0_register();
        let c_gpr = i0.op1_register();
        let v_tmp = tmp_xmm.number() as u32;
        if v_tmp >= 14 || c_gpr == iced_x86::Register::RSP {
            continue;
        }
        // h+1: movdqa/movaps/... nonce_xmm, state_xmm
        let i1 = &t.insns[h + 1];
        if !matches!(i1.mnemonic(), Movdqa | Movaps | Movdqu | Movups | Movapd | Movupd)
            || i1.op0_kind() != OpKind::Register
            || !i1.op0_register().is_xmm()
            || i1.op1_kind() != OpKind::Register
            || !i1.op1_register().is_xmm()
        {
            continue;
        }
        let state_xmm = i1.op0_register();
        let nonce_xmm = i1.op1_register();
        let v_state = state_xmm.number() as u32;
        let v_nonce = nonce_xmm.number() as u32;
        if v_state >= 14 || v_nonce >= 14 || v_state == v_nonce || v_state == v_tmp || v_nonce == v_tmp {
            continue;
        }
        // h+2: punpcklqdq tmp_xmm, state_xmm
        let i2 = &t.insns[h + 2];
        if !matches!(i2.mnemonic(), Punpcklqdq | Unpcklpd)
            || i2.op0_kind() != OpKind::Register
            || i2.op1_kind() != OpKind::Register
            || i2.op0_register() != state_xmm
            || i2.op1_register() != tmp_xmm
        {
            continue;
        }
        // h+3: pxor/xorps/xorpd k0, state_xmm
        let i3 = &t.insns[h + 3];
        if !matches!(i3.mnemonic(), Pxor | Xorps | Xorpd)
            || i3.op0_kind() != OpKind::Register
            || i3.op1_kind() != OpKind::Register
            || i3.op0_register() != state_xmm
            || !i3.op1_register().is_xmm()
        {
            continue;
        }
        let mut keys = [0u32; 16];
        let mut key_cnt = 0usize;
        let k0 = i3.op1_register().number() as u32;
        if k0 >= 14 || k0 == v_state || k0 == v_tmp {
            continue;
        }
        keys[key_cnt] = k0;
        key_cnt += 1;
        // h+4..: Aesenc* + Aesenclast
        let mut cur = h + 4;
        while cur < j && t.insns[cur].mnemonic() == Aesenc {
            let ji = &t.insns[cur];
            if ji.op0_kind() != OpKind::Register
                || ji.op0_register() != state_xmm
                || ji.op1_kind() != OpKind::Register
                || !ji.op1_register().is_xmm()
            {
                ok = false;
                break;
            }
            let kr = ji.op1_register().number() as u32;
            if kr >= 14 || kr == v_state || kr == v_tmp || key_cnt >= 15 {
                ok = false;
                break;
            }
            keys[key_cnt] = kr;
            key_cnt += 1;
            cur += 1;
        }
        if !ok || cur >= j || key_cnt < 2 || t.insns[cur].mnemonic() != Aesenclast {
            continue;
        }
        let jlast = &t.insns[cur];
        if jlast.op0_kind() != OpKind::Register
            || jlast.op0_register() != state_xmm
            || jlast.op1_kind() != OpKind::Register
            || !jlast.op1_register().is_xmm()
        {
            continue;
        }
        let k_final = jlast.op1_register().number() as u32;
        if k_final >= 14 || k_final == v_state || k_final == v_tmp {
            continue;
        }
        cur += 1;
        // Tail: exactly 6 instructions before `jne` (`movdqu [p]->tmp`, `pxor`, `movdqu tmp->[p]`, `inc c`, `add p, 16`, `cmp c, limit`).
        if j - cur != 6 {
            continue;
        }
        let cmp_i = &t.insns[j - 1];
        if cmp_i.mnemonic() != Cmp
            || cmp_i.op0_kind() != OpKind::Register
            || cmp_i.op0_register() != c_gpr
        {
            continue;
        }
        let Ok(limit) = cmp_i.try_immediate(1) else {
            continue;
        };
        if limit < 2 {
            continue;
        }
        let mut p_gpr = None;
        let mut saw_load = false;
        let mut saw_xor = false;
        let mut saw_store = false;
        let mut saw_inc = false;
        let mut saw_addp = false;
        for idx in cur..j - 1 {
            let ti = &t.insns[idx];
            match ti.mnemonic() {
                Movdqu | Movups | Movupd
                    if ti.op0_kind() == OpKind::Register
                        && ti.op0_register() == tmp_xmm
                        && ti.op1_kind() == OpKind::Memory
                        && ti.segment_prefix() == iced_x86::Register::None
                        && ti.memory_base().is_gpr64()
                        && ti.memory_index() == iced_x86::Register::None
                        && ti.memory_displacement64() == 0
                        && !saw_load
                        && !saw_xor
                        && !saw_store
                        && !saw_addp =>
                {
                    let b = ti.memory_base();
                    if b == c_gpr || b == iced_x86::Register::RSP {
                        ok = false;
                        break;
                    }
                    if let Some(prev) = p_gpr && prev != b {
                        ok = false;
                        break;
                    }
                    p_gpr = Some(b);
                    saw_load = true;
                }
                Pxor | Xorps | Xorpd
                    if ti.op0_kind() == OpKind::Register
                        && ti.op0_register() == tmp_xmm
                        && ti.op1_kind() == OpKind::Register
                        && ti.op1_register() == state_xmm
                        && saw_load
                        && !saw_xor
                        && !saw_store =>
                {
                    saw_xor = true;
                }
                Movdqu | Movups | Movupd
                    if ti.op0_kind() == OpKind::Memory
                        && ti.op1_kind() == OpKind::Register
                        && ti.op1_register() == tmp_xmm
                        && ti.segment_prefix() == iced_x86::Register::None
                        && ti.memory_base().is_gpr64()
                        && ti.memory_index() == iced_x86::Register::None
                        && ti.memory_displacement64() == 0
                        && saw_xor
                        && !saw_store
                        && !saw_addp =>
                {
                    if p_gpr != Some(ti.memory_base()) {
                        ok = false;
                        break;
                    }
                    saw_store = true;
                }
                Inc if ti.op0_kind() == OpKind::Register && ti.op0_register() == c_gpr && !saw_inc => {
                    saw_inc = true;
                }
                Add if ti.op0_kind() == OpKind::Register
                    && ti.op0_register() == c_gpr
                    && matches!(ti.try_immediate(1), Ok(1))
                    && !saw_inc =>
                {
                    saw_inc = true;
                }
                Add if ti.op0_kind() == OpKind::Register
                    && p_gpr == Some(ti.op0_register())
                    && matches!(ti.try_immediate(1), Ok(16))
                    && saw_store
                    && !saw_addp =>
                {
                    saw_addp = true;
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok || !(saw_load && saw_xor && saw_store && saw_inc && saw_addp) {
            continue;
        }
        if t.fall_idx[j].is_some_and(|f| f != j + 1) {
            continue;
        }
        let p_reg = emit::gpr(p_gpr?);
        let c_reg = emit::gpr(c_gpr);
        let need_exit_flags = live.map_or(true, |l| (l.mem_out[j - 1] & liveness::ALL) != 0);
        return Some(AesCtrLoop {
            head: h,
            tail_jcc: j,
            v_tmp,
            v_state,
            v_nonce,
            keys,
            key_cnt,
            k_final,
            c_reg,
            p_reg,
            limit,
            need_exit_flags,
        });
    }
    None
}

fn emit_aes_ctr_2x_prologue(
    a: &mut Asm,
    lp: &AesCtrLoop,
    head_insn: &iced_x86::Instruction,
    insn_map: &mut Vec<(u32, u64, u8)>,
) -> usize {
    let start_pos = a.pos();
    insn_map.push(((start_pos * 4) as u32, head_insn.ip(), head_insn.len() as u8));
    a.imm(10, lp.limit); // x10 = hoisted loop limit
    a.cmp(lp.c_reg, 10);
    let to_scalar1 = a.branch(hex_spell::arm64::HS); // c >= limit -> scalar
    a.sub(9, 10, lp.c_reg); // x9 = limit - c (> 0)
    a.sub_imm(ZR, 9, 2, false, 64, true);
    let to_scalar2 = a.branch(hex_spell::arm64::LO); // < 2 blocks -> scalar

    let loop2x = a.pos();
    // Load BOTH 16-byte plaintext blocks FIRST and emit the final `stp` BEFORE advancing
    // `c_reg` / `p_reg`, so any load or store fault (guard page, COW, RO) preserves exact
    // pre-iteration guest state at `head_insn.ip()` for SEH recovery.
    a.emit(0xad40_0000 | (15 << 10) | (lp.p_reg << 5) | 14); // ldp q14, q15, [p_reg]
    a.add_imm(6, lp.c_reg, 1, false, 64, false); // x6 = c + 1
    a.emit(0x4ea0_1c00 | (lp.v_nonce << 16) | (lp.v_nonce << 5) | lp.v_tmp);
    a.emit(0x4ea0_1c00 | (lp.v_nonce << 16) | (lp.v_nonce << 5) | lp.v_state);
    a.emit(0x4e18_1c00 | (lp.c_reg << 5) | lp.v_tmp);
    a.emit(0x4e18_1c00 | (6 << 5) | lp.v_state);
    for r in 0..lp.key_cnt - 1 {
        let kr = lp.keys[r];
        // Keep each `AESE + AESMC` pair adjacent to preserve Cortex-X1/A78/A55 hardware macro-fusion
        // while interleaving independent blocks across both crypto pipes!
        a.emit(0x4e28_4800 | (kr << 5) | lp.v_tmp); // aese v_tmp, kr
        a.emit(0x4e28_6800 | (lp.v_tmp << 5) | lp.v_tmp); // aesmc v_tmp, v_tmp (fused!)
        a.emit(0x4e28_4800 | (kr << 5) | lp.v_state); // aese v_state, kr
        a.emit(0x4e28_6800 | (lp.v_state << 5) | lp.v_state); // aesmc v_state, v_state (fused!)
    }
    let k_penult = lp.keys[lp.key_cnt - 1];
    a.emit(0x4e28_4800 | (k_penult << 5) | lp.v_tmp);
    a.emit(0x4e28_4800 | (k_penult << 5) | lp.v_state);
    a.emit(0x6e20_1c00 | (lp.k_final << 16) | (lp.v_tmp << 5) | lp.v_tmp);
    a.emit(0x6e20_1c00 | (lp.k_final << 16) | (lp.v_state << 5) | lp.v_state);
    a.emit(0x6e20_1c00 | (lp.v_tmp << 16) | (14 << 5) | 14);
    a.emit(0x6e20_1c00 | (lp.v_state << 16) | (15 << 5) | lp.v_tmp);
    // stp q14, q_tmp, [p_reg] — fault-safe before modifying c_reg or p_reg!
    a.emit(0xad00_0000 | (lp.v_tmp << 10) | (lp.p_reg << 5) | 14);
    a.add_imm(lp.c_reg, lp.c_reg, 2, false, 64, false);
    a.add_imm(lp.p_reg, lp.p_reg, 32, false, 64, false);
    a.sub(9, 10, lp.c_reg);
    a.sub_imm(ZR, 9, 2, false, 64, true);
    a.back(hex_spell::arm64::HS, loop2x);

    let to_scalar3 = a.cbnz(9, 64);
    if lp.need_exit_flags {
        a.op(0xeb00_0000, ZR, lp.c_reg, 10);
        a.stur(lp.c_reg, 16, hex_state::lazy_flags::LHS_OFF, 64);
        a.stur(10, 16, hex_state::lazy_flags::RHS_OFF, 64);
        a.imm(6, hex_state::lazy_flags::KIND_SUB | (64u64 << 8));
        a.stur(6, 16, hex_state::lazy_flags::OP_OFF, 64);
    }
    let done_br = a.b_uncond();
    a.patch(to_scalar1);
    a.patch(to_scalar2);
    a.patch(to_scalar3);
    done_br
}

#[inline]
fn is_spec_fp_arith(i: &iced_x86::Instruction) -> Option<u8> {
    // Returns: 1 = scalar f32, 2 = scalar f64, 3 = packed 4xf32, 4 = packed 2xf64.
    if i.has_lock_prefix() || i.op0_kind() != OpKind::Register || !i.op0_register().is_xmm() {
        return None;
    }
    match i.mnemonic() {
        Addss | Subss | Mulss | Divss | Sqrtss => Some(1),
        Addsd | Subsd | Mulsd | Divsd | Sqrtsd => Some(2),
        Addps | Subps | Mulps | Divps | Sqrtps => Some(3),
        Addpd | Subpd | Mulpd | Divpd | Sqrtpd => Some(4),
        _ => None,
    }
}

#[inline]
fn is_spec_fp_transparent(
    i: &iced_x86::Instruction,
    ro_safe: bool,
    single_thread: bool,
    daz_active: bool,
    xmm_remap: [u8; 2],
) -> bool {
    if i.has_lock_prefix() || i.op0_kind() != OpKind::Register || !i.op0_register().is_xmm() {
        return false;
    }
    let m = i.mnemonic();
    let dst_num = i.op0_register().number();
    if i.op1_kind() == OpKind::Memory {
        if !ro_safe && !single_thread {
            return false;
        }
        if matches!(m, Movaps | Movapd | Movdqa)
            && !(i.is_ip_rel_memory_operand() && (i.memory_displacement64() & 15) == 0)
        {
            return false;
        }
    }
    match m {
        Addss | Subss | Mulss | Divss | Sqrtss | Addsd | Subsd | Mulsd | Divsd | Sqrtsd | Addps
        | Subps | Mulps | Divps | Sqrtps | Addpd | Subpd | Mulpd | Divpd | Sqrtpd => true,
        Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu | Movss | Movsd | Movlpd | Movhpd
        | Movlps | Movhps | Movlhps | Movhlps | Movq | Movd | Xorps | Xorpd | Pxor | Orps
        | Orpd | Por | Andps | Andpd | Pand | Andnps | Andnpd | Pandn | Unpcklps | Unpcklpd
        | Unpckhps | Unpckhpd | Cvtss2sd | Cvtsd2ss => true,
        Shufps | Shufpd | Pshufd | Minps | Minpd | Maxps | Maxpd => {
            emit::xmm_host_num(dst_num, xmm_remap).is_some()
        }
        Cmpss | Cmpsd | Cmpps | Cmppd => !daz_active,
        _ => false,
    }
}

#[inline]
fn is_spec_fp_non_nan_preserving(i: &iced_x86::Instruction) -> bool {
    let m = i.mnemonic();
    if matches!(m, Xorps | Xorpd | Pxor)
        && i.op1_kind() == OpKind::Register
        && i.op0_register() == i.op1_register()
    {
        return false; // zero idiom overwrites dst with 0.0
    }
    matches!(
        m,
        Xorps
            | Xorpd
            | Pxor
            | Orps
            | Orpd
            | Por
            | Andps
            | Andpd
            | Pand
            | Andnps
            | Andnpd
            | Pandn
            | Minps
            | Minpd
            | Maxps
            | Maxpd
            | Cmpss
            | Cmpsd
            | Cmpps
            | Cmppd
    )
}

#[inline]
fn is_sinkable_deopt_recipe(r: hex_state::FlagRecipe) -> bool {
    matches!(
        r.op,
        FlagOp::Add
            | FlagOp::Sub
            | FlagOp::Cmp
            | FlagOp::CmpImmAdj
            | FlagOp::Logic
            | FlagOp::Test
            | FlagOp::ZeroConst
    ) && r.lhs_reg != hex_state::SCRATCH_T0
        && (!r.uses_rhs_reg() || r.rhs_reg != hex_state::SCRATCH_T1)
}

#[inline]
fn emit_fp_nan_checks(
    a: &mut Asm,
    end: SpecFpEnd,
    xmm_remap: [u8; 2],
    cold_fp_deopts: &mut StackVec<ColdFpDeopt, 8>,
) -> bool {
    // Emit zero-MRS-FPSR pipelined NaN check chain:
    // - Scalar f32/f64 and packed 2xf64 use pure FP-domain `fcmp` + `fccmp ..., #1, vc` + `b.vs`
    // - Packed 4xf32 uses `fcmeq` + `and` + single `uminv + fmov + cbz`
    let mut clobbered_nzcv = false;
    let mut first_cmp = true;
    let mut emit_one = |a: &mut Asm, vreg: u32, is_f64: bool| {
        let ty = u32::from(is_f64) << 22;
        if first_cmp {
            a.emit(0x1e20_2000 | ty | (vreg << 16) | (vreg << 5)); // fcmp s/d, s/d
            first_cmp = false;
        } else {
            a.emit(0x1e20_0400 | ty | (vreg << 16) | (7 << 12) | (vreg << 5) | 1); // fccmp ..., #1, vc
        }
    };
    let mut m = end.chk_s32;
    while m != 0 {
        let r = m.trailing_zeros() as usize;
        m &= m - 1;
        if let Some(v) = emit::xmm_host_num(r, xmm_remap) {
            emit_one(a, v, false);
        } else {
            a.vldr_uimm(14, 17, hex_state::offsets::xmm(r), 128);
            emit_one(a, 14, false);
        }
    }
    let mut m = end.chk_s64;
    while m != 0 {
        let r = m.trailing_zeros() as usize;
        m &= m - 1;
        if let Some(v) = emit::xmm_host_num(r, xmm_remap) {
            emit_one(a, v, true);
        } else {
            a.vldr_uimm(14, 17, hex_state::offsets::xmm(r), 128);
            emit_one(a, 14, true);
        }
    }
    let mut m = end.chk_p2d;
    while m != 0 {
        let r = m.trailing_zeros() as usize;
        m &= m - 1;
        if let Some(v) = emit::xmm_host_num(r, xmm_remap) {
            emit_one(a, v, true);
            a.emit(0x6e00_4000 | (v << 16) | (v << 5) | 14); // ext v14.16b, vv.16b, vv.16b, #8
            emit_one(a, 14, true);
        } else {
            // 128-bit load avoids partial-overlap STLF stall after `str q14, [x17, #off]`!
            a.vldr_uimm(14, 17, hex_state::offsets::xmm(r), 128);
            emit_one(a, 14, true);
            a.emit(0x6e00_4000 | (14 << 16) | (14 << 5) | 14);
            emit_one(a, 14, true);
        }
    }
    if end.chk_p4s != 0 {
        // Pure FP-domain 4xf32 NaN check via `fmax` + `fmaxv` + `fcmp`/`fccmp` (zero UMINV/FMOV stall!).
        let mut p = end.chk_p4s;
        let mut acc: Option<u32> = None;
        while p != 0 {
            let r = p.trailing_zeros() as usize;
            p &= p - 1;
            let vr = if let Some(v) = emit::xmm_host_num(r, xmm_remap) {
                v
            } else {
                let tmp = if acc.is_none() { 14 } else { 15 };
                a.vldr_uimm(tmp, 17, hex_state::offsets::xmm(r), 128);
                tmp
            };
            acc = match acc {
                None => Some(vr),
                Some(prev) => {
                    a.emit(0x4e20_f400 | (vr << 16) | (prev << 5) | 14); // fmax v14.4s, v_prev.4s, vr.4s
                    Some(14)
                }
            };
        }
        let vr = acc.unwrap();
        a.emit(0x6e30_f800 | (vr << 5) | 14); // fmaxv s14, vr.4s
        emit_one(a, 14, false);
    }
    if !first_cmp {
        clobbered_nzcv = true;
        let br1 = a.branch(6); // b.vs cold_fp_deopt
        cold_fp_deopts.push(ColdFpDeopt {
            br_pos: br1,
            br_pos2: None,
            resume_ip: end.resume_ip,
            save_mask: end.save_mask,
            deopt_recipe: end.deopt_recipe,
        });
    }
    clobbered_nzcv
}

#[inline]
fn is_full128_overwrite_no_self_read(i: &iced_x86::Instruction) -> Option<u8> {
    if i.op0_kind() != OpKind::Register || !i.op0_register().is_xmm() {
        return None;
    }
    let d = i.op0_register().number() as u8;
    let reads_d = i.op1_kind() == OpKind::Register
        && i.op1_register().is_xmm()
        && i.op1_register().number() as u8 == d;
    match i.mnemonic() {
        Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu | Sqrtps | Sqrtpd if !reads_d => {
            Some(d)
        }
        Movss | Movsd | Movq | Movd if i.op1_kind() != OpKind::Register || !i.op1_register().is_xmm() => {
            Some(d)
        }
        Movq if i.op1_kind() == OpKind::Register && i.op1_register().is_xmm() && !reads_d => {
            Some(d)
        }
        Xorps | Xorpd | Pxor
            if i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && i.op1_register() == i.op0_register() =>
        {
            Some(d)
        }
        _ => None,
    }
}

#[inline]
fn spec_fp_reads_xmm(i: &iced_x86::Instruction) -> u16 {
    let mut mask = 0u16;
    let m = i.mnemonic();
    if i.op0_kind() == OpKind::Register && i.op0_register().is_xmm() {
        let d = i.op0_register().number();
        let overwrites_all = is_full128_overwrite_no_self_read(i).is_some();
        if !overwrites_all {
            // Either reads op0 directly or preserves its upper lanes (scalar ops / movsd reg,reg).
            mask |= 1u16 << d;
        }
    }
    if i.op1_kind() == OpKind::Register && i.op1_register().is_xmm() {
        let is_zero_idiom = matches!(m, Xorps | Xorpd | Pxor)
            && i.op0_kind() == OpKind::Register
            && i.op0_register() == i.op1_register();
        if !is_zero_idiom {
            mask |= 1u16 << i.op1_register().number();
        }
    }
    mask
}

#[inline]
fn emit_q_store_ctx(a: &mut Asm, q: u32, off: i32) {
    debug_assert!((-256..=255).contains(&off));
    a.emit(0x3c80_0000 | (((off as u32) & 0x1ff) << 12) | (16 << 5) | q);
}

#[inline]
fn emit_q_load_ctx(a: &mut Asm, q: u32, off: i32) {
    debug_assert!((-256..=255).contains(&off));
    a.emit(0x3cc0_0000 | (((off as u32) & 0x1ff) << 12) | (16 << 5) | q);
}

#[inline]
fn emit_q_stp_ctx(a: &mut Asm, q1: u32, q2: u32, off: i32) {
    debug_assert!(off % 16 == 0 && (-1024..=1008).contains(&off));
    let imm7 = ((off / 16) as u32) & 0x7f;
    a.emit(0xad00_0000 | (imm7 << 15) | (q2 << 10) | (16 << 5) | q1);
}

#[inline]
fn emit_q_ldp_ctx(a: &mut Asm, q1: u32, q2: u32, off: i32) {
    debug_assert!(off % 16 == 0 && (-1024..=1008).contains(&off));
    let imm7 = ((off / 16) as u32) & 0x7f;
    a.emit(0xad40_0000 | (imm7 << 15) | (q2 << 10) | (16 << 5) | q1);
}

fn emit_spec_fp_save(a: &mut Asm, save_mask: u16, xmm_remap: [u8; 2]) {
    if save_mask == 0 {
        return;
    }
    let mut off_top = -0x80i32;
    let mut pinned = [0u32; 14];
    let mut p_cnt = 0usize;
    let mut spilled = [0usize; 2];
    let mut s_cnt = 0usize;
    let mut rem = save_mask;
    while rem != 0 {
        let r = rem.trailing_zeros() as usize;
        rem &= rem - 1;
        if let Some(v) = emit::xmm_host_num(r, xmm_remap) {
            pinned[p_cnt] = v;
            p_cnt += 1;
        } else {
            spilled[s_cnt] = r;
            s_cnt += 1;
        }
    }
    if s_cnt == 2 {
        a.emit(0xad4d_3e2e); // ldp q14, q15, [x17, #0x1a0]
        off_top -= 32;
        emit_q_stp_ctx(a, 14, 15, off_top);
    } else if s_cnt == 1 {
        a.vldr_uimm(14, 17, hex_state::offsets::xmm(spilled[0]), 128);
        off_top -= 16;
        emit_q_store_ctx(a, 14, off_top);
    }
    let mut idx = 0usize;
    if p_cnt % 2 == 1 {
        off_top -= 16;
        emit_q_store_ctx(a, pinned[0], off_top);
        idx = 1;
    }
    while idx + 1 < p_cnt {
        off_top -= 32;
        emit_q_stp_ctx(a, pinned[idx], pinned[idx + 1], off_top);
        idx += 2;
    }
}

fn emit_spec_fp_restore(a: &mut Asm, save_mask: u16, xmm_remap: [u8; 2]) {
    if save_mask == 0 {
        return;
    }
    let mut off_top = -0x80i32;
    let mut pinned = [0u32; 14];
    let mut p_cnt = 0usize;
    let mut spilled = [0usize; 2];
    let mut s_cnt = 0usize;
    let mut rem = save_mask;
    while rem != 0 {
        let r = rem.trailing_zeros() as usize;
        rem &= rem - 1;
        if let Some(v) = emit::xmm_host_num(r, xmm_remap) {
            pinned[p_cnt] = v;
            p_cnt += 1;
        } else {
            spilled[s_cnt] = r;
            s_cnt += 1;
        }
    }
    if s_cnt == 2 {
        off_top -= 32;
        emit_q_ldp_ctx(a, 14, 15, off_top);
        a.emit(0xad0d_3e2e); // stp q14, q15, [x17, #0x1a0]
    } else if s_cnt == 1 {
        off_top -= 16;
        emit_q_load_ctx(a, 14, off_top);
        a.vstr_uimm(14, 17, hex_state::offsets::xmm(spilled[0]), 128);
    }
    let mut idx = 0usize;
    if p_cnt % 2 == 1 {
        off_top -= 16;
        emit_q_load_ctx(a, pinned[0], off_top);
        idx = 1;
    }
    while idx + 1 < p_cnt {
        off_top -= 32;
        emit_q_ldp_ctx(a, pinned[idx], pinned[idx + 1], off_top);
        idx += 2;
    }
}

/// Partition straight-line zero-`MRS-FPSR` pipelined `FCCMP`/`FCMEQ` speculative FP windows.
/// Returns `(in_win, win_start_save, win_end_info)` indexed by instruction index `k`.
pub(crate) fn may_deopt_in_leaf(i: &iced_x86::Instruction) -> bool {
    is_spec_fp_arith(i).is_some()
        || matches!(
            i.mnemonic(),
            Ldmxcsr | Vldmxcsr | Fxrstor | Fxrstor64 | Xrstor | Xrstor64 | Div | Idiv
        )
}

fn compute_spec_fp_windows(
    t: &Trace,
    live: Option<&liveness::V2Live>,
    joins: &[bool],
    publish_alt: &[bool],
    ro_safe: &[bool],
    xmm_nan_live: &[u16],
    xmm_remap: [u8; 2],
    cfg: CharmConfig,
) -> (
    liveness::SmallArr<bool, 64>,
    liveness::SmallArr<Option<u16>, 64>,
    liveness::SmallArr<Option<SpecFpEnd>, 64>,
) {
    let n = t.insns.len();
    let mut in_win = liveness::SmallArr::<bool, 64>::filled(false, n);
    let mut win_start = liveness::SmallArr::<Option<u16>, 64>::filled(None, n);
    let mut win_end = liveness::SmallArr::<Option<SpecFpEnd>, 64>::filled(None, n);
    if !cfg.strict_fp_nan || cfg.fp_exact || cfg.daz_active || n == 0 {
        return (in_win, win_start, win_end);
    }
    let is_join = |idx: usize| !joins.is_empty() && joins[idx];
    // Track per-instruction whether a live NZCV / un-sinkable deferred flag blocks speculative FP,
    // OR capture the sinkable `FlagRecipe` (e.g. `Cmp(r14, 10)` from loop header) to emit in `cold_fp_deopt`!
    let mut blocked_flag = liveness::SmallArr::<bool, 64>::filled(false, n);
    let mut sink_recipe =
        liveness::SmallArr::<hex_state::FlagRecipe, 64>::filled(hex_state::FlagRecipe::NONE, n);
    if let Some(l) = live {
        let mut active_blocked = false;
        let mut active_sink = hex_state::FlagRecipe::NONE;
        for k in 0..n {
            if k > 0 && (is_join(k) || publish_alt[k] || t.fall_idx[k - 1] != Some(k)) {
                active_blocked = false;
                active_sink = hex_state::FlagRecipe::NONE;
            }
            if active_blocked {
                blocked_flag[k] = true;
            } else {
                sink_recipe[k] = active_sink;
            }
            let w = t.meta[k].flags_write as u32;
            if w != 0 {
                if (l.mem_out[k] & w) != 0 {
                    active_blocked = false;
                    active_sink = hex_state::FlagRecipe::NONE;
                } else {
                    // Inspect downstream uses before the next full flag kill.
                    let mut read_flags = false;
                    let mut found_recipe = hex_state::FlagRecipe::NONE;
                    let mut unsinkable = false;
                    let mut j = k + 1;
                    while j < n {
                        if is_join(j) || publish_alt[j] || t.fall_idx[j - 1] != Some(j) {
                            break;
                        }
                        if (t.insns[j].rflags_read() & liveness::ALL) != 0 {
                            read_flags = true;
                        }
                        for r in [l.fault_recipes[j], l.push_recipes[j], l.exit_recipes[j]] {
                            if r.op != FlagOp::None {
                                if is_sinkable_deopt_recipe(r) {
                                    if found_recipe.op == FlagOp::None {
                                        found_recipe = r;
                                    } else if found_recipe != r {
                                        unsinkable = true;
                                    }
                                } else {
                                    unsinkable = true;
                                }
                            }
                        }
                        if liveness::kills(&t.insns[j]) == liveness::ALL
                            || matches!(t.insns[j].mnemonic(), Ucomiss | Ucomisd | Comiss | Comisd)
                        {
                            break;
                        }
                        j += 1;
                    }
                    if read_flags || unsinkable {
                        active_blocked = true;
                        active_sink = hex_state::FlagRecipe::NONE;
                    } else {
                        active_blocked = false;
                        active_sink = found_recipe;
                    }
                }
            }
            // After a flag consumer (like `je 0x3692`), re-check if only sinkable fault recipes remain!
            if active_blocked && (t.insns[k].rflags_read() & liveness::ALL) != 0 {
                if l.fall_recipes[k].op != FlagOp::None {
                    active_blocked = false;
                    active_sink = hex_state::FlagRecipe::NONE;
                } else {
                let mut more_reads = false;
                let mut found_recipe = hex_state::FlagRecipe::NONE;
                let mut unsinkable = false;
                let mut j = k + 1;
                while j < n {
                    if is_join(j) || publish_alt[j] || t.fall_idx[j - 1] != Some(j) {
                        break;
                    }
                    if (t.insns[j].rflags_read() & liveness::ALL) != 0 {
                        more_reads = true;
                    }
                    for r in [l.fault_recipes[j], l.push_recipes[j], l.exit_recipes[j]] {
                        if r.op != FlagOp::None {
                            if is_sinkable_deopt_recipe(r) {
                                if found_recipe.op == FlagOp::None {
                                    found_recipe = r;
                                } else if found_recipe != r {
                                    unsinkable = true;
                                }
                            } else {
                                unsinkable = true;
                            }
                        }
                    }
                    if liveness::kills(&t.insns[j]) == liveness::ALL
                        || matches!(t.insns[j].mnemonic(), Ucomiss | Ucomisd | Comiss | Comisd)
                    {
                        break;
                    }
                    j += 1;
                }
                if !more_reads && !unsinkable {
                    active_blocked = false;
                    active_sink = found_recipe;
                }
                }
            }
        }
    }

    let mut k = 0usize;
    while k < n {
        let i = &t.insns[k];
        let Some(kind0) = is_spec_fp_arith(i) else {
            k += 1;
            continue;
        };
        let dst0 = i.op0_register().number();
        let already_skip0 = (xmm_nan_live[k] & (1u16 << dst0)) == 0
            || (matches!(i.mnemonic(), Addss | Mulss | Addsd | Mulsd | Addps | Mulps | Addpd | Mulpd)
                && i.op1_kind() == OpKind::Register
                && i.op0_register() == i.op1_register());
        if already_skip0
            || blocked_flag[k]
            || t.unsupported == Some(i.ip())
            || t.leaf_entry_push[k].is_some()
            || t.inlined_ret[k].is_some()
            || (i.op1_kind() == OpKind::Memory && !ro_safe[k] && !cfg.single_thread)
        {
            k += 1;
            continue;
        }
        // Extend `start` backward by up to 4 non-faulting 128-bit overwrites to eliminate checkpoints!
        let mut start = k;
        while start > 0 && k - start < 4 {
            let p = start - 1;
            if is_join(start)
                || live.is_some_and(|l| p < l.loop_peel_len as usize)
                || publish_alt[start]
                || t.fall_idx[p] != Some(start)
                || t.target_idx[p].is_some()
                || blocked_flag[p]
                || t.unsupported == Some(t.insns[p].ip())
                || t.leaf_entry_push[p].is_some()
                || t.inlined_ret[p].is_some()
            {
                break;
            }
            let pi = &t.insns[p];
            let mem_ok = pi.op1_kind() != OpKind::Memory
                || ((ro_safe[p] || cfg.single_thread)
                    && matches!(pi.mnemonic(), Movss | Movsd | Movups | Movupd | Movdqu));
            if mem_ok
                && is_full128_overwrite_no_self_read(pi).is_some()
                && is_spec_fp_transparent(
                    pi,
                    ro_safe[p],
                    cfg.single_thread,
                    cfg.daz_active,
                    xmm_remap,
                )
            {
                start = p;
            } else {
                break;
            }
        }
        // Track per-lane taint forward so we stop BEFORE any bitwise/compare op reads a tainted reg!
        let mut t_s32 = 0u16;
        let mut t_s64 = 0u16;
        let mut t_p4s = 0u16;
        let mut t_p2d = 0u16;
        let update_taint = |ji: &iced_x86::Instruction,
                            t_s32: &mut u16,
                            t_s64: &mut u16,
                            t_p4s: &mut u16,
                            t_p2d: &mut u16| {
            let d = ji.op0_register().number();
            let db = 1u16 << d;
            if let Some(kind) = is_spec_fp_arith(ji) {
                match kind {
                    1 => {
                        *t_s32 |= db;
                        *t_s64 &= !db;
                    }
                    2 => {
                        *t_s64 |= db;
                        *t_s32 &= !db;
                    }
                    3 => {
                        *t_p4s |= db;
                        *t_s32 &= !db;
                        *t_s64 &= !db;
                        *t_p2d &= !db;
                    }
                    _ => {
                        *t_p2d |= db;
                        *t_s32 &= !db;
                        *t_s64 &= !db;
                        *t_p4s &= !db;
                    }
                }
                return;
            }
            let m = ji.mnemonic();
            let s_bit = if ji.op1_kind() == OpKind::Register && ji.op1_register().is_xmm() {
                1u16 << ji.op1_register().number()
            } else {
                0
            };
            let any_src_tainted = ((s_bit | db) & (*t_s32 | *t_s64 | *t_p4s | *t_p2d)) != 0;
            match m {
                Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu => {
                    *t_s32 = (*t_s32 & !db) | if (*t_s32 & s_bit) != 0 { db } else { 0 };
                    *t_s64 = (*t_s64 & !db) | if (*t_s64 & s_bit) != 0 { db } else { 0 };
                    *t_p4s = (*t_p4s & !db) | if (*t_p4s & s_bit) != 0 { db } else { 0 };
                    *t_p2d = (*t_p2d & !db) | if (*t_p2d & s_bit) != 0 { db } else { 0 };
                }
                Movss | Movsd | Movq | Movd if s_bit == 0 => {
                    *t_s32 &= !db;
                    *t_s64 &= !db;
                    *t_p4s &= !db;
                    *t_p2d &= !db;
                }
                Movq => {
                    *t_s32 = (*t_s32 & !db) | if (*t_s32 & s_bit) != 0 { db } else { 0 };
                    *t_s64 = (*t_s64 & !db)
                        | if ((*t_s64 | *t_p2d) & s_bit) != 0 { db } else { 0 };
                    *t_p4s = (*t_p4s & !db) | if (*t_p4s & s_bit) != 0 { db } else { 0 };
                    *t_p2d &= !db;
                }
                Movss => {
                    if ((*t_s32 | *t_p4s) & s_bit) != 0 {
                        *t_s32 |= db;
                    } else {
                        *t_s32 &= !db;
                    }
                }
                Movsd => {
                    if ((*t_s64 | *t_p2d) & s_bit) != 0 {
                        *t_s64 |= db;
                    } else {
                        *t_s64 &= !db;
                    }
                }
                Xorps | Xorpd | Pxor
                    if ji.op1_kind() == OpKind::Register && ji.op0_register() == ji.op1_register() =>
                {
                    *t_s32 &= !db;
                    *t_s64 &= !db;
                    *t_p4s &= !db;
                    *t_p2d &= !db;
                }
                Unpcklps | Unpckhps | Shufps | Pshufd => {
                    if any_src_tainted {
                        *t_p4s |= db;
                        *t_s32 &= !db;
                        *t_s64 &= !db;
                        *t_p2d &= !db;
                    } else {
                        *t_s32 &= !db;
                        *t_s64 &= !db;
                        *t_p4s &= !db;
                        *t_p2d &= !db;
                    }
                }
                Unpcklpd | Unpckhpd | Shufpd | Movlhps | Movhlps => {
                    if any_src_tainted {
                        *t_p2d |= db;
                        *t_s32 &= !db;
                        *t_s64 &= !db;
                        *t_p4s &= !db;
                    } else {
                        *t_s32 &= !db;
                        *t_s64 &= !db;
                        *t_p4s &= !db;
                        *t_p2d &= !db;
                    }
                }
                Cvtss2sd => {
                    if ((*t_s32 | *t_p4s) & s_bit) != 0 {
                        *t_s64 |= db;
                    } else {
                        *t_s64 &= !db;
                    }
                }
                Cvtsd2ss => {
                    if ((*t_s64 | *t_p2d) & s_bit) != 0 {
                        *t_s32 |= db;
                    } else {
                        *t_s32 &= !db;
                    }
                }
                _ => {}
            }
        };
        update_taint(i, &mut t_s32, &mut t_s64, &mut t_p4s, &mut t_p2d);
        let mut last_fp = k;
        let mut last_taint = (t_s32, t_s64, t_p4s, t_p2d);
        let mut exact_cost = match kind0 {
            1 | 2 => 3usize, // fcmp + b.vs + mov
            3 => 5,          // fcmeq + uminv + fmov + cbz + mov
            _ => 5,          // fcmp + ext + fccmp + b.vs + mov
        };
        let mut fp_cnt = 1usize;
        let mut cur = k + 1;
        while cur < n {
            if is_join(cur)
                || publish_alt[cur]
                || t.fall_idx[cur - 1] != Some(cur)
                || t.target_idx[cur - 1].is_some()
                || t.unsupported == Some(t.insns[cur].ip())
                || t.leaf_entry_push[cur].is_some()
                || t.inlined_ret[cur].is_some()
            {
                break;
            }
            let ci = &t.insns[cur];
            if !is_spec_fp_transparent(
                ci,
                ro_safe[cur],
                cfg.single_thread,
                cfg.daz_active,
                xmm_remap,
            ) {
                break;
            }
            let all_tainted = t_s32 | t_s64 | t_p4s | t_p2d;
            if is_spec_fp_non_nan_preserving(ci) && (spec_fp_reads_xmm(ci) & all_tainted) != 0 {
                break;
            }
            update_taint(ci, &mut t_s32, &mut t_s64, &mut t_p4s, &mut t_p2d);
            if let Some(kind) = is_spec_fp_arith(ci) {
                let dn = ci.op0_register().number();
                let already_skip = (xmm_nan_live[cur] & (1u16 << dn)) == 0
                    || (matches!(
                        ci.mnemonic(),
                        Addss | Mulss | Addsd | Mulsd | Addps | Mulps | Addpd | Mulpd
                    ) && ci.op1_kind() == OpKind::Register
                        && ci.op0_register() == ci.op1_register());
                if !already_skip {
                    last_fp = cur;
                    last_taint = (t_s32, t_s64, t_p4s, t_p2d);
                    fp_cnt += 1;
                    exact_cost += match kind {
                        1 | 2 => 3,
                        3 => 5,
                        _ => 5,
                    };
                }
            }
            cur += 1;
        }
        // Prune checked registers against `xmm_nan_live[last_fp]` AND IEEE-754 NaN Sink Dominance!
        // If `src` flowed into `dst` via an FP arith op (`NaN op x = NaN`) and `dst` is checked
        // at `last_fp` without `src` being overwritten afterward, checking `dst` proves `src` non-NaN!
        let live_nan = xmm_nan_live[last_fp];
        let mut chk_p4s = last_taint.2 & live_nan;
        let mut chk_p2d = last_taint.3 & live_nan & !chk_p4s;
        let mut chk_s64 = last_taint.1 & live_nan & !(chk_p4s | chk_p2d);
        let mut chk_s32 = last_taint.0 & live_nan & !(chk_p4s | chk_p2d | chk_s64);
        // Compute exact NaN dominance over `[start..=last_fp]`.
        let mut dom_s32 = [0u16; 16];
        let mut dom_s64 = [0u16; 16];
        let mut dom_p4s = [0u16; 16];
        let mut dom_p2d = [0u16; 16];
        for j in start..=last_fp {
            let ji = &t.insns[j];
            if ji.op0_kind() != OpKind::Register || !ji.op0_register().is_xmm() {
                continue;
            }
            let d = ji.op0_register().number();
            let db = 1u16 << d;
            let s_opt = (ji.op1_kind() == OpKind::Register && ji.op1_register().is_xmm())
                .then(|| ji.op1_register().number());
            let was_copy_p2d = s_opt.is_some_and(|s| (dom_p2d[s] & db) != 0);
            // Any write to `d` invalidates earlier dominance claims about `d` in other regs!
            for o in 0..16 {
                if o != d {
                    dom_s32[o] &= !db;
                    dom_s64[o] &= !db;
                    dom_p4s[o] &= !db;
                    dom_p2d[o] &= !db;
                }
            }
            if let Some(kind) = is_spec_fp_arith(ji) {
                let is_sqrt = matches!(ji.mnemonic(), Sqrtss | Sqrtsd | Sqrtps | Sqrtpd);
                if is_sqrt {
                    dom_s32[d] = 0;
                    dom_s64[d] = 0;
                    dom_p4s[d] = 0;
                    dom_p2d[d] = 0;
                }
                if let Some(s) = s_opt {
                    let sb = 1u16 << s;
                    match kind {
                        1 => dom_s32[d] |= dom_s32[s] | sb,
                        2 => dom_s64[d] |= dom_s64[s] | sb,
                        3 => {
                            dom_p4s[d] |= dom_p4s[s] | sb;
                            dom_s32[d] |= dom_s32[s] | sb;
                        }
                        _ => {
                            dom_p2d[d] |= dom_p2d[s] | sb;
                            dom_s64[d] |= dom_s64[s] | sb;
                        }
                    }
                }
            } else {
                let m = ji.mnemonic();
                match m {
                    Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu => {
                        if let Some(s) = s_opt {
                            let sb = 1u16 << s;
                            dom_s32[d] = dom_s32[s] | sb;
                            dom_s64[d] = dom_s64[s] | sb;
                            dom_p4s[d] = dom_p4s[s] | sb;
                            dom_p2d[d] = dom_p2d[s] | sb;
                            // Full copy: checking `s` also proves `d` non-NaN until `d` is overwritten!
                            dom_s32[s] |= db;
                            dom_s64[s] |= db;
                            dom_p4s[s] |= db;
                            dom_p2d[s] |= db;
                        } else {
                            dom_s32[d] = 0;
                            dom_s64[d] = 0;
                            dom_p4s[d] = 0;
                            dom_p2d[d] = 0;
                        }
                    }
                    Shufps
                        if s_opt == Some(d)
                            && ji.try_immediate(2).is_ok_and(|imm| imm == 0x00) =>
                    {
                        // Broadcast lane 0 of `d` to all 4 lanes: checking `d.4s` proves `dom_s32[d]`!
                        dom_p4s[d] = dom_s32[d] | db;
                        dom_s64[d] = 0;
                        dom_p2d[d] = 0;
                    }
                    Unpckhpd | Unpcklpd | Shufpd if s_opt == Some(d) => {}
                    Unpckhpd | Unpcklpd => {
                        if let Some(s) = s_opt
                            && was_copy_p2d
                        {
                            // `d` was a copy of `s`; `s` still covers all lanes of `d`!
                            dom_p2d[s] |= db;
                            dom_s64[s] |= db;
                        }
                        dom_s32[d] = 0;
                        dom_s64[d] = 0;
                        dom_p4s[d] = 0;
                        dom_p2d[d] = 0;
                    }
                    _ => {
                        dom_s32[d] = 0;
                        dom_s64[d] = 0;
                        dom_p4s[d] = 0;
                        dom_p2d[d] = 0;
                    }
                }
            }
        }
        // Remove any register strictly dominated by ANOTHER register that stays in the check set!
        // Process in descending register order (or greedy) so mutually-dominating copies keep one.
        let mut all_chk = chk_p4s | chk_p2d | chk_s64 | chk_s32;
        for r in (0..16).rev() {
            let rb = 1u16 << r;
            if (all_chk & rb) == 0 {
                continue;
            }
            if (chk_p4s & rb) != 0 {
                let cov_p4s = dom_p4s[r] & !rb;
                let cov_s32 = dom_s32[r] & !rb;
                chk_p4s &= !cov_p4s;
                chk_s32 &= !(cov_p4s | cov_s32);
            } else if (chk_p2d & rb) != 0 {
                let cov_p2d = dom_p2d[r] & !rb;
                let cov_s64 = dom_s64[r] & !rb;
                chk_p2d &= !cov_p2d;
                chk_s64 &= !(cov_p2d | cov_s64);
            } else if (chk_s64 & rb) != 0 {
                chk_s64 &= !(dom_s64[r] & !rb);
            } else if (chk_s32 & rb) != 0 {
                chk_s32 &= !(dom_s32[r] & !rb);
            }
            all_chk = chk_p4s | chk_p2d | chk_s64 | chk_s32;
        }
        let any_chk = all_chk != 0;
        let mut save_mask = 0u16;
        if any_chk {
            let mut overwritten = 0u16;
            let mut live_in_read = 0u16;
            let mut written = 0u16;
            for j in start..=last_fp {
                let ji = &t.insns[j];
                let reads = spec_fp_reads_xmm(ji);
                live_in_read |= reads & !overwritten;
                if let Some(d) = is_full128_overwrite_no_self_read(ji) {
                    let db = 1u16 << d;
                    written |= db;
                    overwritten |= db;
                } else if ji.op0_kind() == OpKind::Register && ji.op0_register().is_xmm() {
                    let db = 1u16 << ji.op0_register().number();
                    written |= db;
                    live_in_read |= db & !overwritten;
                }
            }
            save_mask = written & live_in_read;
        }
        let save_cost = ((save_mask & 0x3fff).count_ones() as usize).div_ceil(2)
            + usize::from((save_mask & 0xc000) != 0) * 2;
        let fp_chk_cost = (chk_s32.count_ones() + chk_s64.count_ones() + chk_p2d.count_ones() * 2) as usize
            + usize::from((chk_s32 | chk_s64 | chk_p2d) != 0)
            + if chk_p4s != 0 {
                3 + chk_p4s.count_ones() as usize * 2
            } else {
                0
            };
        // Activate whenever speculative mode strictly beats exact mode in instruction count!
        if fp_cnt >= 2 && save_cost + fp_chk_cost < exact_cost {
            if save_mask != 0 {
                win_start[start] = Some(save_mask);
            }
            win_end[last_fp] = Some(SpecFpEnd {
                resume_ip: t.insns[start].ip(),
                save_mask,
                chk_s32,
                chk_s64,
                chk_p2d,
                chk_p4s,
                deopt_recipe: sink_recipe[start],
            });
            for j in start..=last_fp {
                in_win[j] = true;
            }
            k = last_fp + 1;
        } else {
            k += 1;
        }
    }
    (in_win, win_start, win_end)
}

#[derive(Clone, Copy, Debug)]
pub struct ScratchMeta {
    pub guest_len: usize,
    pub cold_offset: usize,
    pub exit_kind: ExitKind,
    pub unimplemented_rip: Option<u64>,
    pub block_count: usize,
    pub has_ext_iat: bool,
    pub xmm_remap: [u8; 2],
}

pub fn compile_block(ip: u64, bytes: &[u8], cfg: CharmConfig, ibc: bool) -> CompiledCharm {
    compile_trace(ip, cfg, ibc, |pc, out| {
        let Some(rest) = bytes.get(pc.wrapping_sub(ip) as usize..) else {
            return 0;
        };
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        n
    })
}

pub fn compile_trace(
    guest_rip: u64,
    cfg: CharmConfig,
    ibc: bool,
    read: impl FnMut(u64, &mut [u8]) -> usize,
) -> CompiledCharm {
    compile_trace_ex(guest_rip, cfg, ibc, read, |_| false, |_| false, |_| false)
}

pub fn compile_trace_ex(
    guest_rip: u64,
    cfg: CharmConfig,
    ibc: bool,
    read: impl FnMut(u64, &mut [u8]) -> usize,
    is_unaligned: impl FnMut(u64) -> bool,
    is_readonly: impl FnMut(u64) -> bool,
    is_ec: impl FnMut(u64) -> bool,
) -> CompiledCharm {
    compile_trace_dedup(
        guest_rip,
        cfg,
        ibc,
        read,
        is_unaligned,
        is_readonly,
        is_ec,
        |_| false,
    )
}

pub fn compile_trace_dedup(
    guest_rip: u64,
    cfg: CharmConfig,
    ibc: bool,
    read: impl FnMut(u64, &mut [u8]) -> usize,
    is_unaligned: impl FnMut(u64) -> bool,
    is_readonly: impl FnMut(u64) -> bool,
    is_ec: impl FnMut(u64) -> bool,
    is_compiled: impl FnMut(u64) -> bool,
) -> CompiledCharm {
    let mut scratch = V2Scratch::default();
    let meta = compile_trace_into_scratch(
        &mut scratch,
        guest_rip,
        cfg,
        ibc,
        read,
        is_unaligned,
        is_readonly,
        is_ec,
        is_compiled,
    );
    CompiledCharm {
        guest_rip,
        guest_len: meta.guest_len,
        guest_ranges: scratch.guest_ranges,
        code: scratch.code,
        cold_offset: meta.cold_offset,
        relocs: Vec::new(),
        exit_kind: meta.exit_kind,
        unimplemented_rip: meta.unimplemented_rip,
        insn_map: scratch.insn_map,
        flag_recipes: scratch.flag_recipes,
        link_sites: scratch.link_sites,
        alt_entries: scratch.alt_entries,
        pins: V2_GPRS,
        xmm_remap: meta.xmm_remap,
        block_count: meta.block_count,
    }
}

/// Zero-allocation steady-state v2 trace compiler writing into reusable `V2Scratch` buffers.
pub fn compile_trace_into_scratch(
    scratch: &mut V2Scratch,
    guest_rip: u64,
    cfg: CharmConfig,
    ibc: bool,
    mut read: impl FnMut(u64, &mut [u8]) -> usize,
    mut is_unaligned: impl FnMut(u64) -> bool,
    mut is_readonly: impl FnMut(u64) -> bool,
    mut is_ec: impl FnMut(u64) -> bool,
    mut is_compiled: impl FnMut(u64) -> bool,
) -> ScratchMeta {
    scratch.trace.decode_region_into(
        &mut scratch.probe,
        guest_rip,
        cfg,
        &mut read,
        &mut is_readonly,
        &mut is_ec,
        &mut is_compiled,
    );
    if cfg.dead_flags
        && cfg.trace_fusion
        && (scratch.trace.has_flag_writer || scratch.trace.has_ro_call)
    {
        scratch.trace.peek_exits(&mut read, &mut is_readonly, &mut is_ec);
    }
    let t = &scratch.trace;
    scratch.guest_ranges.clear();
    scratch.insn_map.clear();
    scratch.flag_recipes.clear();
    scratch.link_sites.clear();
    scratch.links.clear();
    scratch.alt_entries.clear();
    scratch.pic_sites.clear();
    scratch.cold_traps.clear();
    scratch.cold_divs.clear();
    scratch.cold_fp_nans.clear();
    scratch.scalar_misses.clear();
    scratch.cold_fp_cmps.clear();
    scratch.cold_fp_cvts.clear();
    scratch.cold_fp_daz.clear();
    let mut a = Asm {
        code: core::mem::take(&mut scratch.code),
        ..Default::default()
    };
    a.code.clear();
    let no_tso = cfg.v2_diag_no_barriers || cfg.single_thread;
    let v = &mut scratch.v;
    v.code.clear();
    v.virtual_exits = true;
    v.order_memory = !no_tso;
    let mut guest_len = 0usize;
    let mut exit_kind = ExitKind::Continue;
    let mut has_ext_iat = false;
    let guest_ranges = &mut scratch.guest_ranges;
    let insn_map = &mut scratch.insn_map;
    let flag_recipes = &mut scratch.flag_recipes;
    let link_sites = &mut scratch.link_sites;
    let alt_entries = &mut scratch.alt_entries;
    let cold_traps = &mut scratch.cold_traps;
    let cold_divs = &mut scratch.cold_divs;
    let cold_fp_nans = &mut scratch.cold_fp_nans;
    let scalar_misses = &mut scratch.scalar_misses;
    let cold_fp_cmps = &mut scratch.cold_fp_cmps;
    let cold_fp_cvts = &mut scratch.cold_fp_cvts;
    let cold_fp_daz = &mut scratch.cold_fp_daz;
    let n_insns = t.insns.len();
    let linear = t.is_linear;
    let joins = if linear {
        liveness::SmallArr::filled(false, 0)
    } else {
        t.joins()
    };
    let unique_pred = if linear {
        liveness::SmallArr::filled(None, 0)
    } else {
        t.unique_preds()
    };
    let mut ro_load = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
    let mut ro_safe = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
    if t.has_ip_rel_mem {
        for (idx, ins) in t.insns.iter().enumerate() {
            if t.meta[idx].has_mem_op()
                && ins.is_ip_rel_memory_operand()
                && (ins.op0_kind() != OpKind::Memory
                    || matches!(ins.mnemonic(), Cmp | Test | Bt | Call | Jmp))
                && !t.meta[idx].is_string()
                && is_readonly(ins.memory_displacement64())
            {
                ro_load[idx] = true;
                if ro_load_align_ok(ins)
                    && !matches!(
                        ins.mnemonic(),
                        Call | Jmp
                            | Ldmxcsr | Vldmxcsr
                            | Fxrstor | Fxrstor64
                            | Xrstor | Xrstor64 | Xrstors | Xrstors64
                    )
                    && !handles_mmx(ins)
                    && !x87::waits(ins.mnemonic())
                {
                    ro_safe[idx] = true;
                }
            }
        }
    }
    for sw in &t.ro_switches {
        let li = sw.load_idx as usize;
        ro_load[li] = true;
        ro_safe[li] = true;
    }
    // Stack mechanics (CALL/RET/PUSH/POP/LEAVE) and non-escaping `[RSP+disp]` frame slots
    // are strictly thread-private when escape_tso is set. Track `rsp_escaped` per instruction
    // along CFG edges so a cold-arm `lea [rsp+off]` never adds TSO barriers to the hot path!
    let order_stack = !no_tso && !cfg.escape_tso;
    let has_back_edge = !linear
        && (0..n_insns).any(|k| {
            t.target_idx[k].is_some_and(|j| j <= k) || t.fall_idx[k].is_some_and(|j| j <= k)
        });
    let mut rsp_escaped = liveness::SmallArr::<bool, 64>::filled(!cfg.escape_tso, n_insns);
    if cfg.escape_tso {
        if linear {
            let mut esc = false;
            for k in 0..n_insns {
                if k > 0
                    && t.fall_idx[k - 1] != Some(k)
                    && !(t.insns[k - 1].mnemonic() == Call
                        && t.insns[k].ip() == t.insns[k - 1].next_ip())
                {
                    esc = false;
                }
                rsp_escaped[k] = esc;
                if !esc && rsp_escapes(&t.insns[k]) {
                    esc = true;
                }
            }
        } else {
            loop {
                let mut changed = false;
                for k in 0..n_insns {
                    let out = rsp_escaped[k] || rsp_escapes(&t.insns[k]);
                    if out {
                        if let Some(j) = t.fall_idx[k]
                            && !rsp_escaped[j]
                        {
                            rsp_escaped[j] = true;
                            changed = true;
                        }
                        if let Some(j) = t.target_idx[k]
                            && !rsp_escaped[j]
                        {
                            rsp_escaped[j] = true;
                            changed = true;
                        }
                        if t.insns[k].mnemonic() == Call
                            && k + 1 < n_insns
                            && t.insns[k + 1].ip() == t.insns[k].next_ip()
                            && !rsp_escaped[k + 1]
                        {
                            rsp_escaped[k + 1] = true;
                            changed = true;
                        }
                    }
                }
                if !changed || !has_back_edge {
                    break;
                }
            }
        }
    }
    let may_align_fault = !no_tso;
    let mut allow_loop_peel = true;
    // Thread-publication escape (`rsp_pub_escaped`): strictly tracks whether an RSP-derived
    // pointer could have been observed by another thread (stored to memory, passed across a
    // CALL/JMP/RET/SYSCALL/INT/LOCK/string op, or overwritten via non-ADD/SUB/PUSH/POP).
    // Unlike `rsp_escaped` (which marks `lea rdx, [rsp+20h]` immediately for intra-thread alias
    // safety in MemValCache/PrivateFrameLoop), `rsp_pub_escaped` keeps pre-call stack struct
    // initializations (`lea rdx, [rsp+20h]; movdqu [rsp+20h], xmm0; call foo`) barrier-free!
    let mut rsp_pub_escaped = liveness::SmallArr::<bool, 64>::filled(!cfg.escape_tso, n_insns);
    if cfg.escape_tso {
        let rsp_bit = 1u16 << hex_state::RSP;
        let mut alias_in = liveness::SmallArr::<u16, 64>::filled(rsp_bit, n_insns);
        let step_pub = |k: usize, pub_in: bool, am: u16| -> (bool, u16) {
            if pub_in {
                return (true, 0xffff);
            }
            let i = &t.insns[k];
            let m = i.mnemonic();
            let mk = t.meta[k];
            if matches!(
                m,
                Leave
                    | Enter
                    | Syscall
                    | Sysret
                    | Int
                    | Int1
                    | Int3
                    | Ud2
                    | Fxsave
                    | Fxsave64
                    | Xsave
                    | Xsave64
                    | Xsaveopt
                    | Xsaveopt64
                    | Xsavec
                    | Xsavec64
                    | Cmpxchg
                    | Cmpxchg8b
                    | Cmpxchg16b
                    | Maskmovq
                    | Maskmovdqu
                    | Vmaskmovdqu
                    | Movdir64b
                    | Enqcmd
                    | Enqcmds
            ) || i.is_string_instruction()
                || i.has_lock_prefix()
                || t.unsupported == Some(i.ip())
            {
                return (true, 0xffff);
            }
            if matches!(m, Call | Ret | Jmp) {
                if am != rsp_bit {
                    return (true, 0xffff);
                }
                return (false, am);
            }
            if (t.leaf_entry_push[k].is_some() || t.inlined_ret[k].is_some()) && am != rsp_bit {
                return (true, 0xffff);
            }
            // Non-ADD/SUB/PUSH/POP writes to RSP (e.g., `mov rsp, rbp`, `pop rsp`):
            if (mk.gpr_write & rsp_bit) != 0
                && !(matches!(m, Add | Sub)
                    && i.op0_kind() == OpKind::Register
                    && i.op0_register() == iced_x86::Register::RSP
                    && i.try_immediate(1).is_ok())
                && !(i.is_stack_instruction()
                    && !(i.op_count() > 0
                        && i.op0_kind() == OpKind::Register
                        && i.op0_register().full_register() == iced_x86::Register::RSP))
            {
                return (true, 0xffff);
            }
            // Storing any RSP-alias GPR to memory (or PUSH/XCHG/CMPXCHG of an alias GPR):
            let writes_mem = (i.op0_kind() == OpKind::Memory
                && !matches!(m, Cmp | Test | Bt | Comiss | Comisd | Ucomiss | Ucomisd))
                || m == Push
                || (m == Xchg && mk.has_mem_op());
            if writes_mem {
                for op in 0..i.op_count() {
                    if i.op_kind(op) == OpKind::Register && i.op_register(op).is_gpr() {
                        let r = i.op_register(op).full_register().number();
                        if (am & (1u16 << r)) != 0 {
                            return (true, 0xffff);
                        }
                    }
                }
                if matches!(m, Cmpxchg | Cmpxchg8b | Cmpxchg16b)
                    && (am & (1u16 << hex_state::RAX)) != 0
                {
                    return (true, 0xffff);
                }
            }
            // Propagate alias mask through register operands (or LEA base/index):
            let mut reads_alias = false;
            if m == Lea {
                if i.memory_base().is_gpr()
                    && (am & (1u16 << i.memory_base().full_register().number())) != 0
                {
                    reads_alias = true;
                }
                if i.memory_index().is_gpr()
                    && (am & (1u16 << i.memory_index().full_register().number())) != 0
                {
                    reads_alias = true;
                }
            } else {
                for op in 0..i.op_count() {
                    if i.op_kind(op) == OpKind::Register && i.op_register(op).is_gpr() {
                        if op == 0
                            && matches!(
                                m,
                                Mov | Movzx | Movsx | Movsxd | Pop | Setb | Setae | Seta | Setbe
                                    | Sete | Setne | Seto | Setno | Sets | Setns | Setp | Setnp
                                    | Setl | Setge | Setle | Setg
                            )
                        {
                            continue;
                        }
                        let r = i.op_register(op).full_register().number();
                        if (am & (1u16 << r)) != 0 {
                            reads_alias = true;
                            break;
                        }
                    }
                }
                let mut addr_mask = 0u16;
                if mk.has_mem_op() && m != Lea {
                    if i.memory_base().is_gpr() {
                        addr_mask |= 1u16 << i.memory_base().full_register().number();
                    }
                    if i.memory_index().is_gpr() {
                        addr_mask |= 1u16 << i.memory_index().full_register().number();
                    }
                }
                // Implicit value-reading GPRs (never masked out even if also used as memory base/index!):
                let implicit_val_read: u16 = match m {
                    Mul | Imul if i.op_count() == 1 => 1u16 << hex_state::RAX,
                    Div | Idiv => (1u16 << hex_state::RAX) | (1u16 << hex_state::RDX),
                    Mulx => 1u16 << hex_state::RDX,
                    Cbw | Cwde | Cdqe | Cwd | Cdq | Cqo | Lahf | Sahf | Xlatb => {
                        1u16 << hex_state::RAX
                    }
                    Cmpxchg => 1u16 << hex_state::RAX,
                    Cmpxchg8b | Cmpxchg16b => {
                        (1u16 << hex_state::RAX)
                            | (1u16 << hex_state::RBX)
                            | (1u16 << hex_state::RCX)
                            | (1u16 << hex_state::RDX)
                    }
                    Loop | Loope | Loopne | Jrcxz | Jecxz => 1u16 << hex_state::RCX,
                    Pcmpestri | Vpcmpestri => (1u16 << hex_state::RAX) | (1u16 << hex_state::RDX),
                    _ => 0,
                };
                if !reads_alias && (((mk.gpr_read & !addr_mask) | implicit_val_read) & am) != 0 {
                    reads_alias = true;
                }
            }
            // Conservatively escape if an RSP-alias GPR flows into any non-GPR register (e.g. XMM/YMM):
            if reads_alias
                && (0..i.op_count())
                    .any(|op| i.op_kind(op) == OpKind::Register && !i.op_register(op).is_gpr())
            {
                return (true, 0xffff);
            }
            // Only clear an overwritten GPR from `am` on a full 32/64-bit register overwrite
            // (partial 8/16-bit writes like `mov dl, 0` keep upper address bits intact!).
            let full_kill_mask = if !reads_alias
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_gpr32() || i.op0_register().is_gpr64())
            {
                let d_bit = 1u16 << i.op0_register().full_register().number();
                if (mk.gpr_write & !d_bit) == 0 {
                    d_bit
                } else {
                    0
                }
            } else {
                0
            };
            let new_am = if reads_alias {
                am | mk.gpr_write | rsp_bit
            } else {
                (am & !full_kill_mask) | rsp_bit
            };
            (false, new_am)
        };
        if linear {
            let mut pub_esc = false;
            let mut am = rsp_bit;
            for k in 0..n_insns {
                if k > 0
                    && t.fall_idx[k - 1] != Some(k)
                    && !(t.insns[k - 1].mnemonic() == Call
                        && t.insns[k].ip() == t.insns[k - 1].next_ip())
                {
                    pub_esc = false;
                    am = rsp_bit;
                }
                rsp_pub_escaped[k] = pub_esc;
                alias_in[k] = am;
                let (o_pub, o_am) = step_pub(k, pub_esc, am);
                pub_esc = o_pub;
                am = o_am;
            }
        } else {
            loop {
                let mut changed = false;
                for k in 0..n_insns {
                    let (o_pub, o_am) = step_pub(k, rsp_pub_escaped[k], alias_in[k]);
                    let post_call_next = if t.insns[k].mnemonic() == Call
                        && k + 1 < n_insns
                        && t.insns[k + 1].ip() == t.insns[k].next_ip()
                    {
                        Some(k + 1)
                    } else {
                        None
                    };
                    for j in [t.fall_idx[k], t.target_idx[k], post_call_next]
                        .into_iter()
                        .flatten()
                    {
                        if o_pub && !rsp_pub_escaped[j] {
                            rsp_pub_escaped[j] = true;
                            changed = true;
                        }
                        if (alias_in[j] | o_am) != alias_in[j] {
                            alias_in[j] |= o_am;
                            changed = true;
                        }
                    }
                }
                if !changed {
                    break;
                }
            }
        }
        // Maintain the invariant `rsp_escaped[k] >= rsp_pub_escaped[k]` so thread-published
        // stacks (e.g. after LOCK/SYSCALL/INT/REP) are never treated as thread-private by
        // `is_priv_stack`, `MemValCache`, `x87::window`, or `publish_alt` (`priv_reach`).
        for k in 0..n_insns {
            if rsp_pub_escaped[k] {
                rsp_escaped[k] = true;
            }
        }
    }
    let mut allow_dec_t2 = true;
    let mut allow_cf_bridge = true;
    let live_scratch = &mut scratch.live_scratch;
    let live_buf = &mut scratch.live;
    if cfg.dead_flags {
        liveness::analyse_v2_into(
            live_scratch,
            live_buf,
            t,
            &unique_pred,
            &ro_safe,
            &rsp_pub_escaped,
            may_align_fault,
            true,
            !cfg.strict_fp_nan,
            allow_loop_peel,
            allow_dec_t2,
            allow_cf_bridge,
            &mut is_unaligned,
        );
    }
    let has_live = cfg.dead_flags;
    // Multi-entry canonical region publishing: expose safe internal block heads in WARD
    // so subsequent jumps/calls/IBCs into them reuse this compiled region instead of
    // recompiling duplicate copies (cuts compile time, L1i footprint, and split TAGE entries!).
    let mut publish_alt = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
    if cfg.trace_fusion && t.blocks > 1 && n_insns >= 4 {
        // Compute exact backward CFG reachability of `!rsp_pub_escaped && is_rsp_private_mem`
        // so an epilogue `mov rbx, [rsp+8]` only blocks entries that can actually reach it!
        let mut priv_reach = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
        let mut any_priv = false;
        for idx in 0..n_insns {
            if !rsp_pub_escaped[idx] && is_rsp_private_mem(&t.insns[idx]) {
                priv_reach[idx] = true;
                any_priv = true;
            }
        }
        if any_priv {
            loop {
                let mut changed = false;
                for idx in (0..n_insns).rev() {
                    if priv_reach[idx] {
                        continue;
                    }
                    let reaches = t.fall_idx[idx].is_some_and(|j| priv_reach[j])
                        || t.target_idx[idx].is_some_and(|j| priv_reach[j]);
                    if reaches {
                        priv_reach[idx] = true;
                        changed = true;
                    }
                }
                if !changed || !has_back_edge {
                    break;
                }
            }
        }
        for idx in 1..n_insns {
            let ip = t.insns[idx].ip();
            let is_block_head = (!linear && joins[idx])
                || t.fall_idx[idx - 1] != Some(idx)
                || t.insns[idx - 1].flow_control() != iced_x86::FlowControl::Next;
            if is_block_head
                && ip != guest_rip
                && t.labels.get(&ip) == Some(&idx)
                && t.leaf_entry_push[idx].is_none()
                && t.inlined_ret[idx].is_none()
                && t.unsupported != Some(ip)
                && !priv_reach[idx]
                && (!has_live || live_buf.clean_entry[idx])
                && !is_compiled(ip)
            {
                publish_alt[idx] = true;
            }
        }
        for sw in &t.ro_switches {
            for p in &mut publish_alt[(sw.anchor_idx as usize + 1)..=(sw.jmp_idx as usize)] {
                *p = false;
            }
        }
    }

    // ARMv8-A proven address-dependency TSO elision (`LDR ->dob(addr) LDAPR`).
    let mut addr_dep_elided = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
    let mut addr_dep_anchor = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
    if !no_tso && cfg.has_lrcpc && n_insns >= 2 {
        for idx in (0..n_insns - 1).rev() {
            if t.unsupported == Some(t.insns[idx].ip()) {
                continue;
            }
            let i1 = &t.insns[idx];
            if !t.meta[idx].has_mem_op()
                || !matches!(i1.mnemonic(), Mov | Movzx | Movsx | Movsxd)
                || i1.has_lock_prefix()
                || i1.op0_kind() != OpKind::Register
                || !(i1.op0_register().is_gpr64() || i1.op0_register().is_gpr32())
                || i1.op1_kind() != OpKind::Memory
                || ro_safe[idx]
                || matches!(i1.segment_prefix(), iced_x86::Register::FS | iced_x86::Register::GS)
                || (!rsp_pub_escaped[idx] && is_rsp_private_mem(i1))
            {
                continue;
            }
            let mut dep_mask: u16 = 1u16 << i1.op0_register().full_register().number();
            if t.fall_idx[idx] != Some(idx + 1) || (!linear && joins[idx + 1]) || publish_alt[idx + 1] {
                continue;
            }
            for k2 in (idx + 1)..(idx + 13).min(n_insns) {
                let i2 = &t.insns[k2];
                if t.unsupported == Some(i2.ip()) || t.leaf_entry_push[k2].is_some() || t.inlined_ret[k2].is_some() {
                    break;
                }
                let has_mem2 = t.meta[k2].has_mem_op();
                if has_mem2 && i2.mnemonic() != Lea {
                    let loads_mem2 = match i2.mnemonic() {
                        Mov | Movzx | Movsx | Movsxd => i2.op1_kind() == OpKind::Memory,
                        Cmp | Test | Add | Sub | And | Or | Xor => true,
                        Call | Jmp => i2.op0_kind() == OpKind::Memory,
                        _ => false,
                    };
                    let base_dep = i2.memory_base().is_gpr()
                        && (dep_mask & (1u16 << i2.memory_base().full_register().number())) != 0;
                    let idx_dep = i2.memory_index().is_gpr()
                        && (dep_mask & (1u16 << i2.memory_index().full_register().number())) != 0;
                    let ordered_anchor2 = loads_mem2
                        && (base_dep || idx_dep)
                        && !ro_safe[k2]
                        && !i2.has_lock_prefix()
                        && !i2.is_string_instruction()
                        && (!i2.is_stack_instruction() || i2.mnemonic() == Call)
                        && !i2.is_ip_rel_memory_operand()
                        && !matches!(i2.segment_prefix(), iced_x86::Register::FS | iced_x86::Register::GS)
                        && !(!rsp_pub_escaped[k2] && is_rsp_private_mem(i2));
                    if ordered_anchor2 {
                        addr_dep_elided[idx] = true;
                        addr_dep_anchor[k2] = true;
                    }
                    break;
                }
                if i2.is_stack_instruction()
                    || i2.is_string_instruction()
                    || i2.flow_control() != iced_x86::FlowControl::Next
                {
                    break;
                }
                let m2 = i2.mnemonic();
                if i2.op0_kind() == OpKind::Register
                    && i2.op0_register().is_gpr()
                    && !matches!(m2, Cmp | Test | Bt)
                {
                    let dst_bit = 1u16 << i2.op0_register().full_register().number();
                    let propagates = match m2 {
                        Lea => {
                            (i2.memory_base().is_gpr()
                                && (dep_mask & (1u16 << i2.memory_base().full_register().number())) != 0)
                                || (i2.memory_index().is_gpr()
                                    && (dep_mask & (1u16 << i2.memory_index().full_register().number())) != 0)
                        }
                        Mov | Movzx | Movsx | Movsxd => {
                            i2.op1_kind() == OpKind::Register
                                && i2.op1_register().is_gpr()
                                && (dep_mask & (1u16 << i2.op1_register().full_register().number())) != 0
                        }
                        Add | Sub | And | Or | Xor | Shl | Sal | Shr | Sar | Imul => {
                            let is_zeroing = (matches!(m2, Xor | Sub)
                                && i2.op1_kind() == OpKind::Register
                                && i2.op1_register() == i2.op0_register())
                                || (m2 == And && matches!(i2.try_immediate(1), Ok(0)));
                            if is_zeroing {
                                false
                            } else {
                                let mut src_dep = (dep_mask & dst_bit) != 0 && !(m2 == Imul && i2.op_count() == 3);
                                for op in 1..i2.op_count() {
                                    if i2.op_kind(op) == OpKind::Register
                                        && i2.op_register(op).is_gpr()
                                        && (dep_mask & (1u16 << i2.op_register(op).full_register().number())) != 0
                                    {
                                        src_dep = true;
                                    }
                                }
                                src_dep
                            }
                        }
                        _ => false,
                    };
                    if propagates {
                        dep_mask |= dst_bit;
                    } else {
                        dep_mask &= !dst_bit;
                    }
                    if dep_mask == 0 {
                        break;
                    }
                }
                if t.fall_idx[k2] != Some(k2 + 1)
                    || (k2 + 1 < n_insns && ((!linear && joins[k2 + 1]) || publish_alt[k2 + 1]))
                {
                    break;
                }
            }
        }
    }

    let mut xmm_peek_ranges: Vec<(u64, usize)> = Vec::new();
    let (xmm_nan_live, xmm_hi64_live, xmm_hi96_live) = if t.has_xmm {
        analyse_xmm_liveness(
            t,
            &ro_safe,
            has_live.then_some(&live_buf.may_fault[..]),
            has_back_edge,
            &mut read,
            &mut is_ec,
            &mut is_readonly,
            &mut xmm_peek_ranges,
        )
    } else {
        (
            liveness::SmallArr::filled(0xffff, 0),
            liveness::SmallArr::filled(0xffff, 0),
            liveness::SmallArr::filled(0xffff, 0),
        )
    };
    let mut xmm_remap = if t.has_xmm {
        compute_xmm_remap(t, has_back_edge, cfg.daz_active)
    } else {
        [0xff, 0xff]
    };
    let mut has_xmm_remap = xmm_remap != [0xff, 0xff];
    if has_xmm_remap {
        publish_alt.fill(false);
    }
    let (mut spec_fp_in_win, mut spec_fp_start, mut spec_fp_end) = if t.has_xmm {
        compute_spec_fp_windows(
            t,
            has_live.then_some(&*live_buf),
            &joins,
            &publish_alt,
            &ro_safe,
            &xmm_nan_live,
            xmm_remap,
            cfg,
        )
    } else {
        (
            liveness::SmallArr::filled(false, 0),
            liveness::SmallArr::filled(None, 0),
            liveness::SmallArr::filled(None, 0),
        )
    };
    // Forward fixed-point `xmm_hi64_zero` / `xmm_hi96_zero` across CFG joins & loop back-edges:
    // preserves loop-invariant `movsd`/`movss` zero-upper-lane facts (e.g. `trace_ray` `xmm6..12`)!
    let mut hi64_zero_in =
        liveness::SmallArr::<u16, 64>::filled(0, if linear || !t.has_xmm { 0 } else { n_insns });
    let mut hi96_zero_in =
        liveness::SmallArr::<u16, 64>::filled(0, if linear || !t.has_xmm { 0 } else { n_insns });
    if !linear && t.has_xmm && n_insns > 1 {
        let mut seen = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
        seen[0] = true;
        for idx in 1..n_insns {
            if publish_alt[idx] {
                seen[idx] = true;
            }
        }
        for _ in 0..8 {
            let mut changed = false;
            for idx in 0..n_insns {
                if !seen[idx] {
                    continue;
                }
                let mut h64 = hi64_zero_in[idx];
                let mut h96 = hi96_zero_in[idx];
                let ins = &t.insns[idx];
                if t.unsupported == Some(ins.ip()) || t.inlined_ret[idx].is_some() {
                    h64 = 0;
                    h96 = 0;
                } else {
                    update_xmm_hi_zero(ins, &mut h64, &mut h96);
                }
                for next in [t.fall_idx[idx], t.target_idx[idx]].into_iter().flatten() {
                    if publish_alt[next] {
                        continue;
                    }
                    if !seen[next] {
                        seen[next] = true;
                        hi64_zero_in[next] = h64;
                        hi96_zero_in[next] = h96;
                        changed = true;
                    } else {
                        let n64 = hi64_zero_in[next] & h64;
                        let n96 = hi96_zero_in[next] & h96;
                        if n64 != hi64_zero_in[next] || n96 != hi96_zero_in[next] {
                            hi64_zero_in[next] = n64;
                            hi96_zero_in[next] = n96;
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
        for idx in 0..n_insns {
            if !seen[idx] {
                hi64_zero_in[idx] = 0;
                hi96_zero_in[idx] = 0;
            }
        }
    }
    let mut offsets = liveness::SmallArr::<usize, 64>::filled(0, n_insns);
    let mut branches = StackVec::<(usize, usize), 16>::new();
    let mut exits = StackVec::<(usize, u64, hex_state::FlagRecipe), 16>::new();
    let mut internal_sinks = StackVec::<(usize, usize, hex_state::FlagRecipe), 8>::new();
    let mut cold_links = StackVec::<(usize, u64, bool), 16>::new();
    let mut cold_ibc = StackVec::<(usize, ExitKind, u64, u32), 8>::new();
    let mut cold_ibc_call = StackVec::<(usize, usize, u32), 8>::new();
    let mut cold_pic_trains = StackVec::<pic::ColdPicTrain, 8>::new();
    let mut cold_ras_full = StackVec::<(usize, usize), 8>::new();
    let mut cold_ras_mis = StackVec::<usize, 8>::new();
    let mut cold_checked_ret = StackVec::<(usize, hex_state::FlagRecipe), 8>::new();
    let mut cold_fp_deopts = StackVec::<ColdFpDeopt, 8>::new();
    let mut cold_daz_exits = StackVec::<(usize, u64), 4>::new();
    let mut pfl_exit_reloads = StackVec::<(u8, i32), 16>::new();
    let mut pfl_phase1_traps = usize::MAX;
    let mut pfl_phase1_daz = usize::MAX;
    let mut allow_pf_gpr = true;
    let mut pending_alt_entries = StackVec::<(u64, usize), 8>::new();
    let out_zext = &mut scratch.out_zext;
    let out_nzcv = &mut scratch.out_nzcv;
    loop {
        let mut retry_no_remap = false;
        if has_xmm_remap {
            emit_xmm_remap_enter(&mut a, xmm_remap);
        }
        let mut cur_nzcv: Option<emit::Nzcv> = None;
        let mut lazy_clear = false;
        let mut ras_checked = false;
        let mut aligned16_mask: u16 = 0;
        let mut xmm_hi64_zero: u16 = 0;
        let mut xmm_hi96_zero: u16 = 0;
        let mut xmm_all_zero: u16 = 0;
        let mut v14_spilled: Option<u8> = None;
        let mut xmm_alias = [0xffu8; 16];
        let mut zext = [0u8; 16];
        let mut ea_cache = emit::EaCache::None;
        let mut ea_extra = EA_EXTRA_EMPTY;
        let mut mem_cache = MemValCache::default();
        let has_t1_recipe = has_live && live_buf.has_t1_recipe;
        // 1-instruction `T0` (`x6`) forwarding after `CMP [base+disp], 0; JE/JNE` -> `MOV/MOVZX dst, [base+disp]`
        // (eliminates the redundant second `LDAPR` in loops like OpenTTD `VehicleTick` `140b06c0f..140b06c1d`!).
        let mut t0_mem: Option<(u8, i32, u8)> = None;
        // 1-instruction TSO-legal store-buffer forwarding (`MOV [base+disp], src; MOV dst, [base+disp]`).
        let mut prev_store: Option<PrevStore> = None;
        out_zext.clear();
        out_nzcv.clear();
        if !linear {
            out_zext.resize(n_insns, [0u8; 16]);
            out_nzcv.resize(n_insns, None);
        }
        let aes_2x_loop = if t.has_aes
            && cfg.has_crypto
            && no_tso
            && has_back_edge
            && !has_xmm_remap
            && t.unsupported.is_none()
        {
            find_aes_ctr_2x_loop(t, has_live.then_some(&*live_buf), &publish_alt)
        } else {
            None
        };
        let pfl = if t.has_xmm
            && has_back_edge
            && !linear
            && t.unsupported.is_none()
            && aes_2x_loop.is_none()
        {
            analyze_private_frame_loop(t, cfg, &rsp_escaped, &publish_alt, &spec_fp_end)
        } else {
            None
        };
        let pf_gpr = if allow_pf_gpr
            && has_back_edge
            && !linear
            && t.unsupported.is_none()
            && aes_2x_loop.is_none()
            && pfl.is_none()
        {
            analyze_private_frame_gpr_loop(
                t,
                cfg,
                has_live.then_some(&*live_buf),
                &rsp_escaped,
                &publish_alt,
                &spec_fp_end,
            )
        } else {
            None
        };
        let zero_scan = if aes_2x_loop.is_none()
            && pfl.is_none()
            && pf_gpr.is_none()
            && !linear
            && has_back_edge
            && t.unsupported.is_none()
        {
            analyze_byte_zero_scan_loop(
                t,
                has_live.then_some(&*live_buf),
                &unique_pred,
                &publish_alt,
                &spec_fp_in_win,
                &spec_fp_start,
                no_tso,
                &rsp_escaped,
            )
        } else {
            None
        };
        let priv_stack_fold = if !linear
            && has_back_edge
            && t.unsupported.is_none()
            && aes_2x_loop.is_none()
            && pfl.is_none()
            && pf_gpr.is_none()
            && zero_scan.is_none()
            && (!has_live || live_buf.dec_t2_idx.is_none())
        {
            loops::analyze_priv_stack_fold(
                t,
                &unique_pred,
                &publish_alt,
                &spec_fp_in_win,
                &spec_fp_start,
                &rsp_escaped,
                no_tso,
            )
        } else {
            None
        };
        if let Some(ref psf) = priv_stack_fold {
            // Never publish `(pre_start + 1)..=tail` as alt-entries: external jumps to `head` or
            // mid-preheader must compile a normal scalar loop rather than bypassing the preheader!
            for m in (psf.pre_start + 1)..=psf.tail {
                publish_alt[m] = false;
            }
        }
        let strip_mine = if no_tso
            && !has_xmm_remap
            && !linear
            && has_back_edge
            && t.unsupported.is_none()
            && aes_2x_loop.is_none()
            && pfl.is_none()
            && pf_gpr.is_none()
            && zero_scan.is_none()
            && priv_stack_fold.is_none()
            && (!has_live || live_buf.dec_t2_idx.is_none())
        {
            loops::analyze_strip_mine_loop(
                t,
                &unique_pred,
                &publish_alt,
                &spec_fp_in_win,
                &spec_fp_start,
                !cfg.strict_fp_nan && !cfg.daz_active,
            )
        } else {
            None
        };
        let grid_loop = if has_back_edge
            && !has_xmm_remap
            && t.has_x87_ops()
            && aes_2x_loop.is_none()
            && pfl.is_none()
            && pf_gpr.is_none()
            && zero_scan.is_none()
            && priv_stack_fold.is_none()
            && strip_mine.is_none()
        {
            x87::grid_loop(t, |k, head| {
                (k == head || !publish_alt[k]) && !spec_fp_in_win.get(k).copied().unwrap_or(false)
            })
        } else {
            None
        };
        let mut scaled_loop: Option<(usize, scaled::Scaled)> = None;
        let mut fp_loop: Option<(usize, fploop::FpLoop)> = None;
        if has_back_edge
            && cfg.single_thread
            && !cfg.fp_exact
            && !has_xmm_remap
            && t.unsupported.is_none()
            && aes_2x_loop.is_none()
            && pfl.is_none()
            && pf_gpr.is_none()
            && zero_scan.is_none()
            && priv_stack_fold.is_none()
            && strip_mine.is_none()
            && grid_loop.is_none()
            && (!has_live || live_buf.dec_t2_idx.is_none())
        {
            let priv_ok = |j: usize| {
                (linear || !joins[j])
                    && !publish_alt[j]
                    && !(has_live && live_buf.save_t0[j])
            };
            for idx in 0..n_insns {
                if t.insns[idx].mnemonic() == Add
                    && !spec_fp_in_win.get(idx).copied().unwrap_or(false)
                {
                    if let Some(lp) = scaled::recognise(t, idx, priv_ok) {
                        scaled_loop = Some((idx, lp));
                        break;
                    } else if !cfg.daz_active
                        && let Some(lp) = fploop::recognise(t, idx, priv_ok)
                    {
                        fp_loop = Some((idx, lp));
                        break;
                    }
                }
            }
        }
        let special_loop_none = aes_2x_loop.is_none()
            && pfl.is_none()
            && pf_gpr.is_none()
            && zero_scan.is_none()
            && priv_stack_fold.is_none()
            && strip_mine.is_none()
            && grid_loop.is_none()
            && scaled_loop.is_none()
            && fp_loop.is_none();
        let loop_peel_len = if special_loop_none {
            if has_live { live_buf.loop_peel_len as usize } else { 0 }
        } else {
            0
        };
        let cf_bridge_sub = if special_loop_none && !has_xmm_remap {
            if has_live { live_buf.loop_hdr_cf_bridge } else { None }
        } else {
            None
        };
        let mut is_loop_head = liveness::SmallArr::<bool, 64>::filled(false, if cfg.loop_align >= 16 && !linear { n_insns } else { 0 });
        if cfg.loop_align >= 16 && !linear {
            for p in 0..n_insns {
                if let Some(tgt) = t.target_idx[p]
                    && tgt <= p
                {
                    is_loop_head[tgt] = true;
                }
            }
        }
        let loop_peel = loop_peel_len > 0;
        // If liveness assumed `0..loop_peel_len` would be peeled or `loop_hdr_cf_bridge` would
        // seed `k = 0` CF (eliding backedge `mem_out` flag stores), but a loop pass suppressed it,
        // recompute liveness & `spec_fp_*` BEFORE emitting code so backedge flags stay SEH-exact!
        if has_live
            && ((live_buf.loop_peel_len > 0 && !loop_peel)
                || (live_buf.loop_hdr_cf_bridge.is_some() && cf_bridge_sub.is_none()))
        {
            if live_buf.loop_peel_len > 0 && !loop_peel {
                allow_loop_peel = false;
                allow_dec_t2 = false;
            }
            if live_buf.loop_hdr_cf_bridge.is_some() && cf_bridge_sub.is_none() {
                allow_cf_bridge = false;
            }
            liveness::analyse_v2_into(
                live_scratch,
                live_buf,
                t,
                &unique_pred,
                &ro_safe,
                &rsp_pub_escaped,
                may_align_fault,
                true,
                !cfg.strict_fp_nan,
                allow_loop_peel,
                allow_dec_t2,
                allow_cf_bridge,
                &mut is_unaligned,
            );
            for idx in 0..n_insns {
                if !live_buf.clean_entry[idx] {
                    publish_alt[idx] = false;
                }
            }
            if t.has_xmm {
                (spec_fp_in_win, spec_fp_start, spec_fp_end) = compute_spec_fp_windows(
                    t,
                    Some(&*live_buf),
                    &joins,
                    &publish_alt,
                    &ro_safe,
                    &xmm_nan_live,
                    xmm_remap,
                    cfg,
                );
            }
            a.code.clear();
            continue;
        }
        // Forward CFG `ras_checked_in` dataflow: `true` at `k` iff EVERY incoming path from
        // trace entry `0` has already executed a Hardware-RAS `CALL` (which guarantees `sp`
        // bit 11 == 1 on fallthrough return) and `k` is not an independent `publish_alt` entry.
        let mut ras_checked_in = liveness::SmallArr::<bool, 64>::filled(false, if ibc && !linear { n_insns } else { 0 });
        if ibc && !linear && n_insns > 1 {
            let mut has_any_call = false;
            for idx in 0..n_insns {
                if t.insns[idx].mnemonic() == Call
                    && t.leaf_entry_push[idx].is_none()
                    && t.unsupported != Some(t.insns[idx].ip())
                {
                    has_any_call = true;
                    break;
                }
            }
            if has_any_call {
                let mut seen = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
                seen[0] = true;
                for idx in 1..n_insns {
                    if publish_alt[idx] {
                        seen[idx] = true;
                        ras_checked_in[idx] = false;
                    }
                }
                loop {
                    let mut changed = false;
                    for idx in 0..n_insns {
                        if !seen[idx] {
                            continue;
                        }
                        let ins = &t.insns[idx];
                        let is_ras_call = ins.mnemonic() == Call
                            && t.leaf_entry_push[idx].is_none()
                            && t.unsupported != Some(ins.ip())
                            && (ins.op0_kind() == OpKind::NearBranch64
                                || (hex_spell::width(ins, 0) == 64
                                    && ((ins.op0_kind() == OpKind::Register
                                        && ins.op0_register().is_gpr64())
                                        || (ins.op0_kind() == OpKind::Memory
                                            && (!ro_load[idx] || t.ro_call_target_of(ins.ip()).is_some())))));
                        let out = if is_ras_call { true } else { ras_checked_in[idx] };
                        let post_call_next = if is_ras_call
                            && (!has_xmm_remap || ins.op0_kind() != OpKind::NearBranch64)
                            && idx + 1 < n_insns
                            && t.insns[idx + 1].ip() == ins.next_ip()
                            && t.leaf_entry_push[idx + 1].is_none()
                            && t.inlined_ret[idx + 1].is_none()
                            && t.unsupported != Some(ins.next_ip())
                        {
                            Some(idx + 1)
                        } else {
                            None
                        };
                        for next in [t.fall_idx[idx], t.target_idx[idx], post_call_next]
                            .into_iter()
                            .flatten()
                        {
                            if publish_alt[next] {
                                continue;
                            }
                            if !seen[next] {
                                seen[next] = true;
                                ras_checked_in[next] = out;
                                changed = true;
                            } else if ras_checked_in[next] && !out {
                                ras_checked_in[next] = false;
                                changed = true;
                            }
                        }
                    }
                    if !changed {
                        break;
                    }
                }
                for idx in 0..n_insns {
                    if !seen[idx] {
                        ras_checked_in[idx] = false;
                    }
                }
            }
        }
        if let Some(sub) = cf_bridge_sub {
            // 1-time external-entry CF bridge BEFORE `offsets[0]`: flushes incoming external lazy
            // flags and seeds ARM64 `C` (`!x86_CF` if `sub`, `x86_CF` if `!sub`) so the loop
            // header's leading `INC`/`DEC` inherits live `NZCV.C` from both entry and backedges!
            emit::emit_flush_lazy(&mut a);
            a.ldr_uimm(9, 17, hex_state::offsets::RFLAGS, 64);
            a.emit(0x9240_0129); // and x9, x9, #1
            if sub {
                a.op(0xeb00_0000, ZR, ZR, 9); // subs xzr, xzr, x9 -> C = !CF
            } else {
                a.sub_imm(ZR, 9, 1, false, 64, true); // subs xzr, x9, #1 -> C = CF
            }
            cur_nzcv = Some(emit::Nzcv::int(sub, false, true));
            // Keep `lazy_clear = false`! Iteration 1+ backedges update hardware `NZCV.C` without
            // flushing `GuestState.rflags`, so the loop header's `INC`/`DEC` MUST pack `OVR_CF_ONLY`
            // from live `NZCV.C` on every iteration (both entry and backedges).
            lazy_clear = false;
        }
        let live: Option<&liveness::V2Live> = has_live.then_some(&*live_buf);
        let mut retry_no_dec_t2 = false;
        let mut zs_scalar_pos: usize = 0;
        let mut zs_order_mem: bool = false;
        let mut zs_entry_to_reentry: Option<usize> = None;
        let mut zs_entry_done: Option<usize> = None;
        let mut zs_tail_back: Option<usize> = None;
        let mut sm_tail_back: Option<usize> = None;
        let loop_peel_recipe = live
            .as_ref()
            .map_or(hex_state::FlagRecipe::NONE, |l| l.loop_peel_recipe);
        let loop_peel_rsp_safe = live.as_ref().is_some_and(|l| l.loop_peel_rsp_safe);
        let mut peel_entry_phase = loop_peel;
        let mut peel_skip: Option<usize> = None;
        let mut peel_reentry_start: usize = 0;
        let mut aes_2x_done: Option<usize> = None;
        let mut pfl_phase: u8 = 0;
        let mut pfl_steady_head: usize = 0;
        let mut pf_gpr_load_head: usize = 0;
        let mut pf_gpr_enter_branches = StackVec::<usize, 4>::new();
        let mut pf_gpr_phase1_fp_nans: usize = usize::MAX;
        let mut pf_gpr_phase1_scalar_misses: usize = usize::MAX;
        let mut pf_gpr_phase1_fp_cmps: usize = usize::MAX;
        let mut grid_start = None;
        let mut x87_repeat: Option<(usize, usize, usize)> = None;
        let mut pf_gpr_phase1_fp_cvts: usize = usize::MAX;
        let mut pf_gpr_phase1_fp_daz: usize = usize::MAX;
        let mut pf_gpr_phase1_divs: usize = usize::MAX;
        let mut retry_no_pf_gpr = false;
        let mut pfl_saved_guest_len: usize = 0;
        let mut pfl_saved_guest_ranges: usize = 0;
        let mut pfl_back_branches = StackVec::<usize, 4>::new();
        let mut pfl_back_sinks = StackVec::<(usize, hex_state::FlagRecipe), 4>::new();
        let mut k = 0;
        while k < t.insns.len() {
        let i = &t.insns[k];
        if pfl_phase == 1 && pfl.as_ref().is_some_and(|p| p.skip_steady[k]) {
            t0_mem = None;
            prev_store = None;
            k += 1;
            continue;
        }
        if pfl_phase == 1
            && let Some(ref pg) = pf_gpr
            && pg.insn_slot[k] != 0xff
        {
            let slot = pg.slots.as_slice()[pg.insn_slot[k] as usize];
            let s_reg = slot.s_reg as u32;
            let sf = u32::from(slot.width == 64) << 31;
            let start = a.pos();
            let m = i.mnemonic();
            if m == Mov {
                if i.op0_kind() == OpKind::Memory {
                    let src = emit::gpr(i.op1_register());
                    if slot.width == 64 {
                        a.mov(s_reg, src);
                    } else {
                        a.emit(0x2a00_03e0 | (src << 16) | s_reg); // mov ws, wsrc
                    }
                } else {
                    let dst = emit::gpr(i.op0_register());
                    if slot.width == 64 {
                        a.mov(dst, s_reg);
                    } else {
                        a.emit(0x2a00_03e0 | (s_reg << 16) | dst); // mov wd, ws (zero-ext!)
                    }
                    aligned16_mask &= !(1u16 << i.op0_register().full_register().number());
                    update_zext(&mut zext, i);
                    kill_ea_reg(&mut ea_cache, &mut ea_extra, dst);
                    mem_cache.update(i, false, false, false, &zext);
                }
            } else {
                let opc = match m {
                    Add => 0x0b00_0000u32,
                    Sub => 0x4b00_0000,
                    Xor => 0x4a00_0000,
                    And => 0x0a00_0000,
                    Or => 0x2a00_0000,
                    _ => unreachable!(),
                };
                if i.op0_kind() == OpKind::Memory {
                    let src = emit::gpr(i.op1_register());
                    a.op(sf | opc, s_reg, s_reg, src);
                } else {
                    let dst = emit::gpr(i.op0_register());
                    a.op(sf | opc, dst, dst, s_reg);
                    aligned16_mask &= !(1u16 << i.op0_register().full_register().number());
                    update_zext(&mut zext, i);
                    kill_ea_reg(&mut ea_cache, &mut ea_extra, dst);
                    mem_cache.update(i, false, false, false, &zext);
                }
                cur_nzcv = None;
                lazy_clear = false;
            }
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            t0_mem = None;
            prev_store = None;
            k += 1;
            continue;
        }
        if k > 0 {
            if publish_alt[k] {
                cur_nzcv = None;
                lazy_clear = false;
                zext = [0u8; 16];
                ea_cache = emit::EaCache::None;
                ea_extra = EA_EXTRA_EMPTY;
                mem_cache.clear();
                t0_mem = None;
                prev_store = None;
                ras_checked = false;
                aligned16_mask = 0;
                xmm_hi64_zero = 0;
                xmm_hi96_zero = 0;
                xmm_all_zero = 0;
                v14_spilled = None;
                xmm_alias = [0xffu8; 16];
                // Record hot target word index for `aes_2x_loop` head immediately; for all other
                // instructions, record after `emit_loop_align_nops` so aligned loop headers land
                // directly on the aligned target without executing leading padding NOPs.
                if aes_2x_loop.as_ref().is_some_and(|lp| k == lp.head) {
                    pending_alt_entries.push((i.ip(), a.pos()));
                }
            } else if linear {
                if t.fall_idx[k - 1] != Some(k) {
                    cur_nzcv = None;
                    lazy_clear = false;
                    zext = [0u8; 16];
                    ea_cache = emit::EaCache::None;
                    ea_extra = EA_EXTRA_EMPTY;
                    mem_cache.clear();
                    t0_mem = None;
                    prev_store = None;
                    aligned16_mask = 0;
                    xmm_hi64_zero = 0;
                    xmm_hi96_zero = 0;
                    xmm_all_zero = 0;
                    v14_spilled = None;
                    xmm_alias = [0xffu8; 16];
                    if !(t.insns[k - 1].mnemonic() == Call && t.insns[k].ip() == t.insns[k - 1].next_ip()) {
                        ras_checked = false;
                    }
                }
            } else if let Some((p, is_taken)) = unique_pred[k] {
                let p = p as usize;
                if p + 1 != k || is_taken {
                    zext = out_zext[p];
                    ea_cache = emit::EaCache::None;
                    ea_extra = EA_EXTRA_EMPTY;
                    mem_cache.clear();
                    t0_mem = None;
                    prev_store = None;
                    cur_nzcv = out_nzcv[p];
                    lazy_clear = false;
                    ras_checked = ras_checked_in.get(k).copied().unwrap_or(false);
                    aligned16_mask = 0;
                    xmm_hi64_zero = hi64_zero_in.get(k).copied().unwrap_or(0);
                    xmm_hi96_zero = hi96_zero_in.get(k).copied().unwrap_or(0);
                    xmm_all_zero = 0;
                    v14_spilled = None;
                    xmm_alias = [0xffu8; 16];
                }
            } else {
                cur_nzcv = live.as_ref().and_then(|l| l.join_nzcv[k]).map(
                    |(sub, keeps_cf, cf_only, fp_cmp)| {
                        if fp_cmp {
                            emit::Nzcv::fp()
                        } else {
                            emit::Nzcv::int(sub, keeps_cf, cf_only)
                        }
                    },
                );
                lazy_clear = false;
                zext = [0u8; 16];
                ea_cache = emit::EaCache::None;
                ea_extra = EA_EXTRA_EMPTY;
                mem_cache.clear();
                t0_mem = None;
                prev_store = None;
                aligned16_mask = 0;
                xmm_hi64_zero = hi64_zero_in.get(k).copied().unwrap_or(0);
                xmm_hi96_zero = hi96_zero_in.get(k).copied().unwrap_or(0);
                xmm_all_zero = 0;
                v14_spilled = None;
                xmm_alias = [0xffu8; 16];
                ras_checked = ras_checked_in.get(k).copied().unwrap_or(false);
            }
        }
        let mut prev_t0_mem = t0_mem.take();
        let mut cur_prev_store = prev_store.take();
        let next_pfl_skipped = pfl_phase == 1
            && k + 1 < t.insns.len()
            && (pfl.as_ref().is_some_and(|p| p.skip_steady[k + 1])
                || pf_gpr.as_ref().is_some_and(|pg| pg.insn_slot[k + 1] != 0xff));
        if let Some(ref lp) = aes_2x_loop
            && k == lp.head
        {
            aes_2x_done = Some(emit_aes_ctr_2x_prologue(&mut a, lp, i, insn_map));
            cur_nzcv = None;
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.clear();
            xmm_all_zero = 0;
            v14_spilled = None;
        }
        if let Some(ref lp) = aes_2x_loop
            && k == lp.tail_jcc + 1
            && let Some(done_br) = aes_2x_done.take()
        {
            a.patch(done_br);
            cur_nzcv = None;
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.clear();
            zext = [0u8; 16];
            aligned16_mask = 0;
            xmm_all_zero = 0;
            v14_spilled = None;
        }
        if cfg.loop_align >= 16
            && pfl_phase == 0
            && !linear
            && k > 0
            && is_loop_head[k]
            && !priv_stack_fold.as_ref().is_some_and(|psf| psf.head == k)
        {
            loops::emit_loop_align_nops(&mut a, cfg.loop_align);
        }
        if k > 0
            && publish_alt[k]
            && pfl_phase == 0
            && !aes_2x_loop.as_ref().is_some_and(|lp| k == lp.head)
        {
            pending_alt_entries.push((i.ip(), a.pos()));
        }
        if let Some((head, start)) = grid_loop
            && k == head
            && pfl_phase == 0
        {
            // Published entries land here. Only the loop's own branches
            // can target offsets[k] and keep a previous proof alive.
            grid_start = Some(start);
            a.emit(0x9e6703ee); // fmov d14,xzr
            xmm_all_zero = 0;
            v14_spilled = None;
        }
        if let Some((sk, ref lp)) = scaled_loop
            && k == sk
            && pfl_phase == 0
        {
            lp.emit(&mut a);
            cur_nzcv = None;
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.clear();
            t0_mem = None;
            prev_store = None;
            zext = [0u8; 16];
            aligned16_mask = 0;
            xmm_all_zero = 0;
            v14_spilled = None;
        } else if let Some((fk, ref lp)) = fp_loop
            && k == fk
            && pfl_phase == 0
        {
            lp.emit(&mut a, guest_rip, cfg.img_anchor);
            cur_nzcv = None;
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.clear();
            t0_mem = None;
            prev_store = None;
            zext = [0u8; 16];
            aligned16_mask = 0;
            xmm_all_zero = 0;
            v14_spilled = None;
        }
        if pfl_phase == 0 {
            offsets[k] = a.pos();
        }
        if let Some(ref psf) = priv_stack_fold
            && k == psf.head
        {
            let start = a.pos();
            let need_nzcv_after = live.as_ref().is_some_and(|l| {
                l.need_nzcv[psf.tail - 1]
                    && (l.nzcv_users[psf.tail - 1] > 1 || l.cpsr_cf_needed[psf.tail - 1])
            });
            let live_out_tail = live
                .as_ref()
                .map_or(liveness::ALL, |l| l.mem_out[psf.tail])
                != 0
                || live
                    .as_ref()
                    .is_some_and(|l| l.fall_recipes[psf.tail].op != FlagOp::None);
            let (set_nzcv, wrote_lazy) =
                loops::emit_priv_stack_fold(&mut a, psf, need_nzcv_after, live_out_tail);
            insn_map.push((
                (start * 4) as u32,
                t.insns[psf.head].ip(),
                t.insns[psf.head].len() as u8,
            ));
            for m in psf.head..=psf.tail {
                let im = &t.insns[m];
                guest_len += im.len();
                match guest_ranges.last_mut() {
                    Some((ip, n)) if ip.wrapping_add(*n as u64) == im.ip() => *n += im.len(),
                    _ => guest_ranges.push((im.ip(), im.len())),
                }
            }
            cur_nzcv = if set_nzcv {
                Some(emit::Nzcv::int(true, false, false))
            } else {
                None
            };
            if wrote_lazy {
                lazy_clear = false;
            }
            zext[hex_state::RCX] = 8;
            zext[psf.tmp_reg as usize] = if psf.last_shift <= u32::MAX as u64 { 32 } else { 0 };
            zext[psf.ptr_reg as usize] = 0;
            zext[psf.acc_reg as usize] = if psf.acc_width == 32 { 32 } else { 0 };
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.clear();
            t0_mem = None;
            prev_store = None;
            aligned16_mask = 0;
            xmm_all_zero = 0;
            v14_spilled = None;
            if !linear {
                out_zext[psf.tail] = zext;
                out_nzcv[psf.tail] = cur_nzcv;
            }
            if let Some(f) = t.fall_idx[psf.tail] {
                if f != psf.tail + 1 {
                    branches.push((a.b_uncond(), f));
                }
            } else {
                exits.push((
                    a.b_uncond(),
                    t.insns[psf.tail].next_ip(),
                    hex_state::FlagRecipe::NONE,
                ));
            }
            k = psf.tail + 1;
            continue;
        }
        let is_ro_load = ro_load[k];
        let is_priv_stack = !rsp_escaped[k] && is_rsp_private_mem(i);
        let is_pub_priv_stack = !rsp_pub_escaped[k] && is_rsp_private_mem(i);
        let order_this = !no_tso && !is_ro_load && !is_pub_priv_stack && !addr_dep_elided[k];
        if let Some(ref zs) = zero_scan {
            if t.fall_idx[zs.tail] == Some(k) {
                // `wide_done` jumps directly to `offsets[k]` (with exact `cmp cnt, lim` NZCV);
                // reset address/value caches and lazy_clear so no latch-private state leaks across the join.
                lazy_clear = false;
                ea_cache = emit::EaCache::None;
                ea_extra = EA_EXTRA_EMPTY;
                mem_cache.clear();
                t0_mem = None;
                prev_store = None;
                aligned16_mask = 0;
                xmm_all_zero = 0;
                v14_spilled = None;
            }
            if k == zs.head {
                zs_order_mem = order_this;
                if zs.entry_direct {
                    let h_recipe = live
                        .as_ref()
                        .map_or(hex_state::FlagRecipe::NONE, |l| l.fault_recipes[k]);
                    let wide_w = if order_this { 8 } else { 16 };
                    let fails = emit_zero_scan_probe(
                        &mut a,
                        zs,
                        wide_w,
                        false,
                        i.ip(),
                        i.len() as u8,
                        h_recipe,
                        order_this,
                        cfg.has_lrcpc,
                        zs.order_stack_store,
                        insn_map,
                        flag_recipes,
                    );
                    let cont_cc = if zs.is_jb {
                        hex_spell::arm64::LO
                    } else {
                        hex_spell::arm64::NE
                    };
                    zs_entry_to_reentry = Some(a.branch(cont_cc));
                    zs_entry_done = Some(a.b_uncond());
                    for &fbr in fails.as_slice() {
                        a.patch(fbr);
                    }
                    cur_nzcv = None;
                    lazy_clear = false;
                    ea_cache = emit::EaCache::None;
                    ea_extra = EA_EXTRA_EMPTY;
                    mem_cache.clear();
                    aligned16_mask = 0;
                    xmm_all_zero = 0;
                    v14_spilled = None;
                }
                zs_scalar_pos = a.pos();
            }
        }
        if let Some(ref sm) = strip_mine
            && t.fall_idx[sm.tail] == Some(k)
        {
            // `sm_done` jumps directly to `offsets[k]` (with exact latch NZCV);
            // reset address/value caches and lazy_clear so no loop-private state leaks across join.
            lazy_clear = false;
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.clear();
            t0_mem = None;
            prev_store = None;
            aligned16_mask = 0;
            zext = [0u8; 16];
            xmm_all_zero = 0;
            v14_spilled = None;
        }
        if !peel_entry_phase && loop_peel && k == 0 {
            loops::emit_loop_align_nops(&mut a, cfg.loop_align);
            offsets[0] = a.pos();
            peel_reentry_start = a.pos();
        }
        if let Some((call_ip, call_len, ret_ip)) = t.leaf_entry_push[k] {
            mem_cache.clear();
            kill_ea_reg(&mut ea_cache, &mut ea_extra, 15);
            aligned16_mask &= !(1u16 << hex_state::RSP);
            prev_t0_mem = None;
            cur_prev_store = None;
            let push_start = a.pos();
            guest_len += call_len as usize;
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == call_ip => *n += call_len as usize,
                _ => guest_ranges.push((call_ip, call_len as usize)),
            }
            emit::emit_const_anchor(&mut a, 6, ret_ip, cfg.img_anchor);
            if order_stack {
                a.emit(DMB_ST);
            }
            a.str_pre(6, 15, -8, 64);
            insn_map.push(((push_start * 4) as u32, call_ip, call_len));
            let pr = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.push_recipes[k]);
            if pr.op != FlagOp::None {
                flag_recipes.push(((push_start * 4) as u32, pr));
            }
        }
        let start = a.pos();
        if let Some(save_mask) = spec_fp_start.get(k).copied().flatten() {
            emit_spec_fp_save(&mut a, save_mask, xmm_remap);
            v14_spilled = None;
        }
        if !peel_entry_phase {
            guest_len += i.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == i.ip() => *n += i.len(),
                _ => guest_ranges.push((i.ip(), i.len())),
            }
        }
        let mut fall = Some(i.next_ip());
        let disp_unaligned = !cfg.has_lse2 && {
            let bytes = i.memory_size().size() as u64;
            bytes > 1
                && bytes <= 8
                && (i.memory_displacement64() & (bytes - 1)) != 0
                && (i.is_ip_rel_memory_operand()
                    || i.memory_index() == iced_x86::Register::None
                    || (i.memory_index_scale() as u64) >= bytes)
        };
        let unaligned_site = disp_unaligned || is_unaligned(i.ip());
        let use_lrcpc = cfg.has_lrcpc && !unaligned_site;
        let use_lrcpc2 = cfg.has_lrcpc2 && !unaligned_site;
        let live_out = live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k]);
        let writes_k = t.meta[k].flags_write as u32;
        let mask = live_out & writes_k;
        let need_nzcv = live.as_ref().is_some_and(|l| l.need_nzcv[k]);
        let recipe = if loop_peel && k < loop_peel_len {
            if peel_entry_phase {
                hex_state::FlagRecipe::NONE
            } else {
                loop_peel_recipe
            }
        } else {
            live.as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.fault_recipes[k])
        };
        let no_fuse_peel = (loop_peel && k < loop_peel_len)
            || live.as_ref().is_some_and(|l| l.dec_t2_idx == Some(k as u16))
            || strip_mine.as_ref().is_some_and(|sm| k + 1 == sm.tail);
        let may_flush_before_mem = matches!(i.mnemonic(), Adc | Sbb | Adcx | Adox)
            || (matches!(i.mnemonic(), Inc | Dec) && mask != 0 && (live_out & iced_x86::RflagsBits::CF) != 0)
            || (i.op0_kind() == OpKind::Memory
                && matches!(
                    i.mnemonic(),
                    Setb | Setae | Seta | Setbe | Sete | Setne | Seto | Setno | Sets | Setns
                        | Setp | Setnp | Setl | Setge | Setle | Setg
                ));
        let rax_dead = matches!(i.mnemonic(), Mul | Imul)
            && i.op_count() == 1
            && hex_spell::width(i, 0) == 64
            && {
                let mut cur = k;
                let mut dead = false;
                for _ in 0..3 {
                    let Some(nxt) = t.fall_idx[cur] else {
                        break;
                    };
                    if (!linear && joins[nxt])
                        || publish_alt[nxt]
                        || t.leaf_entry_push[nxt].is_some()
                        || t.inlined_ret[nxt].is_some()
                        || t.unsupported == Some(t.insns[nxt].ip())
                    {
                        break;
                    }
                    let ni = &t.insns[nxt];
                    if can_fault(ni)
                        || ni.flow_control() != iced_x86::FlowControl::Next
                        || ni.has_lock_prefix()
                    {
                        break;
                    }
                    let nm = ni.mnemonic();
                    let reads_rax = (0..ni.op_count()).any(|op| {
                        (ni.op_kind(op) == OpKind::Register
                            && (op > 0 || !matches!(nm, Mov | Lea | Movzx | Movsx | Movsxd))
                            && ni.op_register(op).full_register() == iced_x86::Register::RAX)
                            || (ni.op_kind(op) == OpKind::Memory
                                && (ni.memory_base().full_register() == iced_x86::Register::RAX
                                    || ni.memory_index().full_register()
                                        == iced_x86::Register::RAX))
                    }) || matches!(
                        nm,
                        Mul | Imul | Div | Idiv | Cbw | Cwde | Cdqe | Cwd | Cdq | Cqo | Cmpxchg
                    );
                    if reads_rax {
                        break;
                    }
                    if matches!(nm, Mov | Lea | Movzx | Movsx | Movsxd)
                        && ni.op0_kind() == OpKind::Register
                        && matches!(
                            ni.op0_register(),
                            iced_x86::Register::RAX | iced_x86::Register::EAX
                        )
                    {
                        dead = true;
                        break;
                    }
                    if nm == Xor
                        && ni.op0_kind() == OpKind::Register
                        && ni.op1_kind() == OpKind::Register
                        && ni.op0_register() == ni.op1_register()
                        && matches!(
                            ni.op0_register(),
                            iced_x86::Register::RAX | iced_x86::Register::EAX
                        )
                    {
                        dead = true;
                        break;
                    }
                    cur = nxt;
                }
                dead
            };
        let mut zext_hi32_zero: u16 = 0;
        let mut zext_hi56_zero: u16 = 0;
        let mut zext_hi48_zero: u16 = 0;
        for (r, &zw) in zext.iter().enumerate() {
            if zw != 0 {
                let bit = 1u16 << r;
                zext_hi32_zero |= bit;
                if zw <= 16 {
                    zext_hi48_zero |= bit;
                    if zw <= 8 {
                        zext_hi56_zero |= bit;
                    }
                }
            }
        }
        let fwd_rhs_reg = if !addr_dep_anchor[k]
            && !rsp_escaped[k]
            && (!has_t1_recipe || matches!(i.mnemonic(), And | Or | Xor))
        {
            mem_cache.find_alu_rhs(i)
        } else {
            None
        };
        let emit_ctx = emit::EmitCtx {
            // The sole entry to a repeat window flushed incoming carry.
            // No instruction through the loop counter can change it.
            canonical_cf: x87_repeat.is_some_and(|(_, tail, _)| k + 1 == tail),
            order_memory: order_this,
            order_stack,
            use_lrcpc,
            use_lrcpc2,
            has_lse: cfg.has_lse && !unaligned_site,
            has_crc32: cfg.has_crc32,
            has_crypto: cfg.has_crypto,
            gs_is_x18: cfg.gs_is_x18,
            fast_fp: !cfg.strict_fp_nan,
            img_anchor: cfg.img_anchor,
            ea: if may_flush_before_mem {
                emit::EaCache::None
            } else {
                ea_cache
            },
            rax_dead,
            aligned16_mask,
            nan_payload_live: xmm_nan_live.get(k).copied().unwrap_or(0xffff),
            xmm_hi64_clobber_ok: xmm_hi64_zero | !xmm_hi64_live.get(k).copied().unwrap_or(0xffff),
            xmm_hi96_clobber_ok: xmm_hi96_zero | !xmm_hi96_live.get(k).copied().unwrap_or(0xffff),
            xmm_hi64_dead: !xmm_hi64_live.get(k).copied().unwrap_or(0xffff),
            xmm_hi96_dead: !xmm_hi96_live.get(k).copied().unwrap_or(0xffff),
            xmm_hi64_zero,
            xmm_hi96_zero,
            xmm_all_zero,
            v14_spilled,
            save_t0: live.as_ref().is_some_and(|l| l.save_t0[k]),
            daz_active: cfg.daz_active,
            spec_fp: spec_fp_in_win.get(k).copied().unwrap_or(false),
            xmm_remap,
            xmm_alias,
            zext_hi32_zero,
            zext_hi56_zero,
            zext_hi48_zero,
            ea_extra: if may_flush_before_mem {
                EA_EXTRA_EMPTY
            } else {
                ea_extra
            },
            ea_extra_ok: !may_flush_before_mem && is_ea_extra_safe(i),
            lazy_clear,
            fwd_rhs_reg,
            unsigned_cmp_only: live.as_ref().is_some_and(|l| l.unsigned_cmp_only[k]),
        };
        let mut emitted_map = false;
        let mut handled_lazy_update = false;
        let mut handled_t3_update = false;
        let scalar_misses_before = scalar_misses.len();
        let k_start = k;
        let cold_traps_before = cold_traps.len();
        let cold_resume_before = (
            cold_fp_nans.len(),
            cold_fp_cvts.len(),
            scalar_misses.len(),
            cold_fp_cmps.len(),
            cold_fp_daz.len(),
        );

        if t.unsupported == Some(i.ip()) {
            exit_kind = ExitKind::Unimplemented;
            a.imm(6, i.ip());
            exit(&mut a, exit_kind, i.len() as u64, false, &mut cold_ibc);
            fall = None;
            cur_nzcv = None;
        } else if let Some(iret) = t.inlined_ret[k] {
            mem_cache.clear();
            match iret {
                crate::trace::InlinedRet::Unchecked { ret_ip, needs_pop } => {
                    if needs_pop {
                        a.add_imm(15, 15, 8, false, 64, false);
                        kill_ea_reg(&mut ea_cache, &mut ea_extra, 15);
                    }
                    fall = Some(ret_ip);
                }
                crate::trace::InlinedRet::Checked { ret_ip } => {
                    let er = live
                        .as_ref()
                        .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k]);
                    a.ldr_post(6, 15, 8, 64);
                    if order_stack {
                        a.emit(DMB_LD);
                    }
                    emit::emit_const_anchor(&mut a, 7, ret_ip, cfg.img_anchor);
                    a.cmp(6, 7);
                    cold_checked_ret.push((a.branch(hex_spell::arm64::NE), er));
                    kill_ea_reg(&mut ea_cache, &mut ea_extra, 15);
                    cur_nzcv = None;
                    fall = Some(ret_ip);
                }
            }
        } else if i.is_jmp_short_or_near() {
            if let Some(j) = t.target_of(k) {
                if j != k + 1 {
                    branches.push((a.b_uncond(), j));
                }
            } else {
                let er = live
                    .as_ref()
                    .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k]);
                if er.op != FlagOp::None {
                    emit::emit_recipe_to_lazy(&mut a, er);
                }
                if has_xmm_remap {
                    emit_xmm_remap_exit(&mut a, xmm_remap);
                }
                link(
                    &mut a,
                    link_sites,
                    &mut cold_links,
                    i.near_branch_target(),
                    false,
                    false,
                );
            }
            fall = None;
            if !linear {
                out_zext[k] = zext;
                out_nzcv[k] = cur_nzcv;
            }
            cur_nzcv = None;
        } else if conditional(i) {
            let cc = if i.is_jcc_short_or_near()
                && let Some(st) = cur_nzcv
                && let Some(cc) = if st.fp_cmp {
                    alu::native_fp(i)
                } else if !st.cf_only
                    || (i.rflags_read() & liveness::ALL) == iced_x86::RflagsBits::CF
                {
                    alu::native(i, st.sub, st.keeps_cf)
                } else {
                    None
                }
            {
                cc
            } else if i.is_jcc_short_or_near() {
                cur_nzcv = None;
                ea_cache = emit::EaCache::None;
                ea_extra = EA_EXTRA_EMPTY;
                emit::condition_from_rflags(&mut a, i.condition_code())
            } else {
                // Ironclad `xmm_remap` soundness guard: `hex_spell` reads/writes architectural
                // `xmm0..15` directly and cannot see remapped host slots. If ANY instruction
                // unexpectedly falls back to `hex_spell` while `has_xmm_remap` is active, restart
                // emission cleanly with `xmm_remap = [0xff, 0xff]`!
                if has_xmm_remap {
                    retry_no_remap = true;
                    break;
                }
                cur_nzcv = None;
                ea_cache = emit::EaCache::None;
                ea_extra = EA_EXTRA_EMPTY;
                if (i.rflags_read() & liveness::ALL) != 0 {
                    emit::emit_flush_lazy(&mut a);
                }
                v.code.clear();
                v.order_memory = order_this;
                let cc = v.branch_condition(i);
                lower::emit(&mut a, &v.code, false);
                cc
            };
            let er = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k]);
            if t.target_of(k) == Some(k + 1) && t.fall_idx[k].is_none() {
                // Fast-taken epilogue inside inlined leaf: invert branch to cold fall-through!
                // Note: `B.!cc` preserves hardware NZCV, matching `liveness.rs` `taken_state[k].nzcv`!
                let at = a.branch(cc ^ 1);
                exits.push((at, i.next_ip(), er));
                fall = None;
            } else if t.target_of(k) == Some(k + 1)
                && er.op == FlagOp::None
                && let Some(f) = t.fall_idx[k]
                && f != k + 1
                && pfl.is_none()
                && pf_gpr.is_none()
                && zero_scan.as_ref().is_none_or(|zs| k != zs.tail)
            {
                // Taken target is the immediately following instruction (`k + 1`), while fall-through
                // is elsewhere (`f`): invert `B.cc +8; B f` into a single `B.!cc f` falling into `k + 1`!
                let at = a.branch(cc ^ 1);
                let fr = live
                    .as_ref()
                    .map_or(hex_state::FlagRecipe::NONE, |l| l.fall_recipes[k]);
                if fr.op != FlagOp::None {
                    internal_sinks.push((at, f, fr));
                } else {
                    branches.push((at, f));
                }
                fall = None;
            } else {
                let at = a.branch(cc);
                if let Some(j) = t.target_of(k) {
                    if let Some(ref zs) = zero_scan
                        && k == zs.tail
                        && j == zs.head
                    {
                        zs_tail_back = Some(at);
                    } else if let Some(ref sm) = strip_mine
                        && k == sm.tail
                        && j == sm.head
                    {
                        sm_tail_back = Some(at);
                    } else if pfl.is_some() && j == 0 {
                        if er.op != FlagOp::None {
                            pfl_back_sinks.push((at, er));
                        } else {
                            pfl_back_branches.push(at);
                        }
                    } else if let Some(ref pg) = pf_gpr
                        && k + 1 == t.insns.len()
                        && j == pg.head
                    {
                        if pfl_phase == 0 {
                            pf_gpr_enter_branches.push(at);
                        } else {
                            pfl_back_branches.push(at);
                        }
                    } else if er.op != FlagOp::None {
                        internal_sinks.push((at, j, er));
                    } else if let Some((head, tail, entry)) = x87_repeat
                        && head == j
                        && tail == k
                    {
                        // This is the sole edge carrying the two cached operands.
                        a.target(at, entry);
                    } else {
                        branches.push((at, j));
                    }
                } else {
                    exits.push((at, i.near_branch_target(), er));
                }
                let fr = live
                    .as_ref()
                    .map_or(hex_state::FlagRecipe::NONE, |l| l.fall_recipes[k]);
                if fr.op != FlagOp::None {
                    emit::emit_recipe_to_lazy(&mut a, fr);
                    ea_extra = EA_EXTRA_EMPTY;
                    lazy_clear = false;
                    t0_mem = None;
                }
            }
        } else if i.mnemonic() == Call && i.op0_kind() == OpKind::NearBranch64 {
            let er = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k]);
            if er.op != FlagOp::None {
                emit::emit_recipe_to_lazy(&mut a, er);
            }
            // Chase read-only `jmp [rip+disp]` IAT thunks AND ARM64X `.hexpthk` fast-forward
            // sequences (`48 8b c4 48 89 58 20 55 5d e9 rel32`) directly to the `#ec` body!
            let mut target_rip = i.near_branch_target();
            let mut jmp_buf = [0u8; 15];
            for _ in 0..3 {
                if is_ec(target_rip) || !is_readonly(target_rip) {
                    break;
                }
                let n = read(target_rip, &mut jmp_buf);
                if n >= 14
                    && jmp_buf[..10] == [0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x20, 0x55, 0x5d, 0xe9]
                {
                    let rel = i32::from_le_bytes([jmp_buf[10], jmp_buf[11], jmp_buf[12], jmp_buf[13]]);
                    let ec_tgt = target_rip.wrapping_add(14).wrapping_add_signed(rel as i64);
                    if is_ec(ec_tgt) {
                        has_ext_iat = true;
                        guest_ranges.push((target_rip, 14));
                        target_rip = ec_tgt;
                        break;
                    }
                }
                if n < 6 {
                    break;
                }
                let ji = iced_x86::Decoder::with_ip(
                    64,
                    &jmp_buf[..n],
                    target_rip,
                    iced_x86::DecoderOptions::NONE,
                )
                .decode();
                if ji.mnemonic() == Jmp
                    && ji.op0_kind() == OpKind::Memory
                    && ji.is_ip_rel_memory_operand()
                    && hex_spell::width(&ji, 0) == 64
                {
                    let iat2 = ji.memory_displacement64();
                    let mut ptr_bytes = [0u8; 8];
                    if is_readonly(iat2) && read(iat2, &mut ptr_bytes) == 8 {
                        let next_rip = u64::from_le_bytes(ptr_bytes);
                        if next_rip != 0 {
                            has_ext_iat = true;
                            guest_ranges.push((target_rip, ji.len()));
                            guest_ranges.push((iat2, 8));
                            target_rip = next_rip;
                            continue;
                        }
                    }
                } else if ji.is_jmp_short_or_near() {
                    let next_rip = ji.near_branch_target();
                    has_ext_iat = true;
                    guest_ranges.push((target_rip, ji.len()));
                    target_rip = next_rip;
                    continue;
                }
                break;
            }
            if let emit::EaCache::Const(prev) = ea_cache
                && er.op == FlagOp::None
            {
                emit::emit_const_from_ea(&mut a, 6, prev, i.next_ip(), cfg.img_anchor);
            } else {
                emit::emit_const_anchor(&mut a, 6, i.next_ip(), cfg.img_anchor);
            }
            if order_stack {
                a.emit(DMB_ST);
            }
            a.str_pre(6, 15, -8, 64);
            if has_xmm_remap {
                emit_xmm_remap_exit(&mut a, xmm_remap);
            }
            if ibc {
                if !ras_checked {
                    a.emit(0x9100_03e9); // mov x9, sp
                    let tbz_at = a.tbz(9, 11);
                    cold_ras_full.push((tbz_at, a.pos()));
                    ras_checked = true;
                }
                a.stp_pre(30, 6, 31, -16);
                let bl_at = a.bl_uncond();
                link_sites.push(LinkSite {
                    host_offset: (bl_at * 4) as u32,
                    target_rip,
                    is_call: true,
                });
                cold_links.push((bl_at, target_rip, true));
                // Hardware RAS landing pad: callee RET jumps directly here!
                let fall_post_call = !has_xmm_remap
                    && k + 1 < t.insns.len()
                    && t.insns[k + 1].ip() == i.next_ip()
                    && t.leaf_entry_push[k + 1].is_none()
                    && t.inlined_ret[k + 1].is_none()
                    && t.unsupported != Some(i.next_ip());
                if fall_post_call {
                    let pad_gate_off = (a.pos() * 4) as u32;
                    a.emit(0xd503201f); // revocable SMC NOP gate for post-call fall-through!
                    alt_entries.push((i.next_ip(), pad_gate_off, u32::MAX));
                }
                a.ldp_post(30, 9, 31, 16);
                a.cmp(6, 9);
                cold_ras_mis.push(a.branch(hex_spell::arm64::NE));
                if !fall_post_call {
                    link(&mut a, link_sites, &mut cold_links, i.next_ip(), false, false);
                }
            } else {
                link(
                    &mut a,
                    link_sites,
                    &mut cold_links,
                    target_rip,
                    true,
                    false,
                );
            }
            exit_kind = ExitKind::Call;
            fall = None;
            cur_nzcv = None;
        } else if i.mnemonic() == Call
            && i.op0_kind() == OpKind::Memory
            && i.is_ip_rel_memory_operand()
            && is_ro_load
            && hex_spell::width(i, 0) == 64
        {
            let er = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k]);
            if er.op != FlagOp::None {
                emit::emit_recipe_to_lazy(&mut a, er);
            }
            // Devirtualize read-only IAT `call [rip + disp]` (chasing RO forwarding thunks!)
            // directly into a 1-word direct link!
            let iat_addr = i.memory_displacement64();
            let mut ptr_bytes = [0u8; 8];
            if read(iat_addr, &mut ptr_bytes) == 8 {
                let mut target_rip = u64::from_le_bytes(ptr_bytes);
                if target_rip != 0 {
                    has_ext_iat = true;
                    guest_ranges.push((iat_addr, 8));
                    let mut jmp_buf = [0u8; 15];
                    for _ in 0..3 {
                        if is_ec(target_rip) {
                            break;
                        }
                        let n = read(target_rip, &mut jmp_buf);
                        if n >= 14
                            && is_readonly(target_rip)
                            && jmp_buf[..10]
                                == [0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x20, 0x55, 0x5d, 0xe9]
                        {
                            let rel = i32::from_le_bytes([
                                jmp_buf[10],
                                jmp_buf[11],
                                jmp_buf[12],
                                jmp_buf[13],
                            ]);
                            let ec_tgt = target_rip.wrapping_add(14).wrapping_add_signed(rel as i64);
                            if is_ec(ec_tgt) {
                                guest_ranges.push((target_rip, 14));
                                target_rip = ec_tgt;
                                break;
                            }
                        }
                        if n < 2 {
                            break;
                        }
                        let ji = iced_x86::Decoder::with_ip(
                            64,
                            &jmp_buf[..n],
                            target_rip,
                            iced_x86::DecoderOptions::NONE,
                        )
                        .decode();
                        if ji.mnemonic() == Jmp
                            && ji.op0_kind() == OpKind::Memory
                            && ji.is_ip_rel_memory_operand()
                            && hex_spell::width(&ji, 0) == 64
                        {
                            let iat2 = ji.memory_displacement64();
                            if is_readonly(iat2) && read(iat2, &mut ptr_bytes) == 8 {
                                let next_rip = u64::from_le_bytes(ptr_bytes);
                                if next_rip != 0 {
                                    guest_ranges.push((target_rip, ji.len()));
                                    guest_ranges.push((iat2, 8));
                                    target_rip = next_rip;
                                    continue;
                                }
                            }
                        } else if ji.is_jmp_short_or_near() {
                            guest_ranges.push((target_rip, ji.len()));
                            target_rip = ji.near_branch_target();
                            continue;
                        }
                        break;
                    }
                    emit::emit_const_anchor(&mut a, 6, i.next_ip(), cfg.img_anchor);
                    if order_stack {
                        a.emit(DMB_ST);
                    }
                    a.str_pre(6, 15, -8, 64);
                    if ibc {
                        if !ras_checked {
                            a.emit(0x9100_03e9); // mov x9, sp
                            let tbz_at = a.tbz(9, 11);
                            cold_ras_full.push((tbz_at, a.pos()));
                            ras_checked = true;
                        }
                        a.stp_pre(30, 6, 31, -16);
                        let bl_at = a.bl_uncond();
                        link_sites.push(LinkSite {
                            host_offset: (bl_at * 4) as u32,
                            target_rip,
                            is_call: true,
                        });
                        cold_links.push((bl_at, target_rip, true));
                        let fall_post_call = k + 1 < t.insns.len()
                            && t.insns[k + 1].ip() == i.next_ip()
                            && t.leaf_entry_push[k + 1].is_none()
                            && t.inlined_ret[k + 1].is_none()
                            && t.unsupported != Some(i.next_ip());
                        if fall_post_call {
                            let pad_gate_off = (a.pos() * 4) as u32;
                            a.emit(0xd503201f);
                            alt_entries.push((i.next_ip(), pad_gate_off, u32::MAX));
                        }
                        a.ldp_post(30, 9, 31, 16);
                        a.cmp(6, 9);
                        cold_ras_mis.push(a.branch(hex_spell::arm64::NE));
                        if !fall_post_call {
                            link(&mut a, link_sites, &mut cold_links, i.next_ip(), false, false);
                        }
                    } else {
                        link(&mut a, link_sites, &mut cold_links, target_rip, true, false);
                    }
                    exit_kind = ExitKind::Call;
                    fall = None;
                    cur_nzcv = None;
                } else {
                    emit::load_indirect_target(&mut a, i, emit_ctx);
                    a.imm(7, i.next_ip());
                    if order_stack {
                        a.emit(DMB_ST);
                    }
                    a.str_pre(7, 15, -8, 64);
                    exit_kind = ExitKind::Call;
                    exit(&mut a, ExitKind::Call, 0, ibc, &mut cold_ibc);
                    fall = None;
                    cur_nzcv = None;
                }
            } else {
                emit::load_indirect_target(&mut a, i, emit_ctx);
                emit::emit_const_anchor(&mut a, 7, i.next_ip(), cfg.img_anchor);
                if order_stack {
                    a.emit(DMB_ST);
                }
                a.str_pre(7, 15, -8, 64);
                exit_kind = ExitKind::Call;
                exit(&mut a, ExitKind::Call, 0, ibc, &mut cold_ibc);
                fall = None;
                cur_nzcv = None;
            }
        } else if i.mnemonic() == Call
            && hex_spell::width(i, 0) == 64
            && ((i.op0_kind() == OpKind::Register && i.op0_register().is_gpr64())
                || i.op0_kind() == OpKind::Memory)
        {
            let er = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k]);
            if er.op != FlagOp::None {
                emit::emit_recipe_to_lazy(&mut a, er);
            }
            let treg = if ibc && i.op0_kind() == OpKind::Register && i.op0_register().is_gpr64() {
                emit::gpr(i.op0_register())
            } else {
                let _ = emit::load_indirect_target(&mut a, i, emit_ctx);
                6
            };
            emit::emit_const_anchor(&mut a, 7, i.next_ip(), cfg.img_anchor);
            if order_stack {
                a.emit(DMB_ST);
            }
            a.str_pre(7, 15, -8, 64);
            exit_kind = ExitKind::Call;
            if ibc {
                let pic_gate = if cfg.indirect_pic && !has_xmm_remap {
                    Some(pic::emit_gate(&mut a))
                } else {
                    None
                };
                a.emit(0xca40_2c09 | (treg << 16) | (treg << 5)); // eor x9, treg, treg, lsr #11
                a.emit(0x9240_2929); // and x9, x9, #0x7ff (2048 sets)
                a.emit(0x8b09_160c); // add x12, x16, x9, lsl #5
                a.emit(0xa940_2989); // ldp x9, x10, [x12]
                if treg != 6 {
                    a.mov(6, treg); // hidden in 4-cycle `ldp` shadow; required by revoked gates!
                }
                a.cmp(9, 6);
                let way0_miss = a.branch(hex_spell::arm64::NE);
                let blr_entry = a.pos();
                cold_ibc_call.push((way0_miss, blr_entry, 6));
                if !ras_checked {
                    a.emit(0x9100_03e9); // mov x9, sp
                    let tbz_at = a.tbz(9, 11);
                    cold_ras_full.push((tbz_at, a.pos()));
                    ras_checked = true;
                }
                a.stp_pre(30, 7, 31, -16);
                a.emit(0xd63f_0140); // blr x10 (Hardware RAS indirect call!)
                let ret_pad_word = a.pos();
                if let Some((gate_word, ibc_word)) = pic_gate {
                    cold_pic_trains.push(pic::ColdPicTrain {
                        gate_word,
                        ibc_word,
                        ret_pad_word,
                        treg,
                        is_call: true,
                    });
                }
                let fall_post_call = k + 1 < t.insns.len()
                    && t.insns[k + 1].ip() == i.next_ip()
                    && t.leaf_entry_push[k + 1].is_none()
                    && t.inlined_ret[k + 1].is_none()
                    && t.unsupported != Some(i.next_ip());
                if fall_post_call {
                    let pad_gate_off = (a.pos() * 4) as u32;
                    a.emit(0xd503201f);
                    alt_entries.push((i.next_ip(), pad_gate_off, u32::MAX));
                }
                a.ldp_post(30, 9, 31, 16);
                a.cmp(6, 9);
                cold_ras_mis.push(a.branch(hex_spell::arm64::NE));
                if !fall_post_call {
                    link(&mut a, link_sites, &mut cold_links, i.next_ip(), false, false);
                }
            } else {
                exit(&mut a, ExitKind::Call, 0, false, &mut cold_ibc);
            }
            fall = None;
            cur_nzcv = None;
        } else if i.mnemonic() == Jmp
            && i.op0_kind() == OpKind::Memory
            && i.is_ip_rel_memory_operand()
            && is_ro_load
            && hex_spell::width(i, 0) == 64
        {
            let er = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k]);
            if er.op != FlagOp::None {
                emit::emit_recipe_to_lazy(&mut a, er);
            }
            let iat_addr = i.memory_displacement64();
            let mut ptr_bytes = [0u8; 8];
            if read(iat_addr, &mut ptr_bytes) == 8 {
                let target_rip = u64::from_le_bytes(ptr_bytes);
                if target_rip != 0 {
                    has_ext_iat = true;
                    guest_ranges.push((iat_addr, 8));
                    link(&mut a, link_sites, &mut cold_links, target_rip, false, false);
                    exit_kind = ExitKind::Continue;
                    fall = None;
                    cur_nzcv = None;
                } else {
                    emit::load_indirect_target(&mut a, i, emit_ctx);
                    exit_kind = ExitKind::IndirectJump;
                    exit(&mut a, ExitKind::IndirectJump, 0, ibc, &mut cold_ibc);
                    fall = None;
                    cur_nzcv = None;
                }
            } else {
                emit::load_indirect_target(&mut a, i, emit_ctx);
                exit_kind = ExitKind::IndirectJump;
                exit(&mut a, ExitKind::IndirectJump, 0, ibc, &mut cold_ibc);
                fall = None;
                cur_nzcv = None;
            }
        } else if i.mnemonic() == Jmp
            && i.op0_kind() != OpKind::NearBranch64
            && hex_spell::width(i, 0) == 64
            && ((i.op0_kind() == OpKind::Register && i.op0_register().is_gpr64())
                || i.op0_kind() == OpKind::Memory)
        {
            let er = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k]);
            if er.op != FlagOp::None {
                emit::emit_recipe_to_lazy(&mut a, er);
            }
            let treg = if ibc && i.op0_kind() == OpKind::Register && i.op0_register().is_gpr64() {
                emit::gpr(i.op0_register())
            } else {
                let _ = emit::load_indirect_target(&mut a, i, emit_ctx);
                6
            };
            exit_kind = ExitKind::IndirectJump;
            if ibc && cfg.indirect_pic && !has_xmm_remap {
                let (gate_word, ibc_word) = pic::emit_gate(&mut a);
                cold_pic_trains.push(pic::ColdPicTrain {
                    gate_word,
                    ibc_word,
                    ret_pad_word: 0,
                    treg,
                    is_call: false,
                });
            }
            exit_reg(&mut a, ExitKind::IndirectJump, 0, ibc, treg, &mut cold_ibc);
            fall = None;
            cur_nzcv = None;
        } else if i.mnemonic() == Ret {
            let er = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k]);
            if er.op != FlagOp::None {
                emit::emit_recipe_to_lazy(&mut a, er);
            }
            let extra = if i.op_count() == 0 {
                0
            } else {
                i.immediate16() as i64
            };
            if extra == 0 {
                a.ldr_post(6, 15, 8, 64);
            } else {
                a.ldr_uimm(6, 15, 0, 64);
                let step = 8 + extra;
                if step < 4096 {
                    a.add_imm(15, 15, step as u32, false, 64, false);
                } else {
                    a.imm(7, step as u64);
                    a.add(15, 15, 7);
                }
            }
            if order_stack {
                a.emit(DMB_LD);
            }
            if has_xmm_remap {
                emit_xmm_remap_exit(&mut a, xmm_remap);
            }
            exit_kind = ExitKind::Ret;
            if ibc {
                // Hardware RAS pop: returns straight to caller's landing pad (or hex_v2_ret_ibc at depth 0)!
                a.emit(0xd65f_03c0);
            } else {
                exit(&mut a, ExitKind::Ret, 0, false, &mut cold_ibc);
            }
            fall = None;
            cur_nzcv = None;
        } else if live.as_ref().is_some_and(|l| l.dec_t2_idx == Some(k as u16)) {
            // Deferred-CF `DEC`/`INC` loop-closing emitter: capture live hardware CF into
            // host `T2` (`x9[0]`) and emit bare `subs`/`adds` with zero memory flag traffic!
            if mask == 0
                && let Some(st) = cur_nzcv
                && !st.keeps_cf
                && !st.fp_cmp
            {
                let dw = hex_spell::width(i, 0);
                let dst_r = emit::gpr(i.op0_register());
                let is_dec = i.mnemonic() == Dec;
                a.set(9, if st.sub { hex_spell::arm64::LO } else { hex_spell::arm64::HS });
                if is_dec {
                    a.sub_imm(dst_r, dst_r, 1, false, dw, true);
                } else {
                    a.add_imm(dst_r, dst_r, 1, false, dw, true);
                }
                cur_nzcv = Some(emit::Nzcv::int(is_dec, true, false));
                lazy_clear = false;
                handled_lazy_update = true;
                update_zext(&mut zext, i);
                mem_cache.update(i, false, false, false, &zext);
                kill_ea_reg(&mut ea_cache, &mut ea_extra, dst_r);
                t0_mem = None;
                prev_store = None;
            } else {
                retry_no_dec_t2 = true;
                fall = None;
                cur_nzcv = None;
            }
        } else if cfg.dead_flags
            && !no_fuse_peel
            && k + 2 < t.insns.len()
            && i.mnemonic() == Movmskps
            && t.insns[k + 1].mnemonic() == Test
            && t.insns[k + 2].mnemonic() == Je
            && t.fall_idx[k] == Some(k + 1)
            && t.fall_idx[k + 1] == Some(k + 2)
            && (linear || (!joins[k + 1] && !joins[k + 2]))
            && !publish_alt[k + 1]
            && !publish_alt[k + 2]
            && spec_fp_end[k].is_none()
            && spec_fp_end[k + 1].is_none()
            && spec_fp_start[k + 1].is_none()
            && spec_fp_start[k + 2].is_none()
            && t.leaf_entry_push[k + 1].is_none()
            && t.leaf_entry_push[k + 2].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.inlined_ret[k + 2].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && t.unsupported != Some(t.insns[k + 2].ip())
            && zero_scan.as_ref().is_none_or(|zs| k + 2 != zs.tail)
            && t.target_of(k + 2) != Some(k + 3)
            && live.as_ref().is_none_or(|l| l.nzcv_users[k + 1] <= 1)
            && !live.as_ref().is_some_and(|l| l.save_t0[k] || l.save_t0[k + 1] || l.save_t0[k + 2])
            && let Some((at, fused_nzcv)) = simd::try_fuse_movmskps_test_je(
                &mut a,
                i,
                &t.insns[k + 1],
                &t.insns[k + 2],
                live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 2])
                    & (t.meta[k + 1].flags_write as u32),
                live.as_ref().is_some_and(|l| l.cpsr_cf_needed[k + 1]),
                false,
                emit_ctx,
            )
        {
            let test_i = &t.insns[k + 1];
            let jcc = &t.insns[k + 2];
            let er = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k + 2]);
            if let Some(j) = t.target_of(k + 2) {
                if pfl.is_some() && j == 0 {
                    if er.op != FlagOp::None {
                        pfl_back_sinks.push((at, er));
                    } else {
                        pfl_back_branches.push(at);
                    }
                } else if let Some(ref pg) = pf_gpr
                    && k + 3 == t.insns.len()
                    && j == pg.head
                {
                    if pfl_phase == 0 {
                        pf_gpr_enter_branches.push(at);
                    } else {
                        pfl_back_branches.push(at);
                    }
                } else if er.op != FlagOp::None {
                    internal_sinks.push((at, j, er));
                } else {
                    branches.push((at, j));
                }
            } else {
                exits.push((at, jcc.near_branch_target(), er));
            }
            let fr = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.fall_recipes[k + 2]);
            if fr.op != FlagOp::None {
                emit::emit_recipe_to_lazy(&mut a, fr);
                ea_extra = EA_EXTRA_EMPTY;
                lazy_clear = false;
                handled_lazy_update = true;
            }
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            let dst_num = i.op0_register().full_register().number();
            zext[dst_num] = 4;
            aligned16_mask &= !(1u16 << dst_num);
            mem_cache.update(i, false, false, false, &zext);
            kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(i.op0_register()));
            cur_nzcv = fused_nzcv;
            k += 1;
            offsets[k] = a.pos();
            guest_len += test_i.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == test_i.ip() => *n += test_i.len(),
                _ => guest_ranges.push((test_i.ip(), test_i.len())),
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += jcc.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == jcc.ip() => *n += jcc.len(),
                _ => guest_ranges.push((jcc.ip(), jcc.len())),
            }
            fall = Some(jcc.next_ip());
        } else if cfg.dead_flags
            && !no_fuse_peel
            && k + 1 < t.insns.len()
            && t.insns[k + 1].is_jcc_short_or_near()
            && live.as_ref().is_none_or(|l| l.nzcv_users[k] <= 1)
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && zero_scan.as_ref().is_none_or(|zs| k + 1 != zs.tail)
            && let Some((at, fused_nzcv)) = emit::try_fuse_branch(
                &mut a,
                i,
                &t.insns[k + 1],
                live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 1]) & writes_k,
                live.as_ref().is_some_and(|l| l.cpsr_cf_needed[k]),
                emit_ctx,
                &zext,
            )
        {
            let jcc = &t.insns[k + 1];
            let er = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k + 1]);
            let inv_fast = t.target_of(k + 1) == Some(k + 2) && t.fall_idx[k + 1].is_none();
            let inv_internal = !inv_fast
                && t.target_of(k + 1) == Some(k + 2)
                && er.op == FlagOp::None
                && t.fall_idx[k + 1].is_some_and(|f| f != k + 2)
                && pfl.is_none()
                && pf_gpr.is_none();
            if inv_fast {
                // Invert fused CBZ/CBNZ, TBZ/TBNZ, or B.cond so taken epilogue falls straight through!
                let w = a.code[at];
                a.code[at] = if (w & 0xff000010) == 0x54000000 {
                    w ^ 1
                } else {
                    w ^ 0x01000000
                };
                exits.push((at, jcc.next_ip(), er));
            } else if inv_internal {
                let f = t.fall_idx[k + 1].unwrap();
                let w = a.code[at];
                a.code[at] = if (w & 0xff000010) == 0x54000000 {
                    w ^ 1
                } else {
                    w ^ 0x01000000
                };
                let fr = live
                    .as_ref()
                    .map_or(hex_state::FlagRecipe::NONE, |l| l.fall_recipes[k + 1]);
                if fr.op != FlagOp::None {
                    internal_sinks.push((at, f, fr));
                } else {
                    branches.push((at, f));
                }
            } else if let Some(j) = t.target_of(k + 1) {
                if pfl.is_some() && j == 0 {
                    if er.op != FlagOp::None {
                        pfl_back_sinks.push((at, er));
                    } else {
                        pfl_back_branches.push(at);
                    }
                } else if let Some(ref pg) = pf_gpr
                    && k + 2 == t.insns.len()
                    && j == pg.head
                {
                    if pfl_phase == 0 {
                        pf_gpr_enter_branches.push(at);
                    } else {
                        pfl_back_branches.push(at);
                    }
                } else if er.op != FlagOp::None {
                    internal_sinks.push((at, j, er));
                } else {
                    branches.push((at, j));
                }
            } else {
                exits.push((at, jcc.near_branch_target(), er));
            }
            let fr = if inv_fast || inv_internal {
                hex_state::FlagRecipe::NONE
            } else {
                live.as_ref()
                    .map_or(hex_state::FlagRecipe::NONE, |l| l.fall_recipes[k + 1])
            };
            if fr.op != FlagOp::None {
                emit::emit_recipe_to_lazy(&mut a, fr);
                ea_extra = EA_EXTRA_EMPTY;
            }
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
                if recipe.op != FlagOp::None && can_fault(i) {
                    flag_recipes.push(((start * 4) as u32, recipe));
                }
            }
            emitted_map = true;
            update_zext(&mut zext, i);
            mem_cache.update(i, is_priv_stack, is_ro_load, false, &zext);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                i,
                order_this,
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            if !linear {
                out_zext[k] = zext;
                out_nzcv[k] = fused_nzcv;
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += jcc.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == jcc.ip() => *n += jcc.len(),
                _ => guest_ranges.push((jcc.ip(), jcc.len())),
            }
            fall = if inv_fast || inv_internal {
                None
            } else {
                Some(jcc.next_ip())
            };
            cur_nzcv = fused_nzcv;
            // If Pattern 2 (`CMP [base+disp], 0; JE/JNE`) loaded `[base+disp]` into `T0` (`x6`),
            // record it for 1-instruction TSO-legal forwarding into an immediate `MOV`/`MOVZX`!
            if !inv_fast
                && !inv_internal
                && fr.op == FlagOp::None
                && i.mnemonic() == Cmp
                && i.op0_kind() == OpKind::Memory
                && !i.has_lock_prefix()
                && i.segment_prefix() == iced_x86::Register::None
                && i.memory_base().is_gpr64()
                && i.memory_index() == iced_x86::Register::None
                && matches!(i.try_immediate(1), Ok(0))
                && matches!(jcc.mnemonic(), Je | Jne)
            {
                let d64 = i.memory_displacement64() as i64;
                let w = hex_spell::width(i, 0);
                if (i32::MIN as i64..=i32::MAX as i64).contains(&d64)
                    && matches!(w, 8 | 16 | 32 | 64)
                {
                    t0_mem = Some((
                        i.memory_base().full_register().number() as u8,
                        d64 as i32,
                        w as u8,
                    ));
                }
            }
        } else if ibc
            && pfl_phase == 0
            && !has_xmm_remap
            && !no_fuse_peel
            && let Some(sw) = t.ro_switch_at_load(k)
            && !live.as_ref().is_some_and(|l| {
                l.save_t0[k]
                    || l.save_t0[k + 1]
                    || l.save_t0[k + 2]
                    || l.exit_recipes[k + 2].op != FlagOp::None
            })
        {
            // Verified Read-Only Jump-Table Switch Dispatch:
            // Preserve exact guest `dst = target_rip` (SEH-exact if target faults) and `add` flags
            // only if any case target reads them, then jump straight via hot-internal linked table
            // `adr x12, .+12; add x12, x12, w_idx, uxtw #2; br x12` + `N` `LinkSite` `b` slots!
            let add_i = &t.insns[k + 1];
            let jmp_i = &t.insns[k + 2];
            let idx_h = hex_state::V2_GPRS[sw.idx_reg as usize] as u32;
            let base_h = hex_state::V2_GPRS[sw.base_reg as usize] as u32;
            let dst_h = hex_state::V2_GPRS[sw.dst_reg as usize] as u32;
            let ro_ctx = emit::EmitCtx {
                order_memory: false,
                ..emit_ctx
            };
            // Compute `addr` BEFORE saving `idx_h` into `T1` (`x7`) so large-disp `mem_addr`
            // (which uses `T1` as scratch) cannot clobber `idx_dispatch`!
            let addr = emit::mem_addr(&mut a, i, 32, ro_ctx);
            let idx_dispatch = if sw.dst_reg == sw.idx_reg {
                a.op(0x2a00_0000, 7, ZR, idx_h); // mov w7, w_idx (save bounded index in T1)
                7u32
            } else {
                idx_h
            };
            if sw.sign_ext {
                emit::emit_load_signed(&mut a, dst_h, addr, 32, 64, false, ro_ctx);
            } else {
                emit::emit_load(&mut a, dst_h, addr, 32, false, ro_ctx);
            }
            if !cfg.dead_flags || (sw.exit_flags & liveness::ALL) != 0 {
                emit::emit_store_lazy_binop(
                    &mut a,
                    hex_state::lazy_flags::KIND_ADD,
                    64,
                    dst_h,
                    base_h,
                );
            }
            a.add(dst_h, dst_h, base_h);
            a.emit(0x1000_006c); // adr x12, .+12 (adjacent hot-internal linked B table!)
            a.emit(0x8b20_498c | (idx_dispatch << 16)); // add x12, x12, w_idx, uxtw #2
            a.emit(0xd61f_0180); // br x12
            for &target_rip in sw.targets.as_slice() {
                link(&mut a, link_sites, &mut cold_links, target_rip, false, false);
            }
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            cur_nzcv = None;
            lazy_clear = false;
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            aligned16_mask &= !(1u16 << sw.dst_reg);
            zext[sw.dst_reg as usize] = 0;
            mem_cache.update(i, false, true, false, &zext);
            mem_cache.update(add_i, false, false, false, &zext);
            k += 1;
            offsets[k] = a.pos();
            guest_len += add_i.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == add_i.ip() => *n += add_i.len(),
                _ => guest_ranges.push((add_i.ip(), add_i.len())),
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += jmp_i.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == jmp_i.ip() => *n += jmp_i.len(),
                _ => guest_ranges.push((jmp_i.ip(), jmp_i.len())),
            }
            exit_kind = ExitKind::IndirectJump;
            fall = None;
        } else if !no_fuse_peel
            && !next_pfl_skipped
            && k + 1 < t.insns.len()
            && ((matches!(i.mnemonic(), Push | Pop | Mov | Movss | Movsd)
                && t.insns[k + 1].mnemonic() == i.mnemonic())
                || (matches!(
                    i.mnemonic(),
                    Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu
                ) && matches!(
                    t.insns[k + 1].mnemonic(),
                    Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu
                )))
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && spec_fp_end.get(k).copied().flatten().is_none()
            && !handles_mmx(&t.insns[k + 1])
            && spec_fp_start.get(k + 1).copied().flatten().is_none()
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && {
                let next_i = &t.insns[k + 1];
                let next_priv = !rsp_pub_escaped[k + 1] && is_rsp_private_mem(next_i);
                let pair_ctx = emit::EmitCtx {
                    order_memory: order_this || (!no_tso && !next_priv),
                    ..emit_ctx
                };
                emit::try_fuse_stack_pair(&mut a, i, next_i, pair_ctx, cold_traps)
            }
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
                if recipe.op != FlagOp::None && can_fault(i) {
                    flag_recipes.push(((start * 4) as u32, recipe));
                }
            }
            emitted_map = true;
            let next = &t.insns[k + 1];
            let next_priv = !rsp_escaped[k + 1] && is_rsp_private_mem(next);
            if (matches!(i.mnemonic(), Movaps | Movapd | Movdqa)
                || matches!(next.mnemonic(), Movaps | Movapd | Movdqa))
                && i.segment_prefix() == iced_x86::Register::None
                && i.memory_base().is_gpr64()
                && i.memory_index() == iced_x86::Register::None
                && (i.memory_displacement64() & 15) == 0
            {
                aligned16_mask |= 1u16 << i.memory_base().full_register().number();
            } else {
                for ins in [i, next] {
                    if ins.op0_kind() == OpKind::Register && ins.op0_register().is_gpr() {
                        aligned16_mask &= !(1u16 << ins.op0_register().full_register().number());
                    }
                }
            }
            update_zext(&mut zext, i);
            update_xmm_hi_zero(i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_alias(i, &mut xmm_alias);
            mem_cache.update(i, is_priv_stack, is_ro_load, false, &zext);
            update_zext(&mut zext, next);
            update_xmm_hi_zero(next, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_alias(next, &mut xmm_alias);
            mem_cache.update(next, next_priv, false, false, &zext);
            // `try_fuse_stack_pair` emits direct `LDP`/`STP` (never `mem_addr` `EaCache::BaseDisp`):
            // invalidate `ea_cache`/`ea_extra` only for clobbered host scratch (`x12`, `x9`) and
            // modified guest GPRs (`POP`/`LDP`/`PUSH`), never fabricating a stale `EaCache` entry.
            let pair_emitted = &a.code[start..];
            if pair_emitted.iter().any(|&w| arm64_may_write_gpr(w, 12)) {
                ea_cache = emit::EaCache::None;
            }
            for slot in &mut ea_extra {
                if slot.1.is_some()
                    && pair_emitted.iter().any(|&w| arm64_may_write_gpr(w, slot.0))
                {
                    slot.1 = None;
                }
            }
            for ins in [i, next] {
                if ins.op0_kind() == OpKind::Register && ins.op0_register().is_gpr() {
                    kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(ins.op0_register()));
                }
                if ins.is_stack_instruction() {
                    kill_ea_reg(
                        &mut ea_cache,
                        &mut ea_extra,
                        emit::gpr(iced_x86::Register::RSP),
                    );
                }
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += next.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                _ => guest_ranges.push((next.ip(), next.len())),
            }
            fall = Some(next.next_ip());
        } else if !no_fuse_peel
            && k + 2 < t.insns.len()
            && i.mnemonic() == Mov
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && t.fall_idx[k] == Some(k + 1)
            && t.fall_idx[k + 1] == Some(k + 2)
            && (linear || (!joins[k + 1] && !joins[k + 2]))
            && !publish_alt[k + 1]
            && !publish_alt[k + 2]
            && t.leaf_entry_push[k + 1].is_none()
            && t.leaf_entry_push[k + 2].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.inlined_ret[k + 2].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && t.unsupported != Some(t.insns[k + 2].ip())
            && let Some(out) = emit::try_fuse_mov_shift_op(
                &mut a,
                i,
                &t.insns[k + 1],
                &t.insns[k + 2],
                live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 2])
                    & (t.meta[k + 2].flags_write as u32),
                live.as_ref().is_some_and(|l| l.need_nzcv[k + 2]),
            )
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
                if recipe.op != FlagOp::None && can_fault(i) {
                    flag_recipes.push(((start * 4) as u32, recipe));
                }
            }
            emitted_map = true;
            let mid = &t.insns[k + 1];
            let last = &t.insns[k + 2];
            update_zext(&mut zext, last);
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(mid, false, false, false, &zext);
            mem_cache.update(last, false, false, false, &zext);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                last,
                false,
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            if let Some(nz) = out.nzcv {
                cur_nzcv = Some(nz);
            } else if !out.preserved_nzcv || t.meta[k + 2].flags_write != 0 {
                cur_nzcv = None;
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += mid.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == mid.ip() => *n += mid.len(),
                _ => guest_ranges.push((mid.ip(), mid.len())),
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += last.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == last.ip() => *n += last.len(),
                _ => guest_ranges.push((last.ip(), last.len())),
            }
            fall = Some(last.next_ip());
        } else if !no_fuse_peel
            && k + 2 < t.insns.len()
            && i.mnemonic() == Mov
            && t.insns[k + 1].mnemonic() == Shr
            && t.insns[k + 2].mnemonic() == And
            && t.fall_idx[k] == Some(k + 1)
            && t.fall_idx[k + 1] == Some(k + 2)
            && (linear || (!joins[k + 1] && !joins[k + 2]))
            && !publish_alt[k + 1]
            && !publish_alt[k + 2]
            && t.leaf_entry_push[k + 1].is_none()
            && t.leaf_entry_push[k + 2].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.inlined_ret[k + 2].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && t.unsupported != Some(t.insns[k + 2].ip())
            && !live.as_ref().is_some_and(|l| {
                l.save_t0[k]
                    || l.save_t0[k + 1]
                    || l.save_t0[k + 2]
                    || l.need_nzcv[k + 2]
                    || l.cpsr_cf_needed[k + 2]
            })
            && (live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 2])
                & (t.meta[k + 2].flags_write as u32))
                == 0
            && let Some(out_zext_w) =
                emit::try_fuse_mov_shr_and(&mut a, i, &t.insns[k + 1], &t.insns[k + 2])
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            cur_nzcv = None;
            let mid = &t.insns[k + 1];
            let last = &t.insns[k + 2];
            let d_num = i.op0_register().full_register().number();
            aligned16_mask &= !(1u16 << d_num);
            zext[d_num] = out_zext_w;
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(mid, false, false, false, &zext);
            mem_cache.update(last, false, false, false, &zext);
            kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(i.op0_register()));
            k += 1;
            offsets[k] = a.pos();
            guest_len += mid.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == mid.ip() => *n += mid.len(),
                _ => guest_ranges.push((mid.ip(), mid.len())),
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += last.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == last.ip() => *n += last.len(),
                _ => guest_ranges.push((last.ip(), last.len())),
            }
            fall = Some(last.next_ip());
        } else if !no_fuse_peel
            && k + 3 < t.insns.len()
            && i.mnemonic() == Mov
            && t.insns[k + 1].mnemonic() == Neg
            && t.insns[k + 2].mnemonic() == Test
            && t.fall_idx[k] == Some(k + 1)
            && t.fall_idx[k + 1] == Some(k + 2)
            && t.fall_idx[k + 2] == Some(k + 3)
            && (linear || (!joins[k + 1] && !joins[k + 2] && !joins[k + 3]))
            && !publish_alt[k + 1]
            && !publish_alt[k + 2]
            && !publish_alt[k + 3]
            && t.leaf_entry_push[k + 1].is_none()
            && t.leaf_entry_push[k + 2].is_none()
            && t.leaf_entry_push[k + 3].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.inlined_ret[k + 2].is_none()
            && t.inlined_ret[k + 3].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && t.unsupported != Some(t.insns[k + 2].ip())
            && t.unsupported != Some(t.insns[k + 3].ip())
            && !live.as_ref().is_some_and(|l| {
                l.save_t0[k]
                    || l.save_t0[k + 1]
                    || l.save_t0[k + 2]
                    || l.save_t0[k + 3]
                    || l.cpsr_cf_needed[k + 2]
                    || (l.need_nzcv[k + 2] && l.nzcv_users[k + 2] > 1)
            })
            && (live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 3])
                & (t.meta[k + 2].flags_write as u32))
                == 0
            && emit::try_fuse_select_neg(
                &mut a,
                i,
                &t.insns[k + 1],
                &t.insns[k + 2],
                &t.insns[k + 3],
            )
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            cur_nzcv = None;
            let last = &t.insns[k + 3];
            aligned16_mask &= !(1u16 << i.op0_register().full_register().number());
            update_zext(&mut zext, last);
            for step in 0..=3 {
                mem_cache.update(&t.insns[k + step], false, false, false, &zext);
            }
            kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(i.op0_register()));
            for step in 1..=3 {
                let ni = &t.insns[k + step];
                offsets[k + step] = a.pos();
                guest_len += ni.len();
                match guest_ranges.last_mut() {
                    Some((ip, n)) if ip.wrapping_add(*n as u64) == ni.ip() => *n += ni.len(),
                    _ => guest_ranges.push((ni.ip(), ni.len())),
                }
            }
            k += 3;
            fall = Some(last.next_ip());
        } else if !no_fuse_peel
            && k + 1 < t.insns.len()
            && matches!(i.mnemonic(), Cdq | Cqo | Xor)
            && matches!(t.insns[k + 1].mnemonic(), Div | Idiv)
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && !live.as_ref().is_some_and(|l| l.save_t0[k] || l.save_t0[k + 1])
            && let Some(dw) = emit::try_fuse_div_prep(
                &mut a,
                i,
                &t.insns[k + 1],
                cfg.img_anchor,
                cold_divs,
            )
        {
            let next = &t.insns[k + 1];
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, next.ip(), next.len() as u8));
            }
            emitted_map = true;
            cur_nzcv = None;
            aligned16_mask &= !((1u16 << hex_state::RAX) | (1u16 << hex_state::RDX));
            let zw = if dw == 32 { 32 } else { 0 };
            zext[hex_state::RAX] = zw;
            zext[hex_state::RDX] = zw;
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(next, false, false, false, &zext);
            kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(iced_x86::Register::RAX));
            kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(iced_x86::Register::RDX));
            // `try_fuse_div_prep` writes `T2` (`x9`) -> clear any `ea_extra` slot on `x9`.
            for slot in &mut ea_extra {
                if slot.0 == 9 {
                    slot.1 = None;
                }
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += next.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                _ => guest_ranges.push((next.ip(), next.len())),
            }
            fall = Some(next.next_ip());
        } else if !no_fuse_peel
            && k + 1 < t.insns.len()
            && matches!(i.mnemonic(), Add | Sub)
            && t.insns[k + 1].mnemonic() == Movzx
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && emit::try_fuse_alu8_movzx(&mut a, i, &t.insns[k + 1], mask, need_nzcv)
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            cur_nzcv = None;
            let next = &t.insns[k + 1];
            aligned16_mask &= !(1u16 << next.op0_register().full_register().number());
            update_zext(&mut zext, next);
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(next, false, false, false, &zext);
            kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(next.op0_register()));
            k += 1;
            offsets[k] = a.pos();
            guest_len += next.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                _ => guest_ranges.push((next.ip(), next.len())),
            }
            fall = Some(next.next_ip());
        } else if !no_fuse_peel
            && k + 4 < t.insns.len()
            && i.mnemonic() == Xor
            && t.insns[k + 1].mnemonic() == Cmp
            && t.insns[k + 2].mnemonic() == Setae
            && t.insns[k + 3].mnemonic() == Sbb
            && t.insns[k + 4].mnemonic() == Add
            && t.fall_idx[k] == Some(k + 1)
            && t.fall_idx[k + 1] == Some(k + 2)
            && t.fall_idx[k + 2] == Some(k + 3)
            && t.fall_idx[k + 3] == Some(k + 4)
            && (linear || (!joins[k + 1] && !joins[k + 2] && !joins[k + 3] && !joins[k + 4]))
            && !publish_alt[k + 1]
            && !publish_alt[k + 2]
            && !publish_alt[k + 3]
            && !publish_alt[k + 4]
            && t.leaf_entry_push[k + 1].is_none()
            && t.leaf_entry_push[k + 2].is_none()
            && t.leaf_entry_push[k + 3].is_none()
            && t.leaf_entry_push[k + 4].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.inlined_ret[k + 2].is_none()
            && t.inlined_ret[k + 3].is_none()
            && t.inlined_ret[k + 4].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && t.unsupported != Some(t.insns[k + 2].ip())
            && t.unsupported != Some(t.insns[k + 3].ip())
            && t.unsupported != Some(t.insns[k + 4].ip())
            && !live.as_ref().is_some_and(|l| {
                l.save_t0[k]
                    || l.save_t0[k + 1]
                    || l.save_t0[k + 2]
                    || l.save_t0[k + 3]
                    || l.save_t0[k + 4]
                    || l.need_nzcv[k + 4]
                    || l.cpsr_cf_needed[k + 4]
            })
            && (live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 4])
                & (t.meta[k + 4].flags_write as u32))
                == 0
            && emit::try_fuse_carry_pair(
                &mut a,
                i,
                &t.insns[k + 1],
                &t.insns[k + 2],
                &t.insns[k + 3],
                &t.insns[k + 4],
            )
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            cur_nzcv = None;
            let d_num = i.op0_register().full_register().number();
            let t_num = t.insns[k + 3].op0_register().full_register().number();
            aligned16_mask &= !((1u16 << d_num) | (1u16 << t_num));
            zext[d_num] = 8;
            zext[t_num] = 16;
            for step in 0..=4 {
                mem_cache.update(&t.insns[k + step], false, false, false, &zext);
            }
            kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(i.op0_register()));
            kill_ea_reg(
                &mut ea_cache,
                &mut ea_extra,
                emit::gpr(t.insns[k + 3].op0_register()),
            );
            for step in 1..=4 {
                let ni = &t.insns[k + step];
                offsets[k + step] = a.pos();
                guest_len += ni.len();
                match guest_ranges.last_mut() {
                    Some((ip, n)) if ip.wrapping_add(*n as u64) == ni.ip() => *n += ni.len(),
                    _ => guest_ranges.push((ni.ip(), ni.len())),
                }
            }
            k += 4;
            fall = Some(t.insns[k].next_ip());
        } else if !no_fuse_peel
            && k + 2 < t.insns.len()
            && i.mnemonic() == Xor
            && matches!(t.insns[k + 1].mnemonic(), Cmp | Test)
            && t.fall_idx[k] == Some(k + 1)
            && t.fall_idx[k + 1] == Some(k + 2)
            && (linear || (!joins[k + 1] && !joins[k + 2]))
            && !publish_alt[k + 1]
            && !publish_alt[k + 2]
            && t.leaf_entry_push[k + 1].is_none()
            && t.leaf_entry_push[k + 2].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.inlined_ret[k + 2].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && t.unsupported != Some(t.insns[k + 2].ip())
            && !live.as_ref().is_some_and(|l| l.save_t0[k] || l.save_t0[k + 1] || l.save_t0[k + 2])
            && let Some(out) = emit::try_fuse_zero_set(
                &mut a,
                i,
                &t.insns[k + 1],
                &t.insns[k + 2],
                live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 2])
                    & (t.meta[k + 1].flags_write as u32),
            )
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            let mid = &t.insns[k + 1];
            let last = &t.insns[k + 2];
            zext[i.op0_register().full_register().number()] = 8;
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(last, false, false, false, &zext);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                i,
                false,
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            cur_nzcv = out.nzcv;
            k += 1;
            offsets[k] = a.pos();
            guest_len += mid.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == mid.ip() => *n += mid.len(),
                _ => guest_ranges.push((mid.ip(), mid.len())),
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += last.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == last.ip() => *n += last.len(),
                _ => guest_ranges.push((last.ip(), last.len())),
            }
            fall = Some(last.next_ip());
        } else if !no_fuse_peel
            && k + 2 < t.insns.len()
            && i.mnemonic() == Xor
            && t.insns[k + 1].mnemonic() == Test
            && t.fall_idx[k] == Some(k + 1)
            && t.fall_idx[k + 1] == Some(k + 2)
            && (linear || (!joins[k + 1] && !joins[k + 2]))
            && !publish_alt[k + 1]
            && !publish_alt[k + 2]
            && t.leaf_entry_push[k + 1].is_none()
            && t.leaf_entry_push[k + 2].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.inlined_ret[k + 2].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && t.unsupported != Some(t.insns[k + 2].ip())
            && !live.as_ref().is_some_and(|l| l.save_t0[k] || l.save_t0[k + 1] || l.save_t0[k + 2])
            && let Some(out) = emit::try_fuse_select_zero(
                &mut a,
                i,
                &t.insns[k + 1],
                &t.insns[k + 2],
                live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 2])
                    & (t.meta[k + 1].flags_write as u32),
                live.as_ref().is_some_and(|l| {
                    l.cpsr_cf_needed[k + 1] || (l.need_nzcv[k + 1] && l.nzcv_users[k + 1] > 1)
                }),
            )
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            let mid = &t.insns[k + 1];
            let last = &t.insns[k + 2];
            aligned16_mask &= !(1u16 << i.op0_register().full_register().number());
            update_zext(&mut zext, last);
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(mid, false, false, false, &zext);
            mem_cache.update(last, false, false, false, &zext);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                last,
                false,
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            cur_nzcv = out.nzcv;
            k += 1;
            offsets[k] = a.pos();
            guest_len += mid.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == mid.ip() => *n += mid.len(),
                _ => guest_ranges.push((mid.ip(), mid.len())),
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += last.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == last.ip() => *n += last.len(),
                _ => guest_ranges.push((last.ip(), last.len())),
            }
            fall = Some(last.next_ip());
        } else if !no_fuse_peel
            && k + 2 < t.insns.len()
            && ((i.mnemonic() == Mov && matches!(t.insns[k + 1].mnemonic(), Cmp | Test))
                || (matches!(i.mnemonic(), Cmp | Test) && t.insns[k + 1].mnemonic() == Mov))
            && t.fall_idx[k] == Some(k + 1)
            && t.fall_idx[k + 1] == Some(k + 2)
            && (linear || (!joins[k + 1] && !joins[k + 2]))
            && !publish_alt[k + 1]
            && !publish_alt[k + 2]
            && t.leaf_entry_push[k + 1].is_none()
            && t.leaf_entry_push[k + 2].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.inlined_ret[k + 2].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && t.unsupported != Some(t.insns[k + 2].ip())
            && !live.as_ref().is_some_and(|l| l.save_t0[k] || l.save_t0[k + 1] || l.save_t0[k + 2])
            && let Some(out) = emit::try_fuse_cmov_pred(
                &mut a,
                i,
                &t.insns[k + 1],
                &t.insns[k + 2],
                live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 2])
                    & {
                        let qi = if matches!(i.mnemonic(), Cmp | Test) { k } else { k + 1 };
                        t.meta[qi].flags_write as u32
                    },
            )
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            let mid = &t.insns[k + 1];
            let last = &t.insns[k + 2];
            update_zext(&mut zext, last);
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(mid, false, false, false, &zext);
            mem_cache.update(last, false, false, false, &zext);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                last,
                false,
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            cur_nzcv = out.nzcv;
            k += 1;
            offsets[k] = a.pos();
            guest_len += mid.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == mid.ip() => *n += mid.len(),
                _ => guest_ranges.push((mid.ip(), mid.len())),
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += last.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == last.ip() => *n += last.len(),
                _ => guest_ranges.push((last.ip(), last.len())),
            }
            fall = Some(last.next_ip());
        } else if cfg.has_crypto
            && k + 1 < t.insns.len()
            && let consumed @ 2.. = isa::try_fuse_aes_chain(
                &mut a,
                &t.insns,
                k,
                &t.fall_idx,
                |idx| {
                    (linear || !joins[idx])
                        && !publish_alt[idx]
                        && t.leaf_entry_push[idx].is_none()
                        && t.inlined_ret[idx].is_none()
                        && t.unsupported != Some(t.insns[idx].ip())
                },
                emit_ctx,
            )
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            for step in 1..consumed {
                let ni = &t.insns[k + step];
                offsets[k + step] = a.pos();
                guest_len += ni.len();
                match guest_ranges.last_mut() {
                    Some((ip, n)) if ip.wrapping_add(*n as u64) == ni.ip() => *n += ni.len(),
                    _ => guest_ranges.push((ni.ip(), ni.len())),
                }
            }
            let last = &t.insns[k + consumed - 1];
            k += consumed - 1;
            fall = Some(last.next_ip());
        } else if matches!(i.mnemonic(), Fld | Fadd | Fldcw)
            && (!order_this || x87::indexed(i))
            && recipe.op == FlagOp::None
            && !emit_ctx.save_t0
            && !(i.mnemonic() == Fld
                && x87::indexed(i)
                && t.insns
                    .get(k + 1)
                    .is_some_and(|next| x87::indexed(next) && is_unaligned(next.ip())))
            && let Some(window) = x87::window(
                &mut a,
                &t.insns[k..],
                |step| t.x87_op(k + step),
                |step| {
                    let idx = k + step;
                    let next = &t.insns[idx];
                    t.fall_idx[idx - 1] == Some(idx)
                        && (linear || !joins[idx])
                        && !publish_alt[idx]
                        && t.leaf_entry_push[idx].is_none()
                        && t.inlined_ret[idx].is_none()
                        && t.unsupported != Some(next.ip())
                        && (no_tso
                            || next.op0_kind() != OpKind::Memory
                            || x87::indexed(i) && x87::indexed(next)
                            || !rsp_escaped[idx] && is_rsp_private_mem(next))
                        && !live
                            .as_ref()
                            .is_some_and(|l| l.save_t0[idx] || l.fault_recipes[idx].op != FlagOp::None)
                },
                has_back_edge
                    && !has_xmm_remap
                    && !spec_fp_in_win.get(k).copied().unwrap_or(false)
                    && t.leaf_entry_push[k].is_none()
                    && t.inlined_ret[k].is_none(),
                grid_start == Some(k),
                emit::EmitCtx {
                    ea_extra_ok: false,
                    ..emit_ctx
                },
                insn_map,
                flag_recipes,
            )
        {
            let consumed = window.consumed;
            x87_repeat = window.repeat.map(|(tail, entry)| (k, k + tail, entry));
            cur_nzcv = None;
            emitted_map = true;
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.clear();
            t0_mem = None;
            prev_store = None;
            for step in 1..consumed {
                let ni = &t.insns[k + step];
                offsets[k + step] = a.pos();
                guest_len += ni.len();
                match guest_ranges.last_mut() {
                    Some((ip, n)) if ip.wrapping_add(*n as u64) == ni.ip() => *n += ni.len(),
                    _ => guest_ranges.push((ni.ip(), ni.len())),
                }
            }
            let last = &t.insns[k + consumed - 1];
            k += consumed - 1;
            fall = Some(last.next_ip());
        } else if x87::handles(i.mnemonic()) || handles_mmx(i) {
            let fx = matches!(i.mnemonic(), Fxsave | Fxsave64 | Fxrstor | Fxrstor64);
            if fx && has_xmm_remap {
                retry_no_remap = true;
                break;
            }
            let fop = if x87::records(i.mnemonic()) {
                t.x87_op(k)
            } else {
                0
            };
            x87::single(
                &mut a,
                i,
                emit::EmitCtx {
                    ea_extra_ok: false,
                    ..emit_ctx
                },
                fop,
            );
            // This path bypasses emit_insn. A previous PXOR cannot justify
            // clearing upper lanes after an MMX transfer or conversion.
            update_xmm_hi_zero(i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_alias(i, &mut xmm_alias);
            update_zext(&mut zext, i);
            if matches!(i.mnemonic(), Fxrstor | Fxrstor64) {
                emit::emit_sync_mxcsr_to_fpcr(&mut a);
                if !cfg.daz_active {
                    cold_daz_exits.push((a.tbnz(9, 6), i.next_ip()));
                }
            }
            cur_nzcv = None;
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.clear();
            t0_mem = None;
            prev_store = None;
        } else if !no_fuse_peel
            && !emit_ctx.fast_fp
            && matches!(i.mnemonic(), Addss | Subss | Addsd | Subsd | Mulss | Mulsd)
            && !emit_ctx.save_t0
            && let Some(extra) = x87::scalar_pair(
                &mut a,
                scalar_misses,
                &t.insns[k..],
                emit::EmitCtx {
                    ea_extra_ok: false,
                    ..emit_ctx
                },
                |step| {
                    let j = k + step;
                    t.fall_idx[j - 1] == Some(j)
                        && (linear || !joins[j])
                        && !publish_alt[j]
                        && spec_fp_end.get(j - 1).copied().flatten().is_none()
                        && spec_fp_start.get(j).copied().flatten().is_none()
                        && t.leaf_entry_push[j].is_none()
                        && t.inlined_ret[j].is_none()
                        && t.unsupported != Some(t.insns[j].ip())
                        && !live.as_ref().is_some_and(|l| l.save_t0[j])
                },
            )
        {
            // Register-only steps. Neither guard nor fallback reads guest
            // memory or changes integer flags, RSP or the cached address.
            insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            emitted_map = true;
            ea_extra = EA_EXTRA_EMPTY;
            update_xmm_hi_zero(i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_alias(i, &mut xmm_alias);
            for _ in 0..extra {
                k += 1;
                let next = &t.insns[k];
                update_xmm_hi_zero(next, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
                update_xmm_alias(next, &mut xmm_alias);
                offsets[k] = a.pos();
                guest_len += next.len();
                match guest_ranges.last_mut() {
                    Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                    _ => guest_ranges.push((next.ip(), next.len())),
                }
                fall = Some(next.next_ip());
            }
        } else if !no_fuse_peel
            && t.has_xmm
            && k + 1 < t.insns.len()
            && (emit_ctx.fast_fp || spec_fp_in_win.get(k).copied().unwrap_or(false))
            && spec_fp_end.get(k).copied().flatten().is_none()
            && (matches!(
                i.mnemonic(),
                Addss | Subss | Mulss | Divss | Addsd | Subsd | Mulsd | Divsd
            ) || (matches!(
                i.mnemonic(),
                Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu
            ) && i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && emit::xmm_host_num(i.op0_register().number(), xmm_remap).is_none()))
            && let consumed @ 2.. = emit::try_fuse_scalar_fp_chain(
                &mut a,
                &t.insns,
                k,
                &t.fall_idx,
                |idx| {
                    (linear || !joins[idx])
                        && !publish_alt[idx]
                        && (emit_ctx.fast_fp || spec_fp_in_win.get(idx).copied().unwrap_or(false))
                        && spec_fp_start.get(idx).copied().flatten().is_none()
                        && (idx == k || spec_fp_end.get(idx - 1).copied().flatten().is_none())
                        && t.leaf_entry_push[idx].is_none()
                        && t.inlined_ret[idx].is_none()
                        && t.unsupported != Some(t.insns[idx].ip())
                },
                emit_ctx,
            )
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            update_xmm_hi_zero(i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_alias(i, &mut xmm_alias);
            for step in 1..consumed {
                let ni = &t.insns[k + step];
                update_xmm_hi_zero(ni, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
                update_xmm_alias(ni, &mut xmm_alias);
                offsets[k + step] = a.pos();
                guest_len += ni.len();
                match guest_ranges.last_mut() {
                    Some((ip, n)) if ip.wrapping_add(*n as u64) == ni.ip() => *n += ni.len(),
                    _ => guest_ranges.push((ni.ip(), ni.len())),
                }
            }
            let db = 1u16 << i.op0_register().number();
            let last = &t.insns[k + consumed - 1];
            if emit::xmm_host_num(i.op0_register().number(), xmm_remap).is_none() {
                let is_lead_copy = matches!(
                    i.mnemonic(),
                    Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu
                );
                let src_bit = if is_lead_copy {
                    1u16 << i.op1_register().number()
                } else {
                    0
                };
                let hi_ok_64 = if is_lead_copy {
                    (emit_ctx.xmm_hi64_dead & db) != 0 || (emit_ctx.xmm_hi64_zero & src_bit) != 0
                } else {
                    (emit_ctx.xmm_hi64_clobber_ok & db) != 0
                };
                let hi_ok_96 = if is_lead_copy {
                    (emit_ctx.xmm_hi96_dead & db) != 0 || (emit_ctx.xmm_hi96_zero & src_bit) != 0
                } else {
                    (emit_ctx.xmm_hi96_clobber_ok & db) != 0
                };
                if matches!(last.mnemonic(), Addsd | Subsd | Mulsd | Divsd) && hi_ok_64 {
                    xmm_hi64_zero |= db;
                } else if matches!(last.mnemonic(), Addss | Subss | Mulss | Divss) && hi_ok_96 {
                    xmm_hi64_zero |= db;
                    xmm_hi96_zero |= db;
                }
            }
            k += consumed - 1;
            fall = Some(last.next_ip());
        } else if !no_fuse_peel
            && k + 2 < t.insns.len()
            && matches!(i.mnemonic(), Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu)
            && matches!(t.insns[k + 1].mnemonic(), Shufps | Shufpd)
            && matches!(t.insns[k + 2].mnemonic(), Mulps | Mulpd)
            && t.fall_idx[k] == Some(k + 1)
            && t.fall_idx[k + 1] == Some(k + 2)
            && (linear || (!joins[k + 1] && !joins[k + 2]))
            && !publish_alt[k + 1]
            && !publish_alt[k + 2]
            && spec_fp_end.get(k).copied().flatten().is_none()
            && spec_fp_end.get(k + 1).copied().flatten().is_none()
            && spec_fp_start.get(k + 1).copied().flatten().is_none()
            && spec_fp_start.get(k + 2).copied().flatten().is_none()
            && t.leaf_entry_push[k + 1].is_none()
            && t.leaf_entry_push[k + 2].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.inlined_ret[k + 2].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && t.unsupported != Some(t.insns[k + 2].ip())
            && {
                let mul_i = &t.insns[k + 2];
                let mul_ro = ro_load[k + 2];
                let mul_priv = !rsp_pub_escaped[k + 2] && is_rsp_private_mem(mul_i);
                let mul_order = !no_tso && !mul_ro && !mul_priv && !addr_dep_elided[k + 2];
                let ctx_mul = emit::EmitCtx {
                    order_memory: mul_order,
                    nan_payload_live: xmm_nan_live.get(k + 2).copied().unwrap_or(0xffff),
                    spec_fp: spec_fp_in_win.get(k + 2).copied().unwrap_or(false),
                    ..emit_ctx
                };
                let mul_nf = !can_fault(mul_i) || ro_safe[k + 2];
                simd::try_fuse_splat_mul(&mut a, Some(i), &t.insns[k + 1], mul_i, mul_nf, ctx_mul)
            }
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            let shuf_i = &t.insns[k + 1];
            let mul_i = &t.insns[k + 2];
            update_xmm_hi_zero(i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_hi_zero(shuf_i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_hi_zero(mul_i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_alias(i, &mut xmm_alias);
            update_xmm_alias(shuf_i, &mut xmm_alias);
            update_xmm_alias(mul_i, &mut xmm_alias);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                mul_i,
                !no_tso
                    && !ro_load[k + 2]
                    && !(!rsp_pub_escaped[k + 2] && is_rsp_private_mem(mul_i))
                    && !addr_dep_elided[k + 2],
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            k += 1;
            offsets[k] = a.pos();
            guest_len += shuf_i.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == shuf_i.ip() => *n += shuf_i.len(),
                _ => guest_ranges.push((shuf_i.ip(), shuf_i.len())),
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += mul_i.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == mul_i.ip() => *n += mul_i.len(),
                _ => guest_ranges.push((mul_i.ip(), mul_i.len())),
            }
            fall = Some(mul_i.next_ip());
        } else if !no_fuse_peel
            && k + 1 < t.insns.len()
            && matches!(i.mnemonic(), Shufps | Shufpd)
            && matches!(t.insns[k + 1].mnemonic(), Mulps | Mulpd)
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && spec_fp_end.get(k).copied().flatten().is_none()
            && spec_fp_start.get(k + 1).copied().flatten().is_none()
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && {
                let mul_i = &t.insns[k + 1];
                let mul_ro = ro_load[k + 1];
                let mul_priv = !rsp_pub_escaped[k + 1] && is_rsp_private_mem(mul_i);
                let mul_order = !no_tso && !mul_ro && !mul_priv && !addr_dep_elided[k + 1];
                let ctx_mul = emit::EmitCtx {
                    order_memory: mul_order,
                    nan_payload_live: xmm_nan_live.get(k + 1).copied().unwrap_or(0xffff),
                    spec_fp: spec_fp_in_win.get(k + 1).copied().unwrap_or(false),
                    ..emit_ctx
                };
                let mul_nf = !can_fault(mul_i) || ro_safe[k + 1];
                simd::try_fuse_splat_mul(&mut a, None, i, mul_i, mul_nf, ctx_mul)
            }
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            let mul_i = &t.insns[k + 1];
            update_xmm_hi_zero(i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_hi_zero(mul_i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_alias(i, &mut xmm_alias);
            update_xmm_alias(mul_i, &mut xmm_alias);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                mul_i,
                !no_tso
                    && !ro_load[k + 1]
                    && !(!rsp_pub_escaped[k + 1] && is_rsp_private_mem(mul_i))
                    && !addr_dep_elided[k + 1],
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            k += 1;
            offsets[k] = a.pos();
            guest_len += mul_i.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == mul_i.ip() => *n += mul_i.len(),
                _ => guest_ranges.push((mul_i.ip(), mul_i.len())),
            }
            fall = Some(mul_i.next_ip());
        } else if !no_fuse_peel
            && emit_ctx.fast_fp
            && k + 2 < t.insns.len()
            && matches!(i.mnemonic(), Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu)
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && i.op0_register().is_xmm()
            && i.op1_register().is_xmm()
            && i.op0_register() != i.op1_register()
            && emit::xmm_host(i.op0_register(), xmm_remap).is_some()
            && emit::xmm_host(i.op1_register(), xmm_remap).is_some()
            && t.fall_idx[k] == Some(k + 1)
            && t.fall_idx[k + 1] == Some(k + 2)
            && (linear || (!joins[k + 1] && !joins[k + 2]))
            && !publish_alt[k + 1]
            && !publish_alt[k + 2]
            && spec_fp_end[k].is_none()
            && spec_fp_end[k + 1].is_none()
            && spec_fp_start[k + 1].is_none()
            && spec_fp_start[k + 2].is_none()
            && t.leaf_entry_push[k + 1].is_none()
            && t.leaf_entry_push[k + 2].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.inlined_ret[k + 2].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && t.unsupported != Some(t.insns[k + 2].ip())
            && {
                // Dead XMM copy before an independent non-faulting scalar FP op and a full
                // splat `shufps d, s, 0x00/0x55/0xaa/0xff`: `d` is completely overwritten at `k+2`
                // using only `s`, and `k+1` cannot fault or observe `d`!
                let mid = &t.insns[k + 1];
                let sh = &t.insns[k + 2];
                let d_reg = i.op0_register();
                let s_reg = i.op1_register();
                matches!(mid.mnemonic(), Addss | Addsd | Subss | Subsd | Mulss | Mulsd)
                    && mid.op0_kind() == OpKind::Register
                    && mid.op1_kind() == OpKind::Register
                    && mid.op0_register().is_xmm()
                    && mid.op1_register().is_xmm()
                    && mid.op0_register() != d_reg
                    && mid.op1_register() != d_reg
                    && mid.op0_register() != s_reg
                    && sh.mnemonic() == Shufps
                    && sh.op0_kind() == OpKind::Register
                    && sh.op1_kind() == OpKind::Register
                    && sh.op0_register() == d_reg
                    && sh.op1_register() == s_reg
                    && matches!(sh.immediate8(), 0x00 | 0x55 | 0xaa | 0xff)
            }
        {
            // Elide dead `movaps d, s`! `xmm_alias` records `d == s` so `shufps` at `k+2` reads `s` directly.
            update_xmm_hi_zero(i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_alias(i, &mut xmm_alias);
        } else if !no_fuse_peel
            && k + 1 < t.insns.len()
            && matches!(
                i.mnemonic(),
                Movd | Movq | Movdqa | Movdqu | Movaps | Movapd | Movups | Movupd | Xorps | Xorpd | Pxor | Movlhps
            )
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && spec_fp_end.get(k).copied().flatten().is_none()
            && !handles_mmx(&t.insns[k + 1])
            && spec_fp_start.get(k + 1).copied().flatten().is_none()
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && {
                let next_i = &t.insns[k + 1];
                let mut h64_after_i0 = xmm_hi64_zero;
                let mut h96_after_i0 = xmm_hi96_zero;
                update_xmm_hi_zero(i, &mut h64_after_i0, &mut h96_after_i0);
                let next_ro = ro_load[k + 1];
                let next_priv = !rsp_pub_escaped[k + 1] && is_rsp_private_mem(next_i);
                let next_order = !no_tso && !next_ro && !next_priv && !addr_dep_elided[k + 1];
                let ctx1 = emit::EmitCtx {
                    order_memory: next_order,
                    nan_payload_live: xmm_nan_live.get(k + 1).copied().unwrap_or(0xffff),
                    xmm_hi64_clobber_ok: h64_after_i0 | !xmm_hi64_live.get(k + 1).copied().unwrap_or(0xffff),
                    xmm_hi96_clobber_ok: h96_after_i0 | !xmm_hi96_live.get(k + 1).copied().unwrap_or(0xffff),
                    xmm_hi64_dead: !xmm_hi64_live.get(k + 1).copied().unwrap_or(0xffff),
                    xmm_hi96_dead: !xmm_hi96_live.get(k + 1).copied().unwrap_or(0xffff),
                    xmm_hi64_zero: h64_after_i0,
                    xmm_hi96_zero: h96_after_i0,
                    spec_fp: spec_fp_in_win.get(k + 1).copied().unwrap_or(false),
                    ..emit_ctx
                };
                let i1_nf = !can_fault(next_i) || ro_safe[k + 1];
                emit::try_fuse_simd_pair(&mut a, i, next_i, ctx1, i1_nf, scalar_misses)
            }
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
                if recipe.op != FlagOp::None && can_fault(i) {
                    flag_recipes.push(((start * 4) as u32, recipe));
                }
            }
            emitted_map = true;
            let next = &t.insns[k + 1];
            update_xmm_hi_zero(i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_hi_zero(next, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_alias(i, &mut xmm_alias);
            update_xmm_alias(next, &mut xmm_alias);
            if next.op0_kind() == OpKind::Register && next.op0_register().is_xmm() {
                let db = 1u16 << next.op0_register().number();
                if matches!(next.mnemonic(), Addsd | Subsd | Mulsd | Divsd | Sqrtsd | Cvtsi2sd) {
                    xmm_hi64_zero |= db;
                } else if matches!(
                    next.mnemonic(),
                    Addss | Subss | Mulss | Divss | Sqrtss | Cvtsi2ss
                ) {
                    xmm_hi64_zero |= db;
                    xmm_hi96_zero |= db;
                }
            }
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                next,
                !no_tso
                    && !ro_load[k + 1]
                    && !(!rsp_pub_escaped[k + 1] && is_rsp_private_mem(next))
                    && !addr_dep_elided[k + 1],
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            k += 1;
            offsets[k] = a.pos();
            guest_len += next.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                _ => guest_ranges.push((next.ip(), next.len())),
            }
            fall = Some(next.next_ip());
        } else if !no_fuse_peel
            && k + 1 < t.insns.len()
            && matches!(i.mnemonic(), Shl | Sal | Shr | Sar | Ror | Rol)
            && matches!(t.insns[k + 1].mnemonic(), And | Or | Xor)
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && mask == 0
            && !need_nzcv
            && !live.as_ref().is_some_and(|l| l.save_t0[k] || l.save_t0[k + 1])
            && let Some(out) = emit::try_fuse_shift_logic(
                &mut a,
                i,
                &t.insns[k + 1],
                live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 1])
                    & (t.meta[k + 1].flags_write as u32),
                live.as_ref().is_some_and(|l| l.need_nzcv[k + 1]),
            )
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            let next = &t.insns[k + 1];
            aligned16_mask &= !(1u16 << next.op0_register().full_register().number());
            update_zext(&mut zext, next);
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(next, false, false, false, &zext);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                next,
                false,
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            if let Some(nz) = out.nzcv {
                cur_nzcv = Some(nz);
            } else if !out.preserved_nzcv || t.meta[k + 1].flags_write != 0 {
                cur_nzcv = None;
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += next.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                _ => guest_ranges.push((next.ip(), next.len())),
            }
            fall = Some(next.next_ip());
        } else if !no_fuse_peel
            && k + 1 < t.insns.len()
            && i.mnemonic() == Lea
            && matches!(t.insns[k + 1].mnemonic(), Inc | Dec)
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && !live.as_ref().is_some_and(|l| l.save_t0[k + 1])
            && (live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 1])
                & (t.meta[k + 1].flags_write as u32))
                == 0
            && !live.as_ref().is_some_and(|l| l.need_nzcv[k + 1])
            && emit::try_fuse_lea_inc_dec(&mut a, i, &t.insns[k + 1], emit_ctx)
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            }
            emitted_map = true;
            cur_nzcv = None;
            let next = &t.insns[k + 1];
            aligned16_mask &= !(1u16 << next.op0_register().full_register().number());
            update_zext(&mut zext, next);
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(next, false, false, false, &zext);
            kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(next.op0_register()));
            k += 1;
            offsets[k] = a.pos();
            guest_len += next.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                _ => guest_ranges.push((next.ip(), next.len())),
            }
            fall = Some(next.next_ip());
        } else if k + 1 < t.insns.len()
            && matches!(i.mnemonic(), Shl | Sal | Shr | Sar | Ror | Rol)
            && t.insns[k + 1].mnemonic() == Not
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && mask == 0
            && !need_nzcv
            && emit::try_fuse_shift_not(&mut a, i, &t.insns[k + 1])
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
                if recipe.op != FlagOp::None && can_fault(i) {
                    flag_recipes.push(((start * 4) as u32, recipe));
                }
            }
            emitted_map = true;
            cur_nzcv = None;
            let next = &t.insns[k + 1];
            aligned16_mask &= !(1u16 << next.op0_register().full_register().number());
            update_zext(&mut zext, next);
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(next, false, false, false, &zext);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                next,
                false,
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            k += 1;
            offsets[k] = a.pos();
            guest_len += next.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                _ => guest_ranges.push((next.ip(), next.len())),
            }
            fall = Some(next.next_ip());
        } else if k + 1 < t.insns.len()
            && i.mnemonic() == Not
            && t.insns[k + 1].mnemonic() == Sar
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && !live.as_ref().is_some_and(|l| l.save_t0[k + 1])
            && (live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 1])
                & (t.meta[k + 1].flags_write as u32))
                == 0
            && !live.as_ref().is_some_and(|l| l.need_nzcv[k + 1])
            && emit::try_fuse_not_sar(&mut a, i, &t.insns[k + 1])
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
                if recipe.op != FlagOp::None && can_fault(i) {
                    flag_recipes.push(((start * 4) as u32, recipe));
                }
            }
            emitted_map = true;
            cur_nzcv = None;
            let next = &t.insns[k + 1];
            aligned16_mask &= !(1u16 << next.op0_register().full_register().number());
            update_zext(&mut zext, next);
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(next, false, false, false, &zext);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                next,
                false,
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            k += 1;
            offsets[k] = a.pos();
            guest_len += next.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                _ => guest_ranges.push((next.ip(), next.len())),
            }
            fall = Some(next.next_ip());
        } else if !no_fuse_peel
            && k + 2 < t.insns.len()
            && i.mnemonic() == Mov
            && t.insns[k + 1].mnemonic() == Not
            && t.insns[k + 2].mnemonic() == Sar
            && t.fall_idx[k] == Some(k + 1)
            && t.fall_idx[k + 1] == Some(k + 2)
            && (linear || (!joins[k + 1] && !joins[k + 2]))
            && !publish_alt[k + 1]
            && !publish_alt[k + 2]
            && t.leaf_entry_push[k + 1].is_none()
            && t.leaf_entry_push[k + 2].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.inlined_ret[k + 2].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && t.unsupported != Some(t.insns[k + 2].ip())
            && !live.as_ref().is_some_and(|l| l.save_t0[k + 2] || l.need_nzcv[k + 2])
            && (live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 2])
                & (t.meta[k + 2].flags_write as u32))
                == 0
            && emit::try_fuse_mov_not_sar(&mut a, i, &t.insns[k + 1], &t.insns[k + 2])
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
                if recipe.op != FlagOp::None && can_fault(i) {
                    flag_recipes.push(((start * 4) as u32, recipe));
                }
            }
            emitted_map = true;
            cur_nzcv = None;
            let mid = &t.insns[k + 1];
            let last = &t.insns[k + 2];
            update_zext(&mut zext, last);
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(mid, false, false, false, &zext);
            mem_cache.update(last, false, false, false, &zext);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                last,
                false,
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            k += 1;
            offsets[k] = a.pos();
            guest_len += mid.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == mid.ip() => *n += mid.len(),
                _ => guest_ranges.push((mid.ip(), mid.len())),
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += last.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == last.ip() => *n += last.len(),
                _ => guest_ranges.push((last.ip(), last.len())),
            }
            fall = Some(last.next_ip());
        } else if !no_fuse_peel
            && k + 1 < t.insns.len()
            && i.mnemonic() == Mov
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && let Some(out) = emit::try_fuse_mov_op(
                &mut a,
                i,
                &t.insns[k + 1],
                live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 1])
                    & (t.meta[k + 1].flags_write as u32),
                live.as_ref().is_some_and(|l| l.need_nzcv[k + 1]),
                live.as_ref().is_some_and(|l| l.save_t0[k + 1]),
            )
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
                if recipe.op != FlagOp::None && can_fault(i) {
                    flag_recipes.push(((start * 4) as u32, recipe));
                }
            }
            emitted_map = true;
            let next = &t.insns[k + 1];
            aligned16_mask &= !(1u16 << next.op0_register().full_register().number());
            update_zext(&mut zext, next);
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(next, false, false, false, &zext);
            update_ea_cache(
                &mut ea_cache,
                &mut ea_extra,
                next,
                false,
                use_lrcpc,
                use_lrcpc2,
                cfg.img_anchor,
                &a.code[start..],
            );
            if let Some(nz) = out.nzcv {
                cur_nzcv = Some(nz);
            } else if !out.preserved_nzcv || t.meta[k + 1].flags_write != 0 {
                cur_nzcv = None;
            }
            k += 1;
            offsets[k] = a.pos();
            guest_len += next.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                _ => guest_ranges.push((next.ip(), next.len())),
            }
            fall = Some(next.next_ip());
        } else if k + 1 < t.insns.len()
            && i.mnemonic() == Shr
            && t.insns[k + 1].mnemonic() == And
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && !live.as_ref().is_some_and(|l| l.save_t0[k] || l.save_t0[k + 1])
            && let Some(out_zext_w) = emit::try_fuse_shift_and(
                &mut a,
                i,
                &t.insns[k + 1],
                live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 1])
                    & (t.meta[k + 1].flags_write as u32),
                live.as_ref().is_some_and(|l| l.need_nzcv[k + 1]),
            )
        {
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
                if recipe.op != FlagOp::None && can_fault(i) {
                    flag_recipes.push(((start * 4) as u32, recipe));
                }
            }
            emitted_map = true;
            let next = &t.insns[k + 1];
            let d_idx = i.op0_register().full_register().number();
            zext[d_idx] = out_zext_w;
            mem_cache.update(next, false, false, false, &zext);
            kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(i.op0_register()));
            k += 1;
            offsets[k] = a.pos();
            guest_len += next.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                _ => guest_ranges.push((next.ip(), next.len())),
            }
            fall = Some(next.next_ip());
        } else if !addr_dep_anchor[k]
            && let Some((tb, td, tw)) = prev_t0_mem
            && matches!(i.mnemonic(), Mov | Movzx)
            && !i.has_lock_prefix()
            && i.segment_prefix() == iced_x86::Register::None
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Memory
            && i.memory_base().is_gpr64()
            && i.memory_index() == iced_x86::Register::None
            && i.memory_base().full_register().number() as u8 == tb
            && i.memory_displacement64() as i64 == td as i64
            && i.op0_register().is_gpr()
            && !matches!(
                i.op0_register(),
                iced_x86::Register::AH
                    | iced_x86::Register::BH
                    | iced_x86::Register::CH
                    | iced_x86::Register::DH
            )
            && (if i.mnemonic() == Movzx {
                hex_spell::width(i, 1)
            } else {
                hex_spell::width(i, 0)
            }) as u8
                == tw
            && (i.mnemonic() == Mov || hex_spell::width(i, 0) >= 32)
        {
            // Forward `T0` (`x6`, already zero-extended by Pattern 2 `CMP [base+disp], 0; JE/JNE`)!
            let dst_w = hex_spell::width(i, 0);
            let d = V2_GPRS[i.op0_register().full_register().number()] as u32;
            if dst_w == 64 {
                a.mov(d, 6);
            } else if dst_w >= 32 {
                a.op(0x2a000000, d, ZR, 6); // mov wd, w6 (zero-extends!)
            } else {
                a.insert(d, 6, 0, dst_w);
            }
            update_zext(&mut zext, i);
            mem_cache.update(i, is_priv_stack, is_ro_load, true, &zext);
            kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(i.op0_register()));
        } else if !no_fuse_peel
            && i.mnemonic() == Shufps
            && k >= 2
            && (k - 1..=k).all(|j| {
                t.fall_idx[j - 1] == Some(j)
                    && (linear || !joins[j])
                    && !publish_alt[j]
                    && t.leaf_entry_push[j].is_none()
                    && t.inlined_ret[j].is_none()
            })
            && {
                // A scheduled scalar instruction can separate a full
                // copy from a broadcast. Keep the copy at its original
                // location and reuse the single DUP if both operands
                // still have identical bits at the shuffle.
                let copy = &t.insns[k - 2];
                let mid = &t.insns[k - 1];
                matches!(mid.mnemonic(), Addss | Addsd | Subss | Subsd | Mulss | Mulsd)
                    && mid.op1_kind() == OpKind::Register
                    && mid.op0_register() != copy.op0_register()
                    && mid.op0_register() != copy.op1_register()
                    && emit::try_fuse_simd_pair(&mut a, copy, i, emit_ctx, true, scalar_misses)
            }
        {
            update_xmm_hi_zero(i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_alias(i, &mut xmm_alias);
        } else if !addr_dep_anchor[k] && !rsp_escaped[k] && mem_cache.try_forward(&mut a, i) {
            update_zext(&mut zext, i);
            mem_cache.update(i, is_priv_stack, is_ro_load, true, &zext);
            kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(i.op0_register()));
        } else if !addr_dep_anchor[k]
            && let Some(ps) = cur_prev_store
            && !i.has_lock_prefix()
            && i.segment_prefix() == iced_x86::Register::None
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Memory
            && i.memory_base().is_gpr64()
            && i.memory_index() == iced_x86::Register::None
            && i.memory_base().full_register().number() as u8 == ps.base
            && i.memory_displacement64() as i64 == ps.disp as i64
            && {
                let mut fwd_ok = false;
                if !ps.is_xmm
                    && matches!(i.mnemonic(), Mov | Movzx)
                    && i.op0_register().is_gpr()
                    && !matches!(
                        i.op0_register(),
                        iced_x86::Register::AH
                            | iced_x86::Register::BH
                            | iced_x86::Register::CH
                            | iced_x86::Register::DH
                    )
                {
                    let dst_w = hex_spell::width(i, 0);
                    let mem_w = if i.mnemonic() == Movzx {
                        hex_spell::width(i, 1)
                    } else {
                        dst_w
                    };
                    if mem_w as u8 == ps.width && (i.mnemonic() == Mov || dst_w >= 32) {
                        let d = V2_GPRS[i.op0_register().full_register().number()] as u32;
                        let s = V2_GPRS[ps.src as usize] as u32;
                        match i.mnemonic() {
                            Mov if dst_w == 64 => {
                                if d != s {
                                    a.mov(d, s);
                                }
                                fwd_ok = true;
                            }
                            Mov if dst_w == 32 => {
                                if d != s || !ps.zext {
                                    a.op(0x2a000000, d, ZR, s);
                                }
                                fwd_ok = true;
                            }
                            Movzx if dst_w >= 32 => {
                                if ps.zext {
                                    if d != s {
                                        a.op(0x2a000000, d, ZR, s);
                                    }
                                } else {
                                    a.bits(d, s, 0, mem_w);
                                }
                                fwd_ok = true;
                            }
                            Mov if matches!(dst_w, 8 | 16) => {
                                if d != s {
                                    a.insert(d, s, 0, dst_w);
                                }
                                fwd_ok = true;
                            }
                            _ => {}
                        }
                    }
                } else if ps.is_xmm
                    && ps.width == 128
                    && matches!(
                        i.mnemonic(),
                        Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu
                    )
                    && i.op0_register().is_xmm()
                    && (!matches!(i.mnemonic(), Movaps | Movapd | Movdqa) || ps.aligned16)
                {
                    let dn = i.op0_register().number();
                    if dn as u8 == ps.src {
                        fwd_ok = true; // Exact self-reload of just-stored XMM: 0 instructions!
                    } else if let (Some(vd), Some(vs)) = (
                        emit::xmm_host_num(dn, xmm_remap),
                        emit::xmm_host_num(ps.src as usize, xmm_remap),
                    ) {
                        a.emit(0x4ea0_1c00 | (vs << 16) | (vs << 5) | vd);
                        fwd_ok = true;
                    }
                }
                fwd_ok
            }
        {
            update_zext(&mut zext, i);
            update_xmm_hi_zero(i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
            update_xmm_alias(i, &mut xmm_alias);
            mem_cache.update(i, is_priv_stack, is_ro_load, true, &zext);
            if i.op0_register().is_gpr() {
                kill_ea_reg(&mut ea_cache, &mut ea_extra, emit::gpr(i.op0_register()));
            }
        } else {
            let out = emit::emit_insn(
                &mut a,
                i,
                mask,
                live_out,
                need_nzcv,
                cur_nzcv,
                live.as_ref().and_then(|l| l.cf_known[k]),
                emit_ctx,
                &zext,
                cold_traps,
                cold_divs,
                cold_fp_nans,
                scalar_misses,
                cold_fp_cmps,
                cold_fp_cvts,
                cold_fp_daz,
            );
            if out.handled {
                if matches!(
                    i.mnemonic(),
                    Ldmxcsr | Vldmxcsr | Fxrstor | Fxrstor64 | Xrstor | Xrstor64
                ) && !cfg.daz_active
                {
                    a.ldr_uimm(9, 17, hex_state::offsets::MXCSR, 32);
                    cold_daz_exits.push((a.tbnz(9, 6), i.next_ip()));
                }
                update_zext(&mut zext, i);
                update_xmm_hi_zero(i, &mut xmm_hi64_zero, &mut xmm_hi96_zero);
                update_xmm_alias(i, &mut xmm_alias);
                if i.op0_kind() == OpKind::Register && i.op0_register().is_xmm() {
                    let dn = i.op0_register().number();
                    if emit::xmm_host_num(dn, xmm_remap).is_some() {
                        let db = 1u16 << dn;
                        if matches!(
                            i.mnemonic(),
                            Addsd | Subsd | Mulsd | Divsd | Sqrtsd | Minsd | Maxsd | Cvtsi2sd | Cvtss2sd
                        ) && (emit_ctx.xmm_hi64_clobber_ok & db) != 0
                        {
                            xmm_hi64_zero |= db;
                        } else if matches!(
                            i.mnemonic(),
                            Addss | Subss | Mulss | Divss | Sqrtss | Minss | Maxss | Cvtsi2ss | Cvtsd2ss
                        ) && (emit_ctx.xmm_hi96_clobber_ok & db) != 0
                        {
                            xmm_hi64_zero |= db;
                            xmm_hi96_zero |= db;
                        }
                    }
                }
                mem_cache.update(i, is_priv_stack, is_ro_load, false, &zext);
                handled_t3_update = true;
                if mem_cache.has_t3() && a.code[start..].iter().any(|&w| arm64_may_write_gpr(w, 10)) {
                    mem_cache.kill_reg(16);
                }
                // Record private-stack 32/64-bit RMW result left in host scratch `T3` (`x10`)
                // so an immediately following load/ALU from the same `[rsp+disp]` skips the STLF stall!
                if is_priv_stack
                    && mask == 0
                    && !i.has_lock_prefix()
                    && matches!(i.mnemonic(), Add | Sub | And | Or | Xor)
                    && i.op0_kind() == OpKind::Memory
                    && i.segment_prefix() == iced_x86::Register::None
                    && i.memory_base() == iced_x86::Register::RSP
                    && i.memory_index() == iced_x86::Register::None
                {
                    let w = hex_spell::width(i, 0);
                    let disp64 = i.memory_displacement64() as i64;
                    if matches!(w, 32 | 64)
                        && (i32::MIN as i64..=i32::MAX as i64).contains(&disp64)
                    {
                        mem_cache.kill_reg(16);
                        mem_cache.record(
                            hex_state::RSP as u8,
                            disp64 as i32,
                            w as u8,
                            16,
                            true,
                            true,
                        );
                    }
                }
                // Record clean 1-instruction store-buffer forwarding state (`MOV/MOVAPS [base+disp], reg`).
                if !i.has_lock_prefix()
                    && i.op0_kind() == OpKind::Memory
                    && i.op1_kind() == OpKind::Register
                    && i.segment_prefix() == iced_x86::Register::None
                    && i.memory_base().is_gpr64()
                    && i.memory_index() == iced_x86::Register::None
                {
                    let disp64 = i.memory_displacement64() as i64;
                    if (i32::MIN as i64..=i32::MAX as i64).contains(&disp64) {
                        let base = i.memory_base().full_register().number() as u8;
                        if i.mnemonic() == Mov
                            && i.op1_register().is_gpr()
                            && !matches!(
                                i.op1_register(),
                                iced_x86::Register::AH
                                    | iced_x86::Register::BH
                                    | iced_x86::Register::CH
                                    | iced_x86::Register::DH
                            )
                        {
                            let w = hex_spell::width(i, 0);
                            if matches!(w, 8 | 16 | 32 | 64) {
                                let src = i.op1_register().full_register().number() as u8;
                                let src_zext = w == 64
                                    || (zext[src as usize] > 0 && zext[src as usize] <= w as u8);
                                prev_store = Some(PrevStore {
                                    base,
                                    disp: disp64 as i32,
                                    width: w as u8,
                                    is_xmm: false,
                                    src,
                                    zext: src_zext,
                                    aligned16: false,
                                });
                            }
                        } else if matches!(
                            i.mnemonic(),
                            Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu
                        ) && i.op1_register().is_xmm()
                        {
                            let aligned16 = matches!(i.mnemonic(), Movaps | Movapd | Movdqa)
                                || ((aligned16_mask & (1u16 << base)) != 0 && (disp64 & 15) == 0);
                            prev_store = Some(PrevStore {
                                base,
                                disp: disp64 as i32,
                                width: 128,
                                is_xmm: true,
                                src: i.op1_register().number() as u8,
                                zext: false,
                                aligned16,
                            });
                        }
                    }
                }
                update_ea_cache(
                    &mut ea_cache,
                    &mut ea_extra,
                    i,
                    order_this,
                    use_lrcpc,
                    use_lrcpc2,
                    cfg.img_anchor,
                    &a.code[start..],
                );
                handled_lazy_update = true;
                if out.lazy_cleared {
                    lazy_clear = true;
                } else if writes_k != 0
                    || matches!(i.mnemonic(), Call | Ret | Syscall | Sysret | Int | Int3)
                {
                    lazy_clear = false;
                }
                if let Some(nz) = out.nzcv {
                    cur_nzcv = Some(nz);
                } else if !out.preserved_nzcv || writes_k != 0 {
                    cur_nzcv = None;
                }
            } else {
                // Ironclad `xmm_remap` soundness guard: `hex_spell` reads/writes architectural
                // `xmm0..15` directly and cannot see remapped host slots. If ANY instruction
                // unexpectedly falls back to `hex_spell` while `has_xmm_remap` is active, restart
                // emission cleanly with `xmm_remap = [0xff, 0xff]`!
                if has_xmm_remap {
                    retry_no_remap = true;
                    break;
                }
                cur_nzcv = None;
                lazy_clear = false;
                zext = [0u8; 16];
                xmm_hi64_zero = 0;
                xmm_hi96_zero = 0;
                xmm_all_zero = 0;
                v14_spilled = None;
                xmm_alias = [0xffu8; 16];
                ea_cache = emit::EaCache::None;
                ea_extra = EA_EXTRA_EMPTY;
                mem_cache.clear();
                let reads_flags = (i.rflags_read() & liveness::ALL) != 0
                    || matches!(i.mnemonic(), Pushf | Pushfd | Pushfq | Lahf | Sahf);
                let writes_f = writes_k;
                let kills_f = liveness::kills(i);
                let partial_flag_write = writes_f != 0 && kills_f != liveness::ALL;
                v.code.clear();
                v.order_memory = order_this;
                v.skip_flags = cfg.dead_flags && mask == 0 && !need_nzcv && !i.is_string_instruction();
                let flushed = reads_flags
                    || (partial_flag_write
                        && (liveness::may_fault(i)
                            || (live_out & (liveness::ALL & !kills_f)) != 0));
                if flushed {
                    emit::emit_flush_lazy(&mut a);
                }
                if matches!(i.mnemonic(), Stmxcsr | Vstmxcsr | Fxsave | Fxsave64 | Xsave | Xsave64 | Xsaveopt | Xsaveopt64 | Xsavec | Xsavec64) {
                    emit::emit_sync_fpsr_to_mxcsr(&mut a);
                }
                let end = v.lift(i).expect("preflighted");
                lower::emit(&mut a, &v.code, end.is_some());
                if matches!(i.mnemonic(), Ldmxcsr | Vldmxcsr | Fxrstor | Fxrstor64 | Xrstor | Xrstor64) {
                    emit::emit_sync_mxcsr_to_fpcr(&mut a);
                    if !cfg.daz_active {
                        cold_daz_exits.push((a.tbnz(9, 6), i.next_ip()));
                    }
                }
                if cfg.img_anchor != 0 && end.is_none() {
                    a.ldur(11, 16, hex_state::lazy_flags::ANCHOR_OFF, 64);
                }
                if (!v.skip_flags && !flushed && writes_f != 0)
                    || matches!(i.mnemonic(), Popf | Popfd | Popfq)
                {
                    emit::emit_clear_lazy(&mut a);
                }
                if let Some((kind, aux)) = end {
                    exit_kind = kind;
                    exit(&mut a, kind, aux, ibc, &mut cold_ibc);
                    fall = None;
                }
            }
        }
        if !emitted_map && a.pos() != start {
            insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
            if recipe.op != FlagOp::None && can_fault(i) {
                flag_recipes.push(((start * 4) as u32, recipe));
            }
        }
        if (
            cold_fp_nans.len(),
            cold_fp_cvts.len(),
            scalar_misses.len(),
            cold_fp_cmps.len(),
            cold_fp_daz.len(),
        ) != cold_resume_before
        {
            v14_spilled = None;
        } else {
            simd::update_v14_spilled(
                &mut v14_spilled,
                &a.code[start..],
                t.insns[k].is_jcc_short_or_near() || cold_traps.len() != cold_traps_before,
            );
        }
        for step in k_start..=k {
            update_xmm_all_zero(&t.insns[step], &mut xmm_all_zero);
        }
        // Track proven 16-byte aligned GPRs so consecutive `movaps/movapd/movdqa [rsp+16*k]`
        // only emit a single `tst reg, #15; b.ne` check instead of 10 in a row!
        if matches!(i.mnemonic(), Movaps | Movapd | Movdqa)
            && i.segment_prefix() == iced_x86::Register::None
            && i.memory_base().is_gpr64()
            && i.memory_index() == iced_x86::Register::None
            && (i.memory_displacement64() & 15) == 0
        {
            aligned16_mask |= 1u16 << i.memory_base().full_register().number();
        } else if matches!(i.mnemonic(), Call | Ret | Jmp | Leave | Enter)
            || i.is_string_instruction()
        {
            aligned16_mask = 0;
        } else if matches!(i.mnemonic(), Add | Sub)
            && i.op0_kind() == OpKind::Register
            && i.op0_register().is_gpr64()
            && let Ok(imm) = i.try_immediate(1)
        {
            if (imm & 15) != 0 {
                aligned16_mask &= !(1u16 << i.op0_register().full_register().number());
            }
        } else if i.is_stack_instruction() {
            aligned16_mask &= !(1u16 << hex_state::RSP);
        } else if i.op0_kind() == OpKind::Register
            && i.op0_register().is_gpr()
            && !matches!(i.mnemonic(), Cmp | Test | Bt)
        {
            aligned16_mask &= !(1u16 << i.op0_register().full_register().number());
        }
        if !handled_t3_update
            && mem_cache.has_t3()
            && a.code[start..].iter().any(|&w| arm64_may_write_gpr(w, 10))
        {
            mem_cache.kill_reg(16);
        }
        // `ScalarMiss::emit` cold paths write T2 (`x9`, clobbering `ea_extra[1]`) and
        // T3 (`x10`, clobbering `mem_cache` T3 forwarding) off the hot path before resuming.
        if scalar_misses.len() > scalar_misses_before {
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.kill_reg(16);
        }
        if !handled_lazy_update && lazy_clear {
            for j in k_start..=k {
                let ji = &t.insns[j];
                let wj = t.meta[j].flags_write;
                if wj != 0
                    || matches!(
                        ji.mnemonic(),
                        Call | Ret | Syscall | Sysret | Int | Int3
                    )
                    || ji.is_jcc_short_or_near()
                    || ji.is_jmp_short_or_near()
                {
                    lazy_clear = false;
                    break;
                }
            }
        }
        if !linear && !i.is_jmp_short_or_near() {
            out_zext[k] = zext;
            out_nzcv[k] = cur_nzcv;
        }
        if let Some(end) = spec_fp_end.get(k).copied().flatten() {
            let nan_start = a.pos();
            // `emit_fp_nan_checks` may clobber `v14` even when `clobbered_nzcv` is false (4xf32 path).
            v14_spilled = None;
            // Keep the original NZCV liveness contract on both paths.
            let deferred = scalar_misses
                .last_mut()
                .is_some_and(|miss| miss.defer_nan(a.pos(), k, end, xmm_remap));
            if deferred || emit_fp_nan_checks(&mut a, end, xmm_remap, &mut cold_fp_deopts) {
                cur_nzcv = None;
                if !linear && !i.is_jmp_short_or_near() {
                    out_nzcv[k] = None;
                }
                if mem_cache.has_t3()
                    && a.code[nan_start..].iter().any(|&w| arm64_may_write_gpr(w, 10))
                {
                    mem_cache.kill_reg(16);
                }
            }
        }
        if pfl_phase == 1
            && let Some(ref pg) = pf_gpr
            && (a.code[start..].iter().any(|&w| {
                pg.slots
                    .as_slice()
                    .iter()
                    .any(|s| arm64_may_write_gpr(w, s.s_reg as u32))
            }) || cold_traps.len() > pfl_phase1_traps
                || cold_daz_exits.len() > pfl_phase1_daz
                || cold_fp_nans.len() > pf_gpr_phase1_fp_nans
                || scalar_misses.len() > pf_gpr_phase1_scalar_misses
                || cold_fp_cmps.len() > pf_gpr_phase1_fp_cmps
                || cold_fp_cvts.len() > pf_gpr_phase1_fp_cvts
                || cold_fp_daz.len() > pf_gpr_phase1_fp_daz
                || cold_divs.len() > pf_gpr_phase1_divs)
        {
            retry_no_pf_gpr = true;
            break;
        }
        if let Some(next_ip) = fall {
            if t.fall_idx[k] != Some(k + 1) {
                if let Some(j) = t.fall_idx[k] {
                    branches.push((a.b_uncond(), j));
                } else {
                    if let Some(ref lp) = aes_2x_loop
                        && k == lp.tail_jcc
                        && let Some(done_br) = aes_2x_done.take()
                    {
                        a.patch(done_br);
                    }
                    if pfl_phase == 1
                        && let Some(ref p) = pfl
                    {
                        // Restore deferred steady-state XMM reloads once on loop exit!
                        for &(xn, disp) in p.exit_reloads.as_slice() {
                            if let Some(v) = emit::xmm_host_num(xn as usize, xmm_remap) {
                                a.vldr_uimm(v, 15, disp as usize, 128);
                            } else {
                                a.vldr_uimm(14, 15, disp as usize, 128);
                                a.vstr_uimm(14, 17, hex_state::offsets::xmm(xn as usize), 128);
                            }
                        }
                    }
                    if pfl_phase == 1
                        && let Some(ref pg) = pf_gpr
                    {
                        // Spill dirty promoted scalar GPR slots back to `[rsp+disp]` once on exit!
                        for s in pg.slots.as_slice() {
                            if s.dirty {
                                a.str_uimm(s.s_reg as u32, 15, s.disp as usize, s.width as u32);
                            }
                        }
                    }
                    if has_xmm_remap {
                        emit_xmm_remap_exit(&mut a, xmm_remap);
                    }
                    link(
                        &mut a,
                        link_sites,
                        &mut cold_links,
                        next_ip,
                        false,
                        false,
                    );
                }
                cur_nzcv = None;
                lazy_clear = false;
            }
        }
        if let Some(ref p) = pfl
            && pfl_phase == 0
            && k + 1 == t.insns.len()
        {
            pfl_phase = 1;
            pfl_steady_head = a.pos();
            pfl_saved_guest_len = guest_len;
            pfl_saved_guest_ranges = guest_ranges.len();
            pfl_exit_reloads = StackVec::new();
            for &entry in p.exit_reloads.as_slice() {
                pfl_exit_reloads.push(entry);
            }
            pfl_phase1_traps = cold_traps.len();
            pfl_phase1_daz = cold_daz_exits.len();
            cur_nzcv = None;
            lazy_clear = false;
            zext = [0u8; 16];
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.clear();
            t0_mem = None;
            prev_store = None;
            aligned16_mask = if p.proves_rsp_aligned16 {
                1u16 << hex_state::RSP
            } else {
                0
            };
            xmm_hi64_zero = hi64_zero_in.get(0).copied().unwrap_or(0);
            xmm_hi96_zero = hi96_zero_in.get(0).copied().unwrap_or(0);
            xmm_all_zero = 0;
            v14_spilled = None;
            xmm_alias = [0xffu8; 16];
            k = 0;
            continue;
        }
        if let Some(ref pg) = pf_gpr
            && pfl_phase == 0
            && k + 1 == t.insns.len()
        {
            pfl_phase = 1;
            pfl_saved_guest_len = guest_len;
            pfl_saved_guest_ranges = guest_ranges.len();
            pfl_phase1_traps = cold_traps.len();
            pfl_phase1_daz = cold_daz_exits.len();
            pf_gpr_phase1_fp_nans = cold_fp_nans.len();
            pf_gpr_phase1_scalar_misses = scalar_misses.len();
            pf_gpr_phase1_fp_cmps = cold_fp_cmps.len();
            pf_gpr_phase1_fp_cvts = cold_fp_cvts.len();
            pf_gpr_phase1_fp_daz = cold_fp_daz.len();
            pf_gpr_phase1_divs = cold_divs.len();
            pf_gpr_load_head = a.pos();
            for s in pg.slots.as_slice() {
                a.ldr_uimm(s.s_reg as u32, 15, s.disp as usize, s.width as u32);
            }
            pfl_steady_head = a.pos();
            cur_nzcv = None;
            lazy_clear = false;
            zext = [0u8; 16];
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.clear();
            t0_mem = None;
            prev_store = None;
            aligned16_mask = 0;
            xmm_hi64_zero = hi64_zero_in.get(pg.head).copied().unwrap_or(0);
            xmm_hi96_zero = hi96_zero_in.get(pg.head).copied().unwrap_or(0);
            xmm_all_zero = 0;
            v14_spilled = None;
            xmm_alias = [0xffu8; 16];
            k = pg.head;
            continue;
        }
        if peel_entry_phase && k + 1 == loop_peel_len {
            peel_skip = Some(a.b_uncond());
            peel_entry_phase = false;
            cur_nzcv = None;
            lazy_clear = false;
            zext = [0u8; 16];
            ea_cache = emit::EaCache::None;
            ea_extra = EA_EXTRA_EMPTY;
            mem_cache.clear();
            t0_mem = None;
            prev_store = None;
            aligned16_mask = if loop_peel_rsp_safe
                && matches!(t.insns[0].mnemonic(), Movaps | Movapd | Movdqa)
            {
                1u16 << hex_state::RSP
            } else {
                0
            };
            xmm_hi64_zero = hi64_zero_in.get(0).copied().unwrap_or(0);
            xmm_hi96_zero = hi96_zero_in.get(0).copied().unwrap_or(0);
            xmm_all_zero = 0;
            v14_spilled = None;
            xmm_alias = [0xffu8; 16];
            k = 0;
            continue;
        }
        if !peel_entry_phase && loop_peel && k + 1 == loop_peel_len {
            // Mechanical soundness check for `DecT2Cf`/`IncT2Cf`: verify NO instruction in
            // the peeled reentry prefix `0..loop_peel_len` clobbers `T2` (`x9`)!
            if matches!(loop_peel_recipe.op, FlagOp::DecT2Cf | FlagOp::IncT2Cf)
                && a.code[peel_reentry_start..]
                    .iter()
                    .any(|&w| arm64_may_write_gpr(w, 9))
            {
                retry_no_dec_t2 = true;
            }
            if let Some(br) = peel_skip.take() {
                a.patch(br);
                xmm_all_zero = 0;
                v14_spilled = None;
                if loop_peel_len > 1 {
                    lazy_clear = false;
                    zext = [0u8; 16];
                    ea_cache = emit::EaCache::None;
                    ea_extra = EA_EXTRA_EMPTY;
                    mem_cache.clear();
                    t0_mem = None;
                    prev_store = None;
                    aligned16_mask = 0;
                    xmm_alias = [0xffu8; 16];
                }
            }
        }
        k += 1;
        }
        if pfl_phase == 1 {
            guest_len = pfl_saved_guest_len;
            guest_ranges.truncate(pfl_saved_guest_ranges);
        }
        if retry_no_remap || retry_no_pf_gpr || retry_no_dec_t2 {
            if retry_no_remap {
                xmm_remap = [0xff, 0xff];
                has_xmm_remap = false;
            }
            if retry_no_pf_gpr {
                allow_pf_gpr = false;
            }
            if retry_no_dec_t2 {
                allow_dec_t2 = false;
                if has_live {
                    liveness::analyse_v2_into(
                        live_scratch,
                        live_buf,
                        t,
                        &unique_pred,
                        &ro_safe,
                        &rsp_pub_escaped,
                        may_align_fault,
                        true,
                        !cfg.strict_fp_nan,
                        allow_loop_peel,
                        allow_dec_t2,
                        allow_cf_bridge,
                        &mut is_unaligned,
                    );
                    for idx in 0..n_insns {
                        if !live_buf.clean_entry[idx] {
                            publish_alt[idx] = false;
                        }
                    }
                }
            }
            if t.has_xmm && (retry_no_remap || retry_no_dec_t2) {
                (spec_fp_in_win, spec_fp_start, spec_fp_end) = compute_spec_fp_windows(
                    t,
                    has_live.then_some(&*live_buf),
                    &joins,
                    &publish_alt,
                    &ro_safe,
                    &xmm_nan_live,
                    xmm_remap,
                    cfg,
                );
            }
            a.code.clear();
            guest_ranges.clear();
            insn_map.clear();
            flag_recipes.clear();
            link_sites.clear();
            alt_entries.clear();
            cold_traps.clear();
            cold_divs.clear();
            cold_fp_nans.clear();
            scalar_misses.clear();
            cold_fp_cmps.clear();
            cold_fp_cvts.clear();
            cold_fp_daz.clear();
            branches = StackVec::new();
            exits = StackVec::new();
            internal_sinks = StackVec::new();
            cold_links = StackVec::new();
            cold_ibc = StackVec::new();
            cold_ibc_call = StackVec::new();
            cold_pic_trains = StackVec::new();
            cold_ras_full = StackVec::new();
            cold_ras_mis = StackVec::new();
            cold_checked_ret = StackVec::new();
            cold_fp_deopts = StackVec::new();
            cold_daz_exits = StackVec::new();
            pfl_exit_reloads = StackVec::new();
            pfl_phase1_traps = usize::MAX;
            pfl_phase1_daz = usize::MAX;
            pending_alt_entries = StackVec::new();
            guest_len = 0;
            exit_kind = ExitKind::Continue;
            continue;
        }
        for &(at, er) in pfl_back_sinks.as_slice() {
            a.patch(at);
            emit::emit_recipe_to_lazy(&mut a, er);
            let b_at = a.b_uncond();
            a.target(b_at, pfl_steady_head);
        }
        for &at in pf_gpr_enter_branches.as_slice() {
            a.target(at, pf_gpr_load_head);
        }
        for &at in pfl_back_branches.as_slice() {
            a.target(at, pfl_steady_head);
        }
        if let Some(ref zs) = zero_scan {
            let cnt_reg = zs.idx.unwrap_or(zs.ptr);
            let cmp_recipe = hex_state::FlagRecipe {
                op: FlagOp::Cmp,
                width: 64,
                lhs_reg: cnt_reg,
                rhs_reg: zs.limit,
                imm: 0,
            };
            let head_i = &t.insns[zs.head];
            let tail_i = &t.insns[zs.tail];
            let cont_cc = if zs.is_jb {
                hex_spell::arm64::LO
            } else {
                hex_spell::arm64::NE
            };
            let wide_reentry_init = a.pos();
            if let Some(at) = zs_entry_to_reentry {
                a.target(at, wide_reentry_init);
            }
            if let Some(at) = zs_tail_back {
                a.target(at, wide_reentry_init);
            }
            // Precompute `x12 = x15 + disp + 7` ONCE before the steady-state 16B/4B loops!
            if let Some(disp) = zs.stack_disp {
                a.add_imm(12, 15, disp as u32 + 7, false, 64, false);
            }
            let wide_reentry = a.pos();
            let wide_w = if zs_order_mem { 8 } else { 16 };
            // Hot 16B (ST) or aligned 8B acquire (MT) steady-state zero-scan loop!
            let fails_wide = emit_zero_scan_probe(
                &mut a,
                zs,
                wide_w,
                true,
                head_i.ip(),
                head_i.len() as u8,
                cmp_recipe,
                zs_order_mem,
                cfg.has_lrcpc,
                zs.order_stack_store,
                insn_map,
                flag_recipes,
            );
            a.back(cont_cc, wide_reentry);
            let done_wide = a.b_uncond();

            // Hot 4-byte tail zero-scan loop (handles remaining 4..15B ST or aligned 4B MT!).
            let try4 = a.pos();
            for &fbr in fails_wide.as_slice() {
                a.target(fbr, try4);
            }
            let fails4 = emit_zero_scan_probe(
                &mut a,
                zs,
                4,
                true,
                head_i.ip(),
                head_i.len() as u8,
                cmp_recipe,
                zs_order_mem,
                cfg.has_lrcpc,
                zs.order_stack_store,
                insn_map,
                flag_recipes,
            );
            a.back(cont_cc, try4);
            let done4 = a.b_uncond();

            // Loop finished (`cnt == limit`): route to post-latch target with exact flags!
            let wide_done = a.pos();
            if let Some(at) = zs_entry_done {
                a.target(at, wide_done);
            }
            a.target(done_wide, wide_done);
            a.target(done4, wide_done);
            let need_done_lazy = live.as_ref().map_or(true, |l| {
                l.mem_out[zs.tail] != 0 || l.fall_recipes[zs.tail].op != FlagOp::None
            });
            let done_er = if need_done_lazy {
                cmp_recipe
            } else {
                hex_state::FlagRecipe::NONE
            };
            if let Some(f) = t.fall_idx[zs.tail] {
                if done_er.op != FlagOp::None {
                    internal_sinks.push((a.b_uncond(), f, done_er));
                } else {
                    branches.push((a.b_uncond(), f));
                }
            } else {
                exits.push((a.b_uncond(), tail_i.next_ip(), done_er));
            }

            // Reentry fallback to exact 1-byte scalar `cmp byte [ptr], 0` (when < 4 bytes left,
            // page boundary, stack overlap, or non-zero byte hit).
            for &fbr in fails4.as_slice() {
                a.patch(fbr);
            }
            let h_rec = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.fault_recipes[zs.head]);
            if h_rec != cmp_recipe {
                emit::emit_recipe_to_lazy(&mut a, cmp_recipe);
            }
            let to_scalar = a.b_uncond();
            a.target(to_scalar, zs_scalar_pos);
        }
        if let Some(ref sm) = strip_mine
            && let Some(back_at) = sm_tail_back
        {
            loops::emit_strip_mine_loop(
                &mut a,
                sm,
                back_at,
                t,
                live,
                cfg.loop_align,
                &mut branches,
                &mut internal_sinks,
                &mut exits,
            );
        }
        break;
    }
    // General Loop-Invariant `EA` (`x12`) Backedge Reuse:
    // If a loop header `j` begins with a pure constant `x12` address materialization prefix
    // (`add/sub x12, x11, #imm` or `movz/movk x12, #imm`, followed by optional `add/sub x12, x12, #imm`
    // or `movk x12, #imm`), and the emitted loop body `post_ea..=at` never writes `x12` or `x11`
    // and executes no `BL`/`BLR` (and no external edge enters `(j+1)..=back_idx`), redirect the
    // backedge directly to `post_ea`! External entries & `publish_alt[j]` still hit `offsets[j]`.
    let hot_branches_end = branches.len();
    for &(at, j, er) in internal_sinks.as_slice() {
        a.patch(at);
        emit::emit_recipe_to_lazy(&mut a, er);
        branches.push((a.b_uncond(), j));
    }
    let is_const_x12_init = |w: u32| -> bool {
        let rd = w & 31;
        if rd != 12 {
            return false;
        }
        // `add/sub x12, x11, #imm12[, lsl #12]` (bits [31:23] = 100100010 or 110100010, Rn = 11)
        let is_add_sub_x11 = (w & 0xbf80_03e0) == 0x9100_0160;
        // `movz x12, #imm16[, lsl #sh]` (bits [31:23] = 110100101)
        let is_movz_x12 = (w & 0xff80_0000) == 0xd280_0000;
        // `mov x12, x11` (`orr x12, xzr, x11` = 0xaa0b_03ec)
        let is_mov_x11 = w == 0xaa0b_03ec;
        is_add_sub_x11 || is_movz_x12 || is_mov_x11
    };
    let is_const_x12_cont = |w: u32| -> bool {
        let rd = w & 31;
        if rd != 12 {
            return false;
        }
        // `add/sub x12, x12, #imm12[, lsl #12]` (Rn = 12)
        let is_add_sub_x12 = (w & 0xbf80_03e0) == 0x9100_0180;
        // `movk x12, #imm16[, lsl #sh]`
        let is_movk_x12 = (w & 0xff80_0000) == 0xf280_0000;
        is_add_sub_x12 || is_movk_x12
    };
    let no_resuming_cold_stubs = cold_fp_nans.is_empty()
        && cold_fp_cmps.is_empty()
        && cold_fp_cvts.is_empty()
        && cold_fp_daz.is_empty()
        && cold_divs.is_empty()
        && scalar_misses.is_empty();
    let peel_guard = if has_live { live_buf.loop_peel_len as usize } else { 0 };
    for (bi, &(at, j)) in branches.as_slice().iter().enumerate() {
        let mut target_pos = offsets[j];
        if bi < hot_branches_end
            && no_resuming_cold_stubs
            && at > target_pos
            && j >= peel_guard
            && spec_fp_start.get(j).copied().flatten().is_none()
            && t.leaf_entry_push[j].is_none()
            && t.inlined_ret[j].is_none()
            && t.insns[j].is_ip_rel_memory_operand()
            && is_const_x12_init(a.code[target_pos])
        {
            let insn_end = offsets.get(j + 1).copied().unwrap_or(at).min(at);
            let mut post_ea = target_pos + 1;
            while post_ea < insn_end && post_ea - target_pos < 4 && is_const_x12_cont(a.code[post_ea])
            {
                post_ea += 1;
            }
            if post_ea < insn_end {
                // Find the guest instruction index owning `at` and verify no external edge enters
                // `(j+1)..=back_k` (so every path reaching `at` passed through `offsets[j]`!).
                let back_k = (j..n_insns)
                    .rfind(|&idx| (idx == 0 || offsets[idx] > 0) && offsets[idx] <= at)
                    .unwrap_or(j);
                let closed_loop = back_k >= j
                    && !((j + 1)..=back_k).any(|m| publish_alt[m])
                    && !(0..j).any(|p| {
                        t.target_idx[p].is_some_and(|d| d > j && d <= back_k)
                            || t.fall_idx[p].is_some_and(|d| d > j && d <= back_k)
                    })
                    && !((back_k + 1)..n_insns).any(|p| {
                        t.target_idx[p].is_some_and(|d| d > j && d <= back_k)
                            || t.fall_idx[p].is_some_and(|d| d > j && d <= back_k)
                    });
                let body_preserves_x12 = closed_loop
                    && !a.code[post_ea..=at].iter().any(|&w| {
                        arm64_may_write_gpr(w, 12)
                            || arm64_may_write_gpr(w, 11)
                            || (w & 0xfc00_0000) == 0x9400_0000
                            || (w & 0xffff_fc1f) == 0xd63f_0000
                    });
                if body_preserves_x12 {
                    target_pos = post_ea;
                }
            }
        }
        a.target(at, target_pos);
    }
    // Register direct conditional LinkSites for flag-free exits; defer sunk-flag exits into the
    // COLD slab so cold flag-materialization stubs never pollute hot L1i cache lines!
    let mut direct_exits = StackVec::<(usize, u64), 16>::new();
    let mut sunk_exits = StackVec::<(usize, u64, hex_state::FlagRecipe), 16>::new();
    for &(at, ip, er) in exits.as_slice() {
        if er.op != FlagOp::None || has_xmm_remap {
            sunk_exits.push((at, ip, er));
        } else {
            link_sites.push(LinkSite {
                host_offset: (at * 4) as u32,
                target_rip: ip,
                is_call: false,
            });
            direct_exits.push((at, ip));
        }
    }
    let cold_offset = a.pos() * 4;
    for &(at, ip, er) in sunk_exits.as_slice() {
        a.patch(at);
        if er.op != FlagOp::None {
            emit::emit_recipe_to_lazy(&mut a, er);
        }
        if has_xmm_remap {
            emit_xmm_remap_exit(&mut a, xmm_remap);
        }
        link(&mut a, link_sites, &mut cold_links, ip, false, false);
    }
    let mut cold_exit_cont_branches = StackVec::<usize, 16>::new();
    let mut cold_exit_call_branches = StackVec::<usize, 16>::new();
    // Deduplicate identical `direct_exits` cold stubs targeting the same guest RIP!
    let mut seen_direct_stubs = StackVec::<(u64, usize), 16>::new();
    for &(at, ip) in direct_exits.as_slice() {
        if let Some(&(_, stub_pos)) = seen_direct_stubs.as_slice().iter().find(|&&(sip, _)| sip == ip)
        {
            a.target(at, stub_pos);
            continue;
        }
        let stub_pos = a.pos();
        seen_direct_stubs.push((ip, stub_pos));
        a.patch(at);
        link_sites.push(LinkSite {
            host_offset: (stub_pos * 4) as u32,
            target_rip: ip,
            is_call: false,
        });
        // WARD v2 requires the first word of an inline link site to be MOVZ x6, #imm16.
        a.imm_movz(6, ip);
        cold_exit_cont_branches.push(a.b_uncond());
    }
    // Emit out-of-line revocable IBC gates for secondary canonical entries (`nop; b hot_word`).
    // Fall-through execution in the hot body can never touch these gates when revoked!
    for &(alt_rip, hot_word) in pending_alt_entries.as_slice() {
        let gate_off = (a.pos() * 4) as u32;
        if ibc {
            a.emit(0xd503201f); // revocable NOP gate ONLY entered by IBC
        }
        let rel = (hot_word as isize - a.pos() as isize) as i32;
        a.emit(0x1400_0000 | ((rel as u32) & 0x03ff_ffff)); // b hot_word
        alt_entries.push((alt_rip, gate_off, (hot_word * 4) as u32));
    }
    // Reset Hardware RAS ring in-place on depth-64 overflow (0 Rust exits for deep recursion!).
    for &(full_tbz, stp_word) in cold_ras_full.as_slice() {
        a.patch(full_tbz);
        a.ldur(9, 16, hex_state::lazy_flags::RAS_TOP_SP_OFF, 64);
        a.emit(0x9100_013f); // mov sp, x9
        a.ldur(30, 16, hex_state::lazy_flags::RET_IBC_OFF, 64);
        let back = a.b_uncond();
        a.target(back, stp_word);
    }
    if !cold_ras_mis.is_empty() {
        let mis_pos = a.pos();
        for &at in cold_ras_mis.as_slice() {
            a.target(at, mis_pos);
        }
        a.ldur(10, 16, hex_state::lazy_flags::RAS_MIS_OFF, 64);
        a.emit(0xd61f_0140); // br x10 (&hex_v2_ras_mismatch)
    }
    pic::emit_cold_trainers(&mut a, cold_pic_trains.as_slice(), &mut scratch.pic_sites);
    for &(at, blr_entry, treg) in cold_ibc_call.as_slice() {
        a.patch(at);
        a.emit(0xa941_2989); // ldp x9, x10, [x12, #16]
        a.cmp(9, treg);
        let miss = a.branch(hex_spell::arm64::NE);
        let hit = a.b_uncond();
        a.target(hit, blr_entry);
        a.patch(miss);
        if treg != 6 {
            a.mov(6, treg);
        }
        cold_exit_call_branches.push(a.b_uncond());
    }
    // Deduplicate identical `cold_links` stubs sharing `(ip, is_call)`!
    let mut seen_cold_links = StackVec::<(u64, bool, usize), 16>::new();
    for &(at, ip, is_call) in cold_links.as_slice() {
        if let Some(&(_, _, stub_pos)) = seen_cold_links
            .as_slice()
            .iter()
            .find(|&&(sip, sc, _)| sip == ip && sc == is_call)
        {
            a.target(at, stub_pos);
            continue;
        }
        let stub_pos = a.pos();
        seen_cold_links.push((ip, is_call, stub_pos));
        a.target(at, stub_pos);
        // Cold link stubs are never patched directly by WARD; use compact anchor materialisation!
        emit::emit_const_anchor(&mut a, 6, ip, cfg.img_anchor);
        if is_call {
            cold_exit_call_branches.push(a.b_uncond());
        } else {
            cold_exit_cont_branches.push(a.b_uncond());
        }
    }
    for (idx, &(at, next_ip)) in cold_daz_exits.as_slice().iter().enumerate() {
        a.patch(at);
        if idx >= pfl_phase1_daz {
            for &(xn, disp) in pfl_exit_reloads.as_slice() {
                if let Some(v) = emit::xmm_host_num(xn as usize, xmm_remap) {
                    a.vldr_uimm(v, 15, disp as usize, 128);
                } else {
                    a.vldr_uimm(14, 15, disp as usize, 128);
                    a.vstr_uimm(14, 17, hex_state::offsets::xmm(xn as usize), 128);
                }
            }
            if has_xmm_remap {
                emit_xmm_remap_exit(&mut a, xmm_remap);
            }
        }
        emit::emit_const_anchor(&mut a, 6, next_ip, cfg.img_anchor);
        cold_exit_cont_branches.push(a.b_uncond());
    }
    let mut cold_exit_ret_branches = StackVec::<usize, 8>::new();
    let mut cold_exit_ijmp_branches = StackVec::<usize, 8>::new();
    for &(at, er) in cold_checked_ret.as_slice() {
        a.patch(at);
        if er.op != FlagOp::None {
            a.mov(12, 6);
            emit::emit_recipe_to_lazy(&mut a, er);
            a.mov(6, 12);
        }
        if has_xmm_remap {
            emit_xmm_remap_exit(&mut a, xmm_remap);
        }
        if ibc {
            a.emit(0xd65f_03c0);
        } else {
            exit(&mut a, ExitKind::Ret, 0, false, &mut cold_ibc);
        }
    }
    for &(at, kind, aux, treg) in cold_ibc.as_slice() {
        a.patch(at);
        a.emit(0xa941_2989); // ldp x9, x10, [x12, #16] (way-1 in SAME 64B cache line!)
        a.cmp(9, treg);
        let miss = a.branch(hex_spell::arm64::NE);
        a.emit(0xd61f0140); // br x10
        a.patch(miss);
        if treg != 6 {
            a.mov(6, treg);
        }
        if aux == 0 {
            match kind {
                ExitKind::Call => cold_exit_call_branches.push(a.b_uncond()),
                ExitKind::Ret => cold_exit_ret_branches.push(a.b_uncond()),
                ExitKind::IndirectJump => cold_exit_ijmp_branches.push(a.b_uncond()),
                _ => {
                    a.imm(7, kind as u64);
                    a.imm(9, 0);
                    emit_exit_br(&mut a);
                }
            }
        } else {
            a.imm(7, kind as u64);
            a.imm(9, aux);
            emit_exit_br(&mut a);
        }
    }
    if !cold_exit_cont_branches.is_empty() {
        let pos = a.pos();
        for &at in cold_exit_cont_branches.as_slice() {
            a.target(at, pos);
        }
        a.imm(7, ExitKind::Continue as u64);
        a.imm(9, 0);
        emit_exit_br(&mut a);
    }
    if !cold_exit_call_branches.is_empty() {
        let pos = a.pos();
        for &at in cold_exit_call_branches.as_slice() {
            a.target(at, pos);
        }
        a.imm(7, ExitKind::Call as u64);
        a.imm(9, 0);
        emit_exit_br(&mut a);
    }
    if !cold_exit_ret_branches.is_empty() {
        let pos = a.pos();
        for &at in cold_exit_ret_branches.as_slice() {
            a.target(at, pos);
        }
        a.imm(7, ExitKind::Ret as u64);
        a.imm(9, 0);
        emit_exit_br(&mut a);
    }
    if !cold_exit_ijmp_branches.is_empty() {
        let pos = a.pos();
        for &at in cold_exit_ijmp_branches.as_slice() {
            a.target(at, pos);
        }
        a.imm(7, ExitKind::IndirectJump as u64);
        a.imm(9, 0);
        emit_exit_br(&mut a);
    }
    for &d in cold_divs.iter() {
        emit::emit_cold_div(&mut a, d);
    }
    for miss in scalar_misses.iter() {
        miss.emit(&mut a, |a, k| {
            emit_fp_nan_checks(
                a,
                spec_fp_end.get(k).copied().flatten().unwrap(),
                xmm_remap,
                &mut cold_fp_deopts,
            );
        });
    }
    for &f in cold_fp_nans.iter() {
        emit::emit_cold_fp_nan(&mut a, f);
    }
    for &c in cold_fp_cmps.iter() {
        emit::emit_cold_fp_cmp_denorm(&mut a, c);
    }
    for &c in cold_fp_cvts.iter() {
        emit::emit_cold_fp_cvt(&mut a, c);
    }
    for &c in cold_fp_daz.iter() {
        emit::emit_cold_fp_cvt_pd2dq_daz(&mut a, c);
    }
    for &d in cold_fp_deopts.as_slice() {
        a.patch(d.br_pos);
        if let Some(b2) = d.br_pos2 {
            a.patch(b2);
        }
        emit_spec_fp_restore(&mut a, d.save_mask, xmm_remap);
        if has_xmm_remap {
            emit_xmm_remap_exit(&mut a, xmm_remap);
        }
        if d.deopt_recipe.op != FlagOp::None {
            emit::emit_recipe_to_lazy(&mut a, d.deopt_recipe);
        }
        emit::emit_const_anchor(&mut a, 6, d.resume_ip, cfg.img_anchor);
        a.imm(7, ExitKind::FpDeopt as u64);
        emit::emit_const_anchor(&mut a, 9, guest_rip, cfg.img_anchor);
        emit_exit_br(&mut a);
    }
    if cold_traps.len() == 1 {
        let (at, ip) = cold_traps[0];
        a.patch(at);
        if 0 >= pfl_phase1_traps {
            for &(xn, disp) in pfl_exit_reloads.as_slice() {
                if let Some(v) = emit::xmm_host_num(xn as usize, xmm_remap) {
                    a.vldr_uimm(v, 15, disp as usize, 128);
                } else {
                    a.vldr_uimm(14, 15, disp as usize, 128);
                    a.vstr_uimm(14, 17, hex_state::offsets::xmm(xn as usize), 128);
                }
            }
        }
        if has_xmm_remap {
            emit_xmm_remap_exit(&mut a, xmm_remap);
        }
        emit::emit_const_anchor(&mut a, 6, ip, cfg.img_anchor);
        a.imm(7, ExitKind::Trap as u64);
        a.imm(9, 0);
        emit_exit_br(&mut a);
    } else if !cold_traps.is_empty() {
        let mut trap_tail_branches = alloc::vec::Vec::with_capacity(cold_traps.len());
        for (idx, &(at, ip)) in cold_traps.iter().enumerate() {
            a.patch(at);
            if idx >= pfl_phase1_traps {
                for &(xn, disp) in pfl_exit_reloads.as_slice() {
                    if let Some(v) = emit::xmm_host_num(xn as usize, xmm_remap) {
                        a.vldr_uimm(v, 15, disp as usize, 128);
                    } else {
                        a.vldr_uimm(14, 15, disp as usize, 128);
                        a.vstr_uimm(14, 17, hex_state::offsets::xmm(xn as usize), 128);
                    }
                }
            }
            emit::emit_const_anchor(&mut a, 6, ip, cfg.img_anchor);
            trap_tail_branches.push(a.b_uncond());
        }
        let trap_pos = a.pos();
        for at in trap_tail_branches {
            a.target(at, trap_pos);
        }
        if has_xmm_remap {
            emit_xmm_remap_exit(&mut a, xmm_remap);
        }
        a.imm(7, ExitKind::Trap as u64);
        a.imm(9, 0);
        emit_exit_br(&mut a);
    }
    for &(ip, len) in &t.peek_ranges {
        guest_ranges.push((ip, len));
    }
    for &(ip, len) in &xmm_peek_ranges {
        guest_ranges.push((ip, len));
    }
    let unimplemented_rip = t.unsupported;
    let block_count = t.blocks;
    scratch.code = a.code;
    ScratchMeta {
        guest_len,
        cold_offset,
        exit_kind,
        unimplemented_rip,
        block_count,
        has_ext_iat,
        xmm_remap,
    }
}

/// Untimed entry census. No live guest register or incoming flag is used.
pub fn count_entry(counter: u64) -> Vec<u32> {
    let mut a = Asm::default();
    a.imm(6, counter);
    let retry = a.pos();
    a.emit(0xc85f7cc7); // ldxr x7,[x6]
    a.emit(0x910004e7);
    a.emit(0xc8097cc7); // stxr w9,x7,[x6]
    a.zero(9);
    a.back(1, retry);
    a.code
}
