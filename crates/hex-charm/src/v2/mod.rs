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
mod emit;
mod isa;
mod lower;
pub(crate) use isa::supports as supports_ext;

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".text",
    ".p2align 2",
    ".globl hex_v2_enter",
    "hex_v2_enter:",
    include_str!("entry.S")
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
/// 128-byte `V2ThreadCtx` header (8 × 16 B) stored immediately before `ibc[0]`
/// so JIT code addresses lazy flags, helper pointers, and RAS metadata at `[x16, #-0x80..-0x01]`.
const IBC_HEADER_SLOTS: usize = 8;
pub const IBC_SETS: usize = 2048;
const IBC_SLOTS: usize = IBC_SETS * 2;
pub fn index(rip: u64) -> usize {
    ((rip ^ (rip >> 4) ^ (rip >> 15)) & (IBC_SETS as u64 - 1)) as usize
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

fn exit(
    a: &mut Asm,
    kind: ExitKind,
    aux: u64,
    ibc: bool,
    cold_ibc: &mut StackVec<(usize, ExitKind, u64), 8>,
) {
    if ibc
        && matches!(
            kind,
            ExitKind::Ret | ExitKind::Call | ExitKind::IndirectJump
        )
    {
        // Uniform 2048-set hash across 16-byte aligned functions and unaligned targets.
        a.emit(0xca46_10c9); // eor x9, x6, x6, lsr #4
        a.emit(0xca46_3d29); // eor x9, x9, x6, lsr #15
        a.emit(0x9240_2929); // and x9, x9, #0x7ff (2048 sets)
        a.emit(0x8b09_160c); // add x12, x16, x9, lsl #5
        a.emit(0xa940_2989); // ldp x9, x10, [x12]
        a.cmp(9, 6);
        cold_ibc.push((a.branch(hex_spell::arm64::NE), kind, aux));
        a.emit(0xd61f0140); // br x10 (way-0 hit falls straight through!)
        return;
    }
    a.imm(7, kind as u64);
    a.imm(9, aux);
    emit_exit_br(a);
}

/// Emit a fast inline ARM64EC launch stub for a validated native EC function `target_f`
/// and its entry thunk `entry_thunk`. Caller enters at offset 0 (via IBC) or +4 (direct).
/// Saves caller's RAS LR and outer `(ras_base_sp, ras_top_sp)` on emulator `sp` so
/// `RetToEntryThunk` jumps straight back to the caller's landing pad with zero IBC lookup.
pub fn compile_ec_stub(target_f: u64, entry_thunk: u64) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503201f); // revocable NOP gate (offset 0)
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
            Mov if w0 == 32 => {
                if i.op1_kind() == OpKind::Register && i.op1_register().is_gpr() {
                    let s = i.op1_register().full_register().number();
                    zext[d] = if zext[s] > 0 && zext[s] <= 32 { zext[s] } else { 32 };
                } else {
                    zext[d] = 32;
                }
                return;
            }
            _ => {
                zext[d] = 0;
            }
        }
    }
    if matches!(m, Xchg | Xadd) && i.op1_kind() == OpKind::Register && i.op1_register().is_gpr() {
        zext[i.op1_register().full_register().number()] = 0;
    }
    if matches!(m, Cmpxchg) {
        zext[hex_state::RAX] = 0;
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
    i.is_string_instruction()
        || i.is_stack_instruction()
        || matches!(
            i.mnemonic(),
            Div | Idiv | Int | Int3 | Into | Ud0 | Ud1 | Ud2 | Syscall | Sysenter | Xlatb
        )
        || (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory)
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
        let s = V2_GPRS[hit.reg as usize] as u32;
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
            || matches!(
                m,
                Call | Ret | Jmp | Leave | Enter | Mfence | Lfence | Sfence | Xchg | Xadd
                    | Cmpxchg | Cmpxchg8b | Cmpxchg16b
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
            if is_priv_stack && i.memory_base() == R::RSP && i.memory_index() == R::None {
                let disp64 = i.memory_displacement64() as i64;
                let sz = (i.memory_size().size() as i32).max(1);
                if (i32::MIN as i64..=i32::MAX as i64).contains(&disp64) {
                    self.kill_rsp_overlap(disp64 as i32, sz);
                } else {
                    self.clear();
                }
            } else if i.is_stack_instruction() {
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
        } else if matches!(m, Loop | Loope | Loopne) {
            self.kill_reg(hex_state::RCX as u8);
        } else if m == Mulx && i.op1_kind() == OpKind::Register && i.op1_register().is_gpr() {
            self.kill_reg(i.op1_register().full_register().number() as u8);
        }
    }
}

fn update_ea_cache(
    ea: &mut emit::EaCache,
    i: &iced_x86::Instruction,
    order_this: bool,
    use_lrcpc: bool,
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
            | Bt
            | Adc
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
        || matches!(m, Div | Idiv | Xchg | Ucomiss | Ucomisd | Comiss | Comisd)
        || i.is_string_instruction()
    {
        *ea = emit::EaCache::None;
        return;
    }
    if m == Lea {
        let disp = i.memory_displacement64() as i64;
        if !(-0xff_ffff..=0xff_ffff).contains(&disp) {
            *ea = emit::EaCache::None;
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
        return;
    } else if (0..i.op_count()).any(|op| i.op_kind(op) == OpKind::Memory) {
        let is_ymm_mem = i.memory_size().size() >= 32
            || (0..i.op_count()).any(|op| {
                i.op_kind(op) == OpKind::Register && i.op_register(op).is_ymm()
            });
        if is_ymm_mem {
            *ea = emit::EaCache::None;
            return;
        }
        let seg = i.segment_prefix();
        if i.is_ip_rel_memory_operand() {
            if seg == R::None && !matches!(m, Bt | Bts | Btr | Btc) {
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
            } else {
                *ea = emit::EaCache::None;
            }
        } else if seg == R::None && i.memory_base().is_gpr64() && i.memory_index() == R::None {
            let disp = i.memory_displacement64() as i64;
            let access_w = (i.memory_size().size() as u32) * 8;
            let bytes = (access_w / 8).max(1) as usize;
            let force_base = use_lrcpc && access_w <= 64 && order_this;
            let wrote_ea = disp != 0
                && (force_base
                    || !((disp >= 0
                        && (disp as usize) % bytes == 0
                        && (disp as usize) / bytes < 4096)
                        || (-256..=255).contains(&disp)));
            if wrote_ea {
                *ea = emit::EaCache::BaseDisp(emit::gpr(i.memory_base()), disp);
            }
        } else if seg == R::None && i.memory_base().is_gpr64() && i.memory_index().is_gpr64() {
            let disp = i.memory_displacement64() as i64;
            let access_w = (i.memory_size().size() as u32) * 8;
            let bytes = (access_w / 8).max(1) as usize;
            let force_base = use_lrcpc && access_w <= 64 && order_this;
            let scale = i.memory_index_scale() as usize;
            let direct_reg = !force_base && disp == 0 && (scale == 1 || scale == bytes);
            if !direct_reg {
                let shift = i.memory_index_scale().trailing_zeros() as u8;
                let uses_disp_in_addr = !force_base
                    && ((disp >= 0
                        && (disp as usize) % bytes == 0
                        && (disp as usize) / bytes < 4096)
                        || (-256..=255).contains(&disp));
                let ea_disp = if uses_disp_in_addr { 0 } else { disp };
                *ea = emit::EaCache::BaseIdxDisp(
                    emit::gpr(i.memory_base()),
                    emit::gpr(i.memory_index()),
                    shift,
                    ea_disp,
                );
            }
        } else {
            *ea = emit::EaCache::None;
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
    cold_traps: Vec<(usize, u64)>,
    cold_divs: Vec<emit::ColdDiv>,
    cold_fp_nans: Vec<emit::ColdFpNan>,
    out_zext: Vec<[u8; 16]>,
    out_nzcv: Vec<Option<emit::Nzcv>>,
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
            cold_traps: Vec::new(),
            cold_divs: Vec::new(),
            cold_fp_nans: Vec::new(),
            out_zext: Vec::new(),
            out_nzcv: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ScratchMeta {
    pub guest_len: usize,
    pub cold_offset: usize,
    pub exit_kind: ExitKind,
    pub unimplemented_rip: Option<u64>,
    pub block_count: usize,
    pub has_ext_iat: bool,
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
    scratch.cold_traps.clear();
    scratch.cold_divs.clear();
    scratch.cold_fp_nans.clear();
    let mut a = Asm {
        code: core::mem::take(&mut scratch.code),
        ..Default::default()
    };
    a.code.clear();
    let v = &mut scratch.v;
    v.code.clear();
    v.virtual_exits = true;
    v.order_memory = !cfg.v2_diag_no_barriers;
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
    let live = cfg
        .dead_flags
        .then(|| liveness::analyse_v2(t, &unique_pred, true));
    // Stack mechanics (CALL/RET/PUSH/POP/LEAVE) and non-escaping `[RSP+disp]` frame slots
    // are strictly thread-private when escape_tso is set. Track `rsp_escaped` per instruction
    // along CFG edges so a cold-arm `lea [rsp+off]` never adds TSO barriers to the hot path!
    let order_stack = !cfg.v2_diag_no_barriers && !cfg.escape_tso;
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
    // Multi-entry canonical region publishing: expose safe internal block heads in WARD
    // so subsequent jumps/calls/IBCs into them reuse this compiled region instead of
    // recompiling duplicate copies (cuts compile time, L1i footprint, and split TAGE entries!).
    let mut publish_alt = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
    if cfg.trace_fusion && t.blocks > 1 && n_insns >= 4 {
        // Compute exact backward CFG reachability of `!rsp_escaped && is_rsp_private_mem`
        // so an epilogue `mov rbx, [rsp+8]` only blocks entries that can actually reach it!
        let mut priv_reach = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
        let mut any_priv = false;
        for idx in 0..n_insns {
            if !rsp_escaped[idx] && is_rsp_private_mem(&t.insns[idx]) {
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
                && live.as_ref().is_none_or(|l| l.clean_entry[idx])
                && !is_compiled(ip)
            {
                publish_alt[idx] = true;
            }
        }
    }

    // ARMv8-A proven address-dependency TSO elision (`LDR ->dob(addr) LDAPR`).
    let mut addr_dep_elided = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
    let mut addr_dep_anchor = liveness::SmallArr::<bool, 64>::filled(false, n_insns);
    if !cfg.v2_diag_no_barriers && cfg.has_lrcpc && n_insns >= 2 {
        for idx in (0..n_insns - 1).rev() {
            if t.unsupported == Some(t.insns[idx].ip()) {
                continue;
            }
            let i1 = &t.insns[idx];
            if !matches!(i1.mnemonic(), Mov | Movzx | Movsx | Movsxd)
                || i1.has_lock_prefix()
                || i1.op0_kind() != OpKind::Register
                || !(i1.op0_register().is_gpr64() || i1.op0_register().is_gpr32())
                || i1.op1_kind() != OpKind::Memory
                || i1.is_ip_rel_memory_operand()
                || matches!(i1.segment_prefix(), iced_x86::Register::FS | iced_x86::Register::GS)
                || (!rsp_escaped[idx] && is_rsp_private_mem(i1))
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
                let has_mem2 = (0..i2.op_count()).any(|o| i2.op_kind(o) == OpKind::Memory);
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
                        && !i2.has_lock_prefix()
                        && !i2.is_string_instruction()
                        && !i2.is_stack_instruction()
                        && !i2.is_ip_rel_memory_operand()
                        && !matches!(i2.segment_prefix(), iced_x86::Register::FS | iced_x86::Register::GS)
                        && !(!rsp_escaped[k2] && is_rsp_private_mem(i2));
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

    let mut offsets = liveness::SmallArr::<usize, 64>::filled(0, n_insns);
    let mut branches = StackVec::<(usize, usize), 16>::new();
    let mut exits = StackVec::<(usize, u64, hex_state::FlagRecipe), 16>::new();
    let mut internal_sinks = StackVec::<(usize, usize, hex_state::FlagRecipe), 8>::new();
    let mut cold_links = StackVec::<(usize, u64, bool), 16>::new();
    let mut cold_ibc = StackVec::<(usize, ExitKind, u64), 8>::new();
    let mut cold_ibc_call = StackVec::<(usize, usize), 8>::new();
    let mut cold_ras_full = StackVec::<(usize, usize), 8>::new();
    let mut cold_ras_mis = StackVec::<usize, 8>::new();
    let mut cold_checked_ret = StackVec::<usize, 4>::new();
    let mut pending_alt_entries = StackVec::<(u64, usize), 8>::new();
    let mut cur_nzcv: Option<emit::Nzcv> = None;
    let mut ras_checked = false;
    let mut zext = [0u8; 16];
    let mut xmm_hi_zero = [0u8; 16];
    let mut aligned16_regs = 0u16;
    // Compute per-instruction backward XMM upper-lane deadness (bit r = 1 => bits [127:32] of xmm[r]
    // are overwritten before any packed/high-lane read or trace exit).
    let mut xmm_hi_dead = liveness::SmallArr::<u16, 64>::filled(0, n_insns);
    if has_back_edge || n_insns >= 4 {
        let mut live_hi = liveness::SmallArr::<u16, 64>::filled(0xffff, n_insns);
        loop {
            let mut changed = false;
            for idx in (0..n_insns).rev() {
                let ins = &t.insns[idx];
                let out_hi = if ins.is_jmp_short_or_near() {
                    t.target_idx[idx].map_or(0xffff, |j| live_hi[j])
                } else if conditional(ins) {
                    t.target_idx[idx].map_or(0xffff, |j| live_hi[j])
                        | t.fall_idx[idx].map_or(0xffff, |j| live_hi[j])
                } else if t.unsupported == Some(ins.ip())
                    || ins.flow_control() != iced_x86::FlowControl::Next
                {
                    0xffff
                } else {
                    t.fall_idx[idx].map_or(0xffff, |j| live_hi[j])
                };
                xmm_hi_dead[idx] = !out_hi;
                let (reads_hi, kills_hi) = xmm_hi_use_kill(ins);
                let in_hi = (out_hi & !kills_hi) | reads_hi;
                if live_hi[idx] != in_hi {
                    live_hi[idx] = in_hi;
                    changed = true;
                }
            }
            if !changed || !has_back_edge {
                break;
            }
        }
    }
    let mut ea_cache = emit::EaCache::None;
    let mut mem_cache = MemValCache::default();
    // 1-instruction `T0` (`x6`) forwarding after `CMP [base+disp], 0; JE/JNE` -> `MOV/MOVZX dst, [base+disp]`
    // (eliminates the redundant second `LDAPR` in loops like OpenTTD `VehicleTick` `140b06c0f..140b06c1d`!).
    let mut t0_mem: Option<(u8, i32, u8)> = None;
    let out_zext = &mut scratch.out_zext;
    let out_nzcv = &mut scratch.out_nzcv;
    out_zext.clear();
    out_nzcv.clear();
    if !linear {
        out_zext.resize(n_insns, [0u8; 16]);
        out_nzcv.resize(n_insns, None);
    }
    let mut k = 0;
    while k < t.insns.len() {
        let i = &t.insns[k];
        if k > 0 {
            if publish_alt[k] {
                cur_nzcv = None;
                zext = [0u8; 16];
                xmm_hi_zero = [0u8; 16];
                aligned16_regs = 0;
                ea_cache = emit::EaCache::None;
                mem_cache.clear();
                t0_mem = None;
                ras_checked = false;
                // Record hot target word index; the revocable IBC NOP gate is emitted
                // out-of-line in the cold section so fall-through can NEVER hit a revoked RET!
                pending_alt_entries.push((i.ip(), a.pos()));
            } else if linear {
                if t.fall_idx[k - 1] != Some(k) {
                    cur_nzcv = None;
                    zext = [0u8; 16];
                    xmm_hi_zero = [0u8; 16];
                    aligned16_regs = 0;
                    ea_cache = emit::EaCache::None;
                    mem_cache.clear();
                    t0_mem = None;
                    if !(t.insns[k - 1].mnemonic() == Call && t.insns[k].ip() == t.insns[k - 1].next_ip()) {
                        ras_checked = false;
                    }
                }
            } else if let Some((p, is_taken)) = unique_pred[k] {
                let p = p as usize;
                if p + 1 != k || is_taken {
                    zext = out_zext[p];
                    xmm_hi_zero = [0u8; 16];
                    aligned16_regs = 0;
                    ea_cache = emit::EaCache::None;
                    mem_cache.clear();
                    t0_mem = None;
                    cur_nzcv = out_nzcv[p];
                    ras_checked = false;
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
                zext = [0u8; 16];
                xmm_hi_zero = [0u8; 16];
                aligned16_regs = 0;
                ea_cache = emit::EaCache::None;
                mem_cache.clear();
                t0_mem = None;
                if !(t.insns[k - 1].mnemonic() == Call && t.insns[k].ip() == t.insns[k - 1].next_ip()) {
                    ras_checked = false;
                }
            }
        }
        let prev_t0_mem = t0_mem.take();
        offsets[k] = a.pos();
        let is_ro_load = i.is_ip_rel_memory_operand()
            && (i.op0_kind() != OpKind::Memory || matches!(i.mnemonic(), Cmp | Test | Bt | Call | Jmp))
            && !i.is_string_instruction()
            && is_readonly(i.memory_displacement64());
        let is_priv_stack = !rsp_escaped[k] && is_rsp_private_mem(i);
        let order_this = !cfg.v2_diag_no_barriers && !is_ro_load && !is_priv_stack && !addr_dep_elided[k];
        if let Some((call_ip, call_len, ret_ip)) = t.leaf_entry_push[k] {
            mem_cache.clear();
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
        guest_len += i.len();
        match guest_ranges.last_mut() {
            Some((ip, n)) if ip.wrapping_add(*n as u64) == i.ip() => *n += i.len(),
            _ => guest_ranges.push((i.ip(), i.len())),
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
        let writes_k = live
            .as_ref()
            .map_or_else(|| liveness::writes(i), |l| l.writes[k] as u32);
        let mask = live_out & writes_k;
        let need_nzcv = live.as_ref().is_some_and(|l| l.need_nzcv[k]);
        let recipe = live
            .as_ref()
            .map_or(hex_state::FlagRecipe::NONE, |l| l.fault_recipes[k]);
        let may_flush_before_mem = matches!(i.mnemonic(), Adc | Sbb)
            || (matches!(i.mnemonic(), Inc | Dec) && mask != 0 && (live_out & iced_x86::RflagsBits::CF) != 0);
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
        let emit_ctx = emit::EmitCtx {
            order_memory: order_this,
            order_stack,
            use_lrcpc,
            use_lrcpc2,
            has_lse: cfg.has_lse && !unaligned_site,
            has_crc32: cfg.has_crc32,
            has_crypto: cfg.has_crypto,
            gs_is_x18: cfg.gs_is_x18,
            fast_fp: !cfg.strict_fp_nan || has_back_edge,
            img_anchor: cfg.img_anchor,
            ea: if may_flush_before_mem {
                emit::EaCache::None
            } else {
                ea_cache
            },
            rax_dead,
            aligned16_regs,
            xmm_hi_dead: xmm_hi_dead[k],
        };
        let mut emitted_map = false;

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
                        if matches!(ea_cache, emit::EaCache::BaseDisp(15, _)) {
                            ea_cache = emit::EaCache::None;
                        }
                    }
                    fall = Some(ret_ip);
                }
                crate::trace::InlinedRet::Checked { ret_ip } => {
                    a.ldr_post(6, 15, 8, 64);
                    if order_stack {
                        a.emit(DMB_LD);
                    }
                    emit::emit_const_anchor(&mut a, 7, ret_ip, cfg.img_anchor);
                    a.cmp(6, 7);
                    cold_checked_ret.push(a.branch(hex_spell::arm64::NE));
                    if matches!(ea_cache, emit::EaCache::BaseDisp(15, _)) {
                        ea_cache = emit::EaCache::None;
                    }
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
                emit::condition_from_rflags(&mut a, i.condition_code())
            } else {
                cur_nzcv = None;
                ea_cache = emit::EaCache::None;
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
                let at = a.branch(cc ^ 1);
                exits.push((at, i.next_ip(), hex_state::FlagRecipe::NONE));
                fall = None;
                cur_nzcv = None;
            } else {
                let at = a.branch(cc);
                if let Some(j) = t.target_of(k) {
                    if er.op != FlagOp::None {
                        internal_sinks.push((at, j, er));
                    } else {
                        branches.push((at, j));
                    }
                } else {
                    exits.push((at, i.near_branch_target(), er));
                }
            }
        } else if i.mnemonic() == Call && i.op0_kind() == OpKind::NearBranch64 {
            let er = live
                .as_ref()
                .map_or(hex_state::FlagRecipe::NONE, |l| l.exit_recipes[k]);
            if er.op != FlagOp::None {
                emit::emit_recipe_to_lazy(&mut a, er);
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
                    target_rip: i.near_branch_target(),
                    is_call: true,
                });
                cold_links.push((bl_at, i.near_branch_target(), true));
                // Hardware RAS landing pad: callee RET jumps directly here!
                let fall_post_call = k + 1 < t.insns.len()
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
                    i.near_branch_target(),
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
            let _ = emit::load_indirect_target(&mut a, i, emit_ctx);
            emit::emit_const_anchor(&mut a, 7, i.next_ip(), cfg.img_anchor);
            if order_stack {
                a.emit(DMB_ST);
            }
            a.str_pre(7, 15, -8, 64);
            exit_kind = ExitKind::Call;
            if ibc {
                a.emit(0xca46_10c9); // eor x9, x6, x6, lsr #4
                a.emit(0xca46_3d29); // eor x9, x9, x6, lsr #15
                a.emit(0x9240_2929); // and x9, x9, #0x7ff (2048 sets)
                a.emit(0x8b09_160c); // add x12, x16, x9, lsl #5
                a.emit(0xa940_2989); // ldp x9, x10, [x12]
                a.cmp(9, 6);
                let way0_miss = a.branch(hex_spell::arm64::NE);
                let blr_entry = a.pos();
                cold_ibc_call.push((way0_miss, blr_entry));
                if !ras_checked {
                    a.emit(0x9100_03e9); // mov x9, sp
                    let tbz_at = a.tbz(9, 11);
                    cold_ras_full.push((tbz_at, a.pos()));
                    ras_checked = true;
                }
                a.stp_pre(30, 7, 31, -16);
                a.emit(0xd63f_0140); // blr x10 (Hardware RAS indirect call!)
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
            let _ = emit::load_indirect_target(&mut a, i, emit_ctx);
            exit_kind = ExitKind::IndirectJump;
            exit(&mut a, ExitKind::IndirectJump, 0, ibc, &mut cold_ibc);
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
            exit_kind = ExitKind::Ret;
            if ibc {
                // Hardware RAS pop: returns straight to caller's landing pad (or hex_v2_ret_ibc at depth 0)!
                a.emit(0xd65f_03c0);
            } else {
                exit(&mut a, ExitKind::Ret, 0, false, &mut cold_ibc);
            }
            fall = None;
            cur_nzcv = None;
        } else if cfg.dead_flags
            && k + 1 < t.insns.len()
            && t.insns[k + 1].is_jcc_short_or_near()
            && live.as_ref().is_none_or(|l| l.nzcv_users[k] <= 1)
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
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
            if inv_fast {
                // Invert fused CBZ/CBNZ, TBZ/TBNZ, or B.cond so taken epilogue falls straight through!
                let w = a.code[at];
                a.code[at] = if (w & 0xff000010) == 0x54000000 {
                    w ^ 1
                } else {
                    w ^ 0x01000000
                };
                exits.push((at, jcc.next_ip(), hex_state::FlagRecipe::NONE));
            } else if let Some(j) = t.target_of(k + 1) {
                if er.op != FlagOp::None {
                    internal_sinks.push((at, j, er));
                } else {
                    branches.push((at, j));
                }
            } else {
                exits.push((at, jcc.near_branch_target(), er));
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
                i,
                order_this,
                use_lrcpc,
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
            fall = if inv_fast { None } else { Some(jcc.next_ip()) };
            cur_nzcv = if inv_fast { None } else { fused_nzcv };
            // If Pattern 2 (`CMP [base+disp], 0; JE/JNE`) loaded `[base+disp]` into `T0` (`x6`),
            // record it for 1-instruction TSO-legal forwarding into an immediate `MOV`/`MOVZX`!
            if !inv_fast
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
        } else if k + 1 < t.insns.len()
            && matches!(i.mnemonic(), Push | Pop | Mov)
            && t.insns[k + 1].mnemonic() == i.mnemonic()
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && {
                let next_i = &t.insns[k + 1];
                let next_priv = !rsp_escaped[k + 1] && is_rsp_private_mem(next_i);
                let pair_ctx = emit::EmitCtx {
                    order_memory: order_this || (!cfg.v2_diag_no_barriers && !next_priv),
                    ..emit_ctx
                };
                emit::try_fuse_stack_pair(&mut a, i, next_i, pair_ctx)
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
            update_zext(&mut zext, i);
            mem_cache.update(i, is_priv_stack, is_ro_load, false, &zext);
            update_zext(&mut zext, next);
            mem_cache.update(next, next_priv, false, false, &zext);
            update_ea_cache(&mut ea_cache, i, false, use_lrcpc, cfg.img_anchor, &a.code[start..]);
            update_ea_cache(
                &mut ea_cache,
                next,
                false,
                use_lrcpc,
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
        } else if k + 2 < t.insns.len()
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
                    & live.as_ref().map_or_else(
                        || liveness::writes(&t.insns[k + 2]),
                        |l| l.writes[k + 2] as u32,
                    ),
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
                last,
                false,
                use_lrcpc,
                cfg.img_anchor,
                &a.code[start..],
            );
            if let Some(nz) = out.nzcv {
                cur_nzcv = Some(nz);
            } else if !out.preserved_nzcv
                || live.as_ref().map_or_else(
                    || liveness::writes(last) != 0,
                    |l| l.writes[k + 2] != 0,
                )
            {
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
        } else if !cfg.strict_fp_nan
            && k + 1 < t.insns.len()
            && matches!(i.mnemonic(), Fld | Fldz | Fld1)
            && let consumed @ 2.. = emit::try_fuse_x87_chain(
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
                if recipe.op != FlagOp::None && can_fault(i) {
                    flag_recipes.push(((start * 4) as u32, recipe));
                }
            }
            emitted_map = true;
            ea_cache = emit::EaCache::None;
            mem_cache.clear();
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
        } else if k + 1 < t.insns.len()
            && matches!(
                i.mnemonic(),
                Movd | Movq | Movdqa | Movdqu | Movaps | Movapd | Movups | Movupd
            )
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && t.fall_idx[k] == Some(k + 1)
            && (linear || !joins[k + 1])
            && !publish_alt[k + 1]
            && t.leaf_entry_push[k + 1].is_none()
            && t.inlined_ret[k + 1].is_none()
            && t.unsupported != Some(t.insns[k + 1].ip())
            && emit::try_fuse_simd_pair(
                &mut a,
                i,
                &t.insns[k + 1],
                cur_nzcv,
                emit::EmitCtx {
                    xmm_hi_dead: xmm_hi_dead[k + 1],
                    ..emit_ctx
                },
                &xmm_hi_zero,
                cold_fp_nans,
            )
        {
            update_xmm_hi_zero(&mut xmm_hi_zero, i);
            update_xmm_hi_zero(&mut xmm_hi_zero, &t.insns[k + 1]);
            if a.pos() != start {
                insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8));
                if recipe.op != FlagOp::None && can_fault(i) {
                    flag_recipes.push(((start * 4) as u32, recipe));
                }
            }
            emitted_map = true;
            let next = &t.insns[k + 1];
            k += 1;
            offsets[k] = a.pos();
            guest_len += next.len();
            match guest_ranges.last_mut() {
                Some((ip, n)) if ip.wrapping_add(*n as u64) == next.ip() => *n += next.len(),
                _ => guest_ranges.push((next.ip(), next.len())),
            }
            fall = Some(next.next_ip());
        } else if k + 1 < t.insns.len()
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
                    & live.as_ref().map_or_else(
                        || liveness::writes(&t.insns[k + 1]),
                        |l| l.writes[k + 1] as u32,
                    ),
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
            update_zext(&mut zext, next);
            mem_cache.update(i, false, false, false, &zext);
            mem_cache.update(next, false, false, false, &zext);
            update_ea_cache(
                &mut ea_cache,
                next,
                false,
                use_lrcpc,
                cfg.img_anchor,
                &a.code[start..],
            );
            if let Some(nz) = out.nzcv {
                cur_nzcv = Some(nz);
            } else if !out.preserved_nzcv
                || live.as_ref().map_or_else(
                    || liveness::writes(next) != 0,
                    |l| l.writes[k + 1] != 0,
                )
            {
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
            && let Some(out_zext_w) = emit::try_fuse_shift_and(
                &mut a,
                i,
                &t.insns[k + 1],
                live.as_ref().map_or(liveness::ALL, |l| l.mem_out[k + 1])
                    & live.as_ref().map_or_else(
                        || liveness::writes(&t.insns[k + 1]),
                        |l| l.writes[k + 1] as u32,
                    ),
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
            if let emit::EaCache::BaseDisp(b_reg, _) = ea_cache
                && emit::gpr(i.op0_register()) == b_reg
            {
                ea_cache = emit::EaCache::None;
            }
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
            if let emit::EaCache::BaseDisp(b_reg, _) = ea_cache
                && emit::gpr(i.op0_register()) == b_reg
            {
                ea_cache = emit::EaCache::None;
            }
        } else if !addr_dep_anchor[k] && mem_cache.try_forward(&mut a, i) {
            update_zext(&mut zext, i);
            mem_cache.update(i, is_priv_stack, is_ro_load, true, &zext);
            if let emit::EaCache::BaseDisp(b_reg, _) = ea_cache
                && emit::gpr(i.op0_register()) == b_reg
            {
                ea_cache = emit::EaCache::None;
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
                &xmm_hi_zero,
                cold_traps,
                cold_divs,
                cold_fp_nans,
            );
            if out.handled {
                update_zext(&mut zext, i);
                update_xmm_hi_zero(&mut xmm_hi_zero, i);
                update_aligned16(&mut aligned16_regs, i);
                mem_cache.update(i, is_priv_stack, is_ro_load, false, &zext);
                update_ea_cache(
                    &mut ea_cache,
                    i,
                    order_this,
                    use_lrcpc,
                    cfg.img_anchor,
                    &a.code[start..],
                );
                if let Some(nz) = out.nzcv {
                    cur_nzcv = Some(nz);
                } else if !out.preserved_nzcv || writes_k != 0 {
                    cur_nzcv = None;
                }
            } else {
                cur_nzcv = None;
                zext = [0u8; 16];
                xmm_hi_zero = [0u8; 16];
                aligned16_regs = 0;
                ea_cache = emit::EaCache::None;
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
                let end = v.lift(i).expect("preflighted");
                lower::emit(&mut a, &v.code, end.is_some());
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
        if !linear && !i.is_jmp_short_or_near() {
            out_zext[k] = zext;
            out_nzcv[k] = cur_nzcv;
        }
        if let Some(next_ip) = fall {
            if t.fall_idx[k] != Some(k + 1) {
                if let Some(j) = t.fall_idx[k] {
                    branches.push((a.b_uncond(), j));
                } else {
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
            }
        }
        k += 1;
    }
    for &(at, j, er) in internal_sinks.as_slice() {
        a.patch(at);
        emit::emit_recipe_to_lazy(&mut a, er);
        branches.push((a.b_uncond(), j));
    }
    for &(at, j) in branches.as_slice() {
        a.target(at, offsets[j]);
    }
    // Keep sunk-flag exits hot/stubbed, while direct exits register a direct
    // conditional LinkSite at `at` (±1 MiB / ±32 KiB) with a cold fallback stub.
    let mut direct_exits = StackVec::<(usize, u64), 16>::new();
    for &(at, ip, er) in exits.as_slice() {
        if er.op != FlagOp::None {
            a.patch(at);
            emit::emit_recipe_to_lazy(&mut a, er);
            link(&mut a, link_sites, &mut cold_links, ip, false, false);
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
    let mut cold_exit_cont_branches = StackVec::<usize, 16>::new();
    let mut cold_exit_call_branches = StackVec::<usize, 16>::new();
    for &(at, ip) in direct_exits.as_slice() {
        a.patch(at);
        link_sites.push(LinkSite {
            host_offset: (a.pos() * 4) as u32,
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
    for &(at, blr_entry) in cold_ibc_call.as_slice() {
        a.patch(at);
        a.emit(0xa941_2989); // ldp x9, x10, [x12, #16]
        a.cmp(9, 6);
        let miss = a.branch(hex_spell::arm64::NE);
        let hit = a.b_uncond();
        a.target(hit, blr_entry);
        a.patch(miss);
        cold_exit_call_branches.push(a.b_uncond());
    }
    for &(at, ip, is_call) in cold_links.as_slice() {
        let stub_pos = a.pos();
        a.target(at, stub_pos);
        // Cold link stubs are never patched directly by WARD; use compact anchor materialisation!
        emit::emit_const_anchor(&mut a, 6, ip, cfg.img_anchor);
        if is_call {
            cold_exit_call_branches.push(a.b_uncond());
        } else {
            cold_exit_cont_branches.push(a.b_uncond());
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
    for &at in cold_checked_ret.as_slice() {
        a.patch(at);
        if ibc {
            a.emit(0xd65f_03c0);
        } else {
            exit(&mut a, ExitKind::Ret, 0, false, &mut cold_ibc);
        }
    }
    for &(at, kind, aux) in cold_ibc.as_slice() {
        a.patch(at);
        a.emit(0xa941_2989); // ldp x9, x10, [x12, #16] (way-1 in SAME 64B cache line!)
        a.cmp(9, 6);
        let miss = a.branch(hex_spell::arm64::NE);
        a.emit(0xd61f0140); // br x10
        a.patch(miss);
        a.imm(7, kind as u64);
        a.imm(9, aux);
        emit_exit_br(&mut a);
    }
    for &d in cold_divs.iter() {
        emit::emit_cold_div(&mut a, d);
    }
    for &fp in cold_fp_nans.iter() {
        emit::emit_cold_fp_nan(&mut a, fp);
    }
    for &(at, ip) in cold_traps.iter() {
        a.patch(at);
        a.imm(6, ip);
        a.imm(7, ExitKind::Trap as u64);
        a.imm(9, 0);
        emit_exit_br(&mut a);
    }
    for &(ip, len) in &t.peek_ranges {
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
    }
}

fn xmm_hi_use_kill(i: &iced_x86::Instruction) -> (u16, u16) {
    let m = i.mnemonic();
    let is_scalar_ss = matches!(
        m,
        Addss | Subss | Mulss | Divss | Sqrtss | Minss | Maxss | Ucomiss | Comiss | Cvtsi2ss
            | Cvtss2sd | Cvtss2si | Cvttss2si | Cmpss | Roundss | Movd
    );
    let is_scalar_sd = matches!(
        m,
        Addsd | Subsd | Mulsd | Divsd | Sqrtsd | Minsd | Maxsd | Ucomisd | Comisd | Cvtsi2sd
            | Cvtsd2ss | Cvtsd2si | Cvttsd2si | Cmpsd | Roundsd | Movq
    );
    let is_scalar_mov = matches!(m, Movss | Movsd);
    let mut reads = 0u16;
    let mut kills = 0u16;
    if i.op0_kind() == OpKind::Register && (i.op0_register().is_xmm() || i.op0_register().is_ymm()) {
        let bit = 1u16 << i.op0_register().number();
        if is_scalar_ss || is_scalar_sd || is_scalar_mov {
            if (is_scalar_mov && i.op1_kind() == OpKind::Memory) || matches!(m, Movd | Movq) {
                kills |= bit;
            }
        } else if matches!(m, Xorps | Xorpd | Pxor)
            && i.op1_kind() == OpKind::Register
            && i.op1_register() == i.op0_register()
        {
            return (0, bit);
        } else if matches!(
            m,
            Movaps | Movups | Movapd | Movupd | Movdqa | Movdqu | Lddqu | Sqrtps | Sqrtpd
                | Pshufd | Pshuflw | Pshufhw | Cvtdq2ps | Cvtdq2pd | Cvttps2dq | Cvtps2dq
                | Cvtps2pd | Cvtpd2ps | Movddup | Movshdup | Movsldup
        ) {
            kills |= bit;
        } else if matches!(m, Shufps | Shufpd) {
            kills |= bit;
            let imm = i.immediate8();
            if !(m == Shufps && imm == 0x00) && !(m == Shufpd && imm == 0x00) {
                reads |= bit;
            }
        } else if matches!(
            m,
            Addps | Subps | Mulps | Divps | Addpd | Subpd | Mulpd | Divpd | Minps | Maxps
                | Minpd | Maxpd | Cmpps | Cmppd | Xorps | Xorpd | Pxor | Por
                | Orps | Orpd | Pand | Andps | Andpd | Pandn | Andnps | Andnpd | Paddb | Paddw
                | Paddd | Paddq | Psubb | Psubw | Psubd | Psubq | Pmullw | Pmuludq | Pmaddwd
                | Packuswb | Packsswb | Packssdw | Unpcklps | Unpckhps | Unpcklpd | Unpckhpd
                | Punpcklbw | Punpcklwd | Punpckldq | Punpcklqdq | Punpckhbw | Punpckhwd
                | Punpckhdq | Punpckhqdq
        ) {
            kills |= bit;
            reads |= bit;
        } else if !matches!(m, Ucomiss | Ucomisd | Comiss | Comisd | Ptest) {
            reads |= bit;
        }
    }
    let shuf_lo0 = (m == Shufps || m == Shufpd) && i.immediate8() == 0x00;
    for op in 1..i.op_count() {
        if i.op_kind(op) == OpKind::Register
            && (i.op_register(op).is_xmm() || i.op_register(op).is_ymm())
            && !is_scalar_ss
            && !is_scalar_sd
            && !is_scalar_mov
            && !shuf_lo0
        {
            reads |= 1u16 << i.op_register(op).number();
        }
    }
    (reads, kills)
}

fn update_aligned16(aligned16: &mut u16, i: &iced_x86::Instruction) {
    use iced_x86::Register as R;
    let m = i.mnemonic();
    if matches!(m, Movaps | Movapd | Movdqa)
        && !i.is_ip_rel_memory_operand()
        && i.segment_prefix() == R::None
        && i.memory_base().is_gpr64()
        && i.memory_index() == R::None
        && (i.memory_displacement64() & 15) == 0
    {
        *aligned16 |= 1u16 << i.memory_base().full_register().number();
        return;
    }
    if i.is_stack_instruction() || i.is_string_instruction() {
        *aligned16 = 0;
        return;
    }
    if matches!(m, Cmp | Test | Bt | Nop | Fnop | Wait | Pause | Mfence | Lfence | Sfence) {
        return;
    }
    if i.op0_kind() == OpKind::Register && i.op0_register().is_gpr() {
        let d = i.op0_register().full_register().number();
        if matches!(m, Add | Sub)
            && i.op0_register().is_gpr64()
            && let Ok(v) = i.try_immediate(1)
            && (v & 15) == 0
        {
            return;
        }
        *aligned16 &= !(1u16 << d);
    }
}

fn update_xmm_hi_zero(xmm_hi_zero: &mut [u8; 16], i: &iced_x86::Instruction) {
    if i.op0_kind() != OpKind::Register {
        return;
    }
    let r0 = i.op0_register();
    if r0.is_ymm() {
        xmm_hi_zero[r0.number()] = 0;
        return;
    }
    if !r0.is_xmm() {
        return;
    }
    let idx = r0.number();
    let m = i.mnemonic();
    match m {
        Xorps | Xorpd | Pxor if i.op1_kind() == OpKind::Register && i.op1_register() == r0 => {
            xmm_hi_zero[idx] = 2;
        }
        Movss if i.op1_kind() == OpKind::Memory => {
            xmm_hi_zero[idx] = 2;
        }
        Movd => {
            xmm_hi_zero[idx] = 2;
        }
        Movsd if i.op1_kind() == OpKind::Memory => {
            xmm_hi_zero[idx] = 1;
        }
        Movq => {
            xmm_hi_zero[idx] = 1;
        }
        Movaps | Movups | Movapd | Movupd | Movdqa | Movdqu
            if i.op1_kind() == OpKind::Register && i.op1_register().is_xmm() =>
        {
            xmm_hi_zero[idx] = xmm_hi_zero[i.op1_register().number()];
        }
        Movss | Addss | Subss | Mulss | Divss | Sqrtss | Minss | Maxss | Cvtsi2ss | Cvtsd2ss => {}
        Movsd | Addsd | Subsd | Mulsd | Divsd | Sqrtsd | Minsd | Maxsd | Cvtsi2sd | Cvtss2sd => {
            if xmm_hi_zero[idx] >= 1 {
                xmm_hi_zero[idx] = 1;
            }
        }
        Ucomiss | Ucomisd | Comiss | Comisd | Ptest => {}
        _ => {
            xmm_hi_zero[idx] = 0;
        }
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
