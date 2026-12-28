#![cfg_attr(not(feature = "std"), no_std)]

//! Shared guest architectural state (`GuestState`) and execution exit contract
//! shared across RUNE (ARM64EC ABI), SPELL (Tier 0 JIT), CHARM (Tier 1),
//! MAGIC (Tier 2 AOT), CURSE (SEH/Unwind), WARD (Code Cache), and OMEN (Oracle).

pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub const RBX: usize = 3;
pub const RSP: usize = 4;
pub const RBP: usize = 5;
pub const RSI: usize = 6;
pub const RDI: usize = 7;
pub const R8: usize = 8;
pub const R9: usize = 9;
pub const R10: usize = 10;
pub const R11: usize = 11;
pub const R12: usize = 12;
pub const R13: usize = 13;
pub const R14: usize = 14;
pub const R15: usize = 15;

/// RFLAGS bit masks.
pub mod rflags {
    pub const CF: u64 = 1 << 0;
    pub const RESERVED1: u64 = 1 << 1;
    pub const PF: u64 = 1 << 2;
    pub const AF: u64 = 1 << 4;
    pub const ZF: u64 = 1 << 6;
    pub const SF: u64 = 1 << 7;
    pub const TF: u64 = 1 << 8;
    pub const IF: u64 = 1 << 9;
    pub const DF: u64 = 1 << 10;
    pub const OF: u64 = 1 << 11;
    pub const ARITH_MASK: u64 = CF | PF | AF | ZF | SF | OF;
    pub const DEFAULT: u64 = RESERVED1 | IF; // 0x202
}

/// Reason a translated ARM64 block returned control to the RUNE dispatcher.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExitKind {
    /// Normal branch/fallthrough to `state.rip`.
    Continue = 0,
    /// Guest `CALL` transferred to `state.rip` (return address already pushed on guest RSP).
    Call = 1,
    /// Guest `RET` popped `state.rip` (dispatcher checks EC exit-thunk return continuation).
    Ret = 2,
    /// Guest indirect jump `JMP r/m64` to `state.rip` (may target native ARM64EC code).
    IndirectJump = 3,
    /// Guest `SYSCALL` instruction (next RIP stored in `state.rip`, syscall PC in `exit_aux`).
    Syscall = 4,
    /// Guest `CPUID` instruction.
    Cpuid = 5,
    /// Guest `RDTSC` (`exit_aux == 0`) or `RDTSCP` (`exit_aux == 1`).
    Rdtsc = 6,
    /// Unimplemented instruction encountered at `state.rip`.
    Unimplemented = 7,
    /// Guest synchronous trap/exception (`INT3`, `UD2`, divide-by-zero, etc.).
    Trap = 8,
    /// Guest `XGETBV` instruction.
    Xgetbv = 9,
}

/// Architectural x86-64 thread state passed to every SPELL/CHARM/MAGIC block
/// via `extern "C" fn(*mut GuestState)`.
///
/// Layout is `#[repr(C, align(16))]` with stable field offsets verified by
/// compile-time assertions so JIT code can emit direct indexed loads/stores.
#[repr(C, align(16))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestState {
    /// General-purpose registers in x86-64 encoding order (`RAX`..`R15`).
    pub gpr: [u64; 16], // +0x000 .. +0x080
    /// Next guest instruction pointer.
    pub rip: u64, // +0x080
    /// Architectural RFLAGS (CF, PF, AF, ZF, SF, DF, OF, etc.).
    pub rflags: u64, // +0x088
    /// Guest GS segment base (equals ARM64EC TEB `x18` on Windows).
    pub gs_base: u64, // +0x090
    /// Guest FS segment base.
    pub fs_base: u64, // +0x098
    /// Exit reason set by the translated block before returning.
    pub exit_kind: u32, // +0x0a0
    /// MXCSR control/status register (default `0x1f80`).
    pub mxcsr: u32, // +0x0a4
    /// Auxiliary exit detail (e.g., trap code, RDTSCP flag, instruction length).
    pub exit_aux: u64, // +0x0a8
    /// x87 FPU control word (default `0x027f` on Windows x64).
    pub fpu_cw: u16, // +0x0b0
    /// x87 FPU status word.
    pub fpu_sw: u16, // +0x0b2
    /// x87 FPU tag word.
    pub fpu_tw: u16, // +0x0b4
    pub _pad0: u16, // +0x0b6
    pub _pad1: u64, // +0x0b8
    /// 16 × 128-bit XMM registers (low 64, high 64).
    pub xmm: [[u64; 2]; 16], // +0x0c0 .. +0x1c0
    /// Upper 128-bit halves for YMM0..YMM15 (AVX).
    pub ymm_hi: [[u64; 2]; 16], // +0x1c0 .. +0x2c0
    /// 8 × x87 stack registers (IEEE-754 f64 bit patterns for deterministic comparison).
    pub x87_st: [u64; 8], // +0x2c0 .. +0x300
}

impl Default for GuestState {
    fn default() -> Self {
        Self {
            gpr: [0; 16],
            rip: 0,
            rflags: rflags::DEFAULT,
            gs_base: 0,
            fs_base: 0,
            exit_kind: ExitKind::Continue as u32,
            mxcsr: 0x1f80,
            exit_aux: 0,
            fpu_cw: 0x027f,
            fpu_sw: 0,
            fpu_tw: 0xffff,
            _pad0: 0,
            _pad1: 0,
            xmm: [[0; 2]; 16],
            ymm_hi: [[0; 2]; 16],
            x87_st: [0; 8],
        }
    }
}

/// Stable byte offsets inside `GuestState` for JIT code generation and assembly shims.
pub mod offsets {
    use super::GuestState;
    use core::mem::offset_of;

    pub const GPR: usize = offset_of!(GuestState, gpr);
    pub const RIP: usize = offset_of!(GuestState, rip);
    pub const RFLAGS: usize = offset_of!(GuestState, rflags);
    pub const GS_BASE: usize = offset_of!(GuestState, gs_base);
    pub const FS_BASE: usize = offset_of!(GuestState, fs_base);
    pub const EXIT_KIND: usize = offset_of!(GuestState, exit_kind);
    pub const MXCSR: usize = offset_of!(GuestState, mxcsr);
    pub const EXIT_AUX: usize = offset_of!(GuestState, exit_aux);
    pub const FPU_CW: usize = offset_of!(GuestState, fpu_cw);
    pub const FPU_SW: usize = offset_of!(GuestState, fpu_sw);
    pub const XMM: usize = offset_of!(GuestState, xmm);
    pub const YMM_HI: usize = offset_of!(GuestState, ymm_hi);
    pub const X87_ST: usize = offset_of!(GuestState, x87_st);

    pub const fn gpr(index: usize) -> usize {
        GPR + index * 8
    }

    pub const fn xmm(index: usize) -> usize {
        XMM + index * 16
    }

    pub const fn ymm_hi(index: usize) -> usize {
        YMM_HI + index * 16
    }

    const _: () = {
        assert!(GPR == 0x000);
        assert!(RIP == 0x080);
        assert!(RFLAGS == 0x088);
        assert!(GS_BASE == 0x090);
        assert!(FS_BASE == 0x098);
        assert!(EXIT_KIND == 0x0a0);
        assert!(MXCSR == 0x0a4);
        assert!(EXIT_AUX == 0x0a8);
        assert!(XMM == 0x0c0);
        assert!(YMM_HI == 0x1c0);
        assert!(X87_ST == 0x2c0);
        assert!(core::mem::size_of::<GuestState>() == 0x300);
    };
}

/// Entry signature of every compiled HEX Tier 0/1/2 ARM64 block.
pub type BlockFn = unsafe extern "C" fn(*mut GuestState);

/// RUNE v2 maps every guest GPR, including RCX in x0. Unlike CHARM,
/// zero is a real register here. Shared with the CURSE fault reader.
pub const V2_GPRS: [u8; 16] = [8, 0, 1, 27, 15, 12, 25, 26, 2, 3, 4, 5, 19, 20, 21, 22];
