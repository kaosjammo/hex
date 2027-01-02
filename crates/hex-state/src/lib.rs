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
    /// Speculative hardware FP raised `FPSR.IOC`; XMM state restored to `state.rip`,
    /// `exit_aux` holds the trace entry RIP to recompile in exact FP mode.
    FpDeopt = 10,
    /// Tier-1 baseline entry countdown reached zero (`HEX_TIERED=1`); `state.rip` is
    /// the entry RIP to invalidate and promote to Tier-2 optimizing compilation.
    TierPromote = 11,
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
    // Compact fault-replay descriptor for a guarded x87 arithmetic step.
    pub x87_replay: u16, // +0x0b6
    pub _pad1: u64, // +0x0b8
    /// 16 × 128-bit XMM registers (low 64, high 64).
    pub xmm: [[u64; 2]; 16], // +0x0c0 .. +0x1c0
    /// Upper 128-bit halves for YMM0..YMM15 (AVX).
    pub ymm_hi: [[u64; 2]; 16], // +0x1c0 .. +0x2c0
    /// 8 × x87 64-bit significands (paired with `x87_se` for binary80 state).
    pub x87_st: [u64; 8], // +0x2c0 .. +0x300
    /// 8 × x87 16-bit sign + biased exponent halves.
    pub x87_se: [u16; 8], // +0x300 .. +0x310
    /// Staging buffer for x87 helper returns and deferred binary80 shadow values.
    pub x87_result: [u64; 2], // +0x310 .. +0x320
    /// Last x87 instruction pointer.
    pub x87_ip: u64, // +0x320
    /// Last x87 data operand pointer.
    pub x87_dp: u64, // +0x328
    /// Low 11 bits: last x87 opcode; bit 16: data pointer valid.
    pub x87_info: u64, // +0x330
    /// Pending x87/SIMD fault metadata for trap recovery.
    pub x87_fault: u64, // +0x338 .. +0x340
}

// Host virtual address width used to canonicalise 64-bit x87 pointers in FXRSTOR64/context restore.
pub const X87_POINTER_BITS: u32 = 48;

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
            x87_replay: 0,
            _pad1: 0,
            xmm: [[0; 2]; 16],
            ymm_hi: [[0; 2]; 16],
            x87_st: [0; 8],
            x87_se: [0; 8],
            x87_result: [0; 2],
            x87_ip: 0,
            x87_dp: 0,
            x87_info: 0,
            x87_fault: 0,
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
    pub const FPU_TW: usize = offset_of!(GuestState, fpu_tw);
    pub const X87_REPLAY: usize = offset_of!(GuestState, x87_replay);
    pub const XMM: usize = offset_of!(GuestState, xmm);
    pub const YMM_HI: usize = offset_of!(GuestState, ymm_hi);
    pub const X87_ST: usize = offset_of!(GuestState, x87_st);
    pub const X87_SE: usize = offset_of!(GuestState, x87_se);
    pub const X87_RESULT: usize = offset_of!(GuestState, x87_result);
    pub const X87_IP: usize = offset_of!(GuestState, x87_ip);
    pub const X87_DP: usize = offset_of!(GuestState, x87_dp);
    pub const X87_INFO: usize = offset_of!(GuestState, x87_info);
    pub const X87_FAULT: usize = offset_of!(GuestState, x87_fault);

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
        assert!(X87_REPLAY == 0x0b6);
        assert!(XMM == 0x0c0);
        assert!(YMM_HI == 0x1c0);
        assert!(X87_ST == 0x2c0);
        assert!(X87_SE == 0x300);
        assert!(X87_RESULT == 0x310);
        assert!(X87_IP == 0x320);
        assert!(X87_DP == 0x328);
        assert!(X87_INFO == 0x330);
        assert!(X87_FAULT == 0x338);
        assert!(core::mem::size_of::<GuestState>() == 0x340);
    };
}

/// Entry signature of every compiled HEX Tier 0/1/2 ARM64 block.
pub type BlockFn = unsafe extern "C" fn(*mut GuestState);

/// RUNE v2 maps every guest GPR, including RCX in x0. Unlike CHARM,
/// zero is a real register here. Shared with the CURSE fault reader.
pub const V2_GPRS: [u8; 16] = [8, 0, 1, 27, 15, 29, 25, 26, 2, 3, 4, 5, 19, 20, 21, 22];

/// Fault-time flag reconstruction recipe. Allows translated code to skip eager
/// RFLAGS materialisation before potentially-faulting memory instructions while
/// still reconstructing exact architectural EFLAGS if a hardware exception fires.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum FlagOp {
    /// `GuestState.rflags` is already canonical.
    #[default]
    None = 0,
    /// `dst = old_dst + rhs` (32/64-bit, `lhs_reg != rhs_reg`).
    Add = 1,
    /// `dst = old_dst - rhs` (32/64-bit, `lhs_reg != rhs_reg`).
    Sub = 2,
    /// `lhs - rhs` (neither operand modified, 8/16/32/64-bit).
    Cmp = 3,
    /// Logical result already in `lhs_reg` (`CF=OF=AF=0`, `ZF/SF/PF` from result).
    Logic = 4,
    /// `lhs & rhs` (neither operand modified, 8/16/32/64-bit).
    Test = 5,
    /// `dst = old_dst + 1`, preserving `CF` from `GuestState.rflags`.
    Inc = 6,
    /// `dst = old_dst - 1`, preserving `CF` from `GuestState.rflags`.
    Dec = 7,
    /// Constant zero result (`xor r, r` / `sub r, r`): `ZF=1, PF=1`, others 0.
    ZeroConst = 8,
    /// `dst = old_dst + 1` with known `CF = 0`.
    IncCf0 = 9,
    /// `dst = old_dst + 1` with known `CF = 1`.
    IncCf1 = 10,
    /// `dst = old_dst - 1` with known `CF = 0`.
    DecCf0 = 11,
    /// `dst = old_dst - 1` with known `CF = 1`.
    DecCf1 = 12,
    /// `dst = old_dst + 1` with `CF` taken directly from ARM64 `Cpsr.C` (bit 29).
    IncCpsrC = 13,
    /// `dst = old_dst + 1` with `CF` taken inverted from ARM64 `Cpsr.C` (`!C`, after sub/cmp).
    IncCpsrCInv = 14,
    /// `dst = old_dst - 1` with `CF` taken directly from ARM64 `Cpsr.C` (bit 29).
    DecCpsrC = 15,
    /// `dst = old_dst - 1` with `CF` taken inverted from ARM64 `Cpsr.C` (`!C`, after sub/cmp).
    DecCpsrCInv = 16,
    /// `BT r, imm`: updates ONLY `CF = (lhs_reg >> imm) & 1`, preserving `OF/SF/ZF/AF/PF`.
    Bt = 17,
    /// `ROL r, imm` (`imm != 0`): updates ONLY `CF/OF` from rotated result `lhs_reg`.
    Rol = 18,
    /// `ROR r, imm` (`imm != 0`): updates ONLY `CF/OF` from rotated result `lhs_reg`.
    Ror = 19,
    /// 2/3-op signed `IMUL` (`lhs * rhs`): updates `CF = OF = signed_overflow` (32/64-bit).
    Imul = 20,
    /// `SHL/SAL r, imm` (`1 <= imm < w`): pre-shift value in `lhs_reg` (`SCRATCH_T0`), count in `imm`.
    Shl = 21,
    /// `SHR r, imm` (`1 <= imm < w`): pre-shift value in `lhs_reg` (`SCRATCH_T0`), count in `imm`.
    Shr = 22,
    /// `SAR r, imm` (`1 <= imm < w`): pre-shift value in `lhs_reg` (`SCRATCH_T0`), count in `imm`.
    Sar = 23,
    /// ARM64 `fcmp` NZCV in `cpsr` -> x86 `UCOMIS`/`COMIS` flags (`CF=N^V`, `PF=V`, `ZF=Z|V`).
    FpCmp = 24,
    /// `CMP r32/r64, imm` whose `lhs_reg` was subsequently adjusted by `LEA r, [r + delta]`
    /// with signed `delta` in `-128..=127` stored in `rhs_reg as i8` (`lhs_orig = r - delta`).
    CmpImmAdj = 25,
    /// `DEC r32/r64` with post-op result in `lhs_reg` and saved incoming `CF` in host `T2` (`x9[0]`).
    DecT2Cf = 26,
    /// `INC r32/r64` with post-op result in `lhs_reg` and saved incoming `CF` in host `T2` (`x9[0]`).
    IncT2Cf = 27,
}

impl FlagOp {
    /// Canonical single-source-of-truth decoder for serialized `FlagOp` discriminants
    /// shared by `hex-curse` SEH fault recovery and `hex-rune` Grimoire v2 persistence.
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Add),
            2 => Some(Self::Sub),
            3 => Some(Self::Cmp),
            4 => Some(Self::Logic),
            5 => Some(Self::Test),
            6 => Some(Self::Inc),
            7 => Some(Self::Dec),
            8 => Some(Self::ZeroConst),
            9 => Some(Self::IncCf0),
            10 => Some(Self::IncCf1),
            11 => Some(Self::DecCf0),
            12 => Some(Self::DecCf1),
            13 => Some(Self::IncCpsrC),
            14 => Some(Self::IncCpsrCInv),
            15 => Some(Self::DecCpsrC),
            16 => Some(Self::DecCpsrCInv),
            17 => Some(Self::Bt),
            18 => Some(Self::Rol),
            19 => Some(Self::Ror),
            20 => Some(Self::Imul),
            21 => Some(Self::Shl),
            22 => Some(Self::Shr),
            23 => Some(Self::Sar),
            24 => Some(Self::FpCmp),
            25 => Some(Self::CmpImmAdj),
            26 => Some(Self::DecT2Cf),
            27 => Some(Self::IncT2Cf),
            _ => Option::None,
        }
    }
}

/// Sentinel `FlagRecipe::lhs_reg` value indicating host scratch register `T0` (`x6`).
pub const SCRATCH_T0: u8 = 16;
/// Sentinel `FlagRecipe::rhs_reg` value indicating host scratch register `T1` (`x7`).
pub const SCRATCH_T1: u8 = 17;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FlagRecipe {
    pub op: FlagOp,
    pub width: u8,
    pub lhs_reg: u8,
    pub rhs_reg: u8,
    pub imm: i32,
}

impl FlagRecipe {
    pub const NONE: Self = Self {
        op: FlagOp::None,
        width: 0,
        lhs_reg: 0,
        rhs_reg: 0xff,
        imm: 0,
    };

    /// Whether `self.rhs_reg` encodes a guest/scratch register index (false when repurposed
    /// for a signed adjustment delta such as `FlagOp::CmpImmAdj`).
    #[inline]
    pub const fn uses_rhs_reg(self) -> bool {
        !matches!(self.op, FlagOp::CmpImmAdj)
    }

    /// Reconstruct exact x86-64 RFLAGS from `base_rflags` and the recovered
    /// guest GPR values at the faulting instruction boundary.
    pub fn reconstruct(self, base_rflags: u64, gpr: &[u64; 16]) -> u64 {
        self.reconstruct_with_ctx(base_rflags, gpr, 0, 0)
    }

    /// Reconstruct exact x86-64 RFLAGS, also supplying host scratch `T0` (`x6`)
    /// when `lhs_reg == SCRATCH_T0`.
    pub fn reconstruct_with_t0(self, base_rflags: u64, gpr: &[u64; 16], t0: u64) -> u64 {
        self.reconstruct_with_ctx(base_rflags, gpr, t0, 0)
    }

    /// Reconstruct exact x86-64 RFLAGS, supplying host scratch `T0` (`x6`) and
    /// ARM64 `Cpsr` (for hardware `NZCV.C` bit 29).
    pub fn reconstruct_with_ctx(
        self,
        base_rflags: u64,
        gpr: &[u64; 16],
        t0: u64,
        cpsr: u32,
    ) -> u64 {
        self.reconstruct_with_t0_t1_cpsr(base_rflags, gpr, t0, 0, cpsr)
    }

    /// Reconstruct exact x86-64 RFLAGS, supplying host scratch `T0` (`x6`),
    /// `T1` (`x7`), and ARM64 `Cpsr` (for hardware `NZCV.C` bit 29).
    pub fn reconstruct_with_t0_t1_cpsr(
        self,
        base_rflags: u64,
        gpr: &[u64; 16],
        t0: u64,
        t1: u64,
        cpsr: u32,
    ) -> u64 {
        self.reconstruct_with_t0_t1_t2_cpsr(base_rflags, gpr, t0, t1, 0, cpsr)
    }

    /// Reconstruct exact x86-64 RFLAGS, supplying host scratch `T0` (`x6`),
    /// `T1` (`x7`), `T2` (`x9`), and ARM64 `Cpsr` (for hardware `NZCV.C` bit 29).
    pub fn reconstruct_with_t0_t1_t2_cpsr(
        self,
        base_rflags: u64,
        gpr: &[u64; 16],
        t0: u64,
        t1: u64,
        t2: u64,
        cpsr: u32,
    ) -> u64 {
        if self.op == FlagOp::None {
            return base_rflags;
        }
        let w = self.width as u32;
        let mask = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
        let sign_bit = 1u64 << (w - 1);
        let rhs_val = if !self.uses_rhs_reg() {
            self.imm as i64 as u64
        } else if self.rhs_reg < 16 {
            gpr[self.rhs_reg as usize]
        } else if self.rhs_reg == SCRATCH_T1 {
            t1
        } else {
            self.imm as i64 as u64
        } & mask;
        let lhs_val = if self.lhs_reg < 16 {
            gpr[self.lhs_reg as usize] & mask
        } else if self.lhs_reg == SCRATCH_T0 {
            t0 & mask
        } else {
            0
        };
        if self.op == FlagOp::Bt {
            let bit = (self.imm as u32) & (w - 1);
            let mut f = base_rflags & !rflags::CF;
            if ((lhs_val >> bit) & 1) != 0 {
                f |= rflags::CF;
            }
            return f;
        }
        if matches!(self.op, FlagOp::Rol | FlagOp::Ror) {
            let mut f = base_rflags & !(rflags::CF | rflags::OF);
            let (cf, of) = if self.op == FlagOp::Rol {
                let cf = lhs_val & 1;
                let of = ((lhs_val >> (w - 1)) ^ cf) & 1;
                (cf, of)
            } else {
                let cf = (lhs_val >> (w - 1)) & 1;
                let of = ((lhs_val >> (w - 2)) ^ cf) & 1;
                (cf, of)
            };
            if cf != 0 {
                f |= rflags::CF;
            }
            if of != 0 {
                f |= rflags::OF;
            }
            return f;
        }
        if self.op == FlagOp::FpCmp {
            let n = (cpsr >> 31) & 1;
            let z = (cpsr >> 30) & 1;
            let v = (cpsr >> 28) & 1;
            let cf = (n ^ v) as u64;
            let pf = v as u64;
            let zf = (z | v) as u64;
            return (base_rflags & !rflags::ARITH_MASK) | cf | (pf << 2) | (zf << 6);
        }
        if self.op == FlagOp::Imul {
            let ovf = if w == 64 {
                let prod = (lhs_val as i64 as i128).wrapping_mul(rhs_val as i64 as i128);
                prod != (prod as i64 as i128)
            } else {
                let prod = (lhs_val as i32 as i64).wrapping_mul(rhs_val as i32 as i64);
                prod != (prod as i32 as i64)
            };
            let mut f = base_rflags & !(rflags::CF | rflags::OF);
            if ovf {
                f |= rflags::CF | rflags::OF;
            }
            return f;
        }
        if matches!(self.op, FlagOp::Shl | FlagOp::Shr | FlagOp::Sar) {
            let op_code = match (self.op, w) {
                (FlagOp::Shl, 32) => lazy_flags::OP_SHL32,
                (FlagOp::Shl, 64) => lazy_flags::OP_SHL64,
                (FlagOp::Shr, 32) => lazy_flags::OP_SHR32,
                (FlagOp::Shr, 64) => lazy_flags::OP_SHR64,
                (FlagOp::Sar, 32) => lazy_flags::OP_SAR32,
                (FlagOp::Sar, 64) => lazy_flags::OP_SAR64,
                _ => return base_rflags,
            };
            return lazy_flags::reconstruct(base_rflags, op_code, lhs_val, self.imm as u64);
        }

        let mut flags = base_rflags & !rflags::ARITH_MASK;
        let set_szp = |f: &mut u64, res: u64| {
            if res == 0 {
                *f |= rflags::ZF;
            }
            if res & sign_bit != 0 {
                *f |= rflags::SF;
            }
            if ((res as u8).count_ones() & 1) == 0 {
                *f |= rflags::PF;
            }
        };

        match self.op {
            FlagOp::None
            | FlagOp::Bt
            | FlagOp::Rol
            | FlagOp::Ror
            | FlagOp::Imul
            | FlagOp::Shl
            | FlagOp::Shr
            | FlagOp::Sar
            | FlagOp::FpCmp => {
                return base_rflags;
            }
            FlagOp::ZeroConst => {
                flags |= rflags::ZF | rflags::PF;
            }
            FlagOp::Logic => {
                set_szp(&mut flags, lhs_val);
            }
            FlagOp::Test => {
                set_szp(&mut flags, lhs_val & rhs_val);
            }
            FlagOp::Add
            | FlagOp::Inc
            | FlagOp::IncCf0
            | FlagOp::IncCf1
            | FlagOp::IncCpsrC
            | FlagOp::IncCpsrCInv
            | FlagOp::IncT2Cf => {
                let b = if self.op == FlagOp::Add { rhs_val } else { 1 };
                let res = lhs_val;
                let a = res.wrapping_sub(b) & mask;
                set_szp(&mut flags, res);
                if ((a ^ b ^ res) & 0x10) != 0 {
                    flags |= rflags::AF;
                }
                if ((!(a ^ b) & (a ^ res)) & sign_bit) != 0 {
                    flags |= rflags::OF;
                }
                match self.op {
                    FlagOp::Inc => flags |= base_rflags & rflags::CF,
                    FlagOp::IncCf0 => {}
                    FlagOp::IncCf1 => flags |= rflags::CF,
                    FlagOp::IncCpsrC => {
                        if ((cpsr >> 29) & 1) != 0 {
                            flags |= rflags::CF;
                        }
                    }
                    FlagOp::IncCpsrCInv => {
                        if ((cpsr >> 29) & 1) == 0 {
                            flags |= rflags::CF;
                        }
                    }
                    FlagOp::IncT2Cf => {
                        if (t2 & 1) != 0 {
                            flags |= rflags::CF;
                        }
                    }
                    _ => {
                        if res < a {
                            flags |= rflags::CF;
                        }
                    }
                }
            }
            FlagOp::Sub
            | FlagOp::Dec
            | FlagOp::DecCf0
            | FlagOp::DecCf1
            | FlagOp::DecCpsrC
            | FlagOp::DecCpsrCInv
            | FlagOp::DecT2Cf
            | FlagOp::Cmp
            | FlagOp::CmpImmAdj => {
                let (a, b, res) = match self.op {
                    FlagOp::Cmp => (lhs_val, rhs_val, lhs_val.wrapping_sub(rhs_val) & mask),
                    FlagOp::CmpImmAdj => {
                        let delta = (self.rhs_reg as i8) as i64 as u64;
                        let orig = lhs_val.wrapping_sub(delta) & mask;
                        (orig, rhs_val, orig.wrapping_sub(rhs_val) & mask)
                    }
                    FlagOp::Dec
                    | FlagOp::DecCf0
                    | FlagOp::DecCf1
                    | FlagOp::DecCpsrC
                    | FlagOp::DecCpsrCInv
                    | FlagOp::DecT2Cf => {
                        let res = lhs_val;
                        (res.wrapping_add(1) & mask, 1, res)
                    }
                    _ => {
                        let res = lhs_val;
                        (res.wrapping_add(rhs_val) & mask, rhs_val, res)
                    }
                };
                set_szp(&mut flags, res);
                if ((a ^ b ^ res) & 0x10) != 0 {
                    flags |= rflags::AF;
                }
                if (((a ^ b) & (a ^ res)) & sign_bit) != 0 {
                    flags |= rflags::OF;
                }
                match self.op {
                    FlagOp::Dec => flags |= base_rflags & rflags::CF,
                    FlagOp::DecCf0 => {}
                    FlagOp::DecCf1 => flags |= rflags::CF,
                    FlagOp::DecCpsrC => {
                        if ((cpsr >> 29) & 1) != 0 {
                            flags |= rflags::CF;
                        }
                    }
                    FlagOp::DecCpsrCInv => {
                        if ((cpsr >> 29) & 1) == 0 {
                            flags |= rflags::CF;
                        }
                    }
                    FlagOp::DecT2Cf => {
                        if (t2 & 1) != 0 {
                            flags |= rflags::CF;
                        }
                    }
                    _ => {
                        if a < b {
                            flags |= rflags::CF;
                        }
                    }
                }
            }
        }
        flags
    }
}

/// Global lazy-flag encoding shared between `entry.S` (`hex_v2_flush_flags`),
/// `hex-charm` v2 codegen, and `hex-rune` fault recovery (`ResetToConsistentState`).
///
/// Encoding: `(kind << 2) | size_code` where:
/// - `size_code`: `0=8-bit, 1=16-bit, 2=32-bit, 3=64-bit`
/// - `kind`: `1=Logic, 2=Add, 3=Sub, 4=Inc, 5=Dec` (`0` = canonical `GuestState.rflags`).
pub mod lazy_flags {
    use crate::rflags;

    // Negative byte offsets from `x16` (`&ibc_slots[0]`), inside the 128-byte `V2ThreadCtx`
    // header preceding the IBC array. Accessible in 1 instruction via `LDUR`/`STUR` and `LDP`/`STP`.
    pub const OP_OFF: i32 = -128; // [x16, #-0x80] lazy_op (0 = canonical GuestState.rflags)
    pub const LHS_OFF: i32 = -120; // [x16, #-0x78] lazy_lhs
    pub const RHS_OFF: i32 = -112; // [x16, #-0x70] lazy_rhs
    pub const FN_OFF: i32 = -104; // [x16, #-0x68] &hex_v2_flush_flags
    pub const FN_CF_OFF: i32 = -96; // [x16, #-0x60] &hex_v2_flush_cf
    pub const ANCHOR_OFF: i32 = -88; // [x16, #-0x58] img_anchor (also resident in x11)
    pub const RET_IBC_OFF: i32 = -80; // [x16, #-0x50] &hex_v2_ret_ibc
    pub const EXIT_FN_OFF: i32 = -72; // [x16, #-0x48] &hex_v2_exit
    pub const RAS_BASE_SP_OFF: i32 = -64; // [x16, #-0x40] saved callee-save sp (entry.S)
    pub const RAS_TOP_SP_OFF: i32 = -56; // [x16, #-0x38] initial aligned RAS sp
    pub const RAS_MIS_OFF: i32 = -48; // [x16, #-0x30] &hex_v2_ras_mismatch
    pub const LR_TMP_OFF: i32 = -40; // [x16, #-0x28] scratch LR save across flush calls
    pub const SPILL_X6_OFF: i32 = -32; // [x16, #-0x20] x6 spill inside flush_flags
    pub const SPILL_X7_OFF: i32 = -24; // [x16, #-0x18] x7 spill inside flush_flags
    pub const Q13_SPILL_OFF: i32 = -16; // [x16, #-0x10] 16-byte aligned q13 spill (isa.rs)

    pub const KIND_LOGIC: u64 = 1;
    pub const KIND_ADD: u64 = 2;
    pub const KIND_SUB: u64 = 3;
    pub const KIND_INC: u64 = 4;
    pub const KIND_DEC: u64 = 5;
    /// Bit 5 set => packed immediate in bits [59:7], sign in bit 6, op in bits [4:0].
    pub const IMM_FLAG: u64 = 32;
    /// Bit 6 set (with `IMM_FLAG`) => negate the packed magnitude in bits [59:7].
    pub const IMM_NEG_FLAG: u64 = 64;
    /// Direct shift lazy-flag ops (32/64-bit, immediate count `1 <= rhs < width`).
    pub const OP_SHL32: u64 = 24;
    pub const OP_SHL64: u64 = 25;
    pub const OP_SHR32: u64 = 26;
    pub const OP_SHR64: u64 = 27;
    pub const OP_SAR32: u64 = 28;
    pub const OP_SAR64: u64 = 29;
    /// Deferred `UCOMIS`/`COMIS` flags: `lazy_lhs` holds raw ARM64 `NZCV` (`mrs x10, nzcv`).
    pub const OP_FPCMP: u64 = 30;

    #[inline]
    pub const fn encode(kind: u64, width: u32) -> u64 {
        let sc = match width {
            8 => 0,
            16 => 1,
            32 => 2,
            64 => 3,
            _ => 0,
        };
        (kind << 2) | sc
    }

    /// Encode `Add`/`Sub` with a non-negative immediate `0 <= imm < (1 << 25)` into `lazy_op`
    /// (`(imm << 7) | encode(kind, width) | IMM_FLAG`), cutting runtime lazy flag
    /// emission to 2-3 instructions and 1 `STP` store (without touching `T1`).
    #[inline]
    pub const fn encode_imm(kind: u64, width: u32, imm: u64) -> u64 {
        (imm << 7) | encode(kind, width) | IMM_FLAG
    }

    /// Encode `Add`/`Sub` with a negative immediate `-abs_imm` (`1 <= abs_imm < (1 << 25)`)
    /// into `lazy_op` (`(abs_imm << 7) | encode(kind, width) | IMM_FLAG | IMM_NEG_FLAG`).
    #[inline]
    pub const fn encode_neg_imm(kind: u64, width: u32, abs_imm: u64) -> u64 {
        (abs_imm << 7) | encode(kind, width) | IMM_FLAG | IMM_NEG_FLAG
    }

    pub fn reconstruct(base_rflags: u64, op: u64, lhs: u64, rhs: u64) -> u64 {
        if op == 0 {
            return base_rflags;
        }
        let ovr_en = (op >> 63) != 0;
        let ovr_cf_only = ((op >> 62) & 1) != 0;
        let ovr_cf = (op >> 61) & 1;
        let ovr_of = (op >> 60) & 1;
        let mut flags = reconstruct_inner(base_rflags, op & 0x0fff_ffff_ffff_ffff, lhs, rhs);
        if ovr_en {
            flags = (flags & !rflags::CF) | (ovr_cf * rflags::CF);
            if !ovr_cf_only {
                flags = (flags & !rflags::OF) | (ovr_of * rflags::OF);
            }
        }
        flags
    }

    fn reconstruct_inner(base_rflags: u64, op: u64, lhs: u64, rhs: u64) -> u64 {
        if op == 0 {
            return base_rflags;
        }
        let (op, rhs) = if (op & IMM_FLAG) != 0 {
            let mag = op >> 7;
            let v = if (op & IMM_NEG_FLAG) != 0 {
                mag.wrapping_neg()
            } else {
                mag
            };
            (op & 31, v)
        } else {
            (op, rhs)
        };
        if op == OP_FPCMP {
            let n = (lhs >> 31) & 1;
            let z = (lhs >> 30) & 1;
            let v = (lhs >> 28) & 1;
            let mut flags = base_rflags & !rflags::ARITH_MASK;
            if (n | v) != 0 {
                flags |= rflags::CF;
            }
            if v != 0 {
                flags |= rflags::PF;
            }
            if (z | v) != 0 {
                flags |= rflags::ZF;
            }
            return flags;
        }
        if (OP_SHL32..=OP_SAR64).contains(&op) {
            let w: u32 = if (op & 1) == 1 { 64 } else { 32 };
            let mask = if w == 64 { u64::MAX } else { 0xffff_ffff };
            let sign_bit = 1u64 << (w - 1);
            let a = lhs & mask;
            let cnt = (rhs as u32) & (w - 1);
            if cnt == 0 {
                return base_rflags;
            }
            let (res, cf, of) = match op {
                OP_SHL32 | OP_SHL64 => {
                    let res = (a << cnt) & mask;
                    let cf = (a >> (w - cnt)) & 1;
                    let of = cf ^ ((res >> (w - 1)) & 1);
                    (res, cf, of)
                }
                OP_SHR32 | OP_SHR64 => {
                    let res = a >> cnt;
                    let cf = (a >> (cnt - 1)) & 1;
                    let of = (a >> (w - 1)) & 1;
                    (res, cf, of)
                }
                OP_SAR32 | OP_SAR64 => {
                    let res = if w == 64 {
                        ((a as i64) >> cnt) as u64
                    } else {
                        ((a as i32) >> cnt) as u32 as u64
                    };
                    let cf = (a >> (cnt - 1)) & 1;
                    (res, cf, 0)
                }
                _ => unreachable!(),
            };
            let mut flags = base_rflags & !(rflags::CF | rflags::PF | rflags::ZF | rflags::SF | rflags::OF);
            if cf != 0 {
                flags |= rflags::CF;
            }
            if of != 0 {
                flags |= rflags::OF;
            }
            if res == 0 {
                flags |= rflags::ZF;
            }
            if res & sign_bit != 0 {
                flags |= rflags::SF;
            }
            if ((res as u8).count_ones() & 1) == 0 {
                flags |= rflags::PF;
            }
            return flags;
        }
        let kind = op >> 2;
        let w = 8u32 << (op & 3);
        let mask = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
        let sign_bit = 1u64 << (w - 1);
        let a = lhs & mask;
        let b = if kind >= KIND_INC { 1 } else { rhs & mask };
        let mut flags = base_rflags & !rflags::ARITH_MASK;
        let set_szp = |f: &mut u64, res: u64| {
            if res == 0 {
                *f |= rflags::ZF;
            }
            if res & sign_bit != 0 {
                *f |= rflags::SF;
            }
            if ((res as u8).count_ones() & 1) == 0 {
                *f |= rflags::PF;
            }
        };
        match kind {
            KIND_LOGIC => {
                set_szp(&mut flags, a);
            }
            KIND_ADD | KIND_INC => {
                let res = a.wrapping_add(b) & mask;
                set_szp(&mut flags, res);
                if ((a ^ b ^ res) & 0x10) != 0 {
                    flags |= rflags::AF;
                }
                if ((!(a ^ b) & (a ^ res)) & sign_bit) != 0 {
                    flags |= rflags::OF;
                }
                if kind == KIND_INC {
                    flags |= base_rflags & rflags::CF;
                } else if res < a {
                    flags |= rflags::CF;
                }
            }
            KIND_SUB | KIND_DEC => {
                let res = a.wrapping_sub(b) & mask;
                set_szp(&mut flags, res);
                if ((a ^ b ^ res) & 0x10) != 0 {
                    flags |= rflags::AF;
                }
                if (((a ^ b) & (a ^ res)) & sign_bit) != 0 {
                    flags |= rflags::OF;
                }
                if kind == KIND_DEC {
                    flags |= base_rflags & rflags::CF;
                } else if a < b {
                    flags |= rflags::CF;
                }
            }
            _ => return base_rflags,
        }
        flags
    }
}
