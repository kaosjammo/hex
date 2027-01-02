//! Extended direct AArch64 lowering for RUNE v2:
//! - BMI1 / BMI2 (`ANDN`, `BEXTR`, `BLSI`, `BLSMSK`, `BLSR`, `BZHI`, `MULX`,
//!   `RORX`, `SARX`, `SHLX`, `SHRX`)
//! - SSSE3 (`PSHUFB`, `PABSB/W/D`, `PALIGNR`, `PHADDW/D`, `PHSUBW/D`, `PSIGNB/W/D`)
//! - SSE4.1 / SSE4.2 (`PMOVSX*`, `PMOVZX*`, `PMULLD`, `PMAXS*/PMINS*/PMAXU*/PMINU*`,
//!   `PCMPEQQ`, `PCMPGTQ`, `PINSRB/W/D/Q`, `PEXTRB/W/D/Q`, `PTEST`,
//!   `PBLENDVB`/`BLENDVPS`/`BLENDVPD`/`PBLENDW`/`BLENDPS`/`BLENDPD`,
//!   `ROUNDPS`/`ROUNDPD`/`ROUNDSS`/`ROUNDSD`, hardware `CRC32`)
//! - AVX / AVX2 / FMA3 (128-bit & 256-bit moves, `VZEROUPPER`/`VZEROALL`,
//!   packed integer/FP 3-operand ALU, `VPSHUFB`/`VPSHUFD`/`VPBROADCAST*`, shifts,
//!   and single-rounding `VFMADD*`/`VFMSUB*`/`VFNMADD*`/`VFNMSUB*`)
use super::emit::{
    Addr, EA, EaCache, EmitCtx, Nzcv, Outcome, T0, T1, T2, T3, emit_clear_lazy, emit_load,
    emit_store, emit_store_lazy_logic, emit_vload, emit_vstore, gpr, is_high_byte, is_ordered_mem,
    mem_addr, read_gpr_zext,
};

#[inline]
fn xmm_host(r: Reg) -> Option<u32> {
    super::emit::xmm_host(r, [0xff, 0xff])
}
use hex_spell::{
    arm64::{Asm, EQ, HS, LO, NE, ZR},
    width,
};
use hex_state::offsets as off;
use iced_x86::{Instruction as I, Mnemonic::*, OpKind, Register as Reg};

#[inline]
fn is_valid_mem(i: &I) -> bool {
    !i.memory_base().is_gpr16() && !i.memory_index().is_gpr16()
}

/// Returns `true` if `emit_ext` handles instruction `i` natively in RUNE v2.
/// Used as the single source of truth by `trace::fast_preflight` and `v2::emit`.
pub(crate) fn supports(i: &I, has_crypto: bool) -> bool {
    if i.is_invalid()
        || i.encoding() == iced_x86::EncodingKind::EVEX
        || i.has_lock_prefix()
        || i.has_rep_prefix()
        || i.has_repne_prefix()
        || !is_valid_mem(i)
    {
        return false;
    }
    if super::handles_mmx(i) {
        return true;
    }
    let m = i.mnemonic();
    let w0 = width(i, 0);
    match m {
        // BMI1 & BMI2 (32/64-bit GPR)
        Andn => {
            matches!(w0, 32 | 64)
                && i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_gpr()
                && matches!(i.op2_kind(), OpKind::Register | OpKind::Memory)
        }
        Bextr | Shlx | Shrx | Sarx | Bzhi => {
            matches!(w0, 32 | 64)
                && i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr()
                && i.op2_kind() == OpKind::Register
                && i.op2_register().is_gpr()
                && matches!(i.op1_kind(), OpKind::Register | OpKind::Memory)
        }
        Blsi | Blsmsk | Blsr => {
            matches!(w0, 32 | 64)
                && i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr()
                && matches!(i.op1_kind(), OpKind::Register | OpKind::Memory)
        }
        Rorx => {
            matches!(w0, 32 | 64)
                && i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr()
                && matches!(i.op1_kind(), OpKind::Register | OpKind::Memory)
                && i.try_immediate(2).is_ok()
        }
        Mulx => {
            matches!(w0, 32 | 64)
                && i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_gpr()
                && matches!(i.op2_kind(), OpKind::Register | OpKind::Memory)
        }
        // SSE4.2 CRC32 (note: uses F2 prefix, so check outside repne exclusion if needed — handled below)
        Crc32 => {
            matches!(w0, 32 | 64)
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr()
                && matches!(width(i, 1), 8 | 16 | 32 | 64)
                && matches!(i.op1_kind(), OpKind::Register | OpKind::Memory)
        }
        Movbe => {
            i.op_count() == 2
                && matches!(w0, 16 | 32 | 64)
                && ((i.op0_kind() == OpKind::Register
                    && i.op0_register().is_gpr()
                    && i.op1_kind() == OpKind::Memory)
                    || (i.op0_kind() == OpKind::Memory
                        && i.op1_kind() == OpKind::Register
                        && i.op1_register().is_gpr()))
        }
        Aesenc | Aesenclast | Aesdec | Aesdeclast | Aesimc => {
            has_crypto
                && i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
        }
        Aeskeygenassist | Pclmulqdq => {
            has_crypto
                && i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
                && i.try_immediate(2).is_ok()
        }
        Pcmpestri | Pcmpestrm | Pcmpistri | Pcmpistrm => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
                && i.try_immediate(2).is_ok()
        }
        // SSSE3 + SSE4.1 128-bit XMM ops (MMX forms are routed via handles_mmx)
        Pshufb | Phsubw | Phsubd | Phaddsw | Phsubsw | Psignb | Psignw | Psignd | Pmaddubsw
        | Pmulhrsw | Packusdw | Pmuldq | Phminposuw | Pabsb | Pabsw | Pabsd | Phaddw | Phaddd
        | Pmovsxbw
        | Pmovsxbd | Pmovsxbq | Pmovsxwd | Pmovsxwq | Pmovsxdq | Pmovzxbw | Pmovzxbd | Pmovzxbq
        | Pmovzxwd | Pmovzxwq | Pmovzxdq | Pmulld | Pmaxsb | Pminsb | Pmaxsd | Pminsd | Pmaxuw
        | Pminuw | Pmaxud | Pminud | Pcmpeqq | Pcmpgtq | Ptest => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
        }
        Palignr => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
                && i.try_immediate(2).is_ok()
        }
        Pblendw | Blendps | Blendpd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
                && i.try_immediate(2).is_ok()
        }
        Pblendvb | Blendvps | Blendvpd => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
        }
        Roundps | Roundpd | Roundss | Roundsd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
                && i.try_immediate(2).is_ok_and(|imm| (imm & 4) == 0)
        }
        Pinsrb | Pinsrw | Pinsrd | Pinsrq => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_gpr())
                    || i.op1_kind() == OpKind::Memory)
                && i.try_immediate(2).is_ok()
        }
        Pextrb | Pextrw | Pextrd | Pextrq => {
            i.op_count() == 3
                && ((i.op0_kind() == OpKind::Register && i.op0_register().is_gpr())
                    || i.op0_kind() == OpKind::Memory)
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && i.try_immediate(2).is_ok()
        }
        // AVX / AVX2 / FMA3
        Vzeroupper | Vzeroall => true,
        Vmovdqa | Vmovdqu | Vmovaps | Vmovapd | Vmovups | Vmovupd | Vlddqu => {
            i.op_count() == 2
                && ((i.op0_kind() == OpKind::Register
                    && (i.op0_register().is_xmm() || i.op0_register().is_ymm()))
                    || (i.op1_kind() == OpKind::Register
                        && (i.op1_register().is_xmm() || i.op1_register().is_ymm())))
        }
        Vmovss | Vmovsd => {
            (i.op_count() == 2
                && ((i.op0_kind() == OpKind::Register
                    && i.op0_register().is_xmm()
                    && i.op1_kind() == OpKind::Memory)
                    || (i.op0_kind() == OpKind::Memory
                        && i.op1_kind() == OpKind::Register
                        && i.op1_register().is_xmm())))
                || (i.op_count() == 3
                    && i.op0_kind() == OpKind::Register
                    && i.op0_register().is_xmm()
                    && i.op1_kind() == OpKind::Register
                    && i.op1_register().is_xmm()
                    && i.op2_kind() == OpKind::Register
                    && i.op2_register().is_xmm())
        }
        Vmovd | Vmovq => {
            i.op_count() == 2
                && ((i.op0_kind() == OpKind::Register && i.op0_register().is_xmm())
                    || (i.op1_kind() == OpKind::Register && i.op1_register().is_xmm()))
        }
        Vmovlhps | Vmovhlps => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && i.op2_kind() == OpKind::Register
                && i.op2_register().is_xmm()
        }
        Vmovlps | Vmovhps | Vmovlpd | Vmovhpd => {
            (i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && i.op2_kind() == OpKind::Memory)
                || (i.op_count() == 2
                    && i.op0_kind() == OpKind::Memory
                    && i.op1_kind() == OpKind::Register
                    && i.op1_register().is_xmm())
        }
        Vmovddup | Vmovshdup | Vmovsldup | Vsqrtps | Vsqrtpd | Vcvtdq2ps => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && ((i.op1_kind() == OpKind::Register
                    && (i.op1_register().is_xmm() || i.op1_register().is_ymm()))
                    || i.op1_kind() == OpKind::Memory)
        }
        Vcvtdq2pd | Vcvtps2pd => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
        }
        Vcvtpd2ps => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register
                    && (i.op1_register().is_xmm() || i.op1_register().is_ymm()))
                    || i.op1_kind() == OpKind::Memory)
        }
        Vcvtsi2ss | Vcvtsi2sd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && matches!(width(i, 2), 32 | 64)
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_gpr())
                    || i.op2_kind() == OpKind::Memory)
        }
        Vcvtss2si | Vcvtsd2si | Vcvttss2si | Vcvttsd2si => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr()
                && matches!(width(i, 0), 32 | 64)
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
        }
        Vsqrtss | Vsqrtsd | Vcvtss2sd | Vcvtsd2ss => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
        }
        Vpxor | Vpor | Vpand | Vpandn | Vpaddb | Vpaddw | Vpaddd | Vpaddq | Vpsubb | Vpsubw
        | Vpsubd | Vpsubq | Vpmullw | Vpmulld | Vpmuludq | Vpmaddwd | Vpavgb | Vpavgw
        | Vpsadbw | Vpackuswb | Vpacksswb | Vpackssdw | Vpcmpeqb | Vpcmpeqw | Vpcmpeqd
        | Vpcmpeqq | Vpcmpgtb | Vpcmpgtw | Vpcmpgtd | Vpcmpgtq | Vpmaxsb | Vpminsb | Vpmaxsw
        | Vpminsw | Vpmaxsd | Vpminsd | Vpmaxub | Vpminub | Vpmaxuw | Vpminuw | Vpmaxud
        | Vpminud | Vpshufb | Vunpcklps | Vunpckhps | Vunpcklpd | Vunpckhpd | Vpunpcklbw
        | Vpunpcklwd | Vpunpckldq | Vpunpcklqdq | Vpunpckhbw | Vpunpckhwd | Vpunpckhdq
        | Vpunpckhqdq | Vaddps | Vaddpd | Vsubps | Vsubpd | Vmulps | Vmulpd | Vdivps | Vdivpd
        | Vminps | Vmaxps | Vminpd | Vmaxpd | Vxorps | Vxorpd | Vandps | Vandpd | Vorps
        | Vorpd | Vandnps | Vandnpd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && ((i.op0_register().is_xmm() && i.op1_register().is_xmm())
                    || (i.op0_register().is_ymm() && i.op1_register().is_ymm()))
                && ((i.op2_kind() == OpKind::Register
                    && (i.op2_register().is_xmm() || i.op2_register().is_ymm()))
                    || i.op2_kind() == OpKind::Memory)
        }
        Vaddss | Vaddsd | Vsubss | Vsubsd | Vmulss | Vmulsd | Vdivss | Vdivsd | Vminss
        | Vmaxss | Vminsd | Vmaxsd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
        }
        Vshufps | Vshufpd => {
            i.op_count() == 4
                && i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && ((i.op0_register().is_xmm() && i.op1_register().is_xmm())
                    || (i.op0_register().is_ymm() && i.op1_register().is_ymm()))
                && ((i.op2_kind() == OpKind::Register
                    && (i.op2_register().is_xmm() || i.op2_register().is_ymm()))
                    || i.op2_kind() == OpKind::Memory)
                && i.try_immediate(3).is_ok()
        }
        Vpshufd | Vpshuflw | Vpshufhw | Vpsllw | Vpslld | Vpsllq | Vpsrlw | Vpsrld | Vpsrlq
        | Vpsraw | Vpsrad if i.try_immediate(2).is_ok() => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && (if matches!(m, Vpshufd | Vpshuflw | Vpshufhw) {
                    (i.op1_kind() == OpKind::Register
                        && (i.op1_register().is_xmm() || i.op1_register().is_ymm()))
                        || i.op1_kind() == OpKind::Memory
                } else {
                    i.op1_kind() == OpKind::Register
                        && (i.op1_register().is_xmm() || i.op1_register().is_ymm())
                })
        }
        Vpbroadcastb | Vpbroadcastw | Vpbroadcastd | Vpbroadcastq | Vbroadcastss
        | Vbroadcastsd => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
        }
        Vbroadcastf128 | Vbroadcasti128 => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_ymm()
                && i.op1_kind() == OpKind::Memory
        }
        Vextractf128 | Vextracti128 => {
            i.op_count() == 3
                && ((i.op0_kind() == OpKind::Register && i.op0_register().is_xmm())
                    || i.op0_kind() == OpKind::Memory)
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_ymm()
                && i.try_immediate(2).is_ok()
        }
        Vinsertf128 | Vinserti128 => {
            i.op_count() == 4
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_ymm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_ymm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
                && i.try_immediate(3).is_ok()
        }
        Vperm2f128 | Vperm2i128 => {
            i.op_count() == 4
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_ymm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_ymm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_ymm())
                    || i.op2_kind() == OpKind::Memory)
                && i.try_immediate(3).is_ok()
        }
        Vpermq | Vpermpd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_ymm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_ymm())
                    || i.op1_kind() == OpKind::Memory)
                && i.try_immediate(2).is_ok()
        }
        Vmovmskps | Vmovmskpd | Vpmovmskb => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr()
                && i.op1_kind() == OpKind::Register
                && (i.op1_register().is_xmm() || i.op1_register().is_ymm())
        }
        Vfmadd132ps | Vfmadd213ps | Vfmadd231ps | Vfmadd132pd | Vfmadd213pd | Vfmadd231pd
        | Vfmsub132ps | Vfmsub213ps | Vfmsub231ps | Vfmsub132pd | Vfmsub213pd | Vfmsub231pd
        | Vfnmadd132ps | Vfnmadd213ps | Vfnmadd231ps | Vfnmadd132pd | Vfnmadd213pd
        | Vfnmadd231pd | Vfnmsub132ps | Vfnmsub213ps | Vfnmsub231ps | Vfnmsub132pd
        | Vfnmsub213pd | Vfnmsub231pd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && ((i.op0_register().is_xmm() && i.op1_register().is_xmm())
                    || (i.op0_register().is_ymm() && i.op1_register().is_ymm()))
                && ((i.op2_kind() == OpKind::Register
                    && (i.op2_register().is_xmm() || i.op2_register().is_ymm()))
                    || i.op2_kind() == OpKind::Memory)
        }
        Vfmadd132ss | Vfmadd213ss | Vfmadd231ss | Vfmadd132sd | Vfmadd213sd | Vfmadd231sd
        | Vfmsub132ss | Vfmsub213ss | Vfmsub231ss | Vfmsub132sd | Vfmsub213sd | Vfmsub231sd
        | Vfnmadd132ss | Vfnmadd213ss | Vfnmadd231ss | Vfnmadd132sd | Vfnmadd213sd
        | Vfnmadd231sd | Vfnmsub132ss | Vfnmsub213ss | Vfnmsub231ss | Vfnmsub132sd
        | Vfnmsub213sd | Vfnmsub231sd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
        }
        m if super::x87::handles(m) => true,
        _ => super::avx_ext::supports(i, has_crypto),
    }
}

/// Emit extended BMI1/BMI2/SSSE3/SSE4.1/SSE4.2/AVX/AVX2/FMA3 instructions directly in RUNE v2.
pub(super) fn emit_ext(
    a: &mut Asm,
    i: &I,
    w: u32,
    mask: u32,
    need_nzcv: bool,
    ctx: EmitCtx,
    cold_traps: &mut alloc::vec::Vec<(usize, u64)>,
) -> Outcome {
    if !supports(i, ctx.has_crypto) {
        return Outcome::UNHANDLED;
    }
    let m = i.mnemonic();
    match m {
        Andn | Bextr | Blsi | Blsmsk | Blsr | Shlx | Shrx | Sarx | Rorx | Bzhi | Mulx => {
            emit_bmi(a, i, w, mask, need_nzcv, ctx)
        }
        Crc32 => emit_crc32(a, i, ctx),
        Movbe => emit_movbe(a, i, w, ctx),
        Aesenc | Aesenclast | Aesdec | Aesdeclast | Aesimc | Aeskeygenassist | Pclmulqdq => {
            emit_crypto(a, i, ctx)
        }
        Pcmpestri | Pcmpestrm | Pcmpistri | Pcmpistrm => emit_pcmpstr(a, i, ctx),
        Pshufb | Pabsb | Pabsw | Pabsd | Palignr | Phaddw | Phaddd | Phaddsw | Phsubw | Phsubd
        | Phsubsw | Psignb | Psignw | Psignd | Pmaddubsw | Pmulhrsw | Packusdw | Pmuldq
        | Phminposuw | Pmovsxbw | Pmovsxbd | Pmovsxbq | Pmovsxwd | Pmovsxwq | Pmovsxdq | Pmovzxbw
        | Pmovzxbd
        | Pmovzxbq | Pmovzxwd | Pmovzxwq | Pmovzxdq | Pmulld | Pmaxsb | Pminsb | Pmaxsd | Pminsd
        | Pmaxuw | Pminuw | Pmaxud | Pminud | Pcmpeqq | Pcmpgtq | Pinsrb | Pinsrw | Pinsrd
        | Pinsrq | Pextrb | Pextrw | Pextrd | Pextrq | Ptest | Pblendw | Blendps | Blendpd
        | Pblendvb | Blendvps | Blendvpd | Roundps | Roundpd | Roundss | Roundsd => {
            emit_sse4(a, i, mask, ctx)
        }
        _ => {
            if super::avx_ext::supports(i, ctx.has_crypto) {
                super::avx_ext::emit(a, i, mask, ctx, cold_traps)
            } else {
                emit_avx(a, i, ctx, cold_traps)
            }
        }
    }
}

fn load_gpr_or_mem(a: &mut Asm, i: &I, op: u32, w: u32, tmp: u32, ctx: EmitCtx) -> u32 {
    if i.op_kind(op) == OpKind::Register {
        gpr(i.op_register(op))
    } else {
        let addr = mem_addr(a, i, w, ctx);
        emit_load(a, tmp, addr, w, is_ordered_mem(i, ctx), ctx);
        tmp
    }
}

/// Write exact SF/ZF/CF (with OF=AF=PF=0) into `GuestState.rflags` and clear `lazy_op`.
/// `res` holds the result (width `w`), `cf_reg` holds 0 or 1 in bit 0 (or `ZR` for CF=0).
fn emit_bmi_flags(a: &mut Asm, w: u32, res: u32, cf_reg: u32) {
    let sf = u32::from(w == 64) << 31;
    // Load existing rflags, clear arith bits (0x8d5), insert CF, ZF, SF.
    a.ldr_uimm(T3, 17, off::RFLAGS, 64);
    a.emit(0x9274_f160 | (T3 << 5) | T3); // Placeholder replaced below with bic!
    a.code.pop();
    a.imm(T2, 0x8d5);
    a.op(0x8a20_0000, T3, T3, T2); // bic x10, x10, #0x8d5
    if cf_reg != ZR {
        a.op(0xaa00_0000, T3, T3, cf_reg); // orr x10, x10, cf_reg (bit 0)
    }
    // ZF = (res == 0) << 6
    a.op(sf | 0x6b00_0000, ZR, res, ZR); // cmp res, #0
    a.set(T2, EQ);
    a.emit(0xaa00_1800 | (T2 << 16) | (T3 << 5) | T3); // orr x10, x10, x9, lsl #6
    // SF = ((res >> (w-1)) & 1) << 7
    a.bits(T2, res, w - 1, 1);
    a.emit(0xaa00_1c00 | (T2 << 16) | (T3 << 5) | T3); // orr x10, x10, x9, lsl #7
    a.str_uimm(T3, 17, off::RFLAGS, 64);
    emit_clear_lazy(a);
}

fn emit_bmi(a: &mut Asm, i: &I, w: u32, mask: u32, need_nzcv: bool, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let sf = u32::from(w == 64) << 31;
    let d = gpr(i.op0_register());
    match m {
        Shlx | Shrx | Sarx => {
            let src = load_gpr_or_mem(a, i, 1, w, T0, ctx);
            let cnt = gpr(i.op2_register());
            let opc = match m {
                Shlx => 0x1ac0_2000,
                Shrx => 0x1ac0_2400,
                Sarx => 0x1ac0_2800,
                _ => unreachable!(),
            };
            a.op(sf | opc, d, src, cnt);
            Outcome::keep()
        }
        Rorx => {
            let src = load_gpr_or_mem(a, i, 1, w, T0, ctx);
            let k = (i.try_immediate(2).unwrap() as u32) & (w - 1);
            a.ror_imm(d, src, k, w);
            Outcome::keep()
        }
        Mulx => {
            let lo_reg = gpr(i.op1_register());
            let src = load_gpr_or_mem(a, i, 2, w, T0, ctx);
            let rdx = gpr(Reg::RDX);
            if w == 32 {
                // 32x32 -> 64 unsigned in T1; low 32 -> lo_reg, high 32 -> hi_reg (d).
                // Per Intel SDM: if hi_reg == lo_reg, hi wins!
                a.op(0x9ba0_7c00, T1, rdx, src); // umull x7, w_rdx, w_src
                if lo_reg != d {
                    a.op(0x2a00_0000, lo_reg, ZR, T1); // mov w_lo, w7 (zero-extends)
                }
                a.bits(d, T1, 32, 32); // ubfx x_hi, x7, #32, #32
            } else {
                // Save low into T1 first in case lo_reg aliases rdx or src.
                a.mul_w(T1, rdx, src, 64);
                a.op(0x9bc0_7c00, T2, rdx, src); // umulh x9, x_rdx, x_src
                if lo_reg != d {
                    a.mov(lo_reg, T1);
                }
                a.mov(d, T2);
            }
            Outcome::keep()
        }
        Andn => {
            let s1 = gpr(i.op1_register());
            let s2 = load_gpr_or_mem(a, i, 2, w, T0, ctx);
            let flag_bits = if need_nzcv { 0x6000_0000 } else { 0 };
            // x86 ANDN dst, s1, s2 => (~s1) & s2 => ARM64 BIC dst, s2, s1
            a.op(sf | 0x0a20_0000 | flag_bits, d, s2, s1);
            if mask != 0 {
                emit_store_lazy_logic(a, w, d);
            }
            if need_nzcv {
                Outcome::set(Nzcv::int(false, false, false))
            } else {
                Outcome::keep()
            }
        }
        Blsi | Blsmsk | Blsr => {
            let src = load_gpr_or_mem(a, i, 1, w, T0, ctx);
            // Save original src in T0 if src == d and flags need CF = (src ==/!= 0).
            let orig = if mask != 0 && src == d {
                a.mov(T0, src);
                T0
            } else {
                src
            };
            match m {
                Blsi => {
                    a.op(sf | 0x4b00_0000, T1, ZR, orig); // neg T1, orig
                    a.op(sf | 0x0a00_0000, d, orig, T1); // and d, orig, T1
                }
                Blsmsk => {
                    a.sub_imm(T1, orig, 1, false, w, false);
                    a.op(sf | 0x4a00_0000, d, orig, T1); // eor d, orig, T1
                }
                Blsr => {
                    a.sub_imm(T1, orig, 1, false, w, false);
                    a.op(sf | 0x0a00_0000, d, orig, T1); // and d, orig, T1
                }
                _ => unreachable!(),
            }
            if mask != 0 {
                a.op(sf | 0x6b00_0000, ZR, orig, ZR); // cmp orig, #0
                a.set(T1, if m == Blsi { NE } else { EQ });
                emit_bmi_flags(a, w, d, T1);
                Outcome::clobber()
            } else {
                Outcome::keep()
            }
        }
        Bextr => {
            let src = load_gpr_or_mem(a, i, 1, w, T0, ctx);
            let ctrl = gpr(i.op2_register());
            // T1 = start = ctrl[7:0], T2 = len = ctrl[15:8]
            a.bits(T1, ctrl, 0, 8);
            a.bits(T2, ctrl, 8, 8);
            // shifted = (start < w) ? (src >> start) : 0
            a.op(sf | 0x1ac0_2400, T0, src, T1); // lsrv T0, src, T1
            a.sub_imm(ZR, T1, w, false, 32, true); // cmp w7, #w
            a.op(sf | 0x1a80_0000 | (LO << 12), T0, T0, ZR); // csel T0, T0, zr, lo
            // mask = (len < w) ? ((1 << len) - 1) : ~0
            a.imm(T3, 1);
            a.op(sf | 0x1ac0_2000, T3, T3, T2); // lslv T3, #1, len
            a.sub_imm(T3, T3, 1, false, w, false);
            a.sub_imm(ZR, T2, w, false, 32, true); // cmp w9, #w
            a.op(sf | 0x5a80_0000 | (LO << 12), T3, T3, ZR); // csinv T3, T3, zr, lo
            a.op(sf | 0x0a00_0000, d, T0, T3); // and d, T0, T3
            if mask != 0 {
                emit_store_lazy_logic(a, w, d);
            }
            Outcome::clobber()
        }
        Bzhi => {
            let src = load_gpr_or_mem(a, i, 1, w, T0, ctx);
            let idx = gpr(i.op2_register());
            a.bits(T1, idx, 0, 8); // n = idx[7:0]
            a.imm(T2, 1);
            a.op(sf | 0x1ac0_2000, T2, T2, T1); // lslv T2, #1, n
            a.sub_imm(T2, T2, 1, false, w, false); // (1 << n) - 1
            a.sub_imm(ZR, T1, w, false, 32, true); // cmp w7, #w
            a.op(sf | 0x5a80_0000 | (LO << 12), T2, T2, ZR); // csinv T2, T2, zr, lo
            a.op(sf | 0x0a00_0000, d, src, T2); // and d, src, T2
            if mask != 0 {
                a.set(T1, HS); // CF = (n >= w)
                emit_bmi_flags(a, w, d, T1);
            }
            Outcome::clobber()
        }
        _ => Outcome::UNHANDLED,
    }
}

fn emit_crc32(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let dst_w = width(i, 0);
    let src_w = width(i, 1);
    let d = gpr(i.op0_register());
    let src = if i.op1_kind() == OpKind::Register {
        if src_w == 8 && is_high_byte(i.op1_register()) {
            read_gpr_zext(a, i.op1_register(), 8, T0)
        } else {
            gpr(i.op1_register())
        }
    } else {
        let addr = mem_addr(a, i, src_w, ctx);
        emit_load(a, T0, addr, src_w, is_ordered_mem(i, ctx), ctx);
        T0
    };
    if ctx.has_crc32 {
        // Hardware Armv8.0-A CRC32C (Castagnoli): writes Wd (zero-extends to 64-bit Xd!).
        let opc = match src_w {
            8 => 0x1ac0_5000,  // crc32cb wd, wd, wm
            16 => 0x1ac0_5400, // crc32ch wd, wd, wm
            32 => 0x1ac0_5800, // crc32cw wd, wd, wm
            64 => 0x9ac0_5c00, // crc32cx wd, wd, xm
            _ => unreachable!(),
        };
        a.op(opc, d, d, src);
        let _ = dst_w; // Both 32-bit and 64-bit x86 CRC32 zero-extend the 32-bit CRC into dst!
        return Outcome::keep();
    }
    // Bit-by-bit software fallback for non-CRC32 hosts (polynomial 0x82f63b78).
    a.op(0x2a00_0000, T1, ZR, d); // mov w7, wd (zero-ext)
    if src_w < 64 {
        a.bits(T0, src, 0, src_w);
    } else {
        a.mov(T0, src);
    }
    a.imm(T2, 0x82f6_3b78);
    a.imm(T3, src_w as u64);
    let loop_top = a.pos();
    a.op(0x4a00_0000, EA, T1, T0); // eor w12, w7, w6
    a.lsr_imm(T1, T1, 1, 32);
    a.lsr_imm(T0, T0, 1, 64);
    a.emit(0x7200_019f); // tst w12, #1
    a.op(0x4a00_0000, EA, T1, T2); // eor w12, w7, poly
    a.op(0x1a80_0000 | (NE << 12), T1, EA, T1); // csel w7, w12, w7, ne
    a.sub_imm(T3, T3, 1, false, 32, true);
    a.back(NE, loop_top);
    a.op(0x2a00_0000, d, ZR, T1);
    Outcome::clobber()
}

/// Emit the horizontal unsigned 16-bit minimum + lowest lane index (`PHMINPOSUW`/`VPHMINPOSUW`)
/// for 8×u16 input in `v(s)` (`s <= 14`), writing `{min_val, min_idx, 0, 0, 0, 0, 0, 0}` to `v15`.
/// Does not clobber `v(s)` or `v14`.
pub(super) fn emit_phminposuw_body(a: &mut Asm, s: u32) {
    debug_assert!(s <= 14);
    a.emit(0x6e71_a800 | (s << 5) | 15); // uminv h15, v(s).8h
    a.emit(0x0e02_3c00 | (15 << 5) | T1); // umov w(T1), v15.h[0] (zero-extended min_val)
    a.emit(0x4e02_0400 | (15 << 5) | 15); // dup v15.8h, v15.h[0]
    a.emit(0x6e60_8c00 | (15 << 16) | (s << 5) | 15); // cmeq v15.8h, v(s).8h, v15.8h
    a.emit(0x0f08_8400 | (15 << 5) | 15); // shrn v15.8b, v15.8h, #8
    a.emit(0x9e66_0000 | (15 << 5) | T0); // fmov x(T0), d15
    a.emit(0xdac0_0000 | (T0 << 5) | T0); // rbit x(T0), x(T0)
    a.emit(0xdac0_1000 | (T0 << 5) | T0); // clz x(T0), x(T0) (8 * min_idx)
    a.emit(0xd343_fc00 | (T0 << 5) | T0); // lsr x(T0), x(T0), #3 (min_idx in 0..=7)
    a.emit(0xaa00_4000 | (T0 << 16) | (T1 << 5) | T0); // orr x(T0), x(T1), x(T0), lsl #16
    a.emit(0x9e67_0000 | (T0 << 5) | 15); // fmov d15, x(T0) (zeroes bits 127:64)
}

pub(super) fn load_xmm_any(a: &mut Asm, i: &I, op: u32, w: u32, scratch: u32, ctx: EmitCtx) -> u32 {
    if i.op_kind(op) == OpKind::Register {
        let r = i.op_register(op);
        if let Some(h) = xmm_host(r) {
            return h;
        }
        a.vldr_uimm(scratch, 17, off::xmm(r.number()), 128);
        scratch
    } else {
        let addr = mem_addr(a, i, w, ctx);
        emit_vload(a, scratch, addr, w, is_ordered_mem(i, ctx), ctx);
        scratch
    }
}

fn store_xmm_any(a: &mut Asm, dst_reg: Reg, src_v: u32) {
    if let Some(d) = xmm_host(dst_reg) {
        if d != src_v {
            a.emit(0x4ea0_1c00 | (src_v << 16) | (src_v << 5) | d);
        }
    } else {
        a.vstr_uimm(src_v, 17, off::xmm(dst_reg.number()), 128);
    }
}

fn emit_sse4(a: &mut Asm, i: &I, mask: u32, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    // PEXTRB/W/D/Q: op0 = r/m, op1 = xmm, op2 = imm8
    if matches!(m, Pextrb | Pextrw | Pextrd | Pextrq) {
        let (sz, w, idx_mask) = match m {
            Pextrb => (0u32, 8u32, 15u32),
            Pextrw => (1, 16, 7),
            Pextrd => (2, 32, 3),
            Pextrq => (3, 64, 1),
            _ => unreachable!(),
        };
        let s = load_xmm_any(a, i, 1, 128, 14, ctx);
        let idx = (i.immediate8() as u32) & idx_mask;
        let imm5 = (idx << (sz + 1)) | (1 << sz);
        let q = u32::from(sz == 3) << 30;
        if i.op0_kind() == OpKind::Register {
            let dst = i.op0_register();
            // PEXTRB/W/D to 32/64-bit GPR zero-extends!
            let d = gpr(dst);
            a.emit(0x0e00_3c00 | q | (imm5 << 16) | (s << 5) | d); // umov wd/xd, vs.{b,h,s,d}[idx]
        } else {
            a.emit(0x0e00_3c00 | q | (imm5 << 16) | (s << 5) | T0);
            let addr = mem_addr(a, i, w, ctx);
            emit_store(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
        }
        return Outcome::keep();
    }
    // PINSRB/W/D/Q: op0 = xmm, op1 = r/m, op2 = imm8
    if matches!(m, Pinsrb | Pinsrw | Pinsrd | Pinsrq) {
        let (sz, w, idx_mask) = match m {
            Pinsrb => (0u32, 8u32, 15u32),
            Pinsrw => (1, 16, 7),
            Pinsrd => (2, 32, 3),
            Pinsrq => (3, 64, 1),
            _ => unreachable!(),
        };
        let val = if i.op1_kind() == OpKind::Register {
            if w == 8 && is_high_byte(i.op1_register()) {
                read_gpr_zext(a, i.op1_register(), 8, T0)
            } else {
                gpr(i.op1_register())
            }
        } else {
            let addr = mem_addr(a, i, w, ctx);
            emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
            T0
        };
        let d_reg = i.op0_register();
        let d = if let Some(h) = xmm_host(d_reg) {
            h
        } else {
            a.vldr_uimm(14, 17, off::xmm(d_reg.number()), 128);
            14
        };
        let idx = (i.immediate8() as u32) & idx_mask;
        let imm5 = (idx << (sz + 1)) | (1 << sz);
        a.emit(0x4e00_1c00 | (imm5 << 16) | (val << 5) | d); // ins vd.{b,h,s,d}[idx], val
        store_xmm_any(a, d_reg, d);
        return Outcome::keep();
    }

    let d_reg = i.op0_register();
    // PTEST only reads op0 and op1, writes ZF and CF (clears OF/SF/AF/PF).
    if m == Ptest {
        let d = load_xmm_any(a, i, 0, 128, 15, ctx);
        let s = load_xmm_any(a, i, 1, 128, 14, ctx);
        if mask == 0 {
            return Outcome::keep();
        }
        // ZF = ((d & s) == 0)
        a.emit(0x4e20_1c00 | (s << 16) | (d << 5) | 15); // and v15.16b, vd, vs
        a.emit(0x6ea0_a400 | (15 << 16) | (15 << 5) | 15); // umaxp v15.4s, v15.4s, v15.4s
        a.emit(0x9e66_0000 | (15 << 5) | T0); // fmov x6, d15
        // CF = (((!d) & s) == 0) = ((s & ~d) == 0)
        a.emit(0x4e60_1c00 | (d << 16) | (s << 5) | 15); // bic v15.16b, vs, vd
        a.emit(0x6ea0_a400 | (15 << 16) | (15 << 5) | 15); // umaxp v15.4s, v15.4s, v15.4s
        a.emit(0x9e66_0000 | (15 << 5) | T1); // fmov x7, d15

        a.ldr_uimm(T3, 17, off::RFLAGS, 64);
        a.imm(T2, 0x8d5);
        a.op(0x8a20_0000, T3, T3, T2); // clear arith flags
        a.zero(T0);
        a.set(T2, EQ);
        a.emit(0xaa00_1800 | (T2 << 16) | (T3 << 5) | T3); // ZF << 6
        a.zero(T1);
        a.set(T2, EQ);
        a.op(0xaa00_0000, T3, T3, T2); // CF << 0
        a.str_uimm(T3, 17, off::RFLAGS, 64);
        emit_clear_lazy(a);
        return Outcome::clobber();
    }

    // PMOVSX* / PMOVZX* (op1 can be 16/32/64-bit memory or XMM)
    if matches!(
        m,
        Pmovsxbw
            | Pmovsxbd
            | Pmovsxbq
            | Pmovsxwd
            | Pmovsxwq
            | Pmovsxdq
            | Pmovzxbw
            | Pmovzxbd
            | Pmovzxbq
            | Pmovzxwd
            | Pmovzxwq
            | Pmovzxdq
    ) {
        let mem_w = match m {
            Pmovsxbq | Pmovzxbq => 16,
            Pmovsxbd | Pmovzxbd | Pmovsxwq | Pmovzxwq => 32,
            _ => 64,
        };
        let s = if i.op1_kind() == OpKind::Memory {
            let addr = mem_addr(a, i, mem_w, ctx);
            if mem_w == 16 {
                emit_load(a, T0, addr, 16, is_ordered_mem(i, ctx), ctx);
                a.emit(0x1e27_0000 | (T0 << 5) | 14); // fmov s14, w6
            } else {
                emit_vload(a, 14, addr, mem_w, is_ordered_mem(i, ctx), ctx);
            }
            14
        } else {
            load_xmm_any(a, i, 1, 128, 14, ctx)
        };
        let d = xmm_host(d_reg).unwrap_or(15);
        let u_bit = if matches!(
            m,
            Pmovzxbw | Pmovzxbd | Pmovzxbq | Pmovzxwd | Pmovzxwq | Pmovzxdq
        ) {
            0x2000_0000u32
        } else {
            0
        };
        match m {
            Pmovsxbw | Pmovzxbw => a.emit(u_bit | 0x0f08_a400 | (s << 5) | d), // xshll 8h, 8b
            Pmovsxwd | Pmovzxwd => a.emit(u_bit | 0x0f10_a400 | (s << 5) | d), // xshll 4s, 4h
            Pmovsxdq | Pmovzxdq => a.emit(u_bit | 0x0f20_a400 | (s << 5) | d), // xshll 2d, 2s
            Pmovsxbd | Pmovzxbd => {
                a.emit(u_bit | 0x0f08_a400 | (s << 5) | d);
                a.emit(u_bit | 0x0f10_a400 | (d << 5) | d);
            }
            Pmovsxwq | Pmovzxwq => {
                a.emit(u_bit | 0x0f10_a400 | (s << 5) | d);
                a.emit(u_bit | 0x0f20_a400 | (d << 5) | d);
            }
            Pmovsxbq | Pmovzxbq => {
                a.emit(u_bit | 0x0f08_a400 | (s << 5) | d);
                a.emit(u_bit | 0x0f10_a400 | (d << 5) | d);
                a.emit(u_bit | 0x0f20_a400 | (d << 5) | d);
            }
            _ => unreachable!(),
        }
        store_xmm_any(a, d_reg, d);
        return Outcome::keep();
    }

    if m == Phminposuw {
        let s = load_xmm_any(a, i, 1, 128, 14, ctx);
        emit_phminposuw_body(a, s);
        store_xmm_any(a, d_reg, 15);
        return Outcome::keep();
    }

    // ROUNDPS / ROUNDPD / ROUNDSS / ROUNDSD (explicit mode: imm & 4 == 0)
    if matches!(m, Roundps | Roundpd | Roundss | Roundsd) {
        let imm = i.immediate8();
        let mode = imm & 3;
        let report_pe = (imm & 8) == 0;
        let is_scalar = matches!(m, Roundss | Roundsd);
        let is_f64 = matches!(m, Roundpd | Roundsd);
        let sz_bit = u32::from(is_f64) << 22;
        let s = load_xmm_any(
            a,
            i,
            1,
            if is_scalar {
                if is_f64 { 64 } else { 32 }
            } else {
                128
            },
            14,
            ctx,
        );
        let d = xmm_host(d_reg).unwrap_or(15);
        if is_scalar {
            if xmm_host(d_reg).is_none() {
                a.vldr_uimm(15, 17, off::xmm(d_reg.number()), 128);
            }
            let opc = match mode {
                0 => 0x1e24_4000, // frintn
                1 => 0x1e25_4000, // frintm
                2 => 0x1e24_c000, // frintp
                _ => 0x1e25_c000, // frintz
            } | sz_bit;
            // Compute into v15 if report_pe needs original s intact (s may be 14!).
            let res_v = if report_pe && d != 15 { 15 } else { 14 };
            a.emit(opc | (s << 5) | res_v);
            if report_pe && res_v != s {
                // Set MXCSR.PE (0x20) iff ordered unequal (MI || GT -> never set for NaN or equal).
                a.emit(0x1e20_2000 | sz_bit | (s << 16) | (res_v << 5)); // fcmp res_v, s
                a.set(T0, 4); // MI (less)
                a.set(T1, 12); // GT (greater)
                a.op(0x2a00_0000, T0, T0, T1);
                a.ldr_uimm(T1, 17, off::MXCSR, 32);
                a.emit(0x321b_0000 | (T1 << 5) | T2); // orr w9, w7, #0x20
                a.zero(T0);
                a.op(0x1a80_0000 | (NE << 12), T1, T2, T1);
                a.str_uimm(T1, 17, off::MXCSR, 32);
            }
            let lane_ins = if is_f64 { 0x6e08_0400 } else { 0x6e04_0400 };
            a.emit(lane_ins | (res_v << 5) | d);
            store_xmm_any(a, d_reg, d);
        } else {
            let opc = match mode {
                0 => 0x4e21_8800, // frintn
                1 => 0x4e21_9800, // frintm
                2 => 0x4ea1_8800, // frintp
                _ => 0x4ea1_9800, // frintz
            } | sz_bit;
            let res_v = if report_pe && d == s { 15 } else { d };
            a.emit(opc | (s << 5) | res_v);
            if report_pe {
                // (res > s) || (s > res) => ordered unequal in any lane!
                let tmp1 = if res_v == 15 { 14 } else { 15 };
                let tmp2 = if tmp1 == 15 && s != 14 && res_v != 14 {
                    14
                } else {
                    a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                    13
                };
                a.emit(0x6ea0_e400 | sz_bit | (s << 16) | (res_v << 5) | tmp1); // fcmgt tmp1, res_v, s
                a.emit(0x6ea0_e400 | sz_bit | (res_v << 16) | (s << 5) | tmp2); // fcmgt tmp2, s, res_v
                a.emit(0x4ea0_1c00 | (tmp2 << 16) | (tmp1 << 5) | tmp1); // orr tmp1, tmp1, tmp2
                a.emit(0x6ea0_a400 | (tmp1 << 16) | (tmp1 << 5) | tmp1); // umaxp tmp1.4s, tmp1, tmp1
                a.emit(0x9e66_0000 | (tmp1 << 5) | T0); // fmov x6, d_tmp1
                if tmp2 == 13 {
                    a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                }
                a.ldr_uimm(T1, 17, off::MXCSR, 32);
                a.emit(0x321b_0000 | (T1 << 5) | T2); // orr w9, w7, #0x20
                a.zero(T0);
                a.op(0x1a80_0000 | (NE << 12), T1, T2, T1);
                a.str_uimm(T1, 17, off::MXCSR, 32);
            }
            store_xmm_any(a, d_reg, res_v);
        }
        return if report_pe {
            Outcome::clobber()
        } else {
            Outcome::keep()
        };
    }

    // Standard 2-operand XMM ops where dst is also read (except PABS*).
    let s = load_xmm_any(a, i, 1, 128, 14, ctx);
    if matches!(m, Pabsb | Pabsw | Pabsd) {
        let sz = match m {
            Pabsb => 0u32,
            Pabsw => 1,
            Pabsd => 2,
            _ => unreachable!(),
        };
        let d = xmm_host(d_reg).unwrap_or(15);
        a.emit(0x4e20_b800 | (sz << 22) | (s << 5) | d); // abs vd, vs
        store_xmm_any(a, d_reg, d);
        return Outcome::keep();
    }

    let d = if let Some(h) = xmm_host(d_reg) {
        h
    } else {
        a.vldr_uimm(15, 17, off::xmm(d_reg.number()), 128);
        15
    };
    match m {
        Pshufb => {
            // Mask control bytes with 0x8f so bit 7 zeroes (>=16) and bits [6:4] are ignored.
            if d == 15 {
                // d_reg is spilled (xmm14/15), so v13 is live guest xmm13 and must not be clobbered before copying s.
                if s != 14 {
                    a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
                }
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                a.emit(0x4f04_e5e0 | 13); // movi v13.16b, #0x8f
                a.emit(0x4e20_1c00 | (13 << 16) | (14 << 5) | 14); // and v14.16b, v14, v13
                a.emit(0x4e00_0000 | (14 << 16) | (15 << 5) | 15); // tbl v15.16b, {v15.16b}, v14.16b
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            } else {
                a.emit(0x4f04_e5e0 | 15); // movi v15.16b, #0x8f
                a.emit(0x4e20_1c00 | (15 << 16) | (s << 5) | 14); // and v14.16b, vs, v15
                a.emit(0x4e00_0000 | (14 << 16) | (d << 5) | d); // tbl vd.16b, {vd.16b}, v14.16b
            }
        }
        Palignr => {
            let imm = i.immediate8() as u32;
            if imm == 0 {
                if d != s {
                    a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | d);
                }
            } else if imm < 16 {
                a.emit(0x6e00_0000 | (d << 16) | (imm << 11) | (s << 5) | d); // ext vd, vs, vd, #imm
            } else if imm == 16 {
                // vd unchanged!
            } else if imm < 32 {
                let z = if d == 15 { 14 } else { 15 };
                a.emit(0x4f00_e400 | z); // movi vz.16b, #0
                a.emit(0x6e00_0000 | (z << 16) | ((imm - 16) << 11) | (d << 5) | d);
            } else {
                a.emit(0x4f00_e400 | d); // movi vd.16b, #0
            }
        }
        Phaddw => a.emit(0x4e60_bc00 | (s << 16) | (d << 5) | d), // addp vd.8h, vd, vs
        Phaddd => a.emit(0x4ea0_bc00 | (s << 16) | (d << 5) | d), // addp vd.4s, vd, vs
        Phaddsw | Phsubw | Phsubd | Phsubsw => {
            let sz = if m == Phsubd { 2u32 } else { 1u32 };
            let opc = match m {
                Phaddsw => 0x4e60_0c00u32, // sqadd .8h
                Phsubsw => 0x4e60_2c00,    // sqsub .8h
                Phsubw => 0x6e60_8400,     // sub .8h
                Phsubd => 0x6ea0_8400,     // sub .4s
                _ => unreachable!(),
            };
            if d == 15 {
                if s != 14 {
                    a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
                }
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                a.emit(0x4e00_1800 | (sz << 22) | (14 << 16) | (15 << 5) | 13); // uzp1 v13, v15, v14
                a.emit(0x4e00_5800 | (sz << 22) | (14 << 16) | (15 << 5) | 14); // uzp2 v14, v15, v14
                a.emit(opc | (14 << 16) | (13 << 5) | 15);
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            } else {
                a.emit(0x4e00_1800 | (sz << 22) | (s << 16) | (d << 5) | 15); // uzp1 v15, vd, vs
                a.emit(0x4e00_5800 | (sz << 22) | (s << 16) | (d << 5) | 14); // uzp2 v14, vd, vs
                a.emit(opc | (14 << 16) | (15 << 5) | d);
            }
        }
        Psignb | Psignw | Psignd => {
            let sz = match m {
                Psignb => 0u32,
                Psignw => 1,
                Psignd => 2,
                _ => unreachable!(),
            };
            if d == 15 {
                if s != 14 {
                    a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
                }
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                a.emit(0x4e20_a800 | (sz << 22) | (14 << 5) | 13); // cmlt v13, v14, #0
                a.emit(0x4e20_8c00 | (sz << 22) | (14 << 16) | (14 << 5) | 14); // cmtst v14, v14, v14
                a.emit(0x4e20_1c00 | (14 << 16) | (15 << 5) | 15); // and v15, v15, v14
                a.emit(0x6e20_b800 | (sz << 22) | (15 << 5) | 14); // neg v14, v15
                a.emit(0x6e60_1c00 | (15 << 16) | (14 << 5) | 13); // bsl v13, v14, v15
                a.emit(0x4ea0_1c00 | (13 << 16) | (13 << 5) | 15); // mov v15, v13
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            } else {
                // v15 = (s < 0) mask; v14 = (s != 0) mask
                a.emit(0x4e20_a800 | (sz << 22) | (s << 5) | 15); // cmlt v15, vs, #0
                a.emit(0x4e20_8c00 | (sz << 22) | (s << 16) | (s << 5) | 14); // cmtst v14, vs, vs
                a.emit(0x4e20_1c00 | (14 << 16) | (d << 5) | d); // and vd, vd, v14 (zero where s==0)
                a.emit(0x6e20_b800 | (sz << 22) | (d << 5) | 14); // neg v14, vd
                a.emit(0x6e60_1c00 | (d << 16) | (14 << 5) | 15); // bsl v15, v14, vd
                a.emit(0x4ea0_1c00 | (15 << 16) | (15 << 5) | d); // mov vd, v15
            }
        }
        Pmaddubsw => {
            // Unsigned byte d * signed byte s -> pairwise saturating i16 add.
            // Copy d -> v15 and s -> v14 BEFORE spilling v12/v13 so xmm12/xmm13 never alias.
            let d_num = vec_reg_num(d_reg);
            if d != 15 {
                a.emit(0x4ea0_1c00 | (d << 16) | (d << 5) | 15);
            }
            if s != 14 {
                a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
            }
            let restore_v13 = d_num != 13;
            if restore_v13 {
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            a.vstr_uimm(12, 17, off::xmm(12), 128);
            a.emit(0x2f08_a400 | (15 << 5) | 13); // uxtl v13.8h, v15.8b
            a.emit(0x0f08_a400 | (14 << 5) | 12); // sxtl v12.8h, v14.8b
            a.emit(0x4e60_9c00 | (12 << 16) | (13 << 5) | 13); // mul v13.8h, v13, v12
            a.emit(0x6f08_a400 | (15 << 5) | 15); // uxtl2 v15.8h, v15.16b
            a.emit(0x4f08_a400 | (14 << 5) | 14); // sxtl2 v14.8h, v14.16b
            a.emit(0x4e60_9c00 | (14 << 16) | (15 << 5) | 14); // mul v14.8h, v15, v14
            a.emit(0x4e40_1800 | (14 << 16) | (13 << 5) | 12); // uzp1 v12.8h, v13, v14
            a.emit(0x4e40_5800 | (14 << 16) | (13 << 5) | 13); // uzp2 v13.8h, v13, v14
            a.emit(0x4e60_0c00 | (13 << 16) | (12 << 5) | 13); // sqadd v13.8h, v12, v13
            if d_num == 12 {
                a.vstr_uimm(13, 17, off::xmm(12), 128);
            } else {
                store_xmm_any(a, d_reg, 13);
            }
            a.vldr_uimm(12, 17, off::xmm(12), 128);
            if restore_v13 {
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            return Outcome::keep();
        }
        Pmulhrsw => {
            // Exact widening smull + add #0x4000 + shrn #15 (wraps (-32768)*(-32768) -> -32768).
            let d_num = vec_reg_num(d_reg);
            if d != 15 {
                a.emit(0x4ea0_1c00 | (d << 16) | (d << 5) | 15);
            }
            if s != 14 {
                a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
            }
            let restore_v13 = d_num != 13;
            if restore_v13 {
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            a.emit(0x0e60_c000 | (14 << 16) | (15 << 5) | 13); // smull v13.4s, v15.4h, v14.4h
            a.emit(0x4e60_c000 | (14 << 16) | (15 << 5) | 14); // smull2 v14.4s, v15.8h, v14.8h
            a.imm(T0, 0x4000);
            a.emit(0x4e04_0c00 | (T0 << 5) | 15); // dup v15.4s, #0x4000
            a.emit(0x4ea0_8400 | (15 << 16) | (13 << 5) | 13); // add v13.4s, v13, v15
            a.emit(0x4ea0_8400 | (15 << 16) | (14 << 5) | 14); // add v14.4s, v14, v15
            a.emit(0x0f11_8400 | (13 << 5) | 13); // shrn v13.4h, v13.4s, #15
            a.emit(0x4f11_8400 | (14 << 5) | 13); // shrn2 v13.8h, v14.4s, #15
            store_xmm_any(a, d_reg, 13);
            if restore_v13 {
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            return Outcome::keep();
        }
        Packusdw => {
            // s is in {0..13, 14} (never 15), so v15 holds the narrowed result without touching s.
            a.emit(0x2e61_2800 | (d << 5) | 15); // sqxtun v15.4h, d.4s
            a.emit(0x6e61_2800 | (s << 5) | 15); // sqxtun2 v15.8h, s.4s
            store_xmm_any(a, d_reg, 15);
            return Outcome::keep();
        }
        Pmuldq => {
            // s is never 15; uzp1 into v15/v14 then smull into d.
            a.emit(0x4e80_1800 | (d << 16) | (d << 5) | 15); // uzp1 v15.4s, d, d
            a.emit(0x4e80_1800 | (s << 16) | (s << 5) | 14); // uzp1 v14.4s, s, s
            a.emit(0x0ea0_c000 | (14 << 16) | (15 << 5) | d); // smull d.2d, v15.2s, v14.2s
        }
        Pmulld => a.emit(0x4ea0_9c00 | (s << 16) | (d << 5) | d),
        Pmaxsb => a.emit(0x4e20_6400 | (s << 16) | (d << 5) | d),
        Pminsb => a.emit(0x4e20_6c00 | (s << 16) | (d << 5) | d),
        Pmaxsd => a.emit(0x4ea0_6400 | (s << 16) | (d << 5) | d),
        Pminsd => a.emit(0x4ea0_6c00 | (s << 16) | (d << 5) | d),
        Pmaxuw => a.emit(0x6e60_6400 | (s << 16) | (d << 5) | d),
        Pminuw => a.emit(0x6e60_6c00 | (s << 16) | (d << 5) | d),
        Pmaxud => a.emit(0x6ea0_6400 | (s << 16) | (d << 5) | d),
        Pminud => a.emit(0x6ea0_6c00 | (s << 16) | (d << 5) | d),
        Pcmpeqq => a.emit(0x6ee0_8c00 | (s << 16) | (d << 5) | d),
        Pcmpgtq => a.emit(0x4ee0_3400 | (s << 16) | (d << 5) | d),
        Pblendvb | Blendvps | Blendvpd => {
            // Control mask is implicit XMM0 (`v0`): replicate MSB of each lane via SSHR!
            let sshr_imm = match m {
                Pblendvb => 0x09u32, // immh=0001, immb=001 (8-bit >> 7)
                Blendvps => 0x21u32, // immh=0100, immb=001 (32-bit >> 31)
                Blendvpd => 0x41u32, // immh=1000, immb=001 (64-bit >> 63)
                _ => unreachable!(),
            };
            if d == 15 {
                if s != 14 {
                    a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
                }
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                a.emit(0x4f00_0400 | (sshr_imm << 16) | (0 << 5) | 13); // sshr v13, v0, #(bits-1)
                a.emit(0x6e60_1c00 | (15 << 16) | (14 << 5) | 13); // bsl v13, v14, v15
                a.emit(0x4ea0_1c00 | (13 << 16) | (13 << 5) | 15);
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            } else {
                a.emit(0x4f00_0400 | (sshr_imm << 16) | (0 << 5) | 15); // sshr v15, v0, #(bits-1)
                a.emit(0x6e60_1c00 | (d << 16) | (s << 5) | 15); // bsl v15, vs, vd
                a.emit(0x4ea0_1c00 | (15 << 16) | (15 << 5) | d);
            }
        }
        Pblendw | Blendps | Blendpd => {
            let imm = i.immediate8();
            let (lo, hi) = match m {
                Blendpd => (
                    if (imm & 1) != 0 { u64::MAX } else { 0 },
                    if (imm & 2) != 0 { u64::MAX } else { 0 },
                ),
                Blendps => {
                    let mut lo = 0u64;
                    let mut hi = 0u64;
                    if (imm & 1) != 0 { lo |= 0xffff_ffff; }
                    if (imm & 2) != 0 { lo |= 0xffff_ffff << 32; }
                    if (imm & 4) != 0 { hi |= 0xffff_ffff; }
                    if (imm & 8) != 0 { hi |= 0xffff_ffff << 32; }
                    (lo, hi)
                }
                Pblendw => {
                    let mut lo = 0u64;
                    let mut hi = 0u64;
                    for b in 0..4 {
                        if ((imm >> b) & 1) != 0 {
                            lo |= 0xffffu64 << (b * 16);
                        }
                    }
                    for b in 0..4 {
                        if ((imm >> (b + 4)) & 1) != 0 {
                            hi |= 0xffffu64 << (b * 16);
                        }
                    }
                    (lo, hi)
                }
                _ => unreachable!(),
            };
            if d == 15 {
                if s != 14 {
                    a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
                }
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                a.imm(T0, lo);
                a.emit(0x4e08_1c00 | (T0 << 5) | 13);
                a.imm(T1, hi);
                a.emit(0x4e18_1c00 | (T1 << 5) | 13);
                a.emit(0x6e60_1c00 | (15 << 16) | (14 << 5) | 13); // bsl v13, v14, v15
                a.emit(0x4ea0_1c00 | (13 << 16) | (13 << 5) | 15);
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            } else {
                a.imm(T0, lo);
                a.emit(0x4e08_1c00 | (T0 << 5) | 15); // ins v15.d[0], x6
                a.imm(T1, hi);
                a.emit(0x4e18_1c00 | (T1 << 5) | 15); // ins v15.d[1], x7
                a.emit(0x6e60_1c00 | (d << 16) | (s << 5) | 15); // bsl v15, vs, vd
                a.emit(0x4ea0_1c00 | (15 << 16) | (15 << 5) | d);
            }
        }
        _ => return Outcome::UNHANDLED,
    }
    store_xmm_any(a, d_reg, d);
    Outcome::keep()
}

#[inline]
pub(super) fn vec_reg_num(r: Reg) -> usize {
    r.number()
}

#[inline]
pub(super) fn zero_ymm_hi(a: &mut Asm, r_num: usize) {
    a.emit(0x4f00_e400 | 15); // movi v15.16b, #0
    a.vstr_uimm(15, 17, off::ymm_hi(r_num), 128);
}

pub(super) fn load_avx_lane(a: &mut Asm, i: &I, op: u32, hi: bool, scratch: u32, ctx: EmitCtx) -> u32 {
    if i.op_kind(op) == OpKind::Register {
        let r = i.op_register(op);
        let num = vec_reg_num(r);
        if !hi && num < 14 {
            return num as u32;
        }
        let o = if hi { off::ymm_hi(num) } else { off::xmm(num) };
        a.vldr_uimm(scratch, 17, o, 128);
        scratch
    } else {
        let mem_ctx = if hi {
            EmitCtx {
                ea: EaCache::None,
                ..ctx
            }
        } else {
            ctx
        };
        let addr = mem_addr(a, i, 128, mem_ctx);
        let ord = is_ordered_mem(i, ctx);
        if !hi {
            emit_vload(a, scratch, addr, 128, ord, ctx);
        } else {
            let addr_hi = match addr {
                Addr::Base(b) => Addr::UImm12 { base: b, off: 16 },
                Addr::UImm12 { base, off: o } if (o + 16) / 16 < 4096 => Addr::UImm12 {
                    base,
                    off: o + 16,
                },
                Addr::SImm9 { base, simm9 } if (-256..=255).contains(&(simm9 + 16)) => {
                    Addr::SImm9 {
                        base,
                        simm9: simm9 + 16,
                    }
                }
                other => {
                    // Materialize addr + 16 into EA without clobbering T0/T1/T2 (live in vtest/vround).
                    match other {
                        Addr::UImm12 { base, off: o } => {
                            let tot = o + 16;
                            if tot < 4096 {
                                a.add_imm(EA, base, tot as u32, false, 64, false);
                            } else {
                                a.add_imm(EA, base, (tot >> 12) as u32, true, 64, false);
                                if (tot & 0xfff) != 0 {
                                    a.add_imm(EA, EA, (tot & 0xfff) as u32, false, 64, false);
                                }
                            }
                        }
                        Addr::SImm9 { base, simm9 } => {
                            let tot = simm9 + 16;
                            a.add_imm(EA, base, tot as u32, false, 64, false);
                        }
                        Addr::Reg {
                            base,
                            index,
                            opt,
                            scaled,
                        } => {
                            let sh = if scaled { 4 } else { 0 };
                            if opt == 3 {
                                a.op(0x8b00_0000 | (sh << 10), EA, base, index);
                            } else {
                                a.op(0x8b20_0000 | (opt << 13) | (sh << 10), EA, base, index);
                            }
                            a.add_imm(EA, EA, 16, false, 64, false);
                        }
                        Addr::Base(b) => {
                            a.add_imm(EA, b, 16, false, 64, false);
                        }
                    }
                    Addr::Base(EA)
                }
            };
            emit_vload(a, scratch, addr_hi, 128, ord, ctx);
        }
        scratch
    }
}

pub(super) fn store_avx_lane(a: &mut Asm, dst_num: usize, hi: bool, src_v: u32) {
    if !hi && dst_num < 14 {
        if dst_num as u32 != src_v {
            a.emit(0x4ea0_1c00 | (src_v << 16) | (src_v << 5) | (dst_num as u32));
        }
    } else {
        let o = if hi {
            off::ymm_hi(dst_num)
        } else {
            off::xmm(dst_num)
        };
        a.vstr_uimm(src_v, 17, o, 128);
    }
}

// FPCR and FPSR are synchronized lazily by entry.S (hex_v2_enter/hex_v2_exit) and LDMXCSR/STMXCSR.
#[inline(always)]
fn clear_fpsr(_a: &mut Asm) {}

#[inline(always)]
fn sync_fpsr_to_mxcsr(_a: &mut Asm) {}

fn emit_avx(
    a: &mut Asm,
    i: &I,
    ctx: EmitCtx,
    _cold_traps: &mut alloc::vec::Vec<(usize, u64)>,
) -> Outcome {
    let m = i.mnemonic();
    if m == Vzeroupper {
        a.emit(0x4f00_e400 | 15); // movi v15.16b, #0
        for r in 0..16 {
            a.vstr_uimm(15, 17, off::ymm_hi(r), 128);
        }
        return Outcome::keep();
    }
    if m == Vzeroall {
        a.emit(0x4f00_e400 | 15);
        for r in 0..14 {
            a.emit(0x4f00_e400 | (r as u32));
        }
        a.vstr_uimm(15, 17, off::xmm(14), 128);
        a.vstr_uimm(15, 17, off::xmm(15), 128);
        for r in 0..16 {
            a.vstr_uimm(15, 17, off::ymm_hi(r), 128);
        }
        return Outcome::keep();
    }

    if matches!(m, Vmovd | Vmovq) {
        let w = if m == Vmovd { 32 } else { 64 };
        match (i.op0_kind(), i.op1_kind()) {
            (OpKind::Register, OpKind::Register)
                if i.op0_register().is_xmm() && i.op1_register().is_xmm() =>
            {
                let d_num = vec_reg_num(i.op0_register());
                let s = load_xmm_any(a, i, 1, 64, 14, ctx);
                let d = if d_num < 14 { d_num as u32 } else { 14 };
                a.emit(0x1e60_4000 | (s << 5) | d); // fmov dd, ds (zeros bits [127:64])
                store_avx_lane(a, d_num, false, d);
                zero_ymm_hi(a, d_num);
                return Outcome::keep();
            }
            (OpKind::Register, OpKind::Register)
                if i.op0_register().is_xmm() && i.op1_register().is_gpr() =>
            {
                let d_num = vec_reg_num(i.op0_register());
                let d = if d_num < 14 { d_num as u32 } else { 14 };
                let s = gpr(i.op1_register());
                a.emit((if w == 32 { 0x1e27_0000 } else { 0x9e67_0000 }) | (s << 5) | d);
                store_avx_lane(a, d_num, false, d);
                zero_ymm_hi(a, d_num);
                return Outcome::keep();
            }
            (OpKind::Register, OpKind::Memory) if i.op0_register().is_xmm() => {
                let d_num = vec_reg_num(i.op0_register());
                let d = if d_num < 14 { d_num as u32 } else { 14 };
                let addr = mem_addr(a, i, w, ctx);
                emit_vload(a, d, addr, w, is_ordered_mem(i, ctx), ctx);
                store_avx_lane(a, d_num, false, d);
                zero_ymm_hi(a, d_num);
                return Outcome::keep();
            }
            (OpKind::Register, OpKind::Register)
                if i.op0_register().is_gpr() && i.op1_register().is_xmm() =>
            {
                let s = load_xmm_any(a, i, 1, 128, 14, ctx);
                let d = gpr(i.op0_register());
                a.emit((if w == 32 { 0x1e26_0000 } else { 0x9e66_0000 }) | (s << 5) | d);
                return Outcome::keep();
            }
            (OpKind::Memory, OpKind::Register) if i.op1_register().is_xmm() => {
                let s = load_xmm_any(a, i, 1, 128, 14, ctx);
                let addr = mem_addr(a, i, w, ctx);
                emit_vstore(a, s, addr, w, is_ordered_mem(i, ctx), ctx);
                return Outcome::keep();
            }
            _ => return Outcome::UNHANDLED,
        }
    }

    if matches!(
        m,
        Vmovdqa | Vmovdqu | Vmovaps | Vmovapd | Vmovups | Vmovupd | Vlddqu
    ) {
        let is_256 = (i.op0_kind() == OpKind::Register && i.op0_register().is_ymm())
            || (i.op1_kind() == OpKind::Register && i.op1_register().is_ymm());
        if i.op0_kind() == OpKind::Register {
            let d_num = vec_reg_num(i.op0_register());
            let s_lo = load_avx_lane(a, i, 1, false, 14, ctx);
            store_avx_lane(a, d_num, false, s_lo);
            if is_256 {
                let s_hi = load_avx_lane(a, i, 1, true, 14, ctx);
                store_avx_lane(a, d_num, true, s_hi);
            } else {
                zero_ymm_hi(a, d_num);
            }
        } else {
            let s_lo = load_avx_lane(a, i, 1, false, 14, ctx);
            let addr = mem_addr(a, i, 128, ctx);
            let ord = is_ordered_mem(i, ctx);
            emit_vstore(a, s_lo, addr, 128, ord, ctx);
            if is_256 {
                let s_hi = load_avx_lane(a, i, 1, true, 14, ctx);
                let addr_hi = match addr {
                    Addr::Base(b) => Addr::UImm12 { base: b, off: 16 },
                    Addr::UImm12 { base, off: o } if (o + 16) / 16 < 4096 => Addr::UImm12 {
                        base,
                        off: o + 16,
                    },
                    Addr::SImm9 { base, simm9 } if (-256..=255).contains(&(simm9 + 16)) => {
                        Addr::SImm9 {
                            base,
                            simm9: simm9 + 16,
                        }
                    }
                    _ => {
                        let a2 = mem_addr(
                            a,
                            i,
                            128,
                            EmitCtx {
                                ea: EaCache::None,
                                ..ctx
                            },
                        );
                        let base = match a2 {
                            Addr::Base(b) => b,
                            Addr::UImm12 { base, off: o } => {
                                a.imm(T0, o as u64);
                                a.add(EA, base, T0);
                                EA
                            }
                            Addr::SImm9 { base, simm9 } => {
                                a.imm(T0, simm9 as i64 as u64);
                                a.add(EA, base, T0);
                                EA
                            }
                            Addr::Reg {
                                base,
                                index,
                                scaled,
                                ..
                            } => {
                                let sh = if scaled { 4 } else { 0 };
                                a.op(0x8b00_0000 | (sh << 10), EA, base, index);
                                EA
                            }
                        };
                        a.add_imm(EA, base, 16, false, 64, false);
                        Addr::Base(EA)
                    }
                };
                emit_vstore(a, s_hi, addr_hi, 128, ord, ctx);
            }
        }
        return Outcome::keep();
    }

    if matches!(m, Vmovss | Vmovsd) {
        let is_f64 = m == Vmovsd;
        let w = if is_f64 { 64 } else { 32 };
        if i.op_count() == 2 {
            if i.op0_kind() == OpKind::Register {
                let d_num = vec_reg_num(i.op0_register());
                let d = if d_num < 14 { d_num as u32 } else { 14 };
                let addr = mem_addr(a, i, w, ctx);
                emit_vload(a, d, addr, w, is_ordered_mem(i, ctx), ctx);
                store_avx_lane(a, d_num, false, d);
                zero_ymm_hi(a, d_num);
            } else {
                let s = load_xmm_any(a, i, 1, w, 14, ctx);
                let addr = mem_addr(a, i, w, ctx);
                emit_vstore(a, s, addr, w, is_ordered_mem(i, ctx), ctx);
            }
        } else {
            let d_num = vec_reg_num(i.op0_register());
            let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
            let mut s2 = load_xmm_any(a, i, 2, w, 14, ctx);
            let d = if d_num < 14 { d_num as u32 } else { 15 };
            if d != s1 {
                if d == s2 {
                    a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
                    s2 = 14;
                }
                a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | d);
            }
            let lane_ins = if is_f64 { 0x6e08_0400 } else { 0x6e04_0400 };
            a.emit(lane_ins | (s2 << 5) | d);
            store_avx_lane(a, d_num, false, d);
            zero_ymm_hi(a, d_num);
        }
        return Outcome::keep();
    }

    if matches!(m, Vmovlhps | Vmovhlps) {
        let d_num = vec_reg_num(i.op0_register());
        let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
        let s2 = load_xmm_any(a, i, 2, 128, 14, ctx);
        let d = if d_num < 14 { d_num as u32 } else { 15 };
        if m == Vmovlhps {
            // d = [s1.d[0], s2.d[0]] -> zip1 vd.2d, s1.2d, s2.2d
            a.emit(0x4ec0_3800 | (s2 << 16) | (s1 << 5) | d);
        } else {
            // d = [s2.d[1], s1.d[1]] -> zip2 vd.2d, s2.2d, s1.2d
            a.emit(0x4ec0_7800 | (s1 << 16) | (s2 << 5) | d);
        }
        store_avx_lane(a, d_num, false, d);
        zero_ymm_hi(a, d_num);
        return Outcome::keep();
    }

    if matches!(m, Vmovlps | Vmovhps | Vmovlpd | Vmovhpd) {
        let is_hi = matches!(m, Vmovhps | Vmovhpd);
        if i.op_count() == 2 {
            let s = load_xmm_any(a, i, 1, 128, 14, ctx);
            let src = if is_hi {
                a.emit(0x5e18_0400 | (s << 5) | 14); // dup d14, vs.d[1]
                14
            } else {
                s
            };
            let addr = mem_addr(a, i, 64, ctx);
            emit_vstore(a, src, addr, 64, is_ordered_mem(i, ctx), ctx);
        } else {
            let d_num = vec_reg_num(i.op0_register());
            let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
            let addr = mem_addr(a, i, 64, ctx);
            emit_vload(a, 14, addr, 64, is_ordered_mem(i, ctx), ctx);
            let d = if d_num < 14 { d_num as u32 } else { 15 };
            if d != s1 {
                a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | d);
            }
            let ins_word = if is_hi { 0x6e18_0400 } else { 0x6e08_0400 };
            a.emit(ins_word | (14 << 5) | d);
            store_avx_lane(a, d_num, false, d);
            zero_ymm_hi(a, d_num);
        }
        return Outcome::keep();
    }

    if matches!(
        m,
        Vmovddup | Vmovshdup | Vmovsldup | Vsqrtps | Vsqrtpd | Vcvtdq2ps
    ) {
        let is_256 = i.op0_register().is_ymm();
        let d_num = vec_reg_num(i.op0_register());
        let is_sqrt = matches!(m, Vsqrtps | Vsqrtpd);
        if is_sqrt {
            clear_fpsr(a);
        }
        for hi in [false, true] {
            if hi && !is_256 {
                zero_ymm_hi(a, d_num);
                break;
            }
            let s = if m == Vmovddup && !is_256 && i.op1_kind() == OpKind::Memory {
                let addr = mem_addr(a, i, 64, ctx);
                emit_vload(a, 14, addr, 64, is_ordered_mem(i, ctx), ctx);
                14
            } else {
                load_avx_lane(a, i, 1, hi, 14, ctx)
            };
            let d = if !hi && d_num < 14 { d_num as u32 } else { 15 };
            match m {
                Vmovddup => a.emit(0x4e08_0400 | (s << 5) | d),
                Vmovshdup => a.emit(0x4e80_6800 | (s << 16) | (s << 5) | d),
                Vmovsldup => a.emit(0x4e80_2800 | (s << 16) | (s << 5) | d),
                Vcvtdq2ps => a.emit(0x4e21_d800 | (s << 5) | d),
                Vsqrtps | Vsqrtpd => {
                    let ty = u32::from(m == Vsqrtpd) << 22;
                    a.emit(0x4ea0_e800 | ty | (s << 5) | 15); // fcmlt v15, s, #0.0
                    a.emit(0x6ea1_f800 | ty | (s << 5) | 14); // fsqrt v14, s
                    a.emit(0x4f3f_5400 | ty | (15 << 5) | 15); // shl v15, v15, #31/#63
                    a.emit(0x4ea0_1c00 | (15 << 16) | (14 << 5) | 14); // orr v14, v14, v15
                    store_avx_lane(a, d_num, hi, 14);
                    continue;
                }
                _ => unreachable!(),
            }
            store_avx_lane(a, d_num, hi, d);
        }
        if is_sqrt {
            sync_fpsr_to_mxcsr(a);
        }
        return Outcome::keep();
    }

    if matches!(m, Vcvtdq2pd | Vcvtps2pd) {
        let is_256 = i.op0_register().is_ymm();
        let d_num = vec_reg_num(i.op0_register());
        let mut s = load_xmm_any(a, i, 1, if is_256 { 128 } else { 64 }, 14, ctx);
        if is_256 && d_num < 14 && d_num as u32 == s {
            a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
            s = 14;
        }
        let d_lo = if d_num < 14 { d_num as u32 } else { 15 };
        if m == Vcvtdq2pd {
            a.emit(0x0f20_a400 | (s << 5) | d_lo); // sxtl d_lo.2d, s.2s
            a.emit(0x4e61_d800 | (d_lo << 5) | d_lo); // scvtf d_lo.2d, d_lo.2d
        } else {
            a.emit(0x0e61_7800 | (s << 5) | d_lo); // fcvtl d_lo.2d, s.2s
        }
        store_avx_lane(a, d_num, false, d_lo);
        if is_256 {
            if m == Vcvtdq2pd {
                a.emit(0x4f20_a400 | (s << 5) | 15); // sxtl2 v15.2d, s.4s
                a.emit(0x4e61_d800 | (15 << 5) | 15);
            } else {
                a.emit(0x4e61_7800 | (s << 5) | 15); // fcvtl2 v15.2d, s.4s
            }
            store_avx_lane(a, d_num, true, 15);
        } else {
            zero_ymm_hi(a, d_num);
        }
        return Outcome::keep();
    }

    if m == Vcvtpd2ps {
        let is_256 = (i.op1_kind() == OpKind::Register && i.op1_register().is_ymm())
            || (i.op1_kind() == OpKind::Memory && i.memory_size().size() == 32);
        let d_num = vec_reg_num(i.op0_register());
        let s_lo = load_avx_lane(a, i, 1, false, 14, ctx);
        a.emit(0x0e61_6800 | (s_lo << 5) | 15); // fcvtn v15.2s, s_lo.2d (clears high 64 bits)
        if is_256 {
            let s_hi = load_avx_lane(a, i, 1, true, 14, ctx);
            a.emit(0x4e61_6800 | (s_hi << 5) | 15); // fcvtn2 v15.4s, s_hi.2d
        }
        store_avx_lane(a, d_num, false, 15);
        zero_ymm_hi(a, d_num);
        return Outcome::keep();
    }

    if matches!(m, Vcvtsi2ss | Vcvtsi2sd) {
        let double = m == Vcvtsi2sd;
        let iw = width(i, 2);
        let d_num = vec_reg_num(i.op0_register());
        let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
        let src = load_gpr_or_mem(a, i, 2, iw, T0, ctx);
        let d = if d_num < 14 { d_num as u32 } else { 15 };
        if d != s1 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | d);
        }
        let sf = u32::from(iw == 64) << 31;
        let ty = u32::from(double) << 22;
        a.emit(sf | 0x1e22_0000 | ty | (src << 5) | 14);
        let lane_ins = if double { 0x6e08_0400 } else { 0x6e04_0400 };
        a.emit(lane_ins | (14 << 5) | d);
        store_avx_lane(a, d_num, false, d);
        zero_ymm_hi(a, d_num);
        return Outcome::keep();
    }

    if matches!(m, Vcvtss2si | Vcvtsd2si | Vcvttss2si | Vcvttsd2si) {
        let iw = width(i, 0);
        let double = matches!(m, Vcvtsd2si | Vcvttsd2si);
        let round = matches!(m, Vcvtss2si | Vcvtsd2si);
        let s = load_xmm_any(a, i, 1, if double { 64 } else { 32 }, 14, ctx);
        let ty = u32::from(double) << 22;
        let sf = u32::from(iw == 64) << 31;
        let val_v = if round {
            a.emit(0x1e27_4000 | ty | (s << 5) | 14);
            14
        } else {
            s
        };
        let dst = gpr(i.op0_register());
        a.emit(sf | 0x1e38_0000 | ty | (val_v << 5) | T0);
        let bound_bits: u64 = match (double, iw == 64) {
            (false, false) => 0x4f00_0000,
            (false, true) => 0x5f00_0000,
            (true, false) => 0x41e0_0000_0000_0000,
            (true, true) => 0x43e0_0000_0000_0000,
        };
        a.imm(T1, bound_bits);
        a.emit((if double { 0x9e67_0000 } else { 0x1e27_0000 }) | (T1 << 5) | 15);
        a.emit(0x1e20_2000 | ty | (15 << 16) | (val_v << 5));
        a.imm(T2, 1u64 << (iw - 1));
        if iw == 64 {
            a.select(dst, T2, T0, HS);
        } else {
            a.emit(0x1a80_2000 | (T0 << 16) | (T2 << 5) | dst);
        }
        return Outcome::clobber();
    }

    if matches!(m, Vsqrtss | Vsqrtsd | Vcvtss2sd | Vcvtsd2ss) {
        let is_f64_dst = matches!(m, Vsqrtsd | Vcvtss2sd);
        let mem_w = if matches!(m, Vsqrtsd | Vcvtsd2ss) { 64 } else { 32 };
        let d_num = vec_reg_num(i.op0_register());
        // Compute scalar result from op2 into v14 FIRST (using v15 as temp if needed) so neither
        // `d == s2` nor `d_num >= 14` (`d == 15`) can clobber s2 or s1's upper lanes.
        let s2 = load_xmm_any(a, i, 2, mem_w, 14, ctx);
        clear_fpsr(a);
        let op = match m {
            Vsqrtss => 0x1e21_c000,
            Vsqrtsd => 0x1e61_c000,
            Vcvtss2sd => 0x1e22_c000,
            Vcvtsd2ss => 0x1e62_4000,
            _ => unreachable!(),
        };
        if matches!(m, Vsqrtss | Vsqrtsd) {
            let ty = u32::from(m == Vsqrtsd) << 22;
            a.emit(0x5ea0_e800 | ty | (s2 << 5) | 15); // fcmlt s15/d15, s2, #0.0
            a.emit(op | (s2 << 5) | 14);
            a.emit(0x4f3f_5400 | ty | (15 << 5) | 15);
            a.emit(0x4ea0_1c00 | (15 << 16) | (14 << 5) | 14);
        } else {
            a.emit(op | (s2 << 5) | 14);
        }
        sync_fpsr_to_mxcsr(a);
        let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
        let d = if d_num < 14 { d_num as u32 } else { 15 };
        if d != s1 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | d);
        }
        let lane_ins = if is_f64_dst { 0x6e08_0400 } else { 0x6e04_0400 };
        a.emit(lane_ins | (14 << 5) | d);
        store_avx_lane(a, d_num, false, d);
        zero_ymm_hi(a, d_num);
        return Outcome::keep();
    }

    // VPBROADCASTB/W/D/Q and VBROADCASTSS/SD/F128/I128
    if matches!(
        m,
        Vpbroadcastb
            | Vpbroadcastw
            | Vpbroadcastd
            | Vpbroadcastq
            | Vbroadcastss
            | Vbroadcastsd
            | Vbroadcastf128
            | Vbroadcasti128
    ) {
        let d_num = vec_reg_num(i.op0_register());
        let is_256 = i.op0_register().is_ymm();
        let d_lo = if d_num < 14 { d_num as u32 } else { 14 };
        if matches!(m, Vbroadcastf128 | Vbroadcasti128) {
            let addr = mem_addr(a, i, 128, ctx);
            emit_vload(a, d_lo, addr, 128, is_ordered_mem(i, ctx), ctx);
        } else {
            let (imm5, w) = match m {
                Vpbroadcastb => (1u32, 8u32),
                Vpbroadcastw => (2, 16),
                Vpbroadcastd | Vbroadcastss => (4, 32),
                Vpbroadcastq | Vbroadcastsd => (8, 64),
                _ => unreachable!(),
            };
            if i.op1_kind() == OpKind::Register {
                let s = load_xmm_any(a, i, 1, 128, 15, ctx);
                a.emit(0x4e00_0400 | (imm5 << 16) | (s << 5) | d_lo); // dup vd, vs[0]
            } else {
                let addr = mem_addr(a, i, w, ctx);
                emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
                a.emit(0x4e00_0c00 | (imm5 << 16) | (T0 << 5) | d_lo); // dup vd, r6
            }
        }
        store_avx_lane(a, d_num, false, d_lo);
        if is_256 {
            store_avx_lane(a, d_num, true, d_lo);
        } else {
            zero_ymm_hi(a, d_num);
        }
        return Outcome::keep();
    }

    if matches!(m, Vextractf128 | Vextracti128) {
        let hi = (i.immediate8() & 1) != 0;
        let s = load_avx_lane(a, i, 1, hi, 14, ctx);
        if i.op0_kind() == OpKind::Register {
            let d_num = vec_reg_num(i.op0_register());
            store_avx_lane(a, d_num, false, s);
            zero_ymm_hi(a, d_num);
        } else {
            let addr = mem_addr(a, i, 128, ctx);
            emit_vstore(a, s, addr, 128, is_ordered_mem(i, ctx), ctx);
        }
        return Outcome::keep();
    }

    if matches!(m, Vinsertf128 | Vinserti128) {
        let hi = (i.immediate8() & 1) != 0;
        let d_num = vec_reg_num(i.op0_register());
        let ins = load_xmm_any(a, i, 2, 128, 14, ctx);
        let keep_lo = load_avx_lane(a, i, 1, !hi, 15, ctx);
        // Always store the high lane (GuestState.ymm_hi) before the low lane (v0..v13)
        // so `vinsert*128 ymm0, ymm1, xmm0, 1` never overwrites `ins` before saving it.
        if hi {
            store_avx_lane(a, d_num, true, ins);
            store_avx_lane(a, d_num, false, keep_lo);
        } else {
            store_avx_lane(a, d_num, true, keep_lo);
            store_avx_lane(a, d_num, false, ins);
        }
        return Outcome::keep();
    }

    if matches!(m, Vperm2f128 | Vperm2i128) {
        let imm = i.immediate8();
        let d_num = vec_reg_num(i.op0_register());
        // Read both output lanes into scratch before clobbering d_num.
        let mut load_sel = |sel: u8, dst_v: u32| {
            if (sel & 8) != 0 {
                a.emit(0x4f00_e400 | dst_v); // zero lane
            } else {
                let op = if (sel & 2) != 0 { 2 } else { 1 };
                let hi = (sel & 1) != 0;
                let v = load_avx_lane(a, i, op, hi, dst_v, ctx);
                if v != dst_v {
                    a.emit(0x4ea0_1c00 | (v << 16) | (v << 5) | dst_v);
                }
            }
        };
        load_sel(imm & 0xf, 14);
        load_sel((imm >> 4) & 0xf, 15);
        store_avx_lane(a, d_num, false, 14);
        store_avx_lane(a, d_num, true, 15);
        return Outcome::keep();
    }

    if matches!(m, Vpermq | Vpermpd) {
        let imm = i.immediate8();
        let d_num = vec_reg_num(i.op0_register());
        let s_lo = load_avx_lane(a, i, 1, false, 14, ctx);
        if s_lo != 14 {
            a.emit(0x4ea0_1c00 | (s_lo << 16) | (s_lo << 5) | 14);
        }
        let s_hi = load_avx_lane(a, i, 1, true, 15, ctx);
        if s_hi != 15 {
            a.emit(0x4ea0_1c00 | (s_hi << 16) | (s_hi << 5) | 15);
        }
        if d_num != 13 {
            a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
        for half in [1u32, 0u32] {
            for lane in 0..2u32 {
                let sel = ((imm >> (2 * (half * 2 + lane))) & 3) as u32;
                let src_v = if sel < 2 { 14 } else { 15 };
                let src_lane = sel & 1;
                a.emit(0x6e08_0400 | (lane << 20) | (src_lane << 14) | (src_v << 5) | 13);
            }
            store_avx_lane(a, d_num, half != 0, 13);
        }
        if d_num != 13 {
            a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
        return Outcome::keep();
    }

    if matches!(m, Vmovmskps | Vmovmskpd | Vpmovmskb) {
        let is_256 = i.op1_register().is_ymm();
        let d_gpr = gpr(i.op0_register());
        let emit_half_mask = |a: &mut Asm, s: u32, dst: u32| match m {
            Vpmovmskb => {
                a.emit(0x4f09_0400 | (s << 5) | 14);
                a.imm(T0, 0x8040_2010_0804_0201u64);
                a.emit(0x4e08_0c00 | (T0 << 5) | 15);
                a.emit(0x4e20_1c00 | (15 << 16) | (14 << 5) | 14);
                a.emit(0x4e20_bc00 | (14 << 16) | (14 << 5) | 14);
                a.emit(0x4e20_bc00 | (14 << 16) | (14 << 5) | 14);
                a.emit(0x4e20_bc00 | (14 << 16) | (14 << 5) | 14);
                a.emit(0x0e02_3c00 | (14 << 5) | dst);
            }
            Vmovmskps => {
                a.emit(0x4f21_0400 | (s << 5) | 14); // sshr v14.4s, vs.4s, #31
                a.imm(T0, 0x0000_0002_0000_0001u64);
                a.imm(T1, 0x0000_0008_0000_0004u64);
                a.emit(0x4e08_1c00 | (T0 << 5) | 15);
                a.emit(0x4e18_1c00 | (T1 << 5) | 15);
                a.emit(0x4e20_1c00 | (15 << 16) | (14 << 5) | 14);
                a.emit(0x4eb1_b800 | (14 << 5) | 14); // addv s14, v14.4s
                a.emit(0x1e26_0000 | (14 << 5) | dst); // fmov w_dst, s14
            }
            Vmovmskpd => {
                a.emit(0x4e08_3c00 | (s << 5) | T0); // umov x6, vs.d[0]
                a.emit(0x4e18_3c00 | (s << 5) | T1); // umov x7, vs.d[1]
                a.lsr_imm(T0, T0, 63, 64);
                a.lsr_imm(T1, T1, 63, 64);
                a.emit(0x2a00_0400 | (T1 << 16) | (T0 << 5) | dst); // orr w_dst, w6, w7, lsl #1
            }
            _ => unreachable!(),
        };
        let s_lo = load_avx_lane(a, i, 1, false, 14, ctx);
        emit_half_mask(a, s_lo, T2);
        if is_256 {
            let s_hi = load_avx_lane(a, i, 1, true, 14, ctx);
            emit_half_mask(a, s_hi, T3);
            let sh = match m {
                Vpmovmskb => 16u32,
                Vmovmskps => 4,
                Vmovmskpd => 2,
                _ => unreachable!(),
            };
            a.emit(0x2a00_0000 | (T3 << 16) | (sh << 10) | (T2 << 5) | d_gpr);
        } else {
            a.op(0x2a00_0000, d_gpr, ZR, T2);
        }
        return Outcome::keep();
    }

    if matches!(m, Vshufps | Vshufpd) {
        let is_256 = i.op0_register().is_ymm();
        let d_num = vec_reg_num(i.op0_register());
        let imm = i.immediate8() as u32;
        for hi in [false, true] {
            if hi && !is_256 {
                zero_ymm_hi(a, d_num);
                break;
            }
            let mut s1 = load_avx_lane(a, i, 1, hi, 15, ctx);
            let mut s2 = load_avx_lane(a, i, 2, hi, 14, ctx);
            let need_borrow = (d_num < 14 && (d_num as u32 == s1 || d_num as u32 == s2))
                || (hi || d_num >= 14);
            let restore_v13 = need_borrow && (hi || d_num != 13);
            let dst_v = if need_borrow {
                // Move s1/s2 out of v13 BEFORE writing v13 so `s1/s2 == xmm13` never aliases dst_v.
                if s1 != 15 {
                    a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
                    s1 = 15;
                }
                if s2 != 14 {
                    a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
                    s2 = 14;
                }
                if restore_v13 {
                    a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                }
                13
            } else {
                d_num as u32
            };
            if m == Vshufps {
                for k in 0..4u32 {
                    let src = if k < 2 { s1 } else { s2 };
                    let idx = (imm >> (2 * k)) & 3;
                    a.emit(0x6e04_0400 | (k << 19) | (idx << 13) | (src << 5) | dst_v);
                }
            } else {
                let shift = if hi { 2 } else { 0 };
                let i0 = (imm >> shift) & 1;
                let i1 = (imm >> (shift + 1)) & 1;
                a.emit(0x6e08_0400 | (i0 << 14) | (s1 << 5) | dst_v);
                a.emit(0x6e18_0400 | (i1 << 14) | (s2 << 5) | dst_v);
            }
            store_avx_lane(a, d_num, hi, dst_v);
            if restore_v13 {
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
        }
        return Outcome::keep();
    }

    // Scalar AVX FP ops: VADDSS/SD, VSUBSS/SD, VMULSS/SD, VDIVSS/SD, VMINSS/SD, VMAXSS/SD
    if matches!(
        m,
        Vaddss
            | Vaddsd
            | Vsubss
            | Vsubsd
            | Vmulss
            | Vmulsd
            | Vdivss
            | Vdivsd
            | Vminss
            | Vmaxss
            | Vminsd
            | Vmaxsd
    ) {
        let is_f64 = matches!(m, Vaddsd | Vsubsd | Vmulsd | Vdivsd | Vminsd | Vmaxsd);
        let w = if is_f64 { 64 } else { 32 };
        let d_num = vec_reg_num(i.op0_register());
        let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
        let s2 = load_xmm_any(a, i, 2, w, 14, ctx);
        // Compute scalar result into v14 FIRST so `d == s2` never clobbers s2 before the op.
        clear_fpsr(a);
        if matches!(m, Vminss | Vmaxss | Vminsd | Vmaxsd) {
            let ty = u32::from(is_f64) << 22;
            a.emit(0x1e20_2010 | ty | (s2 << 16) | (s1 << 5)); // fcmpe s1, s2
            let sel_cond = if matches!(m, Vminss | Vminsd) { 0x4c00 } else { 0xcc00 }; // MI or GT
            a.emit(0x1e20_0000 | ty | sel_cond | (s2 << 16) | (s1 << 5) | 14);
        } else {
            let opc = match m {
                Vaddss | Vaddsd => 0x1e20_2800,
                Vsubss | Vsubsd => 0x1e20_3800,
                Vmulss | Vmulsd => 0x1e20_0800,
                Vdivss | Vdivsd => 0x1e20_1800,
                _ => unreachable!(),
            } | (u32::from(is_f64) << 22);
            a.emit(opc | (s2 << 16) | (s1 << 5) | 14);
        }
        sync_fpsr_to_mxcsr(a);
        let d = if d_num < 14 { d_num as u32 } else { 15 };
        // Preserve upper lanes of s1 in d, write scalar result to lane 0.
        if d != s1 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | d);
        }
        let lane_ins = if is_f64 { 0x6e08_0400 } else { 0x6e04_0400 };
        a.emit(lane_ins | (14 << 5) | d);
        store_avx_lane(a, d_num, false, d);
        zero_ymm_hi(a, d_num);
        return if matches!(m, Vminss | Vmaxss | Vminsd | Vmaxsd) {
            Outcome::clobber()
        } else {
            Outcome::keep()
        };
    }

    // Scalar FMA3: VFMADD/FMSUB/FNMADD/FNMSUB {132,213,231}{SS,SD}
    if matches!(
        m,
        Vfmadd132ss
            | Vfmadd213ss
            | Vfmadd231ss
            | Vfmadd132sd
            | Vfmadd213sd
            | Vfmadd231sd
            | Vfmsub132ss
            | Vfmsub213ss
            | Vfmsub231ss
            | Vfmsub132sd
            | Vfmsub213sd
            | Vfmsub231sd
            | Vfnmadd132ss
            | Vfnmadd213ss
            | Vfnmadd231ss
            | Vfnmadd132sd
            | Vfnmadd213sd
            | Vfnmadd231sd
            | Vfnmsub132ss
            | Vfnmsub213ss
            | Vfnmsub231ss
            | Vfnmsub132sd
            | Vfnmsub213sd
            | Vfnmsub231sd
    ) {
        let is_f64 = matches!(
            m,
            Vfmadd132sd
                | Vfmadd213sd
                | Vfmadd231sd
                | Vfmsub132sd
                | Vfmsub213sd
                | Vfmsub231sd
                | Vfnmadd132sd
                | Vfnmadd213sd
                | Vfnmadd231sd
                | Vfnmsub132sd
                | Vfnmsub213sd
                | Vfnmsub231sd
        );
        let w = if is_f64 { 64 } else { 32 };
        let d_num = vec_reg_num(i.op0_register());
        let mut s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
        let mut s2 = load_xmm_any(a, i, 2, w, 14, ctx);
        let borrow_v13 = d_num >= 14;
        let d0 = if borrow_v13 {
            if s1 != 15 {
                a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
                s1 = 15;
            }
            if s2 != 14 {
                a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
                s2 = 14;
            }
            a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            a.vldr_uimm(13, 17, off::xmm(d_num), 128);
            13u32
        } else {
            d_num as u32
        };
        let (ma, mb, mc) = match m {
            Vfmadd132ss | Vfmadd132sd | Vfmsub132ss | Vfmsub132sd | Vfnmadd132ss
            | Vfnmadd132sd | Vfnmsub132ss | Vfnmsub132sd => (d0, s2, s1),
            Vfmadd213ss | Vfmadd213sd | Vfmsub213ss | Vfmsub213sd | Vfnmadd213ss
            | Vfnmadd213sd | Vfnmsub213ss | Vfnmsub213sd => (s1, d0, s2),
            _ => (s1, s2, d0),
        };
        // Scalar ARM64 FMA encodings:
        // FMADD:  +a*b + c (0x1f00_0000)
        // FMSUB:  -a*b + c (0x1f00_8000) -> x86 VFNMADD
        // FNMSUB: +a*b - c (0x1f20_8000) -> x86 VFMSUB
        // FNMADD: -a*b - c (0x1f20_0000) -> x86 VFNMSUB
        let opc = match m {
            Vfmadd132ss | Vfmadd213ss | Vfmadd231ss | Vfmadd132sd | Vfmadd213sd | Vfmadd231sd => {
                0x1f00_0000
            }
            Vfnmadd132ss | Vfnmadd213ss | Vfnmadd231ss | Vfnmadd132sd | Vfnmadd213sd
            | Vfnmadd231sd => 0x1f00_8000,
            Vfmsub132ss | Vfmsub213ss | Vfmsub231ss | Vfmsub132sd | Vfmsub213sd | Vfmsub231sd => {
                0x1f20_8000
            }
            _ => 0x1f20_0000,
        } | (u32::from(is_f64) << 22);
        clear_fpsr(a);
        a.emit(opc | (mb << 16) | (mc << 10) | (ma << 5) | 14);
        sync_fpsr_to_mxcsr(a);
        let lane_ins = if is_f64 { 0x6e08_0400 } else { 0x6e04_0400 };
        a.emit(lane_ins | (14 << 5) | d0);
        if borrow_v13 {
            a.vstr_uimm(13, 17, off::xmm(d_num), 128);
            a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
        zero_ymm_hi(a, d_num);
        return Outcome::keep();
    }

    // VPSHUFD, VPSHUFLW, VPSHUFHW, and immediate shifts (VPSLL/VPSRL/VPSRA) — 128-bit & 256-bit
    if matches!(
        m,
        Vpshufd
            | Vpshuflw
            | Vpshufhw
            | Vpsllw
            | Vpslld
            | Vpsllq
            | Vpsrlw
            | Vpsrld
            | Vpsrlq
            | Vpsraw
            | Vpsrad
    ) {
        let d_num = vec_reg_num(i.op0_register());
        let is_256 = i.op0_register().is_ymm();
        let imm = i.immediate8() as u32;
        for hi in [false, true] {
            if hi && !is_256 {
                zero_ymm_hi(a, d_num);
                break;
            }
            let s = load_avx_lane(a, i, 1, hi, 14, ctx);
            let d = if !hi && d_num < 14 { d_num as u32 } else { 15 };
            if m == Vpshufd {
                let tmp = if d == s { 15 } else { d };
                for k in 0..4u32 {
                    let idx = (imm >> (2 * k)) & 3;
                    a.emit(0x6e04_0400 | (k << 19) | (idx << 13) | (s << 5) | tmp);
                }
                store_avx_lane(a, d_num, hi, tmp);
            } else if matches!(m, Vpshuflw | Vpshufhw) {
                let tmp = if d == s { 15 } else { d };
                a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | tmp);
                let half = if m == Vpshufhw { 4 } else { 0 };
                for k in 0..4u32 {
                    let idx = (imm >> (2 * k)) & 3;
                    a.emit(0x6e02_0400 | ((half + k) << 18) | ((half + idx) << 12) | (s << 5) | tmp);
                }
                store_avx_lane(a, d_num, hi, tmp);
            } else {
                let (lane_bits, immh_base) = match m {
                    Vpsllw | Vpsrlw | Vpsraw => (16u32, 16u32),
                    Vpslld | Vpsrld | Vpsrad => (32, 32),
                    Vpsllq | Vpsrlq => (64, 64),
                    _ => unreachable!(),
                };
                if imm == 0 {
                    store_avx_lane(a, d_num, hi, s);
                } else if imm >= lane_bits {
                    if matches!(m, Vpsraw | Vpsrad) {
                        let sh = (immh_base * 2) - (lane_bits - 1);
                        a.emit(0x4f00_0400 | (sh << 16) | (s << 5) | d);
                    } else {
                        a.emit(0x4f00_e400 | d);
                    }
                    store_avx_lane(a, d_num, hi, d);
                } else {
                    match m {
                        Vpsllw | Vpslld | Vpsllq => {
                            a.emit(0x4f00_5400 | ((immh_base + imm) << 16) | (s << 5) | d);
                        }
                        Vpsrlw | Vpsrld | Vpsrlq => {
                            a.emit(0x6f00_0400 | (((immh_base * 2) - imm) << 16) | (s << 5) | d);
                        }
                        Vpsraw | Vpsrad => {
                            a.emit(0x4f00_0400 | (((immh_base * 2) - imm) << 16) | (s << 5) | d);
                        }
                        _ => unreachable!(),
                    }
                    store_avx_lane(a, d_num, hi, d);
                }
            }
        }
        return Outcome::keep();
    }

    // Packed FMA3 (128-bit & 256-bit)
    if matches!(
        m,
        Vfmadd132ps
            | Vfmadd213ps
            | Vfmadd231ps
            | Vfmadd132pd
            | Vfmadd213pd
            | Vfmadd231pd
            | Vfmsub132ps
            | Vfmsub213ps
            | Vfmsub231ps
            | Vfmsub132pd
            | Vfmsub213pd
            | Vfmsub231pd
            | Vfnmadd132ps
            | Vfnmadd213ps
            | Vfnmadd231ps
            | Vfnmadd132pd
            | Vfnmadd213pd
            | Vfnmadd231pd
            | Vfnmsub132ps
            | Vfnmsub213ps
            | Vfnmsub231ps
            | Vfnmsub132pd
            | Vfnmsub213pd
            | Vfnmsub231pd
    ) {
        let is_f64 = matches!(
            m,
            Vfmadd132pd
                | Vfmadd213pd
                | Vfmadd231pd
                | Vfmsub132pd
                | Vfmsub213pd
                | Vfmsub231pd
                | Vfnmadd132pd
                | Vfnmadd213pd
                | Vfnmadd231pd
                | Vfnmsub132pd
                | Vfnmsub213pd
                | Vfnmsub231pd
        );
        let sz = u32::from(is_f64) << 22;
        let is_256 = i.op0_register().is_ymm();
        let d_num = vec_reg_num(i.op0_register());
        let is_sub = matches!(
            m,
            Vfmsub132ps
                | Vfmsub213ps
                | Vfmsub231ps
                | Vfmsub132pd
                | Vfmsub213pd
                | Vfmsub231pd
                | Vfnmsub132ps
                | Vfnmsub213ps
                | Vfnmsub231ps
                | Vfnmsub132pd
                | Vfnmsub213pd
                | Vfnmsub231pd
        );
        let is_neg_prod = matches!(
            m,
            Vfnmadd132ps
                | Vfnmadd213ps
                | Vfnmadd231ps
                | Vfnmadd132pd
                | Vfnmadd213pd
                | Vfnmadd231pd
                | Vfnmsub132ps
                | Vfnmsub213ps
                | Vfnmsub231ps
                | Vfnmsub132pd
                | Vfnmsub213pd
                | Vfnmsub231pd
        );
        let fma_op = if is_neg_prod {
            0x4ea0_cc00 | sz // fmls
        } else {
            0x4e20_cc00 | sz // fmla
        };
        // Note: on 256-bit high lanes (or xmm14/15), we need 3 operands in NEON regs.
        // We have v14 & v15 as scratch; when `hi` is true, spill one via guest stack if needed?
        // Actually for 128-bit with op0,op1 in v0..v13, we have v14 & v15 free!
        // For 256-bit (or xmm14/15), save v13 temporarily on [sp, #-16] or use [sp, #0x1c0] unused slot?
        // Even simpler: compute into v15 while temporarily borrowing v13 only if all 3 need scratch!
        clear_fpsr(a);
        for hi in [false, true] {
            if hi && !is_256 {
                zero_ymm_hi(a, d_num);
                break;
            }
            if !hi && d_num < 14 && vec_reg_num(i.op1_register()) < 14 {
                let d0 = d_num as u32;
                let s1 = vec_reg_num(i.op1_register()) as u32;
                let s2 = load_avx_lane(a, i, 2, false, 14, ctx);
                let (ma, mb, mc) = match m {
                    Vfmadd132ps | Vfmadd132pd | Vfmsub132ps | Vfmsub132pd | Vfnmadd132ps
                    | Vfnmadd132pd | Vfnmsub132ps | Vfnmsub132pd => (d0, s2, s1),
                    Vfmadd213ps | Vfmadd213pd | Vfmsub213ps | Vfmsub213pd | Vfnmadd213ps
                    | Vfnmadd213pd | Vfnmsub213ps | Vfnmsub213pd => (s1, d0, s2),
                    _ => (s1, s2, d0),
                };
                if is_sub {
                    a.emit(0x6ea0_f800 | sz | (mc << 5) | 15); // fneg v15, mc
                } else {
                    a.emit(0x4ea0_1c00 | (mc << 16) | (mc << 5) | 15); // mov v15, mc
                }
                a.emit(fma_op | (mb << 16) | (ma << 5) | 15);
                store_avx_lane(a, d_num, false, 15);
            } else {
                // Load any memory operand BEFORE borrowing v13 (so a memory fault never sees modified v13!).
                let v_s2 = load_avx_lane(a, i, 2, hi, 15, ctx);
                if v_s2 != 15 {
                    a.emit(0x4ea0_1c00 | (v_s2 << 16) | (v_s2 << 5) | 15);
                }
                let v_s1 = load_avx_lane(a, i, 1, hi, 14, ctx);
                if v_s1 != 14 {
                    a.emit(0x4ea0_1c00 | (v_s1 << 16) | (v_s1 << 5) | 14);
                }
                // Borrow v13 via dedicated scratch slot [x16, #-0x10] (no memory faults possible below!).
                // Skip restore when `!hi && d_num == 13` so vldur never overwrites the new xmm13 result.
                let restore_v13 = hi || d_num != 13;
                if restore_v13 {
                    a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                }
                let v_d0 = load_avx_lane(a, i, 0, hi, 13, ctx);
                if v_d0 != 13 {
                    a.emit(0x4ea0_1c00 | (v_d0 << 16) | (v_d0 << 5) | 13);
                }
                let (ma, mb, mc) = match m {
                    Vfmadd132ps | Vfmadd132pd | Vfmsub132ps | Vfmsub132pd | Vfnmadd132ps
                    | Vfnmadd132pd | Vfnmsub132ps | Vfnmsub132pd => (13u32, 15u32, 14u32),
                    Vfmadd213ps | Vfmadd213pd | Vfmsub213ps | Vfmsub213pd | Vfnmadd213ps
                    | Vfnmadd213pd | Vfnmsub213ps | Vfnmsub213pd => (14, 13, 15),
                    _ => (14, 15, 13),
                };
                if is_sub {
                    a.emit(0x6ea0_f800 | sz | (mc << 5) | mc); // fneg mc, mc
                }
                a.emit(fma_op | (mb << 16) | (ma << 5) | mc);
                store_avx_lane(a, d_num, hi, mc);
                if restore_v13 {
                    a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                }
            }
        }
        sync_fpsr_to_mxcsr(a);
        return Outcome::keep();
    }

    // 3-operand packed integer / FP AVX/AVX2 ALU (128-bit & 256-bit)
    let is_256 = i.op0_register().is_ymm();
    let d_num = vec_reg_num(i.op0_register());
    let is_fp_arith = matches!(
        m,
        Vaddps
            | Vaddpd
            | Vsubps
            | Vsubpd
            | Vmulps
            | Vmulpd
            | Vdivps
            | Vdivpd
            | Vminps
            | Vmaxps
            | Vminpd
            | Vmaxpd
    );
    if is_fp_arith {
        clear_fpsr(a);
    }
    for hi in [false, true] {
        if hi && !is_256 {
            zero_ymm_hi(a, d_num);
            break;
        }
        let s1 = load_avx_lane(a, i, 1, hi, 15, ctx);
        let s2 = load_avx_lane(a, i, 2, hi, 14, ctx);
        let d = if !hi && d_num < 14 { d_num as u32 } else { 15 };
        if matches!(m, Vminps | Vmaxps | Vminpd | Vmaxpd) {
            let ty = u32::from(matches!(m, Vminpd | Vmaxpd)) << 22;
            let need_borrow = s1 == 15 || s2 == 14;
            let restore_v13 = need_borrow && (hi || d_num != 13);
            let (eff_s1, eff_s2, mask_v) = if need_borrow {
                // Move s1/s2 out of v13 BEFORE writing v13 so `s1/s2 == xmm13` never aliases mask_v.
                if s1 != 15 {
                    a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
                }
                if s2 != 14 {
                    a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
                }
                if restore_v13 {
                    a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                }
                (15u32, 14u32, 13u32)
            } else {
                (s1, s2, 15u32)
            };
            let (cmp_rn, cmp_rm) = if matches!(m, Vminps | Vminpd) {
                (eff_s2, eff_s1)
            } else {
                (eff_s1, eff_s2)
            };
            a.emit(0x6ea0_e400 | ty | (cmp_rm << 16) | (cmp_rn << 5) | mask_v);
            a.emit(0x6e60_1c00 | (eff_s2 << 16) | (eff_s1 << 5) | mask_v); // bsl mask_v, eff_s1, eff_s2
            store_avx_lane(a, d_num, hi, mask_v);
            if restore_v13 {
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            continue;
        }
        if m == Vpmuludq {
            // s1 is in {0..13, 15} (never 14) and s2 is in {0..13, 14} (never 15),
            // so uzp1 into v15/v14 needs no v13 borrow and cannot alias xmm13.
            a.emit(0x4e80_1800 | (s1 << 16) | (s1 << 5) | 15);
            a.emit(0x4e80_1800 | (s2 << 16) | (s2 << 5) | 14);
            a.emit(0x2ea0_c000 | (14 << 16) | (15 << 5) | d);
            store_avx_lane(a, d_num, hi, d);
            continue;
        }
        if m == Vpmaddwd {
            // Move s1 -> v15 and s2 -> v14 BEFORE touching v13 so `s1/s2 == xmm13` never aliases.
            if s1 != 15 {
                a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
            }
            if s2 != 14 {
                a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
            }
            let restore_v13 = hi || d_num != 13;
            if restore_v13 {
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            a.emit(0x0e60_c000 | (14 << 16) | (15 << 5) | 13);
            a.emit(0x4e60_c000 | (14 << 16) | (15 << 5) | 14);
            a.emit(0x4ea0_bc00 | (14 << 16) | (13 << 5) | d);
            store_avx_lane(a, d_num, hi, d);
            if restore_v13 {
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            continue;
        }
        if matches!(m, Vpackuswb | Vpacksswb | Vpackssdw) {
            let narrow = match m {
                Vpackuswb => 0x2e21_2800u32,
                Vpacksswb => 0x0e21_4800,
                _ => 0x0e61_4800,
            };
            // s2 is in {0..13, 14} (never 15), so narrowing into v15 needs no v13 borrow.
            a.emit(narrow | (s1 << 5) | 15);
            a.emit(narrow | 0x4000_0000 | (s2 << 5) | 15);
            store_avx_lane(a, d_num, hi, 15);
            continue;
        }
        if m == Vpsadbw {
            a.emit(0x6e20_7400 | (s2 << 16) | (s1 << 5) | d);
            a.emit(0x6e20_2800 | (d << 5) | d);
            a.emit(0x6e60_2800 | (d << 5) | d);
            a.emit(0x6ea0_2800 | (d << 5) | d);
            store_avx_lane(a, d_num, hi, d);
            continue;
        }
        if m == Vpshufb {
            // Mask s2 with 0x8f into v14 (if s1==15, copy s2 -> v14 before borrowing v13).
            if s1 == 15 {
                if s2 != 14 {
                    a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
                }
                let restore_v13 = hi || d_num != 13;
                if restore_v13 {
                    a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                }
                a.emit(0x4f04_e5e0 | 13); // movi v13.16b, #0x8f
                a.emit(0x4e20_1c00 | (13 << 16) | (14 << 5) | 14);
                a.emit(0x4e00_0000 | (14 << 16) | (15 << 5) | 15);
                store_avx_lane(a, d_num, hi, 15);
                if restore_v13 {
                    a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                }
            } else {
                a.emit(0x4f04_e5e0 | 15); // movi v15.16b, #0x8f
                a.emit(0x4e20_1c00 | (15 << 16) | (s2 << 5) | 14);
                a.emit(0x4e00_0000 | (14 << 16) | (s1 << 5) | d);
                store_avx_lane(a, d_num, hi, d);
            }
            continue;
        }
        let (base, swap) = match m {
            Vpxor | Vxorps | Vxorpd => (0x6e20_1c00u32, false),
            Vpor | Vorps | Vorpd => (0x4ea0_1c00, false),
            Vpand | Vandps | Vandpd => (0x4e20_1c00, false),
            Vpandn | Vandnps | Vandnpd => (0x4e60_1c00, true), // bic vd, s2, s1
            Vpaddb => (0x4e20_8400, false),
            Vpaddw => (0x4e60_8400, false),
            Vpaddd => (0x4ea0_8400, false),
            Vpaddq => (0x4ee0_8400, false),
            Vpsubb => (0x6e20_8400, false),
            Vpsubw => (0x6e60_8400, false),
            Vpsubd => (0x6ea0_8400, false),
            Vpsubq => (0x6ee0_8400, false),
            Vpmullw => (0x4e60_9c00, false),
            Vpmulld => (0x4ea0_9c00, false),
            Vpavgb => (0x6e20_1400, false),
            Vpavgw => (0x6e60_1400, false),
            Vunpcklps | Vpunpckldq => (0x4e80_3800, false),
            Vunpckhps | Vpunpckhdq => (0x4e80_7800, false),
            Vunpcklpd | Vpunpcklqdq => (0x4ec0_3800, false),
            Vunpckhpd | Vpunpckhqdq => (0x4ec0_7800, false),
            Vpunpcklbw => (0x4e00_3800, false),
            Vpunpckhbw => (0x4e00_7800, false),
            Vpunpcklwd => (0x4e40_3800, false),
            Vpunpckhwd => (0x4e40_7800, false),
            Vpcmpeqb => (0x6e20_8c00, false),
            Vpcmpeqw => (0x6e60_8c00, false),
            Vpcmpeqd => (0x6ea0_8c00, false),
            Vpcmpeqq => (0x6ee0_8c00, false),
            Vpcmpgtb => (0x4e20_3400, false),
            Vpcmpgtw => (0x4e60_3400, false),
            Vpcmpgtd => (0x4ea0_3400, false),
            Vpcmpgtq => (0x4ee0_3400, false),
            Vpmaxsb => (0x4e20_6400, false),
            Vpminsb => (0x4e20_6c00, false),
            Vpmaxsw => (0x4e60_6400, false),
            Vpminsw => (0x4e60_6c00, false),
            Vpmaxsd => (0x4ea0_6400, false),
            Vpminsd => (0x4ea0_6c00, false),
            Vpmaxub => (0x6e20_6400, false),
            Vpminub => (0x6e20_6c00, false),
            Vpmaxuw => (0x6e60_6400, false),
            Vpminuw => (0x6e60_6c00, false),
            Vpmaxud => (0x6ea0_6400, false),
            Vpminud => (0x6ea0_6c00, false),
            Vaddps => (0x4e20_d400, false),
            Vaddpd => (0x4e60_d400, false),
            Vsubps => (0x4ea0_d400, false),
            Vsubpd => (0x4ee0_d400, false),
            Vmulps => (0x6e20_dc00, false),
            Vmulpd => (0x6e60_dc00, false),
            Vdivps => (0x6e20_fc00, false),
            Vdivpd => (0x6e60_fc00, false),
            _ => return Outcome::UNHANDLED,
        };
        let (rn, rm) = if swap { (s2, s1) } else { (s1, s2) };
        a.emit(base | (rm << 16) | (rn << 5) | d);
        store_avx_lane(a, d_num, hi, d);
    }
    if is_fp_arith {
        sync_fpsr_to_mxcsr(a);
    }
    Outcome::keep()
}

fn emit_movbe(a: &mut Asm, i: &I, w: u32, ctx: EmitCtx) -> Outcome {
    let ord = is_ordered_mem(i, ctx);
    let addr = mem_addr(a, i, w, ctx);
    if i.op0_kind() == OpKind::Register {
        let dst = gpr(i.op0_register());
        emit_load(a, T0, addr, w, ord, ctx);
        match w {
            16 => {
                a.emit(0x5ac0_0400 | (T0 << 5) | T0); // rev16 w6, w6
                a.insert(dst, T0, 0, 16);
            }
            32 => a.emit(0x5ac0_0800 | (T0 << 5) | dst), // rev wd, w6
            64 => a.emit(0xdac0_0c00 | (T0 << 5) | dst), // rev xd, x6
            _ => return Outcome::UNHANDLED,
        }
    } else {
        let src = gpr(i.op1_register());
        match w {
            16 => a.emit(0x5ac0_0400 | (src << 5) | T0),
            32 => a.emit(0x5ac0_0800 | (src << 5) | T0),
            64 => a.emit(0xdac0_0c00 | (src << 5) | T0),
            _ => return Outcome::UNHANDLED,
        }
        emit_store(a, T0, addr, w, ord, ctx);
    }
    Outcome::keep()
}

fn emit_crypto(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    if !ctx.has_crypto {
        return Outcome::UNHANDLED;
    }
    let m = i.mnemonic();
    let d_reg = i.op0_register();
    let d_num = vec_reg_num(d_reg);
    let mut s = load_xmm_any(a, i, 1, 128, 14, ctx);
    let borrow_v13 = d_num >= 14;
    let d = if borrow_v13 {
        if s == 13 {
            a.emit(0x4ea0_1c00 | (13 << 16) | (13 << 5) | 14);
            s = 14;
        }
        a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        if !matches!(m, Aesimc | Aeskeygenassist) {
            a.vldr_uimm(13, 17, off::xmm(d_num), 128);
        }
        13u32
    } else {
        d_num as u32
    };
    match m {
        Aesenc | Aesenclast | Aesdec | Aesdeclast => {
            // Preserve s if aliased with d (e.g. `aesenc xmm0, xmm0`) before AESE/AESD mutates d.
            let rkey = if s == d {
                a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
                14
            } else {
                s
            };
            a.emit(0x4f00_e400 | 15); // movi v15.16b, #0
            let step = if matches!(m, Aesenc | Aesenclast) {
                0x4e28_4800u32 // aese
            } else {
                0x4e28_5800u32 // aesd
            };
            a.emit(step | (15 << 5) | d);
            if m == Aesenc {
                a.emit(0x4e28_6800 | (d << 5) | d); // aesmc
            } else if m == Aesdec {
                a.emit(0x4e28_7800 | (d << 5) | d); // aesimc
            }
            a.emit(0x6e20_1c00 | (rkey << 16) | (d << 5) | d); // eor vd, vd, rkey
        }
        Aesimc => {
            a.emit(0x4e28_7800 | (s << 5) | d); // aesimc vd.16b, vs.16b
        }
        Aeskeygenassist => {
            if s != 14 {
                a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
            }
            a.emit(0x4f00_e400 | 15); // movi v15.16b, #0
            a.emit(0x4e28_4800 | (15 << 5) | 14); // aese v14.16b, v15.16b (ShiftRows(SubBytes(src)))
            a.imm(T0, 0x040b_0e01_0b0e_0104u64);
            a.emit(0x4e08_1c00 | (T0 << 5) | 15); // ins v15.d[0], x6
            a.imm(T1, 0x0c03_0609_0306_090cu64);
            a.emit(0x4e18_1c00 | (T1 << 5) | 15); // ins v15.d[1], x7
            a.emit(0x4e00_0000 | (15 << 16) | (14 << 5) | d); // tbl vd.16b, {v14.16b}, v15.16b
            let rcon = i.immediate8() as u64;
            if rcon != 0 {
                a.imm(T0, rcon << 32);
                a.emit(0x4e08_0c00 | (T0 << 5) | 15); // dup v15.2d, x6
                a.emit(0x6e20_1c00 | (15 << 16) | (d << 5) | d); // eor vd.16b, vd.16b, v15.16b
            }
        }
        Pclmulqdq => {
            let imm = i.immediate8();
            let lo_d = (imm & 1) == 0;
            let lo_s = (imm & 0x10) == 0;
            match (lo_d, lo_s) {
                (true, true) => a.emit(0x0ee0_e000 | (s << 16) | (d << 5) | d), // pmull vd.1q, vd.1d, vs.1d
                (false, false) => a.emit(0x4ee0_e000 | (s << 16) | (d << 5) | d), // pmull2 vd.1q, vd.2d, vs.2d
                (false, true) => {
                    a.emit(0x4e18_0400 | (d << 5) | 15); // dup v15.2d, vd.d[1]
                    a.emit(0x0ee0_e000 | (s << 16) | (15 << 5) | d); // pmull vd.1q, v15.1d, vs.1d
                }
                (true, false) => {
                    a.emit(0x4e18_0400 | (s << 5) | 15); // dup v15.2d, vs.d[1]
                    a.emit(0x0ee0_e000 | (15 << 16) | (d << 5) | d); // pmull vd.1q, vd.1d, v15.1d
                }
            }
        }
        _ => unreachable!(),
    }
    if borrow_v13 {
        a.vstr_uimm(13, 17, off::xmm(d_num), 128);
        a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
    }
    Outcome::keep()
}

/// Fuse a contiguous register-register AES round chain:
/// optional `PXOR/XORPS/XORPD d, k0` + one or more `AESENC`/`AESENCLAST` (or `AESDEC`/`AESDECLAST`)
/// directly into ARMv8-A `AESE+AESMC` (or `AESD+AESIMC`) round pairs without intermediate `EOR`/`MOVI`.
/// Returns the number of guest instructions consumed (0 if not fusible).
pub(super) fn try_fuse_aes_chain(
    a: &mut Asm,
    insns: &[I],
    k: usize,
    fall_idx: &[Option<usize>],
    can_merge: impl Fn(usize) -> bool,
    ctx: EmitCtx,
) -> usize {
    if !ctx.has_crypto || k + 1 >= insns.len() {
        return 0;
    }
    let i0 = &insns[k];
    if i0.op0_kind() != OpKind::Register || !i0.op0_register().is_xmm() {
        return 0;
    }
    let Some(d) = xmm_host(i0.op0_register()) else {
        return 0;
    };
    let d_reg = i0.op0_register();
    let mut has_lead_xor = false;
    let first_aes = if matches!(i0.mnemonic(), Pxor | Xorps | Xorpd)
        && i0.op1_kind() == OpKind::Register
        && i0.op1_register().is_xmm()
        && i0.op1_register() != d_reg
        && fall_idx[k] == Some(k + 1)
        && can_merge(k + 1)
    {
        has_lead_xor = true;
        k + 1
    } else if matches!(i0.mnemonic(), Aesenc | Aesdec)
        && i0.op1_kind() == OpKind::Register
        && i0.op1_register().is_xmm()
        && i0.op1_register() != d_reg
    {
        k
    } else {
        return 0;
    };
    let first_m = insns[first_aes].mnemonic();
    let is_enc = match first_m {
        Aesenc | Aesenclast => true,
        Aesdec | Aesdeclast => false,
        _ => return 0,
    };
    let (round_m, last_m) = if is_enc {
        (Aesenc, Aesenclast)
    } else {
        (Aesdec, Aesdeclast)
    };
    // Collect maximal contiguous reg-reg chain targeting `d_reg` with `op1 != d_reg`.
    let mut end = first_aes;
    loop {
        let cur = &insns[end];
        if cur.op0_kind() != OpKind::Register
            || cur.op0_register() != d_reg
            || cur.op1_kind() != OpKind::Register
            || !cur.op1_register().is_xmm()
            || cur.op1_register() == d_reg
        {
            return 0;
        }
        if cur.mnemonic() == last_m {
            break;
        }
        if cur.mnemonic() != round_m {
            return 0;
        }
        if end + 1 < insns.len()
            && fall_idx[end] == Some(end + 1)
            && can_merge(end + 1)
            && matches!(insns[end + 1].mnemonic(), m if m == round_m || m == last_m)
            && insns[end + 1].op0_kind() == OpKind::Register
            && insns[end + 1].op0_register() == d_reg
            && insns[end + 1].op1_kind() == OpKind::Register
            && insns[end + 1].op1_register().is_xmm()
            && insns[end + 1].op1_register() != d_reg
        {
            end += 1;
        } else {
            break;
        }
    }
    let count = end - k + 1;
    if count < 2 {
        return 0;
    }
    let step_op = if is_enc { 0x4e28_4800u32 } else { 0x4e28_5800u32 }; // aese / aesd
    let mix_op = if is_enc { 0x4e28_6800u32 } else { 0x4e28_7800u32 }; // aesmc / aesimc
    if has_lead_xor {
        let k0 = load_xmm_any(a, i0, 1, 128, 14, ctx);
        a.emit(step_op | (k0 << 5) | d);
    } else {
        a.emit(0x4f00_e400 | 15); // movi v15.16b, #0
        a.emit(step_op | (15 << 5) | d);
    }
    for idx in first_aes..end {
        let rk = load_xmm_any(a, &insns[idx], 1, 128, 14, ctx);
        a.emit(mix_op | (d << 5) | d);
        a.emit(step_op | (rk << 5) | d);
    }
    let last_insn = &insns[end];
    if last_insn.mnemonic() == round_m {
        a.emit(mix_op | (d << 5) | d);
    }
    let rk_last = load_xmm_any(a, last_insn, 1, 128, 14, ctx);
    a.emit(0x6e20_1c00 | (rk_last << 16) | (d << 5) | d); // eor vd, vd, rk_last
    count
}

/// Extract a bitmask of non-zero lanes (16 bytes or 8 u16s) from `v14` into `out_gpr`.
/// Clobbers `v14`, `v15`, `T1`, `T2`.
fn pcmpstr_extract_mask(a: &mut Asm, is_word: bool, out_gpr: u32) {
    if is_word {
        a.imm(T1, 0x0008_0004_0002_0001u64);
        a.imm(T2, 0x0080_0040_0020_0010u64);
        a.emit(0x4e08_1c00 | (T1 << 5) | 15); // ins v15.d[0], x7
        a.emit(0x4e18_1c00 | (T2 << 5) | 15); // ins v15.d[1], x9
        a.emit(0x4e20_1c00 | (15 << 16) | (14 << 5) | 14); // and v14.16b, v14.16b, v15.16b
        a.emit(0x4e71_b800 | (14 << 5) | 14); // addv h14, v14.8h
        a.emit(0x0e02_3c00 | (14 << 5) | out_gpr); // umov w_out, v14.h[0]
    } else {
        a.imm(T1, 0x8040_2010_0804_0201u64);
        a.emit(0x4e08_0c00 | (T1 << 5) | 15); // dup v15.2d, x7
        a.emit(0x4e20_1c00 | (15 << 16) | (14 << 5) | 14); // and v14.16b, v14.16b, v15.16b
        a.emit(0x4e20_bc00 | (14 << 16) | (14 << 5) | 14); // addp v14.16b, v14.16b, v14.16b
        a.emit(0x4e20_bc00 | (14 << 16) | (14 << 5) | 14);
        a.emit(0x4e20_bc00 | (14 << 16) | (14 << 5) | 14);
        a.emit(0x0e02_3c00 | (14 << 5) | out_gpr); // umov w_out, v14.h[0]
    }
}

/// Emit `valid = (1 << len) - 1` into `out` from `len_reg` (clobbers `out`).
fn pcmpstr_valid_mask(a: &mut Asm, len_reg: u32, out: u32) {
    a.imm(out, 1);
    a.op(0x1ac0_2000, out, out, len_reg); // lslv w_out, w_out, w_len
    a.sub_imm(out, out, 1, false, 32, false);
}

fn emit_b_back(a: &mut Asm, target_pos: usize) {
    let disp = (target_pos as isize - a.pos() as isize) as i32;
    a.emit(0x1400_0000 | ((disp as u32) & 0x03ff_ffff));
}

fn emit_pcmpstr(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    use hex_spell::arm64::{HI, LT};
    let m = i.mnemonic();
    let explicit = matches!(m, Pcmpestri | Pcmpestrm);
    let is_mask = matches!(m, Pcmpestrm | Pcmpistrm);
    let is_rex_w = matches!(
        i.code(),
        iced_x86::Code::Pcmpestri64_xmm_xmmm128_imm8
            | iced_x86::Code::Pcmpestrm64_xmm_xmmm128_imm8
    );
    let imm = i.immediate8();
    let is_word = (imm & 1) != 0;
    let signed = (imm & 2) != 0;
    let agg = (imm >> 2) & 3;
    let pol = (imm >> 4) & 3;
    let msb_or_unit = (imm & 64) != 0;
    let n_lanes: u32 = if is_word { 8 } else { 16 };
    let full_mask: u64 = (1u64 << n_lanes) - 1;
    let sz_bit = u32::from(is_word) << 22;

    // Load op1 (may fault on memory) and op0 BEFORE adjusting sp.
    let vb = load_xmm_any(a, i, 1, 128, 15, ctx);
    if vb != 15 {
        a.emit(0x4ea0_1c00 | (vb << 16) | (vb << 5) | 15);
    }
    let va = load_xmm_any(a, i, 0, 128, 14, ctx);
    if va != 14 {
        a.emit(0x4ea0_1c00 | (va << 16) | (va << 5) | 14);
    }

    // Scratch frame on emulator stack:
    // [sp+0]=a(16B), [sp+16]=b(16B), [sp+32]=len_a(4B), [sp+36]=len_b(4B), [sp+40]=j(4B), [sp+44]=res1(4B)
    a.emit(0xd100_c3ff); // sub sp, sp, #48
    a.emit(0xad00_3fee); // stp q14, q15, [sp]

    // 1. Compute len_a ([sp+32]) and len_b ([sp+36]) in 0..=n_lanes.
    if explicit {
        for (reg, slot_off) in [(Reg::RAX, 32u32), (Reg::RDX, 36u32)] {
            let r = gpr(reg);
            if is_rex_w {
                a.mov(T0, r);
            } else {
                a.sext(T0, r, 32);
            }
            a.zero(T0);
            a.emit(0xda80_a400 | (T0 << 16) | (T0 << 5) | T0); // cneg x6, x6, lt (csneg x6, x6, x6, ge)
            a.imm(T1, n_lanes as u64);
            a.cmp(T0, T1);
            a.select(T0, T1, T0, HI);
            a.emit(0xb900_03e0 | ((slot_off / 4) << 10) | T0); // str w6, [sp, #slot_off]
        }
    } else {
        for (vec_off, slot_off) in [(0u32, 32u32), (16u32, 36u32)] {
            a.emit(0x3dc0_03e0 | ((vec_off / 16) << 10) | 14); // ldr q14, [sp, #vec_off]
            a.emit(0x4e20_9800 | sz_bit | (14 << 5) | 14); // cmeq v14, v14, #0
            pcmpstr_extract_mask(a, is_word, T0);
            a.imm(T1, 1u64 << n_lanes);
            a.or(T0, T0, T1);
            a.emit(0x5ac0_0000 | (T0 << 5) | T0); // rbit w6, w6
            a.emit(0x5ac0_1000 | (T0 << 5) | T0); // clz w6, w6
            a.emit(0xb900_03e0 | ((slot_off / 4) << 10) | T0); // str w6, [sp, #slot_off]
        }
    }

    // 2. Compute IntRes1 into T0 (w6).
    match agg {
        2 => {
            // EqualEach: (eq_mask & valid_a & valid_b) | (~(valid_a | valid_b) & full_mask)
            a.emit(0xad40_3fee); // ldp q14, q15, [sp]
            a.emit(0x6e20_8c00 | sz_bit | (15 << 16) | (14 << 5) | 14); // cmeq v14, v14, v15
            pcmpstr_extract_mask(a, is_word, T0);
            a.emit(0xb940_23e0 | T1); // ldr w7, [sp, #32] (len_a)
            a.emit(0xb940_27e0 | T2); // ldr w9, [sp, #36] (len_b)
            pcmpstr_valid_mask(a, T1, T3); // valid_a
            pcmpstr_valid_mask(a, T2, EA); // valid_b
            a.and(T1, T3, EA); // both_valid
            a.and(T0, T0, T1);
            a.or(T2, T3, EA);
            a.imm(T1, full_mask);
            a.op(0x0a20_0000, T1, T1, T2); // bic w7, full_mask, (valid_a | valid_b)
            a.or(T0, T0, T1);
        }
        0 => {
            // EqualAny: T0 = union over i < len_a of eq(b, a[i]), masked by valid_b.
            a.mov(T0, ZR);
            a.emit(0xb900_2be0 | ZR); // str wzr, [sp, #40] (i = 0)
            let loop_top = a.pos();
            a.emit(0xb940_2be0 | T3); // ldr w10, [sp, #40] (i)
            a.emit(0xb940_23e0 | T1); // ldr w7, [sp, #32] (len_a)
            a.cmp(T3, T1);
            let done = a.branch(HS);
            a.emit(0x9100_03ec); // mov x12 (EA), sp
            if is_word {
                a.emit(0x786a_798a); // ldrh w10, [x12, x10, lsl #1]
                a.emit(0x4e02_0c00 | (T3 << 5) | 15); // dup v15.8h, w10
            } else {
                a.emit(0x386a_698a); // ldrb w10, [x12, x10]
                a.emit(0x4e01_0c00 | (T3 << 5) | 15); // dup v15.16b, w10
            }
            a.emit(0x3dc0_07ee); // ldr q14, [sp, #16] (b)
            a.emit(0x6e20_8c00 | sz_bit | (15 << 16) | (14 << 5) | 14); // cmeq v14, v14, v15
            pcmpstr_extract_mask(a, is_word, EA);
            a.or(T0, T0, EA);
            a.emit(0xb940_2be0 | T3);
            a.add_imm(T3, T3, 1, false, 32, false);
            a.emit(0xb900_2be0 | T3);
            emit_b_back(a, loop_top);
            a.patch(done);
            a.emit(0xb940_27e0 | T1); // len_b
            pcmpstr_valid_mask(a, T1, T2);
            a.and(T0, T0, T2);
        }
        1 => {
            // Ranges: pairs (a[2k], a[2k+1]) with 2k+1 < len_a: b[j] >= lo && b[j] <= hi.
            let ge_op = if signed { 0x4e20_3c00u32 } else { 0x6e20_3c00u32 } | sz_bit; // cmge / cmhs
            a.mov(T0, ZR);
            a.emit(0xb900_2be0 | ZR); // i = 0
            let loop_top = a.pos();
            a.emit(0xb940_2be0 | T3); // i
            a.add_imm(T2, T3, 1, false, 32, false); // i + 1
            a.emit(0xb940_23e0 | T1); // len_a
            a.cmp(T2, T1);
            let done = a.branch(HS);
            a.emit(0x9100_03ec); // mov x12, sp
            if is_word {
                a.emit(0x786a_798a); // ldrh w10, [x12, x10, lsl #1] (lo)
                a.emit(0x4e02_0c00 | (T3 << 5) | 15); // dup v15.8h, w10
            } else {
                a.emit(0x386a_698a); // ldrb w10, [x12, x10] (lo)
                a.emit(0x4e01_0c00 | (T3 << 5) | 15); // dup v15.16b, w10
            }
            a.emit(0x3dc0_07ee); // ldr q14, [sp, #16] (b)
            a.emit(ge_op | (15 << 16) | (14 << 5) | 14); // b >= lo
            pcmpstr_extract_mask(a, is_word, T3);
            a.emit(0xb900_2fe0 | T3); // str w10, [sp, #44] (m1)
            a.emit(0xb940_2be0 | T3);
            a.add_imm(T3, T3, 1, false, 32, false); // i + 1
            a.emit(0x9100_03ec); // mov x12, sp
            if is_word {
                a.emit(0x786a_798a); // ldrh w10, [x12, x10, lsl #1] (hi)
                a.emit(0x4e02_0c00 | (T3 << 5) | 15);
            } else {
                a.emit(0x386a_698a); // ldrb w10, [x12, x10] (hi)
                a.emit(0x4e01_0c00 | (T3 << 5) | 15);
            }
            a.emit(0x3dc0_07ee); // ldr q14, [sp, #16] (b)
            a.emit(ge_op | (14 << 16) | (15 << 5) | 14); // hi >= b
            pcmpstr_extract_mask(a, is_word, EA);
            a.emit(0xb940_2fe0 | T3); // m1
            a.and(EA, EA, T3);
            a.or(T0, T0, EA);
            a.emit(0xb940_2be0 | T3);
            a.add_imm(T3, T3, 2, false, 32, false);
            a.emit(0xb900_2be0 | T3);
            emit_b_back(a, loop_top);
            a.patch(done);
            a.emit(0xb940_27e0 | T1); // len_b
            pcmpstr_valid_mask(a, T1, T2);
            a.and(T0, T0, T2);
        }
        _ => {
            // EqualOrdered: for j in 0..n_lanes, check all k < len_a with j+k < n_lanes match b[j+k].
            a.emit(0xb900_2be0 | ZR); // j = 0
            a.emit(0xb900_2fe0 | ZR); // res1 = 0
            let outer = a.pos();
            a.emit(0xb940_2be0 | T0); // j
            a.imm(T1, n_lanes as u64);
            a.cmp(T0, T1);
            let outer_done = a.branch(HS);
            a.mov(T1, ZR); // k = 0
            let inner = a.pos();
            a.emit(0xb940_23e0 | T2); // len_a
            a.cmp(T1, T2);
            let matched = a.branch(HS); // k >= len_a -> match!
            a.add(T2, T0, T1); // j + k
            a.imm(T3, n_lanes as u64);
            a.cmp(T2, T3);
            let matched2 = a.branch(HS); // j + k >= n_lanes -> match!
            a.emit(0xb940_27e0 | T3); // len_b
            a.cmp(T2, T3);
            let mismatch = a.branch(HS); // j + k >= len_b -> mismatch!
            a.emit(0x9100_03ec); // EA = sp
            if is_word {
                a.emit(0x7867_798a); // ldrh w10 (T3), [x12, x7 (k), lsl #1]
                a.add_imm(EA, EA, 16, false, 64, false);
                a.emit(0x7869_7989); // ldrh w9 (T2), [x12, x9 (j+k), lsl #1]
            } else {
                a.emit(0x3867_698a); // ldrb w10 (T3), [x12, x7 (k)]
                a.add_imm(EA, EA, 16, false, 64, false);
                a.emit(0x3869_6989); // ldrb w9 (T2), [x12, x9 (j+k)]
            }
            a.cmp(T3, T2);
            let mismatch2 = a.branch(NE);
            a.add_imm(T1, T1, 1, false, 32, false);
            emit_b_back(a, inner);
            a.patch(matched);
            a.patch(matched2);
            a.imm(T2, 1);
            a.op(0x1ac0_2000, T2, T2, T0); // 1 << j
            a.emit(0xb940_2fe0 | T3);
            a.or(T3, T3, T2);
            a.emit(0xb900_2fe0 | T3);
            a.patch(mismatch);
            a.patch(mismatch2);
            a.add_imm(T0, T0, 1, false, 32, false);
            a.emit(0xb900_2be0 | T0);
            emit_b_back(a, outer);
            a.patch(outer_done);
            a.emit(0xb940_2fe0 | T0); // T0 = res1
        }
    }

    // 3. Apply polarity to IntRes1 (T0) -> IntRes2 (T0).
    a.imm(T3, full_mask);
    match pol {
        1 => {
            a.xor(T0, T0, T3);
        }
        3 => {
            a.emit(0xb940_27e0 | T1); // len_b
            pcmpstr_valid_mask(a, T1, T2);
            a.xor(T0, T0, T2);
            a.and(T0, T0, T3);
        }
        _ => {
            a.and(T0, T0, T3);
        }
    }

    // 4. Write ECX (index) or XMM0 (mask).
    if !is_mask {
        let rcx = gpr(Reg::RCX);
        if msb_or_unit {
            a.emit(0x5ac0_1000 | (T0 << 5) | T1); // clz w7, w6
            a.imm(T2, 31);
            a.sub(T1, T2, T1); // 31 - clz
        } else {
            a.emit(0x5ac0_0000 | (T0 << 5) | T1); // rbit w7, w6
            a.emit(0x5ac0_1000 | (T1 << 5) | T1); // clz w7, w7
        }
        a.imm(T2, n_lanes as u64);
        a.zero(T0);
        a.emit(0x1a80_0000 | (T1 << 16) | (T2 << 5) | rcx); // csel w_rcx, w_nlanes, w_idx, eq (zero-extends!)
    } else if !msb_or_unit {
        a.emit(0x9e67_0000 | (T0 << 5) | 0); // fmov d0, x6 (zeroes upper 64 bits)
    } else if is_word {
        a.emit(0x4e02_0c00 | (T0 << 5) | 14); // dup v14.8h, w6
        a.imm(T1, 0x0008_0004_0002_0001u64);
        a.imm(T2, 0x0080_0040_0020_0010u64);
        a.emit(0x4e08_1c00 | (T1 << 5) | 15);
        a.emit(0x4e18_1c00 | (T2 << 5) | 15);
        a.emit(0x4e60_8c00 | (15 << 16) | (14 << 5) | 0); // cmtst v0.8h, v14.8h, v15.8h
    } else {
        a.emit(0x0e01_0c00 | (T0 << 5) | 14); // dup v14.8b, w6 (low 8 bytes)
        a.lsr_imm(T1, T0, 8, 32);
        a.emit(0x0e01_0c00 | (T1 << 5) | 15); // dup v15.8b, w7 (high 8 bytes)
        a.emit(0x6e18_0400 | (15 << 5) | 14); // ins v14.d[1], v15.d[0]
        a.imm(T1, 0x8040_2010_0804_0201u64);
        a.emit(0x4e08_0c00 | (T1 << 5) | 15); // dup v15.2d, x7
        a.emit(0x4e20_8c00 | (15 << 16) | (14 << 5) | 0); // cmtst v0.16b, v14.16b, v15.16b
    }

    // 5. Write exact RFLAGS: CF=(T0!=0), PF=0, AF=0, ZF=(len_b<n_lanes), SF=(len_a<n_lanes), OF=(T0&1).
    a.ldr_uimm(T2, 17, off::RFLAGS, 64);
    a.imm(T3, !0x8d5u64);
    a.and(T2, T2, T3);
    // CF (bit 0) = (T0 != 0)
    a.zero(T0);
    a.set(T1, NE);
    a.or(T2, T2, T1);
    // OF (bit 11) = (T0 & 1) << 11
    a.bits(T1, T0, 0, 1);
    a.lsl_imm(T1, T1, 11, 64);
    a.or(T2, T2, T1);
    // ZF (bit 6) = (len_b < n_lanes)
    a.emit(0xb940_27e0 | T1); // len_b
    a.imm(T3, n_lanes as u64);
    a.cmp(T1, T3);
    a.set(T1, LT);
    a.lsl_imm(T1, T1, 6, 64);
    a.or(T2, T2, T1);
    // SF (bit 7) = (len_a < n_lanes)
    a.emit(0xb940_23e0 | T1); // len_a
    a.cmp(T1, T3);
    a.set(T1, LT);
    a.lsl_imm(T1, T1, 7, 64);
    a.or(T2, T2, T1);
    a.str_uimm(T2, 17, off::RFLAGS, 64);
    emit_clear_lazy(a);

    a.emit(0x9100_c3ff); // add sp, sp, #48
    Outcome::clobber()
}
