//! Extended VEX / AVX / AVX2 / FMA3 and XSAVE/FXSAVE direct AArch64 lowering for RUNE v2.
use super::emit::{
    Addr, EA, EmitCtx, Outcome, T0, T1, T2, T3, emit_clear_lazy, emit_flush_lazy, emit_load,
    emit_store, emit_sync_fpsr_to_mxcsr, emit_sync_mxcsr_to_fpcr, emit_vload, emit_vstore, gpr,
    is_high_byte, is_ordered_mem, mem_addr, read_gpr_zext,
};
use super::isa::{load_avx_lane, load_xmm_any, store_avx_lane, vec_reg_num, zero_ymm_hi};
use hex_spell::arm64::{Asm, EQ, HS, NE, ZR};
use hex_state::offsets as off;
use iced_x86::{Instruction as I, Mnemonic::*, OpKind, Register as Reg};

#[inline]
fn materialize_ea(a: &mut Asm, addr: Addr, elem_bits: u32) -> u32 {
    match addr {
        Addr::Base(b) => {
            if b != EA {
                a.mov(EA, b);
            }
            EA
        }
        Addr::UImm12 { base, off: o } => {
            if o == 0 {
                if base != EA {
                    a.mov(EA, base);
                }
            } else if o < 4096 {
                a.add_imm(EA, base, o as u32, false, 64, false);
            } else {
                a.imm(T0, o as u64);
                a.add(EA, base, T0);
            }
            EA
        }
        Addr::SImm9 { base, simm9 } => {
            if simm9 >= 0 {
                a.add_imm(EA, base, simm9 as u32, false, 64, false);
            } else {
                a.sub_imm(EA, base, (-simm9) as u32, false, 64, false);
            }
            EA
        }
        Addr::Reg {
            base,
            index,
            opt,
            scaled,
        } => {
            let sh = if scaled {
                match elem_bits {
                    16 => 1u32,
                    32 => 2,
                    64 => 3,
                    128 => 4,
                    _ => 0,
                }
            } else {
                0
            };
            // ADD (extended register): 0x8b20_0000 | Rm<<16 | option<<13 | imm3<<10 | Rn<<5 | Rd
            a.emit(0x8b20_0000 | (index << 16) | (opt << 13) | (sh << 10) | (base << 5) | EA);
            EA
        }
    }
}

#[inline]
fn emit_stp_q(a: &mut Asm, q1: u32, q2: u32, base: u32, off_bytes: usize) {
    debug_assert!(off_bytes % 16 == 0 && off_bytes / 16 < 64);
    let imm7 = (off_bytes / 16) as u32;
    a.emit(0xad00_0000 | (imm7 << 15) | (q2 << 10) | (base << 5) | q1);
}

#[inline]
fn emit_ldp_q(a: &mut Asm, q1: u32, q2: u32, base: u32, off_bytes: usize) {
    debug_assert!(off_bytes % 16 == 0 && off_bytes / 16 < 64);
    let imm7 = (off_bytes / 16) as u32;
    a.emit(0xad40_0000 | (imm7 << 15) | (q2 << 10) | (base << 5) | q1);
}

#[inline]
fn probe_256_mem_read(a: &mut Asm, i: &I, op: u32, is_256: bool, ctx: EmitCtx) {
    if is_256 && i.op_kind(op) == OpKind::Memory {
        load_avx_lane(a, i, op, true, 14, ctx);
        load_avx_lane(a, i, op, false, 15, ctx);
    }
}

pub(super) fn supports(i: &I, has_crypto: bool) -> bool {
    let m = i.mnemonic();
    match m {
        Fxsave | Fxsave64 | Fxrstor | Fxrstor64 | Xsave | Xsave64 | Xsaveopt | Xsaveopt64
        | Xsavec | Xsavec64 | Xrstor | Xrstor64 => i.op_count() == 1 && i.op0_kind() == OpKind::Memory,
        Vstmxcsr | Vldmxcsr => i.op_count() == 1 && i.op0_kind() == OpKind::Memory,
        Vucomiss | Vucomisd | Vcomiss | Vcomisd => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
        }

        // Variable shifts (AVX2) and register/mem-count vector shifts
        Vpsllvd | Vpsllvq | Vpsrlvd | Vpsrlvq | Vpsravd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && ((i.op0_register().is_xmm() && i.op1_register().is_xmm())
                    || (i.op0_register().is_ymm() && i.op1_register().is_ymm()))
                && ((i.op2_kind() == OpKind::Register
                    && (i.op2_register().is_xmm() || i.op2_register().is_ymm()))
                    || i.op2_kind() == OpKind::Memory)
        }
        Vpsllw | Vpslld | Vpsllq | Vpsrlw | Vpsrld | Vpsrlq | Vpsraw | Vpsrad => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && ((i.op0_register().is_xmm() && i.op1_register().is_xmm())
                    || (i.op0_register().is_ymm() && i.op1_register().is_ymm()))
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
        }
        Vpslldq | Vpsrldq => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && ((i.op0_register().is_xmm() && i.op1_register().is_xmm())
                    || (i.op0_register().is_ymm() && i.op1_register().is_ymm()))
                && i.try_immediate(2).is_ok()
        }

        // Cross-lane & in-lane permutes
        Vpermd | Vpermps => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_ymm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_ymm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_ymm())
                    || i.op2_kind() == OpKind::Memory)
        }
        Vpermilps | Vpermilpd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && ((i.try_immediate(2).is_ok()
                    && ((i.op1_kind() == OpKind::Register
                        && (i.op1_register().is_xmm() || i.op1_register().is_ymm()))
                        || i.op1_kind() == OpKind::Memory))
                    || (i.op1_kind() == OpKind::Register
                        && ((i.op0_register().is_xmm() && i.op1_register().is_xmm())
                            || (i.op0_register().is_ymm() && i.op1_register().is_ymm()))
                        && ((i.op2_kind() == OpKind::Register
                            && (i.op2_register().is_xmm() || i.op2_register().is_ymm()))
                            || i.op2_kind() == OpKind::Memory)))
        }
        Vpalignr => {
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

        // Blends (immediate & variable)
        Vpblendw | Vpblendd | Vblendps | Vblendpd => {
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
        Vpblendvb | Vblendvps | Vblendvpd => {
            i.op_count() == 4
                && i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && i.op3_kind() == OpKind::Register
                && ((i.op0_register().is_xmm()
                    && i.op1_register().is_xmm()
                    && i.op3_register().is_xmm())
                    || (i.op0_register().is_ymm()
                        && i.op1_register().is_ymm()
                        && i.op3_register().is_ymm()))
                && ((i.op2_kind() == OpKind::Register
                    && (i.op2_register().is_xmm() || i.op2_register().is_ymm()))
                    || i.op2_kind() == OpKind::Memory)
        }

        // Sign / zero extensions (128-bit & 256-bit)
        Vpmovsxbw | Vpmovsxbd | Vpmovsxbq | Vpmovsxwd | Vpmovsxwq | Vpmovsxdq | Vpmovzxbw
        | Vpmovzxbd | Vpmovzxbq | Vpmovzxwd | Vpmovzxwq | Vpmovzxdq => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
        }

        // FP compares & bitwise/sign tests
        Vcmpps | Vcmppd => {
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
        Vcmpss | Vcmpsd => {
            i.op_count() == 4
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
                && i.try_immediate(3).is_ok()
        }
        Vptest | Vtestps | Vtestpd => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && ((i.op1_kind() == OpKind::Register
                    && ((i.op0_register().is_xmm() && i.op1_register().is_xmm())
                        || (i.op0_register().is_ymm() && i.op1_register().is_ymm())))
                    || i.op1_kind() == OpKind::Memory)
        }

        Vphminposuw => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
        }

        // Packed unary abs / conversions / reciprocal approximations
        Vpabsb | Vpabsw | Vpabsd | Vcvttps2dq | Vcvtps2dq | Vrcpps | Vrsqrtps => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && ((i.op1_kind() == OpKind::Register
                    && (i.op1_register().is_xmm() || i.op1_register().is_ymm()))
                    || i.op1_kind() == OpKind::Memory)
        }
        Vcvttpd2dq | Vcvtpd2dq => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register
                    && (i.op1_register().is_xmm() || i.op1_register().is_ymm()))
                    || i.op1_kind() == OpKind::Memory)
        }
        Vrcpss | Vrsqrtss => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
        }

        // Non-temporal moves
        Vmovntdq | Vmovntps | Vmovntpd => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Memory
                && i.op1_kind() == OpKind::Register
                && (i.op1_register().is_xmm() || i.op1_register().is_ymm())
        }
        Vmovntdqa => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && i.op1_kind() == OpKind::Memory
        }

        // Packed 3-op integer & FP extensions
        Vpaddsb | Vpaddsw | Vpaddusb | Vpaddusw | Vpsubsb | Vpsubsw | Vpsubusb | Vpsubusw
        | Vpmulhw | Vpmulhuw | Vpmulhrsw | Vpmuldq | Vpmaddubsw | Vpackusdw | Vpsignb | Vpsignw
        | Vpsignd | Vphaddw | Vphaddd | Vphaddsw | Vphsubw | Vphsubd | Vphsubsw | Vhaddps
        | Vhaddpd | Vhsubps | Vhsubpd | Vaddsubps | Vaddsubpd | Vfmaddsub132ps | Vfmaddsub213ps
        | Vfmaddsub231ps | Vfmaddsub132pd | Vfmaddsub213pd | Vfmaddsub231pd | Vfmsubadd132ps
        | Vfmsubadd213ps | Vfmsubadd231ps | Vfmsubadd132pd | Vfmsubadd213pd | Vfmsubadd231pd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && ((i.op0_register().is_xmm() && i.op1_register().is_xmm())
                    || (i.op0_register().is_ymm() && i.op1_register().is_ymm()))
                && ((i.op2_kind() == OpKind::Register
                    && (i.op2_register().is_xmm() || i.op2_register().is_ymm()))
                    || i.op2_kind() == OpKind::Memory)
        }

        // Dot products & rounding
        Vdpps => {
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
        Vdppd => {
            i.op_count() == 4
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
                && i.try_immediate(3).is_ok()
        }
        Vroundps | Vroundpd => {
            i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && ((i.op1_kind() == OpKind::Register
                    && (i.op1_register().is_xmm() || i.op1_register().is_ymm()))
                    || i.op1_kind() == OpKind::Memory)
                && i.try_immediate(2).is_ok()
        }
        Vroundss | Vroundsd => {
            i.op_count() == 4
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
                && i.try_immediate(3).is_ok()
        }

        // Element extract / insert (128-bit VEX)
        Vpextrb | Vpextrw | Vpextrd | Vpextrq | Vextractps => {
            i.op_count() == 3
                && ((i.op0_kind() == OpKind::Register && i.op0_register().is_gpr())
                    || i.op0_kind() == OpKind::Memory)
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && i.try_immediate(2).is_ok()
        }
        Vpinsrb | Vpinsrw | Vpinsrd | Vpinsrq => {
            i.op_count() == 4
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_gpr())
                    || i.op2_kind() == OpKind::Memory)
                && i.try_immediate(3).is_ok()
        }
        Vinsertps => {
            i.op_count() == 4
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
                && i.try_immediate(3).is_ok()
        }

        // VEX AES-NI & PCLMULQDQ (128-bit)
        Vaesenc | Vaesenclast | Vaesdec | Vaesdeclast => {
            has_crypto
                && i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
        }
        Vaesimc => {
            has_crypto
                && i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
        }
        Vaeskeygenassist => {
            has_crypto
                && i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
                && i.try_immediate(2).is_ok()
        }
        Vpclmulqdq => {
            has_crypto
                && i.op_count() == 4
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && ((i.op2_kind() == OpKind::Register && i.op2_register().is_xmm())
                    || i.op2_kind() == OpKind::Memory)
                && i.try_immediate(3).is_ok()
        }

        // Masked loads / stores (fault-suppressing)
        Vmaskmovps | Vmaskmovpd | Vpmaskmovd | Vpmaskmovq => {
            i.op_count() == 3
                && i.op1_kind() == OpKind::Register
                && ((i.op0_kind() == OpKind::Register
                    && i.op2_kind() == OpKind::Memory
                    && ((i.op0_register().is_xmm() && i.op1_register().is_xmm())
                        || (i.op0_register().is_ymm() && i.op1_register().is_ymm())))
                    || (i.op0_kind() == OpKind::Memory
                        && i.op2_kind() == OpKind::Register
                        && ((i.op1_register().is_xmm() && i.op2_register().is_xmm())
                            || (i.op1_register().is_ymm() && i.op2_register().is_ymm()))))
        }

        // AVX2 Gathers (VSIB)
        Vpgatherdd | Vpgatherdq | Vpgatherqd | Vpgatherqq | Vgatherdps | Vgatherdpd
        | Vgatherqps | Vgatherqpd => {
            i.segment_prefix() == Reg::None
                && i.op_count() == 3
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && i.op1_kind() == OpKind::Memory
                && (i.memory_index().is_xmm() || i.memory_index().is_ymm())
                && i.op2_kind() == OpKind::Register
                && (i.op2_register().is_xmm() || i.op2_register().is_ymm())
                && i.op0_register().number() != i.op2_register().number()
                && i.op0_register().number() != i.memory_index().number()
                && i.op2_register().number() != i.memory_index().number()
        }

        // F16C half-precision conversions (128 & 256-bit)
        Vcvtph2ps => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_xmm() || i.op0_register().is_ymm())
                && ((i.op1_kind() == OpKind::Register && i.op1_register().is_xmm())
                    || i.op1_kind() == OpKind::Memory)
        }
        Vcvtps2ph => {
            i.op_count() == 3
                && ((i.op0_kind() == OpKind::Register && i.op0_register().is_xmm())
                    || i.op0_kind() == OpKind::Memory)
                && i.op1_kind() == OpKind::Register
                && (i.op1_register().is_xmm() || i.op1_register().is_ymm())
                && i.try_immediate(2).is_ok()
        }

        // ADX dual carry-chain additions (32 & 64-bit)
        Adcx | Adox => {
            i.op_count() == 2
                && i.op0_kind() == OpKind::Register
                && (i.op0_register().is_gpr32() || i.op0_register().is_gpr64())
                && ((i.op1_kind() == OpKind::Register
                    && (i.op1_register().is_gpr32() || i.op1_register().is_gpr64()))
                    || i.op1_kind() == OpKind::Memory)
        }

        _ => false,
    }
}

pub(super) fn emit(
    a: &mut Asm,
    i: &I,
    mask: u32,
    ctx: EmitCtx,
    cold_traps: &mut alloc::vec::Vec<(usize, u64)>,
) -> Outcome {
    let m = i.mnemonic();
    if matches!(
        m,
        Fxsave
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
    ) {
        return emit_xsave_xrstor(a, i, ctx, cold_traps);
    }
    if matches!(m, Vcvtph2ps | Vcvtps2ph) {
        return emit_f16c(a, i, ctx);
    }
    if matches!(m, Adcx | Adox) {
        return emit_adcx_adox(a, i, mask, ctx);
    }
    if matches!(m, Vmaskmovps | Vmaskmovpd | Vpmaskmovd | Vpmaskmovq) {
        return emit_maskmov(a, i, ctx);
    }
    if matches!(
        m,
        Vpgatherdd
            | Vpgatherdq
            | Vpgatherqd
            | Vpgatherqq
            | Vgatherdps
            | Vgatherdpd
            | Vgatherqps
            | Vgatherqpd
    ) {
        return emit_gather(a, i, ctx);
    }
    if matches!(
        m,
        Vaesenc | Vaesenclast | Vaesdec | Vaesdeclast | Vaesimc | Vaeskeygenassist | Vpclmulqdq
    ) {
        return emit_vex_crypto(a, i, ctx);
    }
    if matches!(m, Vptest | Vtestps | Vtestpd) {
        return emit_vtest(a, i, mask, ctx);
    }
    if matches!(m, Vcmpps | Vcmppd | Vcmpss | Vcmpsd) {
        return emit_vcmp(a, i, ctx);
    }
    if matches!(
        m,
        Vpsllvd | Vpsllvq | Vpsrlvd | Vpsrlvq | Vpsravd
    ) {
        return emit_var_shift(a, i, ctx);
    }
    if matches!(
        m,
        Vpsllw | Vpslld | Vpsllq | Vpsrlw | Vpsrld | Vpsrlq | Vpsraw | Vpsrad
    ) {
        return emit_reg_shift(a, i, ctx);
    }
    if matches!(m, Vpslldq | Vpsrldq) {
        return emit_byte_shift(a, i, ctx);
    }
    if matches!(m, Vpermd | Vpermps) {
        return emit_vperm_cross32(a, i, ctx);
    }
    if matches!(m, Vpermilps | Vpermilpd) {
        return emit_vpermil(a, i, ctx);
    }
    if m == Vpalignr {
        return emit_vpalignr(a, i, ctx);
    }
    if matches!(
        m,
        Vpblendw | Vpblendd | Vblendps | Vblendpd | Vpblendvb | Vblendvps | Vblendvpd
    ) {
        return emit_vblend(a, i, ctx);
    }
    if matches!(
        m,
        Vpmovsxbw
            | Vpmovsxbd
            | Vpmovsxbq
            | Vpmovsxwd
            | Vpmovsxwq
            | Vpmovsxdq
            | Vpmovzxbw
            | Vpmovzxbd
            | Vpmovzxbq
            | Vpmovzxwd
            | Vpmovzxwq
            | Vpmovzxdq
    ) {
        return emit_vpmov_ext(a, i, ctx);
    }
    if matches!(m, Vroundps | Vroundpd | Vroundss | Vroundsd) {
        return emit_vround(a, i, ctx);
    }
    if matches!(
        m,
        Vpextrb | Vpextrw | Vpextrd | Vpextrq | Vextractps | Vpinsrb | Vpinsrw | Vpinsrd | Vpinsrq
            | Vinsertps
    ) {
        return emit_vextr_insr(a, i, ctx);
    }
    if matches!(m, Vmovntdq | Vmovntdqa | Vmovntps | Vmovntpd) {
        return emit_vmovnt(a, i, ctx, cold_traps);
    }
    if matches!(m, Vcvttps2dq | Vcvtps2dq | Vcvttpd2dq | Vcvtpd2dq) {
        return emit_vcvt_fp2int(a, i, ctx);
    }
    if matches!(m, Vrcpps | Vrcpss | Vrsqrtps | Vrsqrtss) {
        return emit_vrcp_rsqrt(a, i, ctx);
    }
    if m == Vphminposuw {
        let d_num = i.op0_register().number();
        let s = load_avx_lane(a, i, 1, false, 14, ctx);
        super::isa::emit_phminposuw_body(a, s);
        store_avx_lane(a, d_num, false, 15);
        zero_ymm_hi(a, d_num);
        return Outcome::keep();
    }
    if matches!(m, Vdpps | Vdppd) {
        return emit_vdp(a, i, ctx);
    }
    emit_packed_ext(a, i, ctx)
}

fn emit_xsave_xrstor(
    a: &mut Asm,
    i: &I,
    ctx: EmitCtx,
    cold_traps: &mut alloc::vec::Vec<(usize, u64)>,
) -> Outcome {
    let m = i.mnemonic();
    let is_restore = matches!(m, Fxrstor | Fxrstor64 | Xrstor | Xrstor64);
    let is_x = matches!(
        m,
        Xsave | Xsave64 | Xsaveopt | Xsaveopt64 | Xsavec | Xsavec64 | Xrstor | Xrstor64
    );
    let is_xsavec = matches!(m, Xsavec | Xsavec64);

    if !is_restore {
        // Sync live hardware FPSR sticky bits into GuestState.mxcsr BEFORE materializing EA
        // (emit_sync_fpsr_to_mxcsr clobbers T2, T3, EA).
        emit_sync_fpsr_to_mxcsr(a);
    }

    let addr = mem_addr(a, i, 64, ctx);
    materialize_ea(a, addr, 64);

    // Alignment check: 64-byte for XSAVE/XRSTOR, 16-byte for FXSAVE/FXRSTOR.
    let align_mask = if is_x { 63u64 } else { 15u64 };
    a.imm(T0, align_mask);
    a.emit(0xea00_0000 | (T0 << 16) | (EA << 5) | ZR); // tst x12, #align_mask
    cold_traps.push((a.branch(NE), i.ip()));

    let rax = gpr(Reg::RAX);
    if !is_restore {
        // T1 (x7) = RFBM & XCR0 (0x7 for XSAVE*, 0x3 for FXSAVE*).
        if is_x {
            a.emit(0x1200_0800 | (rax << 5) | T1); // and w7, w8, #7
        } else {
            a.imm(T1, 3);
        }

        // Bit 0: x87 legacy state
        let skip_x87 = if is_x {
            Some(a.emit_tbz_placeholder(T1, 0))
        } else {
            None
        };
        a.ldr_uimm(T0, 17, off::FPU_CW, 16);
        a.str_uimm(T0, EA, 0x00, 16);
        a.ldr_uimm(T0, 17, off::FPU_SW, 16);
        a.str_uimm(T0, EA, 0x02, 16);
        // Compress 16-bit full fpu_tw -> 8-bit abridged FTW (bit k = 1 iff pair k != 11).
        a.ldr_uimm(T0, 17, off::FPU_TW, 16);
        a.lsr_imm(T2, T0, 1, 32);
        a.op(0x0a00_0000, T0, T0, T2); // w6 = tw & (tw >> 1)
        a.imm(T2, 0x5555);
        a.op(0x0a20_0000, T0, T2, T0); // w6 = 0x5555 & ~w6
        a.lsr_imm(T2, T0, 1, 32);
        a.op(0x2a00_0000, T0, T0, T2);
        a.imm(T2, 0x3333);
        a.op(0x0a00_0000, T0, T0, T2);
        a.lsr_imm(T2, T0, 2, 32);
        a.op(0x2a00_0000, T0, T0, T2);
        a.imm(T2, 0x0f0f);
        a.op(0x0a00_0000, T0, T0, T2);
        a.lsr_imm(T2, T0, 4, 32);
        a.op(0x2a00_0000, T0, T0, T2);
        a.str_uimm(T0, EA, 0x04, 8);
        a.str_uimm(ZR, EA, 0x05, 8);
        a.str_uimm(ZR, EA, 0x06, 16);
        a.str_uimm(ZR, EA, 0x08, 64);
        a.str_uimm(ZR, EA, 0x10, 64);
        for k in 0..8usize {
            a.ldr_uimm(T0, 17, off::X87_ST + k * 8, 64);
            a.str_uimm(T0, EA, 0x20 + k * 16, 64);
            a.str_uimm(ZR, EA, 0x28 + k * 16, 64);
        }
        if let Some(p) = skip_x87 {
            a.patch(p);
        }

        // Bit 1: SSE state (MXCSR, MXCSR_MASK, XMM0..15)
        let skip_sse = if is_x {
            Some(a.emit_tbz_placeholder(T1, 1))
        } else {
            None
        };
        a.ldr_uimm(T0, 17, off::MXCSR, 32);
        a.str_uimm(T0, EA, 0x18, 32);
        a.imm(T0, 0x0000_ffff);
        a.str_uimm(T0, EA, 0x1c, 32);
        for k in 0..7usize {
            emit_stp_q(a, (k * 2) as u32, (k * 2 + 1) as u32, EA, 0xa0 + k * 32);
        }
        emit_ldp_q(a, 14, 15, 17, off::xmm(14));
        emit_stp_q(a, 14, 15, EA, 0x180);
        if let Some(p) = skip_sse {
            a.patch(p);
        }

        if is_x {
            if is_xsavec {
                a.str_uimm(T1, EA, 0x200, 64);
                a.imm(T0, 1u64 << 63);
                a.op(0xaa00_0000, T0, T0, T1);
                a.str_uimm(T0, EA, 0x208, 64);
                for o in [0x210usize, 0x218, 0x220, 0x228, 0x230, 0x238] {
                    a.str_uimm(ZR, EA, o, 64);
                }
            } else {
                a.ldr_uimm(T0, EA, 0x200, 64);
                a.op(0xaa00_0000, T0, T0, T1); // XSTATE_BV |= mask
                a.str_uimm(T0, EA, 0x200, 64);
            }
            // Bit 2: AVX YMM_Hi128 state at [EA + 0x240 .. 0x33f]
            let skip_avx = a.emit_tbz_placeholder(T1, 2);
            for k in 0..8usize {
                emit_ldp_q(a, 14, 15, 17, off::ymm_hi(k * 2));
                emit_stp_q(a, 14, 15, EA, 0x240 + k * 32);
            }
            a.patch(skip_avx);
        }
        return Outcome::clobber();
    }

    // FXRSTOR / XRSTOR
    if is_x {
        a.emit(0x1200_0800 | (rax << 5) | T1); // T1 (x7) = RFBM & 7
        // Intel SDM: reserved XSAVE header bytes [0x210..0x23f] must all be zero (#GP(0)).
        a.ldr_uimm(T0, EA, 0x210, 64);
        for o in [0x218usize, 0x220, 0x228, 0x230, 0x238] {
            a.ldr_uimm(T2, EA, o, 64);
            a.op(0xaa00_0000, T0, T0, T2);
        }
        cold_traps.push((a.cbnz(T0, 64), i.ip()));
        a.ldr_uimm(T2, EA, 0x200, 64); // T2 (x9) = XSTATE_BV
        a.ldr_uimm(T3, EA, 0x208, 64); // T3 (x10) = XCOMP_BV
        // Standard format: XSTATE_BV must not set bits outside XCR0 (0x7).
        a.imm(T0, !7u64);
        a.emit(0xea00_0000 | (T0 << 16) | (T2 << 5) | ZR); // tst x9, #~7
        cold_traps.push((a.branch(NE), i.ip()));
        // If XCOMP_BV bit 63 is 0 (standard), XCOMP_BV must be 0.
        let compacted = a.emit_tbnz_placeholder(T3, 63);
        cold_traps.push((a.cbnz(T3, 64), i.ip()));
        let hdr_ok = a.b_uncond();
        a.patch(compacted);
        // Compacted format: XSTATE_BV must be a subset of XCOMP_BV[62:0] and XCOMP_BV[62:0] <= 7.
        a.imm(T0, 0x7fff_ffff_ffff_fff8u64);
        a.emit(0xea00_0000 | (T0 << 16) | (T3 << 5) | ZR);
        cold_traps.push((a.branch(NE), i.ip()));
        a.op(0x8a20_0000, T0, T2, T3); // bic x6, xstate_bv, xcomp_bv
        cold_traps.push((a.cbnz(T0, 64), i.ip()));
        a.patch(hdr_ok);
    } else {
        a.imm(T1, 3);
        a.imm(T2, 3);
    }

    // Validate MXCSR reserved high 16 bits BEFORE mutating any guest state.
    // Per Intel SDM, XRSTOR checks/restores MXCSR whenever RFBM[1] | RFBM[2] is set,
    // except compacted format when XSTATE_BV[1] == 0 && XSTATE_BV[2] == 0 (resets to 0x1f80).
    let skip_mxcsr_check = if is_x {
        a.imm(T0, 6);
        a.emit(0xea00_0000 | (T0 << 16) | (T1 << 5) | ZR); // tst T1, #6
        let br_no_rfbm = a.branch(EQ);
        let br_std = a.emit_tbz_placeholder(T3, 63);
        a.emit(0xea00_0000 | (T0 << 16) | (T2 << 5) | ZR); // tst T2, #6
        let br_comp_init = a.branch(EQ);
        a.patch(br_std);
        Some((br_no_rfbm, br_comp_init))
    } else {
        None
    };
    a.ldr_uimm(T0, EA, 0x18, 32);
    a.lsr_imm(T0, T0, 16, 32);
    cold_traps.push((a.cbnz(T0, 32), i.ip()));
    if let Some((p1, p2)) = skip_mxcsr_check {
        a.patch(p1);
        a.patch(p2);
    }

    // Pre-probe the highest readable byte of the restore area BEFORE mutating any guest state
    // so a page-crossing #PF leaves x87/MXCSR/XMM/YMM 100% unmodified.
    if is_x {
        a.op(0x8a00_0000, T0, T1, T2); // RFBM & XSTATE_BV
        let skip_avx_probe = a.emit_tbz_placeholder(T0, 2);
        a.ldr_uimm(T0, EA, 0x338, 64);
        a.patch(skip_avx_probe);
    } else {
        a.ldr_uimm(T0, EA, 0x1f8, 64);
    }

    // Bit 0: restore or init x87
    let skip_x87 = if is_x {
        Some(a.emit_tbz_placeholder(T1, 0))
    } else {
        None
    };
    let init_x87 = if is_x {
        Some(a.emit_tbz_placeholder(T2, 0))
    } else {
        None
    };
    a.ldr_uimm(T0, EA, 0x00, 16);
    a.str_uimm(T0, 17, off::FPU_CW, 16);
    a.ldr_uimm(T0, EA, 0x02, 16);
    a.str_uimm(T0, 17, off::FPU_SW, 16);
    // Expand 8-bit abridged FTW -> 16-bit full fpu_tw (bit k == 0 -> pair 11 empty, 1 -> 00 valid).
    a.ldr_uimm(T0, EA, 0x04, 8);
    a.imm(T3, 0xff);
    a.op(0x4a00_0000, T0, T0, T3); // w6 = (!ftw) & 0xff
    a.lsl_imm(T3, T0, 4, 32);
    a.op(0x2a00_0000, T0, T0, T3);
    a.imm(T3, 0x0f0f);
    a.op(0x0a00_0000, T0, T0, T3);
    a.lsl_imm(T3, T0, 2, 32);
    a.op(0x2a00_0000, T0, T0, T3);
    a.imm(T3, 0x3333);
    a.op(0x0a00_0000, T0, T0, T3);
    a.lsl_imm(T3, T0, 1, 32);
    a.op(0x2a00_0000, T0, T0, T3);
    a.imm(T3, 0x5555);
    a.op(0x0a00_0000, T0, T0, T3);
    a.lsl_imm(T3, T0, 1, 32);
    a.op(0x2a00_0000, T0, T0, T3);
    a.str_uimm(T0, 17, off::FPU_TW, 16);
    for k in 0..8usize {
        a.ldr_uimm(T0, EA, 0x20 + k * 16, 64);
        a.str_uimm(T0, 17, off::X87_ST + k * 8, 64);
    }
    if let Some(p_init) = init_x87 {
        let done_x87 = a.b_uncond();
        a.patch(p_init);
        a.imm(T0, 0x037f);
        a.str_uimm(T0, 17, off::FPU_CW, 16);
        a.str_uimm(ZR, 17, off::FPU_SW, 16);
        a.imm(T0, 0xffff);
        a.str_uimm(T0, 17, off::FPU_TW, 16);
        for k in 0..8usize {
            a.str_uimm(ZR, 17, off::X87_ST + k * 8, 64);
        }
        a.patch(done_x87);
    }
    if let Some(p) = skip_x87 {
        a.patch(p);
    }

    // MXCSR restore: whenever RFBM[1] | RFBM[2] is set (or FXRSTOR).
    let skip_mxcsr_restore = if is_x {
        a.imm(T0, 6);
        a.emit(0xea00_0000 | (T0 << 16) | (T1 << 5) | ZR); // tst T1, #6
        Some(a.branch(EQ))
    } else {
        None
    };
    if is_x {
        a.ldr_uimm(T3, EA, 0x208, 64); // reload XCOMP_BV (clobbered by x87 FTW expand)
        let br_std = a.emit_tbz_placeholder(T3, 63);
        a.imm(T0, 6);
        a.emit(0xea00_0000 | (T0 << 16) | (T2 << 5) | ZR);
        let br_load = a.branch(NE);
        a.imm(T0, 0x1f80);
        let br_store = a.b_uncond();
        a.patch(br_std);
        a.patch(br_load);
        a.ldr_uimm(T0, EA, 0x18, 32);
        a.patch(br_store);
    } else {
        a.ldr_uimm(T0, EA, 0x18, 32);
    }
    a.str_uimm(T0, 17, off::MXCSR, 32);
    // Sync MXCSR -> FPCR/FPSR; reload XSTATE_BV from [EA, #0x200] since emit_sync_mxcsr_to_fpcr clobbers T2.
    emit_sync_mxcsr_to_fpcr(a);
    if is_x {
        a.ldr_uimm(T2, EA, 0x200, 64);
    }
    if let Some(p) = skip_mxcsr_restore {
        a.patch(p);
    }

    // Bit 1: restore or init SSE XMM0..15
    let skip_sse = if is_x {
        Some(a.emit_tbz_placeholder(T1, 1))
    } else {
        None
    };
    let init_sse = if is_x {
        Some(a.emit_tbz_placeholder(T2, 1))
    } else {
        None
    };
    for k in 0..7usize {
        emit_ldp_q(a, (k * 2) as u32, (k * 2 + 1) as u32, EA, 0xa0 + k * 32);
    }
    emit_ldp_q(a, 14, 15, EA, 0x180);
    emit_stp_q(a, 14, 15, 17, off::xmm(14));
    if let Some(p_init) = init_sse {
        let done_sse = a.b_uncond();
        a.patch(p_init);
        a.emit(0x4f00_e400 | 15);
        for r in 0..14u32 {
            a.emit(0x4f00_e400 | r);
        }
        emit_stp_q(a, 15, 15, 17, off::xmm(14));
        a.patch(done_sse);
    }
    if let Some(p) = skip_sse {
        a.patch(p);
    }

    // Bit 2: restore or init AVX YMM_Hi128
    if is_x {
        let skip_avx = a.emit_tbz_placeholder(T1, 2);
        let init_avx = a.emit_tbz_placeholder(T2, 2);
        for k in 0..8usize {
            emit_ldp_q(a, 14, 15, EA, 0x240 + k * 32);
            emit_stp_q(a, 14, 15, 17, off::ymm_hi(k * 2));
        }
        let done_avx = a.b_uncond();
        a.patch(init_avx);
        a.emit(0x4f00_e400 | 15);
        for k in 0..8usize {
            emit_stp_q(a, 15, 15, 17, off::ymm_hi(k * 2));
        }
        a.patch(done_avx);
        a.patch(skip_avx);
    }

    Outcome::clobber()
}

/// Extension trait for clean TBZ/TBNZ placeholders.
trait TbzExt {
    fn emit_tbz_placeholder(&mut self, reg: u32, bit: u32) -> usize;
    fn emit_tbnz_placeholder(&mut self, reg: u32, bit: u32) -> usize;
}

impl TbzExt for Asm {
    fn emit_tbz_placeholder(&mut self, reg: u32, bit: u32) -> usize {
        let at = self.pos();
        let b5 = (bit >> 5) & 1;
        let b40 = bit & 31;
        self.emit((b5 << 31) | 0x3600_0000 | (b40 << 19) | reg);
        at
    }
    fn emit_tbnz_placeholder(&mut self, reg: u32, bit: u32) -> usize {
        let at = self.pos();
        let b5 = (bit >> 5) & 1;
        let b40 = bit & 31;
        self.emit((b5 << 31) | 0x3700_0000 | (b40 << 19) | reg);
        at
    }
}

fn emit_var_shift(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_256 = i.op0_register().is_ymm();
    let d_num = vec_reg_num(i.op0_register());
    let is_64 = matches!(m, Vpsllvq | Vpsrlvq);
    let is_right = matches!(m, Vpsrlvd | Vpsrlvq | Vpsravd);
    let is_arith = m == Vpsravd;

    probe_256_mem_read(a, i, 2, is_256, ctx);
    for hi in [false, true] {
        if hi && !is_256 {
            zero_ymm_hi(a, d_num);
            break;
        }
        let s1 = load_avx_lane(a, i, 1, hi, 15, ctx);
        let s2 = load_avx_lane(a, i, 2, hi, 14, ctx);
        if s1 != 15 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
        }
        if s2 != 14 {
            a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
        }
        let s1 = 15u32;
        let s2 = 14u32;
        let restore_v13 = hi || d_num != 13;
        if restore_v13 {
            a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
        if !is_64 {
            a.imm(T0, 32);
            a.emit(0x4e04_0c00 | (T0 << 5) | 13); // dup v13.4s, w6 (#32)
            a.emit(0x6ea0_6c00 | (13 << 16) | (s2 << 5) | 14); // umin v14.4s, s2, v13
            if is_right {
                a.emit(0x6ea0_b800 | (14 << 5) | 14); // neg v14.4s, v14.4s
            }
            let sh_op = if is_arith { 0x4ea0_4400u32 } else { 0x6ea0_4400 };
            a.emit(sh_op | (14 << 16) | (s1 << 5) | 13); // sshl/ushl v13.4s, s1, v14
            store_avx_lane(a, d_num, hi, 13);
        } else {
            // 64-bit lanes: clamp cnt > 63 to 64 via CMHI + BSL.
            a.imm(T0, 63);
            a.emit(0x4e08_0c00 | (T0 << 5) | 13); // dup v13.2d, x6 (#63)
            a.emit(0x6ee0_3400 | (13 << 16) | (s2 << 5) | 13); // cmhi v13.2d, s2, v13 (s2 > 63)
            if s2 != 14 {
                a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
            }
            // Select 64 where s2 > 63 using T0=#64 into temp:
            // Actually reuse v14: bic v14, v14, v13; and v13, v13, #64? Simpler:
            // v13 = mask; v14 = s2 & !mask; put 64 into lane via orr with (mask & dup(64))?
            // Use bit 6 of each 64-bit lane: mask & 0x40 = (ushr v13.2d, v13.2d, #63) << 6!
            a.emit(0x4e60_1c00 | (13 << 16) | (14 << 5) | 14); // bic v14.16b, v14, v13
            a.emit(0x6f41_0400 | (13 << 5) | 13); // ushr v13.2d, v13.2d, #63 (0 or 1)
            a.emit(0x4f46_5400 | (13 << 5) | 13); // shl v13.2d, v13.2d, #6 (0 or 64)
            a.emit(0x4ea0_1c00 | (13 << 16) | (14 << 5) | 14); // orr v14, v14, v13
            if is_right {
                a.emit(0x6ee0_b800 | (14 << 5) | 14); // neg v14.2d, v14.2d
            }
            a.emit(0x6ee0_4400 | (14 << 16) | (s1 << 5) | 13); // ushl v13.2d, s1, v14
            store_avx_lane(a, d_num, hi, 13);
        }
        if restore_v13 {
            a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
    }
    Outcome::keep()
}

fn emit_reg_shift(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_256 = i.op0_register().is_ymm();
    let d_num = vec_reg_num(i.op0_register());
    let (sz, imm5, lim) = match m {
        Vpsllw | Vpsrlw | Vpsraw => (1u32, 2u32, 16u32),
        Vpslld | Vpsrld | Vpsrad => (2, 4, 32),
        Vpsllq | Vpsrlq => (3, 8, 64),
        _ => unreachable!(),
    };
    let is_right = matches!(m, Vpsrlw | Vpsrld | Vpsrlq | Vpsraw | Vpsrad);
    let is_arith = matches!(m, Vpsraw | Vpsrad);

    // Load 64-bit count from op2[63:0] BEFORE loop.
    if i.op2_kind() == OpKind::Memory {
        let addr = mem_addr(a, i, 64, ctx);
        emit_load(a, T0, addr, 64, is_ordered_mem(i, ctx), ctx);
    } else {
        let c = load_xmm_any(a, i, 2, 128, 14, ctx);
        a.emit(0x4e08_3c00 | (c << 5) | T0); // umov x6, vc.d[0]
    }
    a.sub_imm(ZR, T0, lim, false, 64, true); // cmp x6, #lim
    a.imm(T1, lim as u64);
    a.select(T0, T1, T0, HS); // x6 = min(x6, lim)
    if is_right {
        a.op(0xcb00_0000, T0, ZR, T0); // neg x6, x6
    }
    a.emit(0x4e00_0c00 | (imm5 << 16) | (T0 << 5) | 14); // dup v14.{8h,4s,2d}, x6
    let sh_op = (if is_arith { 0x4e20_4400u32 } else { 0x6e20_4400 }) | (sz << 22);
    for hi in [false, true] {
        if hi && !is_256 {
            zero_ymm_hi(a, d_num);
            break;
        }
        let s1 = load_avx_lane(a, i, 1, hi, 15, ctx);
        let d = if !hi && d_num < 14 { d_num as u32 } else { 15 };
        a.emit(sh_op | (14 << 16) | (s1 << 5) | d);
        store_avx_lane(a, d_num, hi, d);
    }
    Outcome::clobber()
}

fn emit_byte_shift(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_256 = i.op0_register().is_ymm();
    let d_num = vec_reg_num(i.op0_register());
    let imm = i.immediate8() as u32;
    let is_left = m == Vpslldq;
    for hi in [false, true] {
        if hi && !is_256 {
            zero_ymm_hi(a, d_num);
            break;
        }
        let s = load_avx_lane(a, i, 1, hi, 14, ctx);
        let d = if !hi && d_num < 14 { d_num as u32 } else { 15 };
        if imm == 0 {
            store_avx_lane(a, d_num, hi, s);
        } else if imm >= 16 {
            a.emit(0x4f00_e400 | d);
            store_avx_lane(a, d_num, hi, d);
        } else {
            let z = if s == 15 { 14 } else { 15 };
            let out = if d == z { 14 } else { d };
            a.emit(0x4f00_e400 | z);
            if is_left {
                a.emit(0x6e00_0000 | (s << 16) | ((16 - imm) << 11) | (z << 5) | out);
            } else {
                a.emit(0x6e00_0000 | (z << 16) | (imm << 11) | (s << 5) | out);
            }
            store_avx_lane(a, d_num, hi, out);
        }
    }
    Outcome::keep()
}

fn emit_vperm_cross32(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let d_num = vec_reg_num(i.op0_register());
    // Load op2 (data table) into consecutive {v14, v15} BEFORE borrowing v13 (fault-exact!).
    let s_lo = load_avx_lane(a, i, 2, false, 14, ctx);
    if s_lo != 14 {
        a.emit(0x4ea0_1c00 | (s_lo << 16) | (s_lo << 5) | 14);
    }
    let s_hi = load_avx_lane(a, i, 2, true, 15, ctx);
    if s_hi != 15 {
        a.emit(0x4ea0_1c00 | (s_hi << 16) | (s_hi << 5) | 15);
    }
    // Load op1 (index vector) into scratch before clobbering d_num.
    // Use v13 for index construction and save results straight to d_num (Wait: op1 may alias d_num!
    // Load op1_lo & op1_hi FIRST or compute hi first if d_num==op1 and !hi reads op1_lo?
    // Even cleaner: compute hi first (writes ymm_hi[d_num], leaving v_lo untouched!) ONLY if op1 != d_num;
    // if op1 == d_num, hi reads ymm_hi[d_num] and lo reads v[d_num], so computing hi writes ymm_hi[d_num]
    // AFTER reading it, and lo reads v[d_num] untouched! Both halves are completely independent!)
    let op1_num = vec_reg_num(i.op1_register());
    // Unconditionally spill v13 so `hi = false` can read original `xmm13` even when `d_num == 13`.
    a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
    a.vstr_uimm(12, 17, off::xmm(12), 128);
    for hi in [true, false] {
        let idx = if !hi && op1_num == 12 {
            a.vldr_uimm(13, 17, off::xmm(12), 128);
            13
        } else if !hi && op1_num == 13 {
            a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            13
        } else {
            load_avx_lane(a, i, 1, hi, 13, ctx)
        };
        a.imm(T0, 7);
        a.emit(0x4e04_0c00 | (T0 << 5) | 12); // dup v12.4s, #7
        a.emit(0x4e20_1c00 | (12 << 16) | (idx << 5) | 13); // v13.4s = idx & 7
        a.emit(0x4f22_5400 | (13 << 5) | 13); // shl v13.4s, v13.4s, #2 (0,4..28)
        a.imm(T0, 0x0101_0101);
        a.emit(0x4e04_0c00 | (T0 << 5) | 12); // dup v12.4s, #0x01010101
        a.emit(0x4ea0_9c00 | (12 << 16) | (13 << 5) | 13); // mul v13.4s, v13.4s, v12.4s
        a.imm(T0, 0x0302_0100);
        a.emit(0x4e04_0c00 | (T0 << 5) | 12); // dup v12.4s, #0x03020100
        a.emit(0x4e20_8400 | (12 << 16) | (13 << 5) | 13); // add v13.16b, v13.16b, v12.16b
        a.emit(0x4e00_2000 | (13 << 16) | (14 << 5) | 13); // tbl v13.16b, {v14.16b, v15.16b}, v13.16b
        if !hi && d_num == 12 {
            a.vstr_uimm(13, 17, off::xmm(12), 128);
        } else {
            store_avx_lane(a, d_num, hi, 13);
        }
    }
    a.vldr_uimm(12, 17, off::xmm(12), 128);
    if d_num != 13 {
        a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
    }
    Outcome::keep()
}

fn emit_vpermil(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_f64 = m == Vpermilpd;
    let is_256 = i.op0_register().is_ymm();
    let d_num = vec_reg_num(i.op0_register());
    if let Ok(imm) = i.try_immediate(2) {
        let imm = imm as u32;
        probe_256_mem_read(a, i, 1, is_256, ctx);
        for hi in [false, true] {
            if hi && !is_256 {
                zero_ymm_hi(a, d_num);
                break;
            }
            let s = load_avx_lane(a, i, 1, hi, 14, ctx);
            let d = if !hi && d_num < 14 && d_num as u32 != s {
                d_num as u32
            } else {
                15
            };
            if !is_f64 {
                for k in 0..4u32 {
                    let idx = (imm >> (2 * k)) & 3;
                    a.emit(0x6e04_0400 | (k << 19) | (idx << 13) | (s << 5) | d);
                }
            } else {
                let sh = if hi { 2 } else { 0 };
                let i0 = (imm >> sh) & 1;
                let i1 = (imm >> (sh + 1)) & 1;
                a.emit(0x6e08_0400 | (i0 << 14) | (s << 5) | d);
                a.emit(0x6e18_0400 | (i1 << 14) | (s << 5) | d);
            }
            store_avx_lane(a, d_num, hi, d);
        }
        return Outcome::keep();
    }

    // Variable form: op1 = data, op2 = control
    probe_256_mem_read(a, i, 2, is_256, ctx);
    for hi in [false, true] {
        if hi && !is_256 {
            zero_ymm_hi(a, d_num);
            break;
        }
        let s = load_avx_lane(a, i, 1, hi, 15, ctx);
        let c = load_avx_lane(a, i, 2, hi, 14, ctx);
        if s != 15 {
            a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 15);
        }
        if c != 14 {
            a.emit(0x4ea0_1c00 | (c << 16) | (c << 5) | 14);
        }
        let s = 15u32;
        let c = 14u32;
        let restore_v13 = hi || d_num != 13;
        if restore_v13 {
            a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
        if !is_f64 {
            a.imm(T0, 3);
            a.emit(0x4e04_0c00 | (T0 << 5) | 13); // dup v13.4s, #3
            a.emit(0x4e20_1c00 | (13 << 16) | (c << 5) | 14); // v14.4s = ctrl & 3
            a.emit(0x4f22_5400 | (14 << 5) | 14); // shl v14.4s, #2
            a.imm(T0, 0x0101_0101);
            a.emit(0x4e04_0c00 | (T0 << 5) | 13);
            a.emit(0x4ea0_9c00 | (13 << 16) | (14 << 5) | 14);
            a.imm(T0, 0x0302_0100);
            a.emit(0x4e04_0c00 | (T0 << 5) | 13);
            a.emit(0x4e20_8400 | (13 << 16) | (14 << 5) | 14);
            a.emit(0x4e00_0000 | (14 << 16) | (s << 5) | 13); // tbl v13.16b, {s}, v14
            store_avx_lane(a, d_num, hi, 13);
        } else {
            // VPERMILPD variable: bit 1 of each 64-bit control lane selects qword 0 or 1!
            a.emit(0x4e08_3c00 | (c << 5) | T0); // umov x6, vc.d[0]
            a.emit(0x4e18_3c00 | (c << 5) | T1); // umov x7, vc.d[1]
            a.emit(0x4e08_3c00 | (s << 5) | T2); // umov x9, vs.d[0]
            a.emit(0x4e18_3c00 | (s << 5) | T3); // umov x10, vs.d[1]
            a.emit(0xf27f_001f | (T0 << 5)); // tst x6, #2
            a.select(T0, T3, T2, NE);
            a.emit(0x4e08_1c00 | (T0 << 5) | 13);
            a.emit(0xf27f_001f | (T1 << 5)); // tst x7, #2
            a.select(T1, T3, T2, NE);
            a.emit(0x4e18_1c00 | (T1 << 5) | 13);
            store_avx_lane(a, d_num, hi, 13);
        }
        if restore_v13 {
            a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
    }
    if is_f64 {
        Outcome::clobber()
    } else {
        Outcome::keep()
    }
}

fn emit_vpalignr(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let is_256 = i.op0_register().is_ymm();
    let d_num = vec_reg_num(i.op0_register());
    let imm = i.immediate8() as u32;
    probe_256_mem_read(a, i, 2, is_256, ctx);
    for hi in [false, true] {
        if hi && !is_256 {
            zero_ymm_hi(a, d_num);
            break;
        }
        let s1 = load_avx_lane(a, i, 1, hi, 15, ctx);
        let s2 = load_avx_lane(a, i, 2, hi, 14, ctx);
        let d = if !hi && d_num < 14 { d_num as u32 } else { 15 };
        if imm == 0 {
            store_avx_lane(a, d_num, hi, s2);
        } else if imm < 16 {
            a.emit(0x6e00_0000 | (s1 << 16) | (imm << 11) | (s2 << 5) | d); // ext vd, s2, s1, #imm
            store_avx_lane(a, d_num, hi, d);
        } else if imm == 16 {
            store_avx_lane(a, d_num, hi, s1);
        } else if imm < 32 {
            let z = if s1 == 14 { 15 } else { 14 };
            let out = if d == z { 15 } else { d };
            if out == z {
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                a.emit(0x4f00_e400 | 13);
                a.emit(0x6e00_0000 | (13 << 16) | ((imm - 16) << 11) | (s1 << 5) | 15);
                store_avx_lane(a, d_num, hi, 15);
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            } else {
                a.emit(0x4f00_e400 | z);
                a.emit(0x6e00_0000 | (z << 16) | ((imm - 16) << 11) | (s1 << 5) | out);
                store_avx_lane(a, d_num, hi, out);
            }
        } else {
            a.emit(0x4f00_e400 | d);
            store_avx_lane(a, d_num, hi, d);
        }
    }
    Outcome::keep()
}

fn emit_vblend(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_256 = i.op0_register().is_ymm();
    let d_num = vec_reg_num(i.op0_register());
    let is_var = matches!(m, Vpblendvb | Vblendvps | Vblendvpd);
    let imm = if is_var { 0 } else { i.immediate8() };

    probe_256_mem_read(a, i, 2, is_256, ctx);
    for hi in [false, true] {
        if hi && !is_256 {
            zero_ymm_hi(a, d_num);
            break;
        }
        let s1 = load_avx_lane(a, i, 1, hi, 15, ctx);
        let s2 = load_avx_lane(a, i, 2, hi, 14, ctx);
        if s1 != 15 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
        }
        if s2 != 14 {
            a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
        }
        let s1 = 15u32;
        let s2 = 14u32;
        let restore_v13 = hi || d_num != 13;
        if restore_v13 {
            a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
        if is_var {
            // v13 has not been modified yet, so `mask == xmm13` reads live v13 cleanly.
            let mask_v = load_avx_lane(a, i, 3, hi, 13, ctx);
            let sshr_imm = match m {
                Vpblendvb => 0x09u32,
                Vblendvps => 0x21u32,
                Vblendvpd => 0x41u32,
                _ => unreachable!(),
            };
            a.emit(0x4f00_0400 | (sshr_imm << 16) | (mask_v << 5) | 13);
        } else {
            let (lo, hi_q) = match m {
                Vblendpd => {
                    let sh = if hi { 2 } else { 0 };
                    (
                        if ((imm >> sh) & 1) != 0 { u64::MAX } else { 0 },
                        if ((imm >> (sh + 1)) & 1) != 0 { u64::MAX } else { 0 },
                    )
                }
                Vblendps | Vpblendd => {
                    let sh = if hi { 4 } else { 0 };
                    let mut lo = 0u64;
                    let mut hi_q = 0u64;
                    if ((imm >> sh) & 1) != 0 { lo |= 0xffff_ffff; }
                    if ((imm >> (sh + 1)) & 1) != 0 { lo |= 0xffff_ffff << 32; }
                    if ((imm >> (sh + 2)) & 1) != 0 { hi_q |= 0xffff_ffff; }
                    if ((imm >> (sh + 3)) & 1) != 0 { hi_q |= 0xffff_ffff << 32; }
                    (lo, hi_q)
                }
                Vpblendw => {
                    // VPBLENDW applies the SAME 8-bit mask to BOTH 128-bit lanes!
                    let mut lo = 0u64;
                    let mut hi_q = 0u64;
                    for b in 0..4 {
                        if ((imm >> b) & 1) != 0 {
                            lo |= 0xffffu64 << (b * 16);
                        }
                        if ((imm >> (b + 4)) & 1) != 0 {
                            hi_q |= 0xffffu64 << (b * 16);
                        }
                    }
                    (lo, hi_q)
                }
                _ => unreachable!(),
            };
            a.imm(T0, lo);
            a.emit(0x4e08_1c00 | (T0 << 5) | 13);
            a.imm(T1, hi_q);
            a.emit(0x4e18_1c00 | (T1 << 5) | 13);
        }
        a.emit(0x6e60_1c00 | (s1 << 16) | (s2 << 5) | 13); // bsl v13, s2, s1
        store_avx_lane(a, d_num, hi, 13);
        if restore_v13 {
            a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
    }
    Outcome::keep()
}

fn emit_vpmov_ext(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_256 = i.op0_register().is_ymm();
    let d_num = vec_reg_num(i.op0_register());
    let u_bit = if matches!(
        m,
        Vpmovzxbw | Vpmovzxbd | Vpmovzxbq | Vpmovzxwd | Vpmovzxwq | Vpmovzxdq
    ) {
        0x2000_0000u32
    } else {
        0u32
    };
    let mem_w_128 = match m {
        Vpmovsxbq | Vpmovzxbq => 16u32,
        Vpmovsxbd | Vpmovzxbd | Vpmovsxwq | Vpmovzxwq => 32,
        _ => 64,
    };
    let mem_w = if is_256 { mem_w_128 * 2 } else { mem_w_128 };
    let s = if i.op1_kind() == OpKind::Memory {
        let addr = mem_addr(a, i, mem_w, ctx);
        if mem_w == 16 {
            emit_load(a, T0, addr, 16, is_ordered_mem(i, ctx), ctx);
            a.emit(0x1e27_0000 | (T0 << 5) | 14);
        } else {
            emit_vload(a, 14, addr, mem_w, is_ordered_mem(i, ctx), ctx);
        }
        14
    } else {
        load_xmm_any(a, i, 1, 128, 14, ctx)
    };

    let emit_half = |a: &mut Asm, src: u32, dst: u32| match m {
        Vpmovsxbw | Vpmovzxbw => a.emit(u_bit | 0x0f08_a400 | (src << 5) | dst),
        Vpmovsxwd | Vpmovzxwd => a.emit(u_bit | 0x0f10_a400 | (src << 5) | dst),
        Vpmovsxdq | Vpmovzxdq => a.emit(u_bit | 0x0f20_a400 | (src << 5) | dst),
        Vpmovsxbd | Vpmovzxbd => {
            a.emit(u_bit | 0x0f08_a400 | (src << 5) | dst);
            a.emit(u_bit | 0x0f10_a400 | (dst << 5) | dst);
        }
        Vpmovsxwq | Vpmovzxwq => {
            a.emit(u_bit | 0x0f10_a400 | (src << 5) | dst);
            a.emit(u_bit | 0x0f20_a400 | (dst << 5) | dst);
        }
        Vpmovsxbq | Vpmovzxbq => {
            a.emit(u_bit | 0x0f08_a400 | (src << 5) | dst);
            a.emit(u_bit | 0x0f10_a400 | (dst << 5) | dst);
            a.emit(u_bit | 0x0f20_a400 | (dst << 5) | dst);
        }
        _ => unreachable!(),
    };

    if is_256 {
        // Compute high 128-bit result first from upper bytes of `s` (`s >> (mem_w_128 / 8)`).
        let shift_bytes = mem_w_128 / 8;
        a.emit(0x6e00_0000 | (s << 16) | (shift_bytes << 11) | (s << 5) | 15); // ext v15, s, s, #shift_bytes
        emit_half(a, 15, 15);
        store_avx_lane(a, d_num, true, 15);
        emit_half(a, s, 15);
        store_avx_lane(a, d_num, false, 15);
    } else {
        emit_half(a, s, 15);
        store_avx_lane(a, d_num, false, 15);
        zero_ymm_hi(a, d_num);
    }
    Outcome::keep()
}

fn emit_vtest(a: &mut Asm, i: &I, mask: u32, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_256 = i.op0_register().is_ymm();
    // Never suppress #PF when flags are dead; probe all memory lanes BEFORE mutating v13.
    if i.op1_kind() == OpKind::Memory {
        load_avx_lane(a, i, 1, false, 14, ctx);
        if is_256 {
            load_avx_lane(a, i, 1, true, 15, ctx);
        }
    }
    if mask == 0 {
        return Outcome::keep();
    }
    let sign_mask = |a: &mut Asm, reg: u32, dst: u32| match m {
        Vtestps => a.emit(0x4f21_0400 | (reg << 5) | dst), // sshr dst.4s, reg.4s, #31
        Vtestpd => a.emit(0x4f41_0400 | (reg << 5) | dst), // sshr dst.2d, reg.2d, #63
        _ => {
            if reg != dst {
                a.emit(0x4ea0_1c00 | (reg << 16) | (reg << 5) | dst);
            }
        }
    };

    // Accumulate ZF-nonzero in T0 and CF-nonzero in T1 across low (and high for 256-bit) halves.
    // Copy s0 -> v15 and s1 -> v14 BEFORE borrowing v13 so `op0 == xmm13` / `op1 == xmm13` never alias.
    for hi in [false, true] {
        if hi && !is_256 {
            break;
        }
        let s0 = load_avx_lane(a, i, 0, hi, 15, ctx);
        let s1 = load_avx_lane(a, i, 1, hi, 14, ctx);
        if s0 != 15 {
            a.emit(0x4ea0_1c00 | (s0 << 16) | (s0 << 5) | 15);
        }
        if s1 != 14 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 14);
        }
        a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        let (a_v, b_v, scratch) = if m == Vptest {
            (15u32, 14u32, 13u32)
        } else {
            sign_mask(a, 15, 13);
            sign_mask(a, 14, 14);
            (13, 14, 15u32)
        };
        a.emit(0x4e20_1c00 | (b_v << 16) | (a_v << 5) | scratch); // and scratch, a, b
        a.emit(0x6ea0_a400 | (scratch << 16) | (scratch << 5) | scratch); // umaxp
        a.emit(0x9e66_0000 | (scratch << 5) | T2);
        a.emit(0x4e60_1c00 | (a_v << 16) | (b_v << 5) | scratch); // bic scratch, b, a
        a.emit(0x6ea0_a400 | (scratch << 16) | (scratch << 5) | scratch);
        a.emit(0x9e66_0000 | (scratch << 5) | T3);
        a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        if !hi {
            a.mov(T0, T2);
            a.mov(T1, T3);
        } else {
            a.op(0xaa00_0000, T0, T0, T2);
            a.op(0xaa00_0000, T1, T1, T3);
        }
    }
    a.ldr_uimm(T3, 17, off::RFLAGS, 64);
    a.imm(T2, 0x8d5);
    a.op(0x8a20_0000, T3, T3, T2);
    a.zero(T0);
    a.set(T2, EQ);
    a.emit(0xaa00_1800 | (T2 << 16) | (T3 << 5) | T3); // ZF << 6
    a.zero(T1);
    a.set(T2, EQ);
    a.op(0xaa00_0000, T3, T3, T2); // CF << 0
    a.str_uimm(T3, 17, off::RFLAGS, 64);
    emit_clear_lazy(a);
    Outcome::clobber()
}

/// Truth-table bitmask for AVX FP compare predicates 0..31:
/// bit 0 = EQ, bit 1 = LT, bit 2 = GT, bit 3 = UNORD.
const VCMP_TRUTH: [u8; 16] = [
    0b0001, // 0: EQ_OQ
    0b0010, // 1: LT_OS
    0b0011, // 2: LE_OS
    0b1000, // 3: UNORD_Q
    0b1110, // 4: NEQ_UQ
    0b1101, // 5: NLT_US
    0b1100, // 6: NLE_US
    0b0111, // 7: ORD_Q
    0b1001, // 8: EQ_UQ
    0b1010, // 9: NGE_US
    0b1011, // 10: NGT_US
    0b0000, // 11: FALSE_OQ
    0b0110, // 12: NEQ_OQ
    0b0101, // 13: GE_OS
    0b0100, // 14: GT_OS
    0b1111, // 15: TRUE_UQ
];

fn emit_vcmp_vec(
    a: &mut Asm,
    truth: u8,
    is_signaling: bool,
    ty: u32,
    s1: u32,
    s2: u32,
    dst: u32,
    tmp: u32,
) {
    let inv = (truth & 0b1000) != 0 && truth != 0b1111;
    let base = if inv { (!truth) & 0b0111 } else { truth };
    let uses_signaling_cmp = matches!(base, 0b0010..=0b0110);
    if !is_signaling && uses_signaling_cmp {
        a.emit(0xd53b_4420 | T0); // mrs T0, fpsr
    } else if is_signaling && !uses_signaling_cmp {
        a.emit(0x6ea0_e400 | ty | (s2 << 16) | (s1 << 5) | tmp); // trigger IOC on qNaN
    }
    match base {
        0b0000 => a.emit(0x4f00_e400 | dst),                               // FALSE -> 0
        0b1111 => a.emit(0x4f07_e7e0 | dst),                               // TRUE -> all 1s
        0b0001 => a.emit(0x4e20_e400 | ty | (s2 << 16) | (s1 << 5) | dst), // fcmeq (quiet)
        0b0010 => a.emit(0x6ea0_e400 | ty | (s1 << 16) | (s2 << 5) | dst), // fcmgt(s2, s1) = LT
        0b0011 => a.emit(0x6e20_e400 | ty | (s1 << 16) | (s2 << 5) | dst), // fcmge(s2, s1) = LE
        0b0100 => a.emit(0x6ea0_e400 | ty | (s2 << 16) | (s1 << 5) | dst), // fcmgt(s1, s2) = GT
        0b0101 => a.emit(0x6e20_e400 | ty | (s2 << 16) | (s1 << 5) | dst), // fcmge(s1, s2) = GE
        0b0110 => {
            // NEQ_OQ = GT(s1,s2) | GT(s2,s1)
            a.emit(0x6ea0_e400 | ty | (s2 << 16) | (s1 << 5) | tmp);
            a.emit(0x6ea0_e400 | ty | (s1 << 16) | (s2 << 5) | dst);
            a.emit(0x4ea0_1c00 | (tmp << 16) | (dst << 5) | dst);
        }
        0b0111 => {
            // ORD = fcmeq(s1, s1) & fcmeq(s2, s2) (quiet on qNaN)
            a.emit(0x4e20_e400 | ty | (s1 << 16) | (s1 << 5) | tmp);
            a.emit(0x4e20_e400 | ty | (s2 << 16) | (s2 << 5) | dst);
            a.emit(0x4e20_1c00 | (tmp << 16) | (dst << 5) | dst);
        }
        _ => unreachable!(),
    }
    if inv {
        a.emit(0x6e20_5800 | (dst << 5) | dst); // mvn dst.16b, dst.16b
    }
    if !is_signaling && uses_signaling_cmp {
        a.emit(0xd51b_4420 | T0); // msr fpsr, T0
    }
}

fn emit_vcmp(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_f64 = matches!(m, Vcmppd | Vcmpsd);
    let is_scalar = matches!(m, Vcmpss | Vcmpsd);
    let ty = u32::from(is_f64) << 22;
    let pred = i.immediate8() & 0x1f;
    let truth = VCMP_TRUTH[(pred & 0xf) as usize];
    let is_signaling = matches!(pred & 3, 1 | 2) ^ ((pred & 0x10) != 0);
    let d_num = vec_reg_num(i.op0_register());

    if is_scalar {
        let w = if is_f64 { 64 } else { 32 };
        let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
        let s2 = load_xmm_any(a, i, 2, w, 14, ctx);
        // Scalar FCMP (quiet) or FCMPE (signaling) on lane 0 only.
        let fcmp_op = (if is_f64 { 0x1e60_2000 } else { 0x1e20_2000 })
            | if is_signaling { 0x10 } else { 0 };
        a.emit(fcmp_op | (s2 << 16) | (s1 << 5));
        let single_cond: Option<u32> = match truth {
            0b0001 => Some(0),  // EQ
            0b1110 => Some(1),  // NE
            0b0010 => Some(4),  // MI (LT)
            0b1101 => Some(5),  // PL (!LT)
            0b0011 => Some(9),  // LS (EQ | LT)
            0b1100 => Some(8),  // HI (GT | UNORD)
            0b0100 => Some(12), // GT
            0b1011 => Some(13), // LE (!GT)
            0b0101 => Some(10), // GE (EQ | GT)
            0b1010 => Some(11), // LT (LT | UNORD)
            0b1000 => Some(6),  // VS (UNORD)
            0b0111 => Some(7),  // VC (ORD)
            _ => None,
        };
        if let Some(cond) = single_cond {
            a.emit(0xda9f_03e0 | ((cond ^ 1) << 12) | T0); // csetm x6, cond
        } else {
            match truth {
                0b0000 => a.imm(T0, 0),
                0b1111 => a.emit(0x9280_0000 | T0), // movn x6, #0
                0b0110 => {
                    // NEQ_OQ = MI | GT
                    a.set(T0, 4);
                    a.set(T1, 12);
                    a.op(0x2a00_0000, T0, T0, T1);
                    a.emit(0xcb00_03e0 | (T0 << 16) | T0); // neg x6, x6
                }
                0b1001 => {
                    // EQ_UQ = EQ | VS
                    a.set(T0, 0);
                    a.set(T1, 6);
                    a.op(0x2a00_0000, T0, T0, T1);
                    a.emit(0xcb00_03e0 | (T0 << 16) | T0); // neg x6, x6
                }
                _ => unreachable!(),
            }
        }
        let d = if d_num < 14 { d_num as u32 } else { 15 };
        if d != s1 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | d);
        }
        let ins_gpr = if is_f64 { 0x4e08_1c00 } else { 0x4e04_1c00 };
        a.emit(ins_gpr | (T0 << 5) | d);
        store_avx_lane(a, d_num, false, d);
        zero_ymm_hi(a, d_num);
        return Outcome::clobber();
    }

    let is_256 = i.op0_register().is_ymm();
    let inv = (truth & 0b1000) != 0 && truth != 0b1111;
    let base = if inv { (!truth) & 0b0111 } else { truth };
    let uses_tmp = matches!(base, 0b0110 | 0b0111) || (is_signaling && !matches!(base, 0b0010..=0b0110));
    probe_256_mem_read(a, i, 2, is_256, ctx);
    for hi in [false, true] {
        if hi && !is_256 {
            zero_ymm_hi(a, d_num);
            break;
        }
        let s1 = load_avx_lane(a, i, 1, hi, 15, ctx);
        let s2 = load_avx_lane(a, i, 2, hi, 14, ctx);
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
        let tmp = if uses_tmp {
            a.vstr_uimm(12, 17, off::xmm(12), 128);
            12
        } else {
            14
        };
        emit_vcmp_vec(a, truth, is_signaling, ty, 15, 14, 13, tmp);
        if uses_tmp {
            a.vldr_uimm(12, 17, off::xmm(12), 128);
        }
        store_avx_lane(a, d_num, hi, 13);
        if restore_v13 {
            a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
    }
    Outcome::keep()
}

fn emit_vround(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_scalar = matches!(m, Vroundss | Vroundsd);
    let is_f64 = matches!(m, Vroundpd | Vroundsd);
    let sz_bit = u32::from(is_f64) << 22;
    let imm = i.immediate8();
    let use_mxcsr = (imm & 4) != 0;
    let report_pe = (imm & 8) == 0;
    let mode = imm & 3;
    let d_num = vec_reg_num(i.op0_register());

    if is_scalar {
        let w = if is_f64 { 64 } else { 32 };
        let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
        let s2 = load_xmm_any(a, i, 2, w, 14, ctx);
        // Copy s1 -> v15 and s2 -> v14 BEFORE touching v13 so `s1 == xmm13` is never clobbered.
        if s1 != 15 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
        }
        if s2 != 14 {
            a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
        }
        let opc = if use_mxcsr {
            if report_pe { 0x1e27_4000 } else { 0x1e27_c000 } // frintx / frinti
        } else {
            match mode {
                0 => 0x1e24_4000, // frintn
                1 => 0x1e25_4000, // frintm
                2 => 0x1e24_c000, // frintp
                _ => 0x1e25_c000, // frintz
            }
        } | sz_bit;
        let check_pe = report_pe && !use_mxcsr;
        let restore_v13 = check_pe && d_num != 13;
        let res_v = if check_pe {
            if restore_v13 {
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            13u32
        } else {
            14u32
        };
        a.emit(opc | (14 << 5) | res_v);
        if check_pe {
            a.emit(0x1e20_2000 | sz_bit | (14 << 16) | (res_v << 5)); // fcmp res_v, s2(14)
            a.set(T0, 4); // MI
            a.set(T1, 12); // GT
            a.op(0x2a00_0000, T0, T0, T1);
            a.ldr_uimm(T1, 17, off::MXCSR, 32);
            a.emit(0x321b_0000 | (T1 << 5) | T2); // orr w9, w7, #0x20
            a.zero(T0);
            a.op(0x1a80_0000 | (NE << 12), T1, T2, T1);
            a.str_uimm(T1, 17, off::MXCSR, 32);
        }
        let lane_ins = if is_f64 { 0x6e08_0400 } else { 0x6e04_0400 };
        a.emit(lane_ins | (res_v << 5) | 15);
        if restore_v13 {
            a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
        store_avx_lane(a, d_num, false, 15);
        zero_ymm_hi(a, d_num);
        return if check_pe {
            Outcome::clobber()
        } else {
            Outcome::keep()
        };
    }

    let is_256 = i.op0_register().is_ymm();
    let opc = if use_mxcsr {
        if report_pe { 0x6e21_9800 } else { 0x6ea1_9800 } // frintx / frinti vector
    } else {
        match mode {
            0 => 0x4e21_8800, // frintn
            1 => 0x4e21_9800, // frintm
            2 => 0x4ea1_8800, // frintp
            _ => 0x4ea1_9800, // frintz
        }
    } | sz_bit;
    let check_pe = report_pe && !use_mxcsr;
    // Probe memory BEFORE spilling v13 or writing any lane so #PF is 100% fault-exact.
    if i.op1_kind() == OpKind::Memory {
        load_avx_lane(a, i, 1, false, 14, ctx);
        if is_256 {
            load_avx_lane(a, i, 1, true, 15, ctx);
        }
    }
    if check_pe {
        a.imm(T0, 0);
        a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
    }
    // Compute high lane first so `d_num == 13` writes its final low lane into v13 LAST without reload.
    for hi in [true, false] {
        if hi && !is_256 {
            continue;
        }
        if !hi && is_256 && check_pe && i.op1_kind() == OpKind::Register && vec_reg_num(i.op1_register()) == 13 {
            a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
        let s = load_avx_lane(a, i, 1, hi, 14, ctx);
        let d = if check_pe {
            15u32
        } else if !hi && d_num < 14 {
            d_num as u32
        } else {
            15u32
        };
        a.emit(opc | (s << 5) | d);
        if check_pe {
            // Inexact iff ordered (fcmeq(s,s)) and changed (!fcmeq(d,s)). Quiet on qNaN.
            // Copy `s` to `v14` when `s == 13` so writing `v13` does not clobber `s` before `fcmeq(d, s)`.
            let s_cmp = if s == 13 {
                a.emit(0x4ea0_1c00 | (13 << 16) | (13 << 5) | 14);
                14
            } else {
                s
            };
            a.emit(0x4e20_e400 | sz_bit | (s_cmp << 16) | (s_cmp << 5) | 13);
            a.emit(0x4e20_e400 | sz_bit | (s_cmp << 16) | (d << 5) | 14);
            a.emit(0x4e60_1c00 | (14 << 16) | (13 << 5) | 13); // bic v13, v13, v14
            a.emit(0x6ea0_a400 | (13 << 16) | (13 << 5) | 13); // umaxp
            a.emit(0x9e66_0000 | (13 << 5) | T1);
            a.op(0xaa00_0000, T0, T0, T1);
            if !hi && d_num != 13 {
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
        }
        store_avx_lane(a, d_num, hi, d);
    }
    if !is_256 {
        zero_ymm_hi(a, d_num);
    }
    if check_pe {
        a.ldr_uimm(T1, 17, off::MXCSR, 32);
        a.emit(0x321b_0000 | (T1 << 5) | T2); // orr w9, w7, #0x20
        a.zero(T0);
        a.op(0x1a80_0000 | (NE << 12), T1, T2, T1);
        a.str_uimm(T1, 17, off::MXCSR, 32);
        return Outcome::clobber();
    }
    Outcome::keep()
}

fn emit_vextr_insr(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    if matches!(m, Vpextrb | Vpextrw | Vpextrd | Vpextrq | Vextractps) {
        let (sz, w, idx_mask) = match m {
            Vpextrb => (0u32, 8u32, 15u32),
            Vpextrw => (1, 16, 7),
            Vpextrd | Vextractps => (2, 32, 3),
            Vpextrq => (3, 64, 1),
            _ => unreachable!(),
        };
        let s = load_xmm_any(a, i, 1, 128, 14, ctx);
        let idx = (i.immediate8() as u32) & idx_mask;
        let imm5 = (idx << (sz + 1)) | (1 << sz);
        let q = u32::from(sz == 3) << 30;
        if i.op0_kind() == OpKind::Register {
            let d = gpr(i.op0_register());
            a.emit(0x0e00_3c00 | q | (imm5 << 16) | (s << 5) | d);
        } else {
            a.emit(0x0e00_3c00 | q | (imm5 << 16) | (s << 5) | T0);
            let addr = mem_addr(a, i, w, ctx);
            emit_store(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
        }
        return Outcome::keep();
    }
    if m == Vinsertps {
        let imm = i.immediate8() as u32;
        let src_lane = if i.op2_kind() == OpKind::Memory {
            0
        } else {
            (imm >> 6) & 3
        };
        let dst_lane = (imm >> 4) & 3;
        let zmask = imm & 0xf;
        let d_num = vec_reg_num(i.op0_register());
        let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
        let s2 = load_xmm_any(
            a,
            i,
            2,
            if i.op2_kind() == OpKind::Memory { 32 } else { 128 },
            14,
            ctx,
        );
        let d = if d_num < 14 && d_num as u32 != s2 {
            d_num as u32
        } else {
            15
        };
        if d != s1 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | d);
        }
        a.emit(0x6e04_0400 | (dst_lane << 19) | (src_lane << 13) | (s2 << 5) | d);
        if zmask != 0 {
            let mut keep_lo = 0u64;
            let mut keep_hi = 0u64;
            if (zmask & 1) == 0 { keep_lo |= 0xffff_ffff; }
            if (zmask & 2) == 0 { keep_lo |= 0xffff_ffff << 32; }
            if (zmask & 4) == 0 { keep_hi |= 0xffff_ffff; }
            if (zmask & 8) == 0 { keep_hi |= 0xffff_ffff << 32; }
            a.imm(T0, keep_lo);
            a.emit(0x4e08_1c00 | (T0 << 5) | 14);
            a.imm(T1, keep_hi);
            a.emit(0x4e18_1c00 | (T1 << 5) | 14);
            a.emit(0x4e20_1c00 | (14 << 16) | (d << 5) | d);
        }
        store_avx_lane(a, d_num, false, d);
        zero_ymm_hi(a, d_num);
        return Outcome::keep();
    }
    // VPINSRB/W/D/Q
    let (sz, w, idx_mask) = match m {
        Vpinsrb => (0u32, 8u32, 15u32),
        Vpinsrw => (1, 16, 7),
        Vpinsrd => (2, 32, 3),
        Vpinsrq => (3, 64, 1),
        _ => unreachable!(),
    };
    let val = if i.op2_kind() == OpKind::Register {
        if w == 8 && is_high_byte(i.op2_register()) {
            read_gpr_zext(a, i.op2_register(), 8, T0)
        } else {
            gpr(i.op2_register())
        }
    } else {
        let addr = mem_addr(a, i, w, ctx);
        emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
        T0
    };
    let d_num = vec_reg_num(i.op0_register());
    let s1 = load_xmm_any(a, i, 1, 128, 14, ctx);
    let d = if d_num < 14 { d_num as u32 } else { 14 };
    if d != s1 {
        a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | d);
    }
    let idx = (i.immediate8() as u32) & idx_mask;
    let imm5 = (idx << (sz + 1)) | (1 << sz);
    a.emit(0x4e00_1c00 | (imm5 << 16) | (val << 5) | d);
    store_avx_lane(a, d_num, false, d);
    zero_ymm_hi(a, d_num);
    Outcome::keep()
}

fn emit_vmovnt(
    a: &mut Asm,
    i: &I,
    ctx: EmitCtx,
    cold_traps: &mut alloc::vec::Vec<(usize, u64)>,
) -> Outcome {
    let ord = is_ordered_mem(i, ctx);
    let addr = mem_addr(a, i, 128, ctx);
    materialize_ea(a, addr, 128);
    if i.mnemonic() == Vmovntdqa {
        let is_256 = i.op0_register().is_ymm();
        let d_num = vec_reg_num(i.op0_register());
        a.imm(T0, if is_256 { 31 } else { 15 });
        a.emit(0xea00_0000 | (T0 << 16) | (EA << 5) | ZR); // tst EA, #align_mask
        cold_traps.push((a.branch(NE), i.ip()));
        // Load both halves into scratch before mutating dst so #PF leaves dst untouched.
        emit_vload(a, 14, Addr::Base(EA), 128, ord, ctx);
        if is_256 {
            emit_vload(a, 15, Addr::UImm12 { base: EA, off: 16 }, 128, ord, ctx);
            store_avx_lane(a, d_num, false, 14);
            store_avx_lane(a, d_num, true, 15);
        } else {
            store_avx_lane(a, d_num, false, 14);
            zero_ymm_hi(a, d_num);
        }
    } else {
        let is_256 = i.op1_register().is_ymm();
        a.imm(T0, if is_256 { 31 } else { 15 });
        a.emit(0xea00_0000 | (T0 << 16) | (EA << 5) | ZR); // tst EA, #align_mask
        cold_traps.push((a.branch(NE), i.ip()));
        let s_lo = load_avx_lane(a, i, 1, false, 14, ctx);
        emit_vstore(a, s_lo, Addr::Base(EA), 128, ord, ctx);
        if is_256 {
            let s_hi = load_avx_lane(a, i, 1, true, 14, ctx);
            emit_vstore(a, s_hi, Addr::UImm12 { base: EA, off: 16 }, 128, ord, ctx);
        }
    }
    Outcome::clobber()
}

fn emit_vcvt_fp2int(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let d_num = vec_reg_num(i.op0_register());
    let trunc = matches!(m, Vcvttps2dq | Vcvttpd2dq);
    if matches!(m, Vcvttps2dq | Vcvtps2dq) {
        let is_256 = i.op0_register().is_ymm();
        probe_256_mem_read(a, i, 1, is_256, ctx);
        for hi in [false, true] {
            if hi && !is_256 {
                zero_ymm_hi(a, d_num);
                break;
            }
            let s = load_avx_lane(a, i, 1, hi, 14, ctx);
            if s != 14 {
                a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
            }
            let restore_v13 = hi || d_num != 13;
            if restore_v13 {
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            // Keep rounded/source value in v15 so v14 can hold the +2^31 bound without aliasing.
            if trunc {
                a.emit(0x4ea0_1c00 | (14 << 16) | (14 << 5) | 15);
            } else {
                a.emit(0x6e21_9800 | (14 << 5) | 15); // frintx v15.4s, v14.4s (sets FPSR.IXC!)
            }
            a.emit(0x4ea1_b800 | (15 << 5) | 13); // fcvtzs v13.4s, v15.4s
            // Lanes where !(val < 2147483648.0f) (i.e. >= 2^31 or NaN) must become 0x80000000.
            a.imm(T0, 0x4f00_0000);
            a.emit(0x4e04_0c00 | (T0 << 5) | 14); // dup v14.4s, 2^31f
            a.emit(0x6ea0_e400 | (15 << 16) | (14 << 5) | 14); // fcmgt v14.4s, 2^31f, v15
            a.imm(T0, 0x8000_0000);
            a.emit(0x4e04_0c00 | (T0 << 5) | 15); // dup v15.4s, 0x80000000
            a.emit(0x6e60_1c00 | (15 << 16) | (13 << 5) | 14); // bsl v14, v13, v15
            store_avx_lane(a, d_num, hi, 14);
            if restore_v13 {
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
        }
        return Outcome::keep();
    }

    // VCVTTPD2DQ / VCVTPD2DQ: xmm <- xmm/ymm (always zeroes ymm_hi!)
    let is_256 = (i.op1_kind() == OpKind::Register && i.op1_register().is_ymm())
        || (i.op1_kind() == OpKind::Memory && i.memory_size().size() == 32);
    // Probe memory BEFORE spilling v12/v13 so #PF leaves v12 and v13 unmodified in SEH context.
    if i.op1_kind() == OpKind::Memory {
        load_avx_lane(a, i, 1, false, 14, ctx);
        if is_256 {
            load_avx_lane(a, i, 1, true, 15, ctx);
        }
    }
    // Spill v12 to GuestState so we can hold val_v safely in v12 while using v13/v14/v15.
    a.vstr_uimm(12, 17, off::xmm(12), 128);
    let emit_2d_to_2s = |a: &mut Asm, s: u32, out_d: u32| {
        if trunc {
            a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 12);
        } else {
            a.emit(0x6e61_9800 | (s << 5) | 12); // frintx v12.2d, s.2d (sets FPSR.IXC!)
        }
        a.emit(0x4ee1_b800 | (12 << 5) | 13); // fcvtzs v13.2d, v12.2d
        // Valid i32 range in f64: [-2^31, +2^31). Out of range or NaN -> 0x80000000!
        a.imm(T0, 0x41e0_0000_0000_0000u64); // +2^31
        a.emit(0x4e08_0c00 | (T0 << 5) | 14);
        a.emit(0x6ee0_e400 | (12 << 16) | (14 << 5) | 14); // fcmgt(2^31, val) => val < 2^31
        a.imm(T0, 0xc1e0_0000_0000_0000u64); // -2^31
        a.emit(0x4e08_0c00 | (T0 << 5) | 15);
        a.emit(0x6e60_e400 | (15 << 16) | (12 << 5) | 15); // fcmge(val, -2^31)
        a.emit(0x4e20_1c00 | (15 << 16) | (14 << 5) | 14); // v14 = valid_in_i32_mask
        a.imm(T0, 0x8000_0000u64);
        a.emit(0x4e08_0c00 | (T0 << 5) | 15);
        a.emit(0x6e60_1c00 | (15 << 16) | (13 << 5) | 14); // bsl v14, v13, 0x80000000
        a.emit(0x0ea1_2800 | (14 << 5) | out_d); // xtn out_d.2s, v14.2d
    };

    let restore_v13 = d_num != 13;
    if restore_v13 {
        a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
    }
    if is_256 {
        let s_lo = load_avx_lane(a, i, 1, false, 14, ctx);
        emit_2d_to_2s(a, s_lo, 13);
        a.emit(0x4e08_3c00 | (13 << 5) | T1); // save low 64 bits (2x i32) in T1
        let s_hi = load_avx_lane(a, i, 1, true, 14, ctx);
        emit_2d_to_2s(a, s_hi, 13);
        a.emit(0x4e08_3c00 | (13 << 5) | T2); // high 64 bits (2x i32) in T2
        a.emit(0x4e08_1c00 | (T1 << 5) | 13);
        a.emit(0x4e18_1c00 | (T2 << 5) | 13);
        a.vldr_uimm(12, 17, off::xmm(12), 128);
        store_avx_lane(a, d_num, false, 13);
    } else {
        let s_lo = load_avx_lane(a, i, 1, false, 14, ctx);
        emit_2d_to_2s(a, s_lo, 13);
        a.vldr_uimm(12, 17, off::xmm(12), 128);
        store_avx_lane(a, d_num, false, 13);
    }
    zero_ymm_hi(a, d_num);
    if restore_v13 {
        a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
    }
    Outcome::keep()
}

fn emit_vrcp_rsqrt(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_scalar = matches!(m, Vrcpss | Vrsqrtss);
    let is_rsqrt = matches!(m, Vrsqrtps | Vrsqrtss);
    let d_num = vec_reg_num(i.op0_register());
    if is_scalar {
        // Compute 1.0f / s2 (or 1.0f / sqrt(s2)) into s14 FIRST so neither `d == s2` nor
        // `d_num >= 14` (`d == 15` clobbered by `fmov s15, #1.0f`) can alias `s1` or `s2`.
        let s2 = load_xmm_any(a, i, 2, 32, 14, ctx);
        a.emit(if is_rsqrt { 0x1e21_c000 } else { 0x1e20_4000 } | (s2 << 5) | 14); // fsqrt/fmov s14, s2
        a.imm(T0, 0x3f80_0000);
        a.emit(0x1e27_0000 | (T0 << 5) | 15); // fmov s15, #1.0f
        a.emit(0x1e20_1800 | (14 << 16) | (15 << 5) | 14); // fdiv s14, s15, s14
        let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
        let d = if d_num < 14 { d_num as u32 } else { 15 };
        if d != s1 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | d);
        }
        a.emit(0x6e04_0400 | (14 << 5) | d);
        store_avx_lane(a, d_num, false, d);
        zero_ymm_hi(a, d_num);
        return Outcome::keep();
    }
    let is_256 = i.op0_register().is_ymm();
    probe_256_mem_read(a, i, 1, is_256, ctx);
    for hi in [false, true] {
        if hi && !is_256 {
            zero_ymm_hi(a, d_num);
            break;
        }
        let s = load_avx_lane(a, i, 1, hi, 14, ctx);
        let d = if !hi && d_num < 14 { d_num as u32 } else { 14 };
        if is_rsqrt {
            a.emit(0x6ea1_f800 | (s << 5) | 14); // fsqrt v14.4s, s.4s
        } else if s != 14 {
            a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
        }
        a.imm(T0, 0x3f80_0000);
        a.emit(0x4e04_0c00 | (T0 << 5) | 15); // dup v15.4s, #1.0f
        a.emit(0x6e20_fc00 | (14 << 16) | (15 << 5) | d); // fdiv vd.4s, v15.4s, v14.4s
        store_avx_lane(a, d_num, hi, d);
    }
    Outcome::keep()
}

fn emit_vdp(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_f64 = m == Vdppd;
    let is_256 = i.op0_register().is_ymm();
    let d_num = vec_reg_num(i.op0_register());
    let imm = i.immediate8();
    let in_mask = imm >> 4;
    let out_mask = imm & 0xf;
    probe_256_mem_read(a, i, 2, is_256, ctx);
    for hi in [false, true] {
        if hi && !is_256 {
            zero_ymm_hi(a, d_num);
            break;
        }
        let s1 = load_avx_lane(a, i, 1, hi, 15, ctx);
        let s2 = load_avx_lane(a, i, 2, hi, 14, ctx);
        if s1 != 15 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
        }
        if s2 != 14 {
            a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
        }
        let (s1, s2) = (15u32, 14u32);
        let restore_v13 = hi || d_num != 13;
        if restore_v13 {
            a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
        if !is_f64 {
            a.emit(0x6e20_dc00 | (s2 << 16) | (s1 << 5) | 13); // fmul v13.4s, s1, s2
            let mut mlo = 0u64;
            let mut mhi = 0u64;
            if (in_mask & 1) != 0 { mlo |= 0xffff_ffff; }
            if (in_mask & 2) != 0 { mlo |= 0xffff_ffff << 32; }
            if (in_mask & 4) != 0 { mhi |= 0xffff_ffff; }
            if (in_mask & 8) != 0 { mhi |= 0xffff_ffff << 32; }
            a.imm(T0, mlo);
            a.emit(0x4e08_1c00 | (T0 << 5) | 14);
            a.imm(T1, mhi);
            a.emit(0x4e18_1c00 | (T1 << 5) | 14);
            a.emit(0x4e20_1c00 | (14 << 16) | (13 << 5) | 13); // zero unmasked products
            // Horizontal sum in x86 order: (p0 + p1) + (p2 + p3)
            a.emit(0x6e20_d400 | (13 << 16) | (13 << 5) | 13); // faddp v13.4s, v13, v13
            a.emit(0x6e20_d400 | (13 << 16) | (13 << 5) | 13); // faddp v13.4s, v13, v13
            // Broadcast sum to all 4 lanes and mask by out_mask
            a.emit(0x4e04_0400 | (13 << 5) | 13); // dup v13.4s, v13.s[0]
            let mut olo = 0u64;
            let mut ohi = 0u64;
            if (out_mask & 1) != 0 { olo |= 0xffff_ffff; }
            if (out_mask & 2) != 0 { olo |= 0xffff_ffff << 32; }
            if (out_mask & 4) != 0 { ohi |= 0xffff_ffff; }
            if (out_mask & 8) != 0 { ohi |= 0xffff_ffff << 32; }
            a.imm(T0, olo);
            a.emit(0x4e08_1c00 | (T0 << 5) | 14);
            a.imm(T1, ohi);
            a.emit(0x4e18_1c00 | (T1 << 5) | 14);
            a.emit(0x4e20_1c00 | (14 << 16) | (13 << 5) | 13);
        } else {
            a.emit(0x6e60_dc00 | (s2 << 16) | (s1 << 5) | 13); // fmul v13.2d, s1, s2
            let mlo = if (in_mask & 1) != 0 { u64::MAX } else { 0 };
            let mhi = if (in_mask & 2) != 0 { u64::MAX } else { 0 };
            a.imm(T0, mlo);
            a.emit(0x4e08_1c00 | (T0 << 5) | 14);
            a.imm(T1, mhi);
            a.emit(0x4e18_1c00 | (T1 << 5) | 14);
            a.emit(0x4e20_1c00 | (14 << 16) | (13 << 5) | 13);
            a.emit(0x6e60_d400 | (13 << 16) | (13 << 5) | 13); // faddp v13.2d, v13, v13
            let olo = if (out_mask & 1) != 0 { u64::MAX } else { 0 };
            let ohi = if (out_mask & 2) != 0 { u64::MAX } else { 0 };
            a.imm(T0, olo);
            a.emit(0x4e08_1c00 | (T0 << 5) | 14);
            a.imm(T1, ohi);
            a.emit(0x4e18_1c00 | (T1 << 5) | 14);
            a.emit(0x4e20_1c00 | (14 << 16) | (13 << 5) | 13);
        }
        store_avx_lane(a, d_num, hi, 13);
        if restore_v13 {
            a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
    }
    Outcome::keep()
}

fn emit_vex_crypto(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    if !ctx.has_crypto {
        return Outcome::UNHANDLED;
    }
    let m = i.mnemonic();
    let d_num = vec_reg_num(i.op0_register());
    let restore_v13 = d_num != 13;
    match m {
        Vaesenc | Vaesenclast | Vaesdec | Vaesdeclast => {
            let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
            let s2 = load_xmm_any(a, i, 2, 128, 14, ctx);
            // Move rkey (s2) -> v14 and state (s1) -> v15 BEFORE touching v13 (s2 may be xmm13).
            if s2 != 14 {
                a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
            }
            if s1 != 15 {
                a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
            }
            if restore_v13 {
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            a.emit(0x4ea0_1c00 | (15 << 16) | (15 << 5) | 13); // v13 = state
            a.emit(0x4f00_e400 | 15); // movi v15.16b, #0
            let step = if matches!(m, Vaesenc | Vaesenclast) {
                0x4e28_4800u32
            } else {
                0x4e28_5800u32
            };
            a.emit(step | (15 << 5) | 13);
            if m == Vaesenc {
                a.emit(0x4e28_6800 | (13 << 5) | 13);
            } else if m == Vaesdec {
                a.emit(0x4e28_7800 | (13 << 5) | 13);
            }
            a.emit(0x6e20_1c00 | (14 << 16) | (13 << 5) | 13);
            store_avx_lane(a, d_num, false, 13);
            zero_ymm_hi(a, d_num);
            if restore_v13 {
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
        }
        Vaesimc => {
            let s = load_xmm_any(a, i, 1, 128, 14, ctx);
            let d = if d_num < 14 { d_num as u32 } else { 15 };
            a.emit(0x4e28_7800 | (s << 5) | d);
            store_avx_lane(a, d_num, false, d);
            zero_ymm_hi(a, d_num);
        }
        Vaeskeygenassist => {
            let s = load_xmm_any(a, i, 1, 128, 14, ctx);
            if s != 14 {
                a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | 14);
            }
            let d = if d_num < 14 { d_num as u32 } else { 15 };
            if restore_v13 {
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            a.emit(0x4f00_e400 | 15);
            a.emit(0x4e28_4800 | (15 << 5) | 14);
            a.imm(T0, 0x040b_0e01_0b0e_0104u64);
            a.emit(0x4e08_1c00 | (T0 << 5) | 15);
            a.imm(T1, 0x0c03_0609_0306_090cu64);
            a.emit(0x4e18_1c00 | (T1 << 5) | 15);
            a.emit(0x4e00_0000 | (15 << 16) | (14 << 5) | 13);
            let rcon = i.immediate8() as u64;
            if rcon != 0 {
                a.imm(T0, rcon << 32);
                a.emit(0x4e08_0c00 | (T0 << 5) | 15);
                a.emit(0x6e20_1c00 | (15 << 16) | (13 << 5) | 13);
            }
            let _ = d;
            store_avx_lane(a, d_num, false, 13);
            zero_ymm_hi(a, d_num);
            if restore_v13 {
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
        }
        Vpclmulqdq => {
            let s1 = load_xmm_any(a, i, 1, 128, 15, ctx);
            let s2 = load_xmm_any(a, i, 2, 128, 14, ctx);
            // Copy operands to v15/v14 before touching v13 so `s1/s2 == xmm13` never aliases.
            if s1 != 15 {
                a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
            }
            if s2 != 14 {
                a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
            }
            let imm = i.immediate8();
            let lo1 = (imm & 1) == 0;
            let lo2 = (imm & 0x10) == 0;
            if restore_v13 {
                a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
            match (lo1, lo2) {
                (true, true) => a.emit(0x0ee0_e000 | (14 << 16) | (15 << 5) | 13),
                (false, false) => a.emit(0x4ee0_e000 | (14 << 16) | (15 << 5) | 13),
                (false, true) => {
                    a.emit(0x4e18_0400 | (15 << 5) | 13);
                    a.emit(0x0ee0_e000 | (14 << 16) | (13 << 5) | 13);
                }
                (true, false) => {
                    a.emit(0x4e18_0400 | (14 << 5) | 13);
                    a.emit(0x0ee0_e000 | (13 << 16) | (15 << 5) | 13);
                }
            }
            store_avx_lane(a, d_num, false, 13);
            zero_ymm_hi(a, d_num);
            if restore_v13 {
                a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            }
        }
        _ => unreachable!(),
    }
    Outcome::keep()
}

fn emit_maskmov(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_load = i.op0_kind() == OpKind::Register;
    let is_64 = matches!(m, Vmaskmovpd | Vpmaskmovq);
    let is_256 = i.op1_register().is_ymm();
    let elem_bits = if is_64 { 64u32 } else { 32u32 };
    let elem_bytes = if is_64 { 8usize } else { 4usize };
    let lanes_per_half = if is_64 { 2usize } else { 4usize };
    let ord = is_ordered_mem(i, ctx);
    let addr = mem_addr(a, i, elem_bits, ctx);
    materialize_ea(a, addr, elem_bits);

    if is_load {
        let d_num = vec_reg_num(i.op0_register());
        // Build into scratch v15 (and stash low half in Q13_SPILL_OFF for 256-bit) without ever
        // modifying v13 or dst until ALL active lane loads succeed (exact SEH + zero xmm13 alias).
        let build_half = |a: &mut Asm, hi: bool| {
            let mask_v = load_avx_lane(a, i, 1, hi, 14, ctx);
            a.emit(0x4f00_e400 | 15); // zero v15
            for lane in 0..lanes_per_half {
                let off_b = (if hi { 16 } else { 0 }) + lane * elem_bytes;
                let (imm5, q, sign_bit) = if is_64 {
                    (((lane as u32) << 4) | 8, 1u32 << 30, 63u32)
                } else {
                    (((lane as u32) << 3) | 4, 0u32, 31u32)
                };
                a.emit(0x0e00_3c00 | q | (imm5 << 16) | (mask_v << 5) | T0); // umov T0, mask[lane]
                let skip = a.emit_tbz_placeholder(T0, sign_bit);
                let l_addr = if off_b == 0 {
                    Addr::Base(EA)
                } else {
                    Addr::UImm12 {
                        base: EA,
                        off: off_b,
                    }
                };
                emit_load(a, T1, l_addr, elem_bits, ord, ctx);
                a.emit(0x4e00_1c00 | (imm5 << 16) | (T1 << 5) | 15); // ins v15[lane], T1
                a.patch(skip);
            }
        };
        build_half(a, false);
        if is_256 {
            a.vstur(15, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            build_half(a, true);
            store_avx_lane(a, d_num, true, 15);
            a.vldur(14, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
            store_avx_lane(a, d_num, false, 14);
        } else {
            store_avx_lane(a, d_num, false, 15);
            zero_ymm_hi(a, d_num);
        }
    } else {
        // Masked store: op0 = mem, op1 = mask, op2 = src
        for hi in [false, true] {
            if hi && !is_256 {
                break;
            }
            let mask_v = load_avx_lane(a, i, 1, hi, 14, ctx);
            let src_v = load_avx_lane(a, i, 2, hi, 15, ctx);
            for lane in 0..lanes_per_half {
                let off_b = (if hi { 16 } else { 0 }) + lane * elem_bytes;
                let (imm5, q, sign_bit) = if is_64 {
                    (((lane as u32) << 4) | 8, 1u32 << 30, 63u32)
                } else {
                    (((lane as u32) << 3) | 4, 0u32, 31u32)
                };
                a.emit(0x0e00_3c00 | q | (imm5 << 16) | (mask_v << 5) | T0);
                let skip = a.emit_tbz_placeholder(T0, sign_bit);
                a.emit(0x0e00_3c00 | q | (imm5 << 16) | (src_v << 5) | T1);
                let s_addr = if off_b == 0 {
                    Addr::Base(EA)
                } else {
                    Addr::UImm12 {
                        base: EA,
                        off: off_b,
                    }
                };
                emit_store(a, T1, s_addr, elem_bits, ord, ctx);
                a.patch(skip);
            }
        }
    }
    Outcome::keep()
}

fn emit_gather(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let d_num = vec_reg_num(i.op0_register());
    let idx_reg = i.memory_index();
    let idx_num = vec_reg_num(idx_reg);
    let mask_num = vec_reg_num(i.op2_register());
    let is_idx_64 = matches!(m, Vpgatherqd | Vpgatherqq | Vgatherqps | Vgatherqpd);
    let is_elem_64 = matches!(m, Vpgatherdq | Vpgatherqq | Vgatherdpd | Vgatherqpd);
    let dst_is_ymm = i.op0_register().is_ymm();
    let idx_is_ymm = idx_reg.is_ymm();
    let elem_bits = if is_elem_64 { 64u32 } else { 32u32 };
    let lanes: usize = match (is_idx_64, is_elem_64, dst_is_ymm || idx_is_ymm) {
        (false, false, false) => 4, // dd/dps 128
        (false, false, true) => 8,  // dd/dps 256
        (false, true, false) => 2,  // dq/dpd 128
        (false, true, true) => 4,   // dq/dpd 256
        (true, false, false) => 2,  // qd/qps 128 (dst is xmm, upper 64 zeroed!)
        (true, false, true) => 4,   // qd/qps 256 (dst is xmm, ymm_hi zeroed!)
        (true, true, false) => 2,   // qq/qpd 128
        (true, true, true) => 4,    // qq/qpd 256
    };
    let scale_shift: u32 = match i.memory_index_scale() {
        1 => 0,
        2 => 1,
        4 => 2,
        8 => 3,
        _ => 0,
    };
    let base_reg = i.memory_base();
    let disp = i.memory_displacement64();
    let ord = is_ordered_mem(i, ctx);

    // Compute base + disp into T3 (x10) once.
    if base_reg == Reg::None {
        a.imm(T3, disp);
    } else {
        let br = gpr(base_reg);
        if base_reg.is_gpr32() {
            a.op(0x2a00_0000, T3, ZR, br);
        } else {
            a.mov(T3, br);
        }
        if disp != 0 {
            a.imm(T0, disp);
            a.add(T3, T3, T0);
        }
    }

    // Per Intel SDM, process lanes sequentially; for each active lane (mask[k] < 0):
    // load element, update dst[k], and clear mask[k] = 0 so faults are restartable!
    for k in 0..lanes {
        let elem_hi = if is_elem_64 { k >= 2 } else { k >= 4 };
        let elem_sub = if is_elem_64 { k & 1 } else { k & 3 };
        let idx_hi = if is_idx_64 { k >= 2 } else { k >= 4 };
        let idx_sub = if is_idx_64 { k & 1 } else { k & 3 };

        // Read mask[k]
        let mv = if !elem_hi && mask_num < 14 {
            mask_num as u32
        } else {
            let o = if elem_hi {
                off::ymm_hi(mask_num)
            } else {
                off::xmm(mask_num)
            };
            a.vldr_uimm(14, 17, o, 128);
            14
        };
        let (e_imm5, e_q, sign_bit) = if is_elem_64 {
            (((elem_sub as u32) << 4) | 8, 1u32 << 30, 63u32)
        } else {
            (((elem_sub as u32) << 3) | 4, 0u32, 31u32)
        };
        a.emit(0x0e00_3c00 | e_q | (e_imm5 << 16) | (mv << 5) | T0);
        let skip = a.emit_tbz_placeholder(T0, sign_bit);

        // Read signed index[k] into T1
        let iv = if !idx_hi && idx_num < 14 {
            idx_num as u32
        } else {
            let o = if idx_hi {
                off::ymm_hi(idx_num)
            } else {
                off::xmm(idx_num)
            };
            a.vldr_uimm(15, 17, o, 128);
            15
        };
        if is_idx_64 {
            let i_imm5 = ((idx_sub as u32) << 4) | 8;
            a.emit(0x4e00_3c00 | (i_imm5 << 16) | (iv << 5) | T1); // umov x7, iv.d[idx_sub]
        } else {
            let i_imm5 = ((idx_sub as u32) << 3) | 4;
            a.emit(0x4e00_2c00 | (i_imm5 << 16) | (iv << 5) | T1); // smov x7, iv.s[idx_sub] (sign-extended!)
        }
        // EA = T3 + (T1 << scale_shift)
        a.op(0x8b00_0000 | (scale_shift << 10), EA, T3, T1);
        emit_load(a, T2, Addr::Base(EA), elem_bits, ord, ctx);

        // Commit element to dst[k]
        if !elem_hi && d_num < 14 {
            a.emit(0x4e00_1c00 | (e_imm5 << 16) | (T2 << 5) | (d_num as u32));
        } else {
            let o = if elem_hi {
                off::ymm_hi(d_num)
            } else {
                off::xmm(d_num)
            };
            a.vldr_uimm(15, 17, o, 128);
            a.emit(0x4e00_1c00 | (e_imm5 << 16) | (T2 << 5) | 15);
            a.vstr_uimm(15, 17, o, 128);
        }

        // Clear mask[k] = 0 so this lane will not re-execute on a later fault
        if !elem_hi && mask_num < 14 {
            a.emit(0x4e00_1c00 | (e_imm5 << 16) | (ZR << 5) | (mask_num as u32));
        } else {
            let o = if elem_hi {
                off::ymm_hi(mask_num)
            } else {
                off::xmm(mask_num)
            };
            a.vldr_uimm(14, 17, o, 128);
            a.emit(0x4e00_1c00 | (e_imm5 << 16) | (ZR << 5) | 14);
            a.vstr_uimm(14, 17, o, 128);
        }
        a.patch(skip);
    }

    // Per Intel SDM: on completion, zero entire mask register (256-bit) and upper unused lanes of dst!
    a.emit(0x4f00_e400 | 15);
    store_avx_lane(a, mask_num, false, 15);
    store_avx_lane(a, mask_num, true, 15);
    if is_idx_64 && !is_elem_64 && lanes == 2 {
        // VPGATHERQD/VGATHERQPS 128-bit: zero upper 64 bits of dst XMM!
        if d_num < 14 {
            a.emit(0x4e18_1c00 | (ZR << 5) | (d_num as u32)); // ins vd.d[1], xzr
        } else {
            a.str_uimm(ZR, 17, off::xmm(d_num) + 8, 64);
        }
    }
    if !dst_is_ymm {
        zero_ymm_hi(a, d_num);
    }
    Outcome::keep()
}

fn emit_packed_ext(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    let is_256 = i.op0_register().is_ymm();
    let d_num = vec_reg_num(i.op0_register());

    // Unary packed ops: VPABSB/W/D
    if matches!(m, Vpabsb | Vpabsw | Vpabsd) {
        let sz = match m {
            Vpabsb => 0u32,
            Vpabsw => 1,
            Vpabsd => 2,
            _ => unreachable!(),
        };
        probe_256_mem_read(a, i, 1, is_256, ctx);
        for hi in [false, true] {
            if hi && !is_256 {
                zero_ymm_hi(a, d_num);
                break;
            }
            let s = load_avx_lane(a, i, 1, hi, 14, ctx);
            let d = if !hi && d_num < 14 { d_num as u32 } else { 15 };
            a.emit(0x4e20_b800 | (sz << 22) | (s << 5) | d);
            store_avx_lane(a, d_num, hi, d);
        }
        return Outcome::keep();
    }

    // 3-op packed integer / FP / FMA-addsub
    probe_256_mem_read(a, i, 2, is_256, ctx);
    for hi in [false, true] {
        if hi && !is_256 {
            zero_ymm_hi(a, d_num);
            break;
        }
        let s1 = load_avx_lane(a, i, 1, hi, 15, ctx);
        let s2 = load_avx_lane(a, i, 2, hi, 14, ctx);
        let d = if !hi && d_num < 14 { d_num as u32 } else { 15 };

        // Single-instruction NEON saturating add/sub and horizontal add/sub
        if let Some(op) = match m {
            Vpaddsb => Some(0x4e20_0c00u32),  // sqadd .16b
            Vpaddsw => Some(0x4e60_0c00),    // sqadd .8h
            Vpaddusb => Some(0x6e20_0c00),   // uqadd .16b
            Vpaddusw => Some(0x6e60_0c00),   // uqadd .8h
            Vpsubsb => Some(0x4e20_2c00),    // sqsub .16b
            Vpsubsw => Some(0x4e60_2c00),    // sqsub .8h
            Vpsubusb => Some(0x6e20_2c00),   // uqsub .16b
            Vpsubusw => Some(0x6e60_2c00),   // uqsub .8h
            Vphaddw => Some(0x4e60_bc00),    // addp .8h
            Vphaddd => Some(0x4ea0_bc00),    // addp .4s
            Vhaddps => Some(0x6e20_d400),    // faddp .4s
            Vhaddpd => Some(0x6e60_d400),    // faddp .2d
            _ => None,
        } {
            a.emit(op | (s2 << 16) | (s1 << 5) | d);
            store_avx_lane(a, d_num, hi, d);
            continue;
        }

        // Move s1 -> v15 and s2 -> v14 BEFORE borrowing v13 so `s1/s2 == xmm13` never aliases.
        if s1 != 15 {
            a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
        }
        if s2 != 14 {
            a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
        }
        let (s1, s2) = (15u32, 14u32);
        let restore_v13 = hi || d_num != 13;
        if restore_v13 {
            a.vstur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
        match m {
            Vpackusdw => {
                // Signed i32 -> unsigned u16 saturating pack (sqxtun + sqxtun2)
                a.emit(0x2e61_2800 | (s1 << 5) | 13); // sqxtun v13.4h, s1.4s
                a.emit(0x6e61_2800 | (s2 << 5) | 13); // sqxtun2 v13.8h, s2.4s
                store_avx_lane(a, d_num, hi, 13);
            }
            Vpmulhw | Vpmulhuw => {
                let u = u32::from(m == Vpmulhuw) << 29;
                a.emit(0x0e60_c000 | u | (s2 << 16) | (s1 << 5) | 13); // smull/umull v13.4s, s1.4h, s2.4h
                a.emit(0x4e60_c000 | u | (s2 << 16) | (s1 << 5) | 14); // smull2/umull2 v14.4s, s1.8h, s2.8h
                a.emit(0x4e40_5800 | (14 << 16) | (13 << 5) | 13); // uzp2 v13.8h, v13.8h, v14.8h
                store_avx_lane(a, d_num, hi, 13);
            }
            Vpmulhrsw => {
                // sqrdmulh.8h is exact for all pairs EXCEPT (-32768, -32768) where ARM64 saturates to +32767
                // and x86 wraps to -32768 (0x8000): exact widening smull + add #0x4000 + shrn #15!
                a.emit(0x0e60_c000 | (s2 << 16) | (s1 << 5) | 13); // smull v13.4s, s1.4h, s2.4h
                a.emit(0x4e60_c000 | (s2 << 16) | (s1 << 5) | 14); // smull2 v14.4s, s1.8h, s2.8h
                a.imm(T0, 0x4000);
                a.emit(0x4e04_0c00 | (T0 << 5) | 15); // dup v15.4s, #0x4000
                a.emit(0x4ea0_8400 | (15 << 16) | (13 << 5) | 13); // add v13.4s, v13, v15
                a.emit(0x4ea0_8400 | (15 << 16) | (14 << 5) | 14); // add v14.4s, v14, v15
                a.emit(0x0f11_8400 | (13 << 5) | 13); // shrn v13.4h, v13.4s, #15
                a.emit(0x4f11_8400 | (14 << 5) | 13); // shrn2 v13.8h, v14.4s, #15
                store_avx_lane(a, d_num, hi, 13);
            }
            Vpmuldq => {
                // Signed 32x32->64 of even lanes (0 and 2): uzp1.4s then smull.2d
                a.emit(0x4e80_1800 | (s1 << 16) | (s1 << 5) | 13); // uzp1 v13.4s, s1, s1
                a.emit(0x4e80_1800 | (s2 << 16) | (s2 << 5) | 14); // uzp1 v14.4s, s2, s2
                a.emit(0x0ea0_c000 | (14 << 16) | (13 << 5) | 13); // smull v13.2d, v13.2s, v14.2s
                store_avx_lane(a, d_num, hi, 13);
            }
            Vpmaddubsw => {
                // Unsigned byte s1 * signed byte s2 -> pairwise saturating i16 add!
                // Widen s1 (uxtl/uxtl2 -> 8h) and s2 (sxtl/sxtl2 -> 8h), multiply, pairwise sqadd via uzp1/uzp2!
                if s1 != 15 {
                    a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
                }
                if s2 != 14 {
                    a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
                }
                a.vstr_uimm(12, 17, off::xmm(12), 128);
                a.emit(0x2f08_a400 | (15 << 5) | 13); // uxtl v13.8h, v15.8b
                a.emit(0x0f08_a400 | (14 << 5) | 12); // sxtl v12.8h, v14.8b
                a.emit(0x4e60_9c00 | (12 << 16) | (13 << 5) | 13); // mul v13.8h, v13, v12 (lo 8 prods)
                a.emit(0x6f08_a400 | (15 << 5) | 15); // uxtl2 v15.8h, v15.16b
                a.emit(0x4f08_a400 | (14 << 5) | 14); // sxtl2 v14.8h, v14.16b
                a.emit(0x4e60_9c00 | (14 << 16) | (15 << 5) | 14); // mul v14.8h, v15, v14 (hi 8 prods)
                // Now v13.8h = [p0..p7], v14.8h = [p8..p15]. Note: 255 * -128 = -32640, fits in i16!
                // Pairwise saturating sum: uzp1 = evens, uzp2 = odds, sqadd!
                a.emit(0x4e40_1800 | (14 << 16) | (13 << 5) | 12); // uzp1 v12.8h, v13, v14
                a.emit(0x4e40_5800 | (14 << 16) | (13 << 5) | 13); // uzp2 v13.8h, v13, v14
                a.emit(0x4e60_0c00 | (13 << 16) | (12 << 5) | 13); // sqadd v13.8h, v12, v13
                if !hi && d_num == 12 {
                    a.vstr_uimm(13, 17, off::xmm(12), 128);
                } else {
                    store_avx_lane(a, d_num, hi, 13);
                }
                a.vldr_uimm(12, 17, off::xmm(12), 128);
            }
            Vpsignb | Vpsignw | Vpsignd => {
                let sz = match m {
                    Vpsignb => 0u32,
                    Vpsignw => 1,
                    Vpsignd => 2,
                    _ => unreachable!(),
                };
                a.emit(0x4e20_a800 | (sz << 22) | (s2 << 5) | 13); // cmlt v13, s2, #0
                a.emit(0x4e20_8c00 | (sz << 22) | (s2 << 16) | (s2 << 5) | 14); // cmtst v14, s2, s2
                a.emit(0x4e20_1c00 | (14 << 16) | (s1 << 5) | 15); // v15 = s1 & (s2 != 0)
                a.emit(0x6e20_b800 | (sz << 22) | (15 << 5) | 14); // neg v14, v15
                a.emit(0x6e60_1c00 | (15 << 16) | (14 << 5) | 13); // bsl v13, v14, v15
                store_avx_lane(a, d_num, hi, 13);
            }
            Vphaddsw | Vphsubw | Vphsubd | Vphsubsw => {
                let sz = if m == Vphsubd { 2u32 } else { 1u32 };
                a.emit(0x4e00_1800 | (sz << 22) | (s2 << 16) | (s1 << 5) | 13); // uzp1 v13, s1, s2
                a.emit(0x4e00_5800 | (sz << 22) | (s2 << 16) | (s1 << 5) | 14); // uzp2 v14, s1, s2
                let opc = match m {
                    Vphaddsw => 0x4e60_0c00u32, // sqadd .8h
                    Vphsubsw => 0x4e60_2c00,    // sqsub .8h
                    Vphsubw => 0x6e60_8400,     // sub .8h
                    Vphsubd => 0x6ea0_8400,     // sub .4s
                    _ => unreachable!(),
                };
                a.emit(opc | (14 << 16) | (13 << 5) | 13);
                store_avx_lane(a, d_num, hi, 13);
            }
            Vhsubps | Vhsubpd => {
                let sz = if m == Vhsubpd { 3u32 } else { 2u32 };
                let ty = u32::from(m == Vhsubpd) << 22;
                a.emit(0x4e00_1800 | (sz << 22) | (s2 << 16) | (s1 << 5) | 13); // uzp1
                a.emit(0x4e00_5800 | (sz << 22) | (s2 << 16) | (s1 << 5) | 14); // uzp2
                a.emit(0x4ea0_d400 | ty | (14 << 16) | (13 << 5) | 13); // fsub
                store_avx_lane(a, d_num, hi, 13);
            }
            Vaddsubps | Vaddsubpd => {
                let is_f64 = m == Vaddsubpd;
                let ty = u32::from(is_f64) << 22;
                // Flip sign bit of even lanes of s2, then fadd(s1, s2_flipped) -> [s1-s2, s1+s2, ...]!
                let flip = if is_f64 {
                    0x8000_0000_0000_0000u64
                } else {
                    0x0000_0000_8000_0000u64
                };
                a.imm(T0, flip);
                a.emit(0x4e08_1c00 | (T0 << 5) | 13);
                if is_f64 {
                    a.emit(0x4e18_1c00 | (ZR << 5) | 13);
                } else {
                    a.emit(0x4e18_1c00 | (T0 << 5) | 13);
                }
                a.emit(0x6e20_1c00 | (13 << 16) | (s2 << 5) | 13); // eor v13, s2, flip_even
                a.emit(0x4e20_d400 | ty | (13 << 16) | (s1 << 5) | 13); // fadd v13, s1, v13
                store_avx_lane(a, d_num, hi, 13);
            }
            Vfmaddsub132ps | Vfmaddsub213ps | Vfmaddsub231ps | Vfmaddsub132pd | Vfmaddsub213pd
            | Vfmaddsub231pd | Vfmsubadd132ps | Vfmsubadd213ps | Vfmsubadd231ps
            | Vfmsubadd132pd | Vfmsubadd213pd | Vfmsubadd231pd => {
                let is_f64 = matches!(
                    m,
                    Vfmaddsub132pd
                        | Vfmaddsub213pd
                        | Vfmaddsub231pd
                        | Vfmsubadd132pd
                        | Vfmsubadd213pd
                        | Vfmsubadd231pd
                );
                let is_subadd = matches!(
                    m,
                    Vfmsubadd132ps
                        | Vfmsubadd213ps
                        | Vfmsubadd231ps
                        | Vfmsubadd132pd
                        | Vfmsubadd213pd
                        | Vfmsubadd231pd
                );
                let ty = u32::from(is_f64) << 22;
                // Flip sign of C in even lanes (for fmaddsub: odd=+, even=-) or odd lanes (for fmsubadd: odd=-, even=+),
                // then single-rounding FMLA(C_flipped, A, B)!
                if s2 != 14 {
                    a.emit(0x4ea0_1c00 | (s2 << 16) | (s2 << 5) | 14);
                }
                if s1 != 15 {
                    a.emit(0x4ea0_1c00 | (s1 << 16) | (s1 << 5) | 15);
                }
                // Copy op0 into v13
                let v0 = load_avx_lane(a, i, 0, hi, 13, ctx);
                if v0 != 13 {
                    a.emit(0x4ea0_1c00 | (v0 << 16) | (v0 << 5) | 13);
                }
                let (ma, mb, mc) = match m {
                    Vfmaddsub132ps | Vfmaddsub132pd | Vfmsubadd132ps | Vfmsubadd132pd => (13u32, 14u32, 15u32),
                    Vfmaddsub213ps | Vfmaddsub213pd | Vfmsubadd213ps | Vfmsubadd213pd => (15, 13, 14),
                    _ => (15, 14, 13),
                };
                // Flip sign of mc lanes via v12 temp
                a.vstr_uimm(12, 17, off::xmm(12), 128);
                if is_f64 {
                    let lo = if is_subadd { 0 } else { 0x8000_0000_0000_0000u64 };
                    let hi_q = if is_subadd { 0x8000_0000_0000_0000u64 } else { 0 };
                    a.imm(T0, lo);
                    a.emit(0x4e08_1c00 | (T0 << 5) | 12);
                    a.imm(T1, hi_q);
                    a.emit(0x4e18_1c00 | (T1 << 5) | 12);
                } else {
                    let pat = if is_subadd {
                        0x8000_0000_0000_0000u64
                    } else {
                        0x0000_0000_8000_0000u64
                    };
                    a.imm(T0, pat);
                    a.emit(0x4e08_0c00 | (T0 << 5) | 12); // dup v12.2d, x6
                }
                a.emit(0x6e20_1c00 | (12 << 16) | (mc << 5) | mc); // flip sign of mc
                a.emit(0x4e20_cc00 | ty | (mb << 16) | (ma << 5) | mc); // fmla mc, ma, mb
                if !hi && d_num == 12 {
                    a.vstr_uimm(mc, 17, off::xmm(12), 128);
                } else {
                    store_avx_lane(a, d_num, hi, mc);
                }
                a.vldr_uimm(12, 17, off::xmm(12), 128);
            }
            _ => {
                if restore_v13 {
                    a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
                }
                return Outcome::UNHANDLED;
            }
        }
        if restore_v13 {
            a.vldur(13, 16, hex_state::lazy_flags::Q13_SPILL_OFF, 128);
        }
    }
    Outcome::keep()
}

fn emit_f16c(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    match i.mnemonic() {
        Vcvtph2ps => {
            let is256 = i.op0_register().is_ymm();
            let d_num = vec_reg_num(i.op0_register());
            let src_v = load_xmm_any(a, i, 1, if is256 { 128 } else { 64 }, 14, ctx);
            if is256 {
                a.emit(0x4e21_7800 | (src_v << 5) | 15); // fcvtl2 v15.4s, src_v.8h
                a.emit(0x0e21_7800 | (src_v << 5) | 14); // fcvtl v14.4s, src_v.4h
                store_avx_lane(a, d_num, false, 14);
                store_avx_lane(a, d_num, true, 15);
            } else {
                a.emit(0x0e21_7800 | (src_v << 5) | 14); // fcvtl v14.4s, src_v.4h
                store_avx_lane(a, d_num, false, 14);
                zero_ymm_hi(a, d_num);
            }
            Outcome::keep()
        }
        Vcvtps2ph => {
            let is256 = i.op1_register().is_ymm();
            let imm = i.try_immediate(2).unwrap() as u8;
            let src_lo = load_avx_lane(a, i, 1, false, 14, ctx);
            if is256 {
                let _ = load_avx_lane(a, i, 1, true, 15, ctx);
            }
            let custom_rm = (imm & 4) == 0;
            if custom_rm {
                let arm_rm: u64 = match imm & 3 {
                    0 => 0, // RN
                    1 => 2, // RM (-inf)
                    2 => 1, // RP (+inf)
                    _ => 3, // RZ
                };
                a.emit(0xd53b_4400 | T2); // mrs x9, fpcr
                a.mov(T1, T2);
                a.imm(T0, arm_rm);
                a.insert(T1, T0, 22, 2);
                a.emit(0xd51b_4400 | T1); // msr fpcr, x7
            }
            a.emit(0x0e21_6800 | (src_lo << 5) | 14); // fcvtn v14.4h, src_lo.4s
            if is256 {
                a.emit(0x4e21_6800 | (15 << 5) | 14); // fcvtn2 v14.8h, v15.4s
            }
            if custom_rm {
                a.emit(0xd51b_4400 | T2); // msr fpcr, x9
            }
            if i.op0_kind() == OpKind::Memory {
                let w = if is256 { 128 } else { 64 };
                let addr = mem_addr(a, i, w, ctx);
                emit_vstore(a, 14, addr, w, is_ordered_mem(i, ctx), ctx);
            } else {
                let d_num = vec_reg_num(i.op0_register());
                store_avx_lane(a, d_num, false, 14);
                zero_ymm_hi(a, d_num);
            }
            Outcome::keep()
        }
        _ => Outcome::UNHANDLED,
    }
}

fn emit_adcx_adox(a: &mut Asm, i: &I, mask: u32, mut ctx: EmitCtx) -> Outcome {
    let w = if i.op0_register().is_gpr64() { 64 } else { 32 };
    let sf = u32::from(w == 64) << 31;
    let flag_bit: u32 = if i.mnemonic() == Adox { 11 } else { 0 };
    emit_flush_lazy(a);
    ctx.ea = super::emit::EaCache::None;
    ctx.ea_extra = [(10, None), (9, None)];
    ctx.ea_extra_ok = false;
    let rhs = if i.op1_kind() == OpKind::Memory {
        let addr = mem_addr(a, i, w, ctx);
        emit_load(a, T1, addr, w, is_ordered_mem(i, ctx), ctx);
        T1
    } else {
        gpr(i.op1_register())
    };
    let dst = gpr(i.op0_register());
    a.ldr_uimm(T2, 17, off::RFLAGS, 64);
    a.bit(T0, T2, flag_bit);
    // `subs xzr, T0, #1` sets CPSR.C = T0[0] for T0 in {0, 1}.
    a.sub_imm(ZR, T0, 1, false, 64, true);
    a.op(sf | 0x3a00_0000, dst, dst, rhs); // adcs dst, dst, rhs
    if mask != 0 {
        a.set(T0, HS);
        a.insert(T2, T0, flag_bit, 1);
        a.str_uimm(T2, 17, off::RFLAGS, 64);
    }
    Outcome::clobber()
}
