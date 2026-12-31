//! General-purpose SSE/SSE2 SIMD lowering, fusion, and spilled-XMM register-cache helpers
//! for HEX v2 (`crates/hex-charm/src/v2/`).

use super::emit::{self, EmitCtx, Nzcv, T0, T1, T2, gpr, is_ordered_mem, mem_addr, xmm_host};
use hex_spell::arm64::Asm;
use hex_state::offsets as off;
use iced_x86::{Instruction as I, Mnemonic::*, OpKind};

const STR_Q14_XMM14: u32 = 0x3d80_022e | (((off::xmm(14) >> 4) as u32) << 10);
const STR_Q14_XMM15: u32 = 0x3d80_022e | (((off::xmm(15) >> 4) as u32) << 10);
const LDR_Q14_XMM14: u32 = 0x3dc0_022e | (((off::xmm(14) >> 4) as u32) << 10);
const LDR_Q14_XMM15: u32 = 0x3dc0_022e | (((off::xmm(15) >> 4) as u32) << 10);

/// Mechanically maintain `v14_spilled` (`Some(14)` or `Some(15)` iff ARM64 `q14` currently
/// holds the exact committed 128-bit architectural value of guest `xmm14` or `xmm15`) across
/// any emitted slice of ARM64 machine words.
///
/// Strictly conservative: any unknown encoding, any branch other than a pure guest `Jcc`
/// fall-through, any write to `v14`, or any store through `x17` (`Ctx`) clears `*state`.
#[inline]
pub(super) fn update_v14_spilled(state: &mut Option<u8>, words: &[u32], allow_local_cond_br: bool) {
    for &w in words {
        if w == STR_Q14_XMM14 || w == LDR_Q14_XMM14 {
            *state = Some(14);
            continue;
        }
        if w == STR_Q14_XMM15 || w == LDR_Q14_XMM15 {
            *state = Some(15);
            continue;
        }
        let op0 = (w >> 25) & 0xf;
        match op0 {
            // Data Processing -- Immediate / Register (GPR-only, never touches v14 or memory).
            0b1000 | 0b1001 | 0b0101 | 0b1101 => {}
            // Branches, Exception Generating and System instructions.
            0b1010 | 0b1011 => {
                let is_local_cond = (w & 0xff00_0010) == 0x5400_0000 // B.cond
                    || (w & 0x7e00_0000) == 0x3400_0000 // CBZ/CBNZ
                    || (w & 0x7e00_0000) == 0x3600_0000; // TBZ/TBNZ
                let is_mrs = (w & 0xfff0_0000) == 0xd530_0000; // MRS x_t, sysreg (writes GPR only)
                if !(is_mrs || (allow_local_cond_br && is_local_cond)) {
                    *state = None;
                }
            }
            // Loads and Stores.
            o if (o & 0b0101) == 0b0100 => {
                let is_simd = ((w >> 26) & 1) != 0;
                let rn = (w >> 5) & 31;
                if !is_simd {
                    // Pure GPR load/store: only invalidate if writing through `x17` (`Ctx`).
                    if rn == 17 {
                        let is_uimm_ldr = (w & 0x3f40_0000) == 0x3940_0000;
                        let is_ldur = (w & 0x3f60_0c00) == 0x3840_0000;
                        if !(is_uimm_ldr || is_ldur) {
                            *state = None;
                        }
                    }
                } else {
                    // SIMD/FP load/store: preserve only non-v14 loads and non-x17 stores.
                    let is_uimm = (w & 0x3f00_0000) == 0x3d00_0000;
                    let is_unscaled = (w & 0x3f20_0c00) == 0x3c00_0000;
                    let is_regoff = (w & 0x3f20_0c00) == 0x3c20_0800;
                    if is_uimm || is_unscaled || is_regoff {
                        let is_load = ((w >> 22) & 1) != 0;
                        if is_load {
                            if (w & 31) == 14 {
                                *state = None;
                            }
                        } else if rn == 17 {
                            *state = None;
                        }
                    } else {
                        *state = None;
                    }
                }
            }
            // Data Processing -- Scalar/Vector Floating-Point and Advanced SIMD.
            o if (o & 0b0111) == 0b0111 => {
                // FCMP/FCMPE write NZCV only.
                let is_fcmp = (w & 0xff20_fc07) == 0x1e20_2000;
                // Scalar FP->GPR moves/converts and vector UMOV write GPR only.
                // Mask opcode[2:1] (`0x7f3e_fc00`) so SCVTF/UCVTF/FMOV(GPR->FP) are NOT matched!
                let is_fp_to_gpr = (w & 0xffff_fc00) == 0x1e26_0000 // fmov w, s
                    || (w & 0xffff_fc00) == 0x9e66_0000 // fmov x, d
                    || (w & 0xbfe0_fc00) == 0x0e00_3c00 // umov w/x, v.lane
                    || (w & 0x7f3e_fc00) == 0x1e38_0000 // fcvtzs/fcvtzu w/x, s/d
                    || (w & 0x7f3e_fc00) == 0x1e20_0000; // fcvtns/fcvtnu w/x, s/d
                if !(is_fcmp || is_fp_to_gpr) && (w & 31) == 14 {
                    *state = None;
                }
            }
            _ => {
                *state = None;
            }
        }
    }
}

/// Emit exact ARM64 NEON lowering for all 256 `PSHUFD` immediates.
pub(super) fn emit_pshufd(a: &mut Asm, d: u32, s: u32, imm: u8) {
    match imm {
        0xe4 => {
            if d != s {
                a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | d);
            }
        }
        0x00 | 0x55 | 0xaa | 0xff => {
            let idx = (imm & 3) as u32;
            let imm5 = (idx << 3) | 4;
            a.emit(0x4e00_0400 | (imm5 << 16) | (s << 5) | d); // dup vd.4s, vs.s[idx]
        }
        0x44 => a.emit(0x4e08_0400 | (s << 5) | d), // dup vd.2d, vs.d[0]
        0xee => a.emit(0x4e18_0400 | (s << 5) | d), // dup vd.2d, vs.d[1]
        0x39 => a.emit(0x6e00_2000 | (s << 16) | (s << 5) | d), // ext #4
        0x4e => a.emit(0x6e00_4000 | (s << 16) | (s << 5) | d), // ext #8
        0x93 => a.emit(0x6e00_6000 | (s << 16) | (s << 5) | d), // ext #12
        0xb1 => a.emit(0x4ea0_0800 | (s << 5) | d), // rev64 vd.4s, vs.4s
        0x50 => a.emit(0x4e80_3800 | (s << 16) | (s << 5) | d), // zip1 vd.4s, vs.4s, vs.4s
        0xfa => a.emit(0x4e80_7800 | (s << 16) | (s << 5) | d), // zip2 vd.4s, vs.4s, vs.4s
        0x88 => a.emit(0x4e80_1800 | (s << 16) | (s << 5) | d), // uzp1 vd.4s, vs.4s, vs.4s
        0xdd => a.emit(0x4e80_5800 | (s << 16) | (s << 5) | d), // uzp2 vd.4s, vs.4s, vs.4s
        0xa0 => a.emit(0x4e80_2800 | (s << 16) | (s << 5) | d), // trn1 vd.4s, vs.4s, vs.4s
        0xf5 => a.emit(0x4e80_6800 | (s << 16) | (s << 5) | d), // trn2 vd.4s, vs.4s, vs.4s
        0x1b => {
            a.emit(0x4ea0_0800 | (s << 5) | d); // rev64
            a.emit(0x6e00_4000 | (d << 16) | (d << 5) | d); // ext #8
        }
        _ => {
            let tmp = if d == s { 15 } else { d };
            let l0 = (imm & 3) as u32;
            let l1 = ((imm >> 2) & 3) as u32;
            let l2 = ((imm >> 4) & 3) as u32;
            let l3 = ((imm >> 6) & 3) as u32;
            // Low half (lanes 0, 1):
            if l0 == 0 && l1 == 1 {
                a.emit(0x6e08_0400 | (s << 5) | tmp); // mov tmp.d[0], s.d[0]
            } else if l0 == 2 && l1 == 3 {
                a.emit(0x6e08_4400 | (s << 5) | tmp); // mov tmp.d[0], s.d[1]
            } else {
                a.emit(0x6e04_0400 | (l0 << 13) | (s << 5) | tmp);
                a.emit(0x6e0c_0400 | (l1 << 13) | (s << 5) | tmp);
            }
            // High half (lanes 2, 3):
            if l2 == 0 && l3 == 1 {
                a.emit(0x6e18_0400 | (s << 5) | tmp); // mov tmp.d[1], s.d[0]
            } else if l2 == 2 && l3 == 3 {
                a.emit(0x6e18_4400 | (s << 5) | tmp); // mov tmp.d[1], s.d[1]
            } else {
                a.emit(0x6e14_0400 | (l2 << 13) | (s << 5) | tmp);
                a.emit(0x6e1c_0400 | (l3 << 13) | (s << 5) | tmp);
            }
            if tmp != d {
                a.emit(0x4ea0_1c00 | (tmp << 16) | (tmp << 5) | d);
            }
        }
    }
}

/// Emit exact ARM64 NEON lowering for all 256 `SHUFPS` immediates.
///
/// - When `same_val` (`d == s` or alias): uses 1-insn NEON permutations (`dup`, `ext`, `rev64`,
///   `zip1/2`, `uzp1/2`, `trn1/2`) before falling back to 4-lane insert.
/// - When `d != s` and `dst_host.is_some()`: uses 1-insn NEON permutations for common masks and
///   a general 1–4 insn in-place lowering (ZERO `v14` scratch copy!) for every other mask.
pub(super) fn emit_shufps(
    a: &mut Asm,
    d: u32,
    s: u32,
    dst_host: Option<u32>,
    same_val: bool,
    imm: u32,
    dst_num: usize,
) {
    if same_val {
        let out_v = dst_host.unwrap_or(14);
        match imm {
            0x00 | 0x55 | 0xaa | 0xff => {
                let idx = imm & 3;
                let imm5 = (idx << 3) | 4;
                a.emit(0x4e00_0400 | (imm5 << 16) | (s << 5) | out_v);
            }
            0xe4 => {
                if out_v != s {
                    a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | out_v);
                }
            }
            0x44 => a.emit(0x4e08_0400 | (s << 5) | out_v),
            0xee => a.emit(0x4e18_0400 | (s << 5) | out_v),
            0x39 => a.emit(0x6e00_2000 | (s << 16) | (s << 5) | out_v),
            0x4e => a.emit(0x6e00_4000 | (s << 16) | (s << 5) | out_v),
            0x93 => a.emit(0x6e00_6000 | (s << 16) | (s << 5) | out_v),
            0xb1 => a.emit(0x4ea0_0800 | (s << 5) | out_v),
            0x50 => a.emit(0x4e80_3800 | (s << 16) | (s << 5) | out_v),
            0xfa => a.emit(0x4e80_7800 | (s << 16) | (s << 5) | out_v),
            0x88 => a.emit(0x4e80_1800 | (s << 16) | (s << 5) | out_v),
            0xdd => a.emit(0x4e80_5800 | (s << 16) | (s << 5) | out_v),
            0xa0 => a.emit(0x4e80_2800 | (s << 16) | (s << 5) | out_v),
            0xf5 => a.emit(0x4e80_6800 | (s << 16) | (s << 5) | out_v),
            0x1b => {
                a.emit(0x4ea0_0800 | (s << 5) | out_v);
                a.emit(0x6e00_4000 | (out_v << 16) | (out_v << 5) | out_v);
            }
            _ => {
                let tmp = if out_v != s { out_v } else { 14 };
                let l0 = imm & 3;
                let l1 = (imm >> 2) & 3;
                let l2 = (imm >> 4) & 3;
                let l3 = (imm >> 6) & 3;
                if l0 == 0 && l1 == 1 {
                    a.emit(0x6e08_0400 | (s << 5) | tmp);
                } else if l0 == 2 && l1 == 3 {
                    a.emit(0x6e08_4400 | (s << 5) | tmp);
                } else {
                    a.emit(0x6e04_0400 | (l0 << 13) | (s << 5) | tmp);
                    a.emit(0x6e0c_0400 | (l1 << 13) | (s << 5) | tmp);
                }
                if l2 == 0 && l3 == 1 {
                    a.emit(0x6e18_0400 | (s << 5) | tmp);
                } else if l2 == 2 && l3 == 3 {
                    a.emit(0x6e18_4400 | (s << 5) | tmp);
                } else {
                    a.emit(0x6e14_0400 | (l2 << 13) | (s << 5) | tmp);
                    a.emit(0x6e1c_0400 | (l3 << 13) | (s << 5) | tmp);
                }
                if tmp != out_v {
                    a.emit(0x4ea0_1c00 | (tmp << 16) | (tmp << 5) | out_v);
                }
            }
        }
        if dst_host.is_none() {
            a.vstr_uimm(out_v, 17, off::xmm(dst_num), 128);
        }
        return;
    }

    // Distinct `d` and `s` (or spilled `dst`): check 1-insn NEON masks first.
    if matches!(imm, 0xe4 | 0x44 | 0xee | 0x4e | 0x88 | 0xdd) {
        let out_v = dst_host.unwrap_or(d);
        match imm {
            0xe4 => a.emit(0x6e18_4400 | (s << 5) | out_v), // ins vd.d[1], vs.d[1]
            0x44 => a.emit(0x6e18_0400 | (s << 5) | out_v), // ins vd.d[1], vs.d[0]
            0xee => a.emit(0x4ec0_5800 | (s << 16) | (d << 5) | out_v), // uzp2 vd.2d, vd.2d, vs.2d
            0x4e => a.emit(0x6e00_4000 | (s << 16) | (d << 5) | out_v), // ext vd.16b, vd.16b, vs.16b, #8
            0x88 => a.emit(0x4e80_1800 | (s << 16) | (d << 5) | out_v), // uzp1 vd.4s, vd.4s, vs.4s
            0xdd => a.emit(0x4e80_5800 | (s << 16) | (d << 5) | out_v), // uzp2 vd.4s, vd.4s, vs.4s
            _ => unreachable!(),
        }
        if dst_host.is_none() {
            a.vstr_uimm(out_v, 17, off::xmm(dst_num), 128);
        }
        return;
    }

    if let Some(v) = dst_host {
        debug_assert!(v == d && v != s);
        let l0 = imm & 3;
        let l1 = (imm >> 2) & 3;
        let l2 = (imm >> 4) & 3;
        let l3 = (imm >> 6) & 3;
        // In-place low half (lanes 0, 1 from `v`, high half will be overwritten from `s`).
        match (l0, l1) {
            (0, 1) => {} // Already in place!
            (1, 0) => a.emit(0x4ea0_0800 | (v << 5) | v), // rev64 v.4s, v.4s
            (2, 3) => a.emit(0x6e08_4400 | (v << 5) | v), // ins v.d[0], v.d[1]
            (x, y) if x == y => {
                let imm5 = (x << 3) | 4;
                a.emit(0x4e00_0400 | (imm5 << 16) | (v << 5) | v); // dup v.4s, v.s[x]
            }
            (x, 0) => {
                // `x` is 2 or 3: save old lane 0 into lane 1 first, then move lane `x` into lane 0.
                a.emit(0x6e0c_0400 | (v << 5) | v); // ins v.s[1], v.s[0]
                a.emit(0x6e04_0400 | (x << 13) | (v << 5) | v); // ins v.s[0], v.s[x]
            }
            (x, y) => {
                // `y != 0`: lane 0 is never read by the second insert.
                if x != 0 {
                    a.emit(0x6e04_0400 | (x << 13) | (v << 5) | v); // ins v.s[0], v.s[x]
                }
                if y != 1 {
                    a.emit(0x6e0c_0400 | (y << 13) | (v << 5) | v); // ins v.s[1], v.s[y]
                }
            }
        }
        // High half (lanes 2, 3 from `s != v`).
        match (l2, l3) {
            (0, 1) => a.emit(0x6e18_0400 | (s << 5) | v), // ins v.d[1], s.d[0]
            (2, 3) => a.emit(0x6e18_4400 | (s << 5) | v), // ins v.d[1], s.d[1]
            _ => {
                a.emit(0x6e14_0400 | (l2 << 13) | (s << 5) | v); // ins v.s[2], s.s[l2]
                a.emit(0x6e1c_0400 | (l3 << 13) | (s << 5) | v); // ins v.s[3], s.s[l3]
            }
        }
        return;
    }

    // Spilled `dst` fallback (`d != s`): assemble into `v14` and store.
    if matches!(imm, 0x00 | 0x55 | 0xaa | 0xff) {
        let idx = imm & 3;
        let imm5 = (idx << 3) | 4;
        a.emit(0x4e00_0400 | (imm5 << 16) | (d << 5) | 14);
        a.emit(0x4e00_0400 | (imm5 << 16) | (s << 5) | 15);
        a.emit(0x6e18_0400 | (15 << 5) | 14);
    } else {
        for k in 0..4u32 {
            let src_v = if k < 2 { d } else { s };
            let idx = (imm >> (2 * k)) & 3;
            a.emit(0x6e04_0400 | (k << 19) | (idx << 13) | (src_v << 5) | 14);
        }
    }
    a.vstr_uimm(14, 17, off::xmm(dst_num), 128);
}

/// Fuse `MOVMSKPS r32/r64, xmmS; TEST r, r; JE target` when flags after `JE` are dead.
///
/// Replaces the 7-insn / 12-cycle `ushr -> xtn -> fmov -> orr -> orr -> and -> cbz` serial
/// chain with a 4-cycle parallel sign-bit test (`fmov + mov + mov wD, wzr + orr + tst + b.eq`).
/// On the taken (`JE`) edge, `r == 0` is already set by `mov wD, wzr`. On the fall-through edge
/// (non-zero mask), unless `dst_dead_fallthrough` is proven true, the exact 4-bit mask is
/// reconstructed directly from the already-loaded `x6`/`x7` halves without touching `v14`.
pub(super) fn try_fuse_movmskps_test_je(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    i2: &I,
    mask_after: u32,
    need_cpsr_cf: bool,
    dst_dead_fallthrough: bool,
    ctx: EmitCtx,
) -> Option<(usize, Option<Nzcv>)> {
    if mask_after != 0
        || need_cpsr_cf
        || i0.mnemonic() != Movmskps
        || i1.mnemonic() != Test
        || i2.mnemonic() != Je
        || i0.op0_kind() != OpKind::Register
        || i0.op1_kind() != OpKind::Register
        || !i0.op0_register().is_gpr()
        || !i0.op1_register().is_xmm()
        || i1.op0_kind() != OpKind::Register
        || i1.op1_kind() != OpKind::Register
        || i1.op0_register() != i1.op1_register()
        || emit::is_high_byte(i1.op0_register())
        || i1.op0_register().full_register() != i0.op0_register().full_register()
    {
        return None;
    }
    let test_w = hex_spell::width(i1, 0);
    if !matches!(test_w, 8 | 16 | 32 | 64) {
        return None;
    }
    let src_reg = i0.op1_register();
    let s = if let Some(v) = xmm_host(src_reg, ctx.xmm_remap) {
        v
    } else if ctx.v14_spilled == Some(src_reg.number() as u8) {
        14
    } else {
        a.vldr_uimm(15, 17, off::xmm(src_reg.number()), 128);
        15
    };
    let d = gpr(i0.op0_register());
    // Extract both 64-bit halves in parallel; zero `wD` in parallel so `JE` taken has exact `r = 0`.
    a.emit(0x9e66_0000 | (s << 5) | T0); // fmov x6, d_s
    a.emit(0x4e18_3c00 | (s << 5) | T1); // mov  x7, v_s.d[1]
    a.emit(0x2a1f_03e0 | d); // mov  w_d, wzr (zeroes full 64-bit x_d)
    a.emit(0xaa07_00c0 | T2); // orr  x9, x6, x7
    a.emit(0xf201_001f | (T2 << 5)); // tst  x9, #0x8000000080000000
    let br = a.branch(0); // b.eq target
    if !dst_dead_fallthrough {
        // Reconstruct exact 4-bit sign mask on non-zero fall-through using already-loaded x6, x7.
        a.emit(0x9201_00c6); // and x6, x6, #0x8000000080000000
        a.lsr_imm(T0, T0, 31, 64); // bit 0 = s0, bit 32 = s1
        a.emit(0xaa46_7cc6); // orr x6, x6, x6, lsr #31 -> w6 = (s1<<1)|s0
        a.emit(0x9201_00e7); // and x7, x7, #0x8000000080000000
        a.lsr_imm(T1, T1, 29, 64); // bit 2 = s2, bit 34 = s3
        a.emit(0xaa47_7ce7); // orr x7, x7, x7, lsr #31 -> w7 = (s3<<3)|(s2<<2)
        a.emit(0x2a07_00c0 | d); // orr w_d, w6, w7 (zero-extends x_d)
    }
    Some((br, None))
}

/// Fuse broadcast + packed multiply into ARM64 NEON by-element `FMUL Vd.4S/2D, Vm.4S/2D, Vs.S/D[idx]`:
/// - 2-insn: `SHUFPS $0x00/$0x55/$0xaa/$0xff, s, d; MULPS m, d` (when `d == s` or alias)
/// - 2-insn: `SHUFPD $0x0/$0x3, s, d; MULPD m, d` (when `d == s` or alias)
/// - 3-insn: `MOVAPS/MOVAPD/MOVDQA d, s; SHUFPS/SHUFPD splat, s, d; MULPS/MULPD m, d`
///
/// Requires `skip_nan` (since indexed `fmul` swaps operand order for 2-NaN payload selection)
/// and non-faulting `mul` (register or proven read-only memory).
#[allow(clippy::too_many_arguments)]
pub(super) fn try_fuse_splat_mul(
    a: &mut Asm,
    copy: Option<&I>,
    shuf: &I,
    mul: &I,
    mul_non_faulting: bool,
    ctx_mul: EmitCtx,
) -> bool {
    let is_f64 = match (shuf.mnemonic(), mul.mnemonic()) {
        (Shufps, Mulps) => false,
        (Shufpd, Mulpd) => true,
        _ => return false,
    };
    if shuf.op0_kind() != OpKind::Register
        || shuf.op1_kind() != OpKind::Register
        || !shuf.op0_register().is_xmm()
        || !shuf.op1_register().is_xmm()
        || mul.op0_kind() != OpKind::Register
        || mul.op0_register() != shuf.op0_register()
    {
        return false;
    }
    if mul.op1_kind() == OpKind::Memory && !mul_non_faulting {
        return false;
    }
    let dst_reg = shuf.op0_register();
    let dst_num = dst_reg.number();
    let Some(d) = xmm_host(dst_reg, ctx_mul.xmm_remap) else {
        return false;
    };
    let nan_live = (ctx_mul.nan_payload_live & (1u16 << dst_num)) != 0;
    if !(ctx_mul.fast_fp || ctx_mul.spec_fp || !nan_live) {
        return false;
    }
    let imm = shuf.immediate8() as u32;
    let lane = if is_f64 {
        match imm & 3 {
            0 => 0u32,
            3 => 1u32,
            _ => return false,
        }
    } else {
        match imm {
            0x00 => 0u32,
            0x55 => 1u32,
            0xaa => 2u32,
            0xff => 3u32,
            _ => return false,
        }
    };
    let src_reg = if let Some(c) = copy {
        if !matches!(c.mnemonic(), Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu)
            || c.op0_kind() != OpKind::Register
            || c.op1_kind() != OpKind::Register
            || c.op0_register() != dst_reg
            || !c.op1_register().is_xmm()
            || shuf.op1_register() != c.op1_register()
        {
            return false;
        }
        c.op1_register()
    } else {
        let s_reg = shuf.op1_register();
        let same_val = s_reg == dst_reg
            || ctx_mul.xmm_alias[dst_num] == s_reg.number() as u8
            || ctx_mul.xmm_alias[s_reg.number()] == dst_num as u8;
        if !same_val {
            return false;
        }
        s_reg
    };
    if mul.op1_kind() == OpKind::Register && mul.op1_register() == dst_reg {
        // `mulps d, d` squares the splatted lane — handle only distinct multiplier `m != d`.
        return false;
    }
    let s = if let Some(v) = xmm_host(src_reg, ctx_mul.xmm_remap) {
        v
    } else if ctx_mul.v14_spilled == Some(src_reg.number() as u8) {
        14
    } else {
        a.vldr_uimm(14, 17, off::xmm(src_reg.number()), 128);
        14
    };
    let m = match mul.op1_kind() {
        OpKind::Register => {
            let m_reg = mul.op1_register();
            if !m_reg.is_xmm() {
                return false;
            }
            if let Some(v) = xmm_host(m_reg, ctx_mul.xmm_remap) {
                v
            } else if m_reg == src_reg {
                s
            } else if ctx_mul.v14_spilled == Some(m_reg.number() as u8) && s != 14 {
                14
            } else {
                a.vldr_uimm(15, 17, off::xmm(m_reg.number()), 128);
                15
            }
        }
        OpKind::Memory => {
            let addr = mem_addr(a, mul, 128, ctx_mul);
            emit::emit_vload(a, 15, addr, 128, is_ordered_mem(mul, ctx_mul), ctx_mul);
            15
        }
        _ => return false,
    };
    debug_assert!(s < 16);
    if is_f64 {
        let h = lane & 1;
        a.emit(0x4fc0_9000 | (h << 11) | (s << 16) | (m << 5) | d); // fmul vd.2d, vm.2d, vs.d[h]
    } else {
        let h = (lane >> 1) & 1;
        let l = lane & 1;
        a.emit(0x4f80_9000 | (h << 11) | (l << 21) | (s << 16) | (m << 5) | d); // fmul vd.4s, vm.4s, vs.s[lane]
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tiny exact simulator for the ARM64 NEON lane-permutation instructions emitted by
    /// `emit_shufps` and `emit_pshufd`, verifying all 256 masks exhaustively.
    fn sim_neon_perm(words: &[u32], regs: &mut [[u32; 4]; 16]) {
        for &w in words {
            let rd = (w & 31) as usize;
            let rn = ((w >> 5) & 31) as usize;
            let rm = ((w >> 16) & 31) as usize;
            if (w & 0xffff_fc00) == 0x4ea0_0800 {
                // rev64 vd.4s, vn.4s
                let s = regs[rn];
                regs[rd] = [s[1], s[0], s[3], s[2]];
            } else if (w & 0xffe0_fc00) == 0x4ea0_1c00 && rn == rm {
                // mov vd.16b, vn.16b (orr)
                regs[rd] = regs[rn];
            } else if (w & 0xffe0_fc00) == 0x4e80_3800 {
                // zip1 vd.4s, vn.4s, vm.4s
                let a = regs[rn];
                let b = regs[rm];
                regs[rd] = [a[0], b[0], a[1], b[1]];
            } else if (w & 0xffe0_fc00) == 0x4e80_7800 {
                // zip2 vd.4s, vn.4s, vm.4s
                let a = regs[rn];
                let b = regs[rm];
                regs[rd] = [a[2], b[2], a[3], b[3]];
            } else if (w & 0xffe0_fc00) == 0x4e80_1800 {
                // uzp1 vd.4s, vn.4s, vm.4s
                let a = regs[rn];
                let b = regs[rm];
                regs[rd] = [a[0], a[2], b[0], b[2]];
            } else if (w & 0xffe0_fc00) == 0x4e80_5800 {
                // uzp2 vd.4s, vn.4s, vm.4s
                let a = regs[rn];
                let b = regs[rm];
                regs[rd] = [a[1], a[3], b[1], b[3]];
            } else if (w & 0xffe0_fc00) == 0x4e80_2800 {
                // trn1 vd.4s, vn.4s, vm.4s
                let a = regs[rn];
                let b = regs[rm];
                regs[rd] = [a[0], b[0], a[2], b[2]];
            } else if (w & 0xffe0_fc00) == 0x4e80_6800 {
                // trn2 vd.4s, vn.4s, vm.4s
                let a = regs[rn];
                let b = regs[rm];
                regs[rd] = [a[1], b[1], a[3], b[3]];
            } else if (w & 0xffe0_fc00) == 0x4ec0_5800 {
                // uzp2 vd.2d, vn.2d, vm.2d
                let a = regs[rn];
                let b = regs[rm];
                regs[rd] = [a[2], a[3], b[2], b[3]];
            } else if (w & 0xffe0_8400) == 0x6e00_0000 {
                // ext vd.16b, vn.16b, vm.16b, #imm4
                let imm4 = ((w >> 11) & 0xf) as usize;
                assert_eq!(imm4 % 4, 0);
                let shift = imm4 / 4;
                let mut cat = [0u32; 8];
                cat[..4].copy_from_slice(&regs[rn]);
                cat[4..].copy_from_slice(&regs[rm]);
                regs[rd].copy_from_slice(&cat[shift..shift + 4]);
            } else if (w & 0xffe0_fc00) == 0x4e00_0400 {
                // dup vd.4s / vd.2d, vn.lane
                let imm5 = (w >> 16) & 0x1f;
                let s = regs[rn];
                if (imm5 & 7) == 4 {
                    let idx = (imm5 >> 3) as usize;
                    regs[rd] = [s[idx]; 4];
                } else if (imm5 & 0xf) == 8 {
                    let idx = (imm5 >> 4) as usize;
                    regs[rd] = [s[idx * 2], s[idx * 2 + 1], s[idx * 2], s[idx * 2 + 1]];
                } else {
                    panic!("unexpected dup imm5={imm5:#x}");
                }
            } else if (w & 0xffe0_8400) == 0x6e00_0400 {
                // ins vd.lane[dst], vn.lane[src]
                let imm5 = (w >> 16) & 0x1f;
                let imm4 = (w >> 11) & 0xf;
                let s = regs[rn];
                if (imm5 & 7) == 4 {
                    let dst_l = (imm5 >> 3) as usize;
                    let src_l = (imm4 >> 2) as usize;
                    regs[rd][dst_l] = s[src_l];
                } else if (imm5 & 0xf) == 8 {
                    let dst_d = (imm5 >> 4) as usize;
                    let src_d = (imm4 >> 3) as usize;
                    regs[rd][dst_d * 2] = s[src_d * 2];
                    regs[rd][dst_d * 2 + 1] = s[src_d * 2 + 1];
                } else {
                    panic!("unexpected ins imm5={imm5:#x}");
                }
            } else {
                panic!("unexpected NEON word {w:#010x}");
            }
        }
    }

    #[test]
    fn exhaustive_shufps_all_256_masks() {
        let a0 = [0x1111_0000, 0x1111_0001, 0x1111_0002, 0x1111_0003];
        let b0 = [0x2222_0000, 0x2222_0001, 0x2222_0002, 0x2222_0003];
        for imm in 0..=255u32 {
            let l0 = (imm & 3) as usize;
            let l1 = ((imm >> 2) & 3) as usize;
            let l2 = ((imm >> 4) & 3) as usize;
            let l3 = ((imm >> 6) & 3) as usize;

            // Case 1: distinct d != s (in-place, must never touch v14!)
            let mut asm = Asm::default();
            emit_shufps(&mut asm, 2, 5, Some(2), false, imm, 2);
            assert!(asm.code.len() <= 4, "d!=s shufps {imm:#x} emitted {} insns", asm.code.len());
            let mut regs = [[0u32; 4]; 16];
            regs[2] = a0;
            regs[5] = b0;
            regs[14] = [0xdead_beef; 4];
            sim_neon_perm(&asm.code, &mut regs);
            assert_eq!(regs[2], [a0[l0], a0[l1], b0[l2], b0[l3]], "d!=s mask {imm:#x}");
            assert_eq!(regs[5], b0, "src clobbered on mask {imm:#x}");
            assert_eq!(regs[14], [0xdead_beef; 4], "v14 clobbered on d!=s mask {imm:#x}");

            // Case 2: same_val d == s
            let mut asm2 = Asm::default();
            emit_shufps(&mut asm2, 3, 3, Some(3), true, imm, 3);
            let mut regs2 = [[0u32; 4]; 16];
            regs2[3] = a0;
            sim_neon_perm(&asm2.code, &mut regs2);
            assert_eq!(regs2[3], [a0[l0], a0[l1], a0[l2], a0[l3]], "d==s mask {imm:#x}");

            // Case 3: same_val alias (d != s, same value)
            let mut asm3 = Asm::default();
            emit_shufps(&mut asm3, 4, 3, Some(4), true, imm, 4);
            let mut regs3 = [[0u32; 4]; 16];
            regs3[3] = a0;
            regs3[4] = a0;
            sim_neon_perm(&asm3.code, &mut regs3);
            assert_eq!(regs3[4], [a0[l0], a0[l1], a0[l2], a0[l3]], "alias mask {imm:#x}");
        }
    }

    #[test]
    fn exhaustive_pshufd_all_256_masks() {
        let s0 = [0xaaaa_0000, 0xaaaa_0001, 0xaaaa_0002, 0xaaaa_0003];
        for imm in 0..=255u8 {
            let l0 = (imm & 3) as usize;
            let l1 = ((imm >> 2) & 3) as usize;
            let l2 = ((imm >> 4) & 3) as usize;
            let l3 = ((imm >> 6) & 3) as usize;
            let exp = [s0[l0], s0[l1], s0[l2], s0[l3]];

            // d != s
            let mut asm = Asm::default();
            emit_pshufd(&mut asm, 2, 7, imm);
            let mut regs = [[0u32; 4]; 16];
            regs[7] = s0;
            sim_neon_perm(&asm.code, &mut regs);
            assert_eq!(regs[2], exp, "pshufd d!=s mask {imm:#x}");
            assert_eq!(regs[7], s0);

            // d == s
            let mut asm2 = Asm::default();
            emit_pshufd(&mut asm2, 7, 7, imm);
            let mut regs2 = [[0u32; 4]; 16];
            regs2[7] = s0;
            sim_neon_perm(&asm2.code, &mut regs2);
            assert_eq!(regs2[7], exp, "pshufd d==s mask {imm:#x}");
        }
    }

    #[test]
    fn v14_spilled_tracker_preserves_and_invalidates() {
        let mut st = None;
        update_v14_spilled(&mut st, &[STR_Q14_XMM15], false);
        assert_eq!(st, Some(15));
        // Preserved across GPR ops, FCMP, v0..v13 FP ops, guest Jcc, and non-v14 loads.
        update_v14_spilled(&mut st, &[0x1e2e_2060], false); // fcmp s3, s14
        assert_eq!(st, Some(15));
        update_v14_spilled(&mut st, &[0x5400_004c], true); // b.gt (guest Jcc)
        assert_eq!(st, Some(15));
        update_v14_spilled(&mut st, &[0x1e20_08c6], false); // fmul s6, s6, s0
        assert_eq!(st, Some(15));
        update_v14_spilled(&mut st, &[0xbd40_01e0], false); // ldr s0, [x15]
        assert_eq!(st, Some(15));
        // Invalidated by cold stub branch when !allow_local_cond_br.
        update_v14_spilled(&mut st, &[0x5400_0046], false); // b.vs cold
        assert_eq!(st, None);
        // Re-set via LDR q14, [x17, #0x1a0] -> Some(14), invalidated by writing v14.
        update_v14_spilled(&mut st, &[LDR_Q14_XMM14], false);
        assert_eq!(st, Some(14));
        update_v14_spilled(&mut st, &[0x1e20_08ce], false); // fmul s14, s6, s0
        assert_eq!(st, None);
        // Re-set via STR q14, [x17, #0x1b0], invalidated by store to [x17, #0x1b0] of s15.
        update_v14_spilled(&mut st, &[STR_Q14_XMM15], false);
        assert_eq!(st, Some(15));
        update_v14_spilled(&mut st, &[0xbd01_b22f], false); // str s15, [x17, #0x1b0]
        assert_eq!(st, None);
    }

    fn compile_x86(code: &[u8], strict_fp_nan: bool) -> (alloc::vec::Vec<u32>, usize) {
        let base = 0x1_4000_0000u64;
        let mut scratch = super::super::V2Scratch::default();
        let cfg = crate::CharmConfig {
            strict_fp_nan,
            single_thread: true,
            daz_active: false,
            ..crate::CharmConfig::default()
        };
        let mut read = |addr: u64, dst: &mut [u8]| -> usize {
            if addr < base || addr >= base + code.len() as u64 {
                return 0;
            }
            let off = (addr - base) as usize;
            let n = dst.len().min(code.len() - off);
            dst[..n].copy_from_slice(&code[off..off + n]);
            n
        };
        let meta = super::super::compile_trace_into_scratch(
            &mut scratch,
            base,
            cfg,
            false,
            &mut read,
            &mut |_| false,
            &mut |_| true,
            &mut |_| false,
            &mut |_| false,
        );
        (scratch.code.clone(), meta.cold_offset / 4)
    }

    #[test]
    fn wave10_spilled_chain_and_v14_cache_forwarding() {
        // Use all 16 XMMs so xmm_remap stays [0xff, 0xff], then run a spilled xmm15 chain:
        //   cvtsi2ss xmm6, eax       ; xmm6 upper 96 bits zero
        //   movaps   xmm15, xmm6     ; spilled dst, src has zero upper lanes
        //   subss    xmm15, xmm2
        //   mulss    xmm15, xmm11
        //   addss    xmm15, xmm1     ; single str q14, [x17, #0x1b0]
        //   ucomiss  xmm3, xmm15     ; reads s14 directly (NO ldr q15!)
        //   movaps   xmm0, [rsp+0xd0]; one-way cold trap preserves v14_spilled!
        //   mulss    xmm0, xmm15     ; reads s14 directly (NO ldr q15!)
        //   ret
        let mut code = alloc::vec::Vec::new();
        // Touch xmm0..xmm14 briefly so no host reg is free for xmm_remap
        for r in 0..14u8 {
            // addss xmm_r, xmm0 (keeps all 14 resident XMMs used)
            if r < 8 {
                code.extend_from_slice(&[0xf3, 0x0f, 0x58, 0xc0 | (r << 3)]);
            } else {
                code.extend_from_slice(&[0xf3, 0x44, 0x0f, 0x58, 0xc0 | ((r - 8) << 3)]);
            }
        }
        code.extend_from_slice(&[
            0x0f, 0x57, 0xf6, // xorps xmm6, xmm6
            0xf3, 0x0f, 0x2a, 0xf0, // cvtsi2ss xmm6, eax
            0x44, 0x0f, 0x28, 0xfe, // movaps xmm15, xmm6
            0xf3, 0x44, 0x0f, 0x5c, 0xfa, // subss xmm15, xmm2
            0xf3, 0x45, 0x0f, 0x59, 0xfb, // mulss xmm15, xmm11
            0xf3, 0x44, 0x0f, 0x58, 0xf9, // addss xmm15, xmm1
            0x41, 0x0f, 0x2e, 0xdf, // ucomiss xmm3, xmm15
            0x0f, 0x28, 0x84, 0x24, 0xd0, 0x00, 0x00, 0x00, // movaps xmm0, [rsp+0xd0]
            0xf3, 0x41, 0x0f, 0x59, 0xc7, // mulss xmm0, xmm15
            0xc3, // ret
        ]);
        let (words, _) = compile_x86(&code, false);
        let str_q14_15 = words.iter().filter(|&&w| w == STR_Q14_XMM15).count();
        assert_eq!(str_q14_15, 1, "chain should emit exactly 1 store to xmm15");
        let ldr_q15_15 = 0x3dc0_022f | (((off::xmm(15) >> 4) as u32) << 10);
        assert!(
            !words.contains(&ldr_q15_15) && !words.contains(&LDR_Q14_XMM15),
            "v14_spilled cache must eliminate all xmm15 reloads after store"
        );
        // fcmp s3, s14 = 0x1e2e_2060
        assert!(words.contains(&0x1e2e_2060), "expected fcmp s3, s14");
    }

    #[test]
    fn wave10_fast_vs_strict_fp_fusions() {
        // 1. xorps xmm1, xmm1; sqrtss xmm1, xmm0; ret
        let sqrt_code = [
            0x0f, 0x57, 0xc9, // xorps xmm1, xmm1
            0xf3, 0x0f, 0x51, 0xc8, // sqrtss xmm1, xmm0
            0xc3, // ret
        ];
        let (fast, _) = compile_x86(&sqrt_code, false);
        let (strict, _) = compile_x86(&sqrt_code, true);
        let eor_v1 = 0x6e21_1c21u32;
        assert!(!fast.contains(&eor_v1), "fast_fp must elide xorps before sqrtss");
        assert!(strict.contains(&eor_v1), "strict_fp_nan must preserve NaN check when payload live");

        // 2. shufps xmm0, xmm0, 0x00; mulps xmm0, xmm1; ret -> indexed fmul v0.4s, v1.4s, v0.s[0]
        let splat_mul = [
            0x0f, 0xc6, 0xc0, 0x00, // shufps xmm0, xmm0, 0
            0x0f, 0x59, 0xc1, // mulps xmm0, xmm1
            0xc3, // ret
        ];
        let (fast_m, _) = compile_x86(&splat_mul, false);
        let (strict_m, _) = compile_x86(&splat_mul, true);
        let indexed_fmul = 0x4f80_9000 | (0 << 16) | (1 << 5) | 0; // fmul v0.4s, v1.4s, v0.s[0]
        assert!(fast_m.contains(&indexed_fmul), "fast_fp should emit indexed fmul");
        assert!(!strict_m.contains(&indexed_fmul), "strict_fp_nan must not reorder NaN inputs");

        // 3. movaps xmm1, xmm0; cmpltps xmm1, xmm2; movdqa xmm3, xmm4; pcmpgtd xmm3, xmm5; ret
        let cmp3 = [
            0x0f, 0x28, 0xc8, // movaps xmm1, xmm0
            0x0f, 0xc2, 0xca, 0x01, // cmpltps xmm1, xmm2
            0x66, 0x0f, 0x6f, 0xdc, // movdqa xmm3, xmm4
            0x66, 0x0f, 0x66, 0xdd, // pcmpgtd xmm3, xmm5
            0xc3,
        ];
        let (w3, _) = compile_x86(&cmp3, true);
        assert!(w3.contains(&(0x6ea0_e400 | (0 << 16) | (2 << 5) | 1)), "3-addr fcmgt v1, v2, v0");
        assert!(w3.contains(&(0x4ea0_3400 | (5 << 16) | (4 << 5) | 3)), "3-addr cmgt v3, v4, v5");
        assert!(!w3.contains(&(0x4ea0_1c00 | (0 << 16) | (0 << 5) | 1)), "no mov v1, v0");
        assert!(!w3.contains(&(0x4ea0_1c00 | (4 << 16) | (4 << 5) | 3)), "no mov v3, v4");

        // 4. movlhps xmm1, xmm2; shufps xmm1, xmm2, 0xe2; ret
        let lane1 = [
            0x0f, 0x16, 0xca, // movlhps xmm1, xmm2
            0x0f, 0xc6, 0xca, 0xe2, // shufps xmm1, xmm2, 0xe2
            0xc3,
        ];
        let (w4, _) = compile_x86(&lane1, true);
        assert!(w4.contains(&(0x6e0c_0400 | (1 << 5) | 1)));
        assert!(w4.contains(&(0x6e04_0400 | (2 << 5) | 1)));
        assert!(w4.contains(&(0x6e18_4400 | (2 << 5) | 1)));

        // 5. cvttps2dq xmm0, xmm1; cvttss2si eax, xmm2; ret
        let cvt = [
            0xf3, 0x0f, 0x5b, 0xc1, // cvttps2dq xmm0, xmm1
            0xf3, 0x0f, 0x2c, 0xc2, // cvttss2si eax, xmm2
            0xc3,
        ];
        let (w5, hot5) = compile_x86(&cvt, true);
        assert!(w5[..hot5].contains(&0x4f04_640e), "expected movi v14.4s, #0x80, lsl #24");
        assert!(w5[..hot5].contains(&0x6eef_1dc0), "expected bif v0.16b, v14.16b, v15.16b");
        assert!(w5[..hot5].contains(&(0x1e20_2000 | (2 << 16) | (2 << 5))), "expected fcmp s2, s2");
        assert!(!w5[..hot5].iter().any(|&w| (w & 0x7f00_0000) == 0x3400_0000), "no hot cbz on 0.0f");

        // 6. xorps xmm0, xmm0; ucomiss xmm1, xmm0; pxor xmm2, xmm2; pcmpgtd xmm2, xmm3; ret
        let zero_cmp = [
            0x0f, 0x57, 0xc0, // xorps xmm0, xmm0
            0x0f, 0x2e, 0xc8, // ucomiss xmm1, xmm0
            0x66, 0x0f, 0xef, 0xd2, // pxor xmm2, xmm2
            0x66, 0x0f, 0x66, 0xd3, // pcmpgtd xmm2, xmm3
            0xc3,
        ];
        let (w6, _) = compile_x86(&zero_cmp, true);
        assert!(w6.contains(&(0x1e20_2008 | (1 << 5))), "expected fcmp s1, #0.0");
        assert!(w6.contains(&(0x4ea0_a800 | (3 << 5) | 2)), "expected cmlt v2.4s, v3.4s, #0");

        // 7. movmskps eax, xmm0; test eax, eax; je loop_back (with dead flags after je)
        let movmsk_loop = [
            0x48, 0x83, 0xc1, 0x01, // add rcx, 1 (kills flags after je!)
            0x0f, 0x50, 0xc0, // movmskps eax, xmm0
            0x85, 0xc0, // test eax, eax
            0x74, 0xf5, // je 0 (back to add rcx, 1)
            0x48, 0x83, 0xc1, 0x01, // add rcx, 1 (kills flags on fallthrough)
            0xc3,
        ];
        let (w7, _) = compile_x86(&movmsk_loop, true);
        assert!(w7.contains(&0xf201_013f), "expected tst x9, #0x8000000080000000");
        assert!(!w7.iter().any(|&w| (w & 0xffff_fc00) == 0x6f21_0400), "must not emit serial ushr");
    }

    #[test]
    fn wave10_review_regression_guards() {
        // Finding #1: SCVTF / UCVTF / FMOV(GPR->FP) writing v14 and STUR to [x17] MUST invalidate
        // `v14_spilled`, while true FP->GPR ops (FMOV w/x<-s/d, FCVTZS/FCVTNS) and LDUR [x17] preserve it.
        for &clobber in &[
            0x1e22_000eu32, // scvtf s14, w0
            0x9e62_000eu32, // scvtf d14, x0
            0x1e23_000eu32, // ucvtf s14, w0
            0x1e27_00ceu32, // fmov s14, w6
            0x9e67_00ceu32, // fmov d14, x6
            0xf801_0226u32, // stur x6, [x17, #0x10]
        ] {
            let mut st = Some(14);
            update_v14_spilled(&mut st, &[clobber], false);
            assert_eq!(st, None, "word {clobber:#010x} must invalidate v14_spilled");
        }
        for &preserve in &[
            0x1e26_000eu32, // fmov w14, s0
            0x9e66_000eu32, // fmov x14, d0
            0x1e38_000eu32, // fcvtzs w14, s0
            0x9e60_000eu32, // fcvtns x14, d0
            0xf841_0226u32, // ldur x6, [x17, #0x10]
        ] {
            let mut st = Some(15);
            update_v14_spilled(&mut st, &[preserve], false);
            assert_eq!(st, Some(15), "word {preserve:#010x} must preserve v14_spilled");
        }

        // Finding #1 end-to-end trace: spilled xmm14 -> cvtsi2ss xmm0, eax (emits scvtf s14, w8)
        // -> ucomiss xmm3, xmm14 MUST reload xmm14 instead of reading clobbered s14!
        let mut t1 = alloc::vec::Vec::new();
        for r in 0..14u8 {
            if r < 8 {
                t1.extend_from_slice(&[0xf3, 0x0f, 0x58, 0xc0 | (r << 3)]);
            } else {
                t1.extend_from_slice(&[0xf3, 0x44, 0x0f, 0x58, 0xc0 | ((r - 8) << 3)]);
            }
        }
        t1.extend_from_slice(&[
            0x45, 0x0f, 0x28, 0xf7, // movaps xmm14, xmm15 (loads xmm15 into q14, stores xmm14 -> v14_spilled=Some(14))
            0xf3, 0x0f, 0x2a, 0xc0, // cvtsi2ss xmm0, eax (upper 96 live -> scvtf s14, w8; mov v0.s[0], v14.s[0])
            0x41, 0x0f, 0x2e, 0xde, // ucomiss xmm3, xmm14 (MUST reload xmm14!)
            0xc3,
        ]);
        let (w_t1, hot_t1) = compile_x86(&t1, false);
        assert!(
            !w_t1[..hot_t1].contains(&0x1e2e_2060),
            "ucomiss xmm3, xmm14 must NOT read clobbered s14 after scvtf s14"
        );

        // Finding #2: `movq xmm14, xmm15` when `v14_spilled == Some(15)` MUST emit `fmov d14, d14`
        // to zero upper 64 bits before storing 128-bit `q14` to `xmm14`!
        let mut t2 = alloc::vec::Vec::new();
        for r in 0..14u8 {
            if r < 8 {
                t2.extend_from_slice(&[0xf3, 0x0f, 0x58, 0xc0 | (r << 3)]);
            } else {
                t2.extend_from_slice(&[0xf3, 0x44, 0x0f, 0x58, 0xc0 | ((r - 8) << 3)]);
            }
        }
        t2.extend_from_slice(&[
            0x44, 0x0f, 0x28, 0xf8, // movaps xmm15, xmm0 -> str q0 -> wait: use spilled chain to set v14_spilled=Some(15)
            0x0f, 0x57, 0xf6, // xorps xmm6, xmm6
            0x44, 0x0f, 0x28, 0xfe, // movaps xmm15, xmm6
            0xf3, 0x44, 0x0f, 0x5c, 0xfa, // subss xmm15, xmm2 -> str q14, [x17, #0x1b0] (v14_spilled=Some(15))
            0xf3, 0x45, 0x0f, 0x7e, 0xf7, // movq xmm14, xmm15 (hits v14_spilled=Some(15)!)
            0xc3,
        ]);
        let (w_t2, hot_t2) = compile_x86(&t2, false);
        assert!(
            w_t2[..hot_t2].contains(&0x1e60_41ce),
            "movq xmm14, xmm15 must emit fmov d14, d14 to zero upper 64 bits"
        );

        // Finding #3: `spec_fp_start` / `spec_fp_end` clobber `v14`; spilled xmm15 read afterwards
        // MUST reload from `[x17, #0x1b0]` instead of reading stale `s14`.
        let mut t3 = alloc::vec::Vec::new();
        for r in 0..14u8 {
            if r < 8 {
                t3.extend_from_slice(&[0xf3, 0x0f, 0x58, 0xc0 | (r << 3)]);
            } else {
                t3.extend_from_slice(&[0xf3, 0x44, 0x0f, 0x58, 0xc0 | ((r - 8) << 3)]);
            }
        }
        t3.extend_from_slice(&[
            0x45, 0x0f, 0x28, 0xff, // movaps xmm15, xmm15 (loads/stores q14 -> v14_spilled=Some(15))
            0x0f, 0x59, 0xc1, // mulps xmm0, xmm1 (spec_fp window start!)
            0x0f, 0x58, 0xc2, // addps xmm0, xmm2
            0x0f, 0x59, 0xc3, // mulps xmm0, xmm3
            0x0f, 0x58, 0xc4, // addps xmm0, xmm4 (spec_fp window end -> emit_fp_nan_checks clobbers v14!)
            0x41, 0x0f, 0x2e, 0xdf, // ucomiss xmm3, xmm15 (MUST reload xmm15!)
            0xc3,
        ]);
        let (w_t3, hot_t3) = compile_x86(&t3, true);
        assert!(
            !w_t3[..hot_t3].contains(&0x1e2e_2060),
            "ucomiss xmm3, xmm15 after spec_fp_end must NOT read clobbered s14"
        );

        // Finding #4: Dead `movaps` elision MUST NOT fire when `d` or `s` is spilled (xmm14/xmm15),
        // AND when host-mapped with dead upper 96 bits `shufps` must read `s` (not stale `d`).
        let mut t4 = alloc::vec::Vec::new();
        for r in 0..14u8 {
            if r < 8 {
                t4.extend_from_slice(&[0xf3, 0x0f, 0x58, 0xc0 | (r << 3)]);
            } else {
                t4.extend_from_slice(&[0xf3, 0x44, 0x0f, 0x58, 0xc0 | ((r - 8) << 3)]);
            }
        }
        t4.extend_from_slice(&[
            0x45, 0x0f, 0x28, 0xf7, // movaps xmm14, xmm15 (BOTH spilled!)
            0xf3, 0x0f, 0x58, 0xd3, // addss xmm2, xmm3
            0x45, 0x0f, 0xc6, 0xf7, 0x00, // shufps xmm14, xmm15, 0x00
            0xc3,
        ]);
        let (w_t4, hot_t4) = compile_x86(&t4, false);
        assert!(
            w_t4[..hot_t4].contains(&STR_Q14_XMM14),
            "spilled movaps xmm14, xmm15 must NOT be elided"
        );
        // Host-mapped elided copy + dead upper-96 shufps $0x55 must read v8.s[1] (NOT stale v11.s[1])!
        let t4_host = [
            0x45, 0x0f, 0x28, 0xd8, // movaps xmm11, xmm8
            0xf3, 0x45, 0x0f, 0x58, 0xd1, // addss xmm10, xmm9
            0x45, 0x0f, 0xc6, 0xd8, 0x55, // shufps xmm11, xmm8, 0x55
            0xf3, 0x44, 0x0f, 0x11, 0x1f, // movss [rdi], xmm11 (only reads lane 0 -> upper 96 dead? Wait: can_fault -> use ucomiss+overwrite!)
            0xc3,
        ];
        let _ = compile_x86(&t4_host, false);
        let t4_dead96 = [
            0x45, 0x0f, 0x28, 0xd8, // movaps xmm11, xmm8
            0xf3, 0x45, 0x0f, 0x58, 0xd1, // addss xmm10, xmm9
            0x45, 0x0f, 0xc6, 0xd8, 0x55, // shufps xmm11, xmm8, 0x55
            0x41, 0x0f, 0x2e, 0xc3, // ucomiss xmm0, xmm11 (reads only lane 0!)
            0x45, 0x0f, 0x57, 0xdb, // xorps xmm11, xmm11 (kills upper 96 of xmm11!)
            0xc3,
        ];
        let (w_t4d, hot_t4d) = compile_x86(&t4_dead96, false);
        // Must read v8.s[1] (mov s11, v8.s[1] = 0x5e0c_050b or dup v11.4s, v8.s[1] = 0x4e0c_050b),
        // NEVER mov s11, v11.s[1] (0x5e0c_056b)!
        assert!(
            !w_t4d[..hot_t4d].contains(&0x5e0c_056b),
            "dead-upper-96 shufps after elided copy must NOT read stale dst lane"
        );
        assert!(
            w_t4d[..hot_t4d].contains(&0x5e0c_050b) || w_t4d[..hot_t4d].contains(&0x4e0c_050b),
            "dead-upper-96 shufps after elided copy must read src lane v8.s[1]"
        );

        // Finding #5: `movmskps eax, xmm0; test ah, ah; je loop` MUST NOT fuse!
        let movmsk_ah = [
            0x48, 0x83, 0xc1, 0x01, // add rcx, 1
            0x0f, 0x50, 0xc0, // movmskps eax, xmm0
            0x84, 0xe4, // test ah, ah
            0x74, 0xf5, // je 0
            0x48, 0x83, 0xc1, 0x01, // add rcx, 1
            0xc3,
        ];
        let (w_ah, _) = compile_x86(&movmsk_ah, true);
        assert!(
            !w_ah.contains(&0xf201_013f),
            "movmskps eax + test ah, ah + je must NOT fuse into tst #0x8000000080000000"
        );

        // Finding #6: `loop_peel_len == 1` must unconditionally reset `v14_spilled` / `xmm_all_zero`
        // at the `peel_skip` join (even when `loop_peel_len == 1`).
        // Loop starts at 0 with `movaps xmm15, [rsp]` (`rsp_invariant = true` -> `loop_peel_len == 1`,
        // sets `v14_spilled = Some(15)`), followed by `add rcx, 1` (all-flag killer that preserves `v14`)
        // and `ucomiss xmm3, xmm15` (would wrongly emit `fcmp s3, s14` if `peel_skip` did not reset!).
        let mut peel1_spill = alloc::vec::Vec::new();
        peel1_spill.extend_from_slice(&[
            0x44, 0x0f, 0x28, 0x3c, 0x24, // 0: movaps xmm15, [rsp] (peeled len = 1!)
            0x48, 0x83, 0xc1, 0x01, // 5: add rcx, 1 (kills ALL flags; preserves v14!)
            0x41, 0x0f, 0x2e, 0xdf, // 9: ucomiss xmm3, xmm15 (must reload after peel_skip reset!)
        ]);
        for r in 0..14u8 {
            if r < 8 {
                peel1_spill.extend_from_slice(&[0xf3, 0x0f, 0x58, 0xc0 | (r << 3)]);
            } else {
                peel1_spill.extend_from_slice(&[0xf3, 0x44, 0x0f, 0x58, 0xc0 | ((r - 8) << 3)]);
            }
        }
        peel1_spill.extend_from_slice(&[
            0x48, 0x83, 0xf9, 0x08, // cmp rcx, 8
        ]);
        let rel = (0isize - (peel1_spill.len() as isize + 2)) as i8;
        peel1_spill.extend_from_slice(&[0x75, rel as u8, 0xeb, 0x20]); // jne 0; jmp +0x20 (no ret!)
        let (w_p1, hot_p1) = compile_x86(&peel1_spill, false);
        assert!(
            !w_p1[..hot_p1].contains(&0x1e2e_2060),
            "peel_skip join (loop_peel_len == 1) must reset v14_spilled before ucomiss xmm3, xmm15"
        );
    }
}
