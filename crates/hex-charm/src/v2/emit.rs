//! Direct AArch64 code generation for RUNE v2.
//!
//! Operates directly on the resident guest register file (`V2_GPRS` + `v0..v13`)
//! with six scratch GPRs (`x6, x7, x9, x10, x11, x12`) and two scratch vectors
//! (`v14, v15`), avoiding SPELL virtual-register indirection and `[sp]` spills.
use crate::alu;
use hex_spell::{
    arm64::{Asm, DMB_LD, DMB_ST, EQ, HI, HS, LO, LT, NE, ZR, encode_logical_imm},
    width,
};
use hex_state::{ExitKind, RAX, RCX, RDI, RDX, RSI, V2_GPRS, lazy_flags, offsets as off};
use iced_x86::{ConditionCode, Instruction as I, Mnemonic::*, OpKind, Register as Reg, RflagsBits as F};

pub(super) const T0: u32 = 6;
pub(super) const T1: u32 = 7;
pub(super) const T2: u32 = 9;
pub(super) const T3: u32 = 10;
const T4: u32 = 11; // Dedicated to IMG_ANCHOR (`x11`) throughout JIT code; only clobbered inside rare DIV slow path (reloaded before return).
const IMG_ANCHOR: u32 = 11;
pub(super) const EA: u32 = 12;

#[derive(Clone, Copy, Debug)]
pub(super) struct Nzcv {
    pub sub: bool,
    pub keeps_cf: bool,
    pub cf_only: bool,
    pub fp_cmp: bool,
}

impl Nzcv {
    #[inline]
    pub const fn int(sub: bool, keeps_cf: bool, cf_only: bool) -> Self {
        Self {
            sub,
            keeps_cf,
            cf_only,
            fp_cmp: false,
        }
    }
    #[inline]
    pub const fn fp() -> Self {
        Self {
            sub: false,
            keeps_cf: false,
            cf_only: false,
            fp_cmp: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EaCache {
    None,
    Const(u64),
    BaseDisp(u32, i64),
    BaseIdxDisp(u32, u32, u8, i64),
}

#[derive(Clone, Copy)]
pub(super) struct EmitCtx {
    pub order_memory: bool,
    pub order_stack: bool,
    pub use_lrcpc: bool,
    pub use_lrcpc2: bool,
    pub has_lse: bool,
    pub has_crc32: bool,
    pub has_crypto: bool,
    pub gs_is_x18: bool,
    pub fast_fp: bool,
    pub img_anchor: u64,
    pub ea: EaCache,
    pub rax_dead: bool,
    pub aligned16_mask: u16,
    pub nan_payload_live: u16,
    pub xmm_hi64_clobber_ok: u16,
    pub xmm_hi96_clobber_ok: u16,
    pub xmm_hi64_dead: u16,
    pub xmm_hi96_dead: u16,
    pub save_t0: bool,
    pub daz_active: bool,
    pub spec_fp: bool,
    pub xmm_remap: [u8; 2],
    pub xmm_alias: [u8; 16],
    pub zext_hi32_zero: u16,
    pub zext_hi56_zero: u16,
    pub zext_hi48_zero: u16,
    pub ea_extra: [(u32, Option<(u32, u32, u8)>); 2],
    pub ea_extra_ok: bool,
    pub lazy_clear: bool,
    pub fwd_rhs_reg: Option<u32>,
    pub unsigned_cmp_only: bool,
}

#[derive(Clone, Copy)]
pub(super) struct Outcome {
    pub handled: bool,
    pub nzcv: Option<Nzcv>,
    pub preserved_nzcv: bool,
    pub lazy_cleared: bool,
}

impl Outcome {
    pub const UNHANDLED: Self = Self {
        handled: false,
        nzcv: None,
        preserved_nzcv: false,
        lazy_cleared: false,
    };
    pub(super) fn keep() -> Self {
        Self {
            handled: true,
            nzcv: None,
            preserved_nzcv: true,
            lazy_cleared: false,
        }
    }
    pub(super) fn clobber() -> Self {
        Self {
            handled: true,
            nzcv: None,
            preserved_nzcv: false,
            lazy_cleared: false,
        }
    }
    pub(super) fn set(nzcv: Nzcv) -> Self {
        Self {
            handled: true,
            nzcv: Some(nzcv),
            preserved_nzcv: false,
            lazy_cleared: false,
        }
    }
    pub(super) fn with_lazy_cleared(mut self) -> Self {
        self.lazy_cleared = true;
        self
    }
}

#[inline(always)]
pub(super) fn gpr(r: Reg) -> u32 {
    V2_GPRS[r.full_register().number()] as u32
}

#[inline(always)]
pub(super) fn is_high_byte(r: Reg) -> bool {
    matches!(r, Reg::AH | Reg::BH | Reg::CH | Reg::DH)
}

#[derive(Clone, Copy)]
pub(super) enum Addr {
    UImm12 { base: u32, off: usize },
    SImm9 { base: u32, simm9: i32 },
    Reg { base: u32, index: u32, opt: u32, scaled: bool },
    Base(u32),
}

fn emit_add_disp_w(a: &mut Asm, d: u32, base: u32, disp: i64, w: u32) {
    let d32 = if w == 32 { disp as i32 as i64 } else { disp };
    if d32 == 0 {
        if w == 32 {
            a.op(0x2a00_0000, d, ZR, base); // mov w_d, w_base (zero-extends!)
        } else {
            a.mov(d, base);
        }
    } else if (0..4096).contains(&d32) {
        a.add_imm(d, base, d32 as u32, false, w, false);
    } else if (-4095..0).contains(&d32) {
        a.sub_imm(d, base, (-d32) as u32, false, w, false);
    } else if d32 > 0 && (d32 & 0xfff) == 0 && (d32 >> 12) < 4096 {
        a.add_imm(d, base, (d32 >> 12) as u32, true, w, false);
    } else if d32 < 0 && ((-d32) & 0xfff) == 0 && ((-d32) >> 12) < 4096 {
        a.sub_imm(d, base, ((-d32) >> 12) as u32, true, w, false);
    } else if (0..0x100_0000).contains(&d32) {
        a.add_imm(d, base, (d32 >> 12) as u32, true, w, false);
        a.add_imm(d, d, (d32 & 0xfff) as u32, false, w, false);
    } else if (-0xff_ffff..0).contains(&d32) {
        let neg = -d32;
        a.sub_imm(d, base, (neg >> 12) as u32, true, w, false);
        a.sub_imm(d, d, (neg & 0xfff) as u32, false, w, false);
    } else {
        let tmp = if d == EA { T3 } else { EA };
        a.imm(tmp, if w == 32 { (disp as u32) as u64 } else { disp as u64 });
        a.op(if w == 32 { 0x0b00_0000 } else { 0x8b00_0000 }, d, base, tmp);
    }
}

fn emit_add_disp(a: &mut Asm, d: u32, base: u32, disp: i64) {
    emit_add_disp_w(a, d, base, disp, 64);
}

#[inline(always)]
fn imm_words(val: u64) -> usize {
    if val == 0 {
        return 1;
    }
    let nz = (0..4u32).filter(|&k| ((val >> (k * 16)) & 0xffff) != 0).count();
    let nff = (0..4u32)
        .filter(|&k| ((val >> (k * 16)) & 0xffff) != 0xffff)
        .count();
    nz.min(nff).max(1)
}

/// Materialize `val` into `dst`, using the resident `IMG_ANCHOR` (`x11`) register to cut
/// 3-4 word 64-bit executable/data addresses within ±16 MiB down to 1-2 instructions.
#[inline(always)]
pub(super) fn emit_const_anchor(a: &mut Asm, dst: u32, val: u64, img_anchor: u64) {
    if img_anchor != 0 {
        let page = val & !0xfff;
        let lo = (val & 0xfff) as u32;
        let pdiff = (page as i64).wrapping_sub(img_anchor as i64);
        if pdiff >= -(4095i64 << 12) && pdiff <= (4095i64 << 12) {
            let anchor_words = if pdiff == 0 || lo == 0 { 1 } else { 2 };
            if anchor_words < imm_words(val) {
                if pdiff == 0 {
                    if lo == 0 {
                        a.mov(dst, IMG_ANCHOR);
                    } else {
                        a.add_imm(dst, IMG_ANCHOR, lo, false, 64, false);
                    }
                    return;
                }
                if pdiff > 0 {
                    a.add_imm(dst, IMG_ANCHOR, (pdiff >> 12) as u32, true, 64, false);
                } else {
                    a.sub_imm(dst, IMG_ANCHOR, ((-pdiff) >> 12) as u32, true, 64, false);
                }
                if lo != 0 {
                    a.add_imm(dst, dst, lo, false, 64, false);
                }
                return;
            }
        }
    }
    a.imm(dst, val);
}

#[inline]
pub(super) fn rip_rel_page_base(
    disp_u64: u64,
    access_w: u32,
    force_base: bool,
    img_anchor: u64,
) -> Option<(u64, usize)> {
    if force_base || img_anchor == 0 || access_w == 0 {
        return None;
    }
    let bytes = (access_w / 8) as usize;
    let page = disp_u64 & !0xfff;
    let lo = (disp_u64 & 0xfff) as usize;
    if lo % bytes != 0 || lo / bytes >= 4096 {
        return None;
    }
    let pdiff = (page as i64).wrapping_sub(img_anchor as i64);
    if pdiff >= -(4095i64 << 12) && pdiff <= (4095i64 << 12) {
        Some((page, lo))
    } else {
        None
    }
}

pub(super) fn emit_const_from_ea(a: &mut Asm, dst: u32, prev: u64, val: u64, img_anchor: u64) {
    if prev == val {
        a.mov(dst, EA);
        return;
    }
    let delta = val.wrapping_sub(prev) as i64;
    if (0..4096).contains(&delta) {
        a.add_imm(dst, EA, delta as u32, false, 64, false);
        return;
    }
    if (-4095..0).contains(&delta) {
        a.sub_imm(dst, EA, (-delta) as u32, false, 64, false);
        return;
    }
    if delta > 0 && (delta & 0xfff) == 0 && (delta >> 12) < 4096 {
        a.add_imm(dst, EA, (delta >> 12) as u32, true, 64, false);
        return;
    }
    if delta < 0 && ((-delta) & 0xfff) == 0 && ((-delta) >> 12) < 4096 {
        a.sub_imm(dst, EA, ((-delta) >> 12) as u32, true, 64, false);
        return;
    }
    emit_const_anchor(a, dst, val, img_anchor);
}

fn emit_const_from_prev(a: &mut Asm, dst: u32, prev: u64, val: u64, img_anchor: u64) {
    if prev == val {
        return;
    }
    let delta = val.wrapping_sub(prev) as i64;
    if (0..4096).contains(&delta) {
        a.add_imm(dst, dst, delta as u32, false, 64, false);
        return;
    }
    if (-4095..0).contains(&delta) {
        a.sub_imm(dst, dst, (-delta) as u32, false, 64, false);
        return;
    }
    if delta > 0 && (delta & 0xfff) == 0 && (delta >> 12) < 4096 {
        a.add_imm(dst, dst, (delta >> 12) as u32, true, 64, false);
        return;
    }
    if delta < 0 && ((-delta) & 0xfff) == 0 && ((-delta) >> 12) < 4096 {
        a.sub_imm(dst, dst, ((-delta) >> 12) as u32, true, 64, false);
        return;
    }
    let diff = prev ^ val;
    let changed = (0..4).filter(|&c| ((diff >> (c * 16)) & 0xffff) != 0).count();
    let anchor_cost = if img_anchor != 0
        && imm_words(val) >= 3
        && (((val & !0xfff) as i64).wrapping_sub(img_anchor as i64)).unsigned_abs()
            <= (4095u64 << 12)
    {
        if (val & 0xfff) == 0 { 1 } else { 2 }
    } else {
        imm_words(val)
    };
    if changed < anchor_cost {
        for c in 0..4u32 {
            if ((diff >> (c * 16)) & 0xffff) != 0 {
                let chunk = ((val >> (c * 16)) & 0xffff) as u32;
                a.emit(0xf2800000 | (c << 21) | (chunk << 5) | dst); // movk dst, #chunk, lsl #(c*16)
            }
        }
        return;
    }
    emit_const_anchor(a, dst, val, img_anchor);
}

#[inline]
fn match_base_idx(pb: u32, pidx: u32, pshift: u8, b: u32, idx: u32, shift: u8) -> bool {
    pshift == shift && ((pb == b && pidx == idx) || (shift == 0 && pb == idx && pidx == b))
}

#[inline]
fn find_ea_base_idx(ctx: EmitCtx, b: u32, idx: u32, shift: u8) -> Option<u32> {
    if let EaCache::BaseIdxDisp(pb, pidx, pshift, 0) = ctx.ea
        && match_base_idx(pb, pidx, pshift, b, idx, shift)
    {
        return Some(EA);
    }
    if ctx.ea_extra_ok {
        for &(reg, entry) in &ctx.ea_extra {
            if let Some((pb, pidx, pshift)) = entry
                && match_base_idx(pb, pidx, pshift, b, idx, shift)
            {
                return Some(reg);
            }
        }
    }
    None
}

pub(super) fn mem_addr(a: &mut Asm, i: &I, access_w: u32, ctx: EmitCtx) -> Addr {
    let seg = i.segment_prefix();
    let base = i.memory_base();
    let index = i.memory_index();
    let disp_u64 = i.memory_displacement64();
    let disp = disp_u64 as i64;
    let bytes = (access_w / 8) as usize;
    let addr32 = !i.is_ip_rel_memory_operand()
        && (base.is_gpr32()
            || index.is_gpr32()
            || (base == Reg::None && index == Reg::None && i.memory_displ_size() == 4));

    let force_base = ctx.use_lrcpc && access_w <= 64 && is_ordered_mem(i, ctx);
    if i.is_ip_rel_memory_operand() {
        if seg == Reg::None {
            // Reuse cached `EaCache::Const(prev)` with zero address instructions when `disp` is
            // directly reachable via UImm12/SImm9 offset from `EA`!
            if let EaCache::Const(prev) = ctx.ea {
                let delta = disp_u64.wrapping_sub(prev) as i64;
                if !force_base {
                    if delta == 0 {
                        return Addr::Base(EA);
                    }
                    if delta >= 0
                        && bytes > 0
                        && (delta as usize) % bytes == 0
                        && (delta as usize) / bytes < 4096
                    {
                        return Addr::UImm12 {
                            base: EA,
                            off: delta as usize,
                        };
                    }
                    if (-256..=255).contains(&delta) {
                        return Addr::SImm9 {
                            base: EA,
                            simm9: delta as i32,
                        };
                    }
                } else if ctx.use_lrcpc2 && (-256..=255).contains(&delta) {
                    return Addr::SImm9 {
                        base: EA,
                        simm9: delta as i32,
                    };
                }
            }
            if let Some((page, lo)) = rip_rel_page_base(disp_u64, access_w, force_base, ctx.img_anchor)
            {
                if ctx.ea != EaCache::Const(page) {
                    let pdiff = (page as i64).wrapping_sub(ctx.img_anchor as i64);
                    if pdiff == 0 {
                        a.mov(EA, IMG_ANCHOR);
                    } else if pdiff > 0 {
                        a.add_imm(EA, IMG_ANCHOR, (pdiff >> 12) as u32, true, 64, false);
                    } else {
                        a.sub_imm(EA, IMG_ANCHOR, ((-pdiff) >> 12) as u32, true, 64, false);
                    }
                }
                return Addr::UImm12 { base: EA, off: lo };
            }
            if let EaCache::Const(prev) = ctx.ea {
                emit_const_from_prev(a, EA, prev, disp_u64, ctx.img_anchor);
                return Addr::Base(EA);
            }
            emit_const_anchor(a, EA, disp_u64, ctx.img_anchor);
            return Addr::Base(EA);
        }
        emit_const_anchor(a, EA, disp_u64, ctx.img_anchor);
        add_segment(a, EA, seg, ctx);
        return Addr::Base(EA);
    }

    // Fast path: GS:[disp] on Windows ARM64EC uses x18 directly.
    if seg == Reg::GS && ctx.gs_is_x18 && !addr32 && base == Reg::None && index == Reg::None {
        if disp >= 0 && (disp as usize) % bytes == 0 && (disp as usize) / bytes < 4096 {
            return Addr::UImm12 {
                base: 18,
                off: disp as usize,
            };
        }
        if (-256..=255).contains(&disp) {
            return Addr::SImm9 {
                base: 18,
                simm9: disp as i32,
            };
        }
        emit_add_disp(a, EA, 18, disp);
        return Addr::Base(EA);
    }

    if seg == Reg::None && !addr32 {
        // [base + disp]
        if base.is_gpr64() && index == Reg::None {
            let b = gpr(base);
            if disp == 0 {
                return Addr::Base(b);
            }
            if !force_base {
                if disp >= 0 && (disp as usize) % bytes == 0 && (disp as usize) / bytes < 4096 {
                    return Addr::UImm12 {
                        base: b,
                        off: disp as usize,
                    };
                }
                if (-256..=255).contains(&disp) {
                    return Addr::SImm9 {
                        base: b,
                        simm9: disp as i32,
                    };
                }
            } else if ctx.use_lrcpc2 && (-256..=255).contains(&disp) {
                return Addr::SImm9 {
                    base: b,
                    simm9: disp as i32,
                };
            }
            if ctx.ea == EaCache::BaseDisp(b, disp) {
                return Addr::Base(EA);
            }
            if let EaCache::BaseDisp(pb, pdisp) = ctx.ea
                && pb == b
                && !(-4095..4096).contains(&disp)
            {
                let delta = disp.wrapping_sub(pdisp);
                if (0..4096).contains(&delta) {
                    a.add_imm(EA, EA, delta as u32, false, 64, false);
                    return Addr::Base(EA);
                }
                if (-4095..0).contains(&delta) {
                    a.sub_imm(EA, EA, (-delta) as u32, false, 64, false);
                    return Addr::Base(EA);
                }
            }
            emit_add_disp(a, EA, b, disp);
            return Addr::Base(EA);
        }
        // [base + index * scale]
        if base.is_gpr64() && index.is_gpr64() {
            let b = gpr(base);
            let idx = gpr(index);
            let scale = i.memory_index_scale() as usize;
            let shift = i.memory_index_scale().trailing_zeros();
            // If `base + index*scale` is ALREADY cached in EA/ea_extra, reuse `Addr::Base(reg)`
            // even for `disp == 0` (avoids shifted-register AGU overhead on Cortex-X1!).
            if !force_base
                && disp == 0
                && let Some(cached) = find_ea_base_idx(ctx, b, idx, shift as u8)
            {
                return Addr::Base(cached);
            }
            if !force_base && disp == 0 && (scale == 1 || scale == bytes) {
                return Addr::Reg {
                    base: b,
                    index: idx,
                    opt: 3, // LSL
                    scaled: scale != 1,
                };
            }
            if let EaCache::BaseIdxDisp(pb, pidx, pshift, pdisp) = ctx.ea
                && match_base_idx(pb, pidx, pshift, b, idx, shift as u8)
            {
                if force_base && !ctx.use_lrcpc2 {
                    let delta = disp.wrapping_sub(pdisp);
                    if delta == 0 {
                        return Addr::Base(EA);
                    }
                    if (0..4096).contains(&delta) {
                        a.add_imm(EA, EA, delta as u32, false, 64, false);
                        return Addr::Base(EA);
                    }
                    if (-4095..0).contains(&delta) {
                        a.sub_imm(EA, EA, (-delta) as u32, false, 64, false);
                        return Addr::Base(EA);
                    }
                } else if !force_base {
                    let delta = disp.wrapping_sub(pdisp);
                    if delta == 0 {
                        return Addr::Base(EA);
                    }
                    if delta >= 0
                        && (delta as usize) % bytes == 0
                        && (delta as usize) / bytes < 4096
                    {
                        return Addr::UImm12 {
                            base: EA,
                            off: delta as usize,
                        };
                    }
                    if (-256..=255).contains(&delta) {
                        return Addr::SImm9 {
                            base: EA,
                            simm9: delta as i32,
                        };
                    }
                }
            }
            let fits_disp = !force_base
                && (disp == 0
                    || (disp >= 0 && (disp as usize) % bytes == 0 && (disp as usize) / bytes < 4096)
                    || (-256..=255).contains(&disp));
            if fits_disp && ctx.ea_extra_ok {
                for &(reg, entry) in &ctx.ea_extra {
                    if let Some((pb, pidx, pshift)) = entry
                        && match_base_idx(pb, pidx, pshift, b, idx, shift as u8)
                    {
                        if disp == 0 {
                            return Addr::Base(reg);
                        }
                        if disp >= 0 && (disp as usize) % bytes == 0 && (disp as usize) / bytes < 4096 {
                            return Addr::UImm12 {
                                base: reg,
                                off: disp as usize,
                            };
                        }
                        return Addr::SImm9 {
                            base: reg,
                            simm9: disp as i32,
                        };
                    }
                }
            }
            // If primary `EA` (`x12`) already holds a different live `BaseIdx` and `ea_extra_ok`
            // allows using a free secondary slot (`x10` or `x9`), populate that slot instead of
            // thrashing `x12` across alternating parallel arrays (e.g. `int_simd_image`, `matmul`)!
            let dst_ea = if fits_disp
                && ctx.ea_extra_ok
                && matches!(ctx.ea, EaCache::BaseIdxDisp(_, _, _, 0))
            {
                ctx.ea_extra
                    .iter()
                    .find_map(|&(reg, entry)| entry.is_none().then_some(reg))
                    .unwrap_or(EA)
            } else {
                EA
            };
            a.op(0x8b000000 | (shift << 10), dst_ea, b, idx);
            if disp == 0 {
                return Addr::Base(dst_ea);
            }
            if !force_base {
                if disp >= 0 && (disp as usize) % bytes == 0 && (disp as usize) / bytes < 4096 {
                    return Addr::UImm12 {
                        base: dst_ea,
                        off: disp as usize,
                    };
                }
                if (-256..=255).contains(&disp) {
                    return Addr::SImm9 {
                        base: dst_ea,
                        simm9: disp as i32,
                    };
                }
                // Fold 12-bit scaled UImm12 out of large positive disp (e.g. `[r14+rax*8+0xE60890]`
                // -> `add x12, x12, #3680, lsl #12` + `ldr x8, [x12, #2192]`, saving 1 hot word!).
                if disp > 0 {
                    let lo = (disp as usize) & 0xfff;
                    let hi = (disp as u64) >> 12;
                    if hi > 0 && hi < 4096 && lo % bytes == 0 {
                        a.add_imm(EA, dst_ea, hi as u32, true, 64, false);
                        return Addr::UImm12 { base: EA, off: lo };
                    }
                }
            } else if ctx.use_lrcpc2 && (-256..=255).contains(&disp) {
                return Addr::SImm9 {
                    base: dst_ea,
                    simm9: disp as i32,
                };
            }
            emit_add_disp(a, EA, dst_ea, disp);
            return Addr::Base(EA);
        }
    }

    // General EA computation into EA (x12).
    if base.is_gpr() {
        let b = gpr(base);
        if disp == 0 {
            a.mov(EA, b);
        } else {
            emit_add_disp(a, EA, b, disp);
        }
    } else {
        a.imm(EA, disp_u64);
    }
    if index.is_gpr() {
        let idx = gpr(index);
        let shift = i.memory_index_scale().trailing_zeros();
        a.op(0x8b000000 | (shift << 10), EA, EA, idx);
    }
    if addr32 {
        a.bits(EA, EA, 0, 32);
    }
    if seg != Reg::None {
        add_segment(a, EA, seg, ctx);
    }
    Addr::Base(EA)
}

fn add_segment(a: &mut Asm, dst: u32, seg: Reg, ctx: EmitCtx) {
    match seg {
        Reg::GS if ctx.gs_is_x18 => a.add(dst, dst, 18),
        Reg::GS => {
            a.ldr_uimm(T3, 17, off::GS_BASE, 64);
            a.add(dst, dst, T3);
        }
        Reg::FS => {
            a.ldr_uimm(T3, 17, off::FS_BASE, 64);
            a.add(dst, dst, T3);
        }
        _ => {}
    }
}

#[inline(always)]
pub(super) fn is_ordered_mem(i: &I, ctx: EmitCtx) -> bool {
    ctx.order_memory && i.segment_prefix() != Reg::GS
}

pub(super) fn emit_load(a: &mut Asm, dst: u32, addr: Addr, w: u32, ordered: bool, ctx: EmitCtx) {
    if ordered && w <= 64 {
        if ctx.use_lrcpc2
            && let Addr::SImm9 { base, simm9 } = addr
        {
            a.ldapur(dst, base, simm9, w);
            return;
        }
        if ctx.use_lrcpc
            && let Addr::Base(b) | Addr::UImm12 { base: b, off: 0 } = addr
        {
            a.ldapr(dst, b, w);
            return;
        }
    }
    match addr {
        Addr::UImm12 { base, off } => a.ldr_uimm(dst, base, off, w),
        Addr::SImm9 { base, simm9 } => a.ldur(dst, base, simm9, w),
        Addr::Reg {
            base,
            index,
            opt,
            scaled,
        } => a.ldr_reg(dst, base, index, w, opt, scaled),
        Addr::Base(base) => a.ldr_uimm(dst, base, 0, w),
    }
    if ordered {
        a.emit(DMB_LD);
    }
}

pub(super) fn emit_load_signed(
    a: &mut Asm,
    dst: u32,
    addr: Addr,
    src_w: u32,
    dst_w: u32,
    ordered: bool,
    ctx: EmitCtx,
) {
    if ordered {
        if ctx.use_lrcpc2
            && matches!(
                (src_w, dst_w),
                (8, 32) | (8, 64) | (16, 32) | (16, 64) | (32, 64)
            )
            && let Addr::SImm9 { base, simm9 } = addr
        {
            a.ldapur_signed(dst, base, simm9, src_w, dst_w);
            return;
        }
        if ctx.use_lrcpc
            && let Addr::Base(b) | Addr::UImm12 { base: b, off: 0 } = addr
        {
            a.ldapr(dst, b, src_w);
            a.sext_to(dst, dst, src_w, dst_w);
            return;
        }
    }
    match addr {
        Addr::UImm12 { base, off } => a.ldr_signed_uimm(dst, base, off, src_w, dst_w),
        Addr::SImm9 { base, simm9 } => a.ldur_signed(dst, base, simm9, src_w, dst_w),
        Addr::Reg {
            base,
            index,
            opt,
            scaled,
        } => a.ldr_signed_reg(dst, base, index, src_w, dst_w, opt, scaled),
        Addr::Base(base) => a.ldr_signed_uimm(dst, base, 0, src_w, dst_w),
    }
    if ordered {
        a.emit(DMB_LD);
    }
}

pub(super) fn emit_store(a: &mut Asm, val: u32, addr: Addr, w: u32, ordered: bool, ctx: EmitCtx) {
    if ordered && w <= 64 {
        if ctx.use_lrcpc2
            && let Addr::SImm9 { base, simm9 } = addr
        {
            a.stlur(val, base, simm9, w);
            return;
        }
        if ctx.use_lrcpc
            && let Addr::Base(b) | Addr::UImm12 { base: b, off: 0 } = addr
        {
            a.stlr(val, b, w);
            return;
        }
    }
    if ordered {
        a.emit(DMB_ST);
    }
    match addr {
        Addr::UImm12 { base, off } => a.str_uimm(val, base, off, w),
        Addr::SImm9 { base, simm9 } => a.stur(val, base, simm9, w),
        Addr::Reg {
            base,
            index,
            opt,
            scaled,
        } => a.str_reg(val, base, index, w, opt, scaled),
        Addr::Base(base) => a.str_uimm(val, base, 0, w),
    }
}

pub(super) fn emit_vload(a: &mut Asm, v: u32, addr: Addr, w: u32, ordered: bool, ctx: EmitCtx) {
    if ordered && matches!(w, 32 | 64) {
        if ctx.use_lrcpc2
            && let Addr::SImm9 { base, simm9 } = addr
        {
            a.ldapur(T0, base, simm9, w);
            a.emit((if w == 32 { 0x1e270000 } else { 0x9e670000 }) | (T0 << 5) | v);
            return;
        }
        if ctx.use_lrcpc
            && let Addr::Base(b) | Addr::UImm12 { base: b, off: 0 } = addr
        {
            a.ldapr(T0, b, w);
            a.emit((if w == 32 { 0x1e270000 } else { 0x9e670000 }) | (T0 << 5) | v);
            return;
        }
    }
    match addr {
        Addr::UImm12 { base, off } => a.vldr_uimm(v, base, off, w),
        Addr::SImm9 { base, simm9 } => a.vldur(v, base, simm9, w),
        Addr::Reg {
            base,
            index,
            opt,
            scaled,
        } => a.vldr_reg(v, base, index, w, opt, scaled),
        Addr::Base(base) => a.vldr_uimm(v, base, 0, w),
    }
    if ordered {
        a.emit(DMB_LD);
    }
}

pub(super) fn emit_vstore(a: &mut Asm, v: u32, addr: Addr, w: u32, ordered: bool, ctx: EmitCtx) {
    if ordered && matches!(w, 32 | 64) {
        if ctx.use_lrcpc2
            && let Addr::SImm9 { base, simm9 } = addr
        {
            a.emit((if w == 32 { 0x1e260000 } else { 0x9e660000 }) | (v << 5) | T0);
            a.stlur(T0, base, simm9, w);
            return;
        }
        if ctx.use_lrcpc
            && let Addr::Base(b) | Addr::UImm12 { base: b, off: 0 } = addr
        {
            a.emit((if w == 32 { 0x1e260000 } else { 0x9e660000 }) | (v << 5) | T0);
            a.stlr(T0, b, w);
            return;
        }
    }
    if ordered {
        a.emit(DMB_ST);
    }
    match addr {
        Addr::UImm12 { base, off } => a.vstr_uimm(v, base, off, w),
        Addr::SImm9 { base, simm9 } => a.vstur(v, base, simm9, w),
        Addr::Reg {
            base,
            index,
            opt,
            scaled,
        } => a.vstr_reg(v, base, index, w, opt, scaled),
        Addr::Base(base) => a.vstr_uimm(v, base, 0, w),
    }
}

#[inline(always)]
pub(super) fn read_gpr_zext(a: &mut Asm, r: Reg, w: u32, tmp: u32) -> u32 {
    let h = gpr(r);
    match w {
        64 => h,
        32 => h, // Callers using 32-bit W-ops read low 32 bits directly.
        16 => {
            a.bits(tmp, h, 0, 16);
            tmp
        }
        8 => {
            a.bits(tmp, h, if is_high_byte(r) { 8 } else { 0 }, 8);
            tmp
        }
        _ => unreachable!(),
    }
}

fn write_gpr(a: &mut Asm, r: Reg, w: u32, val: u32) {
    let h = gpr(r);
    match w {
        64 => a.mov(h, val),
        32 => a.op(0x2a000000, h, ZR, val), // mov w_h, w_val (zero-extends!)
        16 => a.insert(h, val, 0, 16),
        8 => a.insert(h, val, if is_high_byte(r) { 8 } else { 0 }, 8),
        _ => unreachable!(),
    }
}

/// Flush any pending Global Lazy Flag op from `[x16, #-0x80..-0x68]` into `GuestState.rflags`.
/// Preserves all guest GPRs, `T0` (`x6`), `T1` (`x7`), `x11` (`IMG_ANCHOR`), `x16`, `x17`, `x30`, `sp`, and `v0..v15`.
/// Clobbers `T2` (`x9`), `T3` (`x10`), `EA` (`x12`), and `NZCV`.
pub(super) fn emit_flush_lazy(a: &mut Asm) {
    a.ldur(T2, 16, lazy_flags::OP_OFF, 64);
    let skip = a.cbz(T2, 64);
    a.stur(30, 16, lazy_flags::LR_TMP_OFF, 64);
    a.ldur(T3, 16, lazy_flags::FN_OFF, 64);
    a.emit(0xd63f0140); // blr x10 (hex_v2_flush_flags)
    a.ldur(30, 16, lazy_flags::LR_TMP_OFF, 64);
    a.patch(skip);
}

/// Fast CF-only flush for non-faulting register `INC`/`DEC` that immediately overwrites `lazy_op`.
fn emit_flush_lazy_cf(a: &mut Asm) {
    a.ldur(T2, 16, lazy_flags::OP_OFF, 64);
    let skip = a.cbz(T2, 64);
    a.stur(30, 16, lazy_flags::LR_TMP_OFF, 64);
    a.ldur(T3, 16, lazy_flags::FN_CF_OFF, 64);
    a.emit(0xd63f0140); // blr x10 (hex_v2_flush_cf)
    a.ldur(30, 16, lazy_flags::LR_TMP_OFF, 64);
    a.patch(skip);
}

pub(super) fn emit_clear_lazy(a: &mut Asm) {
    a.stur(ZR, 16, lazy_flags::OP_OFF, 64);
}

pub(super) fn emit_store_lazy_logic(a: &mut Asm, w: u32, res: u32) {
    a.imm(T2, lazy_flags::encode(lazy_flags::KIND_LOGIC, w));
    a.stp_off(T2, res, 16, lazy_flags::OP_OFF);
}

pub(super) fn emit_store_lazy_binop(a: &mut Asm, kind: u64, w: u32, lhs: u32, rhs: u32) {
    a.imm(T2, lazy_flags::encode(kind, w));
    a.stur(T2, 16, lazy_flags::OP_OFF, 64);
    a.stp_off(lhs, rhs, 16, lazy_flags::LHS_OFF);
}

/// Compact 2-3 instruction, 1-`STP` lazy flag store for `Add`/`Sub`/`Cmp` with signed immediate
/// in `(-2^25 .. 2^25)` (2 insns for `-511..=+511`, e.g. `add eax, -4` / `cmp rax, -1`!).
fn emit_store_lazy_binop_imm(a: &mut Asm, kind: u64, w: u32, lhs: u32, imm: u64) {
    let signed_imm = match w {
        8 => (imm as i8) as i64,
        16 => (imm as i16) as i64,
        32 => (imm as i32) as i64,
        _ => imm as i64,
    };
    if imm < (1u64 << 25) {
        a.imm(T2, lazy_flags::encode_imm(kind, w, imm));
        a.stp_off(T2, lhs, 16, lazy_flags::OP_OFF);
    } else if signed_imm < 0 && signed_imm > -(1i64 << 25) {
        let abs = signed_imm.unsigned_abs();
        a.imm(T2, lazy_flags::encode_neg_imm(kind, w, abs));
        a.stp_off(T2, lhs, 16, lazy_flags::OP_OFF);
    } else {
        a.imm(T1, imm);
        emit_store_lazy_binop(a, kind, w, lhs, T1);
    }
}

fn emit_store_lazy_unary(a: &mut Asm, kind: u64, w: u32, lhs: u32) {
    a.imm(T2, lazy_flags::encode(kind, w));
    a.stp_off(T2, lhs, 16, lazy_flags::OP_OFF);
}

/// Store `KIND_INC`/`KIND_DEC` lazy flags with in-place `lazy_op[63:61]` CF override
/// (`OVR_EN | OVR_CF_ONLY | (cf << 61)`) when `cf_known` or live `cur_nzcv` supplies CF,
/// eliminating the `[x17, #136]` (`GuestState.rflags`) read-modify-write completely!
/// Caller guarantees `lhs` is neither `T2` (`x9`) nor `T3` (`x10`).
fn emit_store_lazy_incdec(
    a: &mut Asm,
    kind: u64,
    w: u32,
    lhs: u32,
    need_cf: bool,
    cf_known: Option<bool>,
    cur_nzcv: Option<Nzcv>,
    lazy_clear: bool,
) {
    if !need_cf || lazy_clear {
        emit_store_lazy_unary(a, kind, w, lhs);
        return;
    }
    let enc = lazy_flags::encode(kind, w) as u32;
    if let Some(cf) = cf_known {
        a.emit(0xd280_0000 | (enc << 5) | T2); // movz x9, #enc
        a.emit((if cf { 0xf2fc_0000 } else { 0xf2f8_0000 }) | T2); // movk x9, #0xe000/0xc000, lsl #48
        a.stp_off(T2, lhs, 16, lazy_flags::OP_OFF);
    } else if let Some(st) = cur_nzcv
        && !st.keeps_cf
        && !st.fp_cmp
    {
        a.set(T3, if st.sub { LO } else { HS }); // cset x10, lo/hs
        a.emit(0xd280_0000 | (enc << 5) | T2); // movz x9, #enc
        a.emit(0xf2f8_0000 | T2); // movk x9, #0xc000, lsl #48
        a.emit(0xb343_0000 | (T3 << 5) | T2); // bfi x9, x10, #61, #1
        a.stp_off(T2, lhs, 16, lazy_flags::OP_OFF);
    } else {
        emit_store_lazy_unary(a, kind, w, lhs);
    }
}

#[inline]
fn can_inline_incdec_cf(
    cf_known: Option<bool>,
    cur_nzcv: Option<Nzcv>,
    lazy_clear: bool,
) -> bool {
    lazy_clear
        || cf_known.is_some()
        || cur_nzcv.is_some_and(|st| !st.keeps_cf && !st.fp_cmp)
}

/// Sink a `FlagRecipe` into Global Lazy Flags `[sp, #0x190..0x1a8]` in a cold exit stub.
pub(super) fn emit_recipe_to_lazy(a: &mut Asm, r: hex_state::FlagRecipe) {
    use hex_state::FlagOp;
    let w = r.width as u32;
    let sf = u32::from(w == 64) << 31;
    let lhs = if r.lhs_reg < 16 {
        V2_GPRS[r.lhs_reg as usize] as u32
    } else if r.lhs_reg == hex_state::SCRATCH_T0 {
        T0
    } else {
        ZR
    };
    let load_rhs = |a: &mut Asm| -> u32 {
        if r.rhs_reg < 16 {
            V2_GPRS[r.rhs_reg as usize] as u32
        } else if r.rhs_reg == hex_state::SCRATCH_T1 {
            T1
        } else {
            let imm = (r.imm as i64 as u64) & (u64::MAX >> (64 - w));
            if imm == 0 {
                ZR
            } else {
                a.imm(T1, imm);
                T1
            }
        }
    };
    match r.op {
        FlagOp::ZeroConst => emit_store_lazy_logic(a, w, ZR),
        FlagOp::Logic => emit_store_lazy_logic(a, w, lhs),
        FlagOp::Test => {
            if r.rhs_reg < 16 && r.rhs_reg == r.lhs_reg {
                emit_store_lazy_logic(a, w, lhs);
            } else {
                let rhs = load_rhs(a);
                a.op(sf | 0x0a000000, T0, lhs, rhs);
                emit_store_lazy_logic(a, w, T0);
            }
        }
        FlagOp::Cmp => {
            if r.rhs_reg < 16 || r.rhs_reg == hex_state::SCRATCH_T1 {
                let rhs = if r.rhs_reg < 16 {
                    V2_GPRS[r.rhs_reg as usize] as u32
                } else {
                    T1
                };
                emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, lhs, rhs);
            } else {
                let imm = (r.imm as i64 as u64) & (u64::MAX >> (64 - w));
                emit_store_lazy_binop_imm(a, lazy_flags::KIND_SUB, w, lhs, imm);
            }
        }
        FlagOp::CmpImmAdj => {
            let delta = (r.rhs_reg as i8) as i64;
            let aw = if w == 64 { 64 } else { 32 };
            if delta >= 0 {
                a.sub_imm(T0, lhs, delta as u32, false, aw, false);
            } else {
                a.add_imm(T0, lhs, (-delta) as u32, false, aw, false);
            }
            let imm = (r.imm as i64 as u64) & (u64::MAX >> (64 - w));
            emit_store_lazy_binop_imm(a, lazy_flags::KIND_SUB, w, T0, imm);
        }
        FlagOp::DecT2Cf | FlagOp::IncT2Cf => {
            let aw = if w == 64 { 64 } else { 32 };
            let kind = if r.op == FlagOp::DecT2Cf {
                a.add_imm(T0, lhs, 1, false, aw, false); // pre-dec lhs = post + 1
                lazy_flags::KIND_DEC
            } else {
                a.sub_imm(T0, lhs, 1, false, aw, false); // pre-inc lhs = post - 1
                lazy_flags::KIND_INC
            };
            let enc = lazy_flags::encode(kind, w) as u32;
            a.emit(0xd280_0000 | (enc << 5) | T3); // movz x10, #enc
            a.emit(0xf2f8_0000 | T3); // movk x10, #0xc000, lsl #48 (OVR_EN | OVR_CF_ONLY)
            a.emit(0xb343_0000 | (T2 << 5) | T3); // bfi x10, x9, #61, #1 (CF = T2[0])
            a.stp_off(T3, T0, 16, lazy_flags::OP_OFF);
        }
        FlagOp::Add => {
            if r.rhs_reg < 16 || r.rhs_reg == hex_state::SCRATCH_T1 {
                let rhs = if r.rhs_reg < 16 {
                    V2_GPRS[r.rhs_reg as usize] as u32
                } else {
                    T1
                };
                a.op(sf | 0x4b000000, T0, lhs, rhs);
                emit_store_lazy_binop(a, lazy_flags::KIND_ADD, w, T0, rhs);
            } else {
                let imm = (r.imm as i64 as u64) & (u64::MAX >> (64 - w));
                if imm < 1024 {
                    a.sub_imm(T0, lhs, imm as u32, false, if w == 64 { 64 } else { 32 }, false);
                    emit_store_lazy_binop_imm(a, lazy_flags::KIND_ADD, w, T0, imm);
                } else {
                    let rhs = load_rhs(a);
                    a.op(sf | 0x4b000000, T0, lhs, rhs);
                    emit_store_lazy_binop(a, lazy_flags::KIND_ADD, w, T0, rhs);
                }
            }
        }
        FlagOp::Sub => {
            if r.rhs_reg < 16 || r.rhs_reg == hex_state::SCRATCH_T1 {
                let rhs = if r.rhs_reg < 16 {
                    V2_GPRS[r.rhs_reg as usize] as u32
                } else {
                    T1
                };
                a.op(sf | 0x0b000000, T0, lhs, rhs);
                emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, T0, rhs);
            } else {
                let imm = (r.imm as i64 as u64) & (u64::MAX >> (64 - w));
                if imm < 1024 {
                    a.add_imm(T0, lhs, imm as u32, false, if w == 64 { 64 } else { 32 }, false);
                    emit_store_lazy_binop_imm(a, lazy_flags::KIND_SUB, w, T0, imm);
                } else {
                    let rhs = load_rhs(a);
                    a.op(sf | 0x0b000000, T0, lhs, rhs);
                    emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, T0, rhs);
                }
            }
        }
        FlagOp::FpCmp => {
            emit_store_lazy_fpcmp(a);
        }
        FlagOp::None
        | FlagOp::Inc
        | FlagOp::Dec
        | FlagOp::IncCf0
        | FlagOp::IncCf1
        | FlagOp::DecCf0
        | FlagOp::DecCf1
        | FlagOp::IncCpsrC
        | FlagOp::IncCpsrCInv
        | FlagOp::DecCpsrC
        | FlagOp::DecCpsrCInv
        | FlagOp::Bt
        | FlagOp::Rol
        | FlagOp::Ror
        | FlagOp::Imul
        | FlagOp::Shl
        | FlagOp::Shr
        | FlagOp::Sar => {}
    }
}

/// Emit `RFLAGS` read for a condition when NZCV is NOT live. Returns A64 condition code.
pub(super) fn condition_from_rflags(a: &mut Asm, c: ConditionCode) -> u32 {
    emit_flush_lazy(a);
    let cc = c as u32 - 1;
    a.ldr_uimm(T2, 17, off::RFLAGS, 64);
    match cc / 2 {
        0 => a.bit(T0, T2, 11),
        1 => a.bit(T0, T2, 0),
        2 => a.bit(T0, T2, 6),
        3 => {
            a.bit(T0, T2, 0);
            a.bit(T3, T2, 6);
            a.or(T0, T0, T3);
        }
        4 => a.bit(T0, T2, 7),
        5 => a.bit(T0, T2, 2),
        _ => {
            a.bit(T0, T2, 7);
            a.bit(T3, T2, 11);
            a.xor(T0, T0, T3);
            if cc >= 14 {
                a.bit(T3, T2, 6);
                a.or(T0, T0, T3);
            }
        }
    }
    a.zero(T0);
    if cc & 1 == 0 { NE } else { EQ }
}

/// Try to fuse `i` + `next` (Jcc) into a single `CBZ`/`CBNZ`/`TBZ`/`TBNZ` (or compact 8/16-bit CMP+Jcc)!
/// Also handles `mask_after_pair != 0` for patterns that preserve/store lazy flags inline without `lsl #24`.
/// When `need_cpsr_cf` is true, only patterns that set exact hardware `Cpsr.C` (Patterns 7 and 7b) are allowed.
/// Returns `Some((branch_pos, optional_nzcv))` if BOTH `i` and `next` were emitted.
pub(super) fn try_fuse_branch(
    a: &mut Asm,
    i: &I,
    next: &I,
    mask_after_pair: u32,
    need_cpsr_cf: bool,
    ctx: EmitCtx,
    zext: &[u8; 16],
) -> Option<(usize, Option<Nzcv>)> {
    let m = i.mnemonic();
    let w = width(i, 0);
    let allow_tbz = a.pos() < 3500;
    // Pattern 5: BT r32/r64, imm8/reg ; JB/JAE -> TBNZ/TBZ (with inline lazy_op CF-only update when CF live)!
    if !need_cpsr_cf
        && m == Bt
        && matches!(w, 32 | 64)
        && i.op0_kind() == OpKind::Register
        && matches!(next.mnemonic(), Jb | Jae)
        && allow_tbz
    {
        let is_jb = next.mnemonic() == Jb;
        let src = gpr(i.op0_register());
        let need_cf = (mask_after_pair & F::CF) != 0;
        if let Ok(imm) = i.try_immediate(1) {
            let bit = (imm as u32) & (w - 1);
            if need_cf {
                a.bit(T0, src, bit);
                emit_bt_cf_update(a, true);
            }
            return Some((if is_jb { a.tbnz(src, bit) } else { a.tbz(src, bit) }, None));
        } else if i.op1_kind() == OpKind::Register {
            let sf = u32::from(w == 64) << 31;
            a.op(sf | 0x1ac02400, T0, src, gpr(i.op1_register()));
            if need_cf {
                emit_bt_cf_update(a, true);
            }
            return Some((if is_jb { a.tbnz(T0, 0) } else { a.tbz(T0, 0) }, None));
        }
    }
    if !matches!(w, 8 | 16 | 32 | 64) {
        return None;
    }
    // Pattern 7: 8/16-bit `CMP r/m, imm12` + unsigned/equality `Jcc` (JE/JNE/JB/JAE/JA/JBE)!
    // Works for BOTH `mask_after_pair == 0` AND `mask_after_pair != 0` (emits lazy flags inline
    // without `lsl #24` / `mov imm<<24`), and sets 100% exact hardware `Cpsr.C`!
    if m == Cmp
        && matches!(w, 8 | 16)
        && matches!(next.mnemonic(), Je | Jne | Jb | Jae | Ja | Jbe)
        && let Ok(imm) = i.try_immediate(1)
    {
        let masked = (imm & ((1u64 << w) - 1)) as u32;
        if (masked > 0 && masked < 4096)
            || (masked == 0 && (need_cpsr_cf || !matches!(next.mnemonic(), Je | Jne)))
        {
            let lhs = if i.op0_kind() == OpKind::Memory {
                let addr = mem_addr(a, i, w, ctx);
                emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
                Some(T0)
            } else if i.op0_kind() == OpKind::Register && !is_high_byte(i.op0_register()) {
                let r_idx = i.op0_register().full_register().number();
                let h = gpr(i.op0_register());
                if zext[r_idx] > 0 && zext[r_idx] <= w as u8 {
                    Some(h)
                } else {
                    a.bits(T0, h, 0, w);
                    Some(T0)
                }
            } else {
                None
            };
            if let Some(lhs) = lhs {
                if mask_after_pair != 0 {
                    emit_store_lazy_binop_imm(a, lazy_flags::KIND_SUB, w, lhs, masked as u64);
                }
                a.sub_imm(ZR, lhs, masked, false, 32, true);
                let cc = match next.mnemonic() {
                    Je => EQ,
                    Jne => NE,
                    Jb => LO,
                    Jae => HS,
                    Ja => HI,
                    Jbe => HI ^ 1, // LS (9)
                    _ => unreachable!(),
                };
                return Some((a.branch(cc), Some(Nzcv::int(true, false, true))));
            }
        }
    }
    // Pattern 7b: 8/16-bit `CMP r/m, r` or `CMP r, m` + unsigned/equality `Jcc`!
    // Uses ARM64 `SUBS WZR, lhs, h1, UXTB/UXTH` to avoid explicit zero-extension of the second operand.
    if m == Cmp
        && matches!(w, 8 | 16)
        && matches!(next.mnemonic(), Je | Jne | Jb | Jae | Ja | Jbe)
        && ((i.op1_kind() == OpKind::Register
            && !is_high_byte(i.op1_register())
            && (i.op0_kind() == OpKind::Memory
                || (i.op0_kind() == OpKind::Register && !is_high_byte(i.op0_register()))))
            || (i.op0_kind() == OpKind::Register
                && !is_high_byte(i.op0_register())
                && i.op1_kind() == OpKind::Memory))
    {
        let uxt = u32::from(w == 16) << 13; // 0 = UXTB, 1 = UXTH
        if i.op1_kind() == OpKind::Register {
            let lhs = if i.op0_kind() == OpKind::Memory {
                let addr = mem_addr(a, i, w, ctx);
                emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
                T0
            } else {
                let r_idx = i.op0_register().full_register().number();
                let h = gpr(i.op0_register());
                if zext[r_idx] > 0 && zext[r_idx] <= w as u8 {
                    h
                } else {
                    a.bits(T0, h, 0, w);
                    T0
                }
            };
            let h1 = gpr(i.op1_register());
            if mask_after_pair != 0 {
                emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, lhs, h1);
            }
            // subs wzr, w(lhs), w(h1), uxtb/uxth (exact EQ/NE/LO/HS/HI/LS and Cpsr.C!)
            a.emit(0x6b20001f | uxt | (h1 << 16) | (lhs << 5));
            let cc = match next.mnemonic() {
                Je => EQ,
                Jne => NE,
                Jb => LO,
                Jae => HS,
                Ja => HI,
                Jbe => HI ^ 1,
                _ => unreachable!(),
            };
            return Some((a.branch(cc), Some(Nzcv::int(true, false, true))));
        } else {
            // `CMP r8/16, [mem8/16]`: load memory into T1 (already zero-extended!).
            let addr = mem_addr(a, i, w, ctx);
            emit_load(a, T1, addr, w, is_ordered_mem(i, ctx), ctx);
            let r0_idx = i.op0_register().full_register().number();
            let h0 = gpr(i.op0_register());
            let r0_zext = zext[r0_idx] > 0 && zext[r0_idx] <= w as u8;
            if mask_after_pair != 0 {
                emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, h0, T1);
            }
            if r0_zext || need_cpsr_cf {
                let lhs = if r0_zext {
                    h0
                } else {
                    a.bits(T0, h0, 0, w);
                    T0
                };
                a.op(0x6b000000, ZR, lhs, T1);
                let cc = match next.mnemonic() {
                    Je => EQ,
                    Jne => NE,
                    Jb => LO,
                    Jae => HS,
                    Ja => HI,
                    Jbe => HI ^ 1,
                    _ => unreachable!(),
                };
                return Some((a.branch(cc), Some(Nzcv::int(true, false, true))));
            } else {
                // Swap operands: `subs wzr, w(T1), w(h0), uxtb/uxth` saves 1 `uxtb/uxth`!
                a.emit(0x6b20001f | uxt | (h0 << 16) | (T1 << 5));
                let cc = match next.mnemonic() {
                    Je => EQ,
                    Jne => NE,
                    Jb => HI,     // a < b <=> b > a
                    Jae => HI ^ 1, // a >= b <=> b <= a
                    Ja => LO,     // a > b <=> b < a
                    Jbe => HS,    // a <= b <=> b >= a
                    _ => unreachable!(),
                };
                return Some((a.branch(cc), None));
            }
        }
    }
    if need_cpsr_cf {
        return None;
    }
    // Pattern 9: 32/64-bit register SHL/SAL/SHR/SAR by nonzero imm + JE/JNE (or JS/JNS)!
    if mask_after_pair == 0
        && matches!(w, 32 | 64)
        && matches!(m, Shl | Sal | Shr | Sar)
        && i.op0_kind() == OpKind::Register
        && matches!(next.mnemonic(), Je | Jne | Js | Jns)
        && let Ok(imm) = i.try_immediate(1)
    {
        let k = (imm as u32) & (w - 1);
        if k != 0 && (matches!(next.mnemonic(), Je | Jne) || allow_tbz) {
            let r = gpr(i.op0_register());
            match m {
                Shl | Sal => a.lsl_imm(r, r, k, w),
                Shr => a.lsr_imm(r, r, k, w),
                Sar => a.asr_imm(r, r, k, w),
                _ => unreachable!(),
            }
            return Some((
                match next.mnemonic() {
                    Je => a.cbz(r, w),
                    Jne => a.cbnz(r, w),
                    Js => a.tbnz(r, w - 1),
                    Jns => a.tbz(r, w - 1),
                    _ => unreachable!(),
                },
                None,
            ));
        }
    }
    // Pattern 6: TEST r, r or CMP r/m, 0 followed by JS/JNS/JL/JGE -> TBNZ/TBZ sign bit!
    if allow_tbz && mask_after_pair == 0 && matches!(next.mnemonic(), Js | Jns | Jl | Jge) {
        let is_neg = matches!(next.mnemonic(), Js | Jl);
        let sign_bit = w - 1;
        if m == Test
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && i.op0_register() == i.op1_register()
        {
            let r = i.op0_register();
            let bit = if is_high_byte(r) { sign_bit + 8 } else { sign_bit };
            return Some((
                if is_neg {
                    a.tbnz(gpr(r), bit)
                } else {
                    a.tbz(gpr(r), bit)
                },
                None,
            ));
        }
        if m == Cmp
            && let Ok(0) = i.try_immediate(1)
        {
            if i.op0_kind() == OpKind::Register {
                let r = i.op0_register();
                let bit = if is_high_byte(r) { sign_bit + 8 } else { sign_bit };
                return Some((
                    if is_neg {
                        a.tbnz(gpr(r), bit)
                    } else {
                        a.tbz(gpr(r), bit)
                    },
                    None,
                ));
            } else if i.op0_kind() == OpKind::Memory {
                let addr = mem_addr(a, i, w, ctx);
                emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
                return Some((
                    if is_neg {
                        a.tbnz(T0, sign_bit)
                    } else {
                        a.tbz(T0, sign_bit)
                    },
                    None,
                ));
            }
        }
    }
    if !matches!(next.mnemonic(), Je | Jne) {
        return None;
    }
    let is_ne = next.mnemonic() == Jne;
    // Pattern 1: TEST r, r ; JZ/JNZ (handles BOTH mask==0 and mask!=0!)
    if m == Test
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Register
        && i.op0_register() == i.op1_register()
    {
        let reg = i.op0_register();
        let r = if !is_high_byte(reg) && zext[reg.full_register().number()] > 0 && zext[reg.full_register().number()] <= w as u8 {
            gpr(reg)
        } else {
            read_gpr_zext(a, reg, w, T0)
        };
        if mask_after_pair != 0 {
            emit_store_lazy_logic(a, w, r);
        }
        let bw = if w == 64 { 64 } else { 32 };
        return Some((if is_ne { a.cbnz(r, bw) } else { a.cbz(r, bw) }, None));
    }
    // Pattern 2: CMP r/m, 0 ; JE/JNE (handles BOTH mask==0 and mask!=0!)
    if m == Cmp
        && let Ok(0) = i.try_immediate(1)
    {
        let r = if i.op0_kind() == OpKind::Register {
            let reg = i.op0_register();
            if !is_high_byte(reg) && zext[reg.full_register().number()] > 0 && zext[reg.full_register().number()] <= w as u8 {
                gpr(reg)
            } else {
                read_gpr_zext(a, reg, w, T0)
            }
        } else if i.op0_kind() == OpKind::Memory {
            let addr = mem_addr(a, i, w, ctx);
            emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
            T0
        } else {
            return None;
        };
        if mask_after_pair != 0 {
            emit_store_lazy_binop_imm(a, lazy_flags::KIND_SUB, w, r, 0);
        }
        let bw = if w == 64 { 64 } else { 32 };
        return Some((if is_ne { a.cbnz(r, bw) } else { a.cbz(r, bw) }, None));
    }
    // Pattern 3 & 4 & 8a: TEST r/m, imm ; JZ/JNZ
    if m == Test
        && let Ok(imm) = i.try_immediate(1)
    {
        let full_mask = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
        let masked = imm & full_mask;
        // Pattern 4: TEST r/m, all_ones (e.g. `test cx, 0xffff` in __security_check_cookie!)
        if masked == full_mask {
            let r = if i.op0_kind() == OpKind::Register {
                read_gpr_zext(a, i.op0_register(), w, T0)
            } else if i.op0_kind() == OpKind::Memory {
                let addr = mem_addr(a, i, w, ctx);
                emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
                T0
            } else {
                return None;
            };
            if mask_after_pair != 0 {
                emit_store_lazy_logic(a, w, r);
            }
            let bw = if w == 64 { 64 } else { 32 };
            return Some((if is_ne { a.cbnz(r, bw) } else { a.cbz(r, bw) }, None));
        }
        // Pattern 3: TEST r/m, (1 << bit) ; JZ/JNZ -> TBZ/TBNZ!
        if allow_tbz && mask_after_pair == 0 && masked.is_power_of_two() {
            let bit = masked.trailing_zeros();
            let r = if i.op0_kind() == OpKind::Register {
                if is_high_byte(i.op0_register()) {
                    return Some((
                        if is_ne {
                            a.tbnz(gpr(i.op0_register()), bit + 8)
                        } else {
                            a.tbz(gpr(i.op0_register()), bit + 8)
                        },
                        None,
                    ));
                }
                gpr(i.op0_register())
            } else if i.op0_kind() == OpKind::Memory {
                let addr = mem_addr(a, i, w, ctx);
                emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
                T0
            } else {
                return None;
            };
            return Some((if is_ne { a.tbnz(r, bit) } else { a.tbz(r, bit) }, None));
        }
        // Pattern 8a: 8/16-bit `TEST m, imm` + JE/JNE (handles BOTH mask==0 and mask!=0!).
        if matches!(w, 8 | 16) && i.op0_kind() == OpKind::Memory && masked > 0 {
            let addr = mem_addr(a, i, w, ctx);
            emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
            if mask_after_pair != 0 {
                if let Some(enc) = encode_logical_imm(masked, 32) {
                    a.emit(0x12000000 | enc | (T0 << 5) | T3); // and w10, w6, #masked
                } else {
                    a.imm(T1, masked);
                    a.op(0x0a000000, T3, T0, T1);
                }
                emit_store_lazy_logic(a, w, T3);
                return Some((if is_ne { a.cbnz(T3, 32) } else { a.cbz(T3, 32) }, None));
            }
            if let Some(enc) = encode_logical_imm(masked, 32) {
                a.emit(0x72000000 | enc | (T0 << 5) | ZR); // tst w6, #masked
            } else {
                a.imm(T1, masked);
                a.op(0x6a000000, ZR, T0, T1);
            }
            return Some((a.branch(if is_ne { NE } else { EQ }), None));
        }
    }
    // Pattern 8b: 8/16-bit `TEST m, r` + JE/JNE (handles BOTH mask==0 and mask!=0!)
    if m == Test
        && matches!(w, 8 | 16)
        && i.op0_kind() == OpKind::Memory
        && i.op1_kind() == OpKind::Register
    {
        let addr = mem_addr(a, i, w, ctx);
        emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
        let rhs = if is_high_byte(i.op1_register()) {
            read_gpr_zext(a, i.op1_register(), w, T1)
        } else {
            gpr(i.op1_register())
        };
        if mask_after_pair != 0 {
            a.op(0x0a000000, T3, T0, rhs); // and w10, w6, w_r
            emit_store_lazy_logic(a, w, T3);
            return Some((if is_ne { a.cbnz(T3, 32) } else { a.cbz(T3, 32) }, None));
        }
        a.op(0x6a000000, ZR, T0, rhs); // tst w6, w_r
        return Some((a.branch(if is_ne { NE } else { EQ }), None));
    }
    None
}

/// Try to pair two consecutive stack ops (`PUSH/PUSH`, `POP/POP`, 64-bit `[RSP+off]` `LDP`)
/// or general adjacent stores into `STP` (`32/64-bit MOV [base+d], reg/imm`, `MOVSS/MOVSD`,
/// and `128-bit MOVAPS/MOVAPD/MOVDQA/MOVUPS/MOVUPD/MOVDQU` — emitting one alignment guard on
/// the first aligned SIMD store pair!).
/// Note: intentionally does NOT expand `LDP` beyond existing 64-bit `[RSP+off]` / 128-bit paths
/// per ALCHEMY Wave 3's Cortex-A55/A78 `LDP` latency guardrail.
pub(super) fn try_fuse_stack_pair(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    ctx: EmitCtx,
    cold_traps: &mut alloc::vec::Vec<(usize, u64)>,
) -> bool {
    if ctx.order_stack {
        return false;
    }
    if i0.mnemonic() == Push
        && i1.mnemonic() == Push
        && i0.op0_kind() == OpKind::Register
        && i1.op0_kind() == OpKind::Register
        && i0.op0_register().is_gpr64()
        && i1.op0_register().is_gpr64()
        && i0.op0_register() != Reg::RSP
        && i1.op0_register() != Reg::RSP
    {
        // Push r0 (at rsp-8), then push r1 (at rsp-16): [rsp-16]=r1, [rsp-8]=r0!
        a.stp_pre(gpr(i1.op0_register()), gpr(i0.op0_register()), gpr(Reg::RSP), -16);
        return true;
    }
    if i0.mnemonic() == Pop
        && i1.mnemonic() == Pop
        && i0.op0_kind() == OpKind::Register
        && i1.op0_kind() == OpKind::Register
        && i0.op0_register().is_gpr64()
        && i1.op0_register().is_gpr64()
        && i0.op0_register() != Reg::RSP
        && i1.op0_register() != Reg::RSP
        && i0.op0_register() != i1.op0_register()
    {
        // Pop r0 (from rsp), then pop r1 (from rsp+8).
        a.ldp_post(gpr(i0.op0_register()), gpr(i1.op0_register()), gpr(Reg::RSP), 16);
        return true;
    }
    // Pair consecutive 64-bit `[RSP+off]` loads (`LDP`) and general 32/64-bit same-base stores (`STP`)!
    // Covers private-stack `[RSP+off]` in MT+ST mode and all 64-bit bases in ST mode (`!order_memory`).
    if !ctx.order_memory
        && i0.mnemonic() == Mov
        && i1.mnemonic() == Mov
        && i0.segment_prefix() == Reg::None
        && i1.segment_prefix() == Reg::None
        && i0.memory_base().is_gpr64()
        && i0.memory_base() == i1.memory_base()
        && i0.memory_index() == Reg::None
        && i1.memory_index() == Reg::None
    {
        let w0 = width(i0, 0);
        let w1 = width(i1, 0);
        let d0 = i0.memory_displacement64() as i64;
        let d1 = i1.memory_displacement64() as i64;
        // Existing 64-bit `[RSP+off]` `LDP` (do NOT expand `LDP` to 32-bit or non-RSP per A55/A78 guardrail).
        if w0 == 64
            && w1 == 64
            && i0.memory_base() == Reg::RSP
            && d0 % 8 == 0
            && d1 % 8 == 0
            && i0.op0_kind() == OpKind::Register
            && i1.op0_kind() == OpKind::Register
            && i0.op1_kind() == OpKind::Memory
            && i1.op1_kind() == OpKind::Memory
            && i0.op0_register() != Reg::RSP
            && i1.op0_register() != Reg::RSP
            && i0.op0_register() != i1.op0_register()
        {
            if d1 == d0 + 8 && (-512..=504).contains(&d0) {
                a.ldp_off(gpr(i0.op0_register()), gpr(i1.op0_register()), 15, d0 as i32);
                return true;
            }
            if d0 == d1 + 8 && (-512..=504).contains(&d1) {
                a.ldp_off(gpr(i1.op0_register()), gpr(i0.op0_register()), 15, d1 as i32);
                return true;
            }
        }
        // Contiguous 8-bit and 16-bit zero-store coalescing (`mov byte [b+d], 0` x2 -> `strh/sturh wzr`,
        // `mov word [b+d], 0` x2 -> `str/stur wzr`) when `!ctx.order_memory`.
        if matches!(w0, 8 | 16)
            && w0 == w1
            && i0.op0_kind() == OpKind::Memory
            && i1.op0_kind() == OpKind::Memory
            && let Ok(v0) = i0.try_immediate(1)
            && let Ok(v1) = i1.try_immediate(1)
        {
            let mask = (1u64 << w0) - 1;
            let elem = (w0 / 8) as i64;
            if (v0 & mask) == 0 && (v1 & mask) == 0 && (d1 == d0 + elem || d0 == d1 + elem) {
                let lo_d = d0.min(d1);
                let b = gpr(i0.memory_base());
                let wide_w = w0 * 2;
                let wide_elem = elem * 2;
                if lo_d >= 0 && lo_d % wide_elem == 0 && lo_d < 4096 * wide_elem {
                    a.str_uimm(ZR, b, lo_d as usize, wide_w);
                    return true;
                }
                if (-256..=255).contains(&lo_d) {
                    a.stur(ZR, b, lo_d as i32, wide_w);
                    return true;
                }
            }
        }
        // General 32-bit and 64-bit `STP` store pairing (reg/reg, reg/0, 0/reg, 0/0, or identical imm)!
        if matches!(w0, 32 | 64)
            && w0 == w1
            && i0.op0_kind() == OpKind::Memory
            && i1.op0_kind() == OpKind::Memory
        {
            let elem = (w0 / 8) as i64;
            let (lo_d, hi_first) = if d1 == d0 + elem {
                (d0, false)
            } else if d0 == d1 + elem {
                (d1, true)
            } else {
                (0, false)
            };
            let in_range = (d1 == d0 + elem || d0 == d1 + elem)
                && lo_d % elem == 0
                && if w0 == 64 {
                    (-512..=504).contains(&lo_d)
                } else {
                    (-256..=252).contains(&lo_d)
                };
            if in_range {
                let mask = if w0 == 64 { u64::MAX } else { 0xffff_ffff };
                let src0 = if i0.op1_kind() == OpKind::Register && i0.op1_register().is_gpr() {
                    Some((Some(gpr(i0.op1_register())), None))
                } else if let Ok(v) = i0.try_immediate(1) {
                    let v = v & mask;
                    Some((if v == 0 { Some(ZR) } else { None }, Some(v)))
                } else {
                    None
                };
                let src1 = if i1.op1_kind() == OpKind::Register && i1.op1_register().is_gpr() {
                    Some((Some(gpr(i1.op1_register())), None))
                } else if let Ok(v) = i1.try_immediate(1) {
                    let v = v & mask;
                    Some((if v == 0 { Some(ZR) } else { None }, Some(v)))
                } else {
                    None
                };
                if let (Some((r0_opt, imm0)), Some((r1_opt, imm1))) = (src0, src1) {
                    let regs = match (r0_opt, r1_opt) {
                        (Some(r0), Some(r1)) => Some((r0, r1)),
                        (Some(r0), None) if imm1.is_some() => {
                            a.imm(T2, imm1.unwrap());
                            Some((r0, T2))
                        }
                        (None, Some(r1)) if imm0.is_some() => {
                            a.imm(T2, imm0.unwrap());
                            Some((T2, r1))
                        }
                        (None, None) if imm0 == imm1 && imm0.is_some() => {
                            // Materialize shared immediate into `T2` (`x9`) — never touches `T0`/`T1`/`EA`!
                            a.imm(T2, imm0.unwrap());
                            Some((T2, T2))
                        }
                        _ => None,
                    };
                    if let Some((r0, r1)) = regs {
                        let (t1, t2) = if hi_first { (r1, r0) } else { (r0, r1) };
                        let b = gpr(i0.memory_base());
                        if w0 == 64 {
                            a.stp_off(t1, t2, b, lo_d as i32);
                        } else {
                            let imm7 = ((lo_d / 4) as u32) & 0x7f;
                            a.emit(0x2900_0000 | (imm7 << 15) | (t2 << 10) | (b << 5) | t1);
                        }
                        return true;
                    }
                }
            }
        }
    }
    // Pair consecutive 32-bit/64-bit scalar FP stores (`MOVSS`/`MOVSD`) into `STP S/D`!
    if !ctx.order_memory
        && matches!(i0.mnemonic(), Movss | Movsd)
        && i0.mnemonic() == i1.mnemonic()
        && i0.op0_kind() == OpKind::Memory
        && i1.op0_kind() == OpKind::Memory
        && i0.op1_kind() == OpKind::Register
        && i1.op1_kind() == OpKind::Register
        && i0.segment_prefix() == Reg::None
        && i1.segment_prefix() == Reg::None
        && i0.memory_base().is_gpr64()
        && i0.memory_base() == i1.memory_base()
        && i0.memory_index() == Reg::None
        && i1.memory_index() == Reg::None
        && let (Some(v0), Some(v1)) = (
            xmm_host(i0.op1_register(), ctx.xmm_remap),
            xmm_host(i1.op1_register(), ctx.xmm_remap),
        )
    {
        let is_f64 = i0.mnemonic() == Movsd;
        let elem = if is_f64 { 8i64 } else { 4i64 };
        let d0 = i0.memory_displacement64() as i64;
        let d1 = i1.memory_displacement64() as i64;
        let (lo_d, t1, t2, ok) = if d1 == d0 + elem {
            (d0, v0, v1, true)
        } else if d0 == d1 + elem {
            (d1, v1, v0, true)
        } else {
            (0, 0, 0, false)
        };
        let in_range = ok
            && lo_d % elem == 0
            && if is_f64 {
                (-512..=504).contains(&lo_d)
            } else {
                (-256..=252).contains(&lo_d)
            };
        if in_range {
            let b = gpr(i0.memory_base());
            let imm7 = ((lo_d / elem) as u32) & 0x7f;
            let op = if is_f64 { 0x6d00_0000u32 } else { 0x2d00_0000u32 };
            a.emit(op | (imm7 << 15) | (t2 << 10) | (b << 5) | t1);
            return true;
        }
    }
    // Pair consecutive 128-bit SIMD loads or stores into `LDP Q` / `STP Q`!
    // Supports any 64-bit base GPR when `!ctx.order_memory` (including first-pair aligned
    // `MOVAPS`/`MOVAPD`/`MOVDQA` stores with a single shared `emit_align16_check`, and
    // `[base + idx*scale + d0/d1]` for unaligned `movups`/`movupd`/`movdqu` pairs).
    if !ctx.order_memory
        && matches!(i0.mnemonic(), Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu)
        && matches!(i1.mnemonic(), Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu)
        && i0.segment_prefix() == Reg::None
        && i1.segment_prefix() == Reg::None
        && i0.memory_base().is_gpr64()
        && i0.memory_base() == i1.memory_base()
        && i0.memory_index() == i1.memory_index()
        && (i0.memory_index() == Reg::None
            || (i0.memory_index().is_gpr64()
                && i0.memory_index_scale() == i1.memory_index_scale()))
    {
        let need_align = matches!(i0.mnemonic(), Movaps | Movapd | Movdqa)
            || matches!(i1.mnemonic(), Movaps | Movapd | Movdqa);
        let has_idx = i0.memory_index() != Reg::None;
        let base_num = i0.memory_base().full_register().number();
        let already_aligned = !need_align || (!has_idx && (ctx.aligned16_mask & (1u16 << base_num)) != 0);
        let d0 = i0.memory_displacement64() as i64;
        let d1 = i1.memory_displacement64() as i64;
        if d0 % 16 == 0 && d1 % 16 == 0 {
            let emit_pair_base = |a: &mut Asm| -> u32 {
                let b = gpr(i0.memory_base());
                if !has_idx {
                    return b;
                }
                let idx = gpr(i0.memory_index());
                let shift = i0.memory_index_scale().trailing_zeros();
                if ctx.ea != EaCache::BaseIdxDisp(b, idx, shift as u8, 0) {
                    a.op(0x8b00_0000 | (shift << 10), EA, b, idx);
                }
                EA
            };
            if already_aligned
                && i0.op0_kind() == OpKind::Register
                && i1.op0_kind() == OpKind::Register
                && i0.op1_kind() == OpKind::Memory
                && i1.op1_kind() == OpKind::Memory
                && i0.op0_register() != i1.op0_register()
                && let (Some(v0), Some(v1)) = (
                    xmm_host(i0.op0_register(), ctx.xmm_remap),
                    xmm_host(i1.op0_register(), ctx.xmm_remap),
                )
            {
                if d1 == d0 + 16 && (-1024..=1008).contains(&d0) {
                    let b = emit_pair_base(a);
                    let imm7 = ((d0 / 16) as u32) & 0x7f;
                    a.emit(0xad40_0000 | (imm7 << 15) | (v1 << 10) | (b << 5) | v0);
                    return true;
                }
                if d0 == d1 + 16 && (-1024..=1008).contains(&d1) {
                    let b = emit_pair_base(a);
                    let imm7 = ((d1 / 16) as u32) & 0x7f;
                    a.emit(0xad40_0000 | (imm7 << 15) | (v0 << 10) | (b << 5) | v1);
                    return true;
                }
            }
            // Allow first-pair aligned `MOVAPS`/`MOVAPD`/`MOVDQA` stores by emitting ONE
            // non-NZCV-clobbering `emit_align16_check` on `b` (exact since d0%16==0 && d1%16==0),
            // ONLY when `i0` itself requires 16-byte alignment (so mixed `MOVUPS` + `MOVAPS`
            // never delivers `#GP` prematurely at `i0.ip()` before `i0` stores)!
            let store_align_ok = already_aligned
                || (!has_idx
                    && !ctx.save_t0
                    && matches!(i0.mnemonic(), Movaps | Movapd | Movdqa));
            if store_align_ok
                && i0.op0_kind() == OpKind::Memory
                && i1.op0_kind() == OpKind::Memory
                && i0.op1_kind() == OpKind::Register
                && i1.op1_kind() == OpKind::Register
                && let (Some(v0), Some(v1)) = (
                    xmm_host(i0.op1_register(), ctx.xmm_remap),
                    xmm_host(i1.op1_register(), ctx.xmm_remap),
                )
            {
                let (lo_d, t1, t2, ok) = if d1 == d0 + 16 && (-1024..=1008).contains(&d0) {
                    (d0, v0, v1, true)
                } else if d0 == d1 + 16 && (-1024..=1008).contains(&d1) {
                    (d1, v1, v0, true)
                } else {
                    (0, 0, 0, false)
                };
                if ok {
                    let b = emit_pair_base(a);
                    if !already_aligned {
                        emit_align16_check(a, i0, Addr::Base(b), cold_traps);
                    }
                    let imm7 = ((lo_d / 16) as u32) & 0x7f;
                    a.emit(0xad00_0000 | (imm7 << 15) | (t2 << 10) | (b << 5) | t1);
                    return true;
                }
            }
        }
    }
    false
}

/// Bitfield extraction fusion: `SHR r32/r64, #k; AND r32/r64, #(1<<n)-1` -> single `UBFX`!
/// Exact for `(SHR64 + AND32)`, `(SHR64 + AND64)`, and `(SHR32 + AND32)` when flags are dead.
pub(super) fn try_fuse_shift_and(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    mask1: u32,
    need_nzcv1: bool,
) -> Option<u8> {
    if mask1 != 0
        || need_nzcv1
        || i0.mnemonic() != Shr
        || i1.mnemonic() != And
        || i0.has_lock_prefix()
        || i1.has_lock_prefix()
        || i0.op0_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
    {
        return None;
    }
    let r0 = i0.op0_register();
    let r1 = i1.op0_register();
    let w0 = width(i0, 0);
    let w1 = width(i1, 0);
    if !matches!(w0, 32 | 64)
        || !matches!(w1, 32 | 64)
        || (w0 == 32 && w1 == 64)
        || r0.full_register() != r1.full_register()
    {
        return None;
    }
    let k = (i0.try_immediate(1).ok()? as u32) & (w0 - 1);
    if k == 0 {
        return None;
    }
    let raw_mask = i1.try_immediate(1).ok()?;
    let mask_val = if w1 == 32 {
        raw_mask as u32 as u64
    } else {
        raw_mask
    };
    if mask_val == 0 || (mask_val & mask_val.wrapping_add(1)) != 0 {
        return None;
    }
    let n = mask_val.trailing_ones();
    let eff_n = n.min(w0 - k);
    if eff_n == 0 || eff_n >= w0 {
        return None;
    }
    let d = gpr(r0);
    if w0 == 64 {
        // 64-bit UBFM Xd, Xd, #k, #(k + eff_n - 1) -> extracts bits [k..k+eff_n-1], zeroes [eff_n..63]!
        let immr = k & 63;
        let imms = (k + eff_n - 1) & 63;
        a.emit(0xd340_0000 | (immr << 16) | (imms << 10) | (d << 5) | d);
    } else {
        a.bits(d, d, k, eff_n);
    }
    Some(if eff_n <= 8 {
        8
    } else if eff_n <= 16 {
        16
    } else if eff_n <= 32 {
        32
    } else {
        0
    })
}

/// ALCHEMY-proven 2-instruction shift+NOT fusion:
/// `SAR/SHR/SHL/ROR/ROL rd, #k; NOT rd` (when shift flags are dead) -> single `MVN rd, rd, <shift> #k`.
pub(super) fn try_fuse_shift_not(a: &mut Asm, i0: &I, i1: &I) -> bool {
    if i0.has_lock_prefix()
        || i1.has_lock_prefix()
        || i1.mnemonic() != Not
        || i0.op0_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
        || i0.op0_register() != i1.op0_register()
    {
        return false;
    }
    let w = width(i0, 0);
    if !matches!(w, 32 | 64) || width(i1, 0) != w {
        return false;
    }
    let (shift_ty, is_rol) = match i0.mnemonic() {
        Shl | Sal => (0u32, false),
        Shr => (1u32, false),
        Sar => (2u32, false),
        Ror => (3u32, false),
        Rol => (3u32, true),
        _ => return false,
    };
    let Ok(raw) = i0.try_immediate(1) else {
        return false;
    };
    let raw_k = (raw as u32) & (w - 1);
    if raw_k == 0 {
        return false;
    }
    let k = if is_rol { (w - raw_k) & (w - 1) } else { raw_k };
    let d = gpr(i0.op0_register());
    let sf = u32::from(w == 64) << 31;
    // orn rd, xzr/wzr, rd, <shift> #k == mvn rd, rd, <shift> #k
    a.emit(sf | 0x2a20_0000 | (shift_ty << 22) | (d << 16) | (k << 10) | (ZR << 5) | d);
    true
}

/// ALCHEMY-proven commuted 2-instruction NOT+SAR fusion:
/// `NOT rd; SAR rd, #k` (when SAR flags are dead) -> single `MVN rd, rd, ASR #k`.
/// Sound ONLY for arithmetic right shift (`(~x) >>_arith k == ~(x >>_arith k)`);
/// logical shifts (`SHR`/`SHL`) shift in zeros and MUST NEVER commute with `NOT`!
pub(super) fn try_fuse_not_sar(a: &mut Asm, i0: &I, i1: &I) -> bool {
    if i0.has_lock_prefix()
        || i1.has_lock_prefix()
        || i0.mnemonic() != Not
        || i1.mnemonic() != Sar
        || i0.op0_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
        || i0.op0_register() != i1.op0_register()
    {
        return false;
    }
    let w = width(i0, 0);
    if !matches!(w, 32 | 64) || width(i1, 0) != w {
        return false;
    }
    let Ok(raw) = i1.try_immediate(1) else {
        return false;
    };
    let k = (raw as u32) & (w - 1);
    if k == 0 {
        return false;
    }
    let d = gpr(i0.op0_register());
    let sf = u32::from(w == 64) << 31;
    // orn rd, xzr/wzr, rd, asr #k == mvn rd, rd, asr #k (shift_ty = 2 for ASR)
    a.emit(sf | 0x2a20_0000 | (2u32 << 22) | (d << 16) | (k << 10) | (ZR << 5) | d);
    true
}

/// ALCHEMY Wave 2 lookahead for silicon-cleared `invert`:
/// `MOV D, S; NOT D; SAR D, #k` (32/64-bit, `0 < k < w`, dead shift flags, no RSP) ->
/// single `MVN D, S, ASR #k` (`ORN Rd, XZR/WZR, Rs, ASR #k`).
/// Recovers 1,743 sites where `try_fuse_mov_op` previously consumed `MOV+NOT` early.
pub(super) fn try_fuse_mov_not_sar(a: &mut Asm, i0: &I, i1: &I, i2: &I) -> bool {
    if i0.has_lock_prefix()
        || i1.has_lock_prefix()
        || i2.has_lock_prefix()
        || i0.mnemonic() != Mov
        || i1.mnemonic() != Not
        || i2.mnemonic() != Sar
        || i0.op0_kind() != OpKind::Register
        || i0.op1_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
        || i2.op0_kind() != OpKind::Register
        || i0.op0_register() != i1.op0_register()
        || i0.op0_register() != i2.op0_register()
    {
        return false;
    }
    if i0.op0_register().full_register() == Reg::RSP
        || i0.op1_register().full_register() == Reg::RSP
    {
        return false;
    }
    let w = width(i0, 0);
    if !matches!(w, 32 | 64) || width(i1, 0) != w || width(i2, 0) != w {
        return false;
    }
    let Ok(raw) = i2.try_immediate(1) else {
        return false;
    };
    let k = (raw as u32) & (w - 1);
    if k == 0 {
        return false;
    }
    let d = gpr(i0.op0_register());
    let s = gpr(i0.op1_register());
    let sf = u32::from(w == 64) << 31;
    // orn rd, xzr/wzr, rs, asr #k == mvn rd, rs, asr #k (shift_ty = 2 for ASR)
    a.emit(sf | 0x2a20_0000 | (2u32 << 22) | (s << 16) | (k << 10) | (ZR << 5) | d);
    true
}

/// ALCHEMY silicon-cleared `shift_logic` fusion (21/24 wins, 0 losses across A55/A78/X1):
/// `SHL/SHR/SAR/ROR/ROL D, #k; AND/OR/XOR D, R` (dead shift flags, `R != D`) ->
/// single shifted-register `AND/ANDS/ORR/EOR D, R, D, <shift> #k`.
/// NEVER folds `ADD` (`shift_add` regresses on Cortex-A78/X1)!
pub(super) fn try_fuse_shift_logic(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    mask1: u32,
    need_nzcv1: bool,
) -> Option<Outcome> {
    if i0.has_lock_prefix()
        || i1.has_lock_prefix()
        || i0.op0_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
        || i1.op1_kind() != OpKind::Register
        || i1.op0_register() != i0.op0_register()
        || i1.op1_register() == i0.op0_register()
    {
        return None;
    }
    let w = width(i0, 0);
    if !matches!(w, 32 | 64) || width(i1, 0) != w {
        return None;
    }
    let (shift_ty, is_rol) = match i0.mnemonic() {
        Shl | Sal => (0u32, false),
        Shr => (1u32, false),
        Sar => (2u32, false),
        Ror => (3u32, false),
        Rol => (3u32, true),
        _ => return None,
    };
    let raw_k = (i0.try_immediate(1).ok()? as u32) & (w - 1);
    if raw_k == 0 {
        return None;
    }
    let k = if is_rol { (w - raw_k) & (w - 1) } else { raw_k };
    let m1 = i1.mnemonic();
    let op_base = match m1 {
        And => 0x0a00_0000u32,
        Or => 0x2a00_0000u32,
        Xor => 0x4a00_0000u32,
        _ => return None,
    };
    let d = gpr(i0.op0_register());
    let r = gpr(i1.op1_register());
    let sf = u32::from(w == 64) << 31;
    let flag_bits = if need_nzcv1 && m1 == And { 0x6000_0000 } else { 0 };
    a.emit(sf | op_base | flag_bits | (shift_ty << 22) | (d << 16) | (k << 10) | (r << 5) | d);
    if need_nzcv1 && matches!(m1, Or | Xor) {
        a.op(sf | 0x6a00_0000, ZR, d, d);
    }
    if mask1 != 0 {
        emit_store_lazy_logic(a, w, d);
    }
    Some(if need_nzcv1 {
        Outcome::set(Nzcv::int(false, false, false))
    } else {
        Outcome::keep()
    })
}

fn emit_store_lazy_fpcmp(a: &mut Asm) {
    a.emit(0xd53b_420a); // mrs x10, nzcv
    a.imm(T2, lazy_flags::OP_FPCMP);
    a.stp_off(T2, T3, 16, lazy_flags::OP_OFF);
}

/// Fuse dead-flag 8-bit `ADD/SUB r8, imm8; MOVZX r32/r64, r8` (same full GPR, e.g. `add r8b, 0xd0; movzx r8d, r8b`)
/// into 2 instructions: `add/sub wd, wd, #imm8; and wd, wd, #0xff` (eliminates `ubfx + mov + add + bfxil + ubfx`).
pub(super) fn try_fuse_alu8_movzx(a: &mut Asm, i0: &I, i1: &I, mask0: u32, need_nzcv0: bool) -> bool {
    if mask0 != 0
        || need_nzcv0
        || !matches!(i0.mnemonic(), Add | Sub)
        || i1.mnemonic() != Movzx
        || i0.has_lock_prefix()
        || i1.has_lock_prefix()
        || i0.op0_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
        || i1.op1_kind() != OpKind::Register
        || width(i0, 0) != 8
        || width(i1, 1) != 8
        || !matches!(width(i1, 0), 32 | 64)
        || is_high_byte(i0.op0_register())
        || i1.op1_register() != i0.op0_register()
        || i1.op0_register().full_register() != i0.op0_register().full_register()
    {
        return false;
    }
    let Ok(raw) = i0.try_immediate(1) else {
        return false;
    };
    let imm8 = (raw & 0xff) as u32;
    let d = gpr(i0.op0_register());
    if imm8 != 0 {
        if i0.mnemonic() == Add {
            a.add_imm(d, d, imm8, false, 32, false);
        } else {
            a.sub_imm(d, d, imm8, false, 32, false);
        }
    }
    a.emit(0x1200_1c00 | (d << 5) | d); // and wd, wd, #0xff (zero-extends xd cleanly!)
    true
}

/// Emit register-only `CMP A, B` or `TEST A, B` (equal width 32/64) for ALCHEMY predicate fusions,
/// optionally recording lazy flags BEFORE a following `CSEL`/`CSET` modifies `D`.
fn emit_pred_cmp_test(a: &mut Asm, q: &I, mask_q: u32) -> Option<bool> {
    if q.has_lock_prefix() || q.op0_kind() != OpKind::Register || !q.op0_register().is_gpr() {
        return None;
    }
    let qw = width(q, 0);
    if !matches!(qw, 32 | 64) {
        return None;
    }
    let is_cmp = match q.mnemonic() {
        Cmp => true,
        Test => false,
        _ => return None,
    };
    let lhs = gpr(q.op0_register());
    let sf = u32::from(qw == 64) << 31;
    if q.op1_kind() == OpKind::Register && q.op1_register().is_gpr() && width(q, 1) == qw {
        let rhs = gpr(q.op1_register());
        if is_cmp {
            if mask_q != 0 {
                emit_store_lazy_binop(a, lazy_flags::KIND_SUB, qw, lhs, rhs);
            }
            a.op(sf | 0x6b00_0000, ZR, lhs, rhs); // subs zr, lhs, rhs
        } else {
            if mask_q != 0 {
                a.op(sf | 0x6a00_0000, T3, lhs, rhs); // ands t3, lhs, rhs
                emit_store_lazy_logic(a, qw, T3);
            } else {
                a.op(sf | 0x6a00_0000, ZR, lhs, rhs); // tst lhs, rhs
            }
        }
        return Some(is_cmp);
    }
    if let Ok(raw) = q.try_immediate(1) {
        let v = if qw == 32 { raw as u32 as u64 } else { raw };
        if is_cmp {
            let sv = if qw == 32 { raw as i32 as i64 } else { raw as i64 };
            let (enc_ok, is_neg, abs_v) = if (0..4096).contains(&sv) {
                (true, false, sv as u32)
            } else if (-4095..0).contains(&sv) {
                (true, true, (-sv) as u32)
            } else {
                (false, false, 0)
            };
            if enc_ok {
                if mask_q != 0 {
                    emit_store_lazy_binop_imm(a, lazy_flags::KIND_SUB, qw, lhs, v);
                }
                if is_neg {
                    a.add_imm(ZR, lhs, abs_v, false, qw, true);
                } else {
                    a.sub_imm(ZR, lhs, abs_v, false, qw, true);
                }
                return Some(true);
            }
        } else if let Some(enc) = hex_spell::arm64::encode_logical_imm(v, qw) {
            if mask_q != 0 {
                a.emit(sf | 0x7200_0000 | enc | (lhs << 5) | T3);
                emit_store_lazy_logic(a, qw, T3);
            } else {
                a.emit(sf | 0x7200_0000 | enc | (lhs << 5) | ZR);
            }
            return Some(false);
        }
    }
    None
}

fn pred_cc(i: &I, is_cmp: bool) -> Option<u32> {
    if !is_cmp
        && !matches!(
            i.mnemonic(),
            Sete | Setne | Sets | Setns | Cmove | Cmovne | Cmovs | Cmovns
        )
    {
        return None;
    }
    crate::alu::native(i, is_cmp, false)
}

/// ALCHEMY Wave 2 silicon-cleared `carry_pair` fusion (97 real OpenTTD sites, +21..23.8% A78/X1,
/// 0 losses across A55/A78/X1):
/// `XOR D, D / CMP A, 1 / SETAE D.lo8 / SBB T, T / ADD T, C` (`2 <= C <= 4095`, `D != A, T`,
/// dead flags after `ADD`) -> `CMP A, #1 / CSET WD, HS / ADD T, D, #(C - 1)`.
pub(super) fn try_fuse_carry_pair(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    i2: &I,
    i3: &I,
    i4: &I,
) -> bool {
    if i0.mnemonic() != Xor
        || i1.mnemonic() != Cmp
        || i2.mnemonic() != Setae
        || i3.mnemonic() != Sbb
        || i4.mnemonic() != Add
        || i0.has_lock_prefix()
        || i1.has_lock_prefix()
        || i3.has_lock_prefix()
        || i4.has_lock_prefix()
        || i0.op0_kind() != OpKind::Register
        || i0.op1_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
        || i2.op0_kind() != OpKind::Register
        || i3.op0_kind() != OpKind::Register
        || i3.op1_kind() != OpKind::Register
        || i4.op0_kind() != OpKind::Register
    {
        return false;
    }
    let w0 = width(i0, 0);
    let w1 = width(i1, 0);
    let w3 = width(i3, 0);
    let w4 = width(i4, 0);
    if !matches!(w0, 32 | 64)
        || !matches!(w1, 32 | 64)
        || !matches!(w3, 32 | 64)
        || w4 != w3
        || i0.op0_register() != i0.op1_register()
        || !i2.op0_register().is_gpr8()
        || is_high_byte(i2.op0_register())
        || i3.op0_register() != i3.op1_register()
        || i4.op0_register() != i3.op0_register()
    {
        return false;
    }
    let d_full = i0.op0_register().full_register();
    let a_full = i1.op0_register().full_register();
    let t_full = i3.op0_register().full_register();
    if i2.op0_register().full_register() != d_full
        || d_full == a_full
        || d_full == t_full
        || d_full == Reg::RSP
        || a_full == Reg::RSP
        || t_full == Reg::RSP
    {
        return false;
    }
    let Ok(cmp_imm) = i1.try_immediate(1) else {
        return false;
    };
    let cmp_val = if w1 == 32 { cmp_imm as u32 as u64 } else { cmp_imm };
    if cmp_val != 1 {
        return false;
    }
    let Ok(add_imm) = i4.try_immediate(1) else {
        return false;
    };
    let c = if w4 == 32 { add_imm as u32 as u64 } else { add_imm };
    if !(2..=4095).contains(&c) {
        return false;
    }
    let d_h = gpr(d_full);
    let a_h = gpr(a_full);
    let t_h = gpr(t_full);
    a.sub_imm(ZR, a_h, 1, false, w1, true); // cmp wa/xa, #1
    a.emit(0x1a9f_37e0 | d_h); // cset wd, hs (zero-extends xd!)
    a.add_imm(t_h, d_h, (c - 1) as u32, false, w4, false); // add wt/xt, wd/xd, #(C-1)
    true
}

/// ALCHEMY Wave 2 silicon-cleared `select_zero` fusion (47 real sites, +8..31.9% bare,
/// 0 losses across A55/A78/X1):
/// `XOR D, D / TEST A, A / CMOVcc D, X` (`D != A, X`, no RSP) -> `TST A, A / CSEL D, X, ZR, cc`.
/// Supports full-width 32/64-bit `TEST` (`EQ/NE/GT/LE/MI/PL/LT/GE`) and low-byte 8-bit `TEST`
/// (`EQ/NE`, dead flags after `CMOVcc`).
pub(super) fn try_fuse_select_zero(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    i2: &I,
    mask1: u32,
    nzcv_live_after: bool,
) -> Option<Outcome> {
    if i0.mnemonic() != Xor
        || i1.mnemonic() != Test
        || i0.has_lock_prefix()
        || i1.has_lock_prefix()
        || i2.has_lock_prefix()
        || i0.op0_kind() != OpKind::Register
        || i0.op1_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
        || i1.op1_kind() != OpKind::Register
        || i2.op0_kind() != OpKind::Register
        || i2.op1_kind() != OpKind::Register
        || !i0.op0_register().is_gpr()
        || !i1.op0_register().is_gpr()
        || !i2.op0_register().is_gpr()
        || !i2.op1_register().is_gpr()
    {
        return None;
    }
    let w0 = width(i0, 0);
    let w1 = width(i1, 0);
    let w2 = width(i2, 0);
    if !matches!(w0, 32 | 64)
        || !matches!(w1, 8 | 32 | 64)
        || !matches!(w2, 32 | 64)
        || i0.op0_register() != i0.op1_register()
        || i1.op0_register() != i1.op1_register()
        || (w1 == 8 && is_high_byte(i1.op0_register()))
    {
        return None;
    }
    let d_full = i0.op0_register().full_register();
    let a_full = i1.op0_register().full_register();
    let x_full = i2.op1_register().full_register();
    if i2.op0_register().full_register() != d_full
        || d_full == a_full
        || d_full == x_full
        || d_full == Reg::RSP
        || a_full == Reg::RSP
        || x_full == Reg::RSP
    {
        return None;
    }
    let cc = if w1 == 8 {
        if mask1 != 0 || nzcv_live_after {
            return None;
        }
        match i2.mnemonic() {
            Cmove => EQ,
            Cmovne => NE,
            _ => return None,
        }
    } else {
        match i2.mnemonic() {
            Cmove => EQ,
            Cmovne => NE,
            Cmovs => 4,       // MI
            Cmovns => 5,      // PL
            Cmovl => LT,      // LT (V=0 after ANDS -> N==1)
            Cmovge => LT ^ 1, // GE (V=0 after ANDS -> N==0)
            Cmovg => 12,      // GT (Z==0 && N==V -> Z==0 && N==0)
            Cmovle => 13,     // LE (Z==1 || N!=V -> Z==1 || N==1)
            _ => return None,
        }
    };
    let d_h = gpr(d_full);
    let a_h = gpr(a_full);
    let x_h = gpr(x_full);
    let sf2 = u32::from(w2 == 64) << 31;
    if w1 == 8 {
        a.emit(0x7200_1c1f | (a_h << 5)); // tst wa, #0xff
        a.emit(sf2 | 0x1a80_0000 | (ZR << 16) | (cc << 12) | (x_h << 5) | d_h); // csel d, x, zr, cc
        Some(Outcome::clobber())
    } else {
        let sf1 = u32::from(w1 == 64) << 31;
        a.op(sf1 | 0x6a00_0000, ZR, a_h, a_h); // tst wa/xa, wa/xa
        if mask1 != 0 {
            emit_store_lazy_logic(a, w1, a_h);
        }
        a.emit(sf2 | 0x1a80_0000 | (ZR << 16) | (cc << 12) | (x_h << 5) | d_h); // csel d, x, zr, cc
        Some(Outcome::set(Nzcv::int(false, false, false)))
    }
}

/// ALCHEMY Wave 2 silicon-cleared `select_neg` fusion (15 real sites, +33..48.4% across
/// A55/A78/X1):
/// `MOV D, S / NEG D / TEST A, A / CMOVcc D, S` (`D != S, A`, dead flags after `CMOVcc`)
/// -> `TST WA, #255` (or `TST A, A`) `/ CNEG D, S, inv(cc)` (`CSNEG D, S, S, cc`).
pub(super) fn try_fuse_select_neg(a: &mut Asm, i0: &I, i1: &I, i2: &I, i3: &I) -> bool {
    if i0.mnemonic() != Mov
        || i1.mnemonic() != Neg
        || i2.mnemonic() != Test
        || i0.has_lock_prefix()
        || i1.has_lock_prefix()
        || i2.has_lock_prefix()
        || i3.has_lock_prefix()
        || i0.op0_kind() != OpKind::Register
        || i0.op1_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
        || i2.op0_kind() != OpKind::Register
        || i2.op1_kind() != OpKind::Register
        || i3.op0_kind() != OpKind::Register
        || i3.op1_kind() != OpKind::Register
        || !i0.op0_register().is_gpr()
        || !i0.op1_register().is_gpr()
        || !i2.op0_register().is_gpr()
    {
        return false;
    }
    let w = width(i0, 0);
    let w2 = width(i2, 0);
    if !matches!(w, 32 | 64)
        || width(i1, 0) != w
        || width(i3, 0) != w
        || !matches!(w2, 8 | 32 | 64)
        || i1.op0_register() != i0.op0_register()
        || i2.op0_register() != i2.op1_register()
        || (w2 == 8 && is_high_byte(i2.op0_register()))
        || i3.op0_register() != i0.op0_register()
        || i3.op1_register() != i0.op1_register()
    {
        return false;
    }
    let d_full = i0.op0_register().full_register();
    let s_full = i0.op1_register().full_register();
    let a_full = i2.op0_register().full_register();
    if d_full == s_full
        || d_full == a_full
        || d_full == Reg::RSP
        || s_full == Reg::RSP
        || a_full == Reg::RSP
    {
        return false;
    }
    let Some(cc) = (if w2 == 8 {
        match i3.mnemonic() {
            Cmove => Some(EQ),
            Cmovne => Some(NE),
            _ => None,
        }
    } else {
        match i3.mnemonic() {
            Cmove => Some(EQ),
            Cmovne => Some(NE),
            Cmovs => Some(4),
            Cmovns => Some(5),
            Cmovl => Some(LT),
            Cmovge => Some(LT ^ 1),
            Cmovg => Some(12),
            Cmovle => Some(13),
            _ => None,
        }
    }) else {
        return false;
    };
    let d_h = gpr(d_full);
    let s_h = gpr(s_full);
    let a_h = gpr(a_full);
    if w2 == 8 {
        a.emit(0x7200_1c1f | (a_h << 5)); // tst wa, #0xff
    } else {
        let sf2 = u32::from(w2 == 64) << 31;
        a.op(sf2 | 0x6a00_0000, ZR, a_h, a_h); // tst wa/xa, wa/xa
    }
    let sf = u32::from(w == 64) << 31;
    // csneg wd/xd, ws/xs, ws/xs, cc == cneg d, s, inv(cc) (if cc { d = s } else { d = -s })
    a.emit(sf | 0x5a80_0400 | (s_h << 16) | (cc << 12) | (s_h << 5) | d_h);
    true
}

/// ALCHEMY Wave 2 silicon-cleared `extract` fusion (49 real sites, +20..48.2% across
/// A55/A78/X1):
/// `MOV D, S / SHR D, #k / AND D, #mask` (`0 < k < w`, positive low mask of `m` ones,
/// dead flags after `AND`) -> single `UBFX D, S, #k, #m`.
/// Returns `Some(zext_width)` on success (`8`, `16`, `32`, or `0`).
pub(super) fn try_fuse_mov_shr_and(a: &mut Asm, i0: &I, i1: &I, i2: &I) -> Option<u8> {
    if i0.mnemonic() != Mov
        || i1.mnemonic() != Shr
        || i2.mnemonic() != And
        || i0.has_lock_prefix()
        || i1.has_lock_prefix()
        || i2.has_lock_prefix()
        || i0.op0_kind() != OpKind::Register
        || i0.op1_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
        || i2.op0_kind() != OpKind::Register
        || !i0.op0_register().is_gpr()
        || !i0.op1_register().is_gpr()
    {
        return None;
    }
    let w0 = width(i0, 0);
    let w1 = width(i1, 0);
    let w2 = width(i2, 0);
    if !matches!(w0, 32 | 64)
        || w1 != w0
        || !matches!(w2, 32 | 64)
        || (w0 == 32 && w2 == 64)
        || i1.op0_register() != i0.op0_register()
    {
        return None;
    }
    let d_full = i0.op0_register().full_register();
    let s_full = i0.op1_register().full_register();
    if d_full == s_full
        || i2.op0_register().full_register() != d_full
        || d_full == Reg::RSP
        || s_full == Reg::RSP
    {
        return None;
    }
    let k = (i1.try_immediate(1).ok()? as u32) & (w0 - 1);
    if k == 0 {
        return None;
    }
    let raw_mask = i2.try_immediate(1).ok()?;
    let mask_val = if w2 == 32 {
        raw_mask as u32 as u64
    } else {
        raw_mask
    };
    if mask_val == 0 || (mask_val & mask_val.wrapping_add(1)) != 0 {
        return None;
    }
    let m = mask_val.trailing_ones();
    let eff_m = m.min(w0 - k);
    if eff_m == 0 || eff_m >= w0 {
        return None;
    }
    let d_h = gpr(d_full);
    let s_h = gpr(s_full);
    if w0 == 64 {
        let immr = k & 63;
        let imms = (k + eff_m - 1) & 63;
        a.emit(0xd340_0000 | (immr << 16) | (imms << 10) | (s_h << 5) | d_h); // ubfx xd, xs, #k, #eff_m
    } else {
        let immr = k & 31;
        let imms = (k + eff_m - 1) & 31;
        a.emit(0x5300_0000 | (immr << 16) | (imms << 10) | (s_h << 5) | d_h); // ubfx wd, ws, #k, #eff_m
    }
    Some(if eff_m <= 8 {
        8
    } else if eff_m <= 16 {
        16
    } else if eff_m <= 32 {
        32
    } else {
        0
    })
}

/// ALCHEMY silicon-cleared `zero_set` fusion (24/24 wins, +29.5%..+73.7% across A55/A78/X1):
/// `XOR D, D / CMP|TEST A, B / SETcc D.lo8` (guard `D != A, B`) -> `CMP|TST A, B / CSET WD, cond`.
pub(super) fn try_fuse_zero_set(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    i2: &I,
    mask_q: u32,
) -> Option<Outcome> {
    if i0.mnemonic() != Xor
        || i0.has_lock_prefix()
        || i0.op0_kind() != OpKind::Register
        || i0.op1_kind() != OpKind::Register
        || i0.op0_register() != i0.op1_register()
        || !matches!(width(i0, 0), 32 | 64)
        || i2.op0_kind() != OpKind::Register
        || !i2.op0_register().is_gpr8()
        || is_high_byte(i2.op0_register())
    {
        return None;
    }
    let d_full = i0.op0_register().full_register();
    if i2.op0_register().full_register() != d_full {
        return None;
    }
    if i1.op0_kind() != OpKind::Register || !i1.op0_register().is_gpr() {
        return None;
    }
    if i1.op0_register().full_register() == d_full
        || (i1.op1_kind() == OpKind::Register
            && i1.op1_register().is_gpr()
            && i1.op1_register().full_register() == d_full)
    {
        return None;
    }
    let is_cmp = match i1.mnemonic() {
        Cmp => true,
        Test => false,
        _ => return None,
    };
    let cc = pred_cc(i2, is_cmp)?;
    // 8-bit `TEST r8, imm8` + `SETE`/`SETNE` fast path (`xor ecx, ecx; test al, 1; sete cl` -> 2/4 insns!).
    // Restricting to `(imm8 & 0x80) == 0` guarantees `N == 0 == SF(8-bit)` AND `Z == ZF(8-bit)` for all consumers.
    if !is_cmp
        && width(i1, 0) == 8
        && !is_high_byte(i1.op0_register())
        && matches!(i2.mnemonic(), Sete | Setne)
        && let Ok(raw) = i1.try_immediate(1)
    {
        let imm8 = (raw & 0xff) as u64;
        if (imm8 & 0x80) == 0
            && let Some(enc) = hex_spell::arm64::encode_logical_imm(imm8, 32)
        {
            let lhs = gpr(i1.op0_register());
            if mask_q != 0 {
                a.emit(0x7200_0000 | enc | (lhs << 5) | T3); // ands w10, w_lhs, #imm8
                emit_store_lazy_logic(a, 8, T3);
            } else {
                a.emit(0x7200_0000 | enc | (lhs << 5) | ZR); // tst w_lhs, #imm8
            }
            let d = gpr(d_full);
            a.emit(0x1a9f_07e0 | ((cc ^ 1) << 12) | d); // cset wd, eq/ne
            return Some(Outcome::set(Nzcv::int(false, false, false)));
        }
    }
    let _ = emit_pred_cmp_test(a, i1, mask_q)?;
    let d = gpr(d_full);
    // cset wd, cc == csinc wd, wzr, wzr, invert(cc) — zero-extends xd cleanly!
    a.emit(0x1a9f_07e0 | ((cc ^ 1) << 12) | d);
    Some(Outcome::set(Nzcv::int(is_cmp, false, false)))
}

/// ALCHEMY silicon-cleared `copy_first` & `compare_first` fusions (915 OpenTTD sites,
/// +27.9%..+31.9% bare, 0 losses across A55/A78/X1):
/// - `MOV D, F / CMP|TEST A, B / CMOVcc D, T` (`D != A, B`) -> `CMP|TST A, B / CSEL D, T, F, cond`
/// - `CMP|TEST A, B / MOV D, F / CMOVcc D, T` (`D` may alias `A`/`B`) -> `CMP|TST A, B / CSEL D, T, F, cond`
pub(super) fn try_fuse_cmov_pred(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    i2: &I,
    mask_q: u32,
) -> Option<Outcome> {
    let (mov_i, q_i, copy_first) = if i0.mnemonic() == Mov && matches!(i1.mnemonic(), Cmp | Test) {
        (i0, i1, true)
    } else if matches!(i0.mnemonic(), Cmp | Test) && i1.mnemonic() == Mov {
        (i1, i0, false)
    } else {
        return None;
    };
    if mov_i.op0_kind() != OpKind::Register
        || mov_i.op1_kind() != OpKind::Register
        || i2.op0_kind() != OpKind::Register
        || i2.op1_kind() != OpKind::Register
        || !mov_i.op0_register().is_gpr()
        || !mov_i.op1_register().is_gpr()
        || !i2.op0_register().is_gpr()
        || !i2.op1_register().is_gpr()
    {
        return None;
    }
    let w = width(mov_i, 0);
    if !matches!(w, 32 | 64)
        || width(i2, 0) != w
        || i2.op0_register() != mov_i.op0_register()
    {
        return None;
    }
    let d_full = mov_i.op0_register().full_register();
    let f_full = mov_i.op1_register().full_register();
    let t_full = i2.op1_register().full_register();
    if d_full == f_full || d_full == t_full || f_full == t_full {
        return None;
    }
    if q_i.op0_kind() != OpKind::Register || !q_i.op0_register().is_gpr() {
        return None;
    }
    if copy_first
        && (q_i.op0_register().full_register() == d_full
            || (q_i.op1_kind() == OpKind::Register
                && q_i.op1_register().is_gpr()
                && q_i.op1_register().full_register() == d_full))
    {
        return None;
    }
    let is_cmp = q_i.mnemonic() == Cmp;
    let cc = pred_cc(i2, is_cmp)?;
    let _ = emit_pred_cmp_test(a, q_i, mask_q)?;
    let sf = u32::from(w == 64) << 31;
    let d = gpr(d_full);
    let t = gpr(t_full);
    let f = gpr(f_full);
    // csel wd/xd, wt/xt, wf/xf, cc (32-bit CSEL always zero-extends xd, matching x86-64 CMOVcc!)
    a.emit(sf | 0x1a80_0000 | (f << 16) | (cc << 12) | (t << 5) | d);
    Some(Outcome::set(Nzcv::int(is_cmp, false, false)))
}

/// Fuse `LEA dst, [base + idx*scale]; INC/DEC dst` (dead flags) when `base + idx*scale` is
/// already cached in `EaCache`/`ea_extra` -> single `ADD/SUB dst, cached, #1`!
pub(super) fn try_fuse_lea_inc_dec(a: &mut Asm, i0: &I, i1: &I, ctx: EmitCtx) -> bool {
    if i0.mnemonic() != Lea
        || !matches!(i1.mnemonic(), Inc | Dec)
        || i1.has_lock_prefix()
        || i0.op0_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
        || i0.op0_register() != i1.op0_register()
        || width(i0, 0) != 64
        || width(i1, 0) != 64
        || i0.is_ip_rel_memory_operand()
        || !i0.memory_base().is_gpr64()
        || !i0.memory_index().is_gpr64()
        || i0.memory_displacement64() != 0
    {
        return false;
    }
    let b = gpr(i0.memory_base());
    let idx = gpr(i0.memory_index());
    let shift = i0.memory_index_scale().trailing_zeros() as u8;
    let Some(cached) = find_ea_base_idx(
        EmitCtx {
            ea_extra_ok: true,
            ..ctx
        },
        b,
        idx,
        shift,
    ) else {
        return false;
    };
    let d = gpr(i0.op0_register());
    if i1.mnemonic() == Inc {
        a.add_imm(d, cached, 1, false, 64, false);
    } else {
        a.sub_imm(d, cached, 1, false, 64, false);
    }
    true
}

/// Fuse consecutive non-faulting reg-reg scalar FP arithmetic ops (`addss/subss/mulss/divss`
/// or `addsd/subsd/mulsd/divsd`) writing the SAME XMM register:
/// - Host-mapped `dst` whose upper lanes must be preserved (`>= 2` ops): compute in `s14`/`d14`
///   and emit `INS` ONCE at the end (eliminating intermediate `INS` pipeline stalls on nbody).
/// - Spilled `xmm14/15` (`>= 2` ops, or leading `movaps/movapd/movups/movupd/movdqa/movdqu` copy
///   from a host-mapped XMM + `>= 1` scalar FP ops when upper lanes are dead): keep the chain in
///   `s14`/`d14` with at most ONE load and ONE store (eliminating STLF stalls on rasterizer!).
pub(super) fn try_fuse_scalar_fp_chain(
    a: &mut Asm,
    insns: &[I],
    k: usize,
    fall_idx: &[Option<usize>],
    mut can_consume: impl FnMut(usize) -> bool,
    ctx: EmitCtx,
) -> usize {
    if !(ctx.fast_fp || ctx.spec_fp) {
        return 0;
    }
    let i0 = &insns[k];
    if i0.op0_kind() != OpKind::Register
        || i0.op1_kind() != OpKind::Register
        || !i0.op0_register().is_xmm()
        || !i0.op1_register().is_xmm()
    {
        return 0;
    }
    let m0 = i0.mnemonic();
    let dst_reg = i0.op0_register();
    let dst_num = dst_reg.number();
    let dst_host = xmm_host(dst_reg, ctx.xmm_remap);
    // Optional leading register copy `movaps/movapd/... xmm14/15, xmm_host` into spilled `dst`.
    let lead_copy_src = if dst_host.is_none()
        && matches!(m0, Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu)
    {
        let Some(v) = xmm_host(i0.op1_register(), ctx.xmm_remap) else {
            return 0;
        };
        if k + 1 >= insns.len() || fall_idx[k] != Some(k + 1) || !can_consume(k + 1) {
            return 0;
        }
        Some(v)
    } else {
        None
    };
    let first_fp_idx = if lead_copy_src.is_some() { k + 1 } else { k };
    let f0 = &insns[first_fp_idx];
    let fm0 = f0.mnemonic();
    let is_f64 = match fm0 {
        Addss | Subss | Mulss | Divss => false,
        Addsd | Subsd | Mulsd | Divsd => true,
        _ => return 0,
    };
    if f0.op0_kind() != OpKind::Register
        || f0.op1_kind() != OpKind::Register
        || f0.op0_register() != dst_reg
        || !f0.op1_register().is_xmm()
    {
        return 0;
    }
    let hi_dead = if is_f64 {
        (ctx.xmm_hi64_dead & (1u16 << dst_num)) != 0
    } else {
        (ctx.xmm_hi96_dead & (1u16 << dst_num)) != 0
    };
    let clobber_ok = if lead_copy_src.is_some() {
        // Upper lanes of `dst` came from `lead_copy_src`, NOT old `dst` -> require dead upper lanes!
        if !hi_dead {
            return 0;
        }
        true
    } else if is_f64 {
        (ctx.xmm_hi64_clobber_ok & (1u16 << dst_num)) != 0
    } else {
        (ctx.xmm_hi96_clobber_ok & (1u16 << dst_num)) != 0
    };
    if dst_host.is_some() && clobber_ok {
        return 0;
    }
    let init_lhs_opt = lead_copy_src.or(dst_host);
    let src0_v = if f0.op1_register() == dst_reg {
        init_lhs_opt.unwrap_or(14)
    } else if let Some(v) = xmm_host(f0.op1_register(), ctx.xmm_remap) {
        v
    } else {
        return 0;
    };
    let mut fp_len = 1usize;
    let mut ops = [(fm0, src0_v); 8];
    while fp_len < ops.len() && first_fp_idx + fp_len < insns.len() {
        let prev = first_fp_idx + fp_len - 1;
        let cur = first_fp_idx + fp_len;
        if fall_idx[prev] != Some(cur) || !can_consume(cur) {
            break;
        }
        let ci = &insns[cur];
        let cm = ci.mnemonic();
        let ok_m = if is_f64 {
            matches!(cm, Addsd | Subsd | Mulsd | Divsd)
        } else {
            matches!(cm, Addss | Subss | Mulss | Divss)
        };
        if !ok_m
            || ci.op0_kind() != OpKind::Register
            || ci.op1_kind() != OpKind::Register
            || ci.op0_register() != dst_reg
            || !ci.op1_register().is_xmm()
        {
            break;
        }
        let sv = if ci.op1_register() == dst_reg {
            14
        } else if let Some(v) = xmm_host(ci.op1_register(), ctx.xmm_remap) {
            v
        } else {
            break;
        };
        ops[fp_len] = (cm, sv);
        fp_len += 1;
    }
    let total_len = fp_len + usize::from(lead_copy_src.is_some());
    if total_len < 2 {
        return 0;
    }
    let ty = u32::from(is_f64) << 22;
    let init_lhs = if let Some(v) = init_lhs_opt {
        v
    } else {
        a.vldr_uimm(14, 17, off::xmm(dst_num), if clobber_ok { 128 } else if is_f64 { 64 } else { 32 });
        14
    };
    for (idx, &(om, sv)) in ops[..fp_len].iter().enumerate() {
        let lhs = if idx == 0 { init_lhs } else { 14 };
        match om {
            Addss | Addsd => a.emit(0x1e20_2800 | ty | (sv << 16) | (lhs << 5) | 14),
            Subss | Subsd => a.emit(0x1e20_3800 | ty | (sv << 16) | (lhs << 5) | 14),
            Mulss | Mulsd => a.emit(0x1e20_0800 | ty | (sv << 16) | (lhs << 5) | 14),
            Divss | Divsd => a.emit(0x1e20_1800 | ty | (sv << 16) | (lhs << 5) | 14),
            _ => unreachable!(),
        }
    }
    if let Some(dst_v) = dst_host {
        let lane_ins = if is_f64 { 0x6e08_0400 } else { 0x6e04_0400 };
        a.emit(lane_ins | (14 << 5) | dst_v);
    } else {
        // Spilled xmm14/15: store 128-bit `q14` when `clobber_ok` (scalar op already zeroed upper lanes -> no STLF stall!).
        let st_w = if clobber_ok { 128 } else if is_f64 { 64 } else { 32 };
        a.vstr_uimm(14, 17, off::xmm(dst_num), st_w);
    }
    total_len
}

/// 3-instruction shifted-operand ALU fusion:
/// `MOV rd, rs; SHL/SHR/SAR/ROR rd, #k; XOR/OR/AND/ADD rd, rm` -> single ARM64 shifted-register op!
/// Directly fuses xorshift/hash idioms (`mov ecx, esi; shr ecx, 13; xor ecx, esi` -> `eor w0, w25, w25, lsr #13`).
pub(super) fn try_fuse_mov_shift_op(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    i2: &I,
    mask2: u32,
    need_nzcv2: bool,
) -> Option<Outcome> {
    if i0.mnemonic() != Mov
        || i0.op0_kind() != OpKind::Register
        || i0.op1_kind() != OpKind::Register
        || i1.has_lock_prefix()
        || i2.has_lock_prefix()
        || i1.op0_kind() != OpKind::Register
        || i2.op0_kind() != OpKind::Register
        || i2.op1_kind() != OpKind::Register
    {
        return None;
    }
    let w = width(i0, 0);
    if !matches!(w, 32 | 64)
        || width(i1, 0) != w
        || width(i2, 0) != w
        || i0.op0_register() == i0.op1_register()
        || i1.op0_register() != i0.op0_register()
        || i2.op0_register() != i0.op0_register()
        || i2.op1_register() == i0.op0_register()
    {
        return None;
    }
    let (shift_ty, is_rol) = match i1.mnemonic() {
        Shl | Sal => (0u32, false),
        Shr => (1u32, false),
        Sar => (2u32, false),
        Ror => (3u32, false),
        Rol => (3u32, true),
        _ => return None,
    };
    let raw_k = (i1.try_immediate(1).ok()? as u32) & (w - 1);
    if raw_k == 0 {
        return None;
    }
    let k = if is_rol { (w - raw_k) & (w - 1) } else { raw_k };
    let m2 = i2.mnemonic();
    if m2 == Add && (shift_ty == 3 || mask2 != 0) {
        return None;
    }
    let op_base = match m2 {
        Add => 0x0b00_0000u32,
        And => 0x0a00_0000u32,
        Or => 0x2a00_0000u32,
        Xor => 0x4a00_0000u32,
        _ => return None,
    };
    let logical = m2 != Add;
    let d = gpr(i0.op0_register());
    let s = gpr(i0.op1_register());
    let m = gpr(i2.op1_register());
    let sf = u32::from(w == 64) << 31;
    let flag_bits = if !need_nzcv2 || matches!(m2, Or | Xor) {
        0
    } else if logical {
        0x6000_0000
    } else {
        0x2000_0000
    };
    // ARM64 shifted-register format: op Rd, Rn (unshifted = rm), Rm (shifted = rs), shift #k.
    a.emit(sf | op_base | flag_bits | (shift_ty << 22) | (s << 16) | (k << 10) | (m << 5) | d);
    if need_nzcv2 && matches!(m2, Or | Xor) {
        a.op(sf | 0x6a00_0000, ZR, d, d);
    }
    if mask2 != 0 {
        emit_store_lazy_logic(a, w, d);
    }
    Some(if need_nzcv2 {
        Outcome::set(Nzcv::int(false, false, false))
    } else {
        Outcome::keep()
    })
}

/// 2-instruction SIMD fusion:
/// 1. `MOVD/MOVQ xmm, gpr; PSHUFD $0/$0x44, xmm, xmm` -> single `DUP Vd.4S/2D, Wn/Xn`.
/// 2. 3-address SSE2 integer/bitwise/unpack: `MOVDQA/MOVAPS/... xmm_d, xmm_s; <op> xmm_d, xmm_m` -> single 3-addr NEON op.
/// 3. 3-address SSE2 packed & scalar FP (when NaN payload dead or `s == m` for add/mul, and hi-lanes clobber-safe for scalar!).
pub(super) fn try_fuse_simd_pair(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    ctx1: EmitCtx,
    i1_non_faulting: bool,
) -> bool {
    let m0 = i0.mnemonic();
    let m1 = i1.mnemonic();
    // Redundant-zero elimination: `xorps/xorpd/pxor xmm_d, xmm_d` before scalar op that writes
    // `s_d`/`d_d` (ARM64 scalar FP write already zeroes upper bits of `q_d`!).
    if matches!(m0, Xorps | Xorpd | Pxor)
        && i0.op0_kind() == OpKind::Register
        && i0.op1_kind() == OpKind::Register
        && i0.op0_register().is_xmm()
        && i0.op0_register() == i0.op1_register()
        && i1.op0_kind() == OpKind::Register
        && i1.op0_register() == i0.op0_register()
        && let Some(d) = xmm_host(i0.op0_register(), ctx1.xmm_remap)
    {
        let d_num = i0.op0_register().number();
        if matches!(m1, Sqrtss | Sqrtsd)
            && i1.op1_kind() == OpKind::Register
            && i1.op1_register().is_xmm()
            && i1.op1_register() != i0.op0_register()
        {
            let nan_live = (ctx1.nan_payload_live & (1u16 << d_num)) != 0;
            if ctx1.spec_fp || !nan_live {
                let is_f64 = m1 == Sqrtsd;
                let s = if let Some(v) = xmm_host(i1.op1_register(), ctx1.xmm_remap) {
                    v
                } else {
                    a.vldr_uimm(15, 17, off::xmm(i1.op1_register().number()), if is_f64 { 64 } else { 32 });
                    15
                };
                let ty = u32::from(is_f64) << 22;
                a.emit(0x1e21_c000 | ty | (s << 5) | d); // fsqrt s_d/d_d, s_s/d_s (zeroes upper bits!)
                return true;
            }
        }
        if matches!(m1, Cvtsi2ss | Cvtsi2sd)
            && i1.op1_kind() == OpKind::Register
            && i1.op1_register().is_gpr()
        {
            let iw = width(i1, 1);
            if matches!(iw, 32 | 64) {
                let is_f64 = m1 == Cvtsi2sd;
                let sf = u32::from(iw == 64) << 31;
                let ty = u32::from(is_f64) << 22;
                let src = gpr(i1.op1_register());
                a.emit(sf | 0x1e22_0000 | ty | (src << 5) | d); // scvtf s_d/d_d, w/x_src (zeroes upper bits!)
                return true;
            }
        }
        // `xorps/xorpd/pxor d, d; cmp{eq,lt,le}{ps,pd} d, s` -> 1-insn ARM64 `#0.0` compare!
        // (+0.0 == s -> fcmeq #0.0; +0.0 < s -> fcmgt #0.0; +0.0 <= s -> fcmge #0.0; all false on NaN.)
        if !ctx1.daz_active
            && matches!(m1, Cmpps | Cmppd)
            && i1.op1_kind() == OpKind::Register
            && i1.op1_register().is_xmm()
            && i1.op1_register() != i0.op0_register()
        {
            let pred = i1.immediate8() & 7;
            if let Some(base) = match pred {
                0 => Some(0x4ea0_d800u32), // fcmeq vd, vs, #0.0
                1 => Some(0x4ea0_c800u32), // fcmgt vd, vs, #0.0
                2 => Some(0x6ea0_c800u32), // fcmge vd, vs, #0.0
                _ => None,
            } {
                let s = if let Some(v) = xmm_host(i1.op1_register(), ctx1.xmm_remap) {
                    v
                } else {
                    a.vldr_uimm(15, 17, off::xmm(i1.op1_register().number()), 128);
                    15
                };
                let ty = u32::from(m1 == Cmppd) << 22;
                a.emit(base | ty | (s << 5) | d);
                return true;
            }
        }
    }
    if matches!(m0, Movd | Movq)
        && m1 == Pshufd
        && i0.op0_kind() == OpKind::Register
        && i0.op1_kind() == OpKind::Register
        && i1.op0_kind() == OpKind::Register
        && i1.op1_kind() == OpKind::Register
        && i0.op0_register() == i1.op0_register()
        && i0.op0_register() == i1.op1_register()
        && let Some(d) = xmm_host(i0.op0_register(), ctx1.xmm_remap)
        && let Ok(imm) = i1.try_immediate(2)
    {
        if m0 == Movd && i0.op1_register().is_gpr32() && imm == 0x00 {
            let r = gpr(i0.op1_register());
            a.emit(0x4e04_0c00 | (r << 5) | d); // dup vd.4s, wr
            return true;
        }
        if m0 == Movq && i0.op1_register().is_gpr64() && imm == 0x44 {
            let r = gpr(i0.op1_register());
            a.emit(0x4e08_0c00 | (r << 5) | d); // dup vd.2d, xr
            return true;
        }
    }
    if !matches!(m0, Movdqa | Movdqu | Movaps | Movapd | Movups | Movupd)
        || i0.op0_kind() != OpKind::Register
        || i0.op1_kind() != OpKind::Register
        || i1.op0_kind() != OpKind::Register
        || i0.op0_register() == i0.op1_register()
        || i1.op0_register() != i0.op0_register()
    {
        return false;
    }
    let d_opt = xmm_host(i0.op0_register(), ctx1.xmm_remap);
    let d_num = i0.op0_register().number();
    let s_reg = i0.op1_register();
    // 3-address scalar FP into spilled `xmm14`/`xmm15` (`movaps xmm15, xmm6; subss xmm15, xmm2`)
    // when upper lanes can be clobbered -> 128-bit `str q14, [x17, #off]` (eliminates 16B->4B STLF stall!).
    if d_opt.is_none()
        && i1.op1_kind() == OpKind::Register
        && i1.op1_register() != i0.op0_register()
        && matches!(m1, Addss | Subss | Mulss | Divss | Addsd | Subsd | Mulsd | Divsd)
        && s_reg.is_xmm()
        && i1.op1_register().is_xmm()
    {
        let m_reg = i1.op1_register();
        let is_f64 = matches!(m1, Addsd | Subsd | Mulsd | Divsd);
        let nan_live = (ctx1.nan_payload_live & (1u16 << d_num)) != 0;
        let skip_nan = ctx1.fast_fp
            || ctx1.spec_fp
            || !nan_live
            || (matches!(m1, Addss | Mulss | Addsd | Mulsd) && s_reg == m_reg);
        let clobber_ok = if is_f64 {
            (ctx1.xmm_hi64_clobber_ok & (1u16 << d_num)) != 0
        } else {
            (ctx1.xmm_hi96_clobber_ok & (1u16 << d_num)) != 0
        };
        if skip_nan && clobber_ok {
            let s = if let Some(v) = xmm_host(s_reg, ctx1.xmm_remap) {
                v
            } else {
                a.vldr_uimm(14, 17, off::xmm(s_reg.number()), 128);
                14
            };
            let m = if m_reg == s_reg {
                s
            } else if let Some(v) = xmm_host(m_reg, ctx1.xmm_remap) {
                v
            } else {
                a.vldr_uimm(15, 17, off::xmm(m_reg.number()), 128);
                15
            };
            let ty = u32::from(is_f64) << 22;
            match m1 {
                Addss | Addsd => a.emit(0x1e20_2800 | ty | (m << 16) | (s << 5) | 14),
                Subss | Subsd => a.emit(0x1e20_3800 | ty | (m << 16) | (s << 5) | 14),
                Mulss | Mulsd => a.emit(0x1e20_0800 | ty | (m << 16) | (s << 5) | 14),
                Divss | Divsd => a.emit(0x1e20_1800 | ty | (m << 16) | (s << 5) | 14),
                _ => unreachable!(),
            }
            // Scalar s14/d14 write zeroed upper lanes -> store full 128-bit q14 to prevent STLF stalls!
            a.vstr_uimm(14, 17, off::xmm(d_num), 128);
            return true;
        }
        return false;
    }
    // 3-address `movaps/movapd/movdqa xmm14/15, s; shufps xmm14/15, s, 0x00/0x55/0xaa/0xff` -> splat + 1 store!
    if d_opt.is_none()
        && m1 == Shufps
        && i1.op1_kind() == OpKind::Register
        && i1.op1_register() == s_reg
        && s_reg.is_xmm()
        && let Ok(imm) = i1.try_immediate(2)
        && matches!(imm, 0x00 | 0x55 | 0xaa | 0xff)
    {
        let idx = (imm as u32) & 3;
        let imm5 = (idx << 3) | 4;
        if let Some(s) = xmm_host(s_reg, ctx1.xmm_remap) {
            a.emit(0x4e00_0400 | (imm5 << 16) | (s << 5) | 14); // dup v14.4s, vs.s[idx]
        } else {
            a.vldr_uimm(14, 17, off::xmm(s_reg.number()) + (idx as usize) * 4, 32);
            a.emit(0x4e04_0400 | (14 << 5) | 14); // dup v14.4s, v14.s[0]
        }
        a.vstr_uimm(14, 17, off::xmm(d_num), 128);
        return true;
    }
    let Some(d) = d_opt else {
        return false;
    };
    // 3-address immediate vector shift (`movdqa xmm_d, xmm_s; pslld/psrlw/psrld/... xmm_d, imm8`)!
    if i1.op1_kind() == OpKind::Immediate8
        && matches!(m1, Psllw | Pslld | Psllq | Psrlw | Psrld | Psrlq | Psraw | Psrad)
        && let Some(s) = xmm_host(s_reg, ctx1.xmm_remap)
    {
        let count = i1.immediate8() as u32;
        let (lane_bits, immh_base) = match m1 {
            Psllw | Psrlw | Psraw => (16u32, 16u32),
            Pslld | Psrld | Psrad => (32, 32),
            Psllq | Psrlq => (64, 64),
            _ => unreachable!(),
        };
        if count == 0 {
            a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | d);
            return true;
        }
        if count >= lane_bits {
            if matches!(m1, Psraw | Psrad) {
                let imm = (immh_base * 2) - (lane_bits - 1);
                a.emit(0x4f00_0400 | (imm << 16) | (s << 5) | d);
            } else {
                a.emit(0x4f00_e400 | d);
            }
            return true;
        }
        match m1 {
            Psllw | Pslld | Psllq => {
                let imm = immh_base + count;
                a.emit(0x4f00_5400 | (imm << 16) | (s << 5) | d);
            }
            Psrlw | Psrld | Psrlq => {
                let imm = (immh_base * 2) - count;
                a.emit(0x6f00_0400 | (imm << 16) | (s << 5) | d);
            }
            Psraw | Psrad => {
                let imm = (immh_base * 2) - count;
                a.emit(0x4f00_0400 | (imm << 16) | (s << 5) | d);
            }
            _ => unreachable!(),
        }
        return true;
    }
    // 3-address `movdqa/movaps/... d, s; pshufd d, d, imm8` -> optimal distinct-source NEON shuffle!
    if m1 == Pshufd
        && i1.op1_kind() == OpKind::Register
        && i1.op1_register() == i0.op0_register()
        && s_reg.is_xmm()
    {
        let s = if let Some(v) = xmm_host(s_reg, ctx1.xmm_remap) {
            v
        } else {
            a.vldr_uimm(14, 17, off::xmm(s_reg.number()), 128);
            14
        };
        super::pshufd::emit_pshufd(a, d, s, i1.immediate8());
        return true;
    }
    if i1.op1_kind() == OpKind::Register {
        // Forward `s_reg` for EVERY read of `i0.op0_register()`, including when `i1.op1 == i0.op0`!
        let m_reg = if i1.op1_register() == i0.op0_register() {
            s_reg
        } else {
            i1.op1_register()
        };
        // 3-address `movaps/movapd/movdqa d, s; shufps d, s, 0x00/0x55/0xaa/0xff` -> 1-insn `dup vd.4s, vs.s[lane]`!
        if m1 == Shufps
            && s_reg == m_reg
            && s_reg.is_xmm()
            && let Ok(imm) = i1.try_immediate(2)
            && matches!(imm, 0x00 | 0x55 | 0xaa | 0xff)
        {
            let idx = (imm as u32) & 3;
            let imm5 = (idx << 3) | 4;
            if let Some(s) = xmm_host(s_reg, ctx1.xmm_remap) {
                a.emit(0x4e00_0400 | (imm5 << 16) | (s << 5) | d); // dup vd.4s, vs.s[idx]
            } else {
                a.vldr_uimm(14, 17, off::xmm(s_reg.number()) + (idx as usize) * 4, 32);
                a.emit(0x4e04_0400 | (14 << 5) | d); // dup vd.4s, v14.s[0]
            }
            return true;
        }
        // Fast 3-address reg-reg bitwise, integer, compare, min/max, and unpack ops (also spilled s == m!).
        if let (Some(s), Some(m)) = (
            xmm_host(s_reg, ctx1.xmm_remap),
            xmm_host(m_reg, ctx1.xmm_remap),
        ) {
            let word = match m1 {
                Pxor | Xorps | Xorpd => Some(0x6e20_1c00 | (m << 16) | (s << 5) | d),
                Pand | Andps | Andpd => Some(0x4e20_1c00 | (m << 16) | (s << 5) | d),
                Por | Orps | Orpd => Some(0x4ea0_1c00 | (m << 16) | (s << 5) | d),
                Pandn | Andnps | Andnpd => Some(0x4e60_1c00 | (s << 16) | (m << 5) | d),
                Paddb => Some(0x4e20_8400 | (m << 16) | (s << 5) | d),
                Paddw => Some(0x4e60_8400 | (m << 16) | (s << 5) | d),
                Paddd => Some(0x4ea0_8400 | (m << 16) | (s << 5) | d),
                Paddq => Some(0x4ee0_8400 | (m << 16) | (s << 5) | d),
                Psubb => Some(0x6e20_8400 | (m << 16) | (s << 5) | d),
                Psubw => Some(0x6e60_8400 | (m << 16) | (s << 5) | d),
                Psubd => Some(0x6ea0_8400 | (m << 16) | (s << 5) | d),
                Psubq => Some(0x6ee0_8400 | (m << 16) | (s << 5) | d),
                Pmullw => Some(0x4e60_9c00 | (m << 16) | (s << 5) | d),
                Pcmpeqb => Some(0x6e20_8c00 | (m << 16) | (s << 5) | d),
                Pcmpeqw => Some(0x6e60_8c00 | (m << 16) | (s << 5) | d),
                Pcmpeqd => Some(0x6ea0_8c00 | (m << 16) | (s << 5) | d),
                Pcmpgtb => Some(0x4e20_3400 | (m << 16) | (s << 5) | d),
                Pcmpgtw => Some(0x4e60_3400 | (m << 16) | (s << 5) | d),
                Pcmpgtd => Some(0x4ea0_3400 | (m << 16) | (s << 5) | d),
                Pmaxsw => Some(0x4e60_6400 | (m << 16) | (s << 5) | d),
                Pminsw => Some(0x4e60_6c00 | (m << 16) | (s << 5) | d),
                Pmaxub => Some(0x6e20_6400 | (m << 16) | (s << 5) | d),
                Pminub => Some(0x6e20_6c00 | (m << 16) | (s << 5) | d),
                Punpcklbw => Some(0x4e00_3800 | (m << 16) | (s << 5) | d),
                Punpckhbw => Some(0x4e00_7800 | (m << 16) | (s << 5) | d),
                Punpcklwd => Some(0x4e40_3800 | (m << 16) | (s << 5) | d),
                Punpckhwd => Some(0x4e40_7800 | (m << 16) | (s << 5) | d),
                Unpcklps | Punpckldq => Some(0x4e80_3800 | (m << 16) | (s << 5) | d),
                Unpckhps | Punpckhdq => Some(0x4e80_7800 | (m << 16) | (s << 5) | d),
                Unpcklpd | Punpcklqdq => Some(0x4ec0_3800 | (m << 16) | (s << 5) | d),
                Unpckhpd | Punpckhqdq => Some(0x4ec0_7800 | (m << 16) | (s << 5) | d),
                _ => None,
            };
            if let Some(w) = word {
                a.emit(w);
                return true;
            }
        } else if s_reg == m_reg && s_reg.is_xmm() {
            // Spilled xmm14/15 duplicated into a host register via unpack (`movapd xmm0, xmm15; unpckhpd xmm0, xmm15`)!
            let base = match m1 {
                Punpcklbw => Some(0x4e00_3800u32),
                Punpckhbw => Some(0x4e00_7800u32),
                Punpcklwd => Some(0x4e40_3800u32),
                Punpckhwd => Some(0x4e40_7800u32),
                Unpcklps | Punpckldq => Some(0x4e80_3800u32),
                Unpckhps | Punpckhdq => Some(0x4e80_7800u32),
                Unpcklpd | Punpcklqdq => Some(0x4ec0_3800u32),
                Unpckhpd | Punpckhqdq => Some(0x4ec0_7800u32),
                _ => None,
            };
            if let Some(op) = base {
                a.vldr_uimm(14, 17, off::xmm(s_reg.number()), 128);
                a.emit(op | (14 << 16) | (14 << 5) | d);
                return true;
            }
        }
        // 3-address packed FP (`movapd xmm_d, xmm_s; addpd/subpd/mulpd/divpd xmm_d, xmm_m`) when NaN payload dead or s==m!
        if matches!(m1, Addps | Subps | Mulps | Divps | Addpd | Subpd | Mulpd | Divpd) {
            let nan_live = (ctx1.nan_payload_live & (1u16 << d_num)) != 0;
            let skip_nan = ctx1.fast_fp
                || ctx1.spec_fp
                || !nan_live
                || (matches!(m1, Addps | Mulps | Addpd | Mulpd) && s_reg == m_reg);
            if skip_nan && s_reg.is_xmm() && m_reg.is_xmm() {
                let s = if let Some(v) = xmm_host(s_reg, ctx1.xmm_remap) {
                    v
                } else {
                    a.vldr_uimm(14, 17, off::xmm(s_reg.number()), 128);
                    14
                };
                let m = if m_reg == s_reg {
                    s
                } else if let Some(v) = xmm_host(m_reg, ctx1.xmm_remap) {
                    v
                } else {
                    a.vldr_uimm(15, 17, off::xmm(m_reg.number()), 128);
                    15
                };
                let ty = u32::from(matches!(m1, Addpd | Subpd | Mulpd | Divpd)) << 22;
                match m1 {
                    Addps | Addpd => a.emit(0x4e20_d400 | ty | (m << 16) | (s << 5) | d),
                    Subps | Subpd => a.emit(0x4ea0_d400 | ty | (m << 16) | (s << 5) | d),
                    Mulps | Mulpd => a.emit(0x6e20_dc00 | ty | (m << 16) | (s << 5) | d),
                    Divps | Divpd => a.emit(0x6e20_fc00 | ty | (m << 16) | (s << 5) | d),
                    _ => unreachable!(),
                }
                return true;
            }
        }
        // 3-address scalar FP (`movapd xmm_d, xmm_s; addsd/subsd/mulsd/divsd xmm_d, xmm_m`)!
        if matches!(m1, Addss | Subss | Mulss | Divss | Addsd | Subsd | Mulsd | Divsd) {
            let is_f64 = matches!(m1, Addsd | Subsd | Mulsd | Divsd);
            let nan_live = (ctx1.nan_payload_live & (1u16 << d_num)) != 0;
            let skip_nan = ctx1.fast_fp
                || ctx1.spec_fp
                || !nan_live
                || (matches!(m1, Addss | Mulss | Addsd | Mulsd) && s_reg == m_reg);
            let clobber_ok = if is_f64 {
                (ctx1.xmm_hi64_clobber_ok & (1u16 << d_num)) != 0
            } else {
                (ctx1.xmm_hi96_clobber_ok & (1u16 << d_num)) != 0
            };
            if skip_nan && clobber_ok && s_reg.is_xmm() && m_reg.is_xmm() {
                let w = if is_f64 { 64 } else { 32 };
                let s = if let Some(v) = xmm_host(s_reg, ctx1.xmm_remap) {
                    v
                } else {
                    a.vldr_uimm(14, 17, off::xmm(s_reg.number()), w);
                    14
                };
                let m = if m_reg == s_reg {
                    s
                } else if let Some(v) = xmm_host(m_reg, ctx1.xmm_remap) {
                    v
                } else {
                    a.vldr_uimm(15, 17, off::xmm(m_reg.number()), w);
                    15
                };
                let ty = u32::from(is_f64) << 22;
                match m1 {
                    Addss | Addsd => a.emit(0x1e20_2800 | ty | (m << 16) | (s << 5) | d),
                    Subss | Subsd => a.emit(0x1e20_3800 | ty | (m << 16) | (s << 5) | d),
                    Mulss | Mulsd => a.emit(0x1e20_0800 | ty | (m << 16) | (s << 5) | d),
                    Divss | Divsd => a.emit(0x1e20_1800 | ty | (m << 16) | (s << 5) | d),
                    _ => unreachable!(),
                }
                return true;
            }
        }
    } else if i1.op1_kind() == OpKind::Memory && i1_non_faulting && s_reg.is_xmm() {
        // 3-address reg-mem packed or scalar FP when `i1` is proven non-faulting (e.g. `.rdata` constant)!
        let nan_live = (ctx1.nan_payload_live & (1u16 << d_num)) != 0;
        let skip_nan = ctx1.fast_fp || ctx1.spec_fp || !nan_live;
        if skip_nan && matches!(m1, Addps | Subps | Mulps | Divps | Addpd | Subpd | Mulpd | Divpd) {
            let s = if let Some(v) = xmm_host(s_reg, ctx1.xmm_remap) {
                v
            } else {
                a.vldr_uimm(14, 17, off::xmm(s_reg.number()), 128);
                14
            };
            let addr = mem_addr(a, i1, 128, ctx1);
            emit_vload(a, 15, addr, 128, is_ordered_mem(i1, ctx1), ctx1);
            let ty = u32::from(matches!(m1, Addpd | Subpd | Mulpd | Divpd)) << 22;
            match m1 {
                Addps | Addpd => a.emit(0x4e20_d400 | ty | (15 << 16) | (s << 5) | d),
                Subps | Subpd => a.emit(0x4ea0_d400 | ty | (15 << 16) | (s << 5) | d),
                Mulps | Mulpd => a.emit(0x6e20_dc00 | ty | (15 << 16) | (s << 5) | d),
                Divps | Divpd => a.emit(0x6e20_fc00 | ty | (15 << 16) | (s << 5) | d),
                _ => unreachable!(),
            }
            return true;
        }
        if skip_nan && matches!(m1, Addss | Subss | Mulss | Divss | Addsd | Subsd | Mulsd | Divsd) {
            let is_f64 = matches!(m1, Addsd | Subsd | Mulsd | Divsd);
            let clobber_ok = if is_f64 {
                (ctx1.xmm_hi64_clobber_ok & (1u16 << d_num)) != 0
            } else {
                (ctx1.xmm_hi96_clobber_ok & (1u16 << d_num)) != 0
            };
            if clobber_ok {
                let w = if is_f64 { 64 } else { 32 };
                let s = if let Some(v) = xmm_host(s_reg, ctx1.xmm_remap) {
                    v
                } else {
                    a.vldr_uimm(14, 17, off::xmm(s_reg.number()), w);
                    14
                };
                let addr = mem_addr(a, i1, w, ctx1);
                emit_vload(a, 15, addr, w, is_ordered_mem(i1, ctx1), ctx1);
                let ty = u32::from(is_f64) << 22;
                match m1 {
                    Addss | Addsd => a.emit(0x1e20_2800 | ty | (15 << 16) | (s << 5) | d),
                    Subss | Subsd => a.emit(0x1e20_3800 | ty | (15 << 16) | (s << 5) | d),
                    Mulss | Mulsd => a.emit(0x1e20_0800 | ty | (15 << 16) | (s << 5) | d),
                    Divss | Divsd => a.emit(0x1e20_1800 | ty | (15 << 16) | (s << 5) | d),
                    _ => unreachable!(),
                }
                return true;
            }
        }
    }
    false
}

/// 3-address fusion: `MOV r_d, r_s; <ALU/SHIFT> r_d, rhs` -> single 3-address A64 instruction!
/// Deletes the redundant `MOV` emitted by x86's 2-address ISA.
pub(super) fn try_fuse_mov_op(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    mask1: u32,
    need_nzcv1: bool,
    save_t0: bool,
) -> Option<Outcome> {
    if i0.mnemonic() != Mov
        || i0.op0_kind() != OpKind::Register
        || i0.op1_kind() != OpKind::Register
        || i1.has_lock_prefix()
        || i1.op0_kind() != OpKind::Register
    {
        return None;
    }
    let w = width(i0, 0);
    if !matches!(w, 32 | 64)
        || width(i1, 0) != w
        || i0.op0_register() == i0.op1_register()
        || i1.op0_register() != i0.op0_register()
    {
        return None;
    }
    let d = gpr(i0.op0_register());
    let s = gpr(i0.op1_register());
    let m1 = i1.mnemonic();
    let sf = u32::from(w == 64) << 31;

    // 32/64-bit shift with dead flags & immediate count: 1 single instruction (or 2 independent
    // insns `mov x6, s; shift d, s, #k` when `save_t0` is active for a downstream fault recipe)!
    if mask1 == 0
        && !need_nzcv1
        && matches!(m1, Shl | Sal | Shr | Sar | Ror | Rol)
        && let Ok(v) = i1.try_immediate(1)
    {
        if save_t0 {
            a.mov(T0, s);
        }
        let k = (v as u32) & (w - 1);
        match m1 {
            Shl | Sal => a.lsl_imm(d, s, k, w),
            Shr => a.lsr_imm(d, s, k, w),
            Sar => a.asr_imm(d, s, k, w),
            Ror => a.ror_imm(d, s, k, w),
            Rol => a.ror_imm(d, s, (w - k) & (w - 1), w),
            _ => unreachable!(),
        }
        return Some(Outcome::keep());
    }
    if save_t0 {
        return None;
    }

    // 32/64-bit unary NOT / NEG / INC / DEC fused with preceding MOV r_d, r_s!
    if m1 == Not {
        a.op(sf | 0x2a200000, d, ZR, s); // orn d, zr, s
        return Some(Outcome::keep());
    }
    if m1 == Neg {
        let flag_bits = if need_nzcv1 { 0x20000000 } else { 0 };
        a.op(sf | 0x4b000000 | flag_bits, d, ZR, s); // sub/subs d, zr, s
        if mask1 != 0 {
            emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, ZR, s);
        }
        return Some(if need_nzcv1 {
            Outcome::set(Nzcv::int(true, false, false))
        } else {
            Outcome::keep()
        });
    }
    if mask1 == 0 && matches!(m1, Inc | Dec) {
        if m1 == Inc {
            a.add_imm(d, s, 1, false, w, need_nzcv1);
        } else {
            a.sub_imm(d, s, 1, false, w, need_nzcv1);
        }
        return Some(if need_nzcv1 {
            Outcome::set(Nzcv::int(m1 == Dec, true, false))
        } else {
            Outcome::keep()
        });
    }

    // 32/64-bit 2-operand IMUL with dead flags: `MOV rd, rs; IMUL rd, rm` -> `MUL rd, rs, rm`.
    if mask1 == 0
        && !need_nzcv1
        && m1 == Imul
        && i1.op_count() == 2
        && i1.op1_kind() == OpKind::Register
        && i1.op1_register() != i0.op0_register()
    {
        a.mul_w(d, s, gpr(i1.op1_register()), w);
        return Some(Outcome::keep());
    }

    if !matches!(m1, Add | Sub | And | Or | Xor) {
        return None;
    }
    let sub = m1 == Sub;
    let logical = matches!(m1, And | Or | Xor);
    if i1.op1_kind() == OpKind::Register {
        if i1.op1_register() == i0.op0_register() {
            return None;
        }
        let rhs = gpr(i1.op1_register());
        let op = match m1 {
            Add => 0x0b000000,
            Sub => 0x4b000000,
            And => 0x0a000000,
            Or => 0x2a000000,
            Xor => 0x4a000000,
            _ => unreachable!(),
        };
        let flag_bits = if !need_nzcv1 || matches!(m1, Or | Xor) {
            0
        } else if logical {
            0x60000000
        } else {
            0x20000000
        };
        a.op(sf | op | flag_bits, d, s, rhs);
        if need_nzcv1 && matches!(m1, Or | Xor) {
            a.op(sf | 0x6a000000, ZR, d, d);
        }
        if mask1 != 0 {
            if logical {
                emit_store_lazy_logic(a, w, d);
            } else {
                emit_store_lazy_binop(
                    a,
                    if sub {
                        lazy_flags::KIND_SUB
                    } else {
                        lazy_flags::KIND_ADD
                    },
                    w,
                    s,
                    rhs,
                );
            }
        }
        return Some(if need_nzcv1 {
            Outcome::set(Nzcv::int(sub, false, false))
        } else {
            Outcome::keep()
        });
    }
    if let Ok(v) = i1.try_immediate(1) {
        let imm = if w == 32 { v as u32 as u64 } else { v };
        if matches!(m1, Add | Sub) {
            let neg_imm = imm.wrapping_neg() & (u64::MAX >> (64 - w));
            let imm_fit = if imm < 4096 {
                Some((imm as u32, false, sub))
            } else if (imm & 0xfff) == 0 && (imm >> 12) < 4096 {
                Some(((imm >> 12) as u32, true, sub))
            } else if neg_imm > 0 && neg_imm < 4096 {
                Some((neg_imm as u32, false, !sub))
            } else if neg_imm > 0 && (neg_imm & 0xfff) == 0 && (neg_imm >> 12) < 4096 {
                Some(((neg_imm >> 12) as u32, true, !sub))
            } else {
                None
            };
            if let Some((im, sh12, eff_sub)) = imm_fit {
                if !need_nzcv1 || eff_sub == sub {
                    if eff_sub {
                        a.sub_imm(d, s, im, sh12, w, need_nzcv1);
                    } else {
                        a.add_imm(d, s, im, sh12, w, need_nzcv1);
                    }
                    if mask1 != 0 {
                        emit_store_lazy_binop_imm(
                            a,
                            if sub {
                                lazy_flags::KIND_SUB
                            } else {
                                lazy_flags::KIND_ADD
                            },
                            w,
                            s,
                            imm,
                        );
                    }
                    return Some(if need_nzcv1 {
                        Outcome::set(Nzcv::int(sub, false, false))
                    } else {
                        Outcome::keep()
                    });
                }
            }
        }
        if logical && let Some(enc) = encode_logical_imm(imm, w) {
            let opc = match m1 {
                And => {
                    if need_nzcv1 {
                        0x72000000
                    } else {
                        0x12000000
                    }
                }
                Or => 0x32000000,
                Xor => 0x52000000,
                _ => unreachable!(),
            };
            a.emit(sf | opc | enc | (s << 5) | d);
            if need_nzcv1 && matches!(m1, Or | Xor) {
                a.op(sf | 0x6a000000, ZR, d, d);
            }
            if mask1 != 0 {
                emit_store_lazy_logic(a, w, d);
            }
            return Some(if need_nzcv1 {
                Outcome::set(Nzcv::int(false, false, false))
            } else {
                Outcome::keep()
            });
        }
        // General immediate into T1 (still saves the MOV!).
        let rhs = if imm == 0 {
            ZR
        } else {
            a.imm(T1, imm);
            T1
        };
        let op = match m1 {
            Add => 0x0b000000,
            Sub => 0x4b000000,
            And => 0x0a000000,
            Or => 0x2a000000,
            Xor => 0x4a000000,
            _ => unreachable!(),
        };
        let flag_bits = if !need_nzcv1 || matches!(m1, Or | Xor) {
            0
        } else if logical {
            0x60000000
        } else {
            0x20000000
        };
        a.op(sf | op | flag_bits, d, s, rhs);
        if need_nzcv1 && matches!(m1, Or | Xor) {
            a.op(sf | 0x6a000000, ZR, d, d);
        }
        if mask1 != 0 {
            if logical {
                emit_store_lazy_logic(a, w, d);
            } else {
                emit_store_lazy_binop(
                    a,
                    if sub {
                        lazy_flags::KIND_SUB
                    } else {
                        lazy_flags::KIND_ADD
                    },
                    w,
                    s,
                    rhs,
                );
            }
        }
        return Some(if need_nzcv1 {
            Outcome::set(Nzcv::int(sub, false, false))
        } else {
            Outcome::keep()
        });
    }
    None
}

/// Load a 64-bit indirect CALL/JMP target operand into `x6` (`T0`).
pub(super) fn load_indirect_target(a: &mut Asm, i: &I, ctx: EmitCtx) -> bool {
    if width(i, 0) != 64 {
        return false;
    }
    match i.op0_kind() {
        OpKind::Register if i.op0_register().is_gpr64() => {
            a.mov(T0, gpr(i.op0_register()));
            true
        }
        OpKind::Memory => {
            let addr = mem_addr(a, i, 64, ctx);
            emit_load(a, T0, addr, 64, is_ordered_mem(i, ctx), ctx);
            true
        }
        _ => false,
    }
}

#[derive(Clone, Copy)]
pub(super) enum ColdDivKind {
    Restore128 {
        slow_hi: usize,
        done_word: usize,
        signed: bool,
        div: u32,
    },
    FusedSigned {
        w: u32,
        check_min: usize,
        sdiv_word: usize,
    },
    FusedUnsigned {
        xor_w: u32,
    },
}

#[derive(Clone, Copy)]
pub(super) struct ColdDiv {
    pub slow_zero: usize,
    pub kind: ColdDivKind,
    pub ip: u64,
    pub img_anchor: u64,
}

#[derive(Clone, Copy)]
pub(super) struct ColdFpNan {
    pub br_pos: usize,
    pub br_pos2: Option<usize>,
    pub resume_word: usize,
    pub dst: u32,
    pub src: u32,
    pub dst_spill: u8,
    pub src_spill: u8,
    pub is_f64: bool,
    pub is_sqrt: bool,
    pub is_packed: bool,
}

pub(super) fn emit_sync_fpsr_to_mxcsr(a: &mut Asm) {
    a.emit(0xd53b4429); // mrs x9, fpsr
    let skip = a.cbz(T2, 64);
    a.ldr_uimm(T3, 17, off::MXCSR, 32);
    a.bits(EA, T2, 0, 1);
    a.emit(0x2a00_0000 | (EA << 16) | (T3 << 5) | T3); // orr w10, w10, w12
    a.bits(EA, T2, 1, 4);
    a.emit(0x2a00_0800 | (EA << 16) | (T3 << 5) | T3); // orr w10, w10, w12, lsl #2
    a.bits(EA, T2, 7, 1);
    a.emit(0x2a00_0400 | (EA << 16) | (T3 << 5) | T3); // orr w10, w10, w12, lsl #1
    a.str_uimm(T3, 17, off::MXCSR, 32);
    a.emit(0xd51b443f); // msr fpsr, xzr
    a.patch(skip);
}

pub(super) fn emit_sync_mxcsr_to_fpcr(a: &mut Asm) {
    a.ldr_uimm(T2, 17, off::MXCSR, 32);
    a.mov(T3, ZR);
    for (from, to) in [(13u32, 23u32), (14, 22), (15, 24)] {
        a.bits(T0, T2, from, 1);
        a.insert(T3, T0, to, 1);
    }
    a.emit(0xd51b440a); // msr fpcr, x10
    a.emit(0xd51b443f); // msr fpsr, xzr
}

pub(super) fn emit_cold_fp_nan(a: &mut Asm, f: ColdFpNan) {
    a.patch(f.br_pos);
    if let Some(b2) = f.br_pos2 {
        a.patch(b2);
    }
    let ty = u32::from(f.is_f64) << 22;
    let qbit = if f.is_f64 { 1u64 << 51 } else { 1u64 << 22 };
    let indef = if f.is_f64 {
        0xfff8_0000_0000_0000u64
    } else {
        0xffc0_0000u64
    };
    let lane_bits = if f.is_f64 { 64u32 } else { 32u32 };
    let lane_bytes = if f.is_f64 { 8u32 } else { 4u32 };
    let fmov_to_gpr = if f.is_f64 { 0x9e66_0000 } else { 0x1e26_0000 };
    let fmov_from_gpr = if f.is_f64 { 0x9e67_0000 } else { 0x1e27_0000 };
    if !f.is_packed {
        let mut done_brs = [0usize; 2];
        let mut n_done = 0usize;
        if !f.is_sqrt {
            if f.dst_spill < 16 {
                a.ldr_uimm(T2, 17, off::xmm(f.dst_spill as usize), lane_bits);
                a.emit(fmov_from_gpr | (T2 << 5) | 14);
                a.emit(0x1e20_2000 | ty | (14 << 16) | (14 << 5));
            } else {
                a.emit(0x1e20_2000 | ty | (f.dst << 16) | (f.dst << 5));
            }
            let not_dst = a.branch(7);
            if f.dst_spill >= 16 {
                a.emit(fmov_to_gpr | (f.dst << 5) | T2);
            }
            a.imm(T3, qbit);
            a.or(T2, T2, T3);
            a.emit(fmov_from_gpr | (T2 << 5) | 14);
            done_brs[n_done] = a.b_uncond();
            n_done += 1;
            a.patch(not_dst);
        }
        if f.src_spill < 16 {
            a.ldr_uimm(T2, 17, off::xmm(f.src_spill as usize), lane_bits);
            a.emit(fmov_from_gpr | (T2 << 5) | 14);
            a.emit(0x1e20_2000 | ty | (14 << 16) | (14 << 5));
        } else {
            a.emit(0x1e20_2000 | ty | (f.src << 16) | (f.src << 5));
        }
        let not_src = a.branch(7);
        if f.src_spill >= 16 {
            a.emit(fmov_to_gpr | (f.src << 5) | T2);
        }
        a.imm(T3, qbit);
        a.or(T2, T2, T3);
        a.emit(fmov_from_gpr | (T2 << 5) | 14);
        done_brs[n_done] = a.b_uncond();
        n_done += 1;
        a.patch(not_src);
        a.imm(T2, indef);
        a.emit(fmov_from_gpr | (T2 << 5) | 14);
        for &b in &done_brs[..n_done] {
            a.patch(b);
        }
        let back = a.b_uncond();
        a.target(back, f.resume_word);
        return;
    }
    a.emit(0xd53b_4206); // mrs x6, nzcv
    let src_in_ctx16 = f.src_spill == 0xfe;
    let src_in_v15 = f.src_spill >= 16 && !src_in_ctx16 && f.src == 15;
    if src_in_v15 {
        a.emit(0x3c9f_020f); // stur q15, [x16, #-16]
    }
    let lanes = if f.is_f64 { 2u32 } else { 4u32 };
    let size = u32::from(f.is_f64);
    for lane in 0..lanes {
        let idx5 = (2 * lane + 1) << (2 + size);
        a.emit(0x5e00_0400 | (idx5 << 16) | (14 << 5) | 15);
        a.emit(0x1e20_2000 | ty | (15 << 16) | (15 << 5));
        let next_ok = a.branch(7);
        let mut fix_done = [0usize; 2];
        let mut nf = 0usize;
        if !f.is_sqrt {
            if f.dst_spill < 16 {
                a.vldr_uimm(15, 17, off::xmm(f.dst_spill as usize) + (lane * lane_bytes) as usize, lane_bits);
            } else {
                a.emit(0x5e00_0400 | (idx5 << 16) | (f.dst << 5) | 15);
            }
            a.emit(0x1e20_2000 | ty | (15 << 16) | (15 << 5));
            let not_dst = a.branch(7);
            a.emit(fmov_to_gpr | (15 << 5) | T2);
            a.imm(T3, qbit);
            a.or(T2, T2, T3);
            a.emit(0x4e00_1c00 | (idx5 << 16) | (T2 << 5) | 14);
            fix_done[nf] = a.b_uncond();
            nf += 1;
            a.patch(not_dst);
        }
        if f.src_spill < 16 {
            a.vldr_uimm(15, 17, off::xmm(f.src_spill as usize) + (lane * lane_bytes) as usize, lane_bits);
        } else if src_in_v15 || src_in_ctx16 {
            let simm9 = ((-16i32 + (lane * lane_bytes) as i32) as u32) & 0x1ff;
            a.emit((if f.is_f64 { 0xfc40_020f } else { 0xbc40_020f }) | (simm9 << 12));
        } else {
            a.emit(0x5e00_0400 | (idx5 << 16) | (f.src << 5) | 15);
        }
        a.emit(0x1e20_2000 | ty | (15 << 16) | (15 << 5));
        let not_src = a.branch(7);
        a.emit(fmov_to_gpr | (15 << 5) | T2);
        a.imm(T3, qbit);
        a.or(T2, T2, T3);
        a.emit(0x4e00_1c00 | (idx5 << 16) | (T2 << 5) | 14);
        fix_done[nf] = a.b_uncond();
        nf += 1;
        a.patch(not_src);
        a.imm(T2, indef);
        a.emit(0x4e00_1c00 | (idx5 << 16) | (T2 << 5) | 14);
        for &b in &fix_done[..nf] {
            a.patch(b);
        }
        a.patch(next_ok);
    }
    a.emit(0xd51b_4206); // msr nzcv, x6
    let back = a.b_uncond();
    a.target(back, f.resume_word);
}

#[derive(Clone, Copy)]
pub(super) struct ColdFpCmpDenorm {
    pub br_pos1: usize,
    pub br_pos2: usize,
    pub resume_word: usize,
    pub is_f64: bool,
    pub signal: bool,
}

pub(super) fn emit_cold_fp_cmp_denorm(a: &mut Asm, f: ColdFpCmpDenorm) {
    a.patch(f.br_pos1);
    a.patch(f.br_pos2);
    let w = if f.is_f64 { 64u32 } else { 32u32 };
    let sign_bit = w - 1;
    let min_norm = if f.is_f64 { 1u64 << 52 } else { 1u64 << 23 };
    let ty = u32::from(f.is_f64) << 22;
    let fmov_from_gpr = if f.is_f64 { 0x9e67_0000 } else { 0x1e27_0000 };
    a.imm(EA, min_norm);
    for reg in [T0, T1] {
        // abs = reg[sign_bit-1:0]
        a.bits(T2, reg, 0, sign_bit);
        a.cmp(T2, EA);
        let not_denorm = a.branch(HS);
        let is_zero = a.cbz(T2, 64);
        // Input `reg` is a true denormal! Check MXCSR.DAZ (bit 6).
        a.ldr_uimm(T3, 17, off::MXCSR, 32);
        let daz_set = a.tbnz(T3, 6);
        // DAZ == 0: set MXCSR.DE (bit 1) and keep denormal value.
        a.emit(0x321f_014a); // orr w10, w10, #2
        a.str_uimm(T3, 17, off::MXCSR, 32);
        let done_reg = a.b_uncond();
        a.patch(daz_set);
        // DAZ == 1: flush denormal to signed zero without raising DE.
        a.insert(reg, ZR, 0, sign_bit);
        a.patch(done_reg);
        a.patch(is_zero);
        a.patch(not_denorm);
    }
    a.emit(fmov_from_gpr | (T0 << 5) | 14);
    a.emit(fmov_from_gpr | (T1 << 5) | 15);
    a.emit(0x1e20_2000 | ty | if f.signal { 0x10 } else { 0 } | (15 << 16) | (14 << 5));
    let back = a.b_uncond();
    a.target(back, f.resume_word);
}

#[derive(Clone, Copy)]
pub(super) struct ColdFpCvt {
    pub br_ovf: usize,
    pub br_zero: usize,
    pub resume_word: usize,
    pub src: u32,
    pub dst: u32,
    pub iw: u32,
    pub is_f64: bool,
}

pub(super) fn emit_cold_fp_cvt(a: &mut Asm, f: ColdFpCvt) {
    let indef = if f.iw == 64 {
        0x8000_0000_0000_0000u64
    } else {
        0x8000_0000u64
    };
    a.patch(f.br_ovf);
    if f.iw == 32 && f.is_f64 {
        a.imm(T2, 0x41e0_0000_0000_0000u64); // 2147483648.0
        a.emit(0x9e67_0000 | (T2 << 5) | 14); // fmov d14, x9
        a.emit(0x1e60_2000 | (14 << 16) | (f.src << 5)); // fcmp d_src, d14
        let ok_max = a.branch(LT);
        a.imm(f.dst, indef);
        a.patch(ok_max);
    } else {
        a.imm(f.dst, indef);
    }
    emit_sync_fpsr_to_mxcsr(a);
    let back1 = a.b_uncond();
    a.target(back1, f.resume_word);

    a.patch(f.br_zero);
    a.emit(0x1e20_2000 | (u32::from(f.is_f64) << 22) | (f.src << 16) | (f.src << 5)); // fcmp s/d_src, s/d_src
    let not_nan = a.branch(7); // VC (genuine zero, not NaN!)
    a.imm(f.dst, indef);
    emit_sync_fpsr_to_mxcsr(a);
    a.patch(not_nan);
    let back2 = a.b_uncond();
    a.target(back2, f.resume_word);
}

#[derive(Clone, Copy)]
pub(super) struct ColdFpCvtPd2DqDaz {
    pub br_daz: usize,
    pub pack_word: usize,
    pub src: u32,
}

pub(super) fn emit_cold_fp_cvt_pd2dq_daz(a: &mut Asm, f: ColdFpCvtPd2DqDaz) {
    a.patch(f.br_daz);
    // Extract lane 1 into T1 (x7) first so lane 0 can freely use d15 even when f.src == 15!
    a.emit(0x4e18_3c00 | (f.src << 5) | T1); // mov x7, v_src.d[1]
    a.emit(0x9e66_0000 | (f.src << 5) | T2); // fmov x9, d_src (lane 0)
    a.imm(EA, 1u64 << 52);
    for (lane, out_reg) in [(0u32, T0), (1u32, T1)] {
        if lane == 1 {
            a.mov(T2, T1);
        }
        a.bits(T3, T2, 0, 63);
        a.cmp(T3, EA);
        let not_den = a.branch(HS);
        let is_zero = a.cbz(T3, 64);
        a.insert(T2, ZR, 0, 63); // DAZ: flush denormal to signed zero
        a.patch(is_zero);
        a.patch(not_den);
        a.emit(0x9e67_0000 | (T2 << 5) | 14); // fmov d14, x9
        a.emit(0x1e78_0000 | (14 << 5) | out_reg); // fcvtzs w_out, d14
        a.add_imm(T2, out_reg, 1, false, 32, true);
        let not_ovf = a.branch(7); // VC
        a.imm(T2, 0x41e0_0000_0000_0000u64);
        a.emit(0x9e67_0000 | (T2 << 5) | 15);
        a.emit(0x1e60_2000 | (15 << 16) | (14 << 5));
        let ok_max = a.branch(LT);
        a.imm(out_reg, 0x8000_0000u64);
        a.patch(ok_max);
        a.patch(not_ovf);
        let nz = a.cbnz(out_reg, 32);
        a.emit(0x1e60_2000 | (14 << 16) | (14 << 5));
        let not_nan = a.branch(7);
        a.imm(out_reg, 0x8000_0000u64);
        a.patch(not_nan);
        a.patch(nz);
    }
    let back = a.b_uncond();
    a.target(back, f.pack_word);
}

/// Direct native A64 emission for RUNE v2.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_insn(
    a: &mut Asm,
    i: &I,
    mask: u32,
    live_out: u32,
    need_nzcv: bool,
    cur_nzcv: Option<Nzcv>,
    cf_known: Option<bool>,
    ctx: EmitCtx,
    zext: &[u8; 16],
    cold_traps: &mut alloc::vec::Vec<(usize, u64)>,
    cold_divs: &mut alloc::vec::Vec<ColdDiv>,
    cold_fp_nans: &mut alloc::vec::Vec<ColdFpNan>,
    cold_fp_cmps: &mut alloc::vec::Vec<ColdFpCmpDenorm>,
    cold_fp_cvts: &mut alloc::vec::Vec<ColdFpCvt>,
    cold_fp_daz: &mut alloc::vec::Vec<ColdFpCvtPd2DqDaz>,
) -> Outcome {
    if i.has_lock_prefix() {
        return emit_lock_lse(
            a,
            i,
            width(i, 0),
            mask,
            live_out,
            need_nzcv,
            cur_nzcv,
            cf_known,
            ctx,
        );
    }
    let m = i.mnemonic();
    let w = width(i, 0);
    match m {
        Nop | Fnop | Wait | Endbr64 | Endbr32 | Prefetchw | Prefetchnta | Prefetcht0 | Prefetcht1
        | Prefetcht2 => Outcome::keep(),
        Pause => {
            a.emit(0xd503203f);
            Outcome::keep()
        }
        Mfence | Lfence | Sfence => {
            a.emit(hex_spell::arm64::DMB);
            Outcome::keep()
        }
        Stmxcsr | Vstmxcsr => {
            // Merge live hardware FPSR sticky bits into GuestState.mxcsr, then store to [mem].
            a.emit(0xd53b_4429); // mrs x9, fpsr
            a.ldr_uimm(T0, 17, off::MXCSR, 32);
            a.imm(T3, 0x9f);
            a.and(T2, T2, T3);
            let clean = a.cbz(T2, 64);
            a.imm(T3, 1);
            a.and(T1, T2, T3);
            a.op(0x2a00_0000, T0, T0, T1); // IE <- IOC
            a.imm(T3, 0x1e);
            a.and(T1, T2, T3);
            a.emit(0x2a00_0400 | (T1 << 16) | (T0 << 5) | T0); // ZE..PE <- (DZC..IXC) << 1
            a.bits(T1, T2, 7, 1);
            a.emit(0x2a00_0400 | (T1 << 16) | (T0 << 5) | T0); // DE <- IDC << 1
            a.str_uimm(T0, 17, off::MXCSR, 32);
            a.emit(0xd51b_443f); // msr fpsr, xzr
            a.patch(clean);
            let addr = mem_addr(a, i, 32, ctx);
            emit_store(a, T0, addr, 32, is_ordered_mem(i, ctx), ctx);
            Outcome::keep()
        }
        Ldmxcsr | Vldmxcsr => {
            let addr = mem_addr(a, i, 32, ctx);
            emit_load(a, T0, addr, 32, is_ordered_mem(i, ctx), ctx);
            a.lsr_imm(T2, T0, 16, 32);
            cold_traps.push((a.cbnz(T2, 32), i.ip()));
            a.str_uimm(T0, 17, off::MXCSR, 32);
            a.mov(T2, ZR);
            a.bits(T3, T0, 13, 1);
            a.insert(T2, T3, 23, 1);
            a.bits(T3, T0, 14, 1);
            a.insert(T2, T3, 22, 1);
            a.bits(T3, T0, 15, 1);
            a.insert(T2, T3, 24, 1);
            a.emit(0xd51b_4400 | T2); // msr fpcr, x9
            a.emit(0xd51b_443f); // msr fpsr, xzr
            Outcome::keep()
        }
        Mov => emit_mov(a, i, w, ctx),
        Movzx => emit_movzx(a, i, w, ctx),
        Movsx | Movsxd => emit_movsx(a, i, w, ctx),
        Lea => emit_lea(a, i, w, ctx),
        Push => emit_push(a, i, ctx),
        Pop => emit_pop(a, i, ctx),
        Leave => emit_leave(a, i, ctx),
        Bswap if matches!(w, 32 | 64) => {
            let d = gpr(i.op0_register());
            a.emit((if w == 64 { 0xdac00c00 } else { 0x5ac00800 }) | (d << 5) | d);
            Outcome::keep()
        }
        Cbw | Cwde | Cdqe | Cwd | Cdq | Cqo => emit_sign_extend_acc(a, m),
        Cmovb | Cmovae | Cmova | Cmovbe | Cmove | Cmovne | Cmovo | Cmovno | Cmovs | Cmovns
        | Cmovp | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg => {
            emit_cmov(a, i, w, cur_nzcv, ctx, zext)
        }
        Setb | Setae | Seta | Setbe | Sete | Setne | Seto | Setno | Sets | Setns | Setp
        | Setnp | Setl | Setge | Setle | Setg => emit_setcc(a, i, cur_nzcv, ctx),
        Add | Sub | Inc | Dec | Cmp | Test | And | Or | Xor | Neg | Not => {
            emit_alu(a, i, w, mask, live_out, need_nzcv, cur_nzcv, cf_known, ctx, zext)
        }
        Bt => emit_bt(a, i, w, mask, live_out, need_nzcv, ctx),
        Bts | Btr | Btc => emit_btx(a, i, w, mask, need_nzcv),
        Xchg => {
            if i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register {
                emit_xchg_reg(a, i, w)
            } else {
                emit_lock_lse(a, i, w, mask, live_out, need_nzcv, cur_nzcv, cf_known, ctx)
            }
        }
        Adc | Sbb => emit_adc_sbb(a, i, w, mask, cur_nzcv, cf_known, ctx),
        Sal | Shl | Shr | Sar | Rol | Ror => emit_shift(a, i, w, mask, live_out, ctx),
        Mul | Imul => emit_mul(a, i, w, mask, live_out, ctx),
        Div | Idiv => emit_div(a, i, w, ctx, cold_traps, cold_divs),
        Bsf | Bsr | Tzcnt | Lzcnt | Popcnt => emit_bit_scan(a, i, w, mask, live_out, ctx),
        Movsb | Movsw | Movsd | Movsq | Stosb | Stosw | Stosd | Stosq if i.is_string_instruction() => {
            emit_string_fast(a, i, ctx)
        }
        Fld | Fldz | Fld1 | Fst | Fstp | Fadd | Faddp | Fsub | Fsubp | Fsubr | Fsubrp | Fmul
        | Fmulp | Fdiv | Fdivp | Fdivr | Fdivrp | Fsqrt | Fchs | Fabs | Fxch => {
            emit_x87_fast(a, i, ctx)
        }
        _ if i.op0_register().is_xmm() || i.op1_register().is_xmm() => {
            let out = emit_simd_fast(
                a,
                i,
                mask,
                ctx,
                cold_traps,
                cold_fp_nans,
                cold_fp_cmps,
                cold_fp_cvts,
                cold_fp_daz,
            );
            if out.handled {
                out
            } else if ctx.xmm_remap != [0xff, 0xff] {
                Outcome::UNHANDLED
            } else {
                super::isa::emit_ext(a, i, w, mask, need_nzcv, ctx, cold_traps)
            }
        }
        _ => {
            if ctx.xmm_remap != [0xff, 0xff] {
                for op in 0..i.op_count() {
                    if i.op_kind(op) == OpKind::Register
                        && (i.op_register(op).is_xmm()
                            || i.op_register(op).is_ymm()
                            || i.op_register(op).is_zmm())
                    {
                        return Outcome::UNHANDLED;
                    }
                }
            }
            super::isa::emit_ext(a, i, w, mask, need_nzcv, ctx, cold_traps)
        }
    }
}

fn emit_mov(a: &mut Asm, i: &I, w: u32, ctx: EmitCtx) -> Outcome {
    if !matches!(w, 8 | 16 | 32 | 64) {
        return Outcome::UNHANDLED;
    }
    match (i.op0_kind(), i.op1_kind()) {
        (OpKind::Register, OpKind::Register) => {
            let dst = i.op0_register();
            let src = i.op1_register();
            if w == 64 {
                if dst != src {
                    a.mov(gpr(dst), gpr(src));
                }
            } else if w == 32 {
                // ALCHEMY `narrow` (12/12 wins): omit redundant `mov wd, wd` when bits [63:32] are 0!
                if dst != src
                    || (ctx.zext_hi32_zero & (1u16 << dst.full_register().number())) == 0
                {
                    a.op(0x2a000000, gpr(dst), ZR, gpr(src));
                }
            } else if dst != src {
                let s = if is_high_byte(src) {
                    a.bits(T2, gpr(src), 8, 8);
                    T2
                } else {
                    gpr(src)
                };
                write_gpr(a, dst, w, s);
            }
            Outcome::keep()
        }
        (OpKind::Register, _) if i.try_immediate(1).is_ok() => {
            let dst = i.op0_register();
            let v = i.immediate(1);
            if w == 64 {
                emit_const_anchor(a, gpr(dst), v, ctx.img_anchor);
            } else if w == 32 {
                a.imm(gpr(dst), v as u32 as u64);
            } else {
                let masked = v & ((1u64 << w) - 1);
                let zbit = 1u16 << dst.full_register().number();
                let hi_zero = !is_high_byte(dst)
                    && ((w == 8 && (ctx.zext_hi56_zero & zbit) != 0)
                        || (w == 16 && (ctx.zext_hi48_zero & zbit) != 0));
                if hi_zero {
                    a.imm(gpr(dst), masked);
                } else if masked == 0 {
                    write_gpr(a, dst, w, ZR);
                } else {
                    a.imm(T2, masked);
                    write_gpr(a, dst, w, T2);
                }
            }
            Outcome::keep()
        }
        (OpKind::Register, OpKind::Memory) => {
            let dst = i.op0_register();
            let addr = mem_addr(a, i, w, ctx);
            let ord = is_ordered_mem(i, ctx);
            if w >= 32 {
                emit_load(a, gpr(dst), addr, w, ord, ctx);
            } else {
                emit_load(a, T2, addr, w, ord, ctx);
                write_gpr(a, dst, w, T2);
            }
            Outcome::keep()
        }
        (OpKind::Memory, OpKind::Register) => {
            let src = i.op1_register();
            let addr = mem_addr(a, i, w, ctx);
            let ord = is_ordered_mem(i, ctx);
            let s = if is_high_byte(src) {
                a.bits(T2, gpr(src), 8, 8);
                T2
            } else {
                gpr(src)
            };
            emit_store(a, s, addr, w, ord, ctx);
            Outcome::keep()
        }
        (OpKind::Memory, _) if i.try_immediate(1).is_ok() => {
            let v = i.immediate(1) & (u64::MAX >> (64 - w));
            let addr = mem_addr(a, i, w, ctx);
            let ord = is_ordered_mem(i, ctx);
            let s = if v == 0 {
                ZR
            } else {
                a.imm(T2, v);
                T2
            };
            emit_store(a, s, addr, w, ord, ctx);
            Outcome::keep()
        }
        _ => Outcome::UNHANDLED,
    }
}

fn emit_movzx(a: &mut Asm, i: &I, dst_w: u32, ctx: EmitCtx) -> Outcome {
    if !matches!(dst_w, 16 | 32 | 64) || i.op0_kind() != OpKind::Register {
        return Outcome::UNHANDLED;
    }
    let src_w = width(i, 1);
    if !matches!(src_w, 8 | 16) {
        return Outcome::UNHANDLED;
    }
    let dst = i.op0_register();
    match i.op1_kind() {
        OpKind::Register => {
            let src = i.op1_register();
            if dst_w >= 32 {
                a.bits(
                    gpr(dst),
                    gpr(src),
                    if is_high_byte(src) { 8 } else { 0 },
                    src_w,
                );
            } else {
                let s = read_gpr_zext(a, src, src_w, T2);
                write_gpr(a, dst, 16, s);
            }
            Outcome::keep()
        }
        OpKind::Memory => {
            let addr = mem_addr(a, i, src_w, ctx);
            let ord = is_ordered_mem(i, ctx);
            if dst_w >= 32 {
                emit_load(a, gpr(dst), addr, src_w, ord, ctx);
            } else {
                emit_load(a, T2, addr, src_w, ord, ctx);
                write_gpr(a, dst, 16, T2);
            }
            Outcome::keep()
        }
        _ => Outcome::UNHANDLED,
    }
}

fn emit_movsx(a: &mut Asm, i: &I, dst_w: u32, ctx: EmitCtx) -> Outcome {
    if !matches!(dst_w, 16 | 32 | 64) || i.op0_kind() != OpKind::Register {
        return Outcome::UNHANDLED;
    }
    let src_w = width(i, 1);
    if !matches!(src_w, 8 | 16 | 32) {
        return Outcome::UNHANDLED;
    }
    let dst = i.op0_register();
    match i.op1_kind() {
        OpKind::Register => {
            let src = i.op1_register();
            let s = if is_high_byte(src) {
                a.bits(T2, gpr(src), 8, 8);
                T2
            } else {
                gpr(src)
            };
            if dst_w >= 32 {
                a.sext_to(gpr(dst), s, src_w, dst_w);
            } else {
                a.sext_to(T2, s, src_w, 32);
                write_gpr(a, dst, 16, T2);
            }
            Outcome::keep()
        }
        OpKind::Memory => {
            let addr = mem_addr(a, i, src_w, ctx);
            let ord = is_ordered_mem(i, ctx);
            if dst_w >= 32 {
                if src_w == 32 && dst_w == 32 {
                    emit_load(a, gpr(dst), addr, 32, ord, ctx);
                } else {
                    emit_load_signed(a, gpr(dst), addr, src_w, dst_w, ord, ctx);
                }
            } else {
                emit_load_signed(a, T2, addr, src_w, 32, ord, ctx);
                write_gpr(a, dst, 16, T2);
            }
            Outcome::keep()
        }
        _ => Outcome::UNHANDLED,
    }
}

fn emit_lea(a: &mut Asm, i: &I, w: u32, ctx: EmitCtx) -> Outcome {
    if !matches!(w, 16 | 32 | 64) || i.op0_kind() != OpKind::Register {
        return Outcome::UNHANDLED;
    }
    let dst = i.op0_register();
    let direct = matches!(w, 32 | 64);
    let d = if direct { gpr(dst) } else { T2 };
    let aw = if w == 32 { 32 } else { 64 };
    let base = i.memory_base();
    let index = i.memory_index();
    if !i.is_ip_rel_memory_operand()
        && (base.is_gpr32()
            || index.is_gpr32()
            || (base == Reg::None && index == Reg::None && i.memory_displ_size() == 4))
    {
        return Outcome::UNHANDLED;
    }
    let disp_u64 = i.memory_displacement64();
    let disp = disp_u64 as i64;
    if i.is_ip_rel_memory_operand() {
        let target_reg = if w == 64 { d } else { T2 };
        if let EaCache::Const(prev) = ctx.ea {
            let delta = disp_u64.wrapping_sub(prev) as i64;
            if delta == 0 {
                a.mov(target_reg, EA);
            } else if (0..4096).contains(&delta) {
                a.add_imm(target_reg, EA, delta as u32, false, 64, false);
            } else if (-4095..0).contains(&delta) {
                a.sub_imm(target_reg, EA, (-delta) as u32, false, 64, false);
            } else {
                emit_const_anchor(a, target_reg, disp_u64, ctx.img_anchor);
            }
        } else {
            emit_const_anchor(a, target_reg, disp_u64, ctx.img_anchor);
        }
        if w != 64 {
            write_gpr(a, dst, w, target_reg);
        }
        return Outcome::keep();
    } else if base.is_gpr() && index == Reg::None {
        emit_add_disp_w(a, d, gpr(base), disp, aw);
    } else if base == Reg::None && index.is_gpr() {
        let shift = i.memory_index_scale().trailing_zeros();
        a.lsl_imm(d, gpr(index), shift, aw);
        if disp != 0 {
            emit_add_disp_w(a, d, d, disp, aw);
        }
    } else if base.is_gpr() && index.is_gpr() {
        let shift = i.memory_index_scale().trailing_zeros();
        let idx = gpr(index);
        let b = gpr(base);
        if aw == 64
            && disp != 0
            && let Some(cached) = find_ea_base_idx(
                EmitCtx {
                    ea_extra_ok: true,
                    ..ctx
                },
                b,
                idx,
                shift as u8,
            )
        {
            emit_add_disp_w(a, d, cached, disp, 64);
        } else {
            // Safe even if d == b or d == idx because ADD reads both before writing d.
            let add_op = if aw == 32 { 0x0b00_0000 } else { 0x8b00_0000 };
            a.op(add_op | (shift << 10), d, b, idx);
            if disp != 0 {
                emit_add_disp_w(a, d, d, disp, aw);
            }
        }
    } else {
        a.imm(d, if w == 32 { (disp_u64 as u32) as u64 } else { disp_u64 });
    }
    if !direct {
        write_gpr(a, dst, w, d);
    }
    Outcome::keep()
}

fn emit_push(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let size = i.stack_pointer_increment().unsigned_abs() * 8;
    if size != 64 {
        return Outcome::UNHANDLED;
    }
    let rsp = gpr(Reg::RSP);
    let val = match i.op0_kind() {
        OpKind::Register if i.op0_register().is_gpr64() => {
            let r = gpr(i.op0_register());
            if r == rsp {
                a.mov(T2, rsp);
                T2
            } else {
                r
            }
        }
        OpKind::Memory => {
            let addr = mem_addr(a, i, 64, ctx);
            emit_load(a, T2, addr, 64, is_ordered_mem(i, ctx), ctx);
            T2
        }
        _ if i.try_immediate(0).is_ok() => {
            let v = i.immediate(0);
            if v == 0 {
                ZR
            } else {
                a.imm(T2, v);
                T2
            }
        }
        _ => return Outcome::UNHANDLED,
    };
    if ctx.order_stack {
        a.emit(DMB_ST);
    }
    a.str_pre(val, rsp, -8, 64);
    Outcome::keep()
}

fn emit_pop(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let size = i.stack_pointer_increment() as u32 * 8;
    if size != 64 || i.op0_kind() != OpKind::Register || !i.op0_register().is_gpr64() {
        return Outcome::UNHANDLED;
    }
    let rsp = gpr(Reg::RSP);
    let dst = gpr(i.op0_register());
    if dst == rsp {
        a.ldr_uimm(rsp, rsp, 0, 64);
    } else {
        a.ldr_post(dst, rsp, 8, 64);
    }
    if ctx.order_stack {
        a.emit(DMB_LD);
    }
    Outcome::keep()
}

fn emit_leave(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    if i.code() == iced_x86::Code::Leavew {
        return Outcome::UNHANDLED;
    }
    let rsp = gpr(Reg::RSP);
    let rbp = gpr(Reg::RBP);
    // Load before updating RSP so a fault leaves both RSP and RBP untouched.
    a.ldr_uimm(T2, rbp, 0, 64);
    if ctx.order_stack {
        a.emit(DMB_LD);
    }
    a.add_imm(rsp, rbp, 8, false, 64, false);
    a.mov(rbp, T2);
    Outcome::keep()
}

fn emit_sign_extend_acc(a: &mut Asm, m: iced_x86::Mnemonic) -> Outcome {
    let rax = V2_GPRS[RAX] as u32;
    let rdx = V2_GPRS[RDX] as u32;
    match m {
        Cdqe => a.sext_to(rax, rax, 32, 64),
        Cwde => a.sext_to(rax, rax, 16, 32),
        Cbw => {
            a.sext_to(T2, rax, 8, 32);
            a.insert(rax, T2, 0, 16);
        }
        Cqo => a.asr_imm(rdx, rax, 63, 64),
        Cdq => a.asr_imm(rdx, rax, 31, 32),
        Cwd => {
            a.sext_to(T2, rax, 16, 32);
            a.asr_imm(T2, T2, 31, 32);
            a.insert(rdx, T2, 0, 16);
        }
        _ => return Outcome::UNHANDLED,
    }
    Outcome::keep()
}

fn resolve_cond(a: &mut Asm, i: &I, cur_nzcv: Option<Nzcv>) -> (u32, bool) {
    if let Some(st) = cur_nzcv {
        if st.fp_cmp {
            if let Some(cc) = alu::native_fp(i) {
                return (cc, true);
            }
        } else if (!st.cf_only || (i.rflags_read() & crate::liveness::ALL) == F::CF)
            && let Some(cc) = alu::native(i, st.sub, st.keeps_cf)
        {
            return (cc, true);
        }
    }
    (condition_from_rflags(a, i.condition_code()), false)
}

fn emit_cmov(
    a: &mut Asm,
    i: &I,
    w: u32,
    cur_nzcv: Option<Nzcv>,
    ctx: EmitCtx,
    zext: &[u8; 16],
) -> Outcome {
    if !matches!(w, 16 | 32 | 64) || i.op0_kind() != OpKind::Register {
        return Outcome::UNHANDLED;
    }
    let dst = i.op0_register();
    let d = gpr(dst);
    // Load memory source unconditionally BEFORE checking condition (x86 faults even if false!).
    let (s, src_zext16) = match i.op1_kind() {
        OpKind::Register => {
            let sr = i.op1_register();
            let z = zext[sr.full_register().number()];
            (gpr(sr), z > 0 && z <= 16)
        }
        OpKind::Memory => {
            let addr = mem_addr(a, i, w, ctx);
            emit_load(a, T1, addr, w, is_ordered_mem(i, ctx), ctx);
            (T1, true)
        }
        _ => return Outcome::UNHANDLED,
    };
    let (cc, kept) = resolve_cond(a, i, cur_nzcv);
    if w == 64 {
        a.select(d, s, d, cc);
    } else if w == 32 {
        a.op(0x1a800000 | (cc << 12), d, s, d); // csel wd, ws, wd, cc (zero-extends!)
    } else {
        let dz = zext[dst.full_register().number()];
        if dz > 0 && dz <= 16 && src_zext16 {
            // Both operands have zero upper 48 bits -> 1-instruction csel!
            a.op(0x1a800000 | (cc << 12), d, s, d);
        } else {
            a.op(0x1a800000 | (cc << 12), T0, s, d);
            a.insert(d, T0, 0, 16);
        }
    }
    if kept {
        Outcome::keep()
    } else {
        Outcome::clobber()
    }
}

fn emit_setcc(a: &mut Asm, i: &I, cur_nzcv: Option<Nzcv>, mut ctx: EmitCtx) -> Outcome {
    let (cc, kept) = resolve_cond(a, i, cur_nzcv);
    if !kept {
        ctx.ea = EaCache::None;
        ctx.ea_extra = [(10, None), (9, None)];
        ctx.ea_extra_ok = false;
    }
    match i.op0_kind() {
        OpKind::Register => {
            let r = i.op0_register();
            if !is_high_byte(r)
                && (ctx.zext_hi56_zero & (1u16 << r.full_register().number())) != 0
            {
                a.set(gpr(r), cc);
            } else {
                a.set(T0, cc);
                write_gpr(a, r, 8, T0);
            }
        }
        OpKind::Memory => {
            let addr = mem_addr(a, i, 8, ctx);
            a.set(T0, cc);
            emit_store(a, T0, addr, 8, is_ordered_mem(i, ctx), ctx);
        }
        _ => return Outcome::UNHANDLED,
    }
    if kept {
        Outcome::keep()
    } else {
        Outcome::clobber()
    }
}

/// Inline-update canonical `RFLAGS.CF` (bit 0) for `INC`/`DEC` without calling `hex_v2_flush_cf`
/// when `cf_known` or `cur_nzcv` already holds exact CF. Returns `true` if `NZCV` was clobbered.
fn emit_update_cf_for_incdec(
    a: &mut Asm,
    cf_known: Option<bool>,
    cur_nzcv: Option<Nzcv>,
    lazy_clear: bool,
) -> bool {
    if lazy_clear {
        return false;
    }
    if let Some(cf) = cf_known {
        a.ldr_uimm(T3, 17, off::RFLAGS, 64);
        if cf {
            a.emit(0xb2400000 | (T3 << 5) | T3); // orr x10, x10, #1
        } else {
            let enc = encode_logical_imm(!1u64, 64).unwrap();
            a.emit(0x92000000 | enc | (T3 << 5) | T3); // and x10, x10, #~1
        }
        a.str_uimm(T3, 17, off::RFLAGS, 64);
        false
    } else if let Some(st) = cur_nzcv
        && !st.keeps_cf
        && !st.fp_cmp
    {
        a.set(T2, if st.sub { LO } else { HS });
        a.ldr_uimm(T3, 17, off::RFLAGS, 64);
        a.emit(0xb3400000 | (T2 << 5) | T3); // bfxil x10, x9, #0, #1
        a.str_uimm(T3, 17, off::RFLAGS, 64);
        false
    } else {
        emit_flush_lazy_cf(a);
        true
    }
}

fn emit_alu(
    a: &mut Asm,
    i: &I,
    w: u32,
    mask: u32,
    live_out: u32,
    need_nzcv: bool,
    cur_nzcv: Option<Nzcv>,
    cf_known: Option<bool>,
    mut ctx: EmitCtx,
    zext: &[u8; 16],
) -> Outcome {
    let m = i.mnemonic();
    if m == Not {
        if !matches!(w, 8 | 16 | 32 | 64) {
            return Outcome::UNHANDLED;
        }
        let sf = u32::from(w == 64) << 31;
        match i.op0_kind() {
            OpKind::Register => {
                let r = i.op0_register();
                if w >= 32 {
                    a.op(sf | 0x2a200000, gpr(r), ZR, gpr(r));
                } else {
                    let s = read_gpr_zext(a, r, w, T2);
                    a.op(0x2a200000, T2, ZR, s);
                    write_gpr(a, r, w, T2);
                }
            }
            OpKind::Memory => {
                let addr = mem_addr(a, i, w, ctx);
                let ord = is_ordered_mem(i, ctx);
                emit_load(a, T2, addr, w, ord, ctx);
                a.op(sf | 0x2a200000, T2, ZR, T2);
                emit_store(a, T2, addr, w, ord, ctx);
            }
            _ => return Outcome::UNHANDLED,
        }
        return Outcome::keep();
    }

    // Fast 8/16-bit ALU for BOTH `mask == 0` and `mask != 0` (via Global Lazy Flags!).
    // When `need_nzcv`, shift left to bit 31 so hardware N, Z, C, V are 100% exact!
    if matches!(w, 8 | 16) {
        // Ultra-compact 1- or 2-instruction fast-path for 8/16-bit `AND r, imm` when flags are dead!
        if m == And
            && mask == 0
            && !need_nzcv
            && i.op0_kind() == OpKind::Register
            && !is_high_byte(i.op0_register())
            && let Ok(imm) = i.try_immediate(1)
        {
            let masked = imm & ((1u64 << w) - 1);
            let reg = i.op0_register();
            let d = gpr(reg);
            let r_zext = zext[reg.full_register().number()];
            if masked == 0 {
                if r_zext > 0 && r_zext <= w as u8 {
                    a.imm(d, 0);
                } else {
                    write_gpr(a, reg, w, ZR);
                }
                return Outcome::keep();
            }
            if let Some(enc) = encode_logical_imm(masked, 32) {
                if r_zext > 0 && r_zext <= w as u8 {
                    a.emit(0x12000000 | enc | (d << 5) | d); // and wd, wd, #masked (1 insn!)
                } else {
                    a.emit(0x12000000 | enc | (d << 5) | T3); // and w10, wd, #masked
                    a.insert(d, T3, 0, w);
                }
                return Outcome::keep();
            }
        }
        let write = !matches!(m, Cmp | Test);
        if !write && !need_nzcv && mask == 0 {
            if i.op0_kind() == OpKind::Memory || i.op1_kind() == OpKind::Memory {
                let addr = mem_addr(a, i, w, ctx);
                emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
            }
            return Outcome::keep();
        }
        let ord = is_ordered_mem(i, ctx);
        let mem_dest = i.op0_kind() == OpKind::Memory;
        // Inc/Dec preserve CF from canonical RFLAGS: pack CF directly into `lazy_op[63:61]`
        // when `cf_known`/`cur_nzcv`/`lazy_clear` can supply it, avoiding `[x17, #136]` RMW!
        let flush_incdec = mask != 0 && matches!(m, Inc | Dec) && (live_out & F::CF) != 0;
        let inline_incdec_cf = flush_incdec
            && if !need_nzcv {
                can_inline_incdec_cf(cf_known, cur_nzcv, ctx.lazy_clear)
            } else {
                !mem_dest && (ctx.lazy_clear || cf_known.is_some())
            };
        let defer_mem_cf = flush_incdec && !inline_incdec_cf && mem_dest && !need_nzcv;
        let mut clobbered_nzcv = false;
        if flush_incdec && !inline_incdec_cf && !defer_mem_cf {
            if mem_dest {
                emit_flush_lazy(a);
                clobbered_nzcv = true;
            } else {
                clobbered_nzcv = emit_update_cf_for_incdec(a, cf_known, cur_nzcv, ctx.lazy_clear);
            }
            ctx.ea = EaCache::None;
            ctx.ea_extra = [(10, None), (9, None)];
            ctx.ea_extra_ok = false;
        }
        let addr = if mem_dest || i.op1_kind() == OpKind::Memory {
            Some(mem_addr(a, i, w, ctx))
        } else {
            None
        };
        // Zeroing idiom for 8/16-bit XOR/SUB reg, reg (e.g. `xorb %al, %al` -> 1-insn `bfi`!):
        if matches!(m, Xor | Sub)
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && i.op0_register() == i.op1_register()
        {
            let r = i.op0_register();
            let d = gpr(r);
            let lsb = if is_high_byte(r) { 8 } else { 0 };
            a.insert(d, ZR, lsb, w);
            let is_sub = m == Sub;
            if need_nzcv {
                a.op(if is_sub { 0x6b000000 } else { 0x6a000000 }, ZR, ZR, ZR);
            }
            if mask != 0 {
                emit_store_lazy_logic(a, w, ZR);
            }
            return if need_nzcv {
                Outcome::set(Nzcv::int(is_sub, false, false))
            } else {
                Outcome::keep()
            };
        }
        // Fast 1-instruction 8/16-bit logical immediate on low GPR when flags are dead!
        if !need_nzcv
            && mask == 0
            && !mem_dest
            && matches!(m, And | Or | Xor)
            && !is_high_byte(i.op0_register())
            && let Ok(imm) = i.try_immediate(1)
        {
            let wmask = (1u64 << w) - 1;
            let val = match m {
                And => (imm & wmask) | !wmask,
                Or | Xor => imm & wmask,
                _ => unreachable!(),
            };
            let dst = gpr(i.op0_register());
            if m == And && (imm & wmask) == wmask || matches!(m, Or | Xor) && (imm & wmask) == 0 {
                return Outcome::keep();
            }
            if let Some(enc) = encode_logical_imm(val, 64) {
                let opc = match m {
                    And => 0x92000000, // and xd, xn, #imm
                    Or => 0xb2000000,  // orr xd, xn, #imm
                    Xor => 0xd2000000, // eor xd, xn, #imm
                    _ => unreachable!(),
                };
                a.emit(opc | enc | (dst << 5) | dst);
                return Outcome::keep();
            }
        }
        let l = if mem_dest {
            emit_load(a, T0, addr.unwrap(), w, ord, ctx);
            T0
        } else if !is_high_byte(i.op0_register())
            && (need_nzcv
                || (mask == 0 && matches!(m, Add | Sub | Inc | Dec | Neg | And | Or | Xor)))
        {
            // Upper bits are ignored by `lsl #(32 - w)`, `hex_v2_flush_flags`, and
            // flag-dead low-width arithmetic (`bfxil` writes only the low `w` bits!).
            // For `need_nzcv && !mem_dest`, lazy-flag binop/incdec stores run BEFORE writing
            // `op0` (without disturbing NZCV or `T3`), so `l` never needs a pre-copy to `T0`!
            gpr(i.op0_register())
        } else {
            read_gpr_zext(a, i.op0_register(), w, T0)
        };
        if !need_nzcv {
            let r = match m {
                Inc | Dec | Neg => ZR,
                _ => match i.op1_kind() {
                    OpKind::Register => {
                        if mask == 0
                            && !is_high_byte(i.op1_register())
                            && matches!(m, Add | Sub | And | Or | Xor)
                        {
                            gpr(i.op1_register())
                        } else {
                            read_gpr_zext(a, i.op1_register(), w, T1)
                        }
                    }
                    OpKind::Memory => {
                        emit_load(a, T1, addr.unwrap(), w, ord, ctx);
                        T1
                    }
                    _ if i.try_immediate(1).is_ok() => {
                        let imm = i.immediate(1) & ((1u64 << w) - 1);
                        if imm == 0 {
                            ZR
                        } else {
                            a.imm(T1, imm);
                            T1
                        }
                    }
                    _ => return Outcome::UNHANDLED,
                },
            };
            let res = if mem_dest && mask == 0 && matches!(m, Inc | Dec) {
                T0
            } else {
                T3
            };
            match m {
                Add => a.op(0x0b000000, res, l, r),
                Inc => a.add_imm(res, l, 1, false, 32, false),
                Sub => a.op(0x4b000000, res, l, r),
                Dec => a.sub_imm(res, l, 1, false, 32, false),
                Neg => a.op(0x4b000000, res, ZR, l),
                And | Test => a.op(0x0a000000, res, l, r),
                Or => a.op(0x2a000000, res, l, r),
                Xor => a.op(0x4a000000, res, l, r),
                Cmp => {}
                _ => return Outcome::UNHANDLED,
            }
            if write {
                if mem_dest {
                    emit_store(a, res, addr.unwrap(), w, ord, ctx);
                } else {
                    write_gpr(a, i.op0_register(), w, res);
                }
            }
            if mask != 0 {
                if defer_mem_cf {
                    clobbered_nzcv = emit_update_cf_for_incdec(a, cf_known, cur_nzcv, ctx.lazy_clear);
                }
                match m {
                    And | Or | Xor | Test => emit_store_lazy_logic(a, w, res),
                    Add => emit_store_lazy_binop(a, lazy_flags::KIND_ADD, w, l, r),
                    Sub | Cmp => emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, l, r),
                    Neg => emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, ZR, l),
                    Inc => emit_store_lazy_incdec(
                        a,
                        lazy_flags::KIND_INC,
                        w,
                        l,
                        inline_incdec_cf,
                        cf_known,
                        cur_nzcv,
                        ctx.lazy_clear,
                    ),
                    Dec => emit_store_lazy_incdec(
                        a,
                        lazy_flags::KIND_DEC,
                        w,
                        l,
                        inline_incdec_cf,
                        cf_known,
                        cur_nzcv,
                        ctx.lazy_clear,
                    ),
                    _ => unreachable!(),
                }
            }
            return if clobbered_nzcv {
                Outcome::clobber()
            } else {
                Outcome::keep()
            };
        }
        // `need_nzcv == true` for 8/16-bit ALU/CMP/TEST:
        let sh = 32 - w;
        if m == Test
            && let Ok(imm) = i.try_immediate(1)
        {
            let masked = imm & ((1u64 << w) - 1);
            if (masked & (1u64 << (w - 1))) == 0
                && let Some(enc) = encode_logical_imm(masked, 32)
            {
                if mask != 0 {
                    a.emit(0x72000000 | enc | (l << 5) | T3); // ands w10, w_l, #masked
                    emit_store_lazy_logic(a, w, T3);
                } else {
                    a.emit(0x72000000 | enc | (l << 5) | ZR); // tst w_l, #masked
                }
                return Outcome::set(Nzcv::int(false, false, false));
            }
            if mask == 0
                && let Some(enc) = encode_logical_imm(masked << sh, 32)
            {
                a.lsl_imm(T3, l, sh, 32);
                a.emit(0x72000000 | enc | (T3 << 5) | ZR); // tst w10, #(imm << sh)
                return Outcome::set(Nzcv::int(false, false, false));
            }
        }
        // Fast deduplicated `TEST r, r` (8/16-bit): only 2 insns when mask==0, 4 when mask!=0!
        if m == Test
            && i.op0_kind() == OpKind::Register
            && i.op1_kind() == OpKind::Register
            && i.op0_register() == i.op1_register()
        {
            a.lsl_imm(T3, l, sh, 32);
            a.op(0x6a000000, ZR, T3, T3); // ands wzr, w10, w10
            if mask != 0 {
                emit_store_lazy_logic(a, w, l);
            }
            return Outcome::set(Nzcv::int(false, false, false));
        }
        // Fast 1- or 2-insn 8/16-bit unsigned/equality `CMP` when both operands are already
        // zero-extended to `w` bits and NO downstream consumer reads `SF` or `OF` (`Z` and `C`
        // of unshifted 32-bit `subs wzr, w_a, w_b` are bit-identical to `(a << sh) - (b << sh)`!).
        if m == Cmp && mask == 0 && ctx.unsigned_cmp_only {
            let lhs_zext = if mem_dest {
                Some(l)
            } else if !is_high_byte(i.op0_register()) {
                let z0 = zext[i.op0_register().full_register().number()];
                (z0 > 0 && z0 <= w as u8).then_some(gpr(i.op0_register()))
            } else {
                None
            };
            if let Some(lz) = lhs_zext {
                if let Ok(imm) = i.try_immediate(1) {
                    let masked = (imm & ((1u64 << w) - 1)) as u32;
                    if masked < 4096 {
                        a.sub_imm(ZR, lz, masked, false, 32, true);
                        return Outcome::set(Nzcv::int(true, false, false));
                    }
                } else if i.op1_kind() == OpKind::Register && !is_high_byte(i.op1_register()) {
                    let z1 = zext[i.op1_register().full_register().number()];
                    if z1 > 0 && z1 <= w as u8 {
                        a.op(0x6b000000, ZR, lz, gpr(i.op1_register()));
                        return Outcome::set(Nzcv::int(true, false, false));
                    }
                } else if i.op1_kind() == OpKind::Memory {
                    emit_load(a, T1, addr.unwrap(), w, ord, ctx);
                    a.op(0x6b000000, ZR, lz, T1);
                    return Outcome::set(Nzcv::int(true, false, false));
                }
            }
        }
        a.lsl_imm(T3, l, sh, 32);
        // Compile-time fold `imm << sh` for 8/16-bit CMP/ADD/SUB/AND/OR/XOR/TEST immediate!
        let mut imm_lazy: Option<u64> = None;
        let (r_unshifted, r_shifted) = if m == Neg {
            (ZR, ZR)
        } else if matches!(m, Inc | Dec) {
            a.imm(T2, 1u64 << sh);
            (ZR, T2)
        } else if let Ok(imm) = i.try_immediate(1) {
            let masked = imm & ((1u64 << w) - 1);
            imm_lazy = Some(masked);
            if masked == 0 {
                (ZR, ZR)
            } else {
                let ru = if mask != 0 && !matches!(m, And | Or | Xor | Test) && masked >= 1024 {
                    a.imm(T1, masked);
                    T1
                } else {
                    ZR
                };
                a.imm(T2, masked << sh);
                (ru, T2)
            }
        } else {
            let ru = match i.op1_kind() {
                OpKind::Register => {
                    if !is_high_byte(i.op1_register()) {
                        gpr(i.op1_register())
                    } else {
                        read_gpr_zext(a, i.op1_register(), w, T1)
                    }
                }
                OpKind::Memory => {
                    emit_load(a, T1, addr.unwrap(), w, ord, ctx);
                    T1
                }
                _ => return Outcome::UNHANDLED,
            };
            a.lsl_imm(T2, ru, sh, 32);
            (ru, T2)
        };
        let (sub, keeps_cf) = match m {
            Add | Inc => {
                a.op(0x2b000000, T3, T3, r_shifted); // adds
                (false, m == Inc)
            }
            Sub | Dec => {
                a.op(0x6b000000, T3, T3, r_shifted); // subs
                (true, m == Dec)
            }
            Cmp => {
                a.op(0x6b000000, ZR, T3, r_shifted); // subs wzr
                (true, false)
            }
            Neg => {
                a.op(0x6b000000, T3, ZR, T3); // subs w10, wzr, w10
                (true, false)
            }
            And => {
                a.op(0x6a000000, T3, T3, r_shifted); // ands
                (false, false)
            }
            Test => {
                let d = if mask != 0 { T3 } else { ZR };
                a.op(0x6a000000, d, T3, r_shifted); // ands
                (false, false)
            }
            Or => {
                a.op(0x2a000000, T3, T3, r_shifted);
                a.op(0x6a000000, ZR, T3, T3);
                (false, false)
            }
            Xor => {
                a.op(0x4a000000, T3, T3, r_shifted);
                a.op(0x6a000000, ZR, T3, T3);
                (false, false)
            }
            _ => return Outcome::UNHANDLED,
        };
        let out_reg = if mem_dest && mask == 0 && matches!(m, Inc | Dec) {
            T0
        } else {
            T3
        };
        // For non-faulting register destinations (`!mem_dest`), emit pre-op lazy-flag stores
        // (`Add`/`Sub`/`Neg`/`Inc`/`Dec`) BEFORE writing `op0` (none of them touch `T3` or NZCV!),
        // eliminating the `ubfx T0, op0` pre-copy; and when `zext[dst] <= w`, write directly via
        // `lsr w_d, w10, #sh` (preserving upper zero bits without a trailing `bfxil`)!
        let lazy_before_write =
            mask != 0 && !mem_dest && matches!(m, Add | Sub | Neg | Inc | Dec);
        if lazy_before_write {
            match m {
                Add => {
                    if let Some(im) = imm_lazy {
                        emit_store_lazy_binop_imm(a, lazy_flags::KIND_ADD, w, l, im);
                    } else {
                        emit_store_lazy_binop(a, lazy_flags::KIND_ADD, w, l, r_unshifted);
                    }
                }
                Sub => {
                    if let Some(im) = imm_lazy {
                        emit_store_lazy_binop_imm(a, lazy_flags::KIND_SUB, w, l, im);
                    } else {
                        emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, l, r_unshifted);
                    }
                }
                Neg => emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, ZR, l),
                Inc => emit_store_lazy_incdec(
                    a,
                    lazy_flags::KIND_INC,
                    w,
                    l,
                    inline_incdec_cf,
                    cf_known,
                    None,
                    ctx.lazy_clear,
                ),
                Dec => emit_store_lazy_incdec(
                    a,
                    lazy_flags::KIND_DEC,
                    w,
                    l,
                    inline_incdec_cf,
                    cf_known,
                    None,
                    ctx.lazy_clear,
                ),
                _ => unreachable!(),
            }
        }
        let direct_lsr_dst = write
            && !mem_dest
            && !is_high_byte(i.op0_register())
            && {
                let zw = zext[i.op0_register().full_register().number()];
                zw > 0 && zw <= w as u8
            };
        let logic_res_reg = if direct_lsr_dst {
            let dst = gpr(i.op0_register());
            a.lsr_imm(dst, T3, sh, 32);
            dst
        } else {
            if write || (m == Test && mask != 0) {
                a.lsr_imm(out_reg, T3, sh, 32);
            }
            if write {
                if mem_dest {
                    emit_store(a, out_reg, addr.unwrap(), w, ord, ctx);
                } else {
                    write_gpr(a, i.op0_register(), w, out_reg);
                }
            }
            T3
        };
        if mask != 0 && !lazy_before_write {
            match m {
                And | Or | Xor | Test => emit_store_lazy_logic(a, w, logic_res_reg),
                Add => {
                    if let Some(im) = imm_lazy {
                        emit_store_lazy_binop_imm(a, lazy_flags::KIND_ADD, w, l, im);
                    } else {
                        emit_store_lazy_binop(a, lazy_flags::KIND_ADD, w, l, r_unshifted);
                    }
                }
                Sub | Cmp => {
                    if let Some(im) = imm_lazy {
                        emit_store_lazy_binop_imm(a, lazy_flags::KIND_SUB, w, l, im);
                    } else {
                        emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, l, r_unshifted);
                    }
                }
                Neg => emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, ZR, l),
                Inc => emit_store_lazy_incdec(
                    a,
                    lazy_flags::KIND_INC,
                    w,
                    l,
                    inline_incdec_cf,
                    cf_known,
                    None,
                    ctx.lazy_clear,
                ),
                Dec => emit_store_lazy_incdec(
                    a,
                    lazy_flags::KIND_DEC,
                    w,
                    l,
                    inline_incdec_cf,
                    cf_known,
                    None,
                    ctx.lazy_clear,
                ),
                _ => unreachable!(),
            }
        }
        return Outcome::set(Nzcv::int(sub, keeps_cf, false));
    }

    if !matches!(w, 32 | 64) {
        return Outcome::UNHANDLED;
    }

    let sub = matches!(m, Sub | Dec | Cmp | Neg);
    let logical = matches!(m, And | Or | Xor | Test);
    let unit = matches!(m, Inc | Dec);
    let write = !matches!(m, Cmp | Test);
    let set = need_nzcv;
    let sf = u32::from(w == 64) << 31;

    // Zeroing idiom: XOR r32/r64, r32/r64 or SUB r32/r64, r32/r64 with same reg!
    if matches!(m, Xor | Sub)
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Register
        && i.op0_register() == i.op1_register()
    {
        let d = gpr(i.op0_register());
        let is_sub = m == Sub;
        if set {
            a.op(sf | if is_sub { 0x6b000000 } else { 0x6a000000 }, d, ZR, ZR);
        } else {
            a.emit(0x2a1f03e0 | d); // mov w_d, wzr
        }
        if mask != 0 {
            emit_store_lazy_logic(a, w, ZR);
        }
        return if set {
            Outcome::set(Nzcv::int(is_sub, false, false))
        } else {
            Outcome::keep()
        };
    }

    if !write && !set && mask == 0 {
        if i.op0_kind() == OpKind::Memory || i.op1_kind() == OpKind::Memory {
            let addr = mem_addr(a, i, w, ctx);
            // Load `op1` memory operands into `T1` (`x7`) so any downstream `SCRATCH_T1`
            // fault/exit `FlagRecipe` for `Cmp`/`Test r32/r64, [mem]` observes the exact RHS!
            let dst = if i.op1_kind() == OpKind::Memory {
                T1
            } else {
                T0
            };
            emit_load(a, dst, addr, w, is_ordered_mem(i, ctx), ctx);
        }
        return Outcome::keep();
    }

    let mem_dest = i.op0_kind() == OpKind::Memory;
    let mem_src = i.op1_kind() == OpKind::Memory;
    // Inc/Dec preserve CF: pack CF directly into `lazy_op[63:61]` when `cf_known`/`cur_nzcv`/
    // `lazy_clear` supplies it (zero `[x17, #136]` RMW!), else defer CF-only flush on mem_dest.
    let flush_incdec = mask != 0 && unit && (live_out & F::CF) != 0;
    let inline_incdec_cf = flush_incdec && can_inline_incdec_cf(cf_known, cur_nzcv, ctx.lazy_clear);
    let defer_mem_cf = flush_incdec && mem_dest;
    let mut clobbered_nzcv = false;
    if flush_incdec && !inline_incdec_cf && !defer_mem_cf {
        clobbered_nzcv = emit_update_cf_for_incdec(a, cf_known, cur_nzcv, ctx.lazy_clear);
        ctx.ea = EaCache::None;
        ctx.ea_extra = [(10, None), (9, None)];
        ctx.ea_extra_ok = false;
    }
    let ord = is_ordered_mem(i, ctx);
    let addr = if mem_dest || (mem_src && ctx.fwd_rhs_reg.is_none()) {
        Some(mem_addr(a, i, w, ctx))
    } else {
        None
    };

    let imm_opt: Option<u64> = if unit {
        Some(1)
    } else if m == Neg {
        None
    } else {
        i.try_immediate(1).ok().map(|v| {
            if w == 32 {
                v as u32 as u64
            } else {
                v
            }
        })
    };

    // Load LHS.
    let l = if mem_dest {
        emit_load(a, T0, addr.unwrap(), w, ord, ctx);
        T0
    } else {
        gpr(i.op0_register())
    };

    let dest = if mem_dest {
        if mask == 0 && unit { T0 } else { T3 }
    } else if !write {
        if logical && mask != 0 { T0 } else { ZR }
    } else {
        l
    };

    // Fast immediate path when we can emit a single A64 immediate instruction!
    if let Some(imm) = imm_opt
        && m != Neg
    {
        // ADD / SUB / INC / DEC / CMP immediate (#uimm12 or #uimm12 << 12, positive OR negative!)
        if matches!(m, Add | Inc | Sub | Dec | Cmp) {
            let neg_imm = imm.wrapping_neg() & (u64::MAX >> (64 - w));
            let imm_fit = if imm < 4096 {
                Some((imm as u32, false, sub))
            } else if (imm & 0xfff) == 0 && (imm >> 12) < 4096 {
                Some(((imm >> 12) as u32, true, sub))
            } else if neg_imm > 0 && neg_imm < 4096 {
                Some((neg_imm as u32, false, !sub))
            } else if neg_imm > 0 && (neg_imm & 0xfff) == 0 && (neg_imm >> 12) < 4096 {
                Some(((neg_imm >> 12) as u32, true, !sub))
            } else {
                None
            };
            if let Some((im, sh12, eff_sub)) = imm_fit {
                // If register dest is overwritten in place and we need original `l` for lazy flags,
                // save lazy state BEFORE overwriting `l` (no fault possible on reg dest!).
                let kind = if sub {
                    lazy_flags::KIND_SUB
                } else {
                    lazy_flags::KIND_ADD
                };
                if mask != 0 && !mem_dest {
                    if unit {
                        emit_store_lazy_incdec(
                            a,
                            if m == Inc {
                                lazy_flags::KIND_INC
                            } else {
                                lazy_flags::KIND_DEC
                            },
                            w,
                            l,
                            inline_incdec_cf,
                            cf_known,
                            cur_nzcv,
                            ctx.lazy_clear,
                        );
                    } else {
                        emit_store_lazy_binop_imm(a, kind, w, l, imm);
                    }
                }
                if write || (set && !defer_mem_cf) {
                    let set_now = set && !defer_mem_cf;
                    if eff_sub {
                        a.sub_imm(dest, l, im, sh12, w, set_now);
                    } else {
                        a.add_imm(dest, l, im, sh12, w, set_now);
                    }
                }
                if mem_dest && write {
                    emit_store(a, dest, addr.unwrap(), w, ord, ctx);
                }
                if defer_mem_cf {
                    if inline_incdec_cf {
                        emit_store_lazy_incdec(
                            a,
                            if m == Inc {
                                lazy_flags::KIND_INC
                            } else {
                                lazy_flags::KIND_DEC
                            },
                            w,
                            l,
                            true,
                            cf_known,
                            cur_nzcv,
                            ctx.lazy_clear,
                        );
                    } else {
                        clobbered_nzcv =
                            emit_update_cf_for_incdec(a, cf_known, cur_nzcv, ctx.lazy_clear);
                    }
                    if set {
                        if eff_sub {
                            a.sub_imm(ZR, l, im, sh12, w, true);
                        } else {
                            a.add_imm(ZR, l, im, sh12, w, true);
                        }
                    }
                }
                if mask != 0 && mem_dest && !(defer_mem_cf && inline_incdec_cf) {
                    if unit {
                        emit_store_lazy_unary(
                            a,
                            if m == Inc {
                                lazy_flags::KIND_INC
                            } else {
                                lazy_flags::KIND_DEC
                            },
                            w,
                            l,
                        );
                    } else {
                        emit_store_lazy_binop_imm(a, kind, w, l, imm);
                    }
                }
                return if set {
                    Outcome::set(Nzcv::int(sub, unit, false))
                } else if clobbered_nzcv {
                    Outcome::clobber()
                } else {
                    Outcome::keep()
                };
            }
            // Non-flag ADD/SUB with small negative immediate: flip add <-> sub!
            if !set && mask == 0 && matches!(m, Add | Sub) {
                let neg = if w == 32 {
                    (0u32.wrapping_sub(imm as u32)) as u64
                } else {
                    0u64.wrapping_sub(imm)
                };
                let neg_fit = if neg < 4096 {
                    Some((neg as u32, false))
                } else if (neg & 0xfff) == 0 && (neg >> 12) < 4096 {
                    Some(((neg >> 12) as u32, true))
                } else {
                    None
                };
                if let Some((im, sh12)) = neg_fit {
                    if sub {
                        a.add_imm(dest, l, im, sh12, w, false);
                    } else {
                        a.sub_imm(dest, l, im, sh12, w, false);
                    }
                    if mem_dest {
                        emit_store(a, dest, addr.unwrap(), w, ord, ctx);
                    }
                    return Outcome::keep();
                }
            }
        }
        // AND / OR / XOR / TEST logical immediate
        if logical
            && let Some(enc) = encode_logical_imm(imm, w)
        {
            let can_use = match m {
                And | Test => set || dest != ZR,
                Or | Xor => write,
                _ => false,
            };
            if can_use {
                let opc = match m {
                    And | Test => {
                        if set {
                            0x72000000
                        } else {
                            0x12000000
                        }
                    }
                    Or => 0x32000000,
                    Xor => 0x52000000,
                    _ => unreachable!(),
                };
                a.emit(sf | opc | enc | (l << 5) | dest);
                if set && matches!(m, Or | Xor) {
                    a.op(sf | 0x6a000000, ZR, dest, dest);
                }
                if mem_dest && write {
                    emit_store(a, dest, addr.unwrap(), w, ord, ctx);
                }
                if mask != 0 {
                    emit_store_lazy_logic(a, w, dest);
                }
                return if set {
                    Outcome::set(Nzcv::int(false, false, false))
                } else {
                    Outcome::keep()
                };
            }
        }
    }

    // Register / loaded RHS path.
    let (lhs, rhs) = if m == Neg {
        (ZR, l)
    } else if let Some(imm) = imm_opt {
        if imm == 0 {
            (l, ZR)
        } else {
            a.imm(T1, imm);
            (l, T1)
        }
    } else if mem_src {
        if let Some(fwd) = ctx.fwd_rhs_reg {
            (l, fwd)
        } else {
            emit_load(a, T1, addr.unwrap(), w, ord, ctx);
            (l, T1)
        }
    } else {
        (l, gpr(i.op1_register()))
    };

    // For in-place register non-logical ops with `mask != 0`, save `(lhs, rhs)` before overwriting `dest`.
    if mask != 0 && !logical && !mem_dest {
        if unit {
            emit_store_lazy_unary(
                a,
                if m == Inc {
                    lazy_flags::KIND_INC
                } else {
                    lazy_flags::KIND_DEC
                },
                w,
                lhs,
            );
        } else {
            emit_store_lazy_binop(
                a,
                if sub {
                    lazy_flags::KIND_SUB
                } else {
                    lazy_flags::KIND_ADD
                },
                w,
                lhs,
                rhs,
            );
        }
    }

    let op = match m {
        Add | Inc => 0x0b000000,
        Sub | Dec | Cmp | Neg => 0x4b000000,
        Or => 0x2a000000,
        Xor => 0x4a000000,
        _ => 0x0a000000,
    };
    let flag_bits = if !set || matches!(m, Or | Xor) {
        0
    } else if logical {
        0x60000000
    } else {
        0x20000000
    };
    if write || set || (logical && mask != 0) {
        a.op(sf | op | flag_bits, dest, lhs, rhs);
        if set && matches!(m, Or | Xor) {
            a.op(sf | 0x6a000000, ZR, dest, dest);
        }
    }
    if mem_dest && write {
        emit_store(a, dest, addr.unwrap(), w, ord, ctx);
    }
    if mask != 0 {
        if logical {
            emit_store_lazy_logic(a, w, dest);
        } else if mem_dest {
            if unit {
                emit_store_lazy_unary(
                    a,
                    if m == Inc {
                        lazy_flags::KIND_INC
                    } else {
                        lazy_flags::KIND_DEC
                    },
                    w,
                    lhs,
                );
            } else {
                emit_store_lazy_binop(
                    a,
                    if sub {
                        lazy_flags::KIND_SUB
                    } else {
                        lazy_flags::KIND_ADD
                    },
                    w,
                    lhs,
                    rhs,
                );
            }
        }
    }
    if set {
        Outcome::set(Nzcv::int(sub, unit, false))
    } else if flush_incdec {
        Outcome::clobber()
    } else {
        Outcome::keep()
    }
}

/// Update ONLY CF (from `T0[0]`) in-place without calling `hex_v2_flush_flags`.
/// Uses `lazy_op[63:60] = [override, cf_only, CF, OF]`. Clobbers `T2` (`x9`), preserves `T0` and NZCV.
fn emit_bt_cf_update(a: &mut Asm, preserve_other: bool) {
    if preserve_other {
        a.ldur(T2, 16, lazy_flags::OP_OFF, 64);
        let is_canon = a.cbz(T2, 64);
        let already_ov = a.tbnz(T2, 63);
        let enc = encode_logical_imm(0xc000_0000_0000_0000u64, 64).unwrap();
        a.emit(0xb200_0000 | enc | (T2 << 5) | T2); // orr x9, x9, #(3 << 62) (override + cf_only)
        a.patch(already_ov);
        a.insert(T2, T0, 61, 1); // lazy_op[61] = CF
        a.stur(T2, 16, lazy_flags::OP_OFF, 64);
        let done = a.b_uncond();
        a.patch(is_canon);
        a.ldr_uimm(T2, 17, off::RFLAGS, 64);
        a.emit(0xb340_0000 | (T0 << 5) | T2); // bfxil x9, x6, #0, #1
        a.str_uimm(T2, 17, off::RFLAGS, 64);
        a.patch(done);
    } else {
        emit_clear_lazy(a);
        a.ldr_uimm(T2, 17, off::RFLAGS, 64);
        a.emit(0xb340_0000 | (T0 << 5) | T2);
        a.str_uimm(T2, 17, off::RFLAGS, 64);
    }
}

fn emit_bt(
    a: &mut Asm,
    i: &I,
    w: u32,
    mask: u32,
    live_out: u32,
    need_nzcv: bool,
    ctx: EmitCtx,
) -> Outcome {
    if !matches!(w, 32 | 64) {
        return Outcome::UNHANDLED;
    }
    let is_mem = i.op0_kind() == OpKind::Memory;
    if is_mem && i.try_immediate(1).is_err() {
        return Outcome::UNHANDLED;
    }
    if !is_mem && i.op0_kind() != OpKind::Register {
        return Outcome::UNHANDLED;
    }
    if !need_nzcv && (mask & F::CF) == 0 {
        if is_mem {
            let addr = mem_addr(a, i, w, ctx);
            emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
        }
        return Outcome::keep();
    }
    // Load memory BEFORE touching lazy flags so any fault preserves incoming flags!
    let src = if is_mem {
        let addr = mem_addr(a, i, w, ctx);
        emit_load(a, T0, addr, w, is_ordered_mem(i, ctx), ctx);
        T0
    } else {
        gpr(i.op0_register())
    };
    if let Ok(imm) = i.try_immediate(1) {
        a.bit(T0, src, (imm as u32) & (w - 1));
    } else if i.op1_kind() == OpKind::Register {
        let sf = u32::from(w == 64) << 31;
        a.op(sf | 0x1ac02400, T0, src, gpr(i.op1_register()));
        a.bit(T0, T0, 0);
    } else {
        return Outcome::UNHANDLED;
    }
    if (mask & F::CF) != 0 {
        emit_bt_cf_update(a, (live_out & F::ZF) != 0);
    }
    if need_nzcv {
        a.op(0xeb000000, ZR, ZR, T0); // subs xzr, xzr, T0 -> LO (C==0) iff bit==1!
        return Outcome::set(Nzcv::int(true, false, true));
    }
    if (mask & F::CF) != 0 && (live_out & F::ZF) != 0 {
        Outcome::clobber()
    } else {
        Outcome::keep()
    }
}

fn emit_adc_sbb(
    a: &mut Asm,
    i: &I,
    w: u32,
    mask: u32,
    cur_nzcv: Option<Nzcv>,
    cf_known: Option<bool>,
    mut ctx: EmitCtx,
) -> Outcome {
    if mask != 0 || !matches!(w, 32 | 64) {
        return Outcome::UNHANDLED;
    }
    let is_sbb = i.mnemonic() == Sbb;
    let sf = u32::from(w == 64) << 31;

    // Idiom: `SBB r, r` -> `0` if CF==0 else `-1` (1 instruction when CF is known or in NZCV!).
    if is_sbb
        && i.op0_kind() == OpKind::Register
        && i.op1_kind() == OpKind::Register
        && i.op0_register() == i.op1_register()
    {
        if let Some(cf) = cf_known {
            let v = if cf {
                if w == 64 { u64::MAX } else { 0xffff_ffff }
            } else {
                0
            };
            a.imm(gpr(i.op0_register()), v);
            return Outcome::keep();
        }
        if let Some(st) = cur_nzcv
            && !st.keeps_cf
            && !st.fp_cmp
        {
            let cf_cc = if st.sub { LO } else { HS };
            // csinv d, zr, zr, (cf_cc ^ 1) -> zr (0) if !CF, ~zr (-1) if CF!
            a.op(sf | 0x5a800000 | ((cf_cc ^ 1) << 12), gpr(i.op0_register()), ZR, ZR);
            return Outcome::clobber();
        }
    }

    let mem_dest = i.op0_kind() == OpKind::Memory;
    let mem_src = i.op1_kind() == OpKind::Memory;
    if let Some(cf) = cf_known {
        a.imm(T2, u64::from(cf));
    } else if let Some(st) = cur_nzcv
        && !st.keeps_cf
        && !st.fp_cmp
    {
        a.set(T2, if st.sub { LO } else { HS });
    } else {
        if !ctx.lazy_clear {
            if mem_dest || mem_src {
                emit_flush_lazy(a);
            } else {
                emit_flush_lazy_cf(a);
            }
            ctx.ea = EaCache::None;
            ctx.ea_extra = [(10, None), (9, None)];
            ctx.ea_extra_ok = false;
        }
        a.ldr_uimm(T2, 17, off::RFLAGS, 64);
        a.bit(T2, T2, 0);
    }
    let ord = is_ordered_mem(i, ctx);
    let addr = if mem_dest || (mem_src && ctx.fwd_rhs_reg.is_none()) {
        Some(mem_addr(a, i, w, ctx))
    } else {
        None
    };
    let (lhs, dest) = if mem_dest {
        emit_load(a, T0, addr.unwrap(), w, ord, ctx);
        (T0, T0)
    } else {
        let r = gpr(i.op0_register());
        (r, r)
    };
    let rhs = if mem_src {
        emit_load(a, T1, addr.unwrap(), w, ord, ctx);
        T1
    } else if let Ok(v) = i.try_immediate(1) {
        a.imm(T1, if w == 32 { v as u32 as u64 } else { v });
        T1
    } else if i.op1_kind() == OpKind::Register {
        gpr(i.op1_register())
    } else {
        return Outcome::UNHANDLED;
    };
    let op = if is_sbb { 0x4b000000 } else { 0x0b000000 };
    a.op(sf | op, dest, lhs, rhs);
    a.op(sf | op, dest, dest, T2);
    if mem_dest {
        emit_store(a, dest, addr.unwrap(), w, ord, ctx);
    }
    Outcome::clobber()
}

fn emit_shift(a: &mut Asm, i: &I, w: u32, mask: u32, live_out: u32, ctx: EmitCtx) -> Outcome {
    if !matches!(w, 8 | 16 | 32 | 64) {
        return Outcome::UNHANDLED;
    }
    let m = i.mnemonic();
    let count_mask = if w == 64 { 63 } else { 31 };
    let imm_count = i.try_immediate(1).ok().map(|v| (v as u32) & count_mask);
    if mask != 0 {
        // Direct 32/64-bit ROL/ROR with live flags (both immediate and CL) -> ~7 insns instead of SPELL bit-loop!
        if matches!(w, 32 | 64) && matches!(m, Rol | Ror) {
            let ord = is_ordered_mem(i, ctx);
            let mem_dest = i.op0_kind() == OpKind::Memory;
            let addr = if mem_dest {
                Some(mem_addr(a, i, w, ctx))
            } else {
                None
            };
            let need_other = (live_out & (crate::liveness::ALL & !(F::CF | F::OF))) != 0;
            if let Some(k) = imm_count {
                if k == 0 {
                    if mem_dest {
                        emit_load(a, T0, addr.unwrap(), w, ord, ctx);
                        emit_store(a, T0, addr.unwrap(), w, ord, ctx);
                    } else if w == 32 {
                        let r = gpr(i.op0_register());
                        a.bits(r, r, 0, 32);
                    }
                    return Outcome::keep();
                }
                let val = if mem_dest {
                    emit_load(a, T0, addr.unwrap(), w, ord, ctx);
                    let ror_k = if m == Rol { (w - k) & (w - 1) } else { k };
                    a.ror_imm(T0, T0, ror_k, w);
                    emit_store(a, T0, addr.unwrap(), w, ord, ctx);
                    T0
                } else {
                    let r = gpr(i.op0_register());
                    let ror_k = if m == Rol { (w - k) & (w - 1) } else { k };
                    a.ror_imm(r, r, ror_k, w);
                    r
                };
                let need_of = (mask & F::OF) != 0;
                if m == Rol {
                    a.bits(T0, val, 0, 1); // CF
                    if need_of {
                        a.bits(T1, val, w - 1, 1);
                        a.xor(T1, T1, T0); // OF
                    }
                } else {
                    a.bits(T0, val, w - 1, 1); // CF
                    if need_of {
                        a.bits(T1, val, w - 2, 1);
                        a.xor(T1, T1, T0); // OF
                    }
                }
                if need_other {
                    // Patch CF/OF override bits [63:60] directly into lazy_op!
                    a.ldur(T2, 16, lazy_flags::OP_OFF, 64);
                    let is_canon = a.cbz(T2, 64);
                    if need_of {
                        a.emit(0xb241_0129); // orr x9, x9, #(1 << 63)
                        a.insert(T2, ZR, 62, 1); // cf_only = 0 (override both CF and OF)
                        a.insert(T2, T0, 61, 1); // CF
                        a.insert(T2, T1, 60, 1); // OF
                    } else {
                        a.emit(0xb242_0529); // orr x9, x9, #(3 << 62) (ovr_en=1, cf_only=1)
                        a.insert(T2, T0, 61, 1); // CF
                    }
                    a.stur(T2, 16, lazy_flags::OP_OFF, 64);
                    let done = a.b_uncond();
                    a.patch(is_canon);
                    a.ldr_uimm(T2, 17, off::RFLAGS, 64);
                    a.insert(T2, T0, 0, 1);
                    if need_of {
                        a.insert(T2, T1, 11, 1);
                    }
                    a.str_uimm(T2, 17, off::RFLAGS, 64);
                    a.patch(done);
                    return Outcome::clobber();
                } else {
                    emit_clear_lazy(a);
                    a.ldr_uimm(T2, 17, off::RFLAGS, 64);
                    a.insert(T2, T0, 0, 1);
                    if need_of {
                        a.insert(T2, T1, 11, 1);
                    }
                    a.str_uimm(T2, 17, off::RFLAGS, 64);
                    return Outcome::clobber().with_lazy_cleared();
                }
            } else {
                // Variable CL rotate: count == 0 preserves all flags (including lazy_op).
                let sf = u32::from(w == 64) << 31;
                let cl = V2_GPRS[RCX] as u32;
                a.bits(T2, cl, 0, if w == 64 { 6 } else { 5 });
                let val = if mem_dest {
                    emit_load(a, T0, addr.unwrap(), w, ord, ctx);
                    if m == Rol {
                        a.op(sf | 0x4b000000, T3, ZR, T2);
                        a.op(sf | 0x1ac02c00, T0, T0, T3);
                    } else {
                        a.op(sf | 0x1ac02c00, T0, T0, T2);
                    }
                    emit_store(a, T0, addr.unwrap(), w, ord, ctx);
                    T0
                } else {
                    let r = gpr(i.op0_register());
                    if m == Rol {
                        a.op(sf | 0x4b000000, T3, ZR, T2);
                        a.op(sf | 0x1ac02c00, r, r, T3);
                    } else {
                        a.op(sf | 0x1ac02c00, r, r, T2);
                    }
                    r
                };
                let skip = a.cbz(T2, 32);
                if m == Rol {
                    a.bits(T1, val, w - 1, 1);
                    a.bits(T0, val, 0, 1);
                    a.xor(T1, T1, T0);
                } else {
                    a.bits(T1, val, w - 2, 1);
                    a.bits(T0, val, w - 1, 1);
                    a.xor(T1, T1, T0);
                }
                if need_other {
                    emit_flush_lazy(a);
                } else {
                    emit_clear_lazy(a);
                }
                a.ldr_uimm(T2, 17, off::RFLAGS, 64);
                a.insert(T2, T0, 0, 1);
                a.insert(T2, T1, 11, 1);
                a.str_uimm(T2, 17, off::RFLAGS, 64);
                a.patch(skip);
                return Outcome::clobber();
            }
        }
        // Direct 8/16-bit immediate SHL/SAL/SHR/SAR (`1 <= k < w`) with live flags via
        // `KIND_LOGIC` + `ovr_en|ovr_cf|ovr_of` bits [63:60] (eliminates 61-insn SPELL bit-loop!).
        if matches!(w, 8 | 16)
            && matches!(m, Shl | Sal | Shr | Sar)
            && let Some(k) = imm_count
            && k < w
        {
            let ord = is_ordered_mem(i, ctx);
            let mem_dest = i.op0_kind() == OpKind::Memory;
            let addr = if mem_dest {
                Some(mem_addr(a, i, w, ctx))
            } else {
                None
            };
            if k == 0 {
                if mem_dest {
                    emit_load(a, T0, addr.unwrap(), w, ord, ctx);
                    emit_store(a, T0, addr.unwrap(), w, ord, ctx);
                }
                return Outcome::keep();
            }
            let src = if mem_dest {
                emit_load(a, T0, addr.unwrap(), w, ord, ctx);
                T0
            } else {
                read_gpr_zext(a, i.op0_register(), w, T0)
            };
            // Compute shifted result into `T1` and store memory BEFORE touching `T2`/`T3`
            // (so `addr` in `ea_extra[1]`=`T2` is never clobbered and write faults preserve prior flags!).
            match m {
                Shl | Sal => a.lsl_imm(T1, src, k, 32),
                Shr => a.lsr_imm(T1, src, k, 32),
                Sar => {
                    a.sext_to(T1, src, w, 32);
                    a.asr_imm(T1, T1, k, 32);
                }
                _ => unreachable!(),
            }
            if mem_dest {
                emit_store(a, T1, addr.unwrap(), w, ord, ctx);
            }
            let need_of = (mask & F::OF) != 0;
            let of_reg = match m {
                Shl | Sal => {
                    a.bits(T0, src, w - k, 1); // CF
                    if need_of {
                        a.bits(T2, T1, w - 1, 1);
                        a.xor(T2, T2, T0); // OF = CF ^ msb(res)
                        T2
                    } else {
                        ZR
                    }
                }
                Shr => {
                    if need_of {
                        a.bits(T2, src, w - 1, 1); // OF = msb(orig)
                    }
                    a.bits(T0, src, k - 1, 1); // CF
                    if need_of { T2 } else { ZR }
                }
                Sar => {
                    a.bits(T0, src, k - 1, 1); // CF
                    ZR // OF = 0
                }
                _ => unreachable!(),
            };
            if !mem_dest {
                write_gpr(a, i.op0_register(), w, T1);
            }
            // Pack `KIND_LOGIC(w) | ovr_en(63) | CF(61) | OF(60)` + `lazy_lhs = T1`!
            a.imm(T3, lazy_flags::encode(lazy_flags::KIND_LOGIC, w));
            a.emit(0xb241_014a); // orr x10, x10, #(1 << 63)
            a.insert(T3, T0, 61, 1);
            if of_reg != ZR {
                a.insert(T3, of_reg, 60, 1);
            }
            a.stp_off(T3, T1, 16, lazy_flags::OP_OFF);
            return Outcome::keep();
        }
        // Direct 32/64-bit SHL/SAL/SHR/SAR (BOTH immediate and variable CL!) via Global Lazy Flags!
        if !matches!(w, 32 | 64) || !matches!(m, Shl | Sal | Shr | Sar) {
            return Outcome::UNHANDLED;
        }
        let op_code = match (m, w) {
            (Shl | Sal, 32) => lazy_flags::OP_SHL32,
            (Shl | Sal, 64) => lazy_flags::OP_SHL64,
            (Shr, 32) => lazy_flags::OP_SHR32,
            (Shr, 64) => lazy_flags::OP_SHR64,
            (Sar, 32) => lazy_flags::OP_SAR32,
            (Sar, 64) => lazy_flags::OP_SAR64,
            _ => unreachable!(),
        };
        let ord = is_ordered_mem(i, ctx);
        let mem_dest = i.op0_kind() == OpKind::Memory;
        let addr = if mem_dest {
            Some(mem_addr(a, i, w, ctx))
        } else {
            None
        };
        let Some(k) = imm_count else {
            // Variable CL shift: when (CL & count_mask) == 0, flags (and lazy_op) are preserved!
            let sf = u32::from(w == 64) << 31;
            let cl = V2_GPRS[RCX] as u32;
            let shift_op = match m {
                Shl | Sal => 0x1ac02000,
                Shr => 0x1ac02400,
                Sar => 0x1ac02800,
                _ => unreachable!(),
            };
            a.bits(T1, cl, 0, if w == 64 { 6 } else { 5 });
            if mem_dest {
                emit_load(a, T0, addr.unwrap(), w, ord, ctx);
                a.op(sf | shift_op, T2, T0, T1);
                emit_store(a, T2, addr.unwrap(), w, ord, ctx);
                let skip_lazy = a.cbz(T1, 32);
                a.imm(T2, op_code);
                a.stur(T2, 16, lazy_flags::OP_OFF, 64);
                a.stp_off(T0, T1, 16, lazy_flags::LHS_OFF);
                a.patch(skip_lazy);
            } else {
                let r = gpr(i.op0_register());
                a.mov(T0, r);
                a.op(sf | shift_op, r, r, T1); // shifts by 0 also zero-extend 32-bit!
                let skip_lazy = a.cbz(T1, 32);
                a.imm(T2, op_code);
                a.stur(T2, 16, lazy_flags::OP_OFF, 64);
                a.stp_off(T0, T1, 16, lazy_flags::LHS_OFF);
                a.patch(skip_lazy);
            }
            return Outcome::keep();
        };
        if k == 0 {
            // Count 0 preserves all flags; still perform 32-bit zero-extension / memory touch.
            if mem_dest {
                emit_load(a, T0, addr.unwrap(), w, ord, ctx);
                emit_store(a, T0, addr.unwrap(), w, ord, ctx);
            } else if w == 32 {
                let r = gpr(i.op0_register());
                a.bits(r, r, 0, 32);
            }
            return Outcome::keep();
        }
        if mem_dest {
            emit_load(a, T0, addr.unwrap(), w, ord, ctx);
            match m {
                Shl | Sal => a.lsl_imm(T2, T0, k, w),
                Shr => a.lsr_imm(T2, T0, k, w),
                Sar => a.asr_imm(T2, T0, k, w),
                _ => unreachable!(),
            }
            // Store result BEFORE updating lazy flags so a write fault sees prior flags!
            emit_store(a, T2, addr.unwrap(), w, ord, ctx);
        } else {
            let r = gpr(i.op0_register());
            a.mov(T0, r);
            match m {
                Shl | Sal => a.lsl_imm(r, r, k, w),
                Shr => a.lsr_imm(r, r, k, w),
                Sar => a.asr_imm(r, r, k, w),
                _ => unreachable!(),
            }
        }
        a.imm(T2, ((k as u64) << 7) | op_code | lazy_flags::IMM_FLAG);
        a.stp_off(T2, T0, 16, lazy_flags::OP_OFF);
        return Outcome::keep();
    }
    // 8/16-bit shifts with dead flags: handle immediate count cleanly.
    if w < 32 {
        let Some(k) = imm_count else {
            return Outcome::UNHANDLED;
        };
        if !matches!(m, Shl | Sal | Shr | Sar | Rol | Ror) {
            return Outcome::UNHANDLED;
        }
        if matches!(m, Rol | Ror) {
            let k_rot = k & (w - 1);
            let ord = is_ordered_mem(i, ctx);
            let mem_dest = i.op0_kind() == OpKind::Memory;
            let addr = if mem_dest {
                Some(mem_addr(a, i, w, ctx))
            } else {
                None
            };
            if k_rot == 0 {
                if mem_dest {
                    emit_load(a, T0, addr.unwrap(), w, ord, ctx);
                    emit_store(a, T0, addr.unwrap(), w, ord, ctx);
                }
                return Outcome::keep();
            }
            let v = if mem_dest {
                emit_load(a, T0, addr.unwrap(), w, ord, ctx);
                T0
            } else {
                read_gpr_zext(a, i.op0_register(), w, T0)
            };
            let ror_k = if m == Rol { w - k_rot } else { k_rot };
            a.emit(0x2a00_0000 | (v << 16) | (w << 10) | (v << 5) | T0); // orr w6, wv, wv, lsl #w
            a.lsr_imm(T0, T0, ror_k, 32);
            if mem_dest {
                emit_store(a, T0, addr.unwrap(), w, ord, ctx);
            } else {
                write_gpr(a, i.op0_register(), w, T0);
            }
            return Outcome::keep();
        }
        let ord = is_ordered_mem(i, ctx);
        let mem_dest = i.op0_kind() == OpKind::Memory;
        if !mem_dest && m == Shr && k > 0 && k < w && !is_high_byte(i.op0_register()) {
            let zbit = 1u16 << i.op0_register().full_register().number();
            let hi_zero = (w == 8 && (ctx.zext_hi56_zero & zbit) != 0)
                || (w == 16 && (ctx.zext_hi48_zero & zbit) != 0);
            if hi_zero {
                let d = gpr(i.op0_register());
                a.lsr_imm(d, d, k, 32); // 1-insn `lsr wd, wd, #k` (preserves zero upper bits!)
                return Outcome::keep();
            }
        }
        let addr = if mem_dest {
            Some(mem_addr(a, i, w, ctx))
        } else {
            None
        };
        let v = if mem_dest {
            emit_load(a, T0, addr.unwrap(), w, ord, ctx);
            T0
        } else {
            read_gpr_zext(a, i.op0_register(), w, T0)
        };
        if k >= w {
            if m == Sar {
                a.sext_to(T0, v, w, 32);
                a.asr_imm(T0, T0, 31, 32);
            } else {
                a.mov(T0, ZR);
            }
        } else if k > 0 {
            match m {
                Shl | Sal => a.lsl_imm(T0, v, k, 32),
                Shr => a.lsr_imm(T0, v, k, 32),
                Sar => {
                    a.sext_to(T0, v, w, 32);
                    a.asr_imm(T0, T0, k, 32);
                }
                _ => unreachable!(),
            }
        } else if v != T0 {
            a.mov(T0, v);
        }
        if mem_dest {
            emit_store(a, T0, addr.unwrap(), w, ord, ctx);
        } else {
            write_gpr(a, i.op0_register(), w, T0);
        }
        return Outcome::keep();
    }

    // 32/64-bit shifts/rotates with dead flags -> 1 instruction!
    let ord = is_ordered_mem(i, ctx);
    let mem_dest = i.op0_kind() == OpKind::Memory;
    let addr = if mem_dest {
        Some(mem_addr(a, i, w, ctx))
    } else {
        None
    };
    let (src, dst) = if mem_dest {
        emit_load(a, T0, addr.unwrap(), w, ord, ctx);
        (T0, T0)
    } else {
        let r = gpr(i.op0_register());
        if ctx.save_t0 {
            a.mov(T0, r);
        }
        (r, r)
    };
    if let Some(k) = imm_count {
        match m {
            Shl | Sal => a.lsl_imm(dst, src, k, w),
            Shr => a.lsr_imm(dst, src, k, w),
            Sar => a.asr_imm(dst, src, k, w),
            Ror => a.ror_imm(dst, src, k, w),
            Rol => a.ror_imm(dst, src, (w - k) & (w - 1), w),
            _ => unreachable!(),
        }
    } else {
        // Variable shift by CL (x0). ARM64 LSLV/LSRV/ASRV/RORV mask by w-1 natively!
        let sf = u32::from(w == 64) << 31;
        let cl = V2_GPRS[RCX] as u32;
        match m {
            Shl | Sal => a.op(sf | 0x1ac02000, dst, src, cl),
            Shr => a.op(sf | 0x1ac02400, dst, src, cl),
            Sar => a.op(sf | 0x1ac02800, dst, src, cl),
            Ror => a.op(sf | 0x1ac02c00, dst, src, cl),
            Rol => {
                a.op(sf | 0x4b000000, T1, ZR, cl);
                a.op(sf | 0x1ac02c00, dst, src, T1);
            }
            _ => unreachable!(),
        }
    }
    if mem_dest {
        emit_store(a, dst, addr.unwrap(), w, ord, ctx);
    }
    Outcome::keep()
}

fn emit_mul(a: &mut Asm, i: &I, w: u32, mask: u32, _live_out: u32, ctx: EmitCtx) -> Outcome {
    if !matches!(w, 32 | 64) {
        return Outcome::UNHANDLED;
    }
    let signed = i.mnemonic() == Imul;
    let ord = is_ordered_mem(i, ctx);
    if i.op_count() == 1 {
        let rax = V2_GPRS[RAX] as u32;
        let rdx = V2_GPRS[RDX] as u32;
        let rhs = match i.op0_kind() {
            OpKind::Register => gpr(i.op0_register()),
            OpKind::Memory => {
                let addr = mem_addr(a, i, w, ctx);
                emit_load(a, T1, addr, w, ord, ctx);
                T1
            }
            _ => return Outcome::UNHANDLED,
        };
        if w == 64 {
            let hi_op = if signed { 0x9b407c00 } else { 0x9bc07c00 };
            if mask == 0 && ctx.rax_dead {
                // RAX is dead before any fault/exit/read -> 1-instruction smulh/umulh!
                a.op(hi_op, rdx, rax, rhs);
                return Outcome::keep();
            }
            if mask == 0 {
                a.mul_w(T0, rax, rhs, 64);
                a.op(hi_op, rdx, rax, rhs);
                a.mov(rax, T0);
                return Outcome::keep();
            }
            a.mul_w(T0, rax, rhs, 64);
            a.op(hi_op, T1, rax, rhs);
            a.mov(rax, T0);
            a.mov(rdx, T1);
            if signed {
                // subs xzr, T1, T0, asr #63
                a.emit(0xeb80fc1f | (T0 << 16) | (T1 << 5));
            } else {
                a.zero(T1);
            }
        } else {
            if signed {
                a.sext_to(T0, rax, 32, 64);
                a.sext_to(T1, rhs, 32, 64);
            } else {
                a.op(0x2a000000, T0, ZR, rax);
                a.op(0x2a000000, T1, ZR, rhs);
            }
            a.mul_w(T0, T0, T1, 64);
            a.op(0x2a000000, rax, ZR, T0);
            a.lsr_imm(rdx, T0, 32, 64);
            if mask == 0 {
                return Outcome::keep();
            }
            if signed {
                // subs xzr, T0, w_T0, sxtw
                a.emit(0xeb20c01f | (T0 << 16) | (T0 << 5));
            } else {
                a.zero(rdx);
            }
        }
        a.set(T1, NE);
        // Intel SDM: MUL/IMUL define CF/OF and leave SF/ZF/AF/PF undefined (never flush!).
        emit_clear_lazy(a);
        a.ldr_uimm(T2, 17, off::RFLAGS, 64);
        a.insert(T2, T1, 0, 1);
        a.insert(T2, T1, 11, 1);
        a.str_uimm(T2, 17, off::RFLAGS, 64);
        return Outcome::clobber().with_lazy_cleared();
    }
    // 2-op or 3-op IMUL: dst = op(n-2) * op(n-1)
    let dst = gpr(i.op0_register());
    let k_lhs = i.op_count() - 2;
    let k_rhs = i.op_count() - 1;
    let lhs = match i.op_kind(k_lhs) {
        OpKind::Register => gpr(i.op_register(k_lhs)),
        OpKind::Memory => {
            let addr = mem_addr(a, i, w, ctx);
            emit_load(a, T0, addr, w, ord, ctx);
            T0
        }
        _ => return Outcome::UNHANDLED,
    };
    let rhs = match i.op_kind(k_rhs) {
        OpKind::Register => gpr(i.op_register(k_rhs)),
        OpKind::Memory => {
            let addr = mem_addr(a, i, w, ctx);
            emit_load(a, T1, addr, w, ord, ctx);
            T1
        }
        _ if i.try_immediate(k_rhs).is_ok() => {
            let v = i.immediate(k_rhs);
            a.imm(T1, if w == 32 { v as u32 as u64 } else { v });
            T1
        }
        _ => return Outcome::UNHANDLED,
    };
    if mask == 0 {
        if ctx.save_t0 && lhs != T0 {
            a.mov(T0, lhs);
        }
        a.mul_w(dst, lhs, rhs, w);
        return Outcome::keep();
    }
    if w == 64 {
        a.mul_w(T0, lhs, rhs, 64);
        a.op(0x9b407c00, T1, lhs, rhs); // smulh
        a.mov(dst, T0);
        // subs xzr, T1, T0, asr #63
        a.emit(0xeb80fc1f | (T0 << 16) | (T1 << 5));
    } else {
        a.sext_to(T0, lhs, 32, 64);
        a.sext_to(T1, rhs, 32, 64);
        a.mul_w(T0, T0, T1, 64);
        a.op(0x2a000000, dst, ZR, T0);
        // subs xzr, T0, w_T0, sxtw
        a.emit(0xeb20c01f | (T0 << 16) | (T0 << 5));
    }
    a.set(T1, NE);
    // Intel SDM: MUL/IMUL define CF/OF and leave SF/ZF/AF/PF undefined (never flush!).
    emit_clear_lazy(a);
    a.ldr_uimm(T2, 17, off::RFLAGS, 64);
    a.insert(T2, T1, 0, 1);
    a.insert(T2, T1, 11, 1);
    a.str_uimm(T2, 17, off::RFLAGS, 64);
    Outcome::clobber()
}

/// Fuse `CDQ; IDIV r32` / `CQO; IDIV r64` (6 hot words, fast native `SDIV`, zero 128-bit
/// restoring cold loop!) and `XOR EDX/RDX, EDX/RDX; DIV r32/r64` (4 hot words, fast native `UDIV`!).
/// Cold trap stubs materialize exact pre-fault `RDX` (and `XOR` lazy flags) before delivering `#DE`.
pub(super) fn try_fuse_div_prep(
    a: &mut Asm,
    i0: &I,
    i1: &I,
    img_anchor: u64,
    cold_divs: &mut alloc::vec::Vec<ColdDiv>,
) -> Option<u32> {
    if i0.has_lock_prefix()
        || i1.has_lock_prefix()
        || i1.op0_kind() != OpKind::Register
        || !i1.op0_register().is_gpr()
    {
        return None;
    }
    let w = width(i1, 0);
    if !matches!(w, 32 | 64) {
        return None;
    }
    let div_full = i1.op0_register().full_register();
    if div_full == Reg::RDX || div_full == Reg::RSP {
        return None;
    }
    let rax = V2_GPRS[RAX] as u32;
    let rdx = V2_GPRS[RDX] as u32;
    let div = gpr(div_full);

    if i1.mnemonic() == Idiv && ((w == 32 && i0.mnemonic() == Cdq) || (w == 64 && i0.mnemonic() == Cqo))
    {
        let slow_zero = a.cbz(div, w);
        a.add_imm(T2, div, 1, false, w, false);
        let check_min = a.cbz(T2, w);
        let sdiv_word = a.pos();
        a.sdiv_w(T2, rax, div, w);
        a.msub_w(rdx, T2, div, rax, w);
        if w == 64 {
            a.mov(rax, T2);
        } else {
            a.op(0x2a00_0000, rax, ZR, T2); // mov w8, w9 (zero-extends x8!)
        }
        cold_divs.push(ColdDiv {
            slow_zero,
            kind: ColdDivKind::FusedSigned {
                w,
                check_min,
                sdiv_word,
            },
            ip: i1.ip(),
            img_anchor,
        });
        return Some(w);
    }

    if i1.mnemonic() == Div
        && i0.mnemonic() == Xor
        && i0.op0_kind() == OpKind::Register
        && i0.op1_kind() == OpKind::Register
        && i0.op0_register() == i0.op1_register()
        && matches!(i0.op0_register(), Reg::EDX | Reg::RDX)
    {
        let xor_w = width(i0, 0);
        let slow_zero = a.cbz(div, w);
        a.udiv_w(T2, rax, div, w);
        a.msub_w(rdx, T2, div, rax, w);
        if w == 64 {
            a.mov(rax, T2);
        } else {
            a.op(0x2a00_0000, rax, ZR, T2); // mov w8, w9 (zero-extends x8!)
        }
        cold_divs.push(ColdDiv {
            slow_zero,
            kind: ColdDivKind::FusedUnsigned { xor_w },
            ip: i1.ip(),
            img_anchor,
        });
        return Some(w);
    }
    None
}

/// Hardware UDIV/SDIV fast-path for 32-bit and 64-bit DIV/IDIV!
/// Moves all trap stubs and the 128-by-64 restoring slow path into the cold section
/// so hot L1i lines contain only the ~10-instruction hardware UDIV/SDIV fast path.
fn emit_div(
    a: &mut Asm,
    i: &I,
    w: u32,
    ctx: EmitCtx,
    cold_traps: &mut alloc::vec::Vec<(usize, u64)>,
    cold_divs: &mut alloc::vec::Vec<ColdDiv>,
) -> Outcome {
    if !matches!(w, 32 | 64) {
        return Outcome::UNHANDLED;
    }
    let signed = i.mnemonic() == Idiv;
    let rax = V2_GPRS[RAX] as u32;
    let rdx = V2_GPRS[RDX] as u32;
    let ord = is_ordered_mem(i, ctx);
    let div = match i.op0_kind() {
        OpKind::Register => {
            let r = gpr(i.op0_register());
            if r == rax || r == rdx {
                a.mov(T0, r);
                T0
            } else {
                r
            }
        }
        OpKind::Memory => {
            let addr = mem_addr(a, i, w, ctx);
            emit_load(a, T0, addr, w, ord, ctx);
            T0
        }
        _ => return Outcome::UNHANDLED,
    };

    if w == 32 {
        // Every 32-bit DIV/IDIV fits in native 64-bit hardware UDIV/SDIV!
        // Uses `EA` (`x12`) instead of `T4` (`x11`) so `IMG_ANCHOR` is never clobbered/reloaded.
        let trap_zero = a.cbz(div, 32);
        // Combine 64-bit dividend T1 = (RDX << 32) | (RAX & 0xffffffff)
        a.op(0x2a000000, T1, ZR, rax);
        a.insert(T1, rdx, 32, 32);
        let trap_ovf = if signed {
            a.sext_to(T2, div, 32, 64);
            a.sdiv_w(T3, T1, T2, 64);
            a.sext_to(EA, T3, 32, 64);
            a.cmp(T3, EA);
            a.branch(NE)
        } else {
            a.op(0x2a000000, T2, ZR, div);
            a.udiv_w(T3, T1, T2, 64);
            a.lsr_imm(EA, T3, 32, 64);
            a.cbnz(EA, 64)
        };
        a.msub_w(EA, T3, T2, T1, 64); // remainder = T1 - T3 * T2
        a.op(0x2a000000, rax, ZR, T3); // RAX = low 32 of quotient
        a.op(0x2a000000, rdx, ZR, EA); // RDX = low 32 of remainder
        cold_traps.push((trap_zero, i.ip()));
        cold_traps.push((trap_ovf, i.ip()));
        return Outcome::clobber();
    }

    // 64-bit DIV/IDIV: hardware fast path when RDX is 0 (unsigned) or sign-ext of RAX (signed)!
    // Hot path never clobbers `IMG_ANCHOR` (`x11`); cold restoring loop reloads it before returning.
    let slow_zero = a.cbz(div, 64);
    let slow_hi = if signed {
        a.asr_imm(T1, rax, 63, 64);
        a.cmp(rdx, T1);
        let not_sext = a.branch(NE);
        a.add_imm(T1, div, 1, false, 64, false);
        let ok_div = a.cbnz(T1, 64);
        a.imm(T1, i64::MIN as u64);
        a.cmp(rax, T1);
        cold_traps.push((a.branch(EQ), i.ip()));
        a.patch(ok_div);
        a.sdiv_w(T2, rax, div, 64);
        a.msub_w(rdx, T2, div, rax, 64);
        a.mov(rax, T2);
        not_sext
    } else {
        let not_zero = a.cbnz(rdx, 64);
        a.udiv_w(T2, rax, div, 64);
        a.msub_w(rdx, T2, div, rax, 64);
        a.mov(rax, T2);
        not_zero
    };
    let done_word = a.pos();
    cold_divs.push(ColdDiv {
        slow_zero,
        kind: ColdDivKind::Restore128 {
            slow_hi,
            done_word,
            signed,
            div,
        },
        ip: i.ip(),
        img_anchor: ctx.img_anchor,
    });
    Outcome::clobber()
}

/// Emit out-of-line 128-by-64 restoring division slow path or fused-div trap stubs in the cold section.
pub(super) fn emit_cold_div(a: &mut Asm, d: ColdDiv) {
    let rax = V2_GPRS[RAX] as u32;
    let rdx = V2_GPRS[RDX] as u32;
    match d.kind {
        ColdDivKind::FusedSigned {
            w,
            check_min,
            sdiv_word,
        } => {
            a.patch(check_min);
            if w == 64 {
                a.emit(0xd2f0_0009); // movz x9, #0x8000, lsl #48 (= i64::MIN)
                a.op(0xcb00_0000, T2, rax, T2); // sub x9, x8, x9 (NZCV untouched!)
            } else {
                a.emit(0x52b0_0009); // movz w9, #0x8000, lsl #16 (= i32::MIN)
                a.op(0x4b00_0000, T2, rax, T2); // sub w9, w8, w9 (NZCV untouched!)
            }
            let resume = a.cbnz(T2, w);
            a.target(resume, sdiv_word);
            a.patch(d.slow_zero);
            if w == 64 {
                a.asr_imm(rdx, rax, 63, 64);
            } else {
                a.asr_imm(rdx, rax, 31, 32);
            }
            emit_const_anchor(a, T0, d.ip, d.img_anchor);
            a.imm(T1, ExitKind::Trap as u64);
            a.imm(T2, 0);
            a.ldur(T3, 16, lazy_flags::EXIT_FN_OFF, 64);
            a.emit(0xd61f0140);
            return;
        }
        ColdDivKind::FusedUnsigned { xor_w } => {
            a.patch(d.slow_zero);
            a.mov(rdx, ZR);
            emit_store_lazy_logic(a, xor_w, ZR);
            emit_const_anchor(a, T0, d.ip, d.img_anchor);
            a.imm(T1, ExitKind::Trap as u64);
            a.imm(T2, 0);
            a.ldur(T3, 16, lazy_flags::EXIT_FN_OFF, 64);
            a.emit(0xd61f0140);
            return;
        }
        ColdDivKind::Restore128 {
            slow_hi,
            done_word,
            signed,
            div,
        } => {
            a.patch(d.slow_zero);
            a.patch(slow_hi);
            a.mov(T1, rax);
            a.mov(T2, rdx);
            if signed {
                a.lsr_imm(T3, T2, 63, 64); // rem_sign
                a.lsr_imm(T4, div, 63, 64);
                a.xor(EA, T3, T4); // quot_sign in bit 0
                a.insert(EA, T3, 1, 1); // rem_sign in bit 1
                a.sub(T4, ZR, div);
                a.cmp(div, ZR);
                a.select(T0, T4, div, LT);
                let pos = a.cbz(T3, 64);
                a.op(0xeb000000, T1, ZR, T1);
                a.op(0xda000000, T2, ZR, T2);
                a.patch(pos);
            } else if div != T0 {
                a.mov(T0, div);
            }
            a.cmp(T2, T0);
            let ok = a.branch(LO);
            let trap_at = a.pos();
            a.imm(T0, d.ip);
            a.imm(T1, ExitKind::Trap as u64);
            a.imm(T2, 0);
            a.ldur(T3, 16, lazy_flags::EXIT_FN_OFF, 64);
            a.emit(0xd61f0140);
            a.patch(ok);
            a.imm(T3, 64);
            let loop_hd = a.pos();
            a.lsr_imm(T4, T2, 63, 64);
            a.lsl_imm(T2, T2, 1, 64);
            a.cmp(T1, ZR);
            a.op(0x9a800400 | (LT ^ 1) << 12, T2, T2, T2);
            a.lsl_imm(T1, T1, 1, 64);
            a.cmp(T2, T0);
            let do_sub = a.branch(HS);
            let skip_sub = a.cbz(T4, 64);
            a.patch(do_sub);
            a.sub(T2, T2, T0);
            a.emit(0xb2400000 | (T1 << 5) | T1);
            a.patch(skip_sub);
            a.sub_imm(T3, T3, 1, false, 64, true);
            a.back(NE, loop_hd);
            if signed {
                a.imm(T4, i64::MAX as u64);
                a.bit(T3, EA, 0);
                a.add(T4, T4, T3);
                a.cmp(T1, T4);
                a.back(HI, trap_at);
                a.sub(T4, ZR, T1);
                a.zero(T3);
                a.select(T1, T4, T1, NE);
                a.bit(T3, EA, 1);
                a.sub(T4, ZR, T2);
                a.zero(T3);
                a.select(T2, T4, T2, NE);
            }
            a.mov(rax, T1);
            a.mov(rdx, T2);
            if d.img_anchor != 0 {
                a.ldur(IMG_ANCHOR, 16, lazy_flags::ANCHOR_OFF, 64);
            }
            let back = a.b_uncond();
            a.target(back, done_word);
        }
    }
}

fn emit_bit_scan(a: &mut Asm, i: &I, w: u32, mask: u32, _live_out: u32, ctx: EmitCtx) -> Outcome {
    if !matches!(w, 32 | 64) || i.op0_kind() != OpKind::Register {
        return Outcome::UNHANDLED;
    }
    let m = i.mnemonic();
    if mask != 0 && !matches!(m, Bsf | Bsr) {
        return Outcome::UNHANDLED;
    }
    let dst = gpr(i.op0_register());
    let ord = is_ordered_mem(i, ctx);
    let src = match i.op1_kind() {
        OpKind::Register => gpr(i.op1_register()),
        OpKind::Memory => {
            let addr = mem_addr(a, i, w, ctx);
            emit_load(a, T0, addr, w, ord, ctx);
            T0
        }
        _ => return Outcome::UNHANDLED,
    };
    let sf = u32::from(w == 64) << 31;
    match m {
        Lzcnt => {
            a.emit(sf | 0x5ac01000 | (src << 5) | dst); // clz
            Outcome::keep()
        }
        Tzcnt => {
            a.emit(sf | 0x5ac00000 | (src << 5) | T1); // rbit
            a.emit(sf | 0x5ac01000 | (T1 << 5) | dst); // clz
            Outcome::keep()
        }
        Bsf | Bsr => {
            if m == Bsf {
                a.emit(sf | 0x5ac00000 | (src << 5) | T1); // rbit
                a.emit(sf | 0x5ac01000 | (T1 << 5) | T1); // clz
            } else {
                a.emit(sf | 0x5ac01000 | (src << 5) | T1); // clz
                a.imm(T2, (w - 1) as u64);
                a.op(sf | 0x4b000000, T1, T2, T1); // sub T1, #(w-1), T1
            }
            a.op(sf | 0x6b000000, ZR, src, ZR); // cmp src, #0
            a.op(sf | 0x1a800000 | (EQ << 12), dst, dst, T1); // csel dst, dst, T1, eq
            if mask != 0 {
                a.set(T1, EQ);
                // Intel SDM: BSF/BSR define ZF and leave CF/OF/SF/AF/PF undefined (never flush!).
                emit_clear_lazy(a);
                a.ldr_uimm(T2, 17, off::RFLAGS, 64);
                a.insert(T2, T1, 6, 1);
                a.str_uimm(T2, 17, off::RFLAGS, 64);
            }
            Outcome::clobber()
        }
        Popcnt => {
            if w == 32 {
                a.op(0x2a000000, T0, ZR, src);
                a.emit(0x9e670000 | (T0 << 5) | 14); // fmov d14, x6
            } else {
                a.emit(0x9e670000 | (src << 5) | 14); // fmov d14, src
            }
            a.emit(0x0e205800 | (14 << 5) | 14); // cnt v14.8b, v14.8b
            a.emit(0x0e31b800 | (14 << 5) | 14); // addv b14, v14.8b
            a.emit(0x0e013c00 | (14 << 5) | dst); // umov w_dst, v14.b[0]
            Outcome::keep()
        }
        _ => Outcome::UNHANDLED,
    }
}

/// Fast vectorized `REP STOS*` / `REP MOVS*` when DF == 0!
/// Keeps 100% SEH fault precision on page boundaries and falls back to exact
/// unit-by-unit loop for DF == 1 or overlapping forward `REP MOVS`.
fn emit_string_fast(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    if !i.has_rep_prefix()
        || i.segment_prefix() != Reg::None
        || i.op_kinds()
            .any(|k| matches!(k, OpKind::MemorySegESI | OpKind::MemoryESEDI))
    {
        return Outcome::UNHANDLED;
    }
    let m = i.mnemonic();
    let unit_w = match m {
        Movsb | Stosb => 8u32,
        Movsw | Stosw => 16,
        Movsd | Stosd => 32,
        Movsq | Stosq => 64,
        _ => return Outcome::UNHANDLED,
    };
    let unit_bytes = unit_w / 8;
    let is_stos = matches!(m, Stosb | Stosw | Stosd | Stosq);
    let rax = V2_GPRS[RAX] as u32;
    let rcx = V2_GPRS[RCX] as u32;
    let rsi = V2_GPRS[RSI] as u32;
    let rdi = V2_GPRS[RDI] as u32;

    let done_zero = a.cbz(rcx, 64);
    if ctx.order_memory {
        a.emit(DMB_ST);
    }
    a.ldr_uimm(T0, 17, off::RFLAGS, 64);
    let backward = a.tbnz(T0, 10); // DF == 1

    if is_stos {
        // Fast 16-byte NEON loop while rcx >= 16/unit_bytes AND rdi is 16-byte aligned!
        let units_per_16 = 16 / unit_bytes;
        // Broadcast RAX unit into v14.16b
        let dup_imm5 = unit_bytes; // 1->b, 2->h, 4->s, 8->d
        a.emit(0x4e000c00 | (dup_imm5 << 16) | (rax << 5) | 14); // dup v14.<T>, rax
        // Align rdi to 16 bytes (or finish small count) via unit loop.
        let align_loop = a.pos();
        a.cmp(rcx, ZR);
        let done_a = a.branch(EQ);
        a.emit(0xf2400c00 | (rdi << 5) | ZR); // tst rdi, #15 (N=1, immr=0, imms=3 -> 0xf)
        let aligned = a.branch(EQ);
        a.str_uimm(rax, rdi, 0, unit_w);
        a.add_imm(rdi, rdi, unit_bytes, false, 64, false);
        a.sub_imm(rcx, rcx, 1, false, 64, false);
        a.back(14, align_loop);

        a.patch(aligned);
        // Upgrade to 32-byte `STP Q14, Q14, [rdi], #32` loop when rcx >= 32/unit_bytes!
        // Aligning rdi to 32 bytes guarantees each 32B store stays within one 4 KiB page (100% SEH-exact).
        let units_per_32 = units_per_16 * 2;
        a.imm(T1, units_per_32 as u64);
        a.imm(T2, units_per_16 as u64);
        a.cmp(rcx, T1);
        let vec16_check = a.branch(LO);
        let aligned32 = a.tbz(rdi, 4);
        a.vstr_uimm(14, rdi, 0, 128);
        a.add_imm(rdi, rdi, 16, false, 64, false);
        a.sub_imm(rcx, rcx, units_per_16, false, 64, false);
        a.patch(aligned32);
        let vec32_loop = a.pos();
        a.cmp(rcx, T1);
        let vec16_from_32 = a.branch(LO);
        // stp q14, q14, [rdi], #32 (post-index, imm7 = +2)
        a.emit(0xac80_0000 | (2 << 15) | (14 << 10) | (rdi << 5) | 14);
        a.sub_imm(rcx, rcx, units_per_32, false, 64, false);
        a.back(14, vec32_loop);

        a.patch(vec16_check);
        a.patch(vec16_from_32);
        a.cmp(rcx, T2);
        let tail = a.branch(LO);
        a.vstr_uimm(14, rdi, 0, 128);
        a.add_imm(rdi, rdi, 16, false, 64, false);
        a.sub_imm(rcx, rcx, units_per_16, false, 64, false);

        a.patch(tail);
        let tail_loop = a.pos();
        let done_t = a.cbz(rcx, 64);
        a.str_uimm(rax, rdi, 0, unit_w);
        a.add_imm(rdi, rdi, unit_bytes, false, 64, false);
        a.sub_imm(rcx, rcx, 1, false, 64, false);
        a.back(14, tail_loop);

        let done_fwd = a.b_uncond();
        // Backward loop (DF == 1)
        a.patch(backward);
        let bwd_loop = a.pos();
        a.str_uimm(rax, rdi, 0, unit_w);
        a.sub_imm(rdi, rdi, unit_bytes, false, 64, false);
        a.sub_imm(rcx, rcx, 1, false, 64, true);
        a.back(NE, bwd_loop);

        a.patch(done_a);
        a.patch(done_t);
        a.patch(done_fwd);
        if ctx.order_memory {
            a.emit(DMB_ST);
        }
        a.patch(done_zero);
        return Outcome::clobber();
    }

    // REP MOVS*: fast 32-byte (`LDP/STP Q14, Q15`) + 16-byte loop when DF == 0,
    // no forward overlap `< chunk_bytes`, and neither `rsi` nor `rdi` crosses a 4 KiB page!
    let units_per_16 = 16 / unit_bytes;
    let units_per_32 = units_per_16 * 2;
    a.sub(T1, rdi, rsi);
    a.sub_imm(ZR, T1, 16, false, 64, true);
    let unit_fwd = a.branch(LO); // 0 <= rdi - rsi < 16 (overlapping forward copy!)

    a.sub_imm(ZR, T1, 32, false, 64, true);
    let try_16_overlap = a.branch(LO); // 16 <= rdi - rsi < 32
    a.imm(EA, 4064);
    let vec32_loop = a.pos();
    a.sub_imm(ZR, rcx, units_per_32, false, 64, true);
    let try_16_rem = a.branch(LO);
    // Check both `(rsi & 4095) <= 4064` AND `(rdi & 4095) <= 4064` in 1 branch via `CCMP`!
    a.bits(T3, rsi, 0, 12);
    a.bits(T0, rdi, 0, 12);
    a.cmp(T3, EA);
    a.emit(0xfa40_9002 | (EA << 16) | (T0 << 5)); // ccmp x6, x12, #2, ls
    let page_step32 = a.branch(HI);
    a.emit(0xad40_0000 | (15 << 10) | (rsi << 5) | 14); // ldp q14, q15, [rsi]
    a.emit(0xad00_0000 | (15 << 10) | (rdi << 5) | 14); // stp q14, q15, [rdi]
    a.add_imm(rsi, rsi, 32, false, 64, false);
    a.add_imm(rdi, rdi, 32, false, 64, false);
    a.sub_imm(rcx, rcx, units_per_32, false, 64, false);
    a.back(14, vec32_loop);

    // Single-unit step across page boundary, then resume 32-byte loop!
    a.patch(page_step32);
    a.ldr_uimm(T0, rsi, 0, unit_w);
    a.str_uimm(T0, rdi, 0, unit_w);
    a.add_imm(rsi, rsi, unit_bytes, false, 64, false);
    a.add_imm(rdi, rdi, unit_bytes, false, 64, false);
    a.sub_imm(rcx, rcx, 1, false, 64, false);
    a.back(14, vec32_loop);

    a.patch(try_16_overlap);
    a.patch(try_16_rem);
    a.imm(EA, 4080);
    let vec_loop = a.pos();
    a.sub_imm(ZR, rcx, units_per_16, false, 64, true);
    let tail = a.branch(LO);
    // Check both `(rsi & 4095) <= 4080` AND `(rdi & 4095) <= 4080` via `CCMP`!
    a.bits(T3, rsi, 0, 12);
    a.bits(T0, rdi, 0, 12);
    a.cmp(T3, EA);
    a.emit(0xfa40_9002 | (EA << 16) | (T0 << 5)); // ccmp x6, x12, #2, ls
    let page_step1 = a.branch(HI);
    a.vldr_uimm(14, rsi, 0, 128);
    a.vstr_uimm(14, rdi, 0, 128);
    a.add_imm(rsi, rsi, 16, false, 64, false);
    a.add_imm(rdi, rdi, 16, false, 64, false);
    a.sub_imm(rcx, rcx, units_per_16, false, 64, false);
    a.back(14, vec_loop);

    // Single-unit step across page boundary, then resume 16-byte loop!
    a.patch(page_step1);
    a.ldr_uimm(T0, rsi, 0, unit_w);
    a.str_uimm(T0, rdi, 0, unit_w);
    a.add_imm(rsi, rsi, unit_bytes, false, 64, false);
    a.add_imm(rdi, rdi, unit_bytes, false, 64, false);
    a.sub_imm(rcx, rcx, 1, false, 64, false);
    a.back(14, vec_loop);

    a.patch(unit_fwd);
    a.patch(tail);
    let tail_loop = a.pos();
    let done_t = a.cbz(rcx, 64);
    a.ldr_uimm(T0, rsi, 0, unit_w);
    a.str_uimm(T0, rdi, 0, unit_w);
    a.add_imm(rsi, rsi, unit_bytes, false, 64, false);
    a.add_imm(rdi, rdi, unit_bytes, false, 64, false);
    a.sub_imm(rcx, rcx, 1, false, 64, false);
    a.back(14, tail_loop);

    let done_fwd = a.b_uncond();
    a.patch(backward);
    let bwd_loop = a.pos();
    a.ldr_uimm(T0, rsi, 0, unit_w);
    a.str_uimm(T0, rdi, 0, unit_w);
    a.sub_imm(rsi, rsi, unit_bytes, false, 64, false);
    a.sub_imm(rdi, rdi, unit_bytes, false, 64, false);
    a.sub_imm(rcx, rcx, 1, false, 64, true);
    a.back(NE, bwd_loop);

    a.patch(done_t);
    a.patch(done_fwd);
    if ctx.order_memory {
        a.emit(DMB_LD);
    }
    a.patch(done_zero);
    Outcome::clobber()
}

#[inline]
pub(super) fn xmm_host_num(n: usize, remap: [u8; 2]) -> Option<u32> {
    if n < 14 {
        Some(n as u32)
    } else if n == 14 && remap[0] < 14 {
        Some(remap[0] as u32)
    } else if n == 15 && remap[1] < 14 {
        Some(remap[1] as u32)
    } else {
        None
    }
}

#[inline]
pub(super) fn xmm_host(r: Reg, remap: [u8; 2]) -> Option<u32> {
    r.is_xmm().then(|| xmm_host_num(r.number(), remap)).flatten()
}

fn load_xmm(a: &mut Asm, i: &I, k: u32, w: u32, scratch: u32, ctx: EmitCtx) -> Option<u32> {
    match i.op_kind(k) {
        OpKind::Register => {
            let r = i.op_register(k);
            if let Some(v) = xmm_host(r, ctx.xmm_remap) {
                Some(v)
            } else if r.is_xmm() {
                a.vldr_uimm(scratch, 17, off::xmm(r.number()), w);
                Some(scratch)
            } else {
                None
            }
        }
        OpKind::Memory => {
            let addr = mem_addr(a, i, w, ctx);
            emit_vload(a, scratch, addr, w, is_ordered_mem(i, ctx), ctx);
            Some(scratch)
        }
        _ => None,
    }
}

/// Direct SSE2/SSE3 moves, integer vector ops, and hardware FP arithmetic on resident `v0..v13`.
#[allow(clippy::too_many_arguments)]
fn emit_simd_fast(
    a: &mut Asm,
    i: &I,
    mask: u32,
    ctx: EmitCtx,
    cold_traps: &mut alloc::vec::Vec<(usize, u64)>,
    cold_fp_nans: &mut alloc::vec::Vec<ColdFpNan>,
    cold_fp_cmps: &mut alloc::vec::Vec<ColdFpCmpDenorm>,
    cold_fp_cvts: &mut alloc::vec::Vec<ColdFpCvt>,
    cold_fp_daz: &mut alloc::vec::Vec<ColdFpCvtPd2DqDaz>,
) -> Outcome {
    let m = i.mnemonic();
    match m {
        Ucomiss | Ucomisd | Comiss | Comisd | Vucomiss | Vucomisd | Vcomiss | Vcomisd => {
            let w = if matches!(m, Ucomiss | Comiss | Vucomiss | Vcomiss) { 32 } else { 64 };
            // Load spilled XMM registers as 128-bit `q` to avoid 16B->4B/8B STLF stalls on Cortex-X1.
            let wa = if i.op0_kind() == OpKind::Register { 128 } else { w };
            let wb = if i.op1_kind() == OpKind::Register { 128 } else { w };
            let Some(va) = load_xmm(a, i, 0, wa, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            let Some(vb) = load_xmm(a, i, 1, wb, 15, ctx) else {
                return Outcome::UNHANDLED;
            };
            let signaling = matches!(m, Comiss | Comisd | Vcomiss | Vcomisd);
            let fcmp = (if w == 64 { 0x1e602000 } else { 0x1e202000 }) | if signaling { 0x10 } else { 0 };
            a.emit(fcmp | (vb << 16) | (va << 5));
            if mask != 0 {
                emit_store_lazy_fpcmp(a);
            }
            Outcome::set(Nzcv::fp())
        }
        Movups | Movupd | Movdqu | Lddqu | Movaps | Movapd | Movdqa => {
            let check_align = matches!(m, Movaps | Movapd | Movdqa)
                && !(i.is_ip_rel_memory_operand() && (i.memory_displacement64() & 15) == 0)
                && !(i.segment_prefix() == Reg::None
                    && i.memory_base().is_gpr64()
                    && i.memory_index() == Reg::None
                    && (i.memory_displacement64() & 15) == 0
                    && (ctx.aligned16_mask & (1u16 << i.memory_base().full_register().number())) != 0);
            match (i.op0_kind(), i.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    if let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) {
                        if let Some(s) = xmm_host(i.op1_register(), ctx.xmm_remap) {
                            if d != s {
                                a.emit(0x4ea01c00 | (s << 16) | (s << 5) | d);
                            }
                        } else {
                            a.vldr_uimm(d, 17, off::xmm(i.op1_register().number()), 128);
                        }
                    } else {
                        let s = load_xmm(a, i, 1, 128, 14, ctx).unwrap();
                        a.vstr_uimm(s, 17, off::xmm(i.op0_register().number()), 128);
                    }
                    Outcome::keep()
                }
                (OpKind::Register, OpKind::Memory) => {
                    let addr = mem_addr(a, i, 128, ctx);
                    if check_align {
                        emit_align16_check(a, i, addr, cold_traps);
                    }
                    let ord = is_ordered_mem(i, ctx);
                    if let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) {
                        emit_vload(a, d, addr, 128, ord, ctx);
                    } else {
                        emit_vload(a, 14, addr, 128, ord, ctx);
                        a.vstr_uimm(14, 17, off::xmm(i.op0_register().number()), 128);
                    }
                    Outcome::keep()
                }
                (OpKind::Memory, OpKind::Register) => {
                    let addr = mem_addr(a, i, 128, ctx);
                    if check_align {
                        emit_align16_check(a, i, addr, cold_traps);
                    }
                    let s = load_xmm(a, i, 1, 128, 14, ctx).unwrap();
                    emit_vstore(a, s, addr, 128, is_ordered_mem(i, ctx), ctx);
                    Outcome::keep()
                }
                _ => Outcome::UNHANDLED,
            }
        }
        Movss | Movsd => {
            let w = if m == Movss { 32 } else { 64 };
            let lane_ins = if m == Movss { 0x6e040400 } else { 0x6e080400 };
            match (i.op0_kind(), i.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    let s = load_xmm(a, i, 1, w, 14, ctx).unwrap();
                    if let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) {
                        if d != s {
                            a.emit(lane_ins | (s << 5) | d);
                        }
                    } else {
                        a.vstr_uimm(s, 17, off::xmm(i.op0_register().number()), w);
                    }
                    Outcome::keep()
                }
                (OpKind::Register, OpKind::Memory) => {
                    let addr = mem_addr(a, i, w, ctx);
                    let ord = is_ordered_mem(i, ctx);
                    if let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) {
                        emit_vload(a, d, addr, w, ord, ctx);
                    } else {
                        emit_vload(a, 14, addr, w, ord, ctx);
                        a.vstr_uimm(14, 17, off::xmm(i.op0_register().number()), 128);
                    }
                    Outcome::keep()
                }
                (OpKind::Memory, OpKind::Register) => {
                    let addr = mem_addr(a, i, w, ctx);
                    let s = load_xmm(a, i, 1, w, 14, ctx).unwrap();
                    emit_vstore(a, s, addr, w, is_ordered_mem(i, ctx), ctx);
                    Outcome::keep()
                }
                _ => Outcome::UNHANDLED,
            }
        }
        Movlpd | Movhpd | Movlps | Movhps => {
            let high = matches!(m, Movhpd | Movhps);
            match (i.op0_kind(), i.op1_kind()) {
                (OpKind::Register, OpKind::Memory) if i.op0_register().is_xmm() => {
                    let addr = mem_addr(a, i, 64, ctx);
                    emit_vload(a, 14, addr, 64, is_ordered_mem(i, ctx), ctx);
                    if let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) {
                        let ins = if high { 0x6e18_0400 } else { 0x6e08_0400 };
                        a.emit(ins | (14 << 5) | d);
                    } else {
                        let o = off::xmm(i.op0_register().number()) + 8 * usize::from(high);
                        a.vstr_uimm(14, 17, o, 64);
                    }
                    Outcome::keep()
                }
                (OpKind::Memory, OpKind::Register) if i.op1_register().is_xmm() => {
                    let addr = mem_addr(a, i, 64, ctx);
                    let s = if let Some(v) = xmm_host(i.op1_register(), ctx.xmm_remap) {
                        if high {
                            a.emit(0x5e18_0400 | (v << 5) | 14);
                            14
                        } else {
                            v
                        }
                    } else {
                        let o = off::xmm(i.op1_register().number()) + 8 * usize::from(high);
                        a.vldr_uimm(14, 17, o, 64);
                        14
                    };
                    emit_vstore(a, s, addr, 64, is_ordered_mem(i, ctx), ctx);
                    Outcome::keep()
                }
                _ => Outcome::UNHANDLED,
            }
        }
        Movlhps | Movhlps
            if i.op0_kind() == OpKind::Register
                && i.op1_kind() == OpKind::Register
                && i.op0_register().is_xmm()
                && i.op1_register().is_xmm() =>
        {
            let s = load_xmm(a, i, 1, 128, 15, ctx).unwrap();
            let ins = if m == Movlhps { 0x6e18_0400 } else { 0x6e08_4400 };
            if let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) {
                a.emit(ins | (s << 5) | d);
            } else {
                let d_off = off::xmm(i.op0_register().number());
                a.vldr_uimm(14, 17, d_off, 128);
                a.emit(ins | (s << 5) | 14);
                a.vstr_uimm(14, 17, d_off, 128);
            }
            Outcome::keep()
        }
        Shufpd | Shufps if i.op0_register().is_xmm() => {
            let dst_num = i.op0_register().number();
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let imm = i.immediate8() as u32;
            // Scalar-lane-only fast path: ONLY when bits 32..127 of `dst` are provably DEAD
            // (`xmm_hi96_dead`, NOT merely previously-zero!), `shufps` only needs `dst[imm8 & 3]`.
            if m == Shufps
                && i.op1_kind() == OpKind::Register
                && (ctx.xmm_hi96_dead & (1u16 << dst_num)) != 0
                && let Some(v) = dst_host
            {
                let idx = imm & 3;
                if idx != 0 {
                    let imm5 = (idx << 3) | 4;
                    a.emit(0x5e00_0400 | (imm5 << 16) | (v << 5) | v); // mov s_v, v_v.s[idx]
                }
                return Outcome::keep();
            }
            // Fast path when both `dst` and `src` are spilled (`xmm14`/`xmm15`) and `shufps` is a splat!
            if dst_host.is_none()
                && m == Shufps
                && matches!(imm, 0x00 | 0x55 | 0xaa | 0xff)
                && i.op1_kind() == OpKind::Register
                && i.op1_register().is_xmm()
                && xmm_host(i.op1_register(), ctx.xmm_remap).is_none()
            {
                let src_num = i.op1_register().number();
                let idx = (imm & 3) as usize;
                let same_val = src_num == dst_num
                    || ctx.xmm_alias[dst_num] == src_num as u8
                    || ctx.xmm_alias[src_num] == dst_num as u8;
                a.vldr_uimm(14, 17, off::xmm(if same_val { src_num } else { dst_num }) + idx * 4, 32);
                a.emit(0x4e04_0400 | (14 << 5) | 14); // dup v14.4s, v14.s[0]
                if !same_val {
                    a.vldr_uimm(15, 17, off::xmm(src_num) + idx * 4, 32);
                    a.emit(0x4e04_0400 | (15 << 5) | 15); // dup v15.4s, v15.s[0]
                    a.emit(0x6e18_0400 | (15 << 5) | 14); // mov v14.d[1], v15.d[0]
                }
                a.vstr_uimm(14, 17, off::xmm(dst_num), 128);
                return Outcome::keep();
            }
            let Some(s) = load_xmm(a, i, 1, 128, 15, ctx) else {
                return Outcome::UNHANDLED;
            };
            let d = if let Some(v) = dst_host {
                v
            } else if i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register() {
                // Both operands are the same spilled xmm14/15 (`shufps xmm14, xmm14, imm`):
                // `load_xmm` already loaded it into `s` (`v15`), so `d == s == 15`!
                s
            } else {
                if s == 15 {
                    return Outcome::UNHANDLED;
                }
                a.vldr_uimm(15, 17, off::xmm(dst_num), 128);
                15
            };
            if m == Shufpd {
                let i0 = imm & 1;
                let i1 = (imm >> 1) & 1;
                a.emit(0x6e08_0400 | (i0 << 14) | (d << 5) | 14);
                a.emit(0x6e18_0400 | (i1 << 14) | (s << 5) | 14);
                if let Some(v) = dst_host {
                    a.emit(0x4ea0_1c00 | (14 << 16) | (14 << 5) | v);
                } else {
                    a.vstr_uimm(14, 17, off::xmm(i.op0_register().number()), 128);
                }
            } else if matches!(imm, 0x00 | 0x55 | 0xaa | 0xff) {
                let idx = imm & 3;
                let imm5 = (idx << 3) | 4;
                let same_val = d == s
                    || (i.op1_kind() == OpKind::Register
                        && i.op1_register().is_xmm()
                        && (ctx.xmm_alias[dst_num] == i.op1_register().number() as u8
                            || ctx.xmm_alias[i.op1_register().number()] == dst_num as u8));
                if same_val {
                    // Read from `s` (breaks dependency on an earlier `movaps dst, src`!).
                    if let Some(v) = dst_host {
                        a.emit(0x4e00_0400 | (imm5 << 16) | (s << 5) | v);
                    } else {
                        a.emit(0x4e00_0400 | (imm5 << 16) | (s << 5) | 14);
                        a.vstr_uimm(14, 17, off::xmm(i.op0_register().number()), 128);
                    }
                } else if let Some(v) = dst_host {
                    a.emit(0x4e00_0400 | (imm5 << 16) | (v << 5) | v);
                    a.emit(0x4e00_0400 | (imm5 << 16) | (s << 5) | 14);
                    a.emit(0x6e18_0400 | (14 << 5) | v);
                } else {
                    a.emit(0x4e00_0400 | (imm5 << 16) | (d << 5) | 14);
                    a.emit(0x4e00_0400 | (imm5 << 16) | (s << 5) | 15);
                    a.emit(0x6e18_0400 | (15 << 5) | 14);
                    a.vstr_uimm(14, 17, off::xmm(i.op0_register().number()), 128);
                }
            } else if matches!(imm, 0xe4 | 0x44 | 0xee | 0x4e | 0x88 | 0xdd) {
                // Single-instruction NEON fast paths for common SHUFPS masks!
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
                    a.vstr_uimm(out_v, 17, off::xmm(i.op0_register().number()), 128);
                }
            } else {
                for k in 0..4u32 {
                    let src_v = if k < 2 { d } else { s };
                    let idx = (imm >> (2 * k)) & 3;
                    a.emit(0x6e04_0400 | (k << 19) | (idx << 13) | (src_v << 5) | 14);
                }
                if let Some(v) = dst_host {
                    a.emit(0x4ea0_1c00 | (14 << 16) | (14 << 5) | v);
                } else {
                    a.vstr_uimm(14, 17, off::xmm(i.op0_register().number()), 128);
                }
            }
            Outcome::keep()
        }
        Movd | Movq => {
            let w = if m == Movd { 32 } else { 64 };
            match (i.op0_kind(), i.op1_kind()) {
                (OpKind::Register, OpKind::Register) if i.op0_register().is_xmm() && i.op1_register().is_gpr() => {
                    let s = gpr(i.op1_register());
                    if let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) {
                        a.emit((if w == 32 { 0x1e270000 } else { 0x9e670000 }) | (s << 5) | d);
                    } else {
                        a.emit((if w == 32 { 0x1e270000 } else { 0x9e670000 }) | (s << 5) | 14);
                        a.vstr_uimm(14, 17, off::xmm(i.op0_register().number()), 128);
                    }
                    Outcome::keep()
                }
                (OpKind::Register, OpKind::Register) if i.op0_register().is_gpr() && i.op1_register().is_xmm() => {
                    let d = gpr(i.op0_register());
                    if let Some(s) = xmm_host(i.op1_register(), ctx.xmm_remap) {
                        a.emit((if w == 32 { 0x1e260000 } else { 0x9e660000 }) | (s << 5) | d);
                    } else {
                        a.ldr_uimm(d, 17, off::xmm(i.op1_register().number()), w);
                    }
                    Outcome::keep()
                }
                (OpKind::Register, OpKind::Register) if i.op0_register().is_xmm() && i.op1_register().is_xmm() => {
                    let s = load_xmm(a, i, 1, 64, 14, ctx).unwrap();
                    if let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) {
                        a.emit(0x1e604000 | (s << 5) | d);
                    } else {
                        if s != 14 {
                            a.emit(0x1e604000 | (s << 5) | 14);
                        }
                        a.vstr_uimm(14, 17, off::xmm(i.op0_register().number()), 128);
                    }
                    Outcome::keep()
                }
                (OpKind::Register, OpKind::Memory) if i.op0_register().is_xmm() => {
                    let addr = mem_addr(a, i, w, ctx);
                    let ord = is_ordered_mem(i, ctx);
                    if let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) {
                        emit_vload(a, d, addr, w, ord, ctx);
                    } else {
                        emit_vload(a, 14, addr, w, ord, ctx);
                        a.vstr_uimm(14, 17, off::xmm(i.op0_register().number()), 128);
                    }
                    Outcome::keep()
                }
                (OpKind::Memory, OpKind::Register) if i.op1_register().is_xmm() => {
                    let addr = mem_addr(a, i, w, ctx);
                    let s = load_xmm(a, i, 1, w, 14, ctx).unwrap();
                    emit_vstore(a, s, addr, w, is_ordered_mem(i, ctx), ctx);
                    Outcome::keep()
                }
                _ => Outcome::UNHANDLED,
            }
        }
        Movddup | Movshdup | Movsldup if i.op0_register().is_xmm() => {
            let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) else {
                return Outcome::UNHANDLED;
            };
            let load_w = if m == Movddup && i.op1_kind() == OpKind::Memory {
                64
            } else {
                128
            };
            let Some(s) = load_xmm(a, i, 1, load_w, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            match m {
                Movddup => a.emit(0x4e08_0400 | (s << 5) | d),
                Movshdup => a.emit(0x4e80_6800 | (s << 16) | (s << 5) | d),
                Movsldup => a.emit(0x4e80_2800 | (s << 16) | (s << 5) | d),
                _ => unreachable!(),
            }
            Outcome::keep()
        }
        Cvtdq2ps | Cvtdq2pd if i.op0_register().is_xmm() => {
            let load_w = if m == Cvtdq2pd { 64 } else { 128 };
            let Some(s) = load_xmm(a, i, 1, load_w, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let d = dst_host.unwrap_or(15);
            if m == Cvtdq2ps {
                a.emit(0x4e21_d800 | (s << 5) | d); // scvtf vd.4s, vs.4s
            } else {
                a.emit(0x0f20_a400 | (s << 5) | d); // sxtl vd.2d, vs.2s
                a.emit(0x4e61_d800 | (d << 5) | d); // scvtf vd.2d, vd.2d
            }
            if dst_host.is_none() {
                a.vstr_uimm(15, 17, off::xmm(i.op0_register().number()), 128);
            }
            Outcome::keep()
        }
        Packuswb | Packsswb | Packssdw if i.op0_register().is_xmm() => {
            let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) else {
                return Outcome::UNHANDLED;
            };
            let Some(s) = load_xmm(a, i, 1, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            let narrow = match m {
                Packuswb => 0x2e21_2800u32,
                Packsswb => 0x0e21_4800,
                _ => 0x0e61_4800,
            };
            a.emit(narrow | (d << 5) | 15);
            a.emit(narrow | 0x4000_0000 | (s << 5) | 15);
            a.emit(0x4ea0_1c00 | (15 << 16) | (15 << 5) | d);
            Outcome::keep()
        }
        Pmuludq if i.op0_register().is_xmm() => {
            let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) else {
                return Outcome::UNHANDLED;
            };
            let Some(s) = load_xmm(a, i, 1, 128, 15, ctx) else {
                return Outcome::UNHANDLED;
            };
            a.emit(0x4e80_1800 | (d << 16) | (d << 5) | 14); // uzp1 v14.4s, vd.4s, vd.4s
            a.emit(0x4e80_1800 | (s << 16) | (s << 5) | 15); // uzp1 v15.4s, vs.4s, vs.4s
            a.emit(0x2ea0_c000 | (15 << 16) | (14 << 5) | d); // umull vd.2d, v14.2s, v15.2s
            Outcome::keep()
        }
        Pmaddwd if i.op0_register().is_xmm() => {
            let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) else {
                return Outcome::UNHANDLED;
            };
            let Some(s) = load_xmm(a, i, 1, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            a.emit(0x0e60_c000 | (s << 16) | (d << 5) | 15);
            a.emit(0x4e60_c000 | (s << 16) | (d << 5) | 14);
            a.emit(0x4ea0_bc00 | (14 << 16) | (15 << 5) | d);
            Outcome::keep()
        }
        Pmulhw | Pmulhuw if i.op0_register().is_xmm() => {
            let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) else {
                return Outcome::UNHANDLED;
            };
            let Some(s) = load_xmm(a, i, 1, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            let u = u32::from(m == Pmulhuw) << 29;
            a.emit(0x0e60_c000 | u | (s << 16) | (d << 5) | 15);
            a.emit(0x4e60_c000 | u | (s << 16) | (d << 5) | 14);
            a.emit(0x0f10_8400 | (15 << 5) | d);
            a.emit(0x4f10_8400 | (14 << 5) | d);
            Outcome::keep()
        }
        Psadbw if i.op0_register().is_xmm() => {
            let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) else {
                return Outcome::UNHANDLED;
            };
            let Some(s) = load_xmm(a, i, 1, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            a.emit(0x6e20_7400 | (s << 16) | (d << 5) | d);
            a.emit(0x6e20_2800 | (d << 5) | d);
            a.emit(0x6e60_2800 | (d << 5) | d);
            a.emit(0x6ea0_2800 | (d << 5) | d);
            Outcome::keep()
        }
        Pshuflw | Pshufhw if i.op0_register().is_xmm() => {
            let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) else {
                return Outcome::UNHANDLED;
            };
            let Some(s) = load_xmm(a, i, 1, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            let imm = i.immediate8() as u32;
            let tmp = if d == s { 15 } else { d };
            a.emit(0x4ea0_1c00 | (s << 16) | (s << 5) | tmp);
            let half = if m == Pshufhw { 4 } else { 0 };
            for k in 0..4u32 {
                let idx = (imm >> (2 * k)) & 3;
                a.emit(0x6e02_0400 | ((half + k) << 18) | ((half + idx) << 12) | (s << 5) | tmp);
            }
            if tmp != d {
                a.emit(0x4ea0_1c00 | (tmp << 16) | (tmp << 5) | d);
            }
            Outcome::keep()
        }
        Pxor | Xorps | Xorpd | Por | Orps | Orpd | Pand | Andps | Andpd | Pandn | Andnps
        | Andnpd | Paddb | Paddw | Paddd | Paddq | Psubb | Psubw | Psubd | Psubq | Paddsb
        | Paddsw | Paddusb | Paddusw | Psubsb | Psubsw | Psubusb | Psubusw | Pavgb | Pavgw
        | Pcmpeqb | Pcmpeqw | Pcmpeqd | Pcmpgtb | Pcmpgtw | Pcmpgtd | Pmullw | Pmaxsw | Pminsw
        | Pmaxub | Pminub | Unpcklps | Unpcklpd | Punpcklbw | Punpcklwd | Punpckldq | Punpcklqdq
        | Unpckhps | Unpckhpd | Punpckhbw | Punpckhwd | Punpckhdq | Punpckhqdq
            if i.op0_register().is_xmm() =>
        {
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let Some(s) = load_xmm(a, i, 1, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            let d = if let Some(v) = dst_host {
                v
            } else {
                if !(matches!(m, Pxor | Xorps | Xorpd)
                    && i.op1_kind() == OpKind::Register
                    && i.op1_register() == i.op0_register())
                {
                    a.vldr_uimm(15, 17, off::xmm(i.op0_register().number()), 128);
                }
                15
            };
            let s = if dst_host.is_none()
                && i.op1_kind() == OpKind::Register
                && i.op1_register() == i.op0_register()
            {
                15u32
            } else {
                s
            };
            let size = match m {
                Punpckhwd | Punpcklwd | Pcmpeqw | Pcmpgtw | Paddw | Psubw => 1u32,
                Unpcklps | Unpckhps | Punpckhdq | Punpckldq | Pcmpeqd | Pcmpgtd | Paddd | Psubd => 2,
                Unpcklpd | Unpckhpd | Punpckhqdq | Punpcklqdq | Paddq | Psubq => 3,
                _ => 0,
            };
            let lane = size << 22;
            let (base, swap) = match m {
                Pxor | Xorps | Xorpd => (0x6e201c00, false),
                Por | Orps | Orpd => (0x4ea01c00, false),
                Pand | Andps | Andpd => (0x4e201c00, false),
                Pandn | Andnps | Andnpd => (0x4e601c00, true),
                Unpcklps | Unpcklpd | Punpcklbw | Punpcklwd | Punpckldq | Punpcklqdq => {
                    (0x4e003800 | lane, false)
                }
                Unpckhps | Unpckhpd | Punpckhbw | Punpckhwd | Punpckhdq | Punpckhqdq => {
                    (0x4e007800 | lane, false)
                }
                Pcmpeqb | Pcmpeqw | Pcmpeqd => (0x6e208c00 | lane, false),
                Pcmpgtb | Pcmpgtw | Pcmpgtd => (0x4e203400 | lane, false),
                Paddb | Paddw | Paddd | Paddq => (0x4e208400 | lane, false),
                Psubb | Psubw | Psubd | Psubq => (0x6e208400 | lane, false),
                Paddsb => (0x4e200c00, false),
                Paddsw => (0x4e600c00, false),
                Paddusb => (0x6e200c00, false),
                Paddusw => (0x6e600c00, false),
                Psubsb => (0x4e202c00, false),
                Psubsw => (0x4e602c00, false),
                Psubusb => (0x6e202c00, false),
                Psubusw => (0x6e602c00, false),
                Pavgb => (0x6e201400, false),
                Pavgw => (0x6e601400, false),
                Pmullw => (0x4e609c00, false),
                Pmaxsw => (0x4e606400, false),
                Pminsw => (0x4e606c00, false),
                Pmaxub => (0x6e206400, false),
                Pminub => (0x6e206c00, false),
                _ => unreachable!(),
            };
            let (rn, rm) = if swap { (s, d) } else { (d, s) };
            a.emit(base | (rm << 16) | (rn << 5) | d);
            if dst_host.is_none() {
                a.vstr_uimm(15, 17, off::xmm(i.op0_register().number()), 128);
            }
            Outcome::keep()
        }
        Pshufd => {
            let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) else {
                return Outcome::UNHANDLED;
            };
            let Some(s) = load_xmm(a, i, 1, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            super::pshufd::emit_pshufd(a, d, s, i.immediate8());
            Outcome::keep()
        }
        Psllw | Pslld | Psllq | Psrlw | Psrld | Psrlq | Psraw | Psrad
            if i.op1_kind() == OpKind::Immediate8 =>
        {
            let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) else {
                return Outcome::UNHANDLED;
            };
            let count = i.immediate8() as u32;
            let (lane_bits, immh_base) = match m {
                Psllw | Psrlw | Psraw => (16u32, 16u32),
                Pslld | Psrld | Psrad => (32, 32),
                Psllq | Psrlq => (64, 64),
                _ => unreachable!(),
            };
            if count == 0 {
                return Outcome::keep();
            }
            if count >= lane_bits {
                if matches!(m, Psraw | Psrad) {
                    let imm = (immh_base * 2) - (lane_bits - 1);
                    a.emit(0x4f000400 | (imm << 16) | (d << 5) | d); // sshr by lane_bits-1
                } else {
                    a.emit(0x4f00e400 | d); // movi vd.16b, #0
                }
                return Outcome::keep();
            }
            match m {
                Psllw | Pslld | Psllq => {
                    let imm = immh_base + count;
                    a.emit(0x4f005400 | (imm << 16) | (d << 5) | d); // shl vd, vd, #count
                }
                Psrlw | Psrld | Psrlq => {
                    let imm = (immh_base * 2) - count;
                    a.emit(0x6f000400 | (imm << 16) | (d << 5) | d); // ushr vd, vd, #count
                }
                Psraw | Psrad => {
                    let imm = (immh_base * 2) - count;
                    a.emit(0x4f000400 | (imm << 16) | (d << 5) | d); // sshr vd, vd, #count
                }
                _ => unreachable!(),
            }
            Outcome::keep()
        }
        Pslldq | Psrldq => {
            let Some(d) = xmm_host(i.op0_register(), ctx.xmm_remap) else {
                return Outcome::UNHANDLED;
            };
            let count = i.immediate8() as u32;
            if count == 0 {
                return Outcome::keep();
            }
            if count >= 16 {
                a.emit(0x4f00e400 | d); // movi vd.16b, #0
                return Outcome::keep();
            }
            a.emit(0x4f00e400 | 14); // movi v14.16b, #0
            if m == Pslldq {
                a.emit(0x6e000000 | (d << 16) | ((16 - count) << 11) | (14 << 5) | d);
            } else {
                a.emit(0x6e000000 | (14 << 16) | (count << 11) | (d << 5) | d);
            }
            Outcome::keep()
        }
        Pmovmskb if i.op0_kind() == OpKind::Register && i.op0_register().is_gpr() => {
            let Some(s) = load_xmm(a, i, 1, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            a.emit(0x4f090400 | (s << 5) | 14);
            a.imm(T0, 0x8040_2010_0804_0201u64);
            a.emit(0x4e080c00 | (T0 << 5) | 15);
            a.emit(0x4e201c00 | (15 << 16) | (14 << 5) | 14);
            a.emit(0x4e20bc00 | (14 << 16) | (14 << 5) | 14);
            a.emit(0x4e20bc00 | (14 << 16) | (14 << 5) | 14);
            a.emit(0x4e20bc00 | (14 << 16) | (14 << 5) | 14);
            a.emit(0x0e023c00 | (14 << 5) | gpr(i.op0_register()));
            Outcome::keep()
        }
        Movmskps if i.op0_kind() == OpKind::Register && i.op0_register().is_gpr() => {
            let Some(s) = load_xmm(a, i, 1, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            let d = gpr(i.op0_register());
            // Narrow 4×u32 sign bits into 4×u16 lanes of d14 -> ONE single FP->GPR transfer!
            a.emit(0x6f21_0400 | (s << 5) | 14); // ushr v14.4s, vs.4s, #31
            a.emit(0x0e61_29ce); // xtn v14.4h, v14.4s
            a.emit(0x9e66_01c6); // fmov x6, d14
            a.emit(0xaa46_3cc6); // orr x6, x6, x6, lsr #15
            a.emit(0xaa46_78c6); // orr x6, x6, x6, lsr #30
            a.emit(0x1200_0cc0 | d); // and w_d, w6, #0xf
            Outcome::keep()
        }
        Movmskpd if i.op0_kind() == OpKind::Register && i.op0_register().is_gpr() => {
            let Some(s) = load_xmm(a, i, 1, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            let d = gpr(i.op0_register());
            a.emit(0x9e66_0000 | (s << 5) | T0);
            a.emit(0x4e18_3c00 | (s << 5) | T1);
            a.lsr_imm(T0, T0, 63, 64);
            a.lsr_imm(T1, T1, 63, 64);
            a.emit(0x2a07_04c0 | d);
            Outcome::keep()
        }
        Addss | Subss | Mulss | Divss | Sqrtss | Addsd | Subsd | Mulsd | Divsd | Sqrtsd
            if i.op0_register().is_xmm() =>
        {
            let dst_num = i.op0_register().number();
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let is_f64 = matches!(m, Addsd | Subsd | Mulsd | Divsd | Sqrtsd);
            let w = if is_f64 { 64 } else { 32 };
            let ws = if i.op1_kind() == OpKind::Register { 128 } else { w };
            let Some(s) = load_xmm(a, i, 1, ws, 15, ctx) else {
                return Outcome::UNHANDLED;
            };
            let is_sqrt = matches!(m, Sqrtss | Sqrtsd);
            let skip_nan = ctx.fast_fp
                || ctx.spec_fp
                || (ctx.nan_payload_live & (1u16 << dst_num)) == 0
                || (matches!(m, Addss | Mulss | Addsd | Mulsd)
                    && i.op1_kind() == OpKind::Register
                    && i.op0_register() == i.op1_register());
            let clobber_hi_ok = if is_f64 {
                (ctx.xmm_hi64_clobber_ok & (1u16 << dst_num)) != 0
            } else {
                (ctx.xmm_hi96_clobber_ok & (1u16 << dst_num)) != 0
            };
            let d = if let Some(v) = dst_host {
                v
            } else {
                if !is_sqrt {
                    a.vldr_uimm(14, 17, off::xmm(dst_num), 128);
                }
                14
            };
            let ty = u32::from(is_f64) << 22;
            let out_v = if skip_nan && clobber_hi_ok && let Some(v) = dst_host {
                v
            } else {
                14
            };
            match m {
                Addss | Addsd => a.emit(0x1e20_2800 | ty | (s << 16) | (d << 5) | out_v),
                Subss | Subsd => a.emit(0x1e20_3800 | ty | (s << 16) | (d << 5) | out_v),
                Mulss | Mulsd => a.emit(0x1e20_0800 | ty | (s << 16) | (d << 5) | out_v),
                Divss | Divsd => a.emit(0x1e20_1800 | ty | (s << 16) | (d << 5) | out_v),
                Sqrtss | Sqrtsd => a.emit(0x1e21_c000 | ty | (s << 5) | out_v),
                _ => unreachable!(),
            }
            if !skip_nan {
                a.emit(0x1e20_2000 | ty | (14 << 16) | (14 << 5));
                let br_pos = a.branch(6);
                let resume_word = a.pos();
                let src_spill = if i.op1_kind() == OpKind::Register
                    && i.op1_register().is_xmm()
                    && xmm_host(i.op1_register(), ctx.xmm_remap).is_none()
                {
                    i.op1_register().number() as u8
                } else {
                    0xff
                };
                cold_fp_nans.push(ColdFpNan {
                    br_pos,
                    br_pos2: None,
                    resume_word,
                    dst: d,
                    src: s,
                    dst_spill: if dst_host.is_some() { 0xff } else { dst_num as u8 },
                    src_spill,
                    is_f64,
                    is_sqrt,
                    is_packed: false,
                });
            }
            if let Some(v) = dst_host {
                if out_v != v {
                    if clobber_hi_ok {
                        a.emit((if is_f64 { 0x1e60_4000 } else { 0x1e20_4000 }) | (14 << 5) | v);
                    } else {
                        let lane_ins = if is_f64 { 0x6e08_0400 } else { 0x6e04_0400 };
                        a.emit(lane_ins | (14 << 5) | v);
                    }
                }
            } else if clobber_hi_ok {
                // Scalar s14/d14 write already zeroed upper lanes -> store full 128-bit q14 to prevent STLF stalls!
                a.vstr_uimm(14, 17, off::xmm(dst_num), 128);
            } else {
                a.vstr_uimm(14, 17, off::xmm(dst_num), w);
            }
            if skip_nan {
                Outcome::keep()
            } else {
                Outcome::clobber()
            }
        }
        Addps | Subps | Mulps | Divps | Sqrtps | Addpd | Subpd | Mulpd | Divpd | Sqrtpd
            if i.op0_register().is_xmm() =>
        {
            let dst_num = i.op0_register().number();
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let is_f64 = matches!(m, Addpd | Subpd | Mulpd | Divpd | Sqrtpd);
            let ty = u32::from(is_f64) << 22;
            let is_sqrt = matches!(m, Sqrtps | Sqrtpd);
            let skip_nan = ctx.fast_fp
                || ctx.spec_fp
                || (ctx.nan_payload_live & (1u16 << dst_num)) == 0
                || (matches!(m, Addps | Mulps | Addpd | Mulpd)
                    && i.op1_kind() == OpKind::Register
                    && i.op0_register() == i.op1_register());
            if skip_nan {
                // Load memory BEFORE touching dst so any fault preserves guest state!
                let s = if i.op1_kind() == OpKind::Register {
                    let src_num = i.op1_register().number();
                    if let Some(v) = xmm_host(i.op1_register(), ctx.xmm_remap) {
                        v
                    } else if dst_host.is_none() && src_num == dst_num && !is_sqrt {
                        14
                    } else {
                        a.vldr_uimm(15, 17, off::xmm(src_num), 128);
                        15
                    }
                } else {
                    let addr = mem_addr(a, i, 128, ctx);
                    emit_vload(a, 15, addr, 128, is_ordered_mem(i, ctx), ctx);
                    15
                };
                let d = if let Some(v) = dst_host {
                    v
                } else {
                    if !is_sqrt {
                        a.vldr_uimm(14, 17, off::xmm(dst_num), 128);
                    }
                    14
                };
                match m {
                    Addps | Addpd => a.emit(0x4e20_d400 | ty | (s << 16) | (d << 5) | d),
                    Subps | Subpd => a.emit(0x4ea0_d400 | ty | (s << 16) | (d << 5) | d),
                    Mulps | Mulpd => a.emit(0x6e20_dc00 | ty | (s << 16) | (d << 5) | d),
                    Divps | Divpd => a.emit(0x6e20_fc00 | ty | (s << 16) | (d << 5) | d),
                    Sqrtps | Sqrtpd => a.emit(0x6ea1_f800 | ty | (s << 5) | d),
                    _ => unreachable!(),
                }
                if dst_host.is_none() {
                    a.vstr_uimm(14, 17, off::xmm(dst_num), 128);
                }
                Outcome::keep()
            } else if i.op1_kind() == OpKind::Register {
                let src_num = i.op1_register().number();
                let src_host = xmm_host(i.op1_register(), ctx.xmm_remap);
                let d = if let Some(v) = dst_host {
                    v
                } else {
                    if !is_sqrt {
                        a.vldr_uimm(14, 17, off::xmm(dst_num), 128);
                    }
                    14
                };
                let s = if let Some(v) = src_host {
                    v
                } else if dst_host.is_none() && src_num == dst_num && !is_sqrt {
                    14
                } else {
                    a.vldr_uimm(15, 17, off::xmm(src_num), 128);
                    15
                };
                match m {
                    Addps | Addpd => a.emit(0x4e20_d400 | ty | (s << 16) | (d << 5) | 14),
                    Subps | Subpd => a.emit(0x4ea0_d400 | ty | (s << 16) | (d << 5) | 14),
                    Mulps | Mulpd => a.emit(0x6e20_dc00 | ty | (s << 16) | (d << 5) | 14),
                    Divps | Divpd => a.emit(0x6e20_fc00 | ty | (s << 16) | (d << 5) | 14),
                    Sqrtps | Sqrtpd => a.emit(0x6ea1_f800 | ty | (s << 5) | 14),
                    _ => unreachable!(),
                }
                let br_pos = if is_f64 {
                    // Pure FP-domain 2-lane NaN check (zero UMINV/FMOV cross-domain stall!).
                    a.emit(0x1e60_2000 | (14 << 16) | (14 << 5)); // fcmp d14, d14
                    a.emit(0x6e00_4000 | (14 << 16) | (14 << 5) | 15); // ext v15.16b, v14.16b, v14.16b, #8
                    a.emit(0x1e60_0400 | (15 << 16) | (7 << 12) | (15 << 5) | 1); // fccmp d15, d15, #1, vc
                    a.branch(6) // b.vs cold_fp_nan
                } else {
                    // Pure FP-domain 4-lane NaN check (`fmaxv` propagates any NaN; zero UMINV/FMOV stall!).
                    a.emit(0x6e30_f9cf); // fmaxv s15, v14.4s
                    a.emit(0x1e2f_21e0); // fcmp s15, s15
                    a.branch(6) // b.vs cold_fp_nan
                };
                let resume_word = a.pos();
                cold_fp_nans.push(ColdFpNan {
                    br_pos,
                    br_pos2: None,
                    resume_word,
                    dst: d,
                    src: s,
                    dst_spill: if dst_host.is_some() { 0xff } else { dst_num as u8 },
                    src_spill: if src_host.is_some() { 0xff } else { src_num as u8 },
                    is_f64,
                    is_sqrt,
                    is_packed: true,
                });
                if let Some(v) = dst_host {
                    a.emit(0x4ea0_1c00 | (14 << 16) | (14 << 5) | v);
                } else {
                    a.vstr_uimm(14, 17, off::xmm(dst_num), 128);
                }
                Outcome::clobber()
            } else {
                // Exact-mode packed FP with memory operand (both 4xf32 & 2xf64, host & spilled dst!).
                // Load memory FIRST so any fault preserves guest state, then park `v15` in `[x16, #-16]`.
                let addr = mem_addr(a, i, 128, ctx);
                emit_vload(a, 15, addr, 128, is_ordered_mem(i, ctx), ctx);
                a.emit(0x3c9f_020f); // stur q15, [x16, #-16]
                let d = if let Some(v) = dst_host {
                    v
                } else {
                    if !is_sqrt {
                        a.vldr_uimm(14, 17, off::xmm(dst_num), 128);
                    }
                    14
                };
                match m {
                    Addps | Addpd => a.emit(0x4e20_d400 | ty | (15 << 16) | (d << 5) | 14),
                    Subps | Subpd => a.emit(0x4ea0_d400 | ty | (15 << 16) | (d << 5) | 14),
                    Mulps | Mulpd => a.emit(0x6e20_dc00 | ty | (15 << 16) | (d << 5) | 14),
                    Divps | Divpd => a.emit(0x6e20_fc00 | ty | (15 << 16) | (d << 5) | 14),
                    Sqrtps | Sqrtpd => a.emit(0x6ea1_f800 | ty | (15 << 5) | 14),
                    _ => unreachable!(),
                }
                let br_pos = if is_f64 {
                    a.emit(0x1e60_2000 | (14 << 16) | (14 << 5)); // fcmp d14, d14
                    a.emit(0x6e00_4000 | (14 << 16) | (14 << 5) | 15); // ext v15.16b, v14.16b, v14.16b, #8
                    a.emit(0x1e60_0400 | (15 << 16) | (7 << 12) | (15 << 5) | 1); // fccmp d15, d15, #1, vc
                    a.branch(6) // b.vs cold_fp_nan
                } else {
                    a.emit(0x6e30_f9cf); // fmaxv s15, v14.4s
                    a.emit(0x1e2f_21e0); // fcmp s15, s15
                    a.branch(6) // b.vs cold_fp_nan
                };
                let resume_word = a.pos();
                cold_fp_nans.push(ColdFpNan {
                    br_pos,
                    br_pos2: None,
                    resume_word,
                    dst: d,
                    src: 15,
                    dst_spill: if dst_host.is_some() { 0xff } else { dst_num as u8 },
                    src_spill: 0xfe, // already saved in [x16, #-16]
                    is_f64,
                    is_sqrt,
                    is_packed: true,
                });
                if let Some(v) = dst_host {
                    a.emit(0x4ea0_1c00 | (14 << 16) | (14 << 5) | v);
                } else {
                    a.vstr_uimm(14, 17, off::xmm(dst_num), 128);
                }
                Outcome::clobber()
            }
        }
        Minps | Minpd | Maxps | Maxpd if i.op0_register().is_xmm() => {
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let Some(s) = load_xmm(a, i, 1, 128, 15, ctx) else {
                return Outcome::UNHANDLED;
            };
            let ty = u32::from(matches!(m, Minpd | Maxpd)) << 22;
            if let Some(d) = dst_host {
                if matches!(m, Minps | Minpd) {
                    a.emit(0x6ea0_e400 | ty | (d << 16) | (s << 5) | 14);
                } else {
                    a.emit(0x6ea0_e400 | ty | (s << 16) | (d << 5) | 14);
                }
                a.emit(0x6ee0_1c00 | (14 << 16) | (s << 5) | d);
                Outcome::keep()
            } else if s < 14 {
                a.vldr_uimm(14, 17, off::xmm(i.op0_register().number()), 128);
                if matches!(m, Minps | Minpd) {
                    a.emit(0x6ea0_e400 | ty | (14 << 16) | (s << 5) | 15);
                } else {
                    a.emit(0x6ea0_e400 | ty | (s << 16) | (14 << 5) | 15);
                }
                a.emit(0x6ee0_1c00 | (15 << 16) | (s << 5) | 14);
                a.vstr_uimm(14, 17, off::xmm(i.op0_register().number()), 128);
                Outcome::keep()
            } else {
                Outcome::UNHANDLED
            }
        }
        Minss | Minsd | Maxss | Maxsd if i.op0_register().is_xmm() => {
            let dst_num = i.op0_register().number();
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let is_f64 = matches!(m, Minsd | Maxsd);
            let w = if is_f64 { 64 } else { 32 };
            let Some(s) = load_xmm(a, i, 1, w, 15, ctx) else {
                return Outcome::UNHANDLED;
            };
            let d = if let Some(v) = dst_host {
                v
            } else {
                a.vldr_uimm(14, 17, off::xmm(dst_num), w);
                14
            };
            let ty = u32::from(is_f64) << 22;
            a.emit(0x1e20_2010 | ty | (s << 16) | (d << 5));
            let fcsel = if matches!(m, Minss | Minsd) {
                0x1e20_4c00
            } else {
                0x1e20_cc00
            };
            let clobber_hi_ok = if is_f64 {
                (ctx.xmm_hi64_clobber_ok & (1u16 << dst_num)) != 0
            } else {
                (ctx.xmm_hi96_clobber_ok & (1u16 << dst_num)) != 0
            };
            if let Some(v) = dst_host {
                if clobber_hi_ok {
                    a.emit(fcsel | ty | (s << 16) | (d << 5) | v);
                } else {
                    a.emit(fcsel | ty | (s << 16) | (d << 5) | 14);
                    let lane_ins = if is_f64 { 0x6e08_0400 } else { 0x6e04_0400 };
                    a.emit(lane_ins | (14 << 5) | v);
                }
            } else {
                a.emit(fcsel | ty | (s << 16) | (d << 5) | 14);
                a.vstr_uimm(14, 17, off::xmm(dst_num), w);
            }
            Outcome::clobber()
        }
        Cvtsi2ss | Cvtsi2sd if i.op0_register().is_xmm() => {
            let dst_num = i.op0_register().number();
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let is_f64 = m == Cvtsi2sd;
            let iw = width(i, 1);
            if !matches!(iw, 32 | 64) {
                return Outcome::UNHANDLED;
            }
            let src = match i.op1_kind() {
                OpKind::Register if i.op1_register().is_gpr() => gpr(i.op1_register()),
                OpKind::Memory => {
                    let addr = mem_addr(a, i, iw, ctx);
                    emit_load(a, T0, addr, iw, is_ordered_mem(i, ctx), ctx);
                    T0
                }
                _ => return Outcome::UNHANDLED,
            };
            let sf = u32::from(iw == 64) << 31;
            let ty = u32::from(is_f64) << 22;
            let clobber_hi_ok = if is_f64 {
                (ctx.xmm_hi64_clobber_ok & (1u16 << dst_num)) != 0
            } else {
                (ctx.xmm_hi96_clobber_ok & (1u16 << dst_num)) != 0
            };
            if let Some(v) = dst_host {
                if clobber_hi_ok {
                    a.emit(sf | 0x1e22_0000 | ty | (src << 5) | v);
                } else {
                    a.emit(sf | 0x1e22_0000 | ty | (src << 5) | 14);
                    let lane_ins = if is_f64 { 0x6e08_0400 } else { 0x6e04_0400 };
                    a.emit(lane_ins | (14 << 5) | v);
                }
            } else {
                a.emit(sf | 0x1e22_0000 | ty | (src << 5) | 14);
                a.vstr_uimm(14, 17, off::xmm(dst_num), if is_f64 { 64 } else { 32 });
            }
            Outcome::keep()
        }
        Cvtss2sd | Cvtsd2ss if i.op0_register().is_xmm() => {
            let dst_num = i.op0_register().number();
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let to_f64 = m == Cvtss2sd;
            let src_w = if to_f64 { 32 } else { 64 };
            let Some(s) = load_xmm(a, i, 1, src_w, 15, ctx) else {
                return Outcome::UNHANDLED;
            };
            let clobber_hi_ok = if to_f64 {
                (ctx.xmm_hi64_clobber_ok & (1u16 << dst_num)) != 0
            } else {
                (ctx.xmm_hi96_clobber_ok & (1u16 << dst_num)) != 0
            };
            let fcvt = if to_f64 { 0x1e22_c000 } else { 0x1e62_4000 };
            if let Some(v) = dst_host {
                if clobber_hi_ok {
                    a.emit(fcvt | (s << 5) | v);
                } else {
                    a.emit(fcvt | (s << 5) | 14);
                    let lane_ins = if to_f64 { 0x6e08_0400 } else { 0x6e04_0400 };
                    a.emit(lane_ins | (14 << 5) | v);
                }
            } else {
                a.emit(fcvt | (s << 5) | 14);
                a.vstr_uimm(14, 17, off::xmm(dst_num), if to_f64 { 64 } else { 32 });
            }
            Outcome::keep()
        }
        Cvtss2si | Cvtsd2si | Cvttss2si | Cvttsd2si
            if i.op0_kind() == OpKind::Register && i.op0_register().is_gpr() =>
        {
            let is_f64 = matches!(m, Cvtsd2si | Cvttsd2si);
            let round = matches!(m, Cvtss2si | Cvtsd2si);
            let iw = width(i, 0);
            if !matches!(iw, 32 | 64) {
                return Outcome::UNHANDLED;
            }
            let d = gpr(i.op0_register());
            let Some(raw_s) = load_xmm(a, i, 1, if is_f64 { 64 } else { 32 }, 15, ctx) else {
                return Outcome::UNHANDLED;
            };
            let sf = u32::from(iw == 64) << 31;
            let ty = u32::from(is_f64) << 22;
            let s = if round {
                a.emit(0x1e27_4000 | ty | (raw_s << 5) | 15); // frintx s15/d15, raw_s
                15
            } else {
                raw_s
            };
            a.emit(sf | 0x1e38_0000 | ty | (s << 5) | d);
            a.add_imm(T2, d, 1, false, iw, true);
            let br_ovf = a.branch(6);
            let br_zero = a.cbz(d, iw);
            let resume_word = a.pos();
            cold_fp_cvts.push(ColdFpCvt {
                br_ovf,
                br_zero,
                resume_word,
                src: s,
                dst: d,
                iw,
                is_f64,
            });
            Outcome::clobber()
        }
        Cvttpd2dq if i.op0_register().is_xmm() => {
            let dst_num = i.op0_register().number();
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let Some(s) = load_xmm(a, i, 1, 128, 15, ctx) else {
                return Outcome::UNHANDLED;
            };
            let br_daz = if ctx.daz_active {
                a.ldr_uimm(T2, 17, off::MXCSR, 32);
                Some(a.tbnz(T2, 6))
            } else {
                None
            };
            a.emit(0x1e78_0000 | (s << 5) | T0);
            a.add_imm(T2, T0, 1, false, 32, true);
            let br_ovf0 = a.branch(6);
            let br_zero0 = a.cbz(T0, 32);
            let resume0 = a.pos();
            cold_fp_cvts.push(ColdFpCvt {
                br_ovf: br_ovf0,
                br_zero: br_zero0,
                resume_word: resume0,
                src: s,
                dst: T0,
                iw: 32,
                is_f64: true,
            });
            a.emit(0x5e18_0400 | (s << 5) | 15);
            a.emit(0x1e78_0000 | (15 << 5) | T1);
            a.add_imm(T2, T1, 1, false, 32, true);
            let br_ovf1 = a.branch(6);
            let br_zero1 = a.cbz(T1, 32);
            let resume1 = a.pos();
            cold_fp_cvts.push(ColdFpCvt {
                br_ovf: br_ovf1,
                br_zero: br_zero1,
                resume_word: resume1,
                src: 15,
                dst: T1,
                iw: 32,
                is_f64: true,
            });
            let pack_word = a.pos();
            if let Some(br_daz) = br_daz {
                cold_fp_daz.push(ColdFpCvtPd2DqDaz {
                    br_daz,
                    pack_word,
                    src: s,
                });
            }
            a.insert(T0, T1, 32, 32);
            if let Some(v) = dst_host {
                a.emit(0x9e67_0000 | (T0 << 5) | v);
            } else {
                a.emit(0x9e67_0000 | (T0 << 5) | 14);
                a.vstr_uimm(14, 17, off::xmm(dst_num), 128);
            }
            Outcome::clobber()
        }
        Cvttps2dq | Cvtps2dq if !ctx.daz_active && i.op0_register().is_xmm() => {
            // Pure branchless NEON 4xf32 -> 4xi32 (100% IEEE-754 + x86 0x80000000 indefinite exact!).
            let dst_num = i.op0_register().number();
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let Some(raw_s) = load_xmm(a, i, 1, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            let s = if m == Cvtps2dq {
                a.emit(0x6e21_9800 | (raw_s << 5) | 14); // frintx v14.4s, raw_s.4s (raises IXC like x86!)
                14
            } else {
                raw_s
            };
            let out_v = dst_host.unwrap_or(14);
            a.emit(0x4f02_65ef); // movi v15.4s, #0x4f, lsl #24 (2147483648.0f = 2^31)
            a.emit(0x6ea0_e400 | (s << 16) | (15 << 5) | 15); // fcmgt v15.4s, v15.4s, vs.4s (valid iff !NaN && x < 2^31)
            a.emit(0x4ea1_b800 | (s << 5) | 14); // fcvtzs v14.4s, vs.4s (x < -2^31 already saturates to 0x80000000!)
            a.emit(0x4e2f_1dce); // and v14.16b, v14.16b, v15.16b
            a.emit(0x6e20_59ef); // mvn v15.16b, v15.16b
            a.emit(0x4f3f_55ef); // shl v15.4s, v15.4s, #31 (0x80000000 on invalid lanes)
            a.emit(0x4eaf_1dc0 | out_v); // orr v_out.16b, v14.16b, v15.16b
            if dst_host.is_none() {
                a.vstr_uimm(14, 17, off::xmm(dst_num), 128);
            }
            Outcome::keep()
        }
        Cmpps | Cmppd if !ctx.daz_active && i.op0_register().is_xmm() => {
            let is_f64 = m == Cmppd;
            let ty = u32::from(is_f64) << 22;
            let dst_num = i.op0_register().number();
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let Some(d) = load_xmm(a, i, 0, 128, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            let Some(s) = load_xmm(a, i, 1, 128, 15, ctx) else {
                return Outcome::UNHANDLED;
            };
            let out_v = dst_host.unwrap_or(14);
            let pred = i.immediate8() & 7;
            let same_src = d == s
                || (i.op1_kind() == OpKind::Register
                    && i.op1_register().is_xmm()
                    && (ctx.xmm_alias[dst_num] == i.op1_register().number() as u8
                        || ctx.xmm_alias[i.op1_register().number()] == dst_num as u8));
            match pred {
                0 => a.emit(0x4e20_e400 | ty | (s << 16) | (d << 5) | out_v), // fcmeq
                1 => a.emit(0x6ea0_e400 | ty | (d << 16) | (s << 5) | out_v), // fcmgt s, d
                2 => a.emit(0x6e20_e400 | ty | (d << 16) | (s << 5) | out_v), // fcmge s, d
                3 => {
                    if same_src {
                        a.emit(0x4e20_e400 | ty | (s << 16) | (s << 5) | out_v);
                        a.emit(0x6e20_5800 | (out_v << 5) | out_v);
                    } else {
                        a.emit(0x4e20_e400 | ty | (d << 16) | (d << 5) | 14);
                        a.emit(0x4e20_e400 | ty | (s << 16) | (s << 5) | 15);
                        a.emit(0x4e20_1c00 | (15 << 16) | (14 << 5) | out_v);
                        a.emit(0x6e20_5800 | (out_v << 5) | out_v);
                    }
                }
                4 => {
                    a.emit(0x4e20_e400 | ty | (s << 16) | (d << 5) | out_v);
                    a.emit(0x6e20_5800 | (out_v << 5) | out_v);
                }
                5 => {
                    a.emit(0x6ea0_e400 | ty | (d << 16) | (s << 5) | out_v);
                    a.emit(0x6e20_5800 | (out_v << 5) | out_v);
                }
                6 => {
                    a.emit(0x6e20_e400 | ty | (d << 16) | (s << 5) | out_v);
                    a.emit(0x6e20_5800 | (out_v << 5) | out_v);
                }
                _ => {
                    if same_src {
                        a.emit(0x4e20_e400 | ty | (s << 16) | (s << 5) | out_v);
                    } else {
                        a.emit(0x4e20_e400 | ty | (d << 16) | (d << 5) | 14);
                        a.emit(0x4e20_e400 | ty | (s << 16) | (s << 5) | 15);
                        a.emit(0x4e20_1c00 | (15 << 16) | (14 << 5) | out_v);
                    }
                }
            }
            if dst_host.is_none() {
                a.vstr_uimm(14, 17, off::xmm(dst_num), 128);
            }
            Outcome::keep()
        }
        Cmpss | Cmpsd if i.op0_register().is_xmm() => {
            let is_f64 = m == Cmpsd;
            let w = if is_f64 { 64u32 } else { 32u32 };
            let sf = u32::from(is_f64) << 31;
            let ty = u32::from(is_f64) << 22;
            let dst_num = i.op0_register().number();
            let dst_host = xmm_host(i.op0_register(), ctx.xmm_remap);
            let Some(d) = load_xmm(a, i, 0, w, 14, ctx) else {
                return Outcome::UNHANDLED;
            };
            let Some(s) = load_xmm(a, i, 1, w, 15, ctx) else {
                return Outcome::UNHANDLED;
            };
            let pred = i.immediate8() & 7;
            if !ctx.daz_active {
                let clobber_hi_ok = if is_f64 {
                    (ctx.xmm_hi64_clobber_ok & (1u16 << dst_num)) != 0
                } else {
                    (ctx.xmm_hi96_clobber_ok & (1u16 << dst_num)) != 0 && !matches!(pred, 3..=6)
                };
                let out_v = if clobber_hi_ok && let Some(v) = dst_host {
                    v
                } else {
                    14
                };
                match pred {
                    0 => a.emit(0x5e20_e400 | ty | (s << 16) | (d << 5) | out_v), // fcmeq
                    1 => a.emit(0x7ea0_e400 | ty | (d << 16) | (s << 5) | out_v), // fcmgt s, d
                    2 => a.emit(0x7e20_e400 | ty | (d << 16) | (s << 5) | out_v), // fcmge s, d
                    3 => {
                        a.emit(0x5e20_e400 | ty | (d << 16) | (d << 5) | 14);
                        a.emit(0x5e20_e400 | ty | (s << 16) | (s << 5) | 15);
                        a.emit(0x0e20_1c00 | (15 << 16) | (14 << 5) | out_v);
                        a.emit(0x2e20_5800 | (out_v << 5) | out_v);
                    }
                    4 => {
                        a.emit(0x5e20_e400 | ty | (s << 16) | (d << 5) | out_v);
                        a.emit(0x2e20_5800 | (out_v << 5) | out_v);
                    }
                    5 => {
                        a.emit(0x7ea0_e400 | ty | (d << 16) | (s << 5) | out_v);
                        a.emit(0x2e20_5800 | (out_v << 5) | out_v);
                    }
                    6 => {
                        a.emit(0x7e20_e400 | ty | (d << 16) | (s << 5) | out_v);
                        a.emit(0x2e20_5800 | (out_v << 5) | out_v);
                    }
                    _ => {
                        a.emit(0x5e20_e400 | ty | (d << 16) | (d << 5) | 14);
                        a.emit(0x5e20_e400 | ty | (s << 16) | (s << 5) | 15);
                        a.emit(0x0e20_1c00 | (15 << 16) | (14 << 5) | out_v);
                    }
                }
                if let Some(v) = dst_host {
                    if out_v != v {
                        let lane_ins = if is_f64 { 0x6e08_0400 } else { 0x6e04_0400 };
                        a.emit(lane_ins | (14 << 5) | v);
                    }
                } else {
                    a.vstr_uimm(14, 17, off::xmm(dst_num), w);
                }
                return Outcome::keep();
            }
            let fmov_to_gpr = if is_f64 { 0x9e66_0000 } else { 0x1e26_0000 };
            let den_sh = if is_f64 { 53u32 } else { 24u32 };
            a.emit(fmov_to_gpr | (d << 5) | T0);
            a.emit(fmov_to_gpr | (s << 5) | T1);
            a.op(sf | 0x0b00_0000, T2, T0, T0);
            a.sub_imm(T2, T2, 1, false, w, false);
            a.lsr_imm(T2, T2, den_sh, w);
            let br_pos1 = a.cbz(T2, w);
            a.op(sf | 0x0b00_0000, T3, T1, T1);
            a.sub_imm(T3, T3, 1, false, w, false);
            a.lsr_imm(T3, T3, den_sh, w);
            let br_pos2 = a.cbz(T3, w);
            let cond = [EQ, LO, HI ^ 1, 6u32][usize::from(pred & 3)] ^ u32::from(pred >= 4);
            let signal = matches!(pred & 3, 1 | 2);
            a.emit(0x1e20_2000 | ty | if signal { 0x10 } else { 0 } | (s << 16) | (d << 5));
            let resume_word = a.pos();
            cold_fp_cmps.push(ColdFpCmpDenorm {
                br_pos1,
                br_pos2,
                resume_word,
                is_f64,
                signal,
            });
            a.emit(sf | 0x5a9f_03e6 | ((cond ^ 1) << 12));
            if let Some(v) = dst_host {
                a.emit((if is_f64 { 0x4e08_1cc0 } else { 0x4e04_1cc0 }) | v);
            } else {
                a.str_uimm(T0, 17, off::xmm(dst_num), w);
            }
            Outcome::clobber()
        }
        _ => Outcome::UNHANDLED,
    }
}

fn emit_align16_check(
    a: &mut Asm,
    i: &I,
    addr: Addr,
    cold_traps: &mut alloc::vec::Vec<(usize, u64)>,
) {
    let reg = match addr {
        Addr::Base(b) => b,
        Addr::UImm12 { base, off } => {
            if off % 16 == 0 {
                base
            } else {
                emit_add_disp(a, T0, base, off as i64);
                T0
            }
        }
        Addr::SImm9 { base, simm9 } => {
            if simm9 % 16 == 0 {
                base
            } else {
                emit_add_disp(a, T0, base, simm9 as i64);
                T0
            }
        }
        Addr::Reg {
            base,
            index,
            scaled,
            ..
        } => {
            let sh = if scaled { 4 } else { 0 };
            a.op(0x8b000000 | (sh << 10), T0, base, index);
            T0
        }
    };
    a.emit(0x1200_0c00 | (reg << 5) | T0); // and w6, w_reg, #15 (preserves NZCV & ea_extra x9/x10!)
    cold_traps.push((a.cbnz(T0, 32), i.ip()));
}

fn emit_btx(a: &mut Asm, i: &I, w: u32, mask: u32, need_nzcv: bool) -> Outcome {
    if mask != 0 || need_nzcv || !matches!(w, 32 | 64) || i.op0_kind() != OpKind::Register {
        return Outcome::UNHANDLED;
    }
    let dst = gpr(i.op0_register());
    let sf = u32::from(w == 64) << 31;
    let m = i.mnemonic();
    if let Ok(imm) = i.try_immediate(1) {
        let bit = (imm as u32) & (w - 1);
        let mask_val = 1u64 << bit;
        let op_val = if m == Btr {
            (!mask_val) & (u64::MAX >> (64 - w))
        } else {
            mask_val
        };
        if let Some(enc) = encode_logical_imm(op_val, w) {
            let opc = match m {
                Bts => 0x32000000, // orr
                Btr => 0x12000000, // and
                Btc => 0x52000000, // eor
                _ => unreachable!(),
            };
            a.emit(sf | opc | enc | (dst << 5) | dst);
            return Outcome::keep();
        }
    }
    if i.op1_kind() == OpKind::Register {
        let idx = gpr(i.op1_register());
        a.imm(T0, 1);
        a.op(sf | 0x1ac02000, T0, T0, idx); // lslv T0, #1, idx (A64 masks shift by w-1!)
        match m {
            Bts => a.op(sf | 0x2a000000, dst, dst, T0), // orr
            Btr => a.op(sf | 0x0a200000, dst, dst, T0), // bic
            Btc => a.op(sf | 0x4a000000, dst, dst, T0), // eor
            _ => unreachable!(),
        }
        return Outcome::keep();
    }
    Outcome::UNHANDLED
}

fn addr_to_reg(a: &mut Asm, addr: Addr, w: u32) -> u32 {
    match addr {
        Addr::Base(b) => b,
        Addr::UImm12 { base, off: 0 } | Addr::SImm9 { base, simm9: 0 } => base,
        Addr::UImm12 { base, off } => {
            emit_add_disp(a, EA, base, off as i64);
            EA
        }
        Addr::SImm9 { base, simm9 } => {
            emit_add_disp(a, EA, base, simm9 as i64);
            EA
        }
        Addr::Reg {
            base,
            index,
            opt,
            scaled,
        } => {
            let sh = if scaled { w.trailing_zeros() - 3 } else { 0 };
            if opt == 3 {
                a.emit(0x8b000000 | (index << 16) | (sh << 10) | (base << 5) | EA);
            } else {
                a.emit(0x8b200000 | (index << 16) | (opt << 13) | (sh << 10) | (base << 5) | EA);
            }
            EA
        }
    }
}

/// Direct ARMv8.1 LSE hardware atomics (`LDADDAL{B,H,,}`, `LDCLRAL{B,H,,}`, `LDSETAL{B,H,,}`,
/// `LDEORAL{B,H,,}`, `SWPAL{B,H,,}`, `CASAL{B,H,,}`) for 8/16/32/64-bit `LOCK` ops and `XCHG [mem], reg`.
/// Faults on read-only/unmapped/unaligned memory leave all guest registers and flags untouched!
#[allow(clippy::too_many_arguments)]
fn emit_lock_lse(
    a: &mut Asm,
    i: &I,
    w: u32,
    mask: u32,
    live_out: u32,
    need_nzcv: bool,
    cur_nzcv: Option<Nzcv>,
    cf_known: Option<bool>,
    mut ctx: EmitCtx,
) -> Outcome {
    if !ctx.has_lse || !matches!(w, 8 | 16 | 32 | 64) {
        return Outcome::UNHANDLED;
    }
    let m = i.mnemonic();
    let sf = u32::from(w == 64) << 31;
    let sz = match w {
        8 => 0x0000_0000u32,
        16 => 0x4000_0000u32,
        32 => 0x8000_0000u32,
        64 => 0xc000_0000u32,
        _ => unreachable!(),
    };

    if m == Xchg {
        let reg_op = if i.op0_kind() == OpKind::Memory && i.op1_kind() == OpKind::Register {
            i.op1_register()
        } else if i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Memory {
            i.op0_register()
        } else {
            return Outcome::UNHANDLED;
        };
        let addr = mem_addr(a, i, w, ctx);
        let rn = addr_to_reg(a, addr, w);
        let val = if w < 32 {
            read_gpr_zext(a, reg_op, w, T1)
        } else {
            gpr(reg_op)
        };
        a.emit(sz | 0x38e0_8000 | (val << 16) | (rn << 5) | T0); // swpal{b,h,,} val, T0, [rn]
        write_gpr(a, reg_op, w, T0);
        return Outcome::keep();
    }

    if i.op0_kind() != OpKind::Memory {
        return Outcome::UNHANDLED;
    }
    let flush_incdec = matches!(m, Inc | Dec) && mask != 0 && (live_out & F::CF) != 0;
    let inline_incdec_cf = flush_incdec && can_inline_incdec_cf(cf_known, cur_nzcv, ctx.lazy_clear);
    if flush_incdec && !inline_incdec_cf {
        emit_flush_lazy(a);
        ctx.ea = EaCache::None;
        ctx.ea_extra = [(10, None), (9, None)];
        ctx.ea_extra_ok = false;
    }
    let addr = mem_addr(a, i, w, ctx);
    let rn = addr_to_reg(a, addr, w);
    let sh = 32u32.saturating_sub(w);

    match m {
        Inc | Dec => {
            let is_dec = m == Dec;
            if is_dec {
                a.imm(T1, if w == 64 { u64::MAX } else { 0xffff_ffff });
            } else {
                a.imm(T1, 1);
            }
            a.emit(sz | 0x38e0_0000 | (T1 << 16) | (rn << 5) | T0); // ldaddal{b,h,,} T1, T0, [rn]
            if mask != 0 {
                // Emit lazy store BEFORE `need_nzcv` updates NZCV so `inline_incdec_cf` reads
                // incoming `cur_nzcv` (`emit_store_lazy_incdec` touches only T2/T3, never T0!).
                emit_store_lazy_incdec(
                    a,
                    if is_dec {
                        lazy_flags::KIND_DEC
                    } else {
                        lazy_flags::KIND_INC
                    },
                    w,
                    T0,
                    inline_incdec_cf,
                    cf_known,
                    cur_nzcv,
                    ctx.lazy_clear,
                );
            }
            if need_nzcv {
                if w < 32 {
                    a.lsl_imm(T3, T0, sh, 32);
                    a.imm(T2, 1u64 << sh);
                    a.op(if is_dec { 0x6b00_0000 } else { 0x2b00_0000 }, ZR, T3, T2);
                } else if is_dec {
                    a.sub_imm(ZR, T0, 1, false, w, true);
                } else {
                    a.add_imm(ZR, T0, 1, false, w, true);
                }
            }
            if need_nzcv {
                Outcome::set(Nzcv::int(is_dec, true, false))
            } else if flush_incdec && !inline_incdec_cf {
                Outcome::clobber()
            } else {
                Outcome::keep()
            }
        }
        Add | Sub => {
            let is_sub = m == Sub;
            let rhs = if i.op1_kind() == OpKind::Register {
                if w < 32 {
                    read_gpr_zext(a, i.op1_register(), w, T1)
                } else {
                    let r = gpr(i.op1_register());
                    a.mov(T1, r);
                    T1
                }
            } else if let Ok(v) = i.try_immediate(1) {
                let v = if w == 64 { v } else { v & ((1u64 << w) - 1) };
                a.imm(T1, v);
                T1
            } else {
                return Outcome::UNHANDLED;
            };
            let delta = if is_sub {
                a.op(sf | 0x4b000000, T2, ZR, rhs);
                T2
            } else {
                rhs
            };
            a.emit(sz | 0x38e0_0000 | (delta << 16) | (rn << 5) | T0);
            if need_nzcv {
                if w < 32 {
                    a.lsl_imm(T3, T0, sh, 32);
                    a.lsl_imm(T2, rhs, sh, 32);
                    a.op(if is_sub { 0x6b00_0000 } else { 0x2b00_0000 }, ZR, T3, T2);
                } else {
                    a.op(sf | if is_sub { 0x6b000000 } else { 0x2b000000 }, ZR, T0, rhs);
                }
            }
            if mask != 0 {
                emit_store_lazy_binop(
                    a,
                    if is_sub {
                        lazy_flags::KIND_SUB
                    } else {
                        lazy_flags::KIND_ADD
                    },
                    w,
                    T0,
                    rhs,
                );
            }
            if need_nzcv {
                Outcome::set(Nzcv::int(is_sub, false, false))
            } else {
                Outcome::keep()
            }
        }
        Xadd if i.op1_kind() == OpKind::Register => {
            let op1_reg = i.op1_register();
            if w < 32 {
                read_gpr_zext(a, op1_reg, w, T1);
            } else {
                a.mov(T1, gpr(op1_reg));
            }
            a.emit(sz | 0x38e0_0000 | (T1 << 16) | (rn << 5) | T0);
            write_gpr(a, op1_reg, w, T0);
            if need_nzcv {
                if w < 32 {
                    a.lsl_imm(T3, T0, sh, 32);
                    a.lsl_imm(T2, T1, sh, 32);
                    a.op(0x2b00_0000, ZR, T3, T2);
                } else {
                    a.op(sf | 0x2b000000, ZR, T0, T1);
                }
            }
            if mask != 0 {
                emit_store_lazy_binop(a, lazy_flags::KIND_ADD, w, T0, T1);
            }
            if need_nzcv {
                Outcome::set(Nzcv::int(false, false, false))
            } else {
                Outcome::keep()
            }
        }
        Cmpxchg if i.op1_kind() == OpKind::Register => {
            let rax = V2_GPRS[RAX] as u32;
            if w < 32 {
                read_gpr_zext(a, Reg::RAX, w, T0);
                a.op(0x2a00_0000, T1, ZR, T0); // T1 = expected (zero-extended)
                let src = read_gpr_zext(a, i.op1_register(), w, T2);
                a.emit(sz | 0x08e0_fc00 | (T0 << 16) | (rn << 5) | src); // casalb/h T0, src, [rn]
                a.lsl_imm(T3, T1, sh, 32);
                a.lsl_imm(T2, T0, sh, 32);
                a.op(0x6b00_0000, ZR, T3, T2); // exact 8/16-bit CMP(expected, actual)
                a.op(0x1a80_0000 | (EQ << 12), T2, T1, T0);
                write_gpr(a, Reg::RAX, w, T2);
                if mask != 0 {
                    emit_store_lazy_binop(a, lazy_flags::KIND_SUB, w, T1, T0);
                }
                return Outcome::set(Nzcv::int(true, false, false));
            }
            let src = gpr(i.op1_register());
            if w == 64 {
                a.mov(T0, rax);
                if mask != 0 {
                    a.mov(T1, rax);
                }
                a.emit(sz | 0x08e0_fc00 | (T0 << 16) | (rn << 5) | src); // casal x6, src, [rn]
                a.op(0xeb00_0000, ZR, rax, T0); // cmp x8, x6 (rax untouched by casal!)
                a.mov(rax, T0); // == expected if EQ, == loaded if NE!
                if mask != 0 {
                    emit_store_lazy_binop(a, lazy_flags::KIND_SUB, 64, T1, T0);
                }
            } else {
                a.op(0x2a00_0000, T0, ZR, rax); // mov w6, w8
                if mask != 0 {
                    a.op(0x2a00_0000, T1, ZR, rax);
                }
                a.emit(sz | 0x08e0_fc00 | (T0 << 16) | (rn << 5) | src); // casal w6, w_src, [rn] (zero-extends x6!)
                a.op(0x6b00_0000, ZR, rax, T0); // cmp w8, w6
                a.select(rax, rax, T0, EQ); // preserves upper 32b on EQ, zero-extends on NE!
                if mask != 0 {
                    emit_store_lazy_binop(a, lazy_flags::KIND_SUB, 32, T1, T0);
                }
            }
            Outcome::set(Nzcv::int(true, false, false))
        }
        And | Or | Xor => {
            let rhs = if i.op1_kind() == OpKind::Register {
                if w < 32 {
                    read_gpr_zext(a, i.op1_register(), w, T1)
                } else {
                    let r = gpr(i.op1_register());
                    a.mov(T1, r);
                    T1
                }
            } else if let Ok(v) = i.try_immediate(1) {
                let v = if w == 64 { v } else { v & ((1u64 << w) - 1) };
                a.imm(T1, v);
                T1
            } else {
                return Outcome::UNHANDLED;
            };
            match m {
                And => {
                    a.op(sf | 0x2a200000, T2, ZR, rhs);
                    a.emit(sz | 0x38e0_1000 | (T2 << 16) | (rn << 5) | T0);
                    if need_nzcv || mask != 0 {
                        a.op(
                            sf | if need_nzcv && w >= 32 { 0x6a000000 } else { 0x0a000000 },
                            T2,
                            T0,
                            rhs,
                        );
                        if need_nzcv && w < 32 {
                            a.lsl_imm(T3, T2, sh, 32);
                            a.op(0x6a00_0000, ZR, T3, T3);
                        }
                    }
                }
                Or => {
                    a.emit(sz | 0x38e0_3000 | (rhs << 16) | (rn << 5) | T0);
                    if need_nzcv || mask != 0 {
                        a.op(sf | 0x2a000000, T2, T0, rhs);
                        if need_nzcv {
                            if w < 32 {
                                a.lsl_imm(T3, T2, sh, 32);
                                a.op(0x6a00_0000, ZR, T3, T3);
                            } else {
                                a.op(sf | 0x6a000000, ZR, T2, T2);
                            }
                        }
                    }
                }
                Xor => {
                    a.emit(sz | 0x38e0_2000 | (rhs << 16) | (rn << 5) | T0);
                    if need_nzcv || mask != 0 {
                        a.op(sf | 0x4a000000, T2, T0, rhs);
                        if need_nzcv {
                            if w < 32 {
                                a.lsl_imm(T3, T2, sh, 32);
                                a.op(0x6a00_0000, ZR, T3, T3);
                            } else {
                                a.op(sf | 0x6a000000, ZR, T2, T2);
                            }
                        }
                    }
                }
                _ => unreachable!(),
            }
            if mask != 0 {
                emit_store_lazy_logic(a, w, T2);
            }
            if need_nzcv {
                Outcome::set(Nzcv::int(false, false, false))
            } else {
                Outcome::keep()
            }
        }
        Bts | Btr | Btc if matches!(w, 32 | 64) && i.try_immediate(1).is_ok() => {
            let bit = (i.immediate(1) as u32) & (w - 1);
            a.imm(T1, 1u64 << bit);
            let opc = match m {
                Bts => 0x38e0_3000u32, // ldsetal
                Btr => 0x38e0_1000u32, // ldclral
                Btc => 0x38e0_2000u32, // ldeoral
                _ => unreachable!(),
            };
            a.emit(sz | opc | (T1 << 16) | (rn << 5) | T0);
            if need_nzcv || (mask & F::CF) != 0 {
                a.bit(T0, T0, bit);
            }
            let preserve_other = (live_out & (crate::liveness::ALL & !F::CF)) != 0;
            if (mask & F::CF) != 0 {
                emit_bt_cf_update(a, preserve_other);
            }
            if need_nzcv {
                a.op(0xeb00_0000, ZR, ZR, T0); // subs xzr, xzr, T0 -> LO (C==0) iff bit==1!
                return Outcome::set(Nzcv::int(true, false, true));
            }
            if (mask & F::CF) != 0 {
                if preserve_other {
                    Outcome::clobber()
                } else {
                    Outcome::clobber().with_lazy_cleared()
                }
            } else {
                Outcome::keep()
            }
        }
        _ => Outcome::UNHANDLED,
    }
}

fn emit_xchg_reg(a: &mut Asm, i: &I, w: u32) -> Outcome {
    let r0 = i.op0_register();
    let r1 = i.op1_register();
    if !matches!(w, 32 | 64) {
        return Outcome::UNHANDLED;
    }
    let d0 = gpr(r0);
    let d1 = gpr(r1);
    if d0 == d1 {
        if w == 32 {
            a.op(0x2a000000, d0, ZR, d0);
        }
        return Outcome::keep();
    }
    if w == 64 {
        a.mov(T0, d0);
        a.mov(d0, d1);
        a.mov(d1, T0);
    } else {
        a.op(0x2a000000, T0, ZR, d0);
        a.op(0x2a000000, d0, ZR, d1);
        a.op(0x2a000000, d1, ZR, T0);
    }
    Outcome::keep()
}

fn x87_st_idx(r: Reg) -> Option<u32> {
    match r {
        Reg::ST0 => Some(0),
        Reg::ST1 => Some(1),
        Reg::ST2 => Some(2),
        Reg::ST3 => Some(3),
        Reg::ST4 => Some(4),
        Reg::ST5 => Some(5),
        Reg::ST6 => Some(6),
        Reg::ST7 => Some(7),
        _ => None,
    }
}

fn x87_get_top(a: &mut Asm, dst: u32) {
    a.ldr_uimm(dst, 17, off::FPU_SW, 16);
    a.bits(dst, dst, 11, 3);
}

fn x87_set_top(a: &mut Asm, top: u32, tmp: u32) {
    a.ldr_uimm(tmp, 17, off::FPU_SW, 16);
    a.insert(tmp, top, 11, 3);
    a.str_uimm(tmp, 17, off::FPU_SW, 16);
}

fn x87_set_tag(a: &mut Asm, slot: u32, tag: u64) {
    a.lsl_imm(T1, slot, 1, 32);
    a.ldr_uimm(T2, 17, off::FPU_TW, 16);
    a.imm(T3, 3);
    a.op(0x1ac0_2000, T3, T3, T1);
    a.op(0x0a20_0000, T2, T2, T3);
    if tag != 0 {
        a.imm(T3, tag);
        a.op(0x1ac0_2000, T3, T3, T1);
        a.op(0x2a00_0000, T2, T2, T3);
    }
    a.str_uimm(T2, 17, off::FPU_TW, 16);
}

fn x87_slot_addr(a: &mut Asm, top: u32, idx: u32, out: u32) {
    a.add_imm(out, 17, off::X87_ST as u32, false, 64, false);
    if idx == 0 {
        a.op(0x8b00_0c00, out, out, top);
    } else {
        a.add_imm(T1, top, idx, false, 32, false);
        a.bits(T1, T1, 0, 3);
        a.op(0x8b00_0c00, out, out, T1);
    }
}

/// Execute an x87 FP op without MRS/MSR when `fpu_cw[11:10] == mxcsr[14:13]`.
/// Preserves `T0` and `NZCV`.
fn emit_x87_fp_op(a: &mut Asm, fop_word: u32) {
    a.ldr_uimm(T2, 17, off::FPU_CW, 16);
    a.bits(T2, T2, 10, 2);
    a.ldr_uimm(T3, 17, off::MXCSR, 32);
    a.emit(0x4a40_352a); // eor w10, w9, w10, lsr #13
    a.bits(T3, T3, 0, 2);
    let slow = a.cbnz(T3, 32);
    a.emit(fop_word);
    let done = a.b_uncond();
    a.patch(slow);
    a.emit(0xd53b440a); // mrs x10, fpcr
    a.mov(T1, T3);
    a.bit(EA, T2, 0);
    a.insert(T1, EA, 23, 1);
    a.bit(EA, T2, 1);
    a.insert(T1, EA, 22, 1);
    a.emit(0xd51b4407); // msr fpcr, x7
    a.emit(fop_word);
    a.emit(0xd51b440a); // msr fpcr, x10
    a.patch(done);
}

fn emit_x87_fast(a: &mut Asm, i: &I, ctx: EmitCtx) -> Outcome {
    let m = i.mnemonic();
    match m {
        Fld => {
            if i.op0_kind() == OpKind::Memory {
                let sz = i.memory_size().size();
                if sz != 4 && sz != 8 {
                    return Outcome::UNHANDLED;
                }
                let addr = mem_addr(a, i, (sz * 8) as u32, ctx);
                emit_vload(a, 14, addr, (sz * 8) as u32, is_ordered_mem(i, ctx), ctx);
                if sz == 4 {
                    a.emit(0x1e22_c000 | (14 << 5) | 14);
                }
                x87_get_top(a, T0);
            } else if let Some(st_i) = x87_st_idx(i.op0_register()) {
                x87_get_top(a, T0);
                x87_slot_addr(a, T0, st_i, EA);
                a.vldr_uimm(14, EA, 0, 64);
            } else {
                return Outcome::UNHANDLED;
            }
            a.sub_imm(T0, T0, 1, false, 32, false);
            a.bits(T0, T0, 0, 3);
            x87_set_top(a, T0, T1);
            x87_set_tag(a, T0, 0);
            x87_slot_addr(a, T0, 0, EA);
            a.vstr_uimm(14, EA, 0, 64);
            Outcome::keep()
        }
        Fldz | Fld1 => {
            let bits = if m == Fldz { 0.0f64.to_bits() } else { 1.0f64.to_bits() };
            a.imm(T1, bits);
            a.emit(0x9e67_0000 | (T1 << 5) | 14);
            x87_get_top(a, T0);
            a.sub_imm(T0, T0, 1, false, 32, false);
            a.bits(T0, T0, 0, 3);
            x87_set_top(a, T0, T1);
            x87_set_tag(a, T0, 0);
            x87_slot_addr(a, T0, 0, EA);
            a.vstr_uimm(14, EA, 0, 64);
            Outcome::keep()
        }
        Fst | Fstp => {
            let is_mem = i.op0_kind() == OpKind::Memory;
            let mem_sz = if is_mem { i.memory_size().size() } else { 0 };
            if is_mem && mem_sz != 4 && mem_sz != 8 {
                return Outcome::UNHANDLED;
            }
            let dst_reg_idx = if !is_mem {
                let Some(idx) = x87_st_idx(i.op0_register()) else {
                    return Outcome::UNHANDLED;
                };
                idx
            } else {
                0
            };
            x87_get_top(a, T0);
            x87_slot_addr(a, T0, 0, EA);
            a.vldr_uimm(14, EA, 0, 64);
            if is_mem {
                if mem_sz == 4 {
                    emit_x87_fp_op(a, 0x1e62_4000 | (14 << 5) | 14);
                }
                let addr = mem_addr(a, i, (mem_sz * 8) as u32, ctx);
                emit_vstore(a, 14, addr, (mem_sz * 8) as u32, is_ordered_mem(i, ctx), ctx);
            } else {
                x87_slot_addr(a, T0, dst_reg_idx, EA);
                a.vstr_uimm(14, EA, 0, 64);
            }
            if m == Fstp {
                x87_set_tag(a, T0, 3);
                a.add_imm(T0, T0, 1, false, 32, false);
                a.bits(T0, T0, 0, 3);
                x87_set_top(a, T0, T1);
            }
            Outcome::keep()
        }
        Fxch => {
            let st_i = if i.op_count() == 0 {
                1
            } else if i.op_count() >= 2 {
                let Some(idx) = x87_st_idx(i.op1_register()) else {
                    return Outcome::UNHANDLED;
                };
                idx
            } else {
                let Some(idx) = x87_st_idx(i.op0_register()) else {
                    return Outcome::UNHANDLED;
                };
                idx
            };
            if st_i != 0 {
                x87_get_top(a, T0);
                x87_slot_addr(a, T0, 0, T2);
                x87_slot_addr(a, T0, st_i, EA);
                a.vldr_uimm(14, T2, 0, 64);
                a.vldr_uimm(15, EA, 0, 64);
                a.vstr_uimm(15, T2, 0, 64);
                a.vstr_uimm(14, EA, 0, 64);
            }
            Outcome::keep()
        }
        Fchs | Fabs | Fsqrt => {
            x87_get_top(a, T0);
            x87_slot_addr(a, T0, 0, EA);
            a.vldr_uimm(14, EA, 0, 64);
            match m {
                Fchs => a.emit(0x1e61_4000 | (14 << 5) | 14),
                Fabs => a.emit(0x1e60_c000 | (14 << 5) | 14),
                Fsqrt => {
                    emit_x87_fp_op(a, 0x1e61_c000 | (14 << 5) | 14);
                    x87_slot_addr(a, T0, 0, EA);
                }
                _ => unreachable!(),
            }
            a.vstr_uimm(14, EA, 0, 64);
            Outcome::keep()
        }
        Fadd | Faddp | Fsub | Fsubp | Fsubr | Fsubrp | Fmul | Fmulp | Fdiv | Fdivp | Fdivr
        | Fdivrp => {
            let pop = matches!(m, Faddp | Fsubp | Fsubrp | Fmulp | Fdivp | Fdivrp);
            let is_rev = matches!(m, Fsubr | Fsubrp | Fdivr | Fdivrp);
            let load_mem = i.op0_kind() == OpKind::Memory;
            let dst_st = if load_mem {
                let sz = i.memory_size().size();
                if sz != 4 && sz != 8 {
                    return Outcome::UNHANDLED;
                }
                0
            } else if i.op_count() == 0 {
                1
            } else {
                let Some(idx) = x87_st_idx(i.op0_register()) else {
                    return Outcome::UNHANDLED;
                };
                idx
            };
            let src_st = if load_mem {
                0
            } else if i.op_count() >= 2 {
                let Some(idx) = x87_st_idx(i.op1_register()) else {
                    return Outcome::UNHANDLED;
                };
                idx
            } else {
                0
            };
            if load_mem {
                let sz = i.memory_size().size();
                let addr = mem_addr(a, i, (sz * 8) as u32, ctx);
                emit_vload(a, 15, addr, (sz * 8) as u32, is_ordered_mem(i, ctx), ctx);
                if sz == 4 {
                    a.emit(0x1e22_c000 | (15 << 5) | 15);
                }
                x87_get_top(a, T0);
                x87_slot_addr(a, T0, 0, EA);
                a.vldr_uimm(14, EA, 0, 64);
            } else {
                x87_get_top(a, T0);
                x87_slot_addr(a, T0, dst_st, EA);
                a.vldr_uimm(14, EA, 0, 64);
                x87_slot_addr(a, T0, src_st, EA);
                a.vldr_uimm(15, EA, 0, 64);
            }
            let (rn, rm) = if is_rev { (15u32, 14u32) } else { (14u32, 15u32) };
            let opc = match m {
                Fadd | Faddp => 0x1e60_2800u32,
                Fsub | Fsubp | Fsubr | Fsubrp => 0x1e60_3800,
                Fmul | Fmulp => 0x1e60_0800,
                Fdiv | Fdivp | Fdivr | Fdivrp => 0x1e60_1800,
                _ => unreachable!(),
            };
            emit_x87_fp_op(a, opc | (rm << 16) | (rn << 5) | 14);
            x87_slot_addr(a, T0, dst_st, EA);
            a.vstr_uimm(14, EA, 0, 64);
            if pop {
                x87_set_tag(a, T0, 3);
                a.add_imm(T0, T0, 1, false, 32, false);
                a.bits(T0, T0, 0, 3);
                x87_set_top(a, T0, T1);
            }
            Outcome::keep()
        }
        _ => Outcome::UNHANDLED,
    }
}

pub(super) fn try_fuse_x87_chain(
    a: &mut Asm,
    insns: &[I],
    k: usize,
    fall_idx: &[Option<usize>],
    can_fuse: impl Fn(usize) -> bool,
    ctx: EmitCtx,
) -> usize {
    if !ctx.fast_fp {
        return 0;
    }
    let mut stack = [0u32; 2];
    let mut depth: usize = 0;
    let mut needs_rm = false;
    let mut saw_fp = false;
    let mut end_step: Option<usize> = None;
    let mut lead_loads: usize = 0;

    let alloc_reg = |st: &[u32; 2], d: usize| -> u32 {
        if d == 0 {
            14
        } else if st[0] == 14 {
            15
        } else {
            14
        }
    };

    for step in 0..16 {
        let idx = k + step;
        if idx >= insns.len() {
            break;
        }
        if step > 0 && (fall_idx[idx - 1] != Some(idx) || !can_fuse(idx)) {
            break;
        }
        let i = &insns[idx];
        let m = i.mnemonic();
        match m {
            Fld => {
                if depth >= 2 {
                    break;
                }
                if i.op0_kind() == OpKind::Memory {
                    let sz = i.memory_size().size();
                    if saw_fp || (sz != 4 && sz != 8) {
                        break;
                    }
                    lead_loads += 1;
                } else if let Some(st_i) = x87_st_idx(i.op0_register()) {
                    if (st_i as usize) >= depth {
                        break;
                    }
                    saw_fp = true;
                } else {
                    break;
                }
                stack[depth] = alloc_reg(&stack, depth);
                depth += 1;
            }
            Fldz | Fld1 => {
                if depth >= 2 {
                    break;
                }
                stack[depth] = alloc_reg(&stack, depth);
                depth += 1;
                saw_fp = true;
            }
            Fchs | Fabs | Fsqrt => {
                if depth == 0 {
                    break;
                }
                if m == Fsqrt {
                    needs_rm = true;
                }
                saw_fp = true;
            }
            Fxch => {
                let st_i = if i.op_count() == 0 {
                    1
                } else if i.op_count() >= 2 {
                    let Some(idx) = x87_st_idx(i.op1_register()) else {
                        break;
                    };
                    idx
                } else {
                    let Some(idx) = x87_st_idx(i.op0_register()) else {
                        break;
                    };
                    idx
                };
                if st_i > 1 || (st_i == 1 && depth < 2) {
                    break;
                }
                if st_i == 1 {
                    stack.swap(0, 1);
                }
                saw_fp = true;
            }
            Fadd | Faddp | Fsub | Fsubp | Fsubr | Fsubrp | Fmul | Fmulp | Fdiv | Fdivp | Fdivr
            | Fdivrp => {
                if i.op0_kind() == OpKind::Memory {
                    break;
                }
                let pop = matches!(m, Faddp | Fsubp | Fsubrp | Fmulp | Fdivp | Fdivrp);
                let dst_st = if i.op_count() == 0 {
                    1
                } else {
                    let Some(idx) = x87_st_idx(i.op0_register()) else {
                        break;
                    };
                    idx
                };
                let src_st = if i.op_count() >= 2 {
                    let Some(idx) = x87_st_idx(i.op1_register()) else {
                        break;
                    };
                    idx
                } else {
                    0
                };
                if (dst_st as usize) >= depth || (src_st as usize) >= depth {
                    break;
                }
                if pop && (depth < 2 || dst_st != 1 || src_st != 0) {
                    break;
                }
                needs_rm = true;
                saw_fp = true;
                if pop {
                    depth -= 1;
                }
            }
            Fstp => {
                if i.op0_kind() != OpKind::Memory || depth != 1 {
                    break;
                }
                let sz = i.memory_size().size();
                if sz != 4 && sz != 8 {
                    break;
                }
                if sz == 4 {
                    needs_rm = true;
                }
                if step >= 1 {
                    end_step = Some(step + 1);
                }
                break;
            }
            _ => break,
        }
    }
    let Some(consumed) = end_step else {
        return 0;
    };

    stack = [0u32; 2];
    depth = 0;
    let mut rm_active = false;

    for step in 0..consumed {
        let i = &insns[k + step];
        let m = i.mnemonic();
        if step == lead_loads && needs_rm && !rm_active {
            a.ldr_uimm(T2, 17, off::FPU_CW, 16);
            a.bits(T2, T2, 10, 2);
            a.ldr_uimm(T3, 17, off::MXCSR, 32);
            a.emit(0x4a40_352a); // eor w10, w9, w10, lsr #13
            a.bits(T3, T3, 0, 2);
            let skip_set = a.cbz(T3, 32);
            a.emit(0xd53b_4400 | T0); // mrs x6, fpcr
            a.mov(T1, T0);
            a.insert(T1, T2, 22, 2);
            a.emit(0xd51b_4400 | T1); // msr fpcr, x7
            a.patch(skip_set);
            rm_active = true;
        }
        match m {
            Fld => {
                let reg = alloc_reg(&stack, depth);
                if i.op0_kind() == OpKind::Memory {
                    let sz = i.memory_size().size();
                    let addr = mem_addr(a, i, (sz * 8) as u32, EmitCtx { ea: EaCache::None, ..ctx });
                    emit_vload(a, reg, addr, (sz * 8) as u32, is_ordered_mem(i, ctx), ctx);
                    if sz == 4 {
                        a.emit(0x1e22_c000 | (reg << 5) | reg);
                    }
                } else {
                    let st_i = x87_st_idx(i.op0_register()).unwrap() as usize;
                    let src = stack[depth - 1 - st_i];
                    a.emit(0x1e60_4000 | (src << 5) | reg);
                }
                stack[depth] = reg;
                depth += 1;
            }
            Fldz | Fld1 => {
                let reg = alloc_reg(&stack, depth);
                if m == Fldz {
                    a.emit(0x9e67_03e0 | reg);
                } else {
                    a.emit(0x1e6e_1000 | reg);
                }
                stack[depth] = reg;
                depth += 1;
            }
            Fchs | Fabs | Fsqrt => {
                let top = stack[depth - 1];
                let opc = match m {
                    Fchs => 0x1e61_4000,
                    Fabs => 0x1e60_c000,
                    Fsqrt => 0x1e61_c000,
                    _ => unreachable!(),
                };
                a.emit(opc | (top << 5) | top);
            }
            Fxch => {
                let st_i = if i.op_count() == 0 {
                    1
                } else if i.op_count() >= 2 {
                    x87_st_idx(i.op1_register()).unwrap()
                } else {
                    x87_st_idx(i.op0_register()).unwrap()
                };
                if st_i == 1 {
                    stack.swap(0, 1);
                }
            }
            Fadd | Faddp | Fsub | Fsubp | Fsubr | Fsubrp | Fmul | Fmulp | Fdiv | Fdivp | Fdivr
            | Fdivrp => {
                let pop = matches!(m, Faddp | Fsubp | Fsubrp | Fmulp | Fdivp | Fdivrp);
                let is_rev = matches!(m, Fsubr | Fsubrp | Fdivr | Fdivrp);
                let dst_st = if i.op_count() == 0 {
                    1
                } else {
                    x87_st_idx(i.op0_register()).unwrap()
                } as usize;
                let src_st = if i.op_count() >= 2 {
                    x87_st_idx(i.op1_register()).unwrap()
                } else {
                    0
                } as usize;
                let d_reg = stack[depth - 1 - dst_st];
                let s_reg = stack[depth - 1 - src_st];
                let (rn, rm) = if is_rev { (s_reg, d_reg) } else { (d_reg, s_reg) };
                let opc = match m {
                    Fadd | Faddp => 0x1e60_2800u32,
                    Fsub | Fsubp | Fsubr | Fsubrp => 0x1e60_3800,
                    Fmul | Fmulp => 0x1e60_0800,
                    Fdiv | Fdivp | Fdivr | Fdivrp => 0x1e60_1800,
                    _ => unreachable!(),
                };
                a.emit(opc | (rm << 16) | (rn << 5) | d_reg);
                if pop {
                    depth -= 1;
                }
            }
            Fstp => {
                let sz = i.memory_size().size();
                let top = stack[0];
                if sz == 4 {
                    a.emit(0x1e62_4000 | (top << 5) | top);
                }
                if rm_active {
                    let skip_restore = a.cbz(T3, 32);
                    a.emit(0xd51b_4400 | T0);
                    a.patch(skip_restore);
                    rm_active = false;
                }
                let addr = mem_addr(a, i, (sz * 8) as u32, EmitCtx { ea: EaCache::None, ..ctx });
                emit_vstore(a, top, addr, (sz * 8) as u32, is_ordered_mem(i, ctx), ctx);
            }
            _ => unreachable!(),
        }
    }
    if rm_active {
        let skip_restore = a.cbz(T3, 32);
        a.emit(0xd51b_4400 | T0);
        a.patch(skip_restore);
    }
    consumed
}
