mod image;
mod mmx;
mod scalar;
pub use image::x87_store_probe;
pub(crate) use mmx::handles_mmx;
pub(super) use scalar::{ScalarMiss, ScalarSource, scalar_binary, scalar_pair};
mod window;
pub(super) use window::{grid_loop, indexed, window};
mod number;
#[cfg(all(test, target_arch = "x86_64"))]
mod tests;
use super::emit::{self, EA, EaCache, EmitCtx, T0, T1, T2, T3};
use hex_spell::arm64::{Asm, DMB, DMB_LD};
use hex_state::{GuestState, lazy_flags, offsets as off};
use iced_x86::{
    Instruction as I,
    Mnemonic::{self, *},
    OpKind,
};
use number::*;

pub(crate) fn handles(m: Mnemonic) -> bool {
    matches!(
        m,
        Wait | Fnop
            | Fninit
            | Fnclex
            | Fnstcw
            | Fnstsw
            | Fneni
            | Fndisi
            | Fnsetpm
            | Fstpnce
            | Ffree
            | Fincstp
            | Fdecstp
            | Fldcw
            | Fxsave
            | Fxsave64
            | Fxrstor
            | Fxrstor64
            | Fnsave
            | Fnstenv
            | Fldenv
            | Frstor
            | Fbld
            | Fbstp
            | Fprem
            | Fprem1
            | Fscale
            | Fxtract
            | Fxam
            | Ffreep
            | Emms
            | Fld
            | Fild
            | Fst
            | Fstp
            | Fist
            | Fistp
            | Fisttp
            | Fld1
            | Fldz
            | Fldpi
            | Fldln2
            | Fldlg2
            | Fldl2t
            | Fldl2e
            | Fadd
            | Faddp
            | Fiadd
            | Fsub
            | Fsubp
            | Fsubr
            | Fsubrp
            | Fisub
            | Fisubr
            | Fmul
            | Fmulp
            | Fimul
            | Fdiv
            | Fdivp
            | Fdivr
            | Fdivrp
            | Fidiv
            | Fidivr
            | Fpatan
            | Fyl2x
            | Fyl2xp1
            | F2xm1
            | Fsin
            | Fcos
            | Fsincos
            | Fptan
            | Fsqrt
            | Frndint
            | Fchs
            | Fabs
            | Fxch
            | Ficom
            | Ficomp
            | Fcom
            | Fcomp
            | Fcompp
            | Fucom
            | Fucomp
            | Fucompp
            | Fcomi
            | Fcomip
            | Fucomi
            | Fucomip
            | Ftst
            | Fcmovb
            | Fcmove
            | Fcmovbe
            | Fcmovu
            | Fcmovnb
            | Fcmovne
            | Fcmovnbe
            | Fcmovnu
    )
}
pub(crate) fn waits(m: Mnemonic) -> bool {
    handles(m)
        && !matches!(
            m,
            Fninit
                | Fnclex
                | Fnstcw
                | Fnstsw
                | Fnsave
                | Fnstenv
                | Fxsave
                | Fxsave64
                | Fxrstor
                | Fxrstor64
                | Fneni
                | Fndisi
                | Fnsetpm
        )
}

pub(crate) fn records(m: Mnemonic) -> bool {
    waits(m) && !matches!(m, Wait | Fldcw | Fldenv | Frstor | Emms)
}

// The long-mode guest uses CS=0x33. SS=0x2b and DS=0.
// A register-only instruction leaves the previous data address intact.
fn record(a: &mut Asm, i: &I, ctx: EmitCtx, op: u16) {
    emit::emit_const_anchor(a, T2, i.ip(), ctx.img_anchor);
    a.str_uimm(T2, 17, off::X87_IP, 64);
    let memory = i.op0_kind() == OpKind::Memory;
    if memory {
        a.str_uimm(EA, 17, off::X87_DP, 64);
    }
    let ds = if memory && i.memory_segment() == iced_x86::Register::SS {
        0x2b
    } else {
        0
    };
    a.imm(T2, (ds << 32) | (0x33 << 16) | u64::from(op));
    a.str_uimm(T2, 17, off::X87_INFO, if memory { 64 } else { 32 });
}

// A fused window commits the final metadata once. On a guest memory fault
// the compact descriptor identifies the previous instruction and last FLD.
// The live RSP is pinned in x15 and may differ from the frame's saved RSP.
pub fn recover_x87_location(s: &mut GuestState, rip: u64, rsp: u64) {
    let meta = core::mem::take(&mut s.x87_fault);
    if meta != 0 {
        s.x87_ip = rip.wrapping_sub((meta >> 11) & 15);
        s.x87_dp = rsp.wrapping_add((meta >> 15) * 8);
        s.x87_info = (0x2b << 32) | (0x33 << 16) | (meta & 0x7ff);
    }
}

// A point with canonical flags can use the spare fault recipe payload
// for x87 replay. The two pinned scratch operands are read only on a
// fault. The displacement, instruction length and opcode occupy 27 bits.
fn register_recipe(meta: u64, kind: u16) -> hex_state::FlagRecipe {
    debug_assert!(meta < 1 << 27);
    hex_state::FlagRecipe {
        lhs_reg: hex_state::SCRATCH_T0,
        rhs_reg: hex_state::SCRATCH_T1,
        imm: meta as i32 | (i32::from(kind) << 27),
        ..hex_state::FlagRecipe::NONE
    }
}

pub fn capture_x87_fault(
    s: &mut GuestState,
    recipe: hex_state::FlagRecipe,
    insn: u32,
    first: u64,
    second: u64,
) {
    let kind = (recipe.imm as u32 >> 27) as u16;
    let meta = recipe.imm as u64 & ((1 << 27) - 1);
    if recipe != register_recipe(meta, kind) || meta == 0 {
        return;
    }
    // A recipe describes the mapped interval. Accept only the precise
    // guest memory instruction and registers emitted at its beginning.
    let operands = match (kind, insn & 0xffc0_03ff) {
        (FIRST_LOAD, 0xf940_01e7) => [first, 0], // ldr x7,[x15,#disp]
        (0 | MUL | SQUARE | MEM_ADD..=MEM_ROOT, 0xf900_01ec) => [first, second], // str x12,[x15,#disp]
        _ => return,
    };
    s.x87_fault = meta;
    s.x87_replay = kind;
    s.x87_result = operands;
}

// ARM64 UDF with a private immediate. Wine recognises this only at a
// registered v2 instruction boundary with a pending x87 exception.
pub const X87_PENDING_TRAP: u32 = 0x87;
pub const FX_INVALID_TRAP: u32 = 0x88;
pub const SIMD_INVALID_TRAP: u32 = 0x89;
pub const SIMD_INEXACT_TRAP: u32 = 0x8a;

fn check_pending(a: &mut Asm) {
    a.ldr_uimm(T2, 17, off::FPU_SW, 16);
    let clear = a.tbz(T2, 7);
    a.emit(X87_PENDING_TRAP);
    a.patch(clear);
}

fn sync_summary(s: &mut GuestState) {
    s.fpu_sw &= !0x8080;
    if s.fpu_sw & !s.fpu_cw & 0x3f != 0 {
        s.fpu_sw |= 0x8080;
    }
}

fn store(m: Mnemonic) -> bool {
    matches!(m, Fst | Fstp | Fist | Fistp | Fisttp | Fbstp)
}
fn index(s: &GuestState, i: usize) -> usize {
    ((s.fpu_sw >> 11) as usize + i) & 7
}
fn put(s: &mut GuestState, i: usize, x: Ext) {
    s.x87_st[i] = x.0;
    s.x87_se[i] = x.1;
    s.fpu_tw = (s.fpu_tw & !(3 << (2 * i))) | (x.tag() << (2 * i));
}
fn read(s: &GuestState, i: usize, f: &mut Mode) -> Ext {
    if (s.fpu_tw >> (2 * i)) & 3 == 3 {
        f.flags |= 0x41;
        INDEF
    } else {
        Ext(s.x87_st[i], s.x87_se[i])
    }
}
// Read the optional source before testing the destination. On the reference
// CPU a missing source wins over a full push slot and leaves C1 clear.
fn push_fault(s: &GuestState, dest: usize, f: &mut Mode) -> bool {
    if f.flags & 64 != 0 {
        return true;
    }
    if s.fpu_tw >> (2 * dest) & 3 != 3 {
        f.flags = C1 | 64 | IE;
        return true;
    }
    false
}
fn constant(m: Mnemonic, rc: u16) -> Ext {
    // Each entry is the lower neighbour and whether nearest selects the upper.
    let (lo, e, up) = match m {
        Fldpi => (0xc90fdaa22168c234, 0x4000, true),
        Fldln2 => (0xb17217f7d1cf79ab, 0x3ffe, true),
        Fldlg2 => (0x9a209a84fbcff798, 0x3ffd, true),
        Fldl2t => (0xd49a784bcd1b8afe, 0x4000, false),
        Fldl2e => (0xb8aa3b295c17f0bb, 0x3fff, true),
        Fld1 => return Ext(J, 16383),
        _ => return Ext::zero(false),
    };
    Ext(lo + u64::from(rc == 2 || rc == 0 && up), e)
}

// Widths up to 80 fit in seven bits. Reserve the high bit of the call
// descriptor for a two-input expression, with no guest memory in the helper.
const WINDOW: u32 = 1 << 31;
const MUL: u16 = 1;
const SQUARE: u16 = 2;
const FIRST_LOAD: u16 = 4;
const REPEAT_ADD: u16 = 8;

// Disjoint from the flags for the two-push windows. A memory
// arithmetic instruction never writes the second physical stack slot.
const MEM_ADD: u16 = 16;
const MEM_SUB: u16 = 17;
const MEM_MUL: u16 = 18;
const MEM_DIV: u16 = 19;
const MEM_ROOT: u16 = 20;

const LIVE_ADD: u16 = 21;

// Execute one live FADD m64 and learn the increment in units of the
// current register's low bit. A hit must leave the exponent unchanged.
// The load is repeated even if the addend was unchanged last time.
fn live_add(s: &mut GuestState, raw: u64) {
    let before = Ext(s.x87_st[7], s.x87_se[7]);
    let eligible = s.fpu_cw & 0x33f == 0x33f
        && s.fpu_sw & 0x3880 == 0x3800
        && s.fpu_tw >> 14 == 0
        && (1..0x7ffe).contains(&(before.1 & 0x7fff))
        && before.0 & J != 0
        && before.sign() == (raw >> 63 != 0);
    step(s, Fadd as u32 | (64 << 24), raw, 0);
    s.x87_result = [0; 2];
    let exp = ((raw >> 52) & 2047) as i32;
    if !eligible || !(1..2047).contains(&exp) || before.1 != s.x87_se[7] {
        return;
    }
    let delta = s.x87_st[7] - before.0;
    // A tie may change direction when the starting parity changes.
    // Directed rounding and all other fractions translate exactly.
    let gap = i32::from(before.1 & 0x7fff) - 15360 - exp;
    let sig = (raw << 11) | J;
    if s.fpu_cw & 0xc00 == 0 && delta & 1 != 0 && gap == sig.trailing_zeros() as i32 + 1 {
        return;
    }
    s.x87_result = [delta, raw];
}

fn memory_step(s: &mut GuestState, kind: u16, first: u64, second: u64) {
    step(s, LOAD_DOUBLE, first, 0);
    let op = match kind {
        MEM_ADD => Fadd,
        MEM_SUB => Fsub,
        MEM_MUL => Fmul,
        MEM_DIV => Fdiv,
        _ => Fsqrt,
    };
    let width = if op == Fsqrt { 0 } else { 64 << 24 };
    step(s, op as u32 | width, second, 0);
}

// For a masked, empty-stack addition the low 16 bits of the FSTP m64
// descriptor are unused. Return the proof for the next loop iteration
// there. The stack pointer and the guest control word cannot change
// along the local back edge.
const REPEAT_IDENTICAL: u64 = 1;
const REPEAT_TRANSLATE: u64 = 2;
const REPEAT_EVEN: u64 = 3;
const REPEAT_GRID: u64 = 4;

fn repeat_add_proof(s: &GuestState, x: u64, y: u64, square: bool) -> u64 {
    let result = s.x87_result[0];
    let fraction = (1u64 << 52) - 1;
    let ex = (x >> 52) & 2047;
    let ey = (y >> 52) & 2047;
    if square && (s.fpu_cw & 0xc00 != 0 || (x | y) >> 63 != 0) {
        return 0;
    }
    if x == 0 || y == 0 || ex == 2047 || ey == 2047 {
        return 0;
    }
    // A change of k binary64 ulps adds k to the PC=53 input or 2048k
    // to the PC=64 input. Between successive powers of two the spacing
    // is constant. Reject both ends of a binade change, including exact
    // powers of two where the lower neighbour has half the spacing.
    let pc = (s.fpu_cw >> 8) & 3;
    if pc < 2 && result != x {
        return 0;
    }
    // Directed overflow can saturate FSTP to the largest finite double
    // while the register sits in a higher binade. Check both exponents.
    if pc < 2
        || ex == 0
        || (x ^ result) >> 52 != 0
        || u64::from(s.x87_se[7] & 0x7fff) != ex + 15360
        || result & fraction == 0
        || result == x
    {
        return REPEAT_IDENTICAL;
    }
    // For positive sums, nearest-even square then root returns the
    // rounded sum at either PC (see extended_add). Until PE is sticky
    // require at most 26 significant bits so even the square is exact.
    // Fixing 27 low binary64 bits preserves that bound and tie parity.
    if square && s.fpu_sw & PE == 0 {
        return if s.x87_st[7] << 26 == 0 {
            REPEAT_GRID
        } else {
            REPEAT_IDENTICAL
        };
    }
    // In nearest mode a tie changes rounding direction after an odd
    // translation. PC=53 can tie in the addition when the low set bit
    // of Y is half an ulp. PC=64 can tie on the narrowing store, after
    // an addition whose 2048k translation is even at extended precision.
    let m = (y & fraction) | (u64::from(ey != 0) << 52);
    let tie = if pc == 2 {
        ey.max(1) + u64::from(m.trailing_zeros()) + 1 == ex
    } else {
        s.x87_st[7] & 2047 == 1024
    };
    if s.fpu_cw & 0xc00 == 0 && tie {
        REPEAT_EVEN
    } else {
        REPEAT_TRANSLATE
    }
}
const LOAD_DOUBLE: u32 = Fld as u32 | (64 << 24);
const STORE_DOUBLE: u32 = Fstp as u32 | (64 << 24);

// Only the JIT touches guest memory. Stores return the proposed SW and TW
// alongside the payload so a fault cannot pop the stack or commit flags.
#[unsafe(no_mangle)]
extern "C" fn hex_x87_step(s: &mut GuestState, op: u32, lo: u64, hi: u64) {
    if op & WINDOW != 0 {
        s.x87_replay = 0;
        s.x87_result = [0; 2];
        // Execute the regular descriptors under one register save. The
        // final step stages the store and leaves the live pre-store TOP.
        let kind = op as u16;
        if kind == LIVE_ADD {
            live_add(s, lo);
            return;
        }
        if (MEM_ADD..=MEM_ROOT).contains(&kind) {
            memory_step(s, kind, lo, hi);
            step(s, STORE_DOUBLE, 0, 0);
            return;
        }
        let repeat = kind & REPEAT_ADD != 0
            && s.fpu_tw == 0xffff
            && s.fpu_sw & 0x3880 == 0
            && s.fpu_cw & 63 == 63;
        step(s, LOAD_DOUBLE, lo, 0);
        step(s, LOAD_DOUBLE, hi, 0);
        let binary = if kind & MUL != 0 { Fmulp } else { Faddp };
        step(s, binary as u32 | (1 << 16), 0, 0);
        if kind & SQUARE != 0 {
            step(s, Fld as u32, 0, 0);
            step(s, Fmulp as u32 | (1 << 16), 0, 0);
            step(s, Fsqrt as u32, 0, 0);
        }
        step(s, STORE_DOUBLE, 0, 0);
        if repeat && kind & MUL != 0 {
            // Check the staged post-store status, including the first
            // transition to sticky precision. The tail cannot change MXCSR.
            if s.fpu_cw == 0x27f
                && s.mxcsr & 0x6000 == 0
                && (s.x87_result[1] >> 16) as u16 == 0x20
                && (768..1280).contains(&(hi >> 52))
            {
                s.x87_result[1] |= 1;
            }
        } else if repeat {
            s.x87_result[1] |= repeat_add_proof(s, lo, hi, kind & SQUARE != 0);
        }
    } else {
        step(s, op, lo, hi);
    }
}

fn step(s: &mut GuestState, op: u32, lo: u64, hi: u64) {
    let m = Mnemonic::try_from((op & 0xffff) as usize).unwrap();
    let width = op >> 24;
    let idx = |n: u32| index(s, ((op >> n) & 7) as usize);
    let (top, d, b) = (index(s, 0), idx(16), idx(20));
    let mut f = Mode::new(s.fpu_cw);
    let mut sw = s.fpu_sw & !C1;
    let mut pops = 0;
    let mut write = None;
    let mut exchange = None;
    let mut output = None;
    let mut push = false;
    let mem = |f: &mut Mode| match m {
        Fild | Ficom | Ficomp | Fiadd | Fisub | Fisubr | Fimul | Fidiv | Fidivr => {
            Ext::int(((lo << (64 - width)) as i64) >> (64 - width))
        }
        Fbld => {
            let packed = lo as u128 | ((hi as u128 & 255) << 64);
            let mut value = 0i64;
            for shift in (0..18).rev() {
                value = value * 10 + ((packed >> (shift * 4)) & 15) as i64;
            }
            let x = Ext::int(value);
            if hi & 0x8000 != 0 { x.neg() } else { x }
        }
        _ if width == 80 => Ext(lo, hi as u16),
        Fld => f.load(lo, width),
        _ => f.operand(lo, width),
    };
    match m {
        Addss | Addsd | Subss | Subsd | Mulss | Mulsd => {
            scalar::exact(s, m, lo, hi);
            return;
        }
        Cvtpi2ps | Cvtps2pi | Cvttps2pi | Cvtpd2pi | Cvttpd2pi => {
            mmx::exact(s, m, lo, hi, op & (1 << 16) != 0);
            return;
        }
        Fxsave => {
            let mut ftw = 0u64;
            for j in 0..8 {
                if s.fpu_tw >> (j * 2) & 3 != 3 {
                    ftw |= 1 << j;
                }
            }
            s.x87_result = [
                u64::from(s.fpu_cw) | u64::from(s.fpu_sw) << 16 | ftw << 32,
                0,
            ];
            return;
        }
        Fxrstor => {
            s.fpu_cw = (lo as u16 & 0x1f3f) | 0x40;
            s.fpu_sw = (lo >> 16) as u16;
            s.mxcsr = hi as u32;
            s.fpu_tw = 0xffff;
            for j in 0..8 {
                if lo & (1 << (32 + j)) != 0 {
                    let tag = Ext(s.x87_st[j], s.x87_se[j]).tag();
                    s.fpu_tw ^= (3 ^ tag) << (j * 2);
                }
            }
            sync_summary(s);
            return;
        }
        Fldcw => {
            s.fpu_cw = (lo as u16 & 0x1f3f) | 0x40;
            sync_summary(s);
            return;
        }
        Ffree => {
            s.fpu_sw = sw;
            s.fpu_tw |= 3 << (2 * d);
            return;
        }
        Fincstp | Fdecstp => {
            let next = (top + if m == Fincstp { 1 } else { 7 }) & 7;
            s.fpu_sw = (sw & !0x3800) | ((next as u16) << 11);
            return;
        }
        Fbld | Fld | Fild | Fld1 | Fldz | Fldpi | Fldln2 | Fldlg2 | Fldl2t | Fldl2e => {
            push = true;
            let dest = (top + 7) & 7;
            let src = (m == Fld && width == 0).then(|| read(s, d, &mut f));
            let x = if push_fault(s, dest, &mut f) {
                INDEF
            } else if width != 0 {
                mem(&mut f)
            } else if let Some(x) = src {
                x
            } else {
                constant(m, f.rc)
            };
            write = Some((dest, x));
        }
        Fstpnce => {
            // On the reference Ryzen an empty source still pops. It
            // raises no stack fault and leaves the destination untouched.
            if s.fpu_tw >> (2 * top) & 3 != 3 {
                write = Some((d, Ext(s.x87_st[top], s.x87_se[top])));
            }
            pops = 1;
        }
        Fbstp | Fst | Fstp | Fist | Fistp | Fisttp => {
            let x = read(s, top, &mut f);
            if width == 0 {
                write = Some((d, x))
            } else if m == Fbstp {
                let mut v = (f.integer(x, 64) as i64).unsigned_abs();
                if v >= 1_000_000_000_000_000_000 {
                    f.flags = (f.flags & 64) | IE;
                    output = Some((0xc000_0000_0000_0000, 0xffff));
                } else {
                    let mut packed = 0u128;
                    for n in 0..18 {
                        packed |= ((v % 10) as u128) << (4 * n);
                        v /= 10;
                    }
                    output = Some((packed as u64, ((packed >> 64) as u16) | (x.1 & 0x8000)));
                }
            } else if matches!(m, Fist | Fistp | Fisttp) {
                if m == Fisttp {
                    f.rc = 3
                }
                output = Some((f.integer(x, width), 0));
            } else if width == 80 {
                output = Some((x.0, x.1))
            } else {
                output = Some((f.store(x, width), 0))
            }
            pops = usize::from(!matches!(m, Fst | Fist));
        }
        Fldenv | Movq2dq => {
            // For FLDENV and FRSTOR the image only specifies which physical
            // slots are empty. Reclassify after installing any new payloads.
            // MMX instead makes all eight slots occupied, starting at TOP 0.
            let mut tags = 0;
            for j in 0..8 {
                let tag = if m == Fldenv && s.fpu_tw >> (2 * j) & 3 == 3 {
                    3
                } else {
                    Ext(s.x87_st[j], s.x87_se[j]).tag()
                };
                tags |= tag << (2 * j);
            }
            s.fpu_tw = tags;
            if m == Movq2dq {
                s.fpu_sw &= !0x3800;
            }
            return;
        }
        Ffreep => {
            s.fpu_tw |= 3 << (2 * d);
            pops = 1;
        }
        Fxam => {
            let x = Ext(s.x87_st[top], s.x87_se[top]);
            let class = if (s.fpu_tw >> (2 * top)) & 3 == 3 {
                0x4100 | (x.class() & C1)
            } else {
                x.class()
            };
            sw = (sw & !0x4700) | class;
        }
        Fpatan | Fyl2x | Fyl2xp1 => {
            let dest = index(s, 1);
            let x = read(s, top, &mut f);
            let y = read(s, dest, &mut f);
            let z = if f.flags & 64 != 0 {
                INDEF
            } else if m == Fpatan {
                f.atan2(x, y)
            } else {
                f.ylog(x, y, m == Fyl2xp1)
            };
            write = Some((dest, z));
            pops = 1;
        }
        Fprem | Fprem1 | Fscale => {
            let x = read(s, top, &mut f);
            let y = read(s, index(s, 1), &mut f);
            let z = if m == Fscale {
                f.scale(x, y)
            } else {
                let (r, bits) = f.remainder(x, y, m == Fprem1);
                // No quotient is available for a NaN result or a suppressed
                // denormal operation. The Ryzen clears C2 and C1 but keeps
                // C0 and C3, including in the pending exception image.
                if r.nan() || f.flags & !s.fpu_cw & DE != 0 {
                    sw &= !0x400;
                } else {
                    sw = (sw & !0x4700) | bits;
                }
                r
            };
            write = Some((top, z));
        }
        Fxtract => {
            let x = read(s, top, &mut f);
            let dest = (top + 7) & 7;
            let (e, m) = if push_fault(s, dest, &mut f) {
                (INDEF, INDEF)
            } else {
                f.extract(x)
            };
            push = true;
            write = Some((top, e));
            exchange = Some((dest, m));
        }
        Fsin | Fcos | Fsincos | Fptan => {
            let dest = (top + 7) & 7;
            let pair = matches!(m, Fsincos | Fptan);
            sw &= !0x400;
            let x = read(s, top, &mut f);
            let result = if pair && push_fault(s, dest, &mut f) {
                Some((INDEF, Some(INDEF)))
            } else {
                f.trig(m, x)
            };
            if let Some((v, extra)) = result {
                write = Some((top, v));
                if let Some(y) = extra {
                    exchange = Some((dest, y));
                    push = true;
                }
            } else {
                sw |= 0x400;
            }
        }
        Fchs | Fabs | Fsqrt | F2xm1 | Frndint => {
            let x = read(s, top, &mut f);
            let y = match m {
                Fchs => x.neg(),
                Fabs => Ext(x.0, x.1 & 32767),
                Fsqrt => f.sqrt(x),
                F2xm1 => f.exp2m1(x),
                _ => f.integral(x),
            };
            write = Some((top, if f.flags & 64 != 0 { INDEF } else { y }));
        }
        Fxch => {
            write = Some((top, read(s, d, &mut f)));
            exchange = Some((d, read(s, top, &mut f)));
        }
        Fcmovb | Fcmove | Fcmovbe | Fcmovu | Fcmovnb | Fcmovne | Fcmovnbe | Fcmovnu => {
            let mask = match m {
                Fcmovb | Fcmovnb => 1,
                Fcmove | Fcmovne => 64,
                Fcmovbe | Fcmovnbe => 65,
                _ => 4,
            };
            let src = read(s, b, &mut f);
            read(s, top, &mut f);
            if f.flags & 64 != 0 {
                write = Some((top, INDEF))
            } else {
                // The Ryzen preserves C1 for either outcome of a valid move.
                sw |= s.fpu_sw & C1;
                if (s.rflags & mask != 0) != matches!(m, Fcmovnb | Fcmovne | Fcmovnbe | Fcmovnu) {
                    write = Some((top, src))
                }
            }
        }
        Ficom | Ficomp | Fcom | Fcomp | Fcompp | Fucom | Fucomp | Fucompp | Fcomi | Fcomip
        | Fucomi | Fucomip | Ftst => {
            let x = read(s, top, &mut f);
            let y = if m == Ftst {
                Ext::zero(false)
            } else if width != 0 {
                mem(&mut f)
            } else {
                read(s, b, &mut f)
            };
            let quiet = matches!(m, Fucom | Fucomp | Fucompp | Fucomi | Fucomip);
            let bits = match f.cmp(x, y, quiet) {
                None => 0x45,
                Some(core::cmp::Ordering::Less) => 1,
                Some(core::cmp::Ordering::Equal) => 64,
                _ => 0,
            };
            // On the reference Ryzen both forms publish the comparison
            // even when an unmasked exception suppresses the pop.
            if matches!(m, Fcomi | Fcomip | Fucomi | Fucomip) {
                // On the Ryzen profile a comparison into EFLAGS leaves
                // C1 alone unless an empty operand causes stack underflow.
                // This holds even when an unmasked exception blocks a pop.
                if f.flags & 64 == 0 {
                    sw |= s.fpu_sw & C1;
                }
                s.rflags = (s.rflags & !0x8d5) | bits;
            } else {
                sw = (sw & !0x4500) | ((bits as u16) << 8);
            }
            pops = match m {
                Fcompp | Fucompp => 2,
                Ficomp | Fcomp | Fucomp | Fcomip | Fucomip => 1,
                _ => 0,
            };
        }
        _ => {
            let mut x = read(s, d, &mut f);
            let mut y = if width != 0 {
                mem(&mut f)
            } else {
                read(s, b, &mut f)
            };
            if matches!(m, Fsubr | Fsubrp | Fisubr | Fdivr | Fdivrp | Fidivr) {
                core::mem::swap(&mut x, &mut y)
            }
            let z = match m {
                Fadd | Faddp | Fiadd => f.add(x, y, false),
                Fsub | Fsubp | Fsubr | Fsubrp | Fisub | Fisubr => f.add(x, y, true),
                Fmul | Fmulp | Fimul => f.mul(x, y),
                _ => f.div(x, y),
            };
            write = Some((d, if f.flags & 64 != 0 { INDEF } else { z }));
            pops = usize::from(matches!(m, Faddp | Fsubp | Fsubrp | Fmulp | Fdivp | Fdivrp));
        }
    }
    let unmasked = f.flags & !s.fpu_cw & 0x3f;
    if unmasked != 0 {
        // Precision traps complete. Arithmetic overflow and underflow
        // produce a wrapped register result, but suppress a narrowing
        // memory store. FLD of a denormal still pushes the converted value.
        let suppress = unmasked & (IE | ZE) != 0
            || (unmasked & DE != 0 && m != Fld)
            || (unmasked & (OE | UE) != 0 && output.is_some());
        if suppress {
            let flags = if unmasked & DE != 0 && unmasked & IE == 0 {
                DE
            } else if unmasked & (OE | UE) != 0 {
                f.flags & !(C1 | PE)
            } else {
                f.flags
            };
            // Keep the instruction's condition codes even when it cannot
            // write the destination or pop. This includes clearing C2 for
            // a trigonometric stack fault and retaining comparison flags.
            let status = sw | flags | 0x8080;
            if output.is_some() {
                // A write fault takes priority over this new exception.
                // Stage SW and the unchanged tags until the probe succeeds.
                s.x87_result = [
                    0,
                    1 << 63 | u64::from(status) << 16 | u64::from(s.fpu_tw) << 32,
                ];
            } else {
                s.fpu_sw = status;
            }
            return;
        }
        sw |= 0x8080;
    }
    for (i, x) in [write, exchange].into_iter().flatten() {
        put(s, i, x)
    }
    let mut tw = s.fpu_tw;
    for n in 0..pops {
        tw |= 3 << (((top + n) & 7) * 2)
    }
    let new_top = (top + pops + 8 - usize::from(push)) & 7;
    sw = (sw & !0x3800) | ((new_top as u16) << 11) | f.flags;
    if let Some((v, h)) = output {
        s.x87_result = [v, h as u64 | ((sw as u64) << 16) | ((tw as u64) << 32)];
    } else {
        s.fpu_sw = sw;
        s.fpu_tw = tw;
    }
}
fn descriptor(i: &I) -> u64 {
    let m = i.mnemonic();
    let width = if i.op0_kind() == OpKind::Memory {
        i.memory_size().size() * 8
    } else {
        0
    };
    let mut d = if i.op0_register().is_st() {
        i.op0_register().number()
    } else {
        0
    };
    let mut b = if i.op1_register().is_st() {
        i.op1_register().number()
    } else {
        0
    };
    if matches!(m, Fcom | Fcomp | Fucom | Fucomp | Fcompp | Fucompp | Fxch) {
        if i.op_count() == 0 {
            d = 1
        }
        if i.op_count() < 2 { b = d } else { d = b }
    }
    (m as usize | d << 16 | b << 20 | width << 24) as u64
}
fn call(a: &mut Asm, op: u64) {
    a.imm(T0, op);
    a.stur(30, 16, lazy_flags::LR_TMP_OFF, 64);
    a.ldur(T3, 16, lazy_flags::EXIT_FN_OFF, 64);
    a.sub_imm(T3, T3, 4, false, 64, false);
    a.emit(0xd63f0140); // blr x10, private trampoline adjacent to hex_v2_exit
    a.ldur(30, 16, lazy_flags::LR_TMP_OFF, 64);
}
// Compare two finite register operands without narrowing either significand.
// Legacy and FX restores and MMX transitions classify the physical payloads.
// A high tag bit therefore excludes both empty and special operands. Leave
// their exceptions and unordered results to the existing binary80 helper.
fn compare_register(a: &mut Asm, desc: u64) {
    use hex_spell::arm64::{NE, ZR};

    let rhs = ((desc >> 20) & 7) as u32;
    // T2 still contains SW from check_pending. Rotate two copies of the
    // physical tag word so ST(i) is always represented by bits 2i..2i+1.
    a.bits(T0, T2, 11, 3);
    a.ldr_uimm(T1, 17, off::FPU_TW, 16);
    a.add(T3, T0, T0);
    a.insert(T1, T1, 16, 16);
    a.op(0x1ac02c00, T1, T1, T3); // ror w7,w7,w10
    let first = a.tbnz(T1, 1);
    let second = a.tbnz(T1, 2 * rhs + 1);
    a.add_imm(T1, T0, rhs, false, 64, false);
    a.bits(T1, T1, 0, 3);
    a.add_imm(EA, 17, off::X87_ST as u32, false, 64, false);
    a.ldr_reg(T2, EA, T0, 64, 3, true);
    a.ldr_reg(T3, EA, T1, 64, 3, true);
    a.add_imm(EA, EA, 64, false, 64, false);
    a.ldr_reg(T0, EA, T0, 16, 3, true);
    a.ldr_reg(T1, EA, T1, 16, 3, true);

    // Map both zeros to (0x8000,0). Positive numbers follow in magnitude
    // order. Negative numbers precede zero in reverse magnitude order.
    for (se, mantissa) in [(T0, T2), (T1, T3)] {
        let positive = a.tbz(se, 15);
        a.zero(mantissa);
        a.emit(0x9a800000 | ZR << 16 | NE << 12 | se << 5 | se); // csel se,se,xzr,ne
        let zero = a.branch(NE ^ 1);
        a.emit(0x52003800 | se << 5 | se); // eor wSE,wSE,#0x7fff
        a.op(0xaa200000, mantissa, ZR, mantissa); // mvn
        a.patch(zero);
        a.patch(positive);
        a.emit(0x52110000 | se << 5 | se); // eor wSE,wSE,#0x8000
    }
    a.cmp(T0, T1);
    let distinct = a.branch(NE);
    a.cmp(T2, T3);
    a.patch(distinct);
    a.emit(0x9a9f27e0 | T0); // cset x6,lo
    a.emit(0x9a9f17e0 | T1); // cset x7,eq
    a.ldr_uimm(T2, 17, off::FPU_SW, 16);
    a.insert(T2, T0, 8, 3); // C0, clear C1/C2
    a.insert(T2, T1, 14, 1); // C3
    a.str_uimm(T2, 17, off::FPU_SW, 16);
    let done = a.b_uncond();
    a.patch(first);
    a.patch(second);
    call(a, desc);
    a.patch(done);
}

fn apply_control(a: &mut Asm) {
    // The pending check and the guest load have both succeeded.
    // Commit CW with the new ES/B summary. Changing the mask can
    // expose previously sticky exceptions at the next wait.
    a.imm(T2, 0x1f3f);
    a.and(T1, T1, T2);
    a.imm(T2, 0x40);
    a.or(T1, T1, T2);
    a.ldr_uimm(T2, 17, off::FPU_SW, 16);
    a.imm(T3, 0x7f7f);
    a.and(T2, T2, T3);
    a.op(0x8a200000, T3, T2, T1); // bic
    a.bits(T3, T3, 0, 6);
    let clear = a.cbz(T3, 32);
    a.imm(T3, 0x8080);
    a.or(T2, T2, T3);
    a.patch(clear);
    a.insert(T1, T2, 16, 16);
    a.str_uimm(T1, 17, off::FPU_CW, 32);
}

pub(super) fn single(a: &mut Asm, i: &I, ctx: EmitCtx, op: u16) {
    let ctx = EmitCtx {
        ea: EaCache::None,
        ea_extra_ok: false,
        ..ctx
    };
    let m = i.mnemonic();
    if handles_mmx(i) {
        return mmx::execute(a, i, ctx);
    }
    if waits(m) {
        check_pending(a);
    }
    if m == Emms {
        a.ldr_uimm(T1, 17, off::FPU_SW, 16);
        a.insert(T1, hex_spell::arm64::ZR, 11, 3);
        a.imm(T2, 0xffff0000);
        a.or(T1, T1, T2);
        a.stur(T1, 17, off::FPU_SW as i32, 32);
        return;
    }
    if m == Fninit {
        image::reset(a);
        return;
    }
    if m == Fnclex {
        a.ldr_uimm(T1, 17, off::FPU_SW, 16);
        // Avoid an unnecessary store and a dependency on the next status
        // read when there are no exceptions to clear. LDRH zero-extends.
        a.emit(0x7211601f | T1 << 5); // tst w7,#0xffff80ff
        let clear = a.branch(hex_spell::arm64::EQ);
        a.emit(0x12181800 | T1 << 5 | T1); // and w7,w7,#0x7f00 (TOP and C0..C3)
        a.str_uimm(T1, 17, off::FPU_SW, 16);
        a.patch(clear);
        return;
    }
    if m == Fnstsw && i.op0_kind() == OpKind::Register {
        a.ldr_uimm(T1, 17, off::FPU_SW, 16);
        a.insert(emit::gpr(i.op0_register()), T1, 0, 16);
        return;
    }
    if m == Fnop {
        record(a, i, ctx, op);
        return;
    }
    // These legacy controls do not wait, update FIP/FOP or clear
    // pending status. FSTPNCE instead waits and keeps its own opcode.
    if matches!(m, Wait | Fneni | Fndisi | Fnsetpm) {
        return;
    }
    if matches!(m, Fxsave | Fxsave64 | Fxrstor | Fxrstor64) {
        return image::fx(a, i, ctx);
    }
    if matches!(m, Fnsave | Frstor | Fnstenv | Fldenv) {
        return image::transfer(a, i, ctx);
    }
    // iced also reports C0..C3 in its flags masks. Those bits live in
    // FPU_SW and never depend on the deferred integer flags.
    if (i.rflags_read() | i.rflags_written()) & crate::liveness::ALL != 0 {
        emit::emit_flush_lazy(a)
    }
    let memory = i.op0_kind() == OpKind::Memory;
    let ordered = emit::is_ordered_mem(i, ctx);
    let w = (i.memory_size().size() * 8) as u32;
    if memory {
        let addr = emit::mem_addr(a, i, 64, ctx);
        let direct = matches!(m, Fnstcw | Fnstsw);
        let word = if m == Fnstcw {
            off::FPU_CW
        } else {
            off::FPU_SW
        };
        if direct && !ordered && image::direct_word(a, ctx, addr, word) {
            return;
        }
        let base = emit::addr_to_reg(a, addr, 64);
        if base != EA {
            a.mov(EA, base)
        }
        if direct {
            if ordered {
                a.emit(DMB)
            }
            image::store_word(a, ctx, word);
            return;
        }
        if !store(m) {
            if w == 80 {
                a.ldr_uimm(T1, EA, 0, 64);
                a.ldr_uimm(T2, EA, 8, 16);
                if ordered {
                    a.emit(DMB_LD)
                }
            } else {
                emit::emit_load(a, T1, emit::Addr::Base(EA), w, ordered, ctx)
            }
        }
    }
    if m == Fldcw {
        apply_control(a);
        return;
    }
    if !memory && matches!(m, Fcom | Fucom) {
        compare_register(a, descriptor(i));
    } else {
        call(a, descriptor(i));
    }
    if memory && store(m) {
        if ordered {
            a.emit(DMB)
        }
        image::probe_scalar(a, ctx, w / 8);
        let suppressed = a.tbnz(T1, 63);
        if w == 80 {
            a.str_uimm(T0, EA, 0, 64);
            a.str_uimm(T1, EA, 8, 16);
        } else {
            a.str_uimm(T0, EA, 0, w)
        }
        a.patch(suppressed);
        a.bits(T1, T1, 16, 32);
        a.stur(T1, 17, off::FPU_SW as i32, 32);
    }
    if records(m) {
        record(a, i, ctx, op);
    }
}

/// Complete the register-only portion of a faulted window from captured
/// operands. No guest address is touched during exception delivery.
pub fn recover_x87(s: &mut GuestState) {
    let [first, second] = s.x87_result;
    s.x87_result = [0; 2];
    let kind = core::mem::take(&mut s.x87_replay);
    if kind == FIRST_LOAD {
        // This load may be zero, a signalling NaN or a stack overflow.
        step(s, LOAD_DOUBLE, first, 0);
        s.x87_result = [0; 2];
        return;
    }
    if (MEM_ADD..=MEM_ROOT).contains(&kind) {
        memory_step(s, kind, first, second);
        return;
    }
    if first == 0 {
        return;
    }
    let mut mode = Mode::new(s.fpu_cw);
    let a = mode.load(first, 64);
    let x = if second != 0 {
        let b = mode.load(second, 64);
        put(s, 6, b);
        s.fpu_tw |= 3 << 12;
        if kind & MUL != 0 {
            mode.mul(a, b)
        } else {
            mode.add(a, b, false)
        }
    } else {
        a
    };
    let x = if kind & SQUARE != 0 {
        put(s, 6, x);
        s.fpu_tw |= 3 << 12;
        let product = mode.mul(x, x);
        mode.flags &= !C1;
        mode.sqrt(product)
    } else {
        x
    };
    put(s, 7, x);
    s.fpu_sw = (s.fpu_sw & !C1) | (7 << 11) | mode.flags;
}
