//! Legacy scalar sums and products can consume arbitrary bits transferred
//! from MMX. ARM's FZ combines two independent MXCSR controls and its FPSR
//! does not record denormal inputs when gradual underflow is enabled.
use super::*;

pub(super) fn exact(s: &mut GuestState, m: Mnemonic, lo: u64, hi: u64) {
    let wide = matches!(m, Addsd | Subsd | Mulsd);
    let width = if wide { 64 } else { 32 };
    let fraction = if wide { 52 } else { 23 };
    let mut f = Mode::new(if wide { 0x027f } else { 0x007f });
    f.rc = (s.mxcsr >> 13) as u16 & 3;
    let input = |f: &mut Mode, raw| {
        let sign = 1u64 << (width - 1);
        if s.mxcsr & 0x40 != 0 && raw & !sign < 1 << fraction {
            f.operand(raw & sign, width)
        } else {
            f.operand(raw, width)
        }
    };
    let a = input(&mut f, lo);
    let b = input(&mut f, hi);
    let mut bits = if matches!(m, Mulss | Mulsd) {
        f.scalar_product(a, b, width)
    } else {
        let mut result = f.add(a, b, matches!(m, Subss | Subsd));
        // SSE selects the destination NaN, even when the other payload is
        // larger. The arithmetic above still records either signalling input.
        if a.nan() && b.nan() {
            result = Ext(a.0 | (1 << 62), a.1);
        }
        // Unlike an x87 store, SSE preserves the operand flag.
        let denormal = f.flags & DE;
        let bits = f.store(result, width);
        f.flags |= denormal;
        bits
    };
    let sign = 1u64 << (width - 1);
    // A tiny product may round up to the smallest normal. FTZ still
    // flushes it when the guest would signal underflow. Conversely,
    // an exact subnormal must be flushed even without a prior UE.
    if s.mxcsr & 0x8000 != 0 && (f.flags & UE != 0 || (1..1 << fraction).contains(&(bits & !sign)))
    {
        bits &= sign;
        f.flags |= UE | PE;
    }
    s.mxcsr |= u32::from(f.flags & 63);
    s.x87_result = [bits, 0];
}

#[derive(Clone, Copy)]
struct Pair {
    regs: [u32; 3],
    second: Mnemonic,
    square: bool,
}

// The two highest exponent bits differ in the middle half of the
// exponent range. These sums cannot overflow. Even subtraction
// of adjacent inputs has spacing at least 2^(64-1) least subnormals for
// single, or 2^(512-1) for double. The smallest possible product is
// 2^-126 or 2^-1022. Overflow follows the configured rounding mode.
// Neither DAZ nor FTZ matters here.
#[derive(Clone, Copy)]
pub(in crate::v2) struct ScalarMiss {
    branch: usize,
    m: Mnemonic,
    dst: u32,
    resume: usize,
    check: Option<usize>,
    pair: Option<Pair>,
    same: bool,
}

pub(in crate::v2) enum ScalarSource {
    Vector(u32),
    // The memory load has already supplied the bits in T2. Keep them
    // there for both the exponent test and the exact arithmetic helper.
    Loaded,
}

pub(in crate::v2) fn scalar_binary(
    a: &mut Asm,
    misses: &mut alloc::vec::Vec<ScalarMiss>,
    m: Mnemonic,
    dst: u32,
    lhs: u32,
    source: ScalarSource,
) {
    let wide = matches!(m, Addsd | Subsd | Mulsd);
    let mov = if wide { 0x9e660000 } else { 0x1e260000 };
    let bit = if wide { 62 } else { 30 };
    a.emit(mov | lhs << 5 | T1);
    let rhs = match source {
        ScalarSource::Vector(rhs) => {
            if lhs != rhs {
                a.emit(mov | rhs << 5 | T2);
            }
            rhs
        }
        ScalarSource::Loaded => {
            a.emit((if wide { 0x9e670000 } else { 0x1e270000 }) | T2 << 5 | 15);
            15
        }
    };
    a.op(0xca000400, T0, T1, T1); // eor x6,x7,x7,lsl #1
    if lhs != rhs {
        a.op(0xca000400, T3, T2, T2);
    }
    // Test independently so a late memory source need not hold up both
    // guards. Keep the raw bits available even if the output aliases them.
    let branch = a.tbz(T0, bit);
    if lhs != rhs {
        a.tbz(T3, bit);
    }
    let op = match m {
        Mulss | Mulsd => 0x1e200800,
        Subsd | Subss => 0x1e203800,
        _ => 0x1e202800,
    };
    a.emit(op | u32::from(wide) << 22 | rhs << 16 | lhs << 5 | dst);
    misses.push(ScalarMiss {
        branch,
        m,
        dst,
        resume: a.pos(),
        check: None,
        pair: None,
        same: lhs == rhs,
    });
}

// For two dependent sums, the three inputs in the middle exponent
// range are all multiples of the same normal spacing. Both rounded
// results stay on that grid, with plenty of room for two carries.
pub(in crate::v2) fn scalar_pair(
    a: &mut Asm,
    misses: &mut alloc::vec::Vec<ScalarMiss>,
    seq: &[I],
    ctx: EmitCtx,
    can_fuse: impl Fn(usize) -> bool,
) -> Option<usize> {
    let first = &seq[0];
    let d = first.op0_register();
    let wide = matches!(first.mnemonic(), Addsd | Subsd | Mulsd);
    let square = matches!(first.mnemonic(), Mulss | Mulsd);
    let prefix = usize::from(square);
    let last = prefix + 1;
    if seq.len() <= last || (square && first.op1_register() != d) {
        return None;
    }
    for i in &seq[prefix..=last] {
        if i.op1_kind() != OpKind::Register
            || i.op0_register() != d
            || !matches!(
                (wide, i.mnemonic()),
                (true, Addsd | Subsd) | (false, Addss | Subss)
            )
        {
            return None;
        }
    }
    if !(1..=last).all(can_fuse) {
        return None;
    }
    let m = seq[prefix].mnemonic();
    let second = seq[last].mnemonic();
    let host = |r| emit::xmm_host(r, ctx.xmm_remap);
    let acc = host(d)?;
    let b = host(seq[prefix].op1_register())?;
    let c = host(seq[last].op1_register())?;
    let regs = [acc, b, c];
    let mov = if wide { 0x9e660000 } else { 0x1e260000 };
    let temps = [T0, T1, T2];
    let unique = |i: usize| !regs[..i].contains(&regs[i]);
    for i in (0..3).filter(|&i| unique(i)) {
        a.emit(mov | regs[i] << 5 | temps[i]);
    }
    for i in (0..3).filter(|&i| unique(i)) {
        let t = temps[i];
        a.op(0xca000400, t, t, t);
    }
    let bit = if wide { 62 } else { 30 };
    let branch = a.pos();
    for i in (0..3).filter(|&i| unique(i)) {
        a.tbz(temps[i], bit);
    }
    if square {
        // Exponent prefixes 011 and 100 keep the *rounded product*
        // normal with room for both additions. Guard before FMUL so
        // an input flushed by DAZ cannot leave spurious FPSR flags.
        a.tbnz(T0, bit - 1);
    }
    let clobber = if wide {
        ctx.xmm_hi64_clobber_ok
    } else {
        ctx.xmm_hi96_clobber_ok
    };
    let dst = if clobber & (1 << d.number()) != 0 {
        acc
    } else {
        14
    };
    let mut lhs = acc;
    if square {
        a.emit(0x1e200800 | u32::from(wide) << 22 | acc << 16 | acc << 5 | dst);
        lhs = dst;
    }
    for (op, source) in [(m, b), (second, c)] {
        let rhs = if source == acc { lhs } else { source };
        let sub = u32::from(matches!(op, Subss | Subsd));
        a.emit(0x1e202800 | u32::from(wide) << 22 | sub << 12 | rhs << 16 | lhs << 5 | dst);
        lhs = dst;
    }
    misses.push(ScalarMiss {
        branch,
        m,
        dst,
        resume: a.pos(),
        check: None,
        same: false,
        pair: Some(Pair {
            second,
            regs,
            square,
        }),
    });
    if dst != acc {
        a.emit((if wide { 0x6e080400 } else { 0x6e040400 }) | dst << 5 | acc);
    }
    Some(last)
}

impl ScalarMiss {
    // Fast sums and products cannot produce NaNs.
    // Only the helper can produce a NaN. Delay the speculative window's
    // check when it covers exactly this result and no write follows it.
    pub(in crate::v2) fn defer_nan(
        &mut self,
        pos: usize,
        k: usize,
        end: crate::v2::SpecFpEnd,
        remap: [u8; 2],
    ) -> bool {
        let (mask, other) = if matches!(self.m, Addsd | Subsd | Mulsd) {
            (end.chk_s64, end.chk_s32)
        } else {
            (end.chk_s32, end.chk_s64)
        };
        if self.resume != pos
            || !mask.is_power_of_two()
            || other | end.chk_p2d | end.chk_p4s != 0
            || emit::xmm_host_num(mask.trailing_zeros() as usize, remap) != Some(self.dst)
        {
            return false;
        }
        self.check = Some(k);
        true
    }

    pub(in crate::v2) fn emit(self, a: &mut Asm, check_nan: impl FnOnce(&mut Asm, usize)) {
        let Self {
            branch,
            m,
            dst,
            resume,
            check,
            pair,
            same,
        } = self;
        let wide = matches!(m, Addsd | Subsd | Mulsd);
        let arithmetic = resume - 1 - pair.map_or(0, |p| 1 + usize::from(p.square));
        for at in branch..arithmetic {
            if a.pos() - at >= 8192 {
                // Beyond TBZ range. The secondary check accepts the full
                // fast set as well, so a longer unconditional B is safe.
                a.code[at] = 0x14000000;
            }
            a.patch(at);
        }
        // Allow either sign of zero alongside another zero or a proven
        // normal. Rejoin at the arithmetic to get the guest zero sign.
        let mov = if wide { 0x9e660000 } else { 0x1e260000 };
        if let Some(Pair {
            regs: [x, y, z], ..
        }) = pair
        {
            for (v, t) in [(x, T1), (y, T2), (z, T3)] {
                a.emit(mov | v << 5 | t);
            }
        }
        let square = pair.is_some_and(|p| p.square);
        let mut slow = [0; 3];
        let inputs = if same {
            1
        } else if pair.is_some() {
            3
        } else {
            2
        };
        let slow = &mut slow[..inputs];
        for (slot, raw) in slow.iter_mut().zip([T1, T2, T3]) {
            a.op(0xca000400, T0, raw, raw);
            let bit = if wide { 62 } else { 30 };
            let normal = a.tbnz(T0, bit);
            a.shl(T0, raw, 1);
            *slot = a.cbnz(T0, if wide { 64 } else { 32 });
            a.patch(normal);
        }
        let outside = square.then(|| {
            a.op(0xca000400, T0, T1, T1);
            a.tbnz(T0, if wide { 61 } else { 29 })
        });
        let retry = a.b_uncond();
        a.target(retry, arithmetic);
        for &site in slow.iter() {
            a.patch(site);
        }
        if let Some(site) = outside {
            a.patch(site);
        }
        a.emit(0xd53b4206); // mrs x6,nzcv
        a.str_pre(T0, 31, -16, 64);
        if let Some(Pair {
            regs: [acc, b, c],
            second,
            square,
        }) = pair
        {
            let next = |a: &mut Asm, source| {
                a.mov(T1, T0);
                if source == acc {
                    a.mov(T2, T0);
                } else {
                    a.emit(mov | source << 5 | T2);
                }
            };
            if square {
                a.mov(T2, T1);
                call(a, (if wide { Mulsd } else { Mulss }) as u64);
                next(a, b);
            }
            call(a, m as u64);
            next(a, c);
            call(a, second as u64);
        } else {
            if same {
                a.mov(T2, T1);
            }
            call(a, m as u64);
        }
        a.emit((if wide { 0x9e670000 } else { 0x1e270000 }) | T0 << 5 | dst);
        a.ldr_post(T0, 31, 16, 64);
        a.emit(0xd51b4206); // msr nzcv,x6
        if let Some(k) = check {
            check_nan(a, k);
        }
        let done = a.b_uncond();
        a.target(done, resume);
    }
}
