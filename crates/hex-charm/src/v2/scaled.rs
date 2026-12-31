//! Batch successive, independent binary64 scaled additions after one ordinary
//! trip has established access to both pages. The original loop handles tails,
//! page transitions and exceptional values, including precise guest faults.
//!
//! This uses the same single-thread and stable ordinary memory assumptions
//! as the scalar translator. All accesses stay within the two previously
//! accessed 4 KiB regions. Never enter from a branch into the loop body.
use super::{Asm, Trace, ZR, emit::gpr};
use hex_spell::arm64::{HI, HS, LO, NE};
use hex_state::offsets as off;
use iced_x86::{Instruction, Mnemonic::*, OpKind, Register};

const LANES: u32 = 6;
const BYTES: u32 = LANES * 8;

pub(super) struct Scaled {
    idx: u32,
    factor: u32,
    acc: u32,
    last: u32,
    next: [(u32, i64); 2],
}

fn immediate(i: &Instruction) -> Option<u32> {
    match i.op1_kind() {
        OpKind::Immediate8to64 | OpKind::Immediate32to64 => u32::try_from(i.immediate(1)).ok(),
        _ => None,
    }
}

// Recognise a counted loop of y[i] = x[i] * factor + y[i]. The caller
// supplies the ADD at k. One batch must cover an integral number of trips
// so it can resume at that same ADD on either success or rejection.
pub(super) fn recognise(t: &Trace, k: usize, private: impl Fn(usize) -> bool) -> Option<Scaled> {
    let j = k + 2;
    if t.insns.get(j)?.mnemonic() != Jne {
        return None;
    }
    let h = t.target_idx[j]?;
    let step = immediate(&t.insns[k])?;
    let cmp = &t.insns[k + 1];
    let last = immediate(cmp)?.checked_sub(step)?;
    let idx = t.insns[k].op0_register();
    if !matches!(step, 1 | 2 | 3 | 6)
        || t.insns[k].op0_kind() != OpKind::Register
        || cmp.op0_kind() != OpKind::Register
        || k != h + 4 * step as usize
        || !(LANES..4096).contains(&last)
        || !idx.is_gpr64()
        || idx == Register::RSP
        || cmp.mnemonic() != Cmp
        || cmp.op0_register() != idx
        || (h..=j).any(|p| {
            (p != h && !private(p))
                || t.leaf_entry_push[p].is_some()
                || t.inlined_ret[p].is_some()
                || t.insns[p].has_lock_prefix()
                || (p < j && (t.fall_idx[p] != Some(p + 1) || t.target_idx[p].is_some()))
        })
    {
        return None;
    }
    let acc = t.insns[h].op0_register();
    let factor = t.insns[h + 1].op1_register();
    if acc == factor
        || [acc, factor]
            .iter()
            .any(|r| !r.is_xmm() || r.number() >= 14)
    {
        return None;
    }
    let src = &t.insns[h];
    let dst = &t.insns[h + 2];
    let stream = |i: &Instruction| {
        let base = i.memory_base();
        let disp = i.memory_displacement64() as i64 + i64::from(step) * 8;
        (base.is_gpr64() && base != idx && disp.unsigned_abs() < 4096).then(|| (gpr(base), disp))
    };
    let next = [stream(src)?, stream(dst)?];
    for lane in 0..step as usize {
        let p = h + lane * 4;
        let mem = |i: &Instruction, first: &Instruction| {
            i.segment_prefix() == Register::None
                && i.memory_base() == first.memory_base()
                && i.memory_index() == idx
                && i.memory_index_scale() == 8
                && i.memory_displacement64()
                    == first.memory_displacement64().wrapping_add(8 * lane as u64)
        };
        let load = &t.insns[p];
        let mul = &t.insns[p + 1];
        let add = &t.insns[p + 2];
        let store = &t.insns[p + 3];
        if load.mnemonic() != Movsd
            || load.op0_register() != acc
            || load.op1_kind() != OpKind::Memory
            || !mem(load, src)
            || mul.mnemonic() != Mulsd
            || mul.op1_kind() != OpKind::Register
            || mul.op0_register() != acc
            || mul.op1_register() != factor
            || add.mnemonic() != Addsd
            || add.op0_register() != acc
            || add.op1_kind() != OpKind::Memory
            || !mem(add, dst)
            || store.mnemonic() != Movsd
            || store.op0_kind() != OpKind::Memory
            || store.op1_register() != acc
            || !mem(store, dst)
        {
            return None;
        }
    }
    Some(Scaled {
        idx: gpr(idx),
        factor: factor.number() as u32,
        acc: acc.number() as u32,
        last,
        next,
    })
}

impl Scaled {
    pub(super) fn emit(&self, a: &mut Asm) {
        // x6 and x7 advance through the input and output. x9 holds
        // the byte budget, x10 is scratch. ADD overwrites NZCV.
        // The counter still denotes the trip whose final store just retired.
        // Stop before wrapping or skipping the terminating compare.
        a.sub_imm(ZR, self.idx, self.last - LANES, false, 64, true);
        let tail = a.branch(HI);
        a.ldr_uimm(10, 17, off::MXCSR, 32);
        a.bits(10, 10, 7, 6);
        a.sub_imm(ZR, 10, 63, false, 32, true);
        let unmasked = a.branch(NE);
        a.emit(0x9e66000a | self.factor << 5); // fmov x10,dFactor
        a.op(0xca000400, 10, 10, 10);
        let maybe_zero = a.tbz(10, 62);
        let outer = a.tbnz(10, 61);
        let bound = a.pos();
        a.imm(9, self.last as u64);
        a.sub(9, 9, self.idx);
        a.shl(9, 9, 3);
        for (ptr, (base, disp)) in [6, 7].into_iter().zip(self.next) {
            a.op(0x8b000c00, ptr, base, self.idx);
            if disp > 0 {
                a.add_imm(ptr, ptr, disp as u32, false, 64, false);
            }
            if disp < 0 {
                a.sub_imm(ptr, ptr, -disp as u32, false, 64, false);
            }
            // (-ptr) mod 4096 gives zero at a page boundary. Only the
            // previous double is known to have been accessible.
            a.sub(10, ZR, ptr);
            a.bits(10, 10, 0, 12);
            a.cmp(9, 10);
            a.select(9, 9, 10, LO);
        }
        // Reserve one complete batch before loading anything. SUBS
        // at the back edge reserves the next batch in the same way.
        a.sub_imm(9, 9, BYTES, false, 64, true);
        let page = a.branch(LO);
        a.or(10, 6, 7);
        a.bits(10, 10, 0, 3);
        let unaligned = a.cbnz(10, 32);
        // Compare page offsets even for distinct virtual mappings. Equal
        // offsets are safe, since only corresponding lanes could alias.
        // Reject non-zero separations of less than BYTES in either
        // direction, even through an alias of the same physical page.
        a.sub(10, 6, 7);
        a.bits(10, 10, 0, 12);
        let same = a.cbz(10, 32);
        a.add_imm(10, 10, BYTES - 1, false, 64, false);
        a.bits(10, 10, 0, 12);
        a.sub_imm(ZR, 10, 2 * BYTES - 1, false, 32, true);
        let alias = a.branch(LO);
        a.patch(same);

        // Borrow four disjoint pairs of pinned registers for this page.
        let mut pairs = (0..14)
            .step_by(2)
            .filter(|r| *r != (self.factor & !1) && *r != (self.acc & !1));
        let regs: [u32; 4] = core::array::from_fn(|_| pairs.next().unwrap());
        let spill = |a: &mut Asm, load: bool| {
            for r in regs {
                a.emit(
                    0xad000000
                        | (load as u32) << 22
                        | (off::xmm(r as usize) as u32 / 16) << 15
                        | (r + 1) << 10
                        | 17 << 5
                        | r,
                );
            }
        };
        spill(a, false);
        let [x, y, z, tmp] = regs;
        let xs = [x, x + 1, z];
        let ys = [y, y + 1, z + 1];
        a.emit(0x4f01660f); // movi v15.4s,#0x30,lsl #24
        let top = a.pos();
        // Advancing the scratch input pointer is harmless on rejection.
        // Only a successful store advances the architectural counter.
        a.vldr_uimm(xs[2], 6, 32, 128);
        a.emit(0xacc18000 | xs[1] << 10 | 6 << 5 | xs[0]); // ldp [x6],#48
        a.emit(0xad400000 | ys[1] << 10 | 7 << 5 | ys[0]);
        a.vldr_uimm(ys[2], 7, 32, 128);
        // Gather all twelve high words. Subtracting 0x30000000 then
        // discarding the sign leaves the top two bits clear exactly for
        // unbiased exponents -255..256. Products and sums fit, and even
        // cancellation cannot yield a non-zero subnormal (grid >= 2^-562).
        for (r, s, d) in [
            (xs[0], ys[0], 14),
            (xs[1], ys[1], tmp),
            (xs[2], ys[2], tmp + 1),
        ] {
            a.emit(0x4e805800 | s << 16 | r << 5 | d); // uzp2
            a.emit(0x6eaf8400 | d << 5 | d); // sub
        }
        for s in [tmp, tmp + 1] {
            a.emit(0x4ea01dce | s << 16);
        }
        reduce_exponents(a);
        let miss = a.cbnz(10, 32);
        let do_fp = a.pos();
        // No FP effects before the guard. Preserve both rounding points.
        for r in xs {
            a.emit(0x4fc09000 | self.factor << 16 | r << 5 | r);
        }
        for (r, s) in xs.into_iter().zip(ys) {
            a.emit(0x4e60d400 | s << 16 | r << 5 | r);
        }
        a.vstr_uimm(xs[2], 7, 32, 128);
        a.emit(0xac818000 | xs[1] << 10 | 7 << 5 | xs[0]); // stp [x7],#48
        a.emit(0x5e180400 | xs[2] << 5 | self.acc); // mov dAcc,vLast.d[1]
        a.add_imm(self.idx, self.idx, LANES, false, 64, false);
        a.sub_imm(9, 9, BYTES, false, 64, true);
        let repeat = a.branch(HS);
        a.target(repeat, top);
        let finished = a.b_uncond();
        a.patch(maybe_zero);
        // The xor transition word has no low 63 bits precisely for ±0.
        a.shl(10, 10, 1);
        let zero = a.cbz(10, 64);
        a.target(zero, bound);
        let extreme = a.b_uncond();
        a.patch(miss);
        // A signed zero can safely participate as well. Check both
        // words of each double before ignoring its failed exponent test.
        for i in 0..3 {
            let other = tmp + 1;
            for (d, r) in [(tmp, xs[i]), (other, ys[i])] {
                a.emit(0x4f415400 | r << 5 | d); // shl .2d,#1
                a.emit(0x4ee09800 | d << 5 | d); // cmeq .2d,#0
            }
            a.emit(0x4e805800 | other << 16 | tmp << 5 | other);
            a.emit(0x4e805800 | ys[i] << 16 | xs[i] << 5 | tmp);
            a.emit(0x6eaf8400 | tmp << 5 | tmp);
            a.emit(0x4e601c00 | other << 16 | tmp << 5 | if i == 0 { 14 } else { tmp });
            if i != 0 {
                a.emit(0x4ea01dce | tmp << 16);
            }
        }
        reduce_exponents(a);
        let retry = a.cbz(10, 32);
        a.target(retry, do_fp);
        a.patch(finished);
        spill(a, true);
        for skip in [tail, unmasked, extreme, outer, page, unaligned, alias] {
            a.patch(skip);
        }
    }
}

// v14 contains the lane-wise OR of the biased high words. Shift out
// signs before the unsigned maximum so no invalid exponent is hidden.
fn reduce_exponents(a: &mut Asm) {
    a.emit(0x4f2155ce); // shl v14.4s,v14.4s,#1
    a.emit(0x6eb0a9ce); // umaxv s14,v14.4s
    a.emit(0x1e2601ca); // fmov w10,s14
    a.lsr_imm(10, 10, 30, 32);
}

#[cfg(test)]
mod tests {
    use crate::{CharmConfig, v2::compile_block};

    fn loop_bytes(step: u8) -> alloc::vec::Vec<u8> {
        let mut body = alloc::vec::Vec::new();
        for lane in 0..step {
            let d = lane * 8;
            body.extend([0xf2, 0x0f, 0x10, 0x4c, 0xc3, d]); // movsd xmm1,[rbx+rax*8+d]
            body.extend([0xf2, 0x0f, 0x59, 0xc8]); // mulsd xmm1,xmm0
            body.extend([0xf2, 0x0f, 0x58, 0x4c, 0xc1, d]); // addsd xmm1,[rcx+rax*8+d]
            body.extend([0xf2, 0x0f, 0x11, 0x4c, 0xc1, d]); // movsd [rcx+rax*8+d],xmm1
        }
        body.extend([0x48, 0x83, 0xc0, step, 0x48, 0x83, 0xf8, 42, 0x0f, 0x85]);
        body.extend((-(body.len() as i32) - 4).to_le_bytes());
        body
    }

    #[test]
    fn scaled_loop_entries() {
        let cfg = CharmConfig {
            single_thread: true,
            fp_exact: false,
            daz_active: false,
            ..Default::default()
        };
        let packed = |cfg, bytes: &[u8]| {
            let block = compile_block(0x1000, bytes, cfg, true);
            block.code[..block.cold_offset / 4]
                .iter()
                .any(|word| word & 0xffe0_fc00 == 0x4fc0_9000)
        };
        for step in 1..=6 {
            let bytes = loop_bytes(step);
            assert_eq!(packed(cfg, &bytes), 6 % step == 0, "stride {step}");
            assert!(!packed(
                CharmConfig {
                    single_thread: false,
                    v2_diag_no_barriers: true,
                    ..cfg
                },
                &bytes
            ));
            assert!(!packed(
                CharmConfig {
                    fp_exact: true,
                    ..cfg
                },
                &bytes
            ));
        }
        // Reject a moving base, scale mismatch, self-product, different
        // addend or store address, inconsistent stride, and unsigned branch.
        for (at, value) in [
            (4, 0xc0),
            (4, 0x83),
            (9, 0xc9),
            (14, 0xc2),
            (21, 8),
            (27, 0),
            (47, 1),
            (53, 0x82),
        ] {
            let mut bytes = loop_bytes(2);
            bytes[at] = value;
            assert!(!packed(cfg, &bytes), "accepted modified byte {at}");
        }
    }

    #[test]
    fn scaled_exponent_bounds() {
        for high in 0..=u16::MAX {
            let raw = u64::from(high) << 48;
            let exp = (high >> 4) & 2047;
            let expected = (768..1280).contains(&exp);
            let transitions = raw ^ (raw << 1);
            assert_eq!((transitions >> 61) & 3 == 2, expected);
            for low in [0, 1, (1 << 48) - 1] {
                let bits = raw | low;
                let word = bits ^ (bits << 1);
                assert_eq!(word << 1 == 0, bits << 1 == 0);
            }
            let shifted = (u32::from(high) << 16).wrapping_sub(0x30000000) << 1;
            assert_eq!(shifted >> 30 == 0, expected);
        }
    }
}
