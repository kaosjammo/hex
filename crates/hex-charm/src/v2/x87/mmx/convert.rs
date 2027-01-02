//! Legacy packed integer conversions share the physical MMX file but
//! take rounding, denormal handling and exceptions from MXCSR.
use super::*;
use hex_spell::arm64::HS;

pub(super) fn handles(m: Mnemonic) -> bool {
    matches!(
        m,
        Cvtpi2ps | Cvtpi2pd | Cvtps2pi | Cvttps2pi | Cvtpd2pi | Cvttpd2pi
    )
}

// Convert independently so that an invalid result in one lane cannot
// erase inexact from the other. MXCSR flags are sticky across instructions,
// but only flags raised by this instruction can request a trap.
pub(in super::super) fn exact(s: &mut GuestState, m: Mnemonic, lo: u64, hi: u64, transition: bool) {
    let wide = matches!(m, Cvtpd2pi | Cvttpd2pi);
    let mut output = 0;
    let mut raised = 0;
    for lane in 0..2 {
        let mut mode = Mode::new(0x037f);
        mode.rc = if matches!(m, Cvttps2pi | Cvttpd2pi) {
            3
        } else {
            (s.mxcsr >> 13) as u16 & 3
        };
        let raw = if wide {
            [lo, hi][lane]
        } else {
            (lo >> (32 * lane)) & 0xffff_ffff
        };
        let value = if m == Cvtpi2ps {
            mode.store(Ext::int(raw as i32 as i64), 32)
        } else {
            let x = mode.operand(raw, if wide { 64 } else { 32 });
            if mode.flags & DE != 0 && s.mxcsr & 0x40 != 0 {
                0
            } else {
                mode.integer(x, 32)
            }
        };
        output |= u64::from(value as u32) << (32 * lane);
        raised |= u32::from(mode.flags & (IE | PE));
    }
    let masks = s.mxcsr >> 7;
    if raised & !masks & 1 != 0 {
        // An unmasked invalid operation takes priority over precision.
        raised = 1;
    }
    s.mxcsr |= raised;
    let trap = raised & !masks;
    if trap != 0 && transition {
        // #XM occurs after entering MMX mode and before writing the result.
        step(s, Movq2dq as u32, 0, 0);
    }
    s.x87_result = [output, u64::from(trap)];
}

pub(super) fn emit_conversion(a: &mut Asm, i: &I, ctx: EmitCtx, transition: bool) {
    let m = i.mnemonic();
    let wide = matches!(m, Cvtpd2pi | Cvttpd2pi);
    let src = i.op1_register();
    let dst = i.op0_register();
    // Capture once before changing tags, status or destination. A miss
    // passes these bits to the helper even for a mutable memory operand.
    if i.op1_kind() == OpKind::Memory {
        let width = if wide { 128 } else { 64 };
        let mut addr = emit::mem_addr(a, i, width, ctx);
        if wide {
            let base = emit::addr_to_reg(a, addr, width);
            a.mov(EA, base);
            a.bits(T0, EA, 0, 4);
            let aligned = a.cbz(T0, 32);
            a.emit(FX_INVALID_TRAP);
            a.patch(aligned);
            addr = emit::Addr::Base(EA);
        }
        emit::emit_vload(a, 15, addr, width, emit::is_ordered_mem(i, ctx), ctx);
    } else if src.is_mm() {
        a.vldr_uimm(15, 17, off::X87_ST + 8 * src.number(), 64);
    } else if let Some(v) = emit::xmm_host(src, ctx.xmm_remap) {
        a.emit(0x4ea01c0f | v << 16 | v << 5); // mov v15.16b,vN.16b
    } else {
        a.vldr_uimm(15, 17, off::xmm(src.number()), if wide { 128 } else { 64 });
    }

    if m == Cvtpi2pd {
        // Every signed dword is exactly representable as a double.
        a.emit(0x0f20a5ee); // sxtl v14.2d,v15.2s
        a.emit(0x4e61d9ce); // scvtf v14.2d,v14.2d
    } else {
        a.ldr_uimm(T3, 17, off::MXCSR, 32);
        let precision = a.tbz(T3, 12);
        let mut misses = None;
        if m == Cvtpi2ps {
            a.emit(0x0e21d9ee); // scvtf v14.2s,v15.2s
        } else {
            let invalid = a.tbz(T3, 7);
            a.emit(0x9e6601e7); // fmov x7,d15
            if wide {
                a.emit(0x4e183de9); // umov x9,v15.d[1]
            }
            // Accept normal values with magnitude below 2^30. Rounding
            // can carry out of the binade without overflowing a dword.
            // Denormals need guest DAZ independent of host flush-to-zero.
            let guard = |a: &mut Asm, reg, shift: u32| {
                let (fraction, bits, bias) = if wide { (52, 11, 1023) } else { (23, 8, 127) };
                a.bits(T3, reg, shift + fraction, bits);
                a.sub_imm(T3, T3, 1, false, 32, false);
                a.sub_imm(ZR, T3, bias + 29, false, 32, true);
                a.branch(HS)
            };
            let first = guard(a, T1, 0);
            let second = if wide {
                guard(a, T2, 0)
            } else {
                guard(a, T1, 32)
            };
            misses = Some([invalid, first, second]);
            let ty = if wide { 0x40400000 } else { 0 };
            if matches!(m, Cvtps2pi | Cvtpd2pi) {
                a.emit(0x2e2199ee | ty); // frintx v14,v15 (guest RC and precision)
                a.emit(0x0ea1b9ce | ty); // fcvtzs v14,v14
            } else {
                a.emit(0x0ea1b9ee | ty); // fcvtzs v14,v15
            }
            if wide {
                a.emit(0x0ea129ce); // xtn v14.2s,v14.2d
            }
        }
        let ready = a.b_uncond();
        a.patch(precision);
        if let Some(misses) = misses {
            for branch in misses {
                a.patch(branch);
            }
        }
        emit::emit_sync_fpsr_to_mxcsr(a);
        a.emit(0x9e6601e7); // fmov x7,d15
        if wide {
            a.emit(0x4e183de9); // umov x9,v15.d[1]
        }
        call(a, m as u64 | u64::from(transition) << 16);
        let success = a.cbz(T1, 32);
        let inexact = a.tbz(T1, 0);
        a.emit(SIMD_INVALID_TRAP);
        a.patch(inexact);
        a.emit(SIMD_INEXACT_TRAP);
        a.patch(success);
        a.emit(0x9e6700ce); // fmov d14,x6
        a.patch(ready);
    }
    if dst.is_mm() {
        a.vstr_uimm(14, 17, off::X87_ST + 8 * dst.number(), 64);
    } else if let Some(v) = emit::xmm_host(dst, ctx.xmm_remap) {
        // Legacy single precision preserves the upper two dwords.
        a.emit(
            if m == Cvtpi2ps {
                0x6e0805c0
            } else {
                0x4eae1dc0
            } | v,
        );
    } else {
        a.vstr_uimm(
            14,
            17,
            off::xmm(dst.number()),
            if m == Cvtpi2ps { 64 } else { 128 },
        );
    }
}
