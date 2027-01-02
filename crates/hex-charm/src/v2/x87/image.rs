//! Legacy state images have physical tags and logical payloads. Stage
//! FRSTOR on the emulator stack so a fault on the last load leaves every
//! architectural register intact. FNSAVE resets only after the final store.
use super::*;
use hex_spell::arm64::ZR;

// Reserve these byte-exclusive loads for the write probes below. An
// access violation on the read half must report a guest write.
const fn probe_load(base: u32) -> u32 {
    0x085f7c00 | base << 5 | T3
}

pub fn x87_store_probe(word: u32) -> bool {
    word == probe_load(EA) || word == probe_load(T2)
}

// An atomic identity update checks write access without restoring a
// stale byte over a concurrent writer. Assumes ordinary memory and stable
// mappings. The exclusive loop uses T0 and T3 as scratch registers.
pub(super) fn probe_byte(a: &mut Asm, ctx: EmitCtx, base: u32) {
    if ctx.has_lse {
        a.emit(0x383f001f | base << 5); // staddb wzr,[base]
    } else {
        let again = a.pos();
        a.emit(probe_load(base)); // ldxrb
        a.emit(0x08007c00 | T0 << 16 | base << 5 | T3); // stxrb
        let missed = a.cbnz(T0, 32);
        a.target(missed, again);
    }
}

// Even a single unaligned STR can change the first page before faulting
// on the next one. Check both pages first. A suppressed store (T1 bit 63)
// needs a write check even if it fits on one page.
pub(super) fn probe_scalar(a: &mut Asm, ctx: EmitCtx, size: u32) {
    a.add_imm(T2, EA, size - 1, false, 64, false);
    a.xor(T3, EA, T2);
    let split = a.tbnz(T3, 12);
    let ordinary = a.tbz(T1, 63);
    a.patch(split);
    if !ctx.has_lse {
        a.stur(T0, 16, lazy_flags::LR_TMP_OFF, 64);
    }
    probe_byte(a, ctx, EA);
    a.xor(T3, EA, T2);
    let local = a.tbz(T3, 12);
    a.insert(T2, ZR, 0, 12);
    probe_byte(a, ctx, T2);
    a.patch(local);
    if !ctx.has_lse {
        a.ldur(T0, 16, lazy_flags::LR_TMP_OFF, 64);
    }
    a.patch(ordinary);
}

// With an even displacement, only an odd base can produce a split.
// Keep one STRH per guest instruction and use its addressing mode directly.
// On the unaligned path EA is scratch for probing, never the original base.
pub(super) fn direct_word(a: &mut Asm, ctx: EmitCtx, addr: emit::Addr, word: usize) -> bool {
    let (base, offset) = match addr {
        emit::Addr::Base(base) => (base, 0),
        emit::Addr::UImm12 { base, off } if off <= 8190 => (base, off),
        emit::Addr::SImm9 { base, simm9 } if simm9 >= 0 => (base, simm9 as usize),
        _ => return false,
    };
    if base == EA || offset & 1 != 0 {
        return false;
    }
    a.ldr_uimm(T1, 17, word, 16);
    let aligned = a.tbz(base, 0);
    let address = emit::addr_to_reg(a, addr, 64);
    if address != EA {
        a.mov(EA, address);
    }
    probe_store(a, ctx, 2, 2);
    a.patch(aligned);
    a.str_uimm(T1, base, offset, 16);
    true
}

// A two-byte no-wait store cannot be suppressed by pending status.
// On a split, EA + 1 already names the first byte of the second page.
pub(super) fn store_word(a: &mut Asm, ctx: EmitCtx, word: usize) {
    probe_store(a, ctx, 2, 2);
    a.ldr_uimm(T1, 17, word, 16);
    a.str_uimm(T1, EA, 0, 16);
}

// A multi-store instruction must fault before any of the earlier
// stores change memory. Preserve T0 for the actual store.
fn probe_store(a: &mut Asm, ctx: EmitCtx, size: usize, first: usize) {
    a.add_imm(T2, EA, (size - 1) as u32, false, 64, false);
    let local = if size == 512 {
        // The reference CPU tests the final byte even when the
        // entire FX image is inaccessible.
        None
    } else {
        a.xor(T3, EA, T2);
        Some(a.tbz(T3, 12))
    };
    if !ctx.has_lse {
        a.stur(T0, 16, lazy_flags::LR_TMP_OFF, 64);
    }
    if size != 512 {
        probe_byte(a, ctx, EA);
    }
    if size != first && size != 512 {
        // The legacy environment checks its first word before
        // testing the final byte of the image.
        a.add_imm(T3, EA, (first - 1) as u32, false, 64, false);
        a.xor(T3, T3, EA);
        let whole = a.tbz(T3, 12);
        a.insert(T2, ZR, 0, 12);
        a.patch(whole);
    }
    probe_byte(a, ctx, T2);
    if !ctx.has_lse {
        a.ldur(T0, 16, lazy_flags::LR_TMP_OFF, 64);
    }
    if let Some(local) = local {
        a.patch(local);
    }
}

pub(super) fn reset(a: &mut Asm) {
    a.imm(T0, 0xffff_0000_037f);
    a.str_uimm(T0, 17, off::FPU_CW, 64);
    for field in [off::X87_IP, off::X87_DP, off::X87_INFO] {
        a.str_uimm(ZR, 17, field, 64);
    }
}

pub(super) fn transfer(a: &mut Asm, i: &I, ctx: EmitCtx) {
    let restore = matches!(i.mnemonic(), Frstor | Fldenv);
    let full = matches!(i.mnemonic(), Frstor | Fnsave);
    let size = i.memory_size().size();
    let env = if full { size - 80 } else { size };
    let stride = if env == 14 { 2 } else { 4 };
    let addr = emit::mem_addr(a, i, 64, ctx);
    let base = emit::addr_to_reg(a, addr, 64);
    if base != EA {
        a.mov(EA, base)
    }
    if restore {
        a.sub_imm(31, 31, 112, false, 64, false);
        // The first environment word faults before the final byte,
        // which faults before the interior. Stage each byte just once.
        let copy = |a: &mut Asm, offset: usize, width: u32| {
            a.ldur(T0, EA, offset as i32, width);
            a.stur(T0, 31, offset as i32, width);
        };
        copy(a, 0, stride as u32 * 8);
        copy(a, size - 1, 8);
        let mut offset = stride as usize;
        for width in [64, 32, 16, 8] {
            let bytes = (width / 8) as usize;
            while offset + bytes < size {
                copy(a, offset, width);
                offset += bytes;
            }
        }
        debug_assert_eq!(offset, size - 1);
        if emit::is_ordered_mem(i, ctx) {
            a.emit(DMB_LD)
        }
        a.ldur(T0, 31, 0, 16);
        a.imm(T1, 0x1f3f);
        a.and(T0, T0, T1);
        a.imm(T1, 0x40);
        a.or(T0, T0, T1);
        a.str_uimm(T0, 17, off::FPU_CW, 16);
        a.ldur(T1, 31, stride, 16);
        a.op(0x8a200000, T2, T1, T0); // bic status, masks
        a.bits(T2, T2, 0, 6);
        a.zero(T2);
        a.set(T2, hex_spell::arm64::NE);
        a.mov(T0, T1);
        a.insert(T0, T2, 7, 1);
        a.insert(T0, T2, 15, 1);
        a.str_uimm(T0, 17, off::FPU_SW, 16);
        a.ldur(T1, 31, stride * 2, 16);
        a.str_uimm(T1, 17, off::FPU_TW, 16);
        a.mov(T3, ZR);
        if stride == 4 {
            a.ldur(T3, 31, 18, 16);
            a.bits(T3, T3, 0, 11);
        }
        for (j, field) in [off::X87_IP, off::X87_DP].into_iter().enumerate() {
            let start = (3 + 2 * j as i32) * stride;
            a.ldur(T1, 31, start, stride as u32 * 8);
            a.str_uimm(T1, 17, field, 64);
            a.ldur(T1, 31, start + stride, 16);
            a.insert(T3, T1, 16 + 16 * j as u32, 16);
        }
        a.str_uimm(T3, 17, off::X87_INFO, 64);
    } else {
        if emit::is_ordered_mem(i, ctx) {
            a.emit(DMB)
        }
        probe_store(a, ctx, size, stride as usize);
        for (j, field) in [off::FPU_CW, off::FPU_SW, off::FPU_TW]
            .into_iter()
            .enumerate()
        {
            a.ldr_uimm(T1, 17, field, 16);
            if stride == 4 {
                a.imm(T2, 0xffff0000);
                a.or(T1, T1, T2);
            }
            a.stur(T1, EA, j as i32 * stride, stride as u32 * 8);
        }
        a.ldr_uimm(T3, 17, off::X87_INFO, 64);
        for (j, field) in [off::X87_IP, off::X87_DP].into_iter().enumerate() {
            let start = (3 + 2 * j as i32) * stride;
            a.ldr_uimm(T1, 17, field, 64);
            a.stur(T1, EA, start, stride as u32 * 8);
            a.bits(T1, T3, 16 + 16 * j as u32, 16);
            a.stur(T1, EA, start + stride, 16);
        }
        if stride == 4 {
            a.stur(T3, EA, 18, 16);
            a.imm(T1, 0xffff);
            a.stur(T1, EA, 26, 16);
        }
        a.ldr_uimm(T0, 17, off::FPU_SW, 16);
    }
    if !full {
        if restore {
            a.add_imm(31, 31, 112, false, 64, false);
            call(a, Fldenv as u64);
        } else {
            // Mask exceptions only after the entire environment was stored.
            a.ldr_uimm(T0, 17, off::FPU_CW, 16);
            a.imm(T1, 0x3f);
            a.or(T0, T0, T1);
            a.str_uimm(T0, 17, off::FPU_CW, 16);
            a.ldr_uimm(T0, 17, off::FPU_SW, 16);
            a.insert(T0, ZR, 7, 1);
            a.insert(T0, ZR, 15, 1);
            a.str_uimm(T0, 17, off::FPU_SW, 16);
        }
        return;
    }
    a.bits(T0, T0, 11, 3);
    for j in 0..8 {
        for (field, delta, width, scale) in [(off::X87_ST, 0, 64, 3), (off::X87_ST + 64, 8, 16, 1)]
        {
            a.add_imm(T1, 17, field as u32, false, 64, false);
            a.op(0x8b000000 | scale << 10, T1, T1, T0);
            let offset = env as i32 + j * 10 + delta;
            if restore {
                a.ldur(T2, 31, offset, width);
                a.str_uimm(T2, T1, 0, width);
            } else {
                a.ldr_uimm(T2, T1, 0, width);
                a.stur(T2, EA, offset, width);
            }
        }
        a.add_imm(T0, T0, 1, false, 32, false);
        a.bits(T0, T0, 0, 3);
    }
    if restore {
        a.add_imm(31, 31, 112, false, 64, false);
        call(a, Fldenv as u64);
    } else {
        reset(a);
    }
}

// FXSAVE and FXRSTOR use logical ST order, a physical abridged tag word
// and all sixteen XMMs in long mode. Bytes 416..512 stay untouched.
// Reserve exactly the active image on the emulator stack while restoring.
// A final-page fault or invalid MXCSR must leave all registers unchanged.
pub(super) fn fx(a: &mut Asm, i: &I, ctx: EmitCtx) {
    let restore = matches!(i.mnemonic(), Fxrstor | Fxrstor64);
    let ordered = emit::is_ordered_mem(i, ctx);
    let wide = matches!(i.mnemonic(), Fxsave64 | Fxrstor64);
    if !restore {
        emit::emit_sync_fpsr_to_mxcsr(a);
    }
    let addr = emit::mem_addr(a, i, 64, ctx);
    let base = emit::addr_to_reg(a, addr, 64);
    a.mov(EA, base);
    a.bits(T0, EA, 0, 4);
    let aligned = a.cbz(T0, 32);
    a.emit(FX_INVALID_TRAP);
    a.patch(aligned);
    if restore {
        a.ldr_uimm(T2, EA, 511, 8);
        a.sub_imm(31, 31, 416, false, 64, false);
        for offset in (0..416).step_by(16) {
            a.vldr_uimm(14, EA, offset, 128);
            a.vstr_uimm(14, 31, offset, 128);
        }
        if ordered {
            a.emit(DMB_LD)
        }
        a.ldr_uimm(T0, 31, 24, 32);
        a.shr(T0, T0, 16);
        let valid = a.cbz(T0, 32);
        a.emit(FX_INVALID_TRAP);
        a.patch(valid);
        a.ldr_uimm(T3, 31, 6, 16);
        a.bits(T3, T3, 0, 11);
        for (j, field) in [off::X87_IP, off::X87_DP].into_iter().enumerate() {
            let start = 8 + 8 * j;
            a.ldr_uimm(T1, 31, start, if wide { 64 } else { 32 });
            if wide {
                // FXRSTOR64 accepts non-canonical metadata. The Ryzen
                // retains each address through bit 47 and extends its sign.
                a.sext(T1, T1, hex_state::X87_POINTER_BITS);
            }
            a.str_uimm(T1, 17, field, 64);
            if !wide {
                a.ldr_uimm(T1, 31, start + 4, 16);
                a.insert(T3, T1, 16 + 16 * j as u32, 16);
            }
        }
        a.str_uimm(T3, 17, off::X87_INFO, 64);
        a.ldr_uimm(T0, 31, 2, 16);
    } else {
        call(a, Fxsave as u64);
        if ordered {
            a.emit(DMB)
        }
        probe_store(a, ctx, 512, 0);
        // The native Ryzen exposes FIP/FDP/FOP in FX images only when
        // ES is set. Legacy environment saves always see the retained values.
        a.bit(T1, T0, 23);
        a.zero(T1);
        a.ldr_uimm(T3, 17, off::X87_INFO, 64);
        a.select(T3, T3, ZR, hex_spell::arm64::NE);
        a.insert(T0, T3, 48, 16);
        a.str_uimm(T0, EA, 0, 64);
        for (j, field) in [off::X87_IP, off::X87_DP].into_iter().enumerate() {
            a.ldr_uimm(T1, 17, field, if wide { 64 } else { 32 });
            if !wide {
                a.bits(T2, T3, 16 + 16 * j as u32, 16);
                a.insert(T1, T2, 32, 16);
            }
            a.select(T1, T1, ZR, hex_spell::arm64::NE);
            a.str_uimm(T1, EA, 8 + 8 * j, 64);
        }
        a.ldr_uimm(T1, 17, off::MXCSR, 32);
        a.str_uimm(T1, EA, 24, 32);
        a.imm(T1, 0xffff);
        a.str_uimm(T1, EA, 28, 32);
        a.shr(T0, T0, 16);
    }
    a.bits(T0, T0, 11, 3);
    for j in 0..8 {
        for (field, delta, width, scale) in [(off::X87_ST, 0, 64, 3), (off::X87_ST + 64, 8, 16, 1)]
        {
            a.add_imm(T1, 17, field as u32, false, 64, false);
            a.op(0x8b000000 | scale << 10, T1, T1, T0);
            let offset = 32 + j * 16 + delta;
            if restore {
                a.ldr_uimm(T2, 31, offset, width);
                a.str_uimm(T2, T1, 0, width);
            } else {
                a.ldr_uimm(T2, T1, 0, width);
                a.str_uimm(T2, EA, offset, 64);
            }
        }
        a.add_imm(T0, T0, 1, false, 32, false);
        a.bits(T0, T0, 0, 3);
    }
    for j in 0..16 {
        let offset = 160 + j * 16;
        let reg = j.min(14) as u32;
        if restore {
            a.vldr_uimm(reg, 31, offset, 128);
            if j >= 14 {
                a.vstr_uimm(reg, 17, off::xmm(j), 128)
            }
        } else {
            if j >= 14 {
                a.vldr_uimm(reg, 17, off::xmm(j), 128)
            }
            a.vstr_uimm(reg, EA, offset, 128);
        }
    }
    if restore {
        a.ldr_uimm(T1, 31, 0, 64);
        a.ldr_uimm(T2, 31, 24, 32);
        a.add_imm(31, 31, 416, false, 64, false);
        call(a, Fxrstor as u64);
    }
}
