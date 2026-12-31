#![allow(non_snake_case)]
use crate::{GuestState, context, cpu, runtime::area};
use hex_ward::{invalidate_all, invalidate_range};

#[unsafe(no_mangle)]
extern "system" fn ProcessInit() -> i32 {
    trace!("ProcessInit");
    crate::config::init();
    if crate::config::get().v2 {
        crate::tso_guard::install_veh();
        crate::continuation::init();
    }
    0
}
#[unsafe(no_mangle)]
extern "system" fn ThreadInit() -> i32 {
    crate::dispatch::on_thread_init();
    trace!("ThreadInit");
    let cpu = area();
    if cpu == 0 {
        return -1;
    }
    unsafe {
        *((cpu + 0x30) as *mut usize) = 0;
        crate::profile::init();
    }
    0
}
#[unsafe(no_mangle)]
extern "system" fn ProcessTerm(process: usize, post: i32, status: i32) {
    if post == 0 && process == 0 {
        crate::grimoire_v2::flush_to_disk();
        crate::jit_map::flush_and_close();
        crate::dispatch::report();
    }
    trace!("ProcessTerm process={process:#x} post={post} status={status:#x}");
}
#[unsafe(no_mangle)]
extern "system" fn ThreadTerm(thread: usize, exit: i32) {
    if thread == 0 || thread == usize::MAX - 1 {
        crate::dispatch::on_thread_term();
        crate::profile::finish();
    }
    trace!("ThreadTerm thread={thread:#x} exit={exit:#x}");
}
#[unsafe(no_mangle)]
extern "system" fn BTCpu64IsProcessorFeaturePresent(feature: u32) -> u8 {
    let result = cpu::feature(feature);
    trace!("BTCpu64IsProcessorFeaturePresent({feature}) = {result}");
    result
}
#[unsafe(no_mangle)]
unsafe extern "system" fn UpdateProcessorInformation(info: *mut cpu::Info) {
    if let Some(info) = unsafe { info.as_mut() } {
        cpu::update(info)
    }
}
#[unsafe(no_mangle)]
unsafe extern "system" fn ResetToConsistentState(rec: *mut u8, guest: *mut u8, host: *const u8) {
    let cpu = area();
    if rec.is_null() || guest.is_null() || host.is_null() || cpu == 0 {
        return;
    }
    unsafe {
        if *(cpu as *const u8) == 0 {
            return;
        }
        let active = *((cpu + 0x30) as *const *const GuestState);
        // SPELL keeps the committed state in memory and its address in x19.
        let persistent = crate::config::get().v2;
        if active.is_null()
            || host
                .add(8 + 8 * if persistent { 17 } else { 19 })
                .cast::<*const GuestState>()
                .read()
                != active
        {
            return;
        }
        let pc = host.add(0x108).cast::<usize>().read();
        if let Some((rip, _, pins, recipe, xmm_remap)) =
            hex_curse::lookup_fault_with_recipe_xmm(pc)
        {
            let exc_code = rec.cast::<u32>().read_unaligned();
            if persistent != (pins == hex_state::V2_GPRS) {
                return;
            }
            let faulting_insn = (pc as *const u32).read_unaligned();
            if persistent
                && exc_code == 0xc000001d
                && faulting_insn == hex_charm::v2::X87_PENDING_TRAP
                && let Some(code) = context::pending_exception(&*active)
            {
                rec.cast::<u32>().write_unaligned(code);
                rec.add(0x18).cast::<u32>().write_unaligned(0);
            }
            if persistent
                && exc_code == 0xc000001d
                && matches!(
                    faulting_insn,
                    hex_charm::v2::SIMD_INVALID_TRAP | hex_charm::v2::SIMD_INEXACT_TRAP
                )
            {
                // The conversion staged the MMX transition and MXCSR, but
                // the destination is still live with its original contents.
                let code = if faulting_insn == hex_charm::v2::SIMD_INVALID_TRAP {
                    0xc0000090 // EXCEPTION_FLT_INVALID_OPERATION
                } else {
                    0xc000008f // EXCEPTION_FLT_INEXACT_RESULT
                };
                rec.cast::<u32>().write_unaligned(code);
                rec.add(0x18).cast::<u32>().write_unaligned(0);
            }
            if persistent
                && exc_code == 0xc000001d
                && faulting_insn == hex_charm::v2::FX_INVALID_TRAP
            {
                // #GP(0) from an unaligned SIMD operand or a reserved MXCSR bit.
                rec.cast::<u32>().write_unaligned(0xc0000005);
                rec.add(0x18).cast::<u32>().write_unaligned(2);
                rec.add(0x20).cast::<u64>().write_unaligned(0);
                rec.add(0x28).cast::<u64>().write_unaligned(u64::MAX);
            }
            if persistent
                && exc_code == crate::tso_guard::STATUS_ACCESS_VIOLATION
                && hex_charm::v2::x87_store_probe(faulting_insn)
                && rec.add(0x18).cast::<u32>().read_unaligned() >= 2
            {
                rec.add(0x20).cast::<u64>().write_unaligned(1);
            }
            let is_lrcpc2_insn = (faulting_insn & 0x3f20_0c00) == 0x1900_0000;
            let is_lrcpc_insn = persistent
                && (exc_code == crate::tso_guard::STATUS_DATATYPE_MISALIGNMENT
                    || exc_code == crate::tso_guard::STATUS_ACCESS_VIOLATION)
                && (faulting_insn & 0x3ffffc00 == 0x38bfc000
                    || faulting_insn & 0x3ffffc00 == 0x089ffc00
                    || is_lrcpc2_insn
                    || faulting_insn & 0x3fe00c00 == 0x38e00000
                    || faulting_insn & 0x3fe0fc00 == 0x08e0fc00)
                && {
                    let size = (faulting_insn >> 30) & 3;
                    let rn = ((faulting_insn >> 5) & 31) as usize;
                    let base_addr = if rn == 31 {
                        host.add(0x100).cast::<u64>().read_unaligned()
                    } else {
                        host.add(8 + 8 * rn).cast::<u64>().read_unaligned()
                    };
                    let eff_addr = if is_lrcpc2_insn {
                        let simm9 = (((faulting_insn >> 12) & 0x1ff) as i32) << 23 >> 23;
                        base_addr.wrapping_add_signed(simm9 as i64)
                    } else {
                        base_addr
                    };
                    size >= 1 && (eff_addr & ((1u64 << size) - 1)) != 0
                };
            if !is_lrcpc_insn {
                let exc_code = rec.cast::<u32>().read_unaligned();
                crate::runtime::log(format_args!(
                    "fault rip={rip:#x} exception={exc_code:#x} address={:#x}",
                    rec.add(0x28).cast::<u64>().read_unaligned()
                ));
            }
            if persistent
                && recipe.lhs_reg == hex_state::SCRATCH_T0
                && recipe.op == hex_state::FlagOp::None
            {
                let first = host.add(8 + 8 * 6).cast::<u64>().read_unaligned();
                let second = host.add(8 + 8 * 7).cast::<u64>().read_unaligned();
                hex_charm::v2::capture_x87_fault(
                    &mut *active.cast_mut(),
                    recipe,
                    faulting_insn,
                    first,
                    second,
                );
            }
            if persistent && (*active).x87_fault != 0 {
                let rsp = host.add(8 + 8 * 15).cast::<u64>().read_unaligned();
                hex_charm::v2::recover_x87_location(&mut *active.cast_mut(), rip, rsp);
            }
            context::repair(rec, guest, active, rip);
            if persistent {
                core::ptr::copy_nonoverlapping(host.add(0x110), guest.add(0x1a0), 14 * 16);
                for (i, &slot) in xmm_remap.iter().enumerate() {
                    if slot < 14 {
                        let s = slot as usize;
                        // `host.V[s]` holds live guest `xmm[14+i]`; `(*active).xmm[s]` holds saved `xmm[s]`.
                        core::ptr::copy_nonoverlapping(
                            host.add(0x110 + s * 16),
                            guest.add(0x1a0 + (14 + i) * 16),
                            16,
                        );
                        core::ptr::copy_nonoverlapping(
                            (&(*active).xmm[s] as *const [u64; 2]).cast::<u8>(),
                            guest.add(0x1a0 + s * 16),
                            16,
                        );
                    }
                }
                let host_fpsr = host.add(0x314).cast::<u32>().read_unaligned();
                let sticky = (host_fpsr & 1)
                    | ((host_fpsr & 0x1e) << 1)
                    | (((host_fpsr >> 7) & 1) << 1);
                if sticky != 0 {
                    let mxcsr = (*active).mxcsr | sticky;
                    for off in [0x34usize, 0x118usize] {
                        guest.add(off).cast::<u32>().write_unaligned(mxcsr);
                    }
                }
                // Wine under QEMU can classify the faulting store as a read.
                // The CURSE match and active epoch pin keep this PC mapped.
                // Only correct known v2 store forms on access violations.
                if exc_code == 0xc0000005 && rec.add(0x18).cast::<u32>().read_unaligned() >= 2 {
                    let insn = faulting_insn;
                    let store = insn & 0x3b400000 == 0x39000000
                        || insn & 0x3bc00c00 == 0x38000000
                        || insn & 0x3bc00c00 == 0x38000c00
                        || insn & 0x3bc00c00 == 0x38000400
                        || insn & 0x3be00c00 == 0x38200800
                        || insn & 0x3fc00000 == 0x08000000
                        || insn & 0x3ffffc00 == 0x089ffc00
                        || insn & 0x3fe00c00 == 0x19000000
                        || insn & 0x3fe00c00 == 0x38e00000
                        || insn & 0x3fe0fc00 == 0x08e0fc00
                        || insn & 0xfe400000 == 0xa8000000
                        || insn & 0x3b400000 == 0x3d000000
                        || insn & 0x3bc00c00 == 0x3c000000
                        || insn & 0x3be00c00 == 0x3c200800;
                    if store {
                        rec.add(0x20).cast::<u64>().write_unaligned(1)
                    }
                }
            }
            let mut recovered_gpr = (*active).gpr;
            for (g, h) in pins.into_iter().enumerate() {
                if persistent || h != 0 {
                    let x = host.add(8 + 8 * h as usize).cast::<u64>().read_unaligned();
                    recovered_gpr[g] = x;
                    guest.add(0x78 + 8 * g).cast::<u64>().write_unaligned(x);
                }
            }
            // BeginSimulation walks interrupted frames by guest RSP on a
            // non-local return. The pinned value may have moved since entry.
            if persistent {
                (*active.cast_mut()).gpr[hex_state::RSP] = recovered_gpr[hex_state::RSP];
            }
            let mut flags = (*active).rflags;
            if persistent {
                let host_x16 = host.add(8 + 8 * 16).cast::<usize>().read();
                if host_x16 != 0 {
                    let op = ((host_x16 as isize + hex_state::lazy_flags::OP_OFF as isize)
                        as *const u64)
                        .read_unaligned();
                    if op != 0 {
                        let lhs = ((host_x16 as isize + hex_state::lazy_flags::LHS_OFF as isize)
                            as *const u64)
                            .read_unaligned();
                        let rhs = ((host_x16 as isize + hex_state::lazy_flags::RHS_OFF as isize)
                            as *const u64)
                            .read_unaligned();
                        flags = hex_state::lazy_flags::reconstruct(flags, op, lhs, rhs);
                        guest.add(0x44).cast::<u32>().write_unaligned(flags as u32);
                    }
                }
            }
            if recipe.op != hex_state::FlagOp::None {
                let host_x6 = host.add(8 + 8 * 6).cast::<u64>().read_unaligned();
                let host_x7 = host.add(8 + 8 * 7).cast::<u64>().read_unaligned();
                let host_x9 = host.add(8 + 8 * 9).cast::<u64>().read_unaligned();
                let host_cpsr = host.add(4).cast::<u32>().read_unaligned();
                flags = recipe.reconstruct_with_t0_t1_t2_cpsr(
                    flags,
                    &recovered_gpr,
                    host_x6,
                    host_x7,
                    host_x9,
                    host_cpsr,
                );
                guest.add(0x44).cast::<u32>().write_unaligned(flags as u32);
            }
            trace!("fault pins={pins:?}");
            let local = &mut *crate::profile::local();
            if is_lrcpc_insn && (flags & 0x40000) == 0 {
                // Self-heal unaligned LDAPR/STLR on non-LSE2 hosts: mark this guest RIP
                // as unaligned, invalidate its compiled block, and let our first-chance
                // VEH resume cleanly via NtContinue -> BeginSimulation!
                crate::tso_guard::mark_unaligned(rip);
                hex_ward::invalidate_range(rip, 1);
                local.recover_misalign_rip = rip;
            }
            local.switch(crate::profile::Phase::Dispatch);
            local.leave();
            // A non-zero marker selects fault resume in BeginSimulation.
            // Keep the original CONTEXT address for the handler's return.
            *((active as usize + core::mem::size_of::<GuestState>() + 8) as *mut usize) =
                if persistent { guest as usize } else { 1 };
            *(cpu as *mut u8) = 0;
        }
    }
}

fn invalidate(addr: usize, size: usize) {
    if addr == 0 || size == 0 {
        invalidate_all();
    } else {
        invalidate_range(addr as u64, size);
    }
}
#[unsafe(no_mangle)]
extern "system" fn BTCpu64FlushInstructionCache(addr: usize, size: usize) {
    crate::pack::dirty(addr, size);
    crate::grimoire_v2::dirty(addr, size);
    invalidate(addr, size)
}
#[unsafe(no_mangle)]
extern "system" fn FlushInstructionCacheHeavy(addr: usize, size: usize) {
    crate::pack::dirty(addr, size);
    crate::grimoire_v2::dirty(addr, size);
    invalidate(addr, size)
}
#[unsafe(no_mangle)]
extern "system" fn BTCpu64NotifyMemoryDirty(addr: usize, size: usize) {
    crate::pack::dirty(addr, size);
    crate::grimoire_v2::dirty(addr, size);
    invalidate(addr, size)
}
#[unsafe(no_mangle)]
extern "system" fn BTCpu64NotifyReadFile(_: usize, buf: usize, len: usize, post: i32, status: i32) {
    if len != 0 && (post == 0 || status >= 0) {
        crate::pack::dirty(buf, len);
        crate::grimoire_v2::dirty(buf, len);
        invalidate(buf, len);
    }
}
#[unsafe(no_mangle)]
extern "system" fn NotifyMapViewOfSection(
    _: usize,
    base: usize,
    _: usize,
    size: usize,
    _: u32,
    _: u32,
) -> i32 {
    invalidate(base, size);
    crate::pack::mapped(base);
    0
}
#[unsafe(no_mangle)]
extern "system" fn NotifyUnmapViewOfSection(base: usize, post: i32, status: i32) {
    use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    const SLOTS: usize = 16;
    static UNMAP_BASE: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];
    static UNMAP_SIZE: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];
    static UNMAP_NEXT: AtomicUsize = AtomicUsize::new(0);

    if post == 0 {
        if let Some(size) = crate::tso_guard::query_allocation_extent(base as u64) {
            let idx = UNMAP_NEXT.fetch_add(1, Relaxed) & (SLOTS - 1);
            UNMAP_BASE[idx].store(base, Relaxed);
            UNMAP_SIZE[idx].store(size, Relaxed);
            crate::tso_guard::invalidate_ro_cache_range(base as u64, size);
            crate::pack::dirty(base, size);
            crate::grimoire_v2::dirty(base, size);
            invalidate_range(base as u64, size);
        } else {
            crate::tso_guard::invalidate_ro_cache_range(0, 0);
            crate::pack::dirty(base, 1);
            crate::grimoire_v2::dirty(base, 1);
            invalidate_all();
        }
    } else if status >= 0 {
        for i in 0..SLOTS {
            if UNMAP_BASE[i].load(Relaxed) == base {
                let size = UNMAP_SIZE[i].load(Relaxed);
                if size > 0 {
                    crate::tso_guard::invalidate_ro_cache_range(base as u64, size);
                    invalidate_range(base as u64, size);
                    return;
                }
            }
        }
        crate::tso_guard::invalidate_ro_cache_range(0, 0);
        crate::pack::dirty(base, 1);
        crate::grimoire_v2::dirty(base, 1);
        invalidate_all();
    }
}
#[unsafe(no_mangle)]
extern "system" fn NotifyMemoryAlloc(
    addr: usize,
    size: usize,
    _: u32,
    _: u32,
    post: i32,
    status: i32,
) {
    if post != 0 && status >= 0 {
        invalidate(addr, size);
    }
}
#[unsafe(no_mangle)]
extern "system" fn NotifyMemoryFree(addr: usize, size: usize, _: u32, post: i32, status: i32) {
    if post != 0 {
        crate::grimoire_v2::maybe_release_view();
    }
    use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    const SLOTS: usize = 16;
    static FREE_BASE: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];
    static FREE_SIZE: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];
    static FREE_NEXT: AtomicUsize = AtomicUsize::new(0);

    if size != 0 {
        if post == 0 || status >= 0 {
            crate::tso_guard::invalidate_ro_cache_range(addr as u64, size);
            invalidate(addr, size);
        }
        return;
    }
    // MEM_RELEASE passes size == 0: query exact extent on pre-call so non-code heap
    // frees are filtered in O(1) by CODE_GRANULES instead of wiping the entire JIT cache!
    if post == 0 {
        if let Some(ext) = crate::tso_guard::query_allocation_extent(addr as u64) {
            let idx = FREE_NEXT.fetch_add(1, Relaxed) & (SLOTS - 1);
            FREE_BASE[idx].store(addr, Relaxed);
            FREE_SIZE[idx].store(ext, Relaxed);
            crate::tso_guard::invalidate_ro_cache_range(addr as u64, ext);
            invalidate_range(addr as u64, ext);
        } else {
            crate::tso_guard::invalidate_ro_cache_range(0, 0);
            invalidate_all();
        }
    } else if status >= 0 {
        for i in 0..SLOTS {
            if FREE_BASE[i].load(Relaxed) == addr {
                let ext = FREE_SIZE[i].load(Relaxed);
                if ext > 0 {
                    crate::tso_guard::invalidate_ro_cache_range(addr as u64, ext);
                    invalidate_range(addr as u64, ext);
                    return;
                }
            }
        }
        crate::tso_guard::invalidate_ro_cache_range(0, 0);
        invalidate_all();
    }
}
#[unsafe(no_mangle)]
extern "system" fn NotifyMemoryProtect(addr: usize, size: usize, _: u32, post: i32, status: i32) {
    if post == 0 || status >= 0 {
        crate::tso_guard::invalidate_ro_cache_range(addr as u64, size);
        crate::grimoire_v2::dirty(addr, size);
        invalidate(addr, size);
    }
}
