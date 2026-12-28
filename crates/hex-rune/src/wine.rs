#![allow(non_snake_case)]
use crate::{GuestState, context, cpu, runtime::area};
use hex_ward::{invalidate_all, invalidate_range};

#[unsafe(no_mangle)]
extern "system" fn ProcessInit() -> i32 {
    trace!("ProcessInit");
    crate::config::init();
    0
}
#[unsafe(no_mangle)]
extern "system" fn ThreadInit() -> i32 {
    crate::dispatch::THREADS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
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
        crate::dispatch::report();
    }
    trace!("ProcessTerm process={process:#x} post={post} status={status:#x}");
}
#[unsafe(no_mangle)]
extern "system" fn ThreadTerm(thread: usize, exit: i32) {
    if thread == 0 || thread == usize::MAX - 1 {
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
        if let Some((rip, _, pins)) = hex_curse::lookup_fault(pc) {
            crate::runtime::log(format_args!(
                "fault rip={rip:#x} exception={:#x} address={:#x}",
                rec.cast::<u32>().read_unaligned(),
                rec.add(0x28).cast::<u64>().read_unaligned()
            ));
            if persistent != (pins == hex_state::V2_GPRS) {
                return;
            }
            context::repair(rec, guest, active, rip);
            if persistent {
                core::ptr::copy_nonoverlapping(host.add(0x110), guest.add(0x1a0), 14 * 16);
                // Wine under QEMU can classify the faulting store as a read.
                // The CURSE match and active epoch pin keep this PC mapped.
                // Only correct known v2 store forms on access violations.
                if rec.cast::<u32>().read_unaligned() == 0xc0000005
                    && rec.add(0x18).cast::<u32>().read_unaligned() >= 2
                {
                    let insn = (pc as *const u32).read_unaligned();
                    let store = insn & 0x3b400000 == 0x39000000
                        || insn == 0xf81f8de6
                        || insn & 0x3f400000 == 0x08000000;
                    if store {
                        rec.add(0x20).cast::<u64>().write_unaligned(1)
                    }
                }
            }
            for (g, h) in pins.into_iter().enumerate() {
                if persistent || h != 0 {
                    let x = host.add(8 + 8 * h as usize).cast::<u64>().read_unaligned();
                    guest.add(0x78 + 8 * g).cast::<u64>().write_unaligned(x);
                }
            }
            trace!("fault pins={pins:?}");
            let local = &mut *crate::profile::local();
            local.switch(crate::profile::Phase::Dispatch);
            local.leave();
            // Mark this frame for reuse by the next BeginSimulation.
            *((active as usize + 0x308) as *mut usize) = 1;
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
    invalidate(addr, size)
}
#[unsafe(no_mangle)]
extern "system" fn FlushInstructionCacheHeavy(addr: usize, size: usize) {
    crate::pack::dirty(addr, size);
    invalidate(addr, size)
}
#[unsafe(no_mangle)]
extern "system" fn BTCpu64NotifyMemoryDirty(addr: usize, size: usize) {
    crate::pack::dirty(addr, size);
    invalidate(addr, size)
}
#[unsafe(no_mangle)]
extern "system" fn BTCpu64NotifyReadFile(_: usize, buf: usize, len: usize, post: i32, status: i32) {
    if len != 0 && (post == 0 || status >= 0) {
        crate::pack::dirty(buf, len);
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
    if post == 0 || status >= 0 {
        crate::pack::dirty(base, 1);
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
    if post == 0 || status >= 0 {
        invalidate(addr, size);
    }
}
#[unsafe(no_mangle)]
extern "system" fn NotifyMemoryProtect(addr: usize, size: usize, _: u32, post: i32, status: i32) {
    if post == 0 || status >= 0 {
        invalidate(addr, size);
    }
}
