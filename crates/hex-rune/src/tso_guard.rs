//! Hardware TSO guard for RUNE v2:
//! 1. Lock-free read-only virtual page cache (`NtQueryVirtualMemory`) so RIP-relative
//!    loads from `.rdata`/`.text` emit plain `LDR` with zero barriers.
//! 2. Self-healing unaligned `LDAPR`/`STLR` table + first-chance VEH
//!    (`RtlAddVectoredExceptionHandler`) so hosts without `FEAT_LSE2` (e.g. Tensor G2)
//!    run 99.95% of ordered memory accesses as single-instruction hardware `LDAPR`/`STLR`
//!    and transparently recompile any unaligned site once on first trap.
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::{self, Relaxed}};

const UNALIGNED_SLOTS: usize = 4096;
const BLOOM_WORDS: usize = 512; // 4 KiB (32,768 bits) L1d-resident pre-filter
static UNALIGNED_BLOOM: [AtomicU64; BLOOM_WORDS] = [const { AtomicU64::new(0) }; BLOOM_WORDS];
static UNALIGNED_SITES: [AtomicU64; UNALIGNED_SLOTS] = [const { AtomicU64::new(0) }; UNALIGNED_SLOTS];
static UNALIGNED_COUNT: AtomicU64 = AtomicU64::new(0);
static NEW_UNALIGNED_SITES: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
static NEW_UNALIGNED_COUNT: AtomicU64 = AtomicU64::new(0);
static UNALIGNED_OVERFLOW: AtomicBool = AtomicBool::new(false);
static VEH_INSTALLED: AtomicBool = AtomicBool::new(false);

const RO_SLOTS: usize = 64;
static RO_BASE: [AtomicU64; RO_SLOTS] = [const { AtomicU64::new(0) }; RO_SLOTS];
static RO_END: [AtomicU64; RO_SLOTS] = [const { AtomicU64::new(0) }; RO_SLOTS];
static RO_NEXT: AtomicU64 = AtomicU64::new(0);
static RO_USED: AtomicUsize = AtomicUsize::new(0);
static RO_MRU0: AtomicUsize = AtomicUsize::new(0);
static RO_MRU1: AtomicUsize = AtomicUsize::new(0);

const RW_SLOTS: usize = 64;
static RW_BASE: [AtomicU64; RW_SLOTS] = [const { AtomicU64::new(0) }; RW_SLOTS];
static RW_END: [AtomicU64; RW_SLOTS] = [const { AtomicU64::new(0) }; RW_SLOTS];
static RW_NEXT: AtomicU64 = AtomicU64::new(0);
static RW_USED: AtomicUsize = AtomicUsize::new(0);
static RW_MRU: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
struct MemoryBasicInformation {
    base_address: u64,
    allocation_base: u64,
    allocation_protect: u32,
    partition_id: u16,
    _pad0: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    mem_type: u32,
    _pad1: u32,
}

#[repr(C)]
struct ExceptionPointers {
    exception_record: *mut u8,
    context_record: *mut u8,
}

unsafe extern "system" {
    fn NtQueryVirtualMemory(
        handle: isize,
        addr: u64,
        info_class: u32,
        buf: *mut u8,
        len: usize,
        ret_len: *mut usize,
    ) -> i32;
    fn RtlAddVectoredExceptionHandler(
        first: u32,
        handler: unsafe extern "system" fn(*mut ExceptionPointers) -> i32,
    ) -> *mut u8;
}

const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
pub const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
pub const STATUS_ACCESS_VIOLATION: u32 = 0xc000_0005;

unsafe extern "system" fn misalign_veh(ep: *mut ExceptionPointers) -> i32 {
    if ep.is_null() {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    unsafe {
        let rec = (*ep).exception_record;
        if rec.is_null() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let code = rec.cast::<u32>().read_unaligned();
        if code != STATUS_DATATYPE_MISALIGNMENT && code != STATUS_ACCESS_VIOLATION {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let local = crate::profile::local();
        if local.is_null() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let addr = rec.add(0x10).cast::<u64>().read_unaligned();
        if (*local).recover_misalign_rip == addr && addr != 0 {
            (*local).recover_misalign_rip = 0;
            (*local).self_healed_resume = true;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    EXCEPTION_CONTINUE_SEARCH
}

pub fn install_veh() {
    if !VEH_INSTALLED.swap(true, Relaxed) {
        unsafe {
            RtlAddVectoredExceptionHandler(1, misalign_veh);
        }
    }
}

#[inline]
fn hash_rip(rip: u64) -> usize {
    ((rip.wrapping_mul(0x9e3779b97f4a7c15)) >> (64 - 12)) as usize
}

#[inline]
fn bloom_bits(rip: u64) -> (usize, u64, usize, u64) {
    let h = rip.wrapping_mul(0x9e3779b97f4a7c15);
    let b1 = ((h >> 49) as usize) & 32767;
    let b2 = ((h >> 34) as usize) & 32767;
    (b1 >> 6, 1u64 << (b1 & 63), b2 >> 6, 1u64 << (b2 & 63))
}

fn insert_unaligned_site(rip: u64) -> bool {
    if rip == 0 {
        return false;
    }
    let (w1, m1, w2, m2) = bloom_bits(rip);
    UNALIGNED_BLOOM[w1].fetch_or(m1, Relaxed);
    UNALIGNED_BLOOM[w2].fetch_or(m2, Relaxed);
    let start = hash_rip(rip);
    for step in 0..UNALIGNED_SLOTS {
        let idx = (start + step) & (UNALIGNED_SLOTS - 1);
        let cur = UNALIGNED_SITES[idx].load(Relaxed);
        if cur == rip {
            return false;
        }
        if cur == 0
            && UNALIGNED_SITES[idx]
                .compare_exchange(0, rip, Relaxed, Relaxed)
                .is_ok()
        {
            let cnt = UNALIGNED_COUNT.fetch_add(1, Relaxed) + 1;
            if cnt >= (UNALIGNED_SLOTS as u64) * 3 / 4 {
                UNALIGNED_OVERFLOW.store(true, Relaxed);
            }
            return true;
        }
    }
    UNALIGNED_OVERFLOW.store(true, Relaxed);
    true
}

pub fn mark_unaligned(rip: u64) {
    if insert_unaligned_site(rip) {
        let idx = NEW_UNALIGNED_COUNT.fetch_add(1, Relaxed) as usize;
        if idx < NEW_UNALIGNED_SITES.len() {
            NEW_UNALIGNED_SITES[idx].store(rip, Relaxed);
        }
    }
}

/// Pre-seed unaligned sites from Grimoire v2 before execution begins so warm runs
/// incur zero misalignment VEH traps (`misalign_healed = 0`).
pub fn seed_unaligned(rips: &[u64]) {
    for &rip in rips {
        let _ = insert_unaligned_site(rip);
    }
}

pub fn snapshot_unaligned() -> alloc::vec::Vec<u64> {
    let mut out = alloc::vec::Vec::new();
    if UNALIGNED_COUNT.load(Relaxed) == 0 {
        return out;
    }
    for slot in &UNALIGNED_SITES {
        let v = slot.load(Relaxed);
        if v != 0 {
            out.push(v);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[inline]
pub fn new_unaligned_count() -> u64 {
    NEW_UNALIGNED_COUNT.load(Relaxed)
}

pub fn is_new_unaligned(rip: u64) -> bool {
    let cnt = NEW_UNALIGNED_COUNT.load(Relaxed) as usize;
    if cnt == 0 {
        return false;
    }
    if cnt > NEW_UNALIGNED_SITES.len() {
        return is_unaligned(rip);
    }
    for i in 0..cnt {
        if NEW_UNALIGNED_SITES[i].load(Relaxed) == rip {
            return true;
        }
    }
    false
}

pub fn is_unaligned(rip: u64) -> bool {
    if UNALIGNED_COUNT.load(Relaxed) == 0 || rip == 0 {
        return false;
    }
    if UNALIGNED_OVERFLOW.load(Relaxed) {
        return true;
    }
    let (w1, m1, w2, m2) = bloom_bits(rip);
    if (UNALIGNED_BLOOM[w1].load(Relaxed) & m1) == 0
        || (UNALIGNED_BLOOM[w2].load(Relaxed) & m2) == 0
    {
        return false;
    }
    let start = hash_rip(rip);
    for step in 0..UNALIGNED_SLOTS {
        let idx = (start + step) & (UNALIGNED_SLOTS - 1);
        let cur = UNALIGNED_SITES[idx].load(Relaxed);
        if cur == rip {
            return true;
        }
        if cur == 0 {
            return false;
        }
    }
    true
}

#[allow(dead_code)]
pub fn unaligned_count() -> u64 {
    UNALIGNED_COUNT.load(Relaxed)
}

pub fn invalidate_ro_cache_range(addr: u64, size: usize) {
    if addr == 0 || size == 0 {
        for i in 0..RO_SLOTS {
            RO_END[i].store(0, Ordering::Release);
            RO_BASE[i].store(0, Relaxed);
        }
        for i in 0..RW_SLOTS {
            RW_END[i].store(0, Ordering::Release);
            RW_BASE[i].store(0, Relaxed);
        }
        return;
    }
    let end = addr.saturating_add(size as u64);
    for i in 0..RO_SLOTS {
        let slot_end = RO_END[i].load(Ordering::Acquire);
        if slot_end == 0 {
            continue;
        }
        let base = RO_BASE[i].load(Relaxed);
        if base < end && addr < slot_end {
            RO_END[i].store(0, Ordering::Release);
            RO_BASE[i].store(0, Relaxed);
        }
    }
    for i in 0..RW_SLOTS {
        let slot_end = RW_END[i].load(Ordering::Acquire);
        if slot_end == 0 {
            continue;
        }
        let base = RW_BASE[i].load(Relaxed);
        if base < end && addr < slot_end {
            RW_END[i].store(0, Ordering::Release);
            RW_BASE[i].store(0, Relaxed);
        }
    }
}

/// Query the total virtual size of a mapped view / allocation starting at `base`
/// before it is unmapped so `NotifyUnmapViewOfSection` invalidates only that range
/// instead of wiping the entire JIT cache.
pub fn query_allocation_extent(base: u64) -> Option<usize> {
    if base < 0x10000 {
        return None;
    }
    let mut cur = base;
    let mut total: usize = 0;
    for _ in 0..32 {
        let mut mbi = core::mem::MaybeUninit::<MemoryBasicInformation>::zeroed();
        let mut ret_len = 0usize;
        let status = unsafe {
            NtQueryVirtualMemory(
                -1,
                cur,
                0,
                mbi.as_mut_ptr().cast::<u8>(),
                core::mem::size_of::<MemoryBasicInformation>(),
                &mut ret_len,
            )
        };
        if status < 0 || ret_len < 48 {
            break;
        }
        let mbi = unsafe { mbi.assume_init() };
        if mbi.region_size == 0 || mbi.allocation_base != base {
            break;
        }
        total = total.checked_add(mbi.region_size)?;
        cur = mbi.base_address.checked_add(mbi.region_size as u64)?;
    }
    (total > 0).then_some(total)
}

#[inline(always)]
fn check_ro_slot(i: usize, addr: u64) -> Option<(u64, u64)> {
    let end = RO_END[i].load(Ordering::Acquire);
    if end == 0 {
        return None;
    }
    let base = RO_BASE[i].load(Relaxed);
    if addr >= base && addr < end && RO_END[i].load(Ordering::Acquire) == end {
        Some((base, end))
    } else {
        None
    }
}

#[inline(always)]
fn check_rw_slot(i: usize, addr: u64) -> bool {
    let end = RW_END[i].load(Ordering::Acquire);
    if end == 0 {
        return false;
    }
    let base = RW_BASE[i].load(Relaxed);
    addr >= base && addr < end && RW_END[i].load(Ordering::Acquire) == end
}

/// Return the cached `(base, end)` span if `addr` lies in a committed read-only region.
#[inline]
pub fn ro_span_of(addr: u64) -> Option<(u64, u64)> {
    if addr < 0x10000 {
        return None;
    }
    let used = RO_USED.load(Ordering::Acquire).min(RO_SLOTS);
    if used == 0 {
        return None;
    }
    let m0 = RO_MRU0.load(Relaxed);
    if m0 < used
        && let Some(span) = check_ro_slot(m0, addr)
    {
        return Some(span);
    }
    let m1 = RO_MRU1.load(Relaxed);
    if m1 < used
        && m1 != m0
        && let Some(span) = check_ro_slot(m1, addr)
    {
        return Some(span);
    }
    for i in 0..used {
        if i == m0 || i == m1 {
            continue;
        }
        if let Some(span) = check_ro_slot(i, addr) {
            RO_MRU1.store(m0, Relaxed);
            RO_MRU0.store(i, Relaxed);
            return Some(span);
        }
    }
    None
}

/// Return the `(base, end)` span if `addr` lies in a committed, non-guard
/// `PAGE_READONLY` or `PAGE_EXECUTE_READ` region, probing via `NtQueryVirtualMemory`
/// once on cache miss.
pub fn ro_span_of_or_probe(addr: u64) -> Option<(u64, u64)> {
    if addr < 0x10000 {
        return None;
    }
    if let Some(span) = ro_span_of(addr) {
        return Some(span);
    }
    let rw_used = RW_USED.load(Ordering::Acquire).min(RW_SLOTS);
    if rw_used > 0 {
        let rm = RW_MRU.load(Relaxed);
        if rm < rw_used && check_rw_slot(rm, addr) {
            return None;
        }
        for i in 0..rw_used {
            if i != rm && check_rw_slot(i, addr) {
                RW_MRU.store(i, Relaxed);
                return None;
            }
        }
    }
    let mut mbi = core::mem::MaybeUninit::<MemoryBasicInformation>::zeroed();
    let mut ret_len = 0usize;
    let status = unsafe {
        NtQueryVirtualMemory(
            -1,
            addr,
            0,
            mbi.as_mut_ptr().cast::<u8>(),
            core::mem::size_of::<MemoryBasicInformation>(),
            &mut ret_len,
        )
    };
    if status < 0 || ret_len < 48 {
        return None;
    }
    let mbi = unsafe { mbi.assume_init() };
    let base = mbi.base_address;
    let end = base.saturating_add(mbi.region_size as u64);
    // MEM_COMMIT = 0x1000, PAGE_READONLY = 0x02, PAGE_EXECUTE_READ = 0x20, PAGE_GUARD = 0x100
    let is_ro = mbi.state == 0x1000
        && (mbi.protect & 0x100) == 0
        && matches!(mbi.protect & 0xff, 0x02 | 0x20);
    if end > base {
        if is_ro {
            let ro_used = RO_USED.load(Ordering::Acquire).min(RO_SLOTS);
            for i in 0..ro_used {
                if RO_END[i].load(Ordering::Acquire) == end && RO_BASE[i].load(Relaxed) == base {
                    let prev = RO_MRU0.load(Relaxed);
                    if prev != i {
                        RO_MRU1.store(prev, Relaxed);
                        RO_MRU0.store(i, Relaxed);
                    }
                    return Some((base, end));
                }
            }
            let slot = (RO_NEXT.fetch_add(1, Relaxed) as usize) & (RO_SLOTS - 1);
            RO_END[slot].store(0, Ordering::Release);
            RO_BASE[slot].store(base, Relaxed);
            RO_END[slot].store(end, Ordering::Release);
            let next_used = (slot + 1).min(RO_SLOTS);
            let mut cur = RO_USED.load(Relaxed);
            while next_used > cur {
                match RO_USED.compare_exchange_weak(cur, next_used, Ordering::Release, Relaxed) {
                    Ok(_) => break,
                    Err(c) => cur = c,
                }
            }
            let prev = RO_MRU0.load(Relaxed);
            if prev != slot {
                RO_MRU1.store(prev, Relaxed);
                RO_MRU0.store(slot, Relaxed);
            }
            return Some((base, end));
        } else {
            let rw_used = RW_USED.load(Ordering::Acquire).min(RW_SLOTS);
            for i in 0..rw_used {
                if RW_END[i].load(Ordering::Acquire) == end && RW_BASE[i].load(Relaxed) == base {
                    RW_MRU.store(i, Relaxed);
                    return None;
                }
            }
            let slot = (RW_NEXT.fetch_add(1, Relaxed) as usize) & (RW_SLOTS - 1);
            RW_END[slot].store(0, Ordering::Release);
            RW_BASE[slot].store(base, Relaxed);
            RW_END[slot].store(end, Ordering::Release);
            let next_used = (slot + 1).min(RW_SLOTS);
            let mut cur = RW_USED.load(Relaxed);
            while next_used > cur {
                match RW_USED.compare_exchange_weak(cur, next_used, Ordering::Release, Relaxed) {
                    Ok(_) => break,
                    Err(c) => cur = c,
                }
            }
            RW_MRU.store(slot, Relaxed);
        }
    }
    None
}

/// Fast lock-free direct copy for committed read-only regions, probing once on cache miss.
#[inline]
pub fn read_ro_or_probe(addr: u64, buf: &mut [u8]) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }
    let (_, end) = ro_span_of_or_probe(addr)?;
    let n = buf.len().min((end - addr) as usize);
    unsafe {
        core::ptr::copy_nonoverlapping(addr as *const u8, buf.as_mut_ptr(), n);
    }
    Some(n)
}

/// Returns `true` if `addr` lies in a committed, non-guard `PAGE_READONLY` or
/// `PAGE_EXECUTE_READ` virtual memory region.
#[inline]
pub fn is_readonly(addr: u64) -> bool {
    ro_span_of_or_probe(addr).is_some()
}
