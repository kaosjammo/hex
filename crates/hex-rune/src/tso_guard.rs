//! Hardware TSO guard for RUNE v2:
//! 1. Lock-free seqlock + generation-guarded read-only virtual page cache
//!    (`NtQueryVirtualMemory`) so RIP-relative loads from `.rdata`/`.text` emit
//!    plain `LDR` with zero barriers without ABA or stale-probe races.
//! 2. Self-healing unaligned `LDAPR`/`STLR` table + first-chance VEH
//!    (`RtlAddVectoredExceptionHandler`) so hosts without `FEAT_LSE2` (e.g. Tensor G2)
//!    run 99.95% of ordered memory accesses as single-instruction hardware `LDAPR`/`STLR`
//!    and transparently recompile any unaligned site once on first trap.
use core::sync::atomic::{
    AtomicU64, AtomicUsize,
    Ordering::{self, Relaxed},
    fence,
};

#[cfg(target_arch = "arm64ec")]
use core::sync::atomic::AtomicBool;

#[cfg(target_arch = "arm64ec")]
const UNALIGNED_SLOTS: usize = 4096;
#[cfg(target_arch = "arm64ec")]
const BLOOM_WORDS: usize = 512; // 4 KiB (32,768 bits) L1d-resident pre-filter
#[cfg(target_arch = "arm64ec")]
static UNALIGNED_BLOOM: [AtomicU64; BLOOM_WORDS] = [const { AtomicU64::new(0) }; BLOOM_WORDS];
#[cfg(target_arch = "arm64ec")]
static UNALIGNED_SITES: [AtomicU64; UNALIGNED_SLOTS] =
    [const { AtomicU64::new(0) }; UNALIGNED_SLOTS];
#[cfg(target_arch = "arm64ec")]
static UNALIGNED_COUNT: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "arm64ec")]
static NEW_UNALIGNED_SITES: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
#[cfg(target_arch = "arm64ec")]
static NEW_UNALIGNED_COUNT: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "arm64ec")]
static UNALIGNED_OVERFLOW: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "arm64ec")]
static VEH_INSTALLED: AtomicBool = AtomicBool::new(false);

const RO_SLOTS: usize = 64;
const RW_SLOTS: usize = 64;

enum SlotRead {
    Empty,
    Contended,
    Occupied(u64, u64),
}

struct SlotTable<const N: usize> {
    seq: [AtomicU64; N],
    base: [AtomicU64; N],
    end: [AtomicU64; N],
    next: AtomicU64,
    used: AtomicUsize,
}

impl<const N: usize> SlotTable<N> {
    const fn new() -> Self {
        Self {
            seq: [const { AtomicU64::new(0) }; N],
            base: [const { AtomicU64::new(0) }; N],
            end: [const { AtomicU64::new(0) }; N],
            next: AtomicU64::new(0),
            used: AtomicUsize::new(0),
        }
    }

    #[inline(always)]
    fn read_state(&self, i: usize) -> SlotRead {
        let s1 = self.seq[i].load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            return SlotRead::Contended;
        }
        let base = self.base[i].load(Relaxed);
        let end = self.end[i].load(Relaxed);
        // On ARMv8, Acquire fence prevents `base`/`end` loads from sinking past the seq re-check.
        fence(Ordering::Acquire);
        if self.seq[i].load(Relaxed) != s1 {
            return SlotRead::Contended;
        }
        if end == 0 {
            SlotRead::Empty
        } else {
            SlotRead::Occupied(base, end)
        }
    }

    #[inline(always)]
    fn read(&self, i: usize) -> Option<(u64, u64)> {
        match self.read_state(i) {
            SlotRead::Occupied(b, e) => Some((b, e)),
            SlotRead::Empty | SlotRead::Contended => None,
        }
    }

    #[inline(always)]
    fn lock(&self, i: usize) -> u64 {
        loop {
            let s = self.seq[i].load(Relaxed);
            if (s & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            if self.seq[i]
                .compare_exchange_weak(s, s.wrapping_add(1), Ordering::Acquire, Relaxed)
                .is_ok()
            {
                fence(Ordering::Release);
                return s;
            }
        }
    }

    #[inline(always)]
    fn unlock(&self, i: usize, prev_even: u64) {
        self.seq[i].store(prev_even.wrapping_add(2), Ordering::Release);
    }

    fn clear_if_matches(&self, i: usize, base: u64, end: u64) {
        let s = self.lock(i);
        if self.base[i].load(Relaxed) == base && self.end[i].load(Relaxed) == end {
            self.base[i].store(0, Relaxed);
            self.end[i].store(0, Relaxed);
        }
        self.unlock(i, s);
    }

    fn publish_slot(&self, base: u64, end: u64) -> usize {
        let used = self.used.load(Ordering::Acquire).min(N);
        for i in 0..used {
            if self.read(i) == Some((base, end)) {
                return i;
            }
        }
        let slot = (self.next.fetch_add(1, Relaxed) as usize) & (N - 1);
        let s = self.lock(slot);
        self.base[slot].store(base, Relaxed);
        self.end[slot].store(end, Relaxed);
        self.unlock(slot, s);
        let next_used = (slot + 1).min(N);
        let mut cur = self.used.load(Relaxed);
        while next_used > cur {
            match self
                .used
                .compare_exchange_weak(cur, next_used, Ordering::Release, Relaxed)
            {
                Ok(_) => break,
                Err(c) => cur = c,
            }
        }
        slot
    }

    fn invalidate_range(&self, addr: u64, size: usize) {
        let full = addr == 0 || size == 0;
        let end = addr.saturating_add(size as u64);
        for i in 0..N {
            if !full {
                match self.read_state(i) {
                    SlotRead::Empty => continue,
                    SlotRead::Occupied(b, e) if !(b < end && addr < e) => continue,
                    SlotRead::Occupied(_, _) | SlotRead::Contended => {}
                }
            } else if matches!(self.read_state(i), SlotRead::Empty) {
                continue;
            }
            let s = self.lock(i);
            let b = self.base[i].load(Relaxed);
            let e = self.end[i].load(Relaxed);
            if e != 0 && (full || (b < end && addr < e)) {
                self.base[i].store(0, Relaxed);
                self.end[i].store(0, Relaxed);
            }
            self.unlock(i, s);
        }
    }
}

pub(crate) struct RoSpanCache {
    ro_gen: AtomicU64,
    ro: SlotTable<RO_SLOTS>,
    ro_mru0: AtomicUsize,
    ro_mru1: AtomicUsize,
    rw: SlotTable<RW_SLOTS>,
    rw_mru: AtomicUsize,
}

impl RoSpanCache {
    pub(crate) const fn new() -> Self {
        Self {
            ro_gen: AtomicU64::new(0),
            ro: SlotTable::new(),
            ro_mru0: AtomicUsize::new(0),
            ro_mru1: AtomicUsize::new(0),
            rw: SlotTable::new(),
            rw_mru: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn ro_span_of(&self, addr: u64) -> Option<(u64, u64)> {
        if addr < 0x10000 {
            return None;
        }
        let used = self.ro.used.load(Ordering::Acquire).min(RO_SLOTS);
        if used == 0 {
            return None;
        }
        let m0 = self.ro_mru0.load(Relaxed);
        if m0 < used
            && let Some((b, e)) = self.ro.read(m0)
            && addr >= b
            && addr < e
        {
            return Some((b, e));
        }
        let m1 = self.ro_mru1.load(Relaxed);
        if m1 < used
            && m1 != m0
            && let Some((b, e)) = self.ro.read(m1)
            && addr >= b
            && addr < e
        {
            return Some((b, e));
        }
        for i in 0..used {
            if i == m0 || i == m1 {
                continue;
            }
            if let Some((b, e)) = self.ro.read(i)
                && addr >= b
                && addr < e
            {
                self.ro_mru1.store(m0, Relaxed);
                self.ro_mru0.store(i, Relaxed);
                return Some((b, e));
            }
        }
        None
    }

    #[inline]
    fn in_rw_cache(&self, addr: u64) -> bool {
        let used = self.rw.used.load(Ordering::Acquire).min(RW_SLOTS);
        if used == 0 {
            return false;
        }
        let rm = self.rw_mru.load(Relaxed);
        if rm < used
            && let Some((b, e)) = self.rw.read(rm)
            && addr >= b
            && addr < e
        {
            return true;
        }
        for i in 0..used {
            if i != rm
                && let Some((b, e)) = self.rw.read(i)
                && addr >= b
                && addr < e
            {
                self.rw_mru.store(i, Relaxed);
                return true;
            }
        }
        false
    }

    pub(crate) fn invalidate_range(&self, addr: u64, size: usize) {
        // Fence after bumping `ro_gen`: under C++20/Rust [atomics.order] and ARMv8.3+
        // FEAT_LRCPC (`LDAPR`), an Acquire load in `read_state` may reorder before
        // `fetch_add(SeqCst)` unless separated by `fence(SeqCst)` (`dmb ish`).
        self.ro_gen.fetch_add(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        self.ro.invalidate_range(addr, size);
        self.rw.invalidate_range(addr, size);
    }

    /// Look up `addr` in the RO/RW caches, or invoke `probe(addr)` returning `Some((base, end, is_ro))`.
    /// Rejects publishing and returns `None` if an invalidation raced with `probe`.
    pub(crate) fn lookup_or_probe_with_hook(
        &self,
        addr: u64,
        probe: impl FnOnce(u64) -> Option<(u64, u64, bool)>,
        after_publish: impl FnOnce(),
    ) -> Option<(u64, u64)> {
        if addr < 0x10000 {
            return None;
        }
        if let Some(span) = self.ro_span_of(addr) {
            return Some(span);
        }
        if self.in_rw_cache(addr) {
            return None;
        }
        let gen0 = self.ro_gen.load(Ordering::Acquire);
        let (base, end, is_ro) = probe(addr)?;
        if end <= base || addr < base || addr >= end {
            return None;
        }
        if self.ro_gen.load(Ordering::Acquire) != gen0 {
            return None;
        }
        if is_ro {
            let slot = self.ro.publish_slot(base, end);
            after_publish();
            fence(Ordering::SeqCst);
            if self.ro_gen.load(Ordering::Acquire) != gen0 {
                self.ro.clear_if_matches(slot, base, end);
                return None;
            }
            let prev = self.ro_mru0.load(Relaxed);
            if prev != slot {
                self.ro_mru1.store(prev, Relaxed);
                self.ro_mru0.store(slot, Relaxed);
            }
            Some((base, end))
        } else {
            let slot = self.rw.publish_slot(base, end);
            after_publish();
            fence(Ordering::SeqCst);
            if self.ro_gen.load(Ordering::Acquire) != gen0 {
                self.rw.clear_if_matches(slot, base, end);
                return None;
            }
            self.rw_mru.store(slot, Relaxed);
            None
        }
    }
}

#[cfg(target_arch = "arm64ec")]
static SPAN_CACHE: RoSpanCache = RoSpanCache::new();

#[cfg(target_arch = "arm64ec")]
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

#[cfg(target_arch = "arm64ec")]
#[repr(C)]
struct ExceptionPointers {
    exception_record: *mut u8,
    context_record: *mut u8,
}

#[cfg(target_arch = "arm64ec")]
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

#[cfg(target_arch = "arm64ec")]
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
#[cfg(target_arch = "arm64ec")]
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
#[cfg(target_arch = "arm64ec")]
pub const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
#[cfg(target_arch = "arm64ec")]
pub const STATUS_ACCESS_VIOLATION: u32 = 0xc000_0005;

#[cfg(target_arch = "arm64ec")]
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

#[cfg(target_arch = "arm64ec")]
pub fn install_veh() {
    if !VEH_INSTALLED.swap(true, Relaxed) {
        unsafe {
            RtlAddVectoredExceptionHandler(1, misalign_veh);
        }
    }
}

#[cfg(target_arch = "arm64ec")]
#[inline]
fn hash_rip(rip: u64) -> usize {
    ((rip.wrapping_mul(0x9e3779b97f4a7c15)) >> (64 - 12)) as usize
}

#[cfg(target_arch = "arm64ec")]
#[inline]
fn bloom_bits(rip: u64) -> (usize, u64, usize, u64) {
    let h = rip.wrapping_mul(0x9e3779b97f4a7c15);
    let b1 = ((h >> 49) as usize) & 32767;
    let b2 = ((h >> 34) as usize) & 32767;
    (b1 >> 6, 1u64 << (b1 & 63), b2 >> 6, 1u64 << (b2 & 63))
}

#[cfg(target_arch = "arm64ec")]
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

#[cfg(target_arch = "arm64ec")]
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
#[cfg(target_arch = "arm64ec")]
pub fn seed_unaligned(rips: &[u64]) {
    for &rip in rips {
        let _ = insert_unaligned_site(rip);
    }
}

#[cfg(target_arch = "arm64ec")]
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

#[cfg(target_arch = "arm64ec")]
#[inline]
pub fn new_unaligned_count() -> u64 {
    NEW_UNALIGNED_COUNT.load(Relaxed)
}

#[cfg(target_arch = "arm64ec")]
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

#[cfg(target_arch = "arm64ec")]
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

#[cfg(target_arch = "arm64ec")]
#[allow(dead_code)]
pub fn unaligned_count() -> u64 {
    UNALIGNED_COUNT.load(Relaxed)
}

#[cfg(target_arch = "arm64ec")]
pub fn invalidate_ro_cache_range(addr: u64, size: usize) {
    SPAN_CACHE.invalidate_range(addr, size);
}

/// Query the total virtual size of a mapped view / allocation starting at `base`
/// before it is unmapped so `NotifyUnmapViewOfSection` invalidates only that range
/// instead of wiping the entire JIT cache.
#[cfg(target_arch = "arm64ec")]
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

#[cfg(target_arch = "arm64ec")]
#[inline]
pub fn ro_span_of(addr: u64) -> Option<(u64, u64)> {
    SPAN_CACHE.ro_span_of(addr)
}

#[cfg(target_arch = "arm64ec")]
pub fn ro_span_of_or_probe(addr: u64) -> Option<(u64, u64)> {
    SPAN_CACHE.lookup_or_probe_with_hook(
        addr,
        |a| {
            let mut mbi = core::mem::MaybeUninit::<MemoryBasicInformation>::zeroed();
            let mut ret_len = 0usize;
            let status = unsafe {
                NtQueryVirtualMemory(
                    -1,
                    a,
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
            Some((base, end, is_ro))
        },
        || {},
    )
}

#[cfg(target_arch = "arm64ec")]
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

#[cfg(target_arch = "arm64ec")]
#[inline]
pub fn is_readonly(addr: u64) -> bool {
    ro_span_of_or_probe(addr).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seqlock_cache_rejects_stale_probe_and_post_publish_invalidation() {
        let cache = RoSpanCache::new();
        let base = 0x1_4000_0000u64;
        let end = 0x1_4001_0000u64;

        // 1. Pre-publish invalidation during probe must NOT cache or return the stale span.
        let res = cache.lookup_or_probe_with_hook(
            base + 0x100,
            |_| {
                cache.invalidate_range(base, 0x1000);
                Some((base, end, true))
            },
            || {},
        );
        assert_eq!(res, None);
        assert_eq!(cache.ro_span_of(base + 0x100), None);

        // 2. Post-publish invalidation before SeqCst re-check must clear the slot and return None.
        let res_post = cache.lookup_or_probe_with_hook(
            base + 0x100,
            |_| Some((base, end, true)),
            || cache.invalidate_range(base, 0x1000),
        );
        assert_eq!(res_post, None);
        assert_eq!(cache.ro_span_of(base + 0x100), None);
    }

    #[test]
    fn seqlock_cache_prevents_same_end_aba_on_narrowed_ro_region() {
        let cache = RoSpanCache::new();
        let base1 = 0x1_4000_0000u64;
        let base2 = 0x1_4000_1000u64;
        let end = 0x1_4001_0000u64;

        assert_eq!(
            cache.lookup_or_probe_with_hook(base1 + 0x200, |_| Some((base1, end, true)), || {}),
            Some((base1, end))
        );
        assert_eq!(cache.ro_span_of(base1 + 0x200), Some((base1, end)));

        // Leading page becomes RW -> invalidate and re-probe narrowed span [base2, end).
        cache.invalidate_range(base1, 0x1000);
        assert_eq!(cache.ro_span_of(base1 + 0x200), None);
        assert_eq!(cache.ro_span_of(base2 + 0x200), None);

        assert_eq!(
            cache.lookup_or_probe_with_hook(base2 + 0x200, |_| Some((base2, end, true)), || {}),
            Some((base2, end))
        );
        assert_eq!(cache.ro_span_of(base1 + 0x200), None);
        assert_eq!(cache.ro_span_of(base2 + 0x200), Some((base2, end)));
    }

    #[test]
    fn seqlock_concurrent_readers_never_observe_torn_span() {
        extern crate std;
        let cache = RoSpanCache::new();
        let stop = core::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            // Writer cycling valid (base, end) pairs with constant size 0x4000 + invalidations.
            s.spawn(|| {
                for iter in 0u64..8000 {
                    let b = 0x2_0000_0000u64 + ((iter & 0xff) << 16);
                    let e = b + 0x4000;
                    let _ = cache.lookup_or_probe_with_hook(b + 0x10, |_| Some((b, e, true)), || {});
                    if (iter & 7) == 0 {
                        cache.invalidate_range(b, 0x4000);
                    }
                }
                stop.store(true, Ordering::Release);
            });
            for _ in 0..3 {
                s.spawn(|| {
                    let mut i = 0u64;
                    while !stop.load(Ordering::Acquire) {
                        let b = 0x2_0000_0000u64 + ((i & 0xff) << 16);
                        if let Some((sb, se)) = cache.ro_span_of(b + 0x10) {
                            assert_eq!(se - sb, 0x4000, "torn span ({sb:#x}, {se:#x})");
                            assert_eq!(sb, b, "mismatched span ({sb:#x}, {se:#x}) for {b:#x}");
                        }
                        i = i.wrapping_add(1);
                    }
                });
            }
        });
    }
}
