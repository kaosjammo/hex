//! Coalesced 1 MiB page-granular arena pool for medium-large allocations
//! (`4 KiB < size <= 64 KiB`, `align <= 4096`).
//!
//! On Wine/Android, direct `NtAllocateVirtualMemory` reserves 64 KiB VA granules
//! per call and leaves unmapped holes between 16/32 KiB chunks, creating hundreds
//! of distinct Linux VMAs. Packing 8..64 KiB chunks into 1 MiB arenas collapses
//! ~250 VMAs into ~6 VMAs while preserving lazy OS demand-paging and full
//! `MEM_RELEASE` reclamation when an arena empties.

use core::sync::atomic::{
    AtomicBool,
    Ordering::{Acquire, Relaxed, Release},
};

pub const PAGE_SIZE: usize = 4096;
pub const LARGE_ARENA_PAGES: usize = 256;
pub const LARGE_ARENA_SIZE: usize = LARGE_ARENA_PAGES * PAGE_SIZE;
#[cfg_attr(test, allow(dead_code))]
pub const LARGE_MIN_BYTES: usize = PAGE_SIZE + 1;
#[cfg_attr(test, allow(dead_code))]
pub const LARGE_MAX_BYTES: usize = 64 * 1024;
const MAX_LARGE_ARENAS: usize = 64;

#[derive(Clone, Copy)]
struct ArenaSlot {
    base: usize,
    used: [u64; 4],
    dirty: [u64; 4],
}

impl ArenaSlot {
    const fn empty() -> Self {
        Self {
            base: 0,
            used: [0; 4],
            dirty: [0; 4],
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.used == [0; 4]
    }

    /// Find the first contiguous run of `n_pages` (`1..=16`) zero bits in `self.used`.
    fn find_run(&self, n_pages: usize) -> Option<usize> {
        debug_assert!((1..=64).contains(&n_pages));
        let mask: u64 = if n_pages == 64 {
            u64::MAX
        } else {
            (1u64 << n_pages) - 1
        };
        for w in 0..4 {
            let cur = self.used[w];
            if cur == u64::MAX {
                continue;
            }
            let free = !cur;
            // Fast path: check runs contained entirely within word `w`.
            let max_bit = 64 - n_pages;
            let mut bit = free.trailing_zeros() as usize;
            while bit <= max_bit {
                if ((cur >> bit) & mask) == 0 {
                    return Some(w * 64 + bit);
                }
                let next_one = (cur >> bit).trailing_zeros() as usize;
                let after_ones = (!cur >> (bit + next_one)).trailing_zeros() as usize;
                bit += next_one + after_ones;
            }
            if w < 3 && n_pages > 1 {
                let tail_zeros = cur.leading_zeros() as usize;
                if tail_zeros > 0 && tail_zeros < n_pages {
                    let need_next = n_pages - tail_zeros;
                    let next_mask = (1u64 << need_next) - 1;
                    if (self.used[w + 1] & next_mask) == 0 {
                        return Some((w + 1) * 64 - tail_zeros);
                    }
                }
            }
        }
        None
    }

    /// Mark `[start_page .. start_page + n_pages)` used and dirty; returns `true`
    /// if any page in the run was previously used (so `alloc_zeroed` must zero it).
    fn claim_run(&mut self, start_page: usize, n_pages: usize) -> bool {
        let mut was_dirty = false;
        let w = start_page >> 6;
        let off = start_page & 63;
        let lo_bits = (64 - off).min(n_pages);
        let lo_mask = if lo_bits == 64 {
            u64::MAX
        } else {
            ((1u64 << lo_bits) - 1) << off
        };
        debug_assert_eq!(self.used[w] & lo_mask, 0);
        if (self.dirty[w] & lo_mask) != 0 {
            was_dirty = true;
        }
        self.used[w] |= lo_mask;
        self.dirty[w] |= lo_mask;
        let hi_bits = n_pages - lo_bits;
        if hi_bits > 0 {
            let hi_mask = (1u64 << hi_bits) - 1;
            debug_assert_eq!(self.used[w + 1] & hi_mask, 0);
            if (self.dirty[w + 1] & hi_mask) != 0 {
                was_dirty = true;
            }
            self.used[w + 1] |= hi_mask;
            self.dirty[w + 1] |= hi_mask;
        }
        was_dirty
    }

    fn release_run(&mut self, start_page: usize, n_pages: usize) {
        let w = start_page >> 6;
        let off = start_page & 63;
        let lo_bits = (64 - off).min(n_pages);
        let lo_mask = if lo_bits == 64 {
            u64::MAX
        } else {
            ((1u64 << lo_bits) - 1) << off
        };
        self.used[w] &= !lo_mask;
        let hi_bits = n_pages - lo_bits;
        if hi_bits > 0 {
            let hi_mask = (1u64 << hi_bits) - 1;
            self.used[w + 1] &= !hi_mask;
        }
    }
}

struct PoolInner {
    arenas: [ArenaSlot; MAX_LARGE_ARENAS],
    active: usize,
}

pub struct LargeArenaPool {
    lock: AtomicBool,
    inner: core::cell::UnsafeCell<PoolInner>,
}

unsafe impl Sync for LargeArenaPool {}

impl LargeArenaPool {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: core::cell::UnsafeCell::new(PoolInner {
                arenas: [ArenaSlot::empty(); MAX_LARGE_ARENAS],
                active: 0,
            }),
        }
    }

    #[inline]
    fn acquire(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Acquire, Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline]
    fn release(&self) {
        self.lock.store(false, Release);
    }

    /// Allocate `bytes` (`LARGE_MIN_BYTES ..= LARGE_MAX_BYTES`), returning `(ptr, needs_zero)`.
    /// Never holds the pool lock across `os_alloc` or `os_free`.
    pub fn alloc(
        &self,
        bytes: usize,
        os_alloc: impl Fn(usize) -> usize,
        os_free: impl Fn(usize),
    ) -> (usize, bool) {
        let n_pages = bytes.div_ceil(PAGE_SIZE);
        debug_assert!((2..=16).contains(&n_pages));

        self.acquire();
        // SAFETY: serialized by `self.lock`.
        let inner = unsafe { &mut *self.inner.get() };
        for i in 0..inner.active {
            let slot = &mut inner.arenas[i];
            if slot.base != 0
                && let Some(start) = slot.find_run(n_pages)
            {
                let needs_zero = slot.claim_run(start, n_pages);
                let ptr = slot.base + start * PAGE_SIZE;
                self.release();
                return (ptr, needs_zero);
            }
        }
        let has_slot = inner.active < MAX_LARGE_ARENAS
            || inner.arenas[..inner.active].iter().any(|s| s.base == 0);
        self.release();

        if !has_slot {
            // Pool at capacity: fall back to direct OS allocation (OS-zeroed).
            return (os_alloc(bytes), false);
        }

        let new_base = os_alloc(LARGE_ARENA_SIZE);
        if new_base == 0 {
            return (os_alloc(bytes), false);
        }

        self.acquire();
        let inner = unsafe { &mut *self.inner.get() };
        // Re-check existing arenas first in case a peer thread just added one while we mapped.
        for i in 0..inner.active {
            let slot = &mut inner.arenas[i];
            if slot.base != 0
                && let Some(start) = slot.find_run(n_pages)
            {
                let needs_zero = slot.claim_run(start, n_pages);
                let ptr = slot.base + start * PAGE_SIZE;
                self.release();
                os_free(new_base);
                return (ptr, needs_zero);
            }
        }
        let mut target_idx = None;
        for i in 0..inner.active {
            if inner.arenas[i].base == 0 {
                target_idx = Some(i);
                break;
            }
        }
        if target_idx.is_none() && inner.active < MAX_LARGE_ARENAS {
            target_idx = Some(inner.active);
            inner.active += 1;
        }
        if let Some(idx) = target_idx {
            let slot = &mut inner.arenas[idx];
            slot.base = new_base;
            slot.used = [0; 4];
            slot.dirty = [0; 4];
            let needs_zero = slot.claim_run(0, n_pages);
            self.release();
            return (new_base, needs_zero);
        }
        self.release();
        os_free(new_base);
        (os_alloc(bytes), false)
    }

    /// Free `ptr` of `bytes`. Releases the entire 1 MiB OS arena when its last live block frees.
    /// Returns `true` if `ptr` belonged to an arena (handled), or `false` if it was a direct OS fallback.
    pub fn dealloc(&self, ptr: usize, bytes: usize, os_free: impl Fn(usize)) -> bool {
        let n_pages = bytes.div_ceil(PAGE_SIZE);
        let mut release_arena = 0usize;
        let mut handled = false;

        self.acquire();
        let inner = unsafe { &mut *self.inner.get() };
        for i in 0..inner.active {
            let slot = &mut inner.arenas[i];
            let base = slot.base;
            if base != 0 && ptr >= base && (ptr - base) < LARGE_ARENA_SIZE {
                let start = (ptr - base) / PAGE_SIZE;
                debug_assert_eq!((ptr - base) % PAGE_SIZE, 0);
                debug_assert!(start + n_pages <= LARGE_ARENA_PAGES);
                slot.release_run(start, n_pages);
                if slot.is_empty() {
                    release_arena = base;
                    slot.base = 0;
                    slot.dirty = [0; 4];
                    while inner.active > 0 && inner.arenas[inner.active - 1].base == 0 {
                        inner.active -= 1;
                    }
                }
                handled = true;
                break;
            }
        }
        self.release();

        if release_arena != 0 {
            os_free(release_arena);
        }
        handled
    }

    #[cfg(test)]
    fn active_arenas(&self) -> usize {
        self.acquire();
        let inner = unsafe { &*self.inner.get() };
        let n = inner.arenas[..inner.active]
            .iter()
            .filter(|s| s.base != 0)
            .count();
        self.release();
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    #[test]
    fn coalesces_16k_and_64k_chunks_crosses_word_boundaries_and_releases_when_empty() {
        let pool = LargeArenaPool::new();
        let next_va = AtomicUsize::new(0x1000_0000);
        let allocs = AtomicUsize::new(0);
        let frees = AtomicUsize::new(0);

        let os_alloc = |sz: usize| -> usize {
            allocs.fetch_add(1, Relaxed);
            next_va.fetch_add(sz.next_power_of_two().max(LARGE_ARENA_SIZE), Relaxed)
        };
        let os_free = |_base: usize| {
            frees.fetch_add(1, Relaxed);
        };

        // Allocate 64 x 16 KiB chunks = exact 1 MiB -> must fit in ONE single OS arena!
        let mut ptrs = alloc::vec::Vec::new();
        for _ in 0..64 {
            let (p, needs_zero) = pool.alloc(16 * 1024, os_alloc, os_free);
            assert_ne!(p, 0);
            assert!(!needs_zero, "fresh OS pages must not require zeroing");
            ptrs.push(p);
        }
        assert_eq!(allocs.load(Relaxed), 1);
        assert_eq!(pool.active_arenas(), 1);

        // Free two blocks straddling word boundary (indices 15 and 16 -> pages 60..68).
        assert!(pool.dealloc(ptrs[15], 16 * 1024, os_free));
        assert!(pool.dealloc(ptrs[16], 16 * 1024, os_free));
        assert_eq!(frees.load(Relaxed), 0);

        // Allocate a 32 KiB block -> must reuse pages 60..68 across word 0/1 boundary,
        // zero new OS arenas, and flag `needs_zero = true`!
        let (p32, needs_zero) = pool.alloc(32 * 1024, os_alloc, os_free);
        assert_eq!(p32, ptrs[15]);
        assert!(needs_zero, "reused pages must require zeroing");
        assert_eq!(allocs.load(Relaxed), 1);

        // Free remaining blocks -> entire 1 MiB arena must be released to OS once empty!
        assert!(pool.dealloc(p32, 32 * 1024, os_free));
        for (i, &p) in ptrs.iter().enumerate() {
            if i != 15 && i != 16 {
                assert!(pool.dealloc(p, 16 * 1024, os_free));
            }
        }
        assert_eq!(frees.load(Relaxed), 1);
        assert_eq!(pool.active_arenas(), 0);
    }

    #[test]
    fn fallback_when_all_64_arenas_are_full() {
        let pool = LargeArenaPool::new();
        let next_va = AtomicUsize::new(0x2000_0000);
        let os_alloc = |sz: usize| next_va.fetch_add(sz.max(LARGE_ARENA_SIZE), Relaxed);
        let frees = AtomicUsize::new(0);
        let os_free = |_| {
            frees.fetch_add(1, Relaxed);
        };

        // Fill all 64 arenas with 16 x 64 KiB each (= 1024 allocations).
        let mut live = alloc::vec::Vec::new();
        for _ in 0..(MAX_LARGE_ARENAS * 16) {
            let (p, _) = pool.alloc(64 * 1024, os_alloc, os_free);
            live.push(p);
        }
        assert_eq!(pool.active_arenas(), MAX_LARGE_ARENAS);

        // 1025th allocation falls back to direct OS allocation and dealloc returns `false`.
        let (extra, needs_zero) = pool.alloc(16 * 1024, os_alloc, os_free);
        assert_ne!(extra, 0);
        assert!(!needs_zero);
        assert!(!pool.dealloc(extra, 16 * 1024, os_free));

        for p in live {
            assert!(pool.dealloc(p, 64 * 1024, os_free));
        }
        assert_eq!(frees.load(Relaxed), MAX_LARGE_ARENAS);
        assert_eq!(pool.active_arenas(), 0);
    }

    #[test]
    fn concurrent_alloc_and_dealloc_grants_disjoint_ranges() {
        extern crate std;
        let pool = LargeArenaPool::new();
        let next_va = AtomicUsize::new(0x4000_0000);
        let os_free = |_| {};
        std::thread::scope(|s| {
            for t in 0..4usize {
                let pool = &pool;
                let next_va = &next_va;
                s.spawn(move || {
                    let os_a = |sz: usize| next_va.fetch_add(sz.max(LARGE_ARENA_SIZE), Relaxed);
                    let mut held: alloc::vec::Vec<(usize, usize)> = alloc::vec::Vec::new();
                    for i in 0..200usize {
                        let sz = match (i + t) % 4 {
                            0 => 8 * 1024,
                            1 => 16 * 1024,
                            2 => 20 * 1024,
                            _ => 64 * 1024,
                        };
                        let (p, _) = pool.alloc(sz, os_a, os_free);
                        assert_ne!(p, 0);
                        held.push((p, sz));
                        if held.len() > 16 {
                            let (fp, fsz) = held.remove(0);
                            assert!(pool.dealloc(fp, fsz, os_free));
                        }
                    }
                    for (fp, fsz) in held {
                        assert!(pool.dealloc(fp, fsz, os_free));
                    }
                });
            }
        });
        assert_eq!(pool.active_arenas(), 0);
    }
}
