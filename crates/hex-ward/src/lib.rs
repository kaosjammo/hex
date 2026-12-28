#![cfg_attr(not(feature = "std"), no_std)]
//! Executable cache with quiescent epoch retirement.
//!
//! At startup install the unwind hook with `on_epoch_reset` and optionally
//! set a budget. Hold an `enter_jit()` guard from *before* lookup through
//! emission, unwind registration (using the guard's epoch), publication and
//! execution. Drop the guard on all exits, including exception recovery.
//! If emission encounters a retiring epoch, drop the guard and retry lookup.
//! Uninstrumented legacy dispatchers retain process-lifetime slabs until
//! they opt in via enter_jit, set_budget_bytes or flush_and_reclaim.

extern crate alloc;
use alloc::{boxed::Box, vec, vec::Vec};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub mod icache {
    /// # Safety
    /// The bytes must be mapped and the caller must finish writing before flushing.
    pub unsafe fn flush(ptr: *const u8, len: usize) {
        if len != 0 {
            unsafe { flush_ranges(&[(ptr as usize, len)]) };
        }
    }

    /// Flush multiple `(ptr, len)` ranges with at most one `dsb ish` + `isb` pair,
    /// honoring `CTR_EL0.IDC` (bit 28) and `CTR_EL0.DIC` (bit 29).
    /// # Safety
    /// Every range must be mapped and completely written before flushing.
    pub unsafe fn flush_ranges(ranges: &[(usize, usize)]) {
        unsafe {
            flush_ranges_inner(ranges, true);
        }
    }

    /// Flush multiple `(ptr, len)` ranges without the final `isb` (caller must issue `isb()`
    /// or `flush_pcs()` before executing the flushed code on this core).
    /// # Safety
    /// Every range must be mapped and completely written before flushing.
    pub unsafe fn flush_ranges_no_isb(ranges: &[(usize, usize)]) {
        unsafe {
            flush_ranges_inner(ranges, false);
        }
    }

    /// Issue an instruction synchronization barrier (`isb`).
    #[inline]
    pub unsafe fn isb() {
        #[cfg(any(target_arch = "aarch64", target_arch = "arm64ec"))]
        unsafe {
            core::arch::asm!("isb", options(nostack, preserves_flags));
        }
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "arm64ec"))]
    #[inline(always)]
    unsafe fn ctr_el0() -> usize {
        use core::sync::atomic::{AtomicUsize, Ordering};
        static CTR: AtomicUsize = AtomicUsize::new(0);
        let c = CTR.load(Ordering::Relaxed);
        if c != 0 {
            return c & !(1usize << 63);
        }
        let val: usize;
        unsafe {
            core::arch::asm!("mrs {}, ctr_el0", out(reg) val, options(nostack, preserves_flags));
        }
        CTR.store(val | (1usize << 63), Ordering::Relaxed);
        val
    }

    unsafe fn flush_ranges_inner(ranges: &[(usize, usize)], do_isb: bool) {
        #[cfg(any(target_arch = "aarch64", target_arch = "arm64ec"))]
        unsafe {
            use core::arch::asm;
            let mut any = false;
            for &(_, len) in ranges {
                if len != 0 {
                    any = true;
                    break;
                }
            }
            if !any {
                return;
            }
            let ctr = ctr_el0();
            let idc = (ctr & (1 << 28)) != 0;
            let dic = (ctr & (1 << 29)) != 0;
            if !idc {
                let data = 4 << ((ctr >> 16) & 15);
                for &(ptr, len) in ranges {
                    if len == 0 {
                        continue;
                    }
                    let end = ptr + len;
                    for p in ((ptr & !(data - 1))..end).step_by(data) {
                        asm!("dc cvau, {}", in(reg) p, options(nostack, preserves_flags));
                    }
                }
            }
            if !idc || !dic {
                asm!("dsb ish", options(nostack, preserves_flags));
            }
            if !dic {
                let insn = 4 << (ctr & 15);
                for &(ptr, len) in ranges {
                    if len == 0 {
                        continue;
                    }
                    let end = ptr + len;
                    for p in ((ptr & !(insn - 1))..end).step_by(insn) {
                        asm!("ic ivau, {}", in(reg) p, options(nostack, preserves_flags));
                    }
                }
                asm!("dsb ish", options(nostack, preserves_flags));
            }
            if do_isb {
                asm!("isb", options(nostack, preserves_flags));
            }
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "arm64ec")))]
        let _ = (ranges, do_isb);
    }

    /// Flush a batch of individual 4-byte instruction sites with a single barrier pair.
    /// # Safety
    /// Every PC must be a valid 4-byte aligned mapped instruction address.
    pub unsafe fn flush_pcs(pcs: &[usize]) {
        #[cfg(any(target_arch = "aarch64", target_arch = "arm64ec"))]
        unsafe {
            use core::arch::asm;
            if pcs.is_empty() {
                return;
            }
            let ctr = ctr_el0();
            let idc = (ctr & (1 << 28)) != 0;
            let dic = (ctr & (1 << 29)) != 0;
            if !idc {
                for &pc in pcs {
                    asm!("dc cvau, {}", in(reg) pc, options(nostack, preserves_flags));
                }
            }
            if !idc || !dic {
                asm!("dsb ish", options(nostack, preserves_flags));
            }
            if !dic {
                for &pc in pcs {
                    asm!("ic ivau, {}", in(reg) pc, options(nostack, preserves_flags));
                }
                asm!("dsb ish", options(nostack, preserves_flags));
            }
            asm!("isb", options(nostack, preserves_flags));
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "arm64ec")))]
        let _ = pcs;
    }
}

struct Lock<T>(AtomicBool, UnsafeCell<T>);
// SAFETY: access to the contained value requires acquiring the flag.
unsafe impl<T: Send> Sync for Lock<T> {}
impl<T> Lock<T> {
    const fn new(value: T) -> Self {
        Self(AtomicBool::new(false), UnsafeCell::new(value))
    }
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        struct Guard<'a>(&'a AtomicBool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        while self
            .0
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let _guard = Guard(&self.0);
        unsafe { f(&mut *self.1.get()) }
    }
}

#[cfg(windows)]
fn map(mut size: usize) -> usize {
    unsafe extern "system" {
        fn NtAllocateVirtualMemory(
            process: isize,
            base: *mut usize,
            zero: usize,
            size: *mut usize,
            flags: u32,
            protection: u32,
        ) -> i32;
    }
    let mut base = 0;
    // MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE. Stage 0 keeps
    // ordinary JIT pages distinct from the loader's ARM64EC bitmap.
    if unsafe { NtAllocateVirtualMemory(-1, &mut base, 0, &mut size, 0x3000, 0x40) } < 0 {
        0
    } else {
        base
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn map(size: usize) -> usize {
    unsafe extern "C" {
        fn mmap(base: usize, size: usize, prot: i32, flags: i32, fd: i32, off: i64) -> usize;
    }
    let base = unsafe { mmap(0, size, 7, 0x22, -1, 0) };
    if base == usize::MAX { 0 } else { base }
}

#[cfg(windows)]
fn unmap(mut base: usize, _: usize) -> bool {
    unsafe extern "system" {
        fn NtFreeVirtualMemory(
            process: isize,
            base: *mut usize,
            size: *mut usize,
            flags: u32,
        ) -> i32;
    }
    // MEM_RELEASE requires the original allocation base and a zero size.
    unsafe { NtFreeVirtualMemory(-1, &mut base, &mut 0, 0x8000) >= 0 }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn unmap(base: usize, size: usize) -> bool {
    unsafe extern "C" {
        fn munmap(base: usize, size: usize) -> i32;
    }
    unsafe { munmap(base, size) == 0 }
}

// Keep the lookup APIs available on hosts without an executable allocator.
#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
fn map(_: usize) -> usize {
    0
}
#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
fn unmap(_: usize, _: usize) -> bool {
    unreachable!()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompiledEntry {
    pub guest_rip: u64,
    pub guest_len: usize,
    pub instructions: usize,
    pub host_start: usize,
    pub host_len: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WardStats {
    pub live_code_bytes: usize,
    pub total_mapped_bytes: usize,
    pub reclaimed_slabs: usize,
    /// Number of published cache entries removed, including SMC invalidations.
    pub reclaimed_blocks: usize,
    pub cache_resets: usize,
    pub chains_patched: usize,
    pub live_entries: usize,
    pub epoch: u64,
}

const SLAB: usize = 1 << 20;
const CHUNK: usize = 32 * 1024;
const BUCKETS: usize = 1 << 16;

struct Slab {
    base: usize,
    cap: usize,
    /// For chunked slabs (`cap >= SLAB`), start byte offset of current 32 KiB chunk.
    /// For dedicated oversize slabs, equals `cap`.
    used: usize,
    /// Hot allocation cursor within current chunk (grows upward from 0).
    hot_used: usize,
    /// Cold allocation cursor within current chunk (grows downward from CHUNK).
    cold_used: usize,
    epoch: u64,
    next: Option<Box<Slab>>,
}

impl Slab {
    fn try_alloc(&mut self, hot_size: usize, cold_size: usize) -> Option<(usize, usize)> {
        if self.used >= self.cap {
            return None;
        }
        if hot_size + cold_size > CHUNK {
            return None;
        }
        loop {
            if self.hot_used + hot_size <= self.cold_used.saturating_sub(cold_size) {
                let hot_addr = self.base + self.used + self.hot_used;
                self.hot_used += hot_size;
                self.cold_used -= cold_size;
                let cold_addr = self.base + self.used + self.cold_used;
                return Some((hot_addr, cold_addr));
            }
            let next_chunk = self.used + CHUNK;
            if next_chunk >= self.cap {
                return None;
            }
            self.used = next_chunk;
            self.hot_used = 0;
            self.cold_used = CHUNK;
        }
    }
}

const NONE: u32 = u32::MAX;

// Reverse edges live as long as their source slab. A removed destination
// reverts all incoming branches to their original word before another lookup can see it.
#[derive(Clone, Copy)]
struct Edge {
    target: u64,
    pc: usize,
    original: u32,
    next: u32,
}

impl Edge {
    const fn empty() -> Self {
        Self {
            target: 0,
            pc: 0,
            original: 0,
            next: NONE,
        }
    }
}

const RET: u32 = 0xd65f03c0;

fn patch_branch_word(original: u32, pc: usize, dest: usize) -> Option<u32> {
    let d = dest as i128 - pc as i128;
    if d % 4 != 0 {
        return None;
    }
    let words = d >> 2;
    if (original & 0x7c00_0000) == 0x1400_0000 {
        // B / BL (signed imm26: ±128 MiB)
        if (-(1 << 25)..(1 << 25)).contains(&words) {
            return Some((original & 0xfc00_0000) | (words as u32 & 0x03ff_ffff));
        }
    } else if (original & 0xff00_0010) == 0x5400_0000 || (original & 0x7e00_0000) == 0x3400_0000 {
        // B.cond / CBZ / CBNZ (signed imm19: ±1 MiB)
        if (-(1 << 18)..(1 << 18)).contains(&words) {
            return Some((original & 0xff00_001f) | ((words as u32 & 0x7ffff) << 5));
        }
    } else if (original & 0x7e00_0000) == 0x3600_0000 {
        // TBZ / TBNZ (signed imm14: ±32 KiB)
        if (-(1 << 13)..(1 << 13)).contains(&words) {
            return Some((original & 0xfff8_001f) | ((words as u32 & 0x3fff) << 5));
        }
    } else if original & 0xffe0_001f == 0xd280_0006 || original == RET {
        // Inline MOVZ x6, #imm or legacy RET -> B (signed imm26: ±128 MiB)
        if (-(1 << 25)..(1 << 25)).contains(&words) {
            return Some(0x1400_0000 | (words as u32 & 0x03ff_ffff));
        }
    }
    None
}
#[cfg(test)]
fn branch(pc: usize, dest: usize) -> Option<u32> {
    patch_branch_word(RET, pc, dest)
}

impl Edge {
    fn patch_deferred(&self, dest: Option<usize>) -> Option<(usize, usize)> {
        let word = dest
            .and_then(|d| patch_branch_word(self.original, self.pc, d))
            .unwrap_or(self.original);
        // SAFETY: publish_trace requires an aligned writable site in a live
        // slab. The cache lock serialises patches with epoch detachment.
        unsafe {
            let site = AtomicU32::from_ptr(self.pc as *mut u32);
            if site.load(Ordering::Relaxed) == word {
                return None;
            }
            site.store(word, Ordering::Release);
        }
        Some((self.pc, usize::from(word != self.original)))
    }
}

struct FlushBatch {
    pcs: [usize; 64],
    len: usize,
}
impl FlushBatch {
    const fn new() -> Self {
        Self {
            pcs: [0; 64],
            len: 0,
        }
    }
    #[inline]
    fn push(&mut self, pc: usize) {
        if self.len == self.pcs.len() {
            self.flush();
        }
        self.pcs[self.len] = pc;
        self.len += 1;
    }
    #[inline]
    fn flush(&mut self) {
        if self.len != 0 {
            unsafe { icache::flush_pcs(&self.pcs[..self.len]) };
            self.len = 0;
        }
    }
}

struct OverflowRanges {
    data: Box<[(u64, usize)]>,
    next: Option<Box<OverflowRanges>>,
}

struct InlineRanges {
    inline: [(u64, usize); 2],
    len: u8,
    overflow: Option<Box<OverflowRanges>>,
}

impl InlineRanges {
    const fn empty() -> Self {
        Self {
            inline: [(0, 0); 2],
            len: 0,
            overflow: None,
        }
    }
    fn from_slice(s: &[(u64, usize)]) -> Self {
        if s.len() <= 2 {
            let mut inline = [(0, 0); 2];
            for (dst, &src) in inline.iter_mut().zip(s.iter()) {
                *dst = src;
            }
            Self {
                inline,
                len: s.len() as u8,
                overflow: None,
            }
        } else {
            Self {
                inline: [(0, 0); 2],
                len: 0,
                overflow: Some(Box::new(OverflowRanges {
                    data: s.to_vec().into_boxed_slice(),
                    next: None,
                })),
            }
        }
    }
    #[inline]
    fn as_slice(&self) -> &[(u64, usize)] {
        if let Some(ref ov) = self.overflow {
            &ov.data
        } else {
            &self.inline[..self.len as usize]
        }
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.overflow.is_none() && self.len == 0
    }
    #[inline]
    fn detach_into(&mut self, removed: &mut Removed) {
        if let Some(mut ov) = self.overflow.take() {
            ov.next = removed.0.take();
            removed.0 = Some(ov);
        }
        self.len = 0;
    }
}

struct Node {
    // If set, the first word is an invalidation gate. A pinned L1 can
    // continue to point at this address until its next quiescent point.
    gated: bool,
    persistent: bool,
    direct_pc: usize,
    ranges: InlineRanges,
    entry: CompiledEntry,
    next: u32,
}

impl Node {
    const fn empty() -> Self {
        Self {
            gated: false,
            persistent: false,
            direct_pc: 0,
            ranges: InlineRanges::empty(),
            entry: CompiledEntry {
                guest_rip: 0,
                guest_len: 0,
                instructions: 0,
                host_start: 0,
                host_len: 0,
            },
            next: NONE,
        }
    }
}

#[derive(Clone, Copy)]
struct PageNode {
    page: u64,
    guest_rip: u64,
    next: u32,
}

impl PageNode {
    const fn empty() -> Self {
        Self {
            page: 0,
            guest_rip: 0,
            next: NONE,
        }
    }
}

const POOL_MAX_CHUNKS: usize = 256;

struct SlabPool<T, const SHIFT: usize> {
    chunks: [Option<Box<[T]>>; POOL_MAX_CHUNKS],
    num_chunks: usize,
    bump: u32,
    free_head: u32,
    free_count: u32,
}

impl<T, const SHIFT: usize> SlabPool<T, SHIFT> {
    const CHUNK_LEN: usize = 1 << SHIFT;
    const CHUNK_MASK: usize = Self::CHUNK_LEN - 1;

    const fn new() -> Self {
        Self {
            chunks: [const { None }; POOL_MAX_CHUNKS],
            num_chunks: 0,
            bump: 0,
            free_head: NONE,
            free_count: 0,
        }
    }
    #[inline]
    fn avail(&self) -> usize {
        (self.num_chunks << SHIFT) - (self.bump as usize) + (self.free_count as usize)
    }
    #[inline]
    fn get(&self, idx: u32) -> &T {
        let i = idx as usize;
        // SAFETY: callers only pass valid allocated indices within `0..num_chunks << SHIFT`.
        unsafe {
            self.chunks
                .get_unchecked(i >> SHIFT)
                .as_ref()
                .unwrap_unchecked()
                .get_unchecked(i & Self::CHUNK_MASK)
        }
    }
    #[inline]
    fn get_mut(&mut self, idx: u32) -> &mut T {
        let i = idx as usize;
        unsafe {
            self.chunks
                .get_unchecked_mut(i >> SHIFT)
                .as_mut()
                .unwrap_unchecked()
                .get_unchecked_mut(i & Self::CHUNK_MASK)
        }
    }
    #[inline]
    fn alloc_slot(&mut self, get_next: fn(&T) -> u32) -> u32 {
        if self.free_head != NONE {
            let idx = self.free_head;
            self.free_head = get_next(self.get(idx));
            self.free_count -= 1;
            idx
        } else {
            let idx = self.bump;
            self.bump += 1;
            idx
        }
    }
    #[inline]
    fn free_slot(&mut self, idx: u32, set_next: fn(&mut T, u32)) {
        let head = self.free_head;
        set_next(self.get_mut(idx), head);
        self.free_head = idx;
        self.free_count += 1;
    }
    #[inline]
    fn reset_all(&mut self) {
        self.bump = 0;
        self.free_head = NONE;
        self.free_count = 0;
    }
    fn push_chunk(&mut self, chunk: Box<[T]>) -> Option<Box<[T]>> {
        if self.num_chunks < POOL_MAX_CHUNKS {
            self.chunks[self.num_chunks] = Some(chunk);
            self.num_chunks += 1;
            None
        } else {
            Some(chunk)
        }
    }
}

const PAGE_BUCKETS: usize = 4096;
#[inline]
fn page_bucket(page: u64) -> usize {
    ((page.wrapping_mul(0x9e3779b97f4a7c15)) >> (64 - 12)) as usize
}

// Neither the heap nor virtual memory calls are safe under the cache lock:
// Wine can synchronously re-enter invalidate_range from either.
#[derive(Default)]
struct Removed(Option<Box<OverflowRanges>>);
impl Drop for Removed {
    fn drop(&mut self) {
        while let Some(mut ov) = self.0.take() {
            self.0 = ov.next.take();
        }
    }
}

struct Table {
    incoming: [u32; BUCKETS],
    heads: [u32; BUCKETS],
    page_heads: [u32; PAGE_BUCKETS],
    nodes: SlabPool<Node, 10>,
    edges: SlabPool<Edge, 11>,
    pages: SlabPool<PageNode, 11>,
    low: u64,
    high: u128,
    budget: usize,
    mapping: usize,
    slabs: Option<Box<Slab>>,
    retired: Option<Box<Slab>>,
    draining: bool,
    hook: Option<fn(u64)>,
    stats: WardStats,
}

static CACHE: Lock<Table> = Lock::new(Table {
    incoming: [NONE; BUCKETS],
    heads: [NONE; BUCKETS],
    page_heads: [NONE; PAGE_BUCKETS],
    nodes: SlabPool::new(),
    edges: SlabPool::new(),
    pages: SlabPool::new(),
    low: u64::MAX,
    high: 0,
    budget: 64 * SLAB,
    mapping: 0,
    slabs: None,
    retired: None,
    draining: false,
    hook: None,
    stats: WardStats {
        live_code_bytes: 0,
        total_mapped_bytes: 0,
        reclaimed_slabs: 0,
        reclaimed_blocks: 0,
        cache_resets: 0,
        chains_patched: 0,
        live_entries: 0,
        epoch: 1,
    },
});

static GENERATION: AtomicU64 = AtomicU64::new(0);
static EPOCH: AtomicU64 = AtomicU64::new(1);
static ACTIVE: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
static BOUNDED: AtomicBool = AtomicBool::new(false);
// At most one retired generation. While it drains we admit new readers,
// but no new code. This bounds mappings even with a stalled execution.
static RETIRING: AtomicU64 = AtomicU64::new(0);

// Compact 64 KiB lock-free hint table (`32,768` 16-bit tags: 8x smaller than 512 KiB
// full-RIP array, low collision rate for ~48k blocks, and supports exact invalidation clear).
const HINT_SLOTS: usize = 32768;
static PUBLISHED_HINT: [AtomicU16; HINT_SLOTS] = [const { AtomicU16::new(0) }; HINT_SLOTS];

#[inline]
fn hint_slot_tag(rip: u64) -> (usize, u16) {
    let h = rip.wrapping_mul(0x9e3779b97f4a7c15);
    let slot = (h >> (64 - 15)) as usize;
    let tag = (((h >> 16) as u16) ^ (rip as u16)) | 1;
    (slot, tag)
}

#[inline]
fn hint_set(rip: u64) {
    let (slot, tag) = hint_slot_tag(rip);
    PUBLISHED_HINT[slot].store(tag, Ordering::Relaxed);
}

#[inline]
fn hint_clear(rip: u64) {
    let (slot, tag) = hint_slot_tag(rip);
    if PUBLISHED_HINT[slot].load(Ordering::Relaxed) == tag {
        PUBLISHED_HINT[slot].store(0, Ordering::Relaxed);
    }
}

// Lock-free 64 KiB guest-code granule filter so unrelated VirtualAlloc /
// VirtualFree / VirtualProtect calls on heap/stack data skip the global
// table lock, 65,536-bucket scan, and GENERATION/IBC wipe in O(1).
const GRANULE_SLOTS: usize = 4096;
static CODE_GRANULES: [AtomicU64; GRANULE_SLOTS] = [const { AtomicU64::new(0) }; GRANULE_SLOTS];
static GRANULE_COUNT: AtomicUsize = AtomicUsize::new(0);
static GRANULE_OVERFLOW: AtomicBool = AtomicBool::new(false);
static LAST_GRANULE: AtomicU64 = AtomicU64::new(u64::MAX);

#[inline]
fn granule_hash(g: u64) -> usize {
    ((g.wrapping_mul(0x9e3779b97f4a7c15)) >> (64 - 12)) as usize
}

fn record_granule(g: u64) {
    let key = g.wrapping_add(1);
    if key == 0 {
        GRANULE_OVERFLOW.store(true, Ordering::Release);
        return;
    }
    let start = granule_hash(g);
    for step in 0..64 {
        let idx = (start + step) & (GRANULE_SLOTS - 1);
        let cur = CODE_GRANULES[idx].load(Ordering::Relaxed);
        if cur == key {
            return;
        }
        if cur == 0 {
            if CODE_GRANULES[idx]
                .compare_exchange(0, key, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                if GRANULE_COUNT.fetch_add(1, Ordering::Relaxed) >= GRANULE_SLOTS * 3 / 4 {
                    GRANULE_OVERFLOW.store(true, Ordering::Release);
                }
                return;
            }
            if CODE_GRANULES[idx].load(Ordering::Relaxed) == key {
                return;
            }
        }
    }
    GRANULE_OVERFLOW.store(true, Ordering::Release);
}

#[inline]
fn has_granule(g: u64) -> bool {
    let key = g.wrapping_add(1);
    if key == 0 {
        return true;
    }
    let start = granule_hash(g);
    for step in 0..64 {
        let idx = (start + step) & (GRANULE_SLOTS - 1);
        let cur = CODE_GRANULES[idx].load(Ordering::Acquire);
        if cur == key {
            return true;
        }
        if cur == 0 {
            return false;
        }
    }
    true
}

pub fn record_guest_range(addr: u64, len: usize) {
    if GRANULE_OVERFLOW.load(Ordering::Relaxed) {
        return;
    }
    let first = addr >> 16;
    let last = addr.saturating_add(len.saturating_sub(1) as u64) >> 16;
    if first == last && LAST_GRANULE.load(Ordering::Relaxed) == first {
        return;
    }
    if last.saturating_sub(first) > 256 {
        GRANULE_OVERFLOW.store(true, Ordering::Release);
        return;
    }
    for g in first..=last {
        record_granule(g);
    }
    if first == last {
        LAST_GRANULE.store(first, Ordering::Relaxed);
    }
}

fn range_may_have_code(addr: u64, size: usize) -> bool {
    if size == 0 || size > 16 * 1024 * 1024 || GRANULE_OVERFLOW.load(Ordering::Acquire) {
        return true;
    }
    let first = addr >> 16;
    let last = addr.saturating_add((size - 1) as u64) >> 16;
    for g in first..=last {
        if has_granule(g) {
            return true;
        }
    }
    false
}

fn bucket(rip: u64) -> usize {
    (rip.wrapping_mul(0x9e3779b97f4a7c15) >> (64 - BUCKETS.ilog2())) as usize
}

impl Node {
    // The revocable NOP is only on the indirect path for v2.
    fn direct(&self) -> usize {
        self.direct_pc
    }
    fn stop_deferred(&self) -> Option<usize> {
        if self.gated {
            unsafe {
                let pc = self.entry.host_start;
                AtomicU32::from_ptr(pc as *mut u32).store(RET, Ordering::Release);
                return Some(pc);
            }
        }
        None
    }
}

impl Table {
    fn invalidate(&mut self, addr: u64, size: usize, removed: &mut Removed) {
        // Even an empty table can have a translation in flight.
        GENERATION.fetch_add(1, Ordering::Release);
        let end = addr as u128 + size as u128;
        if self.stats.live_entries == 0
            || (size != 0 && (addr as u128 >= self.high || end <= self.low as u128))
        {
            return;
        }
        let mut batch = FlushBatch::new();
        if size != 0 && size <= 64 * 1024 {
            let first_page = addr >> 12;
            let last_page = addr.saturating_add((size - 1) as u64) >> 12;
            let overlaps = |&(ip, len): &(u64, usize)| {
                (ip as u128) < end && (addr as u128) < ip as u128 + len as u128
            };
            for page in first_page..=last_page {
                let pb = page_bucket(page);
                let mut prev_pn = NONE;
                let mut cur_pn = self.page_heads[pb];
                while cur_pn != NONE {
                    let pn = *self.pages.get(cur_pn);
                    if pn.page != page {
                        prev_pn = cur_pn;
                        cur_pn = pn.next;
                        continue;
                    }
                    let rip = pn.guest_rip;
                    let mut remove_page_node = true;
                    let key = bucket(rip);
                    let mut prev_n = NONE;
                    let mut cur_n = self.heads[key];
                    while cur_n != NONE {
                        let n_ref = self.nodes.get(cur_n);
                        let n_next = n_ref.next;
                        if n_ref.entry.guest_rip != rip {
                            prev_n = cur_n;
                            cur_n = n_next;
                            continue;
                        }
                        let e = n_ref.entry;
                        let hit = if n_ref.ranges.is_empty() {
                            overlaps(&(e.guest_rip, e.guest_len))
                        } else {
                            n_ref.ranges.as_slice().iter().any(overlaps)
                        };
                        if hit {
                            if let Some(pc) = n_ref.stop_deferred() {
                                batch.push(pc);
                            }
                            hint_clear(e.guest_rip);
                            let mut ei = self.incoming[key];
                            while ei != NONE {
                                let site = self.edges.get(ei);
                                if site.target == e.guest_rip
                                    && let Some((pc, _)) = site.patch_deferred(None)
                                {
                                    batch.push(pc);
                                }
                                ei = site.next;
                            }
                            if prev_n == NONE {
                                self.heads[key] = n_next;
                            } else {
                                self.nodes.get_mut(prev_n).next = n_next;
                            }
                            self.nodes.get_mut(cur_n).ranges.detach_into(removed);
                            self.nodes.free_slot(cur_n, |n, nxt| n.next = nxt);
                            self.stats.live_entries -= 1;
                            self.stats.reclaimed_blocks += 1;
                        } else {
                            remove_page_node = false;
                        }
                        break;
                    }
                    if remove_page_node {
                        if prev_pn == NONE {
                            self.page_heads[pb] = pn.next;
                        } else {
                            self.pages.get_mut(prev_pn).next = pn.next;
                        }
                        self.pages.free_slot(cur_pn, |p, nxt| p.next = nxt);
                        cur_pn = pn.next;
                    } else {
                        prev_pn = cur_pn;
                        cur_pn = pn.next;
                    }
                }
            }
            batch.flush();
            if self.stats.live_entries == 0 {
                self.low = u64::MAX;
                self.high = 0;
            }
            return;
        }
        if size == 0 {
            self.page_heads.fill(NONE);
            self.pages.reset_all();
            for h in &PUBLISHED_HINT {
                if h.load(Ordering::Relaxed) != 0 {
                    h.store(0, Ordering::Relaxed);
                }
            }
        }
        for key in 0..BUCKETS {
            let mut prev_n = NONE;
            let mut cur_n = self.heads[key];
            while cur_n != NONE {
                let n_ref = self.nodes.get(cur_n);
                let n_next = n_ref.next;
                let e = n_ref.entry;
                let overlaps = |&(ip, len): &(u64, usize)| {
                    (ip as u128) < end && (addr as u128) < ip as u128 + len as u128
                };
                if size == 0
                    || if n_ref.ranges.is_empty() {
                        overlaps(&(e.guest_rip, e.guest_len))
                    } else {
                        n_ref.ranges.as_slice().iter().any(overlaps)
                    }
                {
                    if let Some(pc) = n_ref.stop_deferred() {
                        batch.push(pc);
                    }
                    if size != 0 {
                        hint_clear(e.guest_rip);
                    }
                    let mut ei = self.incoming[key];
                    while ei != NONE {
                        let site = self.edges.get(ei);
                        if site.target == e.guest_rip
                            && let Some((pc, _)) = site.patch_deferred(None)
                        {
                            batch.push(pc);
                        }
                        ei = site.next;
                    }
                    if prev_n == NONE {
                        self.heads[key] = n_next;
                    } else {
                        self.nodes.get_mut(prev_n).next = n_next;
                    }
                    self.nodes.get_mut(cur_n).ranges.detach_into(removed);
                    self.nodes.free_slot(cur_n, |n, nxt| n.next = nxt);
                    self.stats.live_entries -= 1;
                    self.stats.reclaimed_blocks += 1;
                    cur_n = n_next;
                } else {
                    prev_n = cur_n;
                    cur_n = n_next;
                }
            }
        }
        batch.flush();
        if self.stats.live_entries == 0 {
            self.low = u64::MAX;
            self.high = 0;
        }
    }

    fn retire(&mut self, removed: &mut Removed) {
        self.invalidate(0, 0, removed);
        if RETIRING.load(Ordering::SeqCst) != 0 {
            return;
        }
        self.incoming.fill(NONE);
        self.edges.reset_all();
        self.nodes.reset_all();
        let old = self.stats.epoch;
        self.retired = self.slabs.take();
        self.stats.live_code_bytes = 0;
        self.stats.cache_resets += 1;
        self.stats.epoch = old.checked_add(1).expect("cache epoch exhausted");
        RETIRING.store(old, Ordering::SeqCst);
        EPOCH.store(self.stats.epoch, Ordering::SeqCst);
    }
}

pub fn stats() -> WardStats {
    CACHE.with(|t| t.stats)
}

pub fn current_epoch() -> u64 {
    EPOCH.load(Ordering::SeqCst)
}

/// Install before dispatch starts. Called with the first live epoch after
/// old executions finish, before any of their addresses can be reused.
pub fn on_epoch_reset(hook: fn(u64)) {
    CACHE.with(|t| t.hook = Some(hook));
}

/// Enable the budget (64 MiB by default, minimum 1 MiB). Reductions below
/// current usage retire the cache, with releases deferred until quiescence.
pub fn set_budget_bytes(bytes: usize) {
    BOUNDED.store(true, Ordering::Release);
    let mut removed = Removed::default();
    CACHE.with(|t| {
        t.budget = bytes.max(SLAB);
        if t.stats.total_mapped_bytes + t.mapping > t.budget {
            t.retire(&mut removed);
        }
    });
    drain();
}

/// Invalidate immediately. The last old guard completes physical reclamation.
pub fn flush_and_reclaim() {
    BOUNDED.store(true, Ordering::Release);
    let mut removed = Removed::default();
    CACHE.with(|t| t.retire(&mut removed));
    drain();
}

fn active(epoch: u64) -> &'static AtomicUsize {
    &ACTIVE[epoch as usize & 1]
}

#[must_use = "hold this guard through the last use of any JIT address"]
pub struct JitGuard(u64);

impl JitGuard {
    pub fn epoch(&self) -> u64 {
        self.0
    }
}

fn pin() -> JitGuard {
    loop {
        let guard = JitGuard(current_epoch());
        active(guard.0).fetch_add(1, Ordering::SeqCst);
        // In the SC order either retirement observes this pin, or we
        // observe the new epoch and retry without touching any code.
        if current_epoch() == guard.0 {
            return guard;
        }
    }
}

/// Begin a protected interval. Dropping the guard is the quiescent point.
pub fn enter_jit() -> JitGuard {
    if !BOUNDED.load(Ordering::Acquire) {
        BOUNDED.store(true, Ordering::Release);
    }
    pin()
}

impl Drop for JitGuard {
    fn drop(&mut self) {
        if active(self.0).fetch_sub(1, Ordering::SeqCst) == 1
            && RETIRING.load(Ordering::SeqCst) != 0
        {
            drain();
        }
    }
}

fn drain() {
    let old = RETIRING.load(Ordering::SeqCst);
    if old == 0 || active(old).load(Ordering::SeqCst) != 0 {
        return;
    }
    let Some((mut slabs, hook)) = CACHE.with(|t| {
        if t.draining
            || RETIRING.load(Ordering::SeqCst) != old
            || active(old).load(Ordering::SeqCst) != 0
        {
            return None;
        }
        // Claim this retirement. Keep emissions closed during the callback
        // and unmapping, both of which may re-enter the cache.
        t.draining = true;
        Some((t.retired.take(), t.hook))
    }) else {
        return;
    };
    if let Some(hook) = hook {
        hook(old + 1);
    }
    while let Some(mut slab) = slabs {
        slabs = slab.next.take();
        debug_assert_eq!(slab.epoch, old);
        if unmap(slab.base, slab.cap) {
            CACHE.with(|t| {
                t.stats.total_mapped_bytes -= slab.cap;
                t.stats.reclaimed_slabs += 1;
            });
        } else {
            // Keep a failed release charged to the budget.
            CACHE.with(|t| {
                slab.next = t.retired.take();
                t.retired = Some(slab);
            });
        }
    }
    CACHE.with(|t| {
        t.draining = false;
        if t.retired.is_none() {
            RETIRING.store(0, Ordering::SeqCst);
        }
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmitError {
    /// Release the current guard and retry dispatch from lookup.
    Retry,
    Empty,
    TooLarge,
    MapFailed,
}

enum Reservation {
    Address(usize, usize),
    Map(usize),
    Reset,
    Failed(EmitError),
}

#[inline(always)]
fn rebase_branch(w: u32, idx: usize, cold_w: usize, delta_w: i32) -> u32 {
    // All ARM64 PC-relative branches (B/BL/B.cond/CBZ/CBNZ/TBZ/TBNZ) have bits [28:26] == 0b101.
    if (w & 0x1c00_0000) != 0x1400_0000 {
        return w;
    }
    let in_hot = idx < cold_w;
    if (w & 0x7c00_0000) == 0x1400_0000 {
        // B / BL (signed imm26)
        let imm = ((w as i32) << 6) >> 6;
        let tgt = (idx as isize + imm as isize) as usize;
        let adj = if in_hot && tgt >= cold_w {
            delta_w
        } else if !in_hot && tgt < cold_w {
            -delta_w
        } else {
            return w;
        };
        (w & 0xfc00_0000) | ((imm + adj) as u32 & 0x03ff_ffff)
    } else if (w & 0xff00_0010) == 0x5400_0000 || (w & 0x7e00_0000) == 0x3400_0000 {
        // B.cond / CBZ / CBNZ (signed imm19 in bits [23:5])
        let imm = (((w >> 5) & 0x7ffff) as i32) << 13 >> 13;
        let tgt = (idx as isize + imm as isize) as usize;
        let adj = if in_hot && tgt >= cold_w {
            delta_w
        } else if !in_hot && tgt < cold_w {
            -delta_w
        } else {
            return w;
        };
        (w & 0xff00_001f) | (((imm + adj) as u32 & 0x7ffff) << 5)
    } else if (w & 0x7e00_0000) == 0x3600_0000 {
        // TBZ / TBNZ (signed imm14 in bits [18:5])
        let imm = (((w >> 5) & 0x3fff) as i32) << 18 >> 18;
        let tgt = (idx as isize + imm as isize) as usize;
        let adj = if in_hot && tgt >= cold_w {
            delta_w
        } else if !in_hot && tgt < cold_w {
            -delta_w
        } else {
            return w;
        };
        (w & 0xfff8_001f) | (((imm + adj) as u32 & 0x3fff) << 5)
    } else {
        w
    }
}

/// Append a block and flush its instruction cache. A budget reset with
/// outstanding guards returns None. Release them before retrying. Oversize
/// blocks, empty code and failed mappings also return None.
pub fn emit(code: &[u32]) -> Option<usize> {
    try_emit(code).ok()
}

/// Like `emit`, distinguishing transient pressure from permanent failures.
pub fn try_emit(code: &[u32]) -> Result<usize, EmitError> {
    try_emit_split(code, code.len() * 4, &mut [], &mut []).map(|(hot, _)| hot)
}

/// Emit hot (`code[..cold_offset/4]`) and cold (`code[cold_offset/4..]`) into opposite ends
/// of the same 32 KiB slab chunk so hot L1i cache lines contain zero cold stubs, rebasing
/// hot↔cold PC-relative branches and `links` offsets. Returns `(hot_start, hot_len_bytes)`.
pub fn try_emit_split(
    code: &[u32],
    cold_offset: usize,
    links: &mut [(u32, u64)],
    alt_entries: &mut [(u64, u32, u32)],
) -> Result<(usize, usize), EmitError> {
    let (hot_start, hot_len, cold_start, cold_len) =
        try_emit_split_inner(code, cold_offset, links, alt_entries, true, false)?;
    let _ = (cold_start, cold_len);
    Ok((hot_start, hot_len))
}

/// Like `try_emit_split`, deferring icache flush until `publish_v2_multi_flushed` so outgoing
/// link patches inside the newly emitted block share a single `dsb ish + ic ivau + isb` barrier.
/// When `prepend_nop` is true, writes a revocable IBC `NOP` at `hot_start` without shifting `code`.
pub fn try_emit_split_unflushed(
    code: &[u32],
    cold_offset: usize,
    links: &mut [(u32, u64)],
    alt_entries: &mut [(u64, u32, u32)],
    prepend_nop: bool,
) -> Result<(usize, usize, usize, usize), EmitError> {
    try_emit_split_inner(code, cold_offset, links, alt_entries, false, prepend_nop)
}

fn try_emit_split_inner(
    code: &[u32],
    cold_offset: usize,
    links: &mut [(u32, u64)],
    alt_entries: &mut [(u64, u32, u32)],
    flush_now: bool,
    prepend_nop: bool,
) -> Result<(usize, usize, usize, usize), EmitError> {
    let nop_bytes = 4 * usize::from(prepend_nop);
    let body_bytes = core::mem::size_of_val(code);
    if body_bytes == 0 {
        return Err(EmitError::Empty);
    }
    let total_bytes = body_bytes + nop_bytes;
    let split = cold_offset > 0
        && cold_offset < body_bytes
        && cold_offset % 4 == 0
        && total_bytes + 32 <= CHUNK;
    let hot_bytes = if split {
        cold_offset + nop_bytes
    } else {
        total_bytes
    };
    let cold_bytes = if split { body_bytes - cold_offset } else { 0 };
    let hot_size = hot_bytes.checked_add(3).ok_or(EmitError::TooLarge)? & !3;
    let cold_size = cold_bytes.checked_add(3).ok_or(EmitError::TooLarge)? & !3;
    let oversize = hot_size + cold_size > CHUNK;
    let cap = (hot_size + cold_size)
        .checked_add(SLAB - 1)
        .ok_or(EmitError::TooLarge)?
        & !(SLAB - 1);
    loop {
        // Even legacy callers cannot race unmapping against the copy.
        let guard = pin();
        let mut removed = Removed::default();
        let reservation = CACHE.with(|t| {
            if RETIRING.load(Ordering::SeqCst) != 0 {
                return Reservation::Failed(EmitError::Retry);
            }
            let bounded = BOUNDED.load(Ordering::Acquire);
            if bounded && cap > t.budget {
                return Reservation::Failed(EmitError::TooLarge);
            }
            if !oversize {
                let mut next = t.slabs.as_deref_mut();
                let mut scanned = 0u32;
                while let Some(slab) = next {
                    if let Some((hot_addr, cold_addr)) = slab.try_alloc(hot_size, cold_size) {
                        t.stats.live_code_bytes += total_bytes;
                        return Reservation::Address(hot_addr, cold_addr);
                    }
                    scanned += 1;
                    if scanned >= 8 {
                        break;
                    }
                    next = slab.next.as_deref_mut();
                }
            }
            if bounded
                && cap
                    > t.budget
                        .saturating_sub(t.stats.total_mapped_bytes + t.mapping)
            {
                if t.mapping != 0 {
                    return Reservation::Failed(EmitError::Retry);
                }
                t.retire(&mut removed);
                return Reservation::Reset;
            }
            t.mapping += cap;
            Reservation::Map(cap)
        });
        let (hot_start, cold_start) = match reservation {
            Reservation::Address(h, c) => (h, c),
            Reservation::Failed(err) => return Err(err),
            Reservation::Reset => {
                drop(guard);
                if RETIRING.load(Ordering::SeqCst) != 0 {
                    return Err(EmitError::Retry);
                }
                continue;
            }
            Reservation::Map(cap) => {
                let base = map(cap);
                if base == 0 {
                    CACHE.with(|t| t.mapping -= cap);
                    return Err(EmitError::MapFailed);
                }
                let mut slab = if oversize {
                    Box::new(Slab {
                        base,
                        cap,
                        used: cap,
                        hot_used: 0,
                        cold_used: 0,
                        epoch: guard.epoch(),
                        next: None,
                    })
                } else {
                    Box::new(Slab {
                        base,
                        cap,
                        used: 0,
                        hot_used: hot_size,
                        cold_used: CHUNK - cold_size,
                        epoch: guard.epoch(),
                        next: None,
                    })
                };
                let cold_addr = if oversize {
                    base + hot_size
                } else {
                    base + CHUNK - cold_size
                };
                let accepted = CACHE.with(|t| {
                    t.mapping -= cap;
                    t.stats.total_mapped_bytes += cap;
                    if guard.epoch() != t.stats.epoch {
                        slab.next = t.retired.take();
                        t.retired = Some(slab);
                        return false;
                    }
                    slab.next = t.slabs.take();
                    t.slabs = Some(slab);
                    t.stats.live_code_bytes += total_bytes;
                    true
                });
                if !accepted {
                    return Err(EmitError::Retry);
                }
                (base, cold_addr)
            }
        };
        if !split {
            unsafe {
                let dst = hot_start as *mut u32;
                if prepend_nop {
                    dst.write(0xd503201f);
                    core::ptr::copy_nonoverlapping(code.as_ptr(), dst.add(1), code.len());
                } else {
                    core::ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len());
                }
                if flush_now {
                    icache::flush(hot_start as *const u8, total_bytes);
                }
            }
            return Ok((hot_start, total_bytes, 0, 0));
        }
        let cold_w = cold_offset / 4;
        let delta_bytes = cold_start as isize - (hot_start + hot_bytes) as isize;
        let delta_w = (delta_bytes / 4) as i32;
        unsafe {
            let mut hot_dst = hot_start as *mut u32;
            if prepend_nop {
                hot_dst.write(0xd503201f);
                hot_dst = hot_dst.add(1);
            }
            for (i, &w) in code[..cold_w].iter().enumerate() {
                hot_dst.add(i).write(rebase_branch(w, i, cold_w, delta_w));
            }
            let cold_dst = cold_start as *mut u32;
            for (j, &w) in code[cold_w..].iter().enumerate() {
                cold_dst
                    .add(j)
                    .write(rebase_branch(w, cold_w + j, cold_w, delta_w));
            }
            if flush_now {
                icache::flush_ranges(&[(hot_start, hot_bytes), (cold_start, cold_bytes)]);
            }
        }
        for (off, _) in links.iter_mut() {
            if (*off as usize) >= hot_bytes {
                *off = (*off as isize + delta_bytes) as u32;
            }
        }
        for (_, gate_off, _) in alt_entries.iter_mut() {
            if (*gate_off as usize) >= hot_bytes {
                *gate_off = (*gate_off as isize + delta_bytes) as u32;
            }
        }
        return Ok((hot_start, hot_bytes, cold_start, cold_bytes));
    }
}

/// Fast L1d-resident lock-free hint returning true if a compiled entry for `rip` is published.
#[inline]
pub fn contains(rip: u64) -> bool {
    if rip == 0 {
        return false;
    }
    let (slot, tag) = hint_slot_tag(rip);
    PUBLISHED_HINT[slot].load(Ordering::Relaxed) == tag
}

/// On a miss return a ticket to detect invalidation during compilation.
pub fn lookup(rip: u64) -> Result<CompiledEntry, u64> {
    CACHE.with(|t| {
        let mut idx = t.heads[bucket(rip)];
        while idx != NONE {
            let node = t.nodes.get(idx);
            if node.entry.guest_rip == rip {
                return Ok(node.entry);
            }
            idx = node.next;
        }
        record_guest_range(rip, 4096);
        Err(GENERATION.load(Ordering::Relaxed))
    })
}

/// Compact 32-byte L1 slot (`1024 * 32 = 32 KiB`, fits in L1d with shift indexing).
#[repr(C, align(32))]
#[derive(Clone, Copy)]
struct ThreadCacheSlot {
    stamp: u64,
    guest_rip: u64,
    host_start: usize,
    host_len: u32,
    guest_len: u16,
    instructions: u16,
}

const TC_SLOTS: usize = 1024;

/// Caller-owned direct-mapped L1. Hits need only an atomic generation read.
/// Keep one per dispatch thread and use it inside an enter_jit guard.
pub struct ThreadCache {
    slots: Box<[ThreadCacheSlot]>,
}

impl Default for ThreadCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadCache {
    pub fn new() -> Self {
        let empty = ThreadCacheSlot {
            stamp: u64::MAX,
            guest_rip: 0,
            host_start: 0,
            host_len: 0,
            guest_len: 0,
            instructions: 0,
        };
        Self {
            slots: vec![empty; TC_SLOTS].into_boxed_slice(),
        }
    }

    pub fn lookup_fast(&mut self, rip: u64) -> Result<CompiledEntry, u64> {
        let stamp = generation();
        if let Some(entry) = self.probe(rip, stamp) {
            return Ok(entry);
        }
        let entry = lookup(rip)?;
        self.fill(entry, stamp);
        Ok(entry)
    }

    /// Use a fresh generation, or the held epoch for gated blocks. A
    /// stale gated entry returns without setting the normal exit reason.
    /// The slots and their hit/miss counters are strictly thread-local.
    #[inline]
    pub fn probe(&self, rip: u64, stamp: u64) -> Option<CompiledEntry> {
        let s = &self.slots[bucket(rip) & (TC_SLOTS - 1)];
        if s.stamp == stamp && s.guest_rip == rip {
            Some(CompiledEntry {
                guest_rip: s.guest_rip,
                guest_len: s.guest_len as usize,
                instructions: s.instructions as usize,
                host_start: s.host_start,
                host_len: s.host_len as usize,
            })
        } else {
            None
        }
    }
    #[inline]
    pub fn evict(&mut self, rip: u64) {
        self.slots[bucket(rip) & (TC_SLOTS - 1)].stamp = u64::MAX;
    }
    #[inline]
    pub fn fill(&mut self, entry: CompiledEntry, stamp: u64) {
        if stamp == u64::MAX
            || entry.guest_len > u16::MAX as usize
            || entry.instructions > u16::MAX as usize
            || entry.host_len > u32::MAX as usize
        {
            return;
        }
        self.slots[bucket(entry.guest_rip) & (TC_SLOTS - 1)] = ThreadCacheSlot {
            stamp,
            guest_rip: entry.guest_rip,
            host_start: entry.host_start,
            host_len: entry.host_len as u32,
            guest_len: entry.guest_len as u16,
            instructions: entry.instructions as u16,
        };
    }
}

pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

pub fn publish(entry: CompiledEntry, ticket: u64) -> bool {
    unsafe { publish_trace(entry, ticket, Vec::new(), &[], false) }
}

pub unsafe fn publish_trace(
    entry: CompiledEntry,
    ticket: u64,
    ranges: Vec<(u64, usize)>,
    links: &[(u32, u64)],
    gated: bool,
) -> bool {
    unsafe { publish_inner(entry, ticket, ranges, links, &[], gated, false, &[]) }
}

/// # Safety
/// Same epoch and ownership requirements as publish_trace. Every link must
/// start with MOVZ x6, #imm in a fresh v2 exit stub. The optional NOP gate
/// precedes the body and is entered only by the inline IBC.
pub unsafe fn publish_v2(
    entry: CompiledEntry,
    ticket: u64,
    ranges: Vec<(u64, usize)>,
    links: &[(u32, u64)],
    gated: bool,
) -> bool {
    unsafe { publish_inner(entry, ticket, ranges, links, &[], gated, true, &[]) }
}

/// # Safety
/// Same requirements as `publish_v2`, also publishing safe secondary canonical
/// entries `(guest_rip, gate_offset_bytes, direct_offset_bytes)` inside the same compiled region.
pub unsafe fn publish_v2_multi(
    entry: CompiledEntry,
    ticket: u64,
    ranges: Vec<(u64, usize)>,
    links: &[(u32, u64)],
    alt_entries: &[(u64, u32, u32)],
    gated: bool,
) -> bool {
    unsafe { publish_inner(entry, ticket, ranges, links, alt_entries, gated, true, &[]) }
}

/// # Safety
/// Same as `publish_v2_multi`, additionally flushing `pending_flush` (`hot` and `cold` newly
/// emitted ranges from `try_emit_split_unflushed`) AFTER patching outgoing links inside the new
/// block and BEFORE patching incoming branches in existing blocks.
pub unsafe fn publish_v2_multi_flushed(
    entry: CompiledEntry,
    ticket: u64,
    ranges: Vec<(u64, usize)>,
    links: &[(u32, u64)],
    alt_entries: &[(u64, u32, u32)],
    gated: bool,
    pending_flush: &[(usize, usize)],
) -> bool {
    unsafe {
        publish_inner(
            entry,
            ticket,
            ranges,
            links,
            alt_entries,
            gated,
            true,
            pending_flush,
        )
    }
}

unsafe fn publish_inner(
    entry: CompiledEntry,
    ticket: u64,
    ranges: Vec<(u64, usize)>,
    links: &[(u32, u64)],
    alt_entries: &[(u64, u32, u32)],
    gated: bool,
    persistent: bool,
    pending_flush: &[(usize, usize)],
) -> bool {
    let mut edge_stack = [(0u64, 0usize, 0u32); 32];
    let mut edge_heap = Vec::new();
    let use_edge_heap = links.len() > edge_stack.len();
    if use_edge_heap {
        edge_heap.reserve(links.len());
    }
    let mut edge_len = 0usize;
    for &(offset, target) in links {
        let in_bounds = offset as usize + 4 <= entry.host_len
            || (persistent && (offset as usize) + 4 <= CHUNK);
        if offset % 4 != 0 || !in_bounds {
            return false;
        }
        let pc = entry.host_start + offset as usize;
        let original = unsafe { (pc as *const u32).read() };
        if if persistent {
            original & 0xffe0_001f != 0xd280_0006
                && ((original & 0x1c00_0000) != 0x1400_0000
                    || (original & 0x7c00_0000 != 0x1400_0000
                        && original & 0xff00_0010 != 0x5400_0000
                        && original & 0x7e00_0000 != 0x3400_0000
                        && original & 0x7e00_0000 != 0x3600_0000))
        } else {
            original != RET
        } {
            return false;
        }
        if use_edge_heap {
            edge_heap.push((target, pc, original));
        } else {
            edge_stack[edge_len] = (target, pc, original);
            edge_len += 1;
        }
    }
    let edge_specs: &[(u64, usize, u32)] = if use_edge_heap {
        &edge_heap
    } else {
        &edge_stack[..edge_len]
    };

    // Collect unique 4 KiB pages on the stack (zero heap allocation in the common case).
    let mut page_stack = [0u64; 16];
    let mut page_len = 0usize;
    let mut page_heap = Vec::new();
    let mut push_pages = |ip: u64, len: usize| {
        if len == 0 {
            return;
        }
        let first = ip >> 12;
        let last = ip.saturating_add((len - 1) as u64) >> 12;
        for page in first..=last {
            if page_heap.is_empty() {
                if page_stack[..page_len].contains(&page) {
                    continue;
                }
                if page_len < page_stack.len() {
                    page_stack[page_len] = page;
                    page_len += 1;
                } else {
                    page_heap.extend_from_slice(&page_stack);
                    page_heap.push(page);
                }
            } else if !page_heap.contains(&page) {
                page_heap.push(page);
            }
        }
    };
    if ranges.is_empty() {
        push_pages(entry.guest_rip, entry.guest_len);
    } else {
        for &(ip, len) in &ranges {
            push_pages(ip, len);
        }
        push_pages(entry.guest_rip, entry.guest_len);
    }
    let unique_pages: &[u64] = if page_heap.is_empty() {
        &page_stack[..page_len]
    } else {
        &page_heap
    };

    // Prepare inline/overflow ranges OUTSIDE the CACHE lock!
    let mut primary_ranges = InlineRanges::from_slice(&ranges);
    let mut alt_specs_stack = [(0u64, 0usize, 0usize); 16];
    let mut alt_specs_len = 0usize;
    let mut alt_overflow: Vec<InlineRanges> = Vec::new();
    if persistent && !alt_entries.is_empty() {
        for &(alt_rip, gate_off, direct_off) in alt_entries {
            let gate_in_bounds = (gate_off as usize) + 4 * (1 + usize::from(gated)) <= entry.host_len
                || (persistent && (gate_off as usize) + 4 * (1 + usize::from(gated)) <= CHUNK);
            if alt_rip == entry.guest_rip
                || !gate_in_bounds
                || (direct_off as usize) + 4 > entry.host_len
                || alt_specs_len >= alt_specs_stack.len()
            {
                continue;
            }
            alt_specs_stack[alt_specs_len] = (
                alt_rip,
                entry.host_start + gate_off as usize,
                entry.host_start + direct_off as usize,
            );
            alt_specs_len += 1;
            if ranges.len() > 2 {
                alt_overflow.push(InlineRanges::from_slice(&ranges));
            }
        }
    }
    let alt_specs = &alt_specs_stack[..alt_specs_len];
    let primary_direct = entry.host_start + usize::from(persistent && gated) * 4;
    let need_nodes = 1 + alt_specs.len();
    let need_edges = edge_specs.len();
    let need_pages = unique_pages.len() * (1 + alt_specs.len());
    let mut removed = Removed::default();

    enum PublishStep {
        Done(bool),
        NeedPool {
            nodes: bool,
            edges: bool,
            pages: bool,
        },
    }

    loop {
        let step = CACHE.with(|t| {
            if ticket != GENERATION.load(Ordering::Relaxed)
                || entry.guest_len == 0
                || entry.host_len == 0
                || RETIRING.load(Ordering::SeqCst) != 0
            {
                return PublishStep::Done(false);
            }
            let short_n = t.nodes.avail() < need_nodes;
            let short_e = t.edges.avail() < need_edges;
            let short_p = t.pages.avail() < need_pages;
            if short_n || short_e || short_p {
                if (short_n && t.nodes.num_chunks >= POOL_MAX_CHUNKS)
                    || (short_e && t.edges.num_chunks >= POOL_MAX_CHUNKS)
                    || (short_p && t.pages.num_chunks >= POOL_MAX_CHUNKS)
                {
                    return PublishStep::Done(false);
                }
                return PublishStep::NeedPool {
                    nodes: short_n,
                    edges: short_e,
                    pages: short_p,
                };
            }
            for &(ip, len) in primary_ranges.as_slice() {
                record_guest_range(ip, len);
                t.low = t.low.min(ip);
                t.high = t.high.max(ip as u128 + len as u128);
            }
            record_guest_range(entry.guest_rip, entry.guest_len);
            t.low = t.low.min(entry.guest_rip);
            t.high = t
                .high
                .max(entry.guest_rip as u128 + entry.guest_len as u128);
            let key = bucket(entry.guest_rip);
            let mut cur = t.heads[key];
            let mut found = NONE;
            while cur != NONE {
                let n = t.nodes.get(cur);
                if n.entry.guest_rip == entry.guest_rip {
                    found = cur;
                    break;
                }
                cur = n.next;
            }
            let mut batch = FlushBatch::new();
            if found != NONE {
                let prev = t.nodes.get_mut(found);
                if let Some(pc) = prev.stop_deferred() {
                    batch.push(pc);
                }
                prev.gated = gated;
                prev.persistent = persistent;
                prev.direct_pc = primary_direct;
                prev.entry = entry;
                prev.ranges.detach_into(&mut removed);
                core::mem::swap(&mut prev.ranges, &mut primary_ranges);
                GENERATION.fetch_add(1, Ordering::Release);
            } else {
                let nidx = t.nodes.alloc_slot(|n| n.next);
                let head = t.heads[key];
                let slot = t.nodes.get_mut(nidx);
                slot.gated = gated;
                slot.persistent = persistent;
                slot.direct_pc = primary_direct;
                slot.entry = entry;
                core::mem::swap(&mut slot.ranges, &mut primary_ranges);
                slot.next = head;
                t.heads[key] = nidx;
                t.stats.live_entries += 1;
            }
            let mut inserted_alts: [(u64, usize, usize); 16] = [(0, 0, 0); 16];
            let mut inserted_alt_len = 0usize;
            for (ai, &(alt_rip, alt_host_start, alt_direct)) in alt_specs.iter().enumerate() {
                let alt_key = bucket(alt_rip);
                let mut acur = t.heads[alt_key];
                let mut exists = false;
                while acur != NONE {
                    let n = t.nodes.get(acur);
                    if n.entry.guest_rip == alt_rip {
                        exists = true;
                        break;
                    }
                    acur = n.next;
                }
                if exists {
                    continue;
                }
                let nidx = t.nodes.alloc_slot(|n| n.next);
                let ahead = t.heads[alt_key];
                let slot = t.nodes.get_mut(nidx);
                slot.gated = gated;
                slot.persistent = persistent;
                slot.direct_pc = alt_direct;
                slot.entry = CompiledEntry {
                    instructions: 1,
                    guest_rip: alt_rip,
                    guest_len: 1,
                    host_start: alt_host_start,
                    host_len: 4 * (1 + usize::from(gated)),
                };
                if ai < alt_overflow.len() {
                    core::mem::swap(&mut slot.ranges, &mut alt_overflow[ai]);
                } else {
                    slot.ranges.len = ranges.len() as u8;
                    for (dst, &src) in slot.ranges.inline.iter_mut().zip(ranges.iter()) {
                        *dst = src;
                    }
                }
                slot.next = ahead;
                t.heads[alt_key] = nidx;
                t.stats.live_entries += 1;
                for &page in unique_pages {
                    let pidx = t.pages.alloc_slot(|p| p.next);
                    let pb = page_bucket(page);
                    let phead = t.page_heads[pb];
                    *t.pages.get_mut(pidx) = PageNode {
                        page,
                        guest_rip: alt_rip,
                        next: phead,
                    };
                    t.page_heads[pb] = pidx;
                }
                inserted_alts[inserted_alt_len] = (alt_rip, alt_key, alt_direct);
                inserted_alt_len += 1;
            }
            // Patch outgoing links inside the newly emitted block BEFORE flushing `pending_flush`,
            // so outgoing branch patches share the block's single icache flush!
            let defer_outgoing_flush = !pending_flush.is_empty();
            for &(target, pc, original) in edge_specs {
                let ekey = bucket(target);
                let mut ncur = t.heads[ekey];
                let mut found_direct = None;
                while ncur != NONE {
                    let n = t.nodes.get(ncur);
                    if n.entry.guest_rip == target {
                        found_direct = Some(n.direct());
                        break;
                    }
                    ncur = n.next;
                }
                let eidx = t.edges.alloc_slot(|e| e.next);
                let ehead = t.incoming[ekey];
                let eslot = t.edges.get_mut(eidx);
                *eslot = Edge {
                    target,
                    pc,
                    original,
                    next: ehead,
                };
                if let Some(d) = found_direct
                    && let Some((patched_pc, patched)) = eslot.patch_deferred(Some(d))
                {
                    t.stats.chains_patched += patched;
                    if !defer_outgoing_flush {
                        batch.push(patched_pc);
                    }
                }
                t.incoming[ekey] = eidx;
            }
            if defer_outgoing_flush {
                // Make the new block + its patched outgoing links globally visible in icache
                // BEFORE patching incoming branches from existing live blocks!
                unsafe { icache::flush_ranges_no_isb(pending_flush) };
            }
            hint_set(entry.guest_rip);
            for &page in unique_pages {
                let pidx = t.pages.alloc_slot(|p| p.next);
                let pb = page_bucket(page);
                let phead = t.page_heads[pb];
                *t.pages.get_mut(pidx) = PageNode {
                    page,
                    guest_rip: entry.guest_rip,
                    next: phead,
                };
                t.page_heads[pb] = pidx;
            }
            let mut ei = t.incoming[key];
            while ei != NONE {
                let e = t.edges.get(ei);
                if e.target == entry.guest_rip
                    && let Some((pc, patched)) = e.patch_deferred(Some(primary_direct))
                {
                    t.stats.chains_patched += patched;
                    batch.push(pc);
                }
                ei = e.next;
            }
            for &(alt_rip, alt_key, alt_direct) in &inserted_alts[..inserted_alt_len] {
                hint_set(alt_rip);
                let mut inc = t.incoming[alt_key];
                while inc != NONE {
                    let e = t.edges.get(inc);
                    if e.target == alt_rip
                        && let Some((pc, patched)) = e.patch_deferred(Some(alt_direct))
                    {
                        t.stats.chains_patched += patched;
                        batch.push(pc);
                    }
                    inc = e.next;
                }
            }
            if batch.len != 0 {
                batch.flush();
            } else if defer_outgoing_flush {
                unsafe { icache::isb() };
            }
            PublishStep::Done(true)
        });
        match step {
            PublishStep::Done(ok) => return ok,
            PublishStep::NeedPool {
                nodes,
                edges,
                pages,
            } => {
                // Allocate pool chunks strictly OUTSIDE the CACHE lock!
                let mut n_chunk = nodes.then(|| {
                    let mut v = Vec::with_capacity(SlabPool::<Node, 10>::CHUNK_LEN);
                    v.resize_with(SlabPool::<Node, 10>::CHUNK_LEN, Node::empty);
                    v.into_boxed_slice()
                });
                let mut e_chunk = edges.then(|| {
                    vec![Edge::empty(); SlabPool::<Edge, 11>::CHUNK_LEN].into_boxed_slice()
                });
                let mut p_chunk = pages.then(|| {
                    vec![PageNode::empty(); SlabPool::<PageNode, 11>::CHUNK_LEN].into_boxed_slice()
                });
                CACHE.with(|t| {
                    if let Some(c) = n_chunk.take() {
                        n_chunk = t.nodes.push_chunk(c);
                    }
                    if let Some(c) = e_chunk.take() {
                        e_chunk = t.edges.push_chunk(c);
                    }
                    if let Some(c) = p_chunk.take() {
                        p_chunk = t.pages.push_chunk(c);
                    }
                });
                drop((n_chunk, e_chunk, p_chunk));
            }
        }
    }
}

/// Zero length denotes an unknown extent, including whole-view unmaps.
/// SMC invalidation removes nodes but leaves executing code and unwind maps
/// intact until the next physical retirement.
pub fn invalidate_range(addr: u64, size: usize) {
    if !range_may_have_code(addr, size) {
        return;
    }
    let mut removed = Removed::default();
    CACHE.with(|t| t.invalidate(addr, size, &mut removed));
}
pub fn invalidate_all() {
    invalidate_range(0, 0);
}

#[cfg(test)]
mod tests;
