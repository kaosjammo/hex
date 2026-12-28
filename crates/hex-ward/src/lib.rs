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
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub mod icache {
    /// # Safety
    /// The bytes must be mapped and the caller must finish writing before flushing.
    pub unsafe fn flush(ptr: *const u8, len: usize) {
        #[cfg(any(target_arch = "aarch64", target_arch = "arm64ec"))]
        unsafe {
            use core::arch::asm;
            if len == 0 {
                return;
            }
            let ctr: usize;
            asm!("mrs {}, ctr_el0", out(reg) ctr, options(nostack, preserves_flags));
            let end = ptr as usize + len;
            let data = 4 << ((ctr >> 16) & 15);
            let insn = 4 << (ctr & 15);
            for p in ((ptr as usize & !(data - 1))..end).step_by(data) {
                asm!("dc cvau, {}", in(reg) p, options(nostack, preserves_flags));
            }
            asm!("dsb ish", options(nostack, preserves_flags));
            for p in ((ptr as usize & !(insn - 1))..end).step_by(insn) {
                asm!("ic ivau, {}", in(reg) p, options(nostack, preserves_flags));
            }
            asm!("dsb ish", "isb", options(nostack, preserves_flags));
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "arm64ec")))]
        let _ = (ptr, len);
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
const BUCKETS: usize = 1 << 16;

struct Slab {
    base: usize,
    cap: usize,
    used: usize,
    epoch: u64,
    next: Option<Box<Slab>>,
}

// Reverse edges live as long as their source slab. A removed destination
// reverts all incoming branches to their original word before another lookup can see it.
struct Edge {
    target: u64,
    pc: usize,
    original: u32,
    next: Option<Box<Edge>>,
}

const RET: u32 = 0xd65f03c0;

fn branch(pc: usize, dest: usize) -> Option<u32> {
    let d = dest as i128 - pc as i128;
    (d % 4 == 0 && (-(1 << 27)..1 << 27).contains(&d))
        .then_some(0x14000000 | ((d >> 2) as u32 & 0x03ffffff))
}

impl Edge {
    fn patch(&self, dest: Option<usize>) -> usize {
        let word = dest
            .and_then(|d| branch(self.pc, d))
            .unwrap_or(self.original);
        // SAFETY: publish_trace requires an aligned writable site in a live
        // slab. The cache lock serialises patches with epoch detachment.
        unsafe {
            let site = AtomicU32::from_ptr(self.pc as *mut u32);
            if site.load(Ordering::Relaxed) == word {
                return 0;
            }
            site.store(word, Ordering::Release);
            icache::flush(self.pc as *const u8, 4);
        }
        usize::from(word != self.original)
    }
}

struct Node {
    // If set, the first word is an invalidation gate. A pinned L1 can
    // continue to point at this address until its next quiescent point.
    gated: bool,
    persistent: bool,
    ranges: Vec<(u64, usize)>,
    entry: CompiledEntry,
    next: Option<Box<Node>>,
}

// Neither the heap nor virtual memory calls are safe under the cache lock:
// Wine can synchronously re-enter invalidate_range from either.
#[derive(Default)]
struct Removed(Option<Box<Node>>, Option<Box<Edge>>);
impl Drop for Removed {
    fn drop(&mut self) {
        while let Some(mut edge) = self.1.take() {
            self.1 = edge.next.take();
        }
        while let Some(mut node) = self.0.take() {
            self.0 = node.next.take();
        }
    }
}

struct Table {
    incoming: [Option<Box<Edge>>; BUCKETS],
    heads: [Option<Box<Node>>; BUCKETS],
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
    incoming: [const { None }; BUCKETS],
    heads: [const { None }; BUCKETS],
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

fn bucket(rip: u64) -> usize {
    (rip.wrapping_mul(0x9e3779b97f4a7c15) >> (64 - BUCKETS.ilog2())) as usize
}

impl Node {
    // The revocable NOP is only on the indirect path for v2.
    fn direct(&self) -> usize {
        self.entry.host_start + usize::from(self.persistent && self.gated) * 4
    }
    fn stop(&self) {
        if self.gated {
            unsafe {
                let pc = self.entry.host_start;
                AtomicU32::from_ptr(pc as *mut u32).store(RET, Ordering::Release);
                icache::flush(pc as *const u8, 4);
            }
        }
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
        for head in &mut self.heads {
            let mut link = head;
            while let Some(node) = link.as_ref() {
                let e = node.entry;
                let overlaps = |&(ip, len): &(u64, usize)| {
                    (ip as u128) < end && (addr as u128) < ip as u128 + len as u128
                };
                if size == 0
                    || if node.ranges.is_empty() {
                        overlaps(&(e.guest_rip, e.guest_len))
                    } else {
                        node.ranges.iter().any(overlaps)
                    }
                {
                    node.stop();
                    let mut edge = self.incoming[bucket(e.guest_rip)].as_deref();
                    while let Some(site) = edge {
                        if site.target == e.guest_rip {
                            site.patch(None);
                        }
                        edge = site.next.as_deref();
                    }
                    let mut node = link.take().unwrap();
                    *link = node.next.take();
                    node.next = removed.0.take();
                    removed.0 = Some(node);
                    self.stats.live_entries -= 1;
                    self.stats.reclaimed_blocks += 1;
                } else {
                    link = &mut link.as_mut().unwrap().next;
                }
            }
        }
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
        for head in &mut self.incoming {
            while let Some(mut edge) = head.take() {
                *head = edge.next.take();
                edge.next = removed.1.take();
                removed.1 = Some(edge);
            }
        }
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
    Address(usize),
    Map(usize),
    Reset,
    Failed(EmitError),
}

/// Append a block and flush its instruction cache. A budget reset with
/// outstanding guards returns None. Release them before retrying. Oversize
/// blocks, empty code and failed mappings also return None.
pub fn emit(code: &[u32]) -> Option<usize> {
    try_emit(code).ok()
}

/// Like `emit`, distinguishing transient pressure from permanent failures.
pub fn try_emit(code: &[u32]) -> Result<usize, EmitError> {
    let bytes = core::mem::size_of_val(code);
    if bytes == 0 {
        return Err(EmitError::Empty);
    }
    let size = bytes.checked_add(15).ok_or(EmitError::TooLarge)? & !15;
    // Charge whole slabs, including page rounding on 16/64 KiB hosts.
    let cap = size.checked_add(SLAB - 1).ok_or(EmitError::TooLarge)? & !(SLAB - 1);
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
            // Concurrent first allocations can each install a slab.
            // Fill the older tails too before requesting another mapping.
            let mut next = t.slabs.as_deref_mut();
            while let Some(slab) = next {
                if size <= slab.cap - slab.used {
                    let addr = slab.base + slab.used;
                    slab.used += size;
                    t.stats.live_code_bytes += bytes;
                    return Reservation::Address(addr);
                }
                next = slab.next.as_deref_mut();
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
        let start = match reservation {
            Reservation::Address(addr) => addr,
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
                let mut slab = Box::new(Slab {
                    base,
                    cap,
                    used: size,
                    epoch: guard.epoch(),
                    next: None,
                });
                let accepted = CACHE.with(|t| {
                    t.mapping -= cap;
                    t.stats.total_mapped_bytes += cap;
                    if guard.epoch() != t.stats.epoch {
                        // A flush raced the syscall. Our pin keeps the
                        // retirement open until this mapping joins it.
                        slab.next = t.retired.take();
                        t.retired = Some(slab);
                        return false;
                    }
                    slab.next = t.slabs.take();
                    t.slabs = Some(slab);
                    t.stats.live_code_bytes += bytes;
                    true
                });
                if !accepted {
                    return Err(EmitError::Retry);
                }
                base
            }
        };
        unsafe {
            core::ptr::copy_nonoverlapping(code.as_ptr(), start as *mut u32, code.len());
            icache::flush(start as *const u8, bytes);
        }
        return Ok(start);
    }
}

/// On a miss return a ticket to detect invalidation during compilation.
pub fn lookup(rip: u64) -> Result<CompiledEntry, u64> {
    CACHE.with(|t| {
        let mut link = t.heads[bucket(rip)].as_deref();
        while let Some(node) = link {
            if node.entry.guest_rip == rip {
                return Ok(node.entry);
            }
            link = node.next.as_deref();
        }
        Err(GENERATION.load(Ordering::Relaxed))
    })
}

/// Caller-owned direct-mapped L1. Hits need only an atomic generation read.
/// Keep one per dispatch thread and use it inside an enter_jit guard.
pub struct ThreadCache {
    slots: Box<[Option<(u64, CompiledEntry)>]>,
}

impl Default for ThreadCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadCache {
    pub fn new() -> Self {
        Self {
            slots: vec![None; 4096].into_boxed_slice(),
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
    pub fn probe(&self, rip: u64, stamp: u64) -> Option<CompiledEntry> {
        let (saved, entry) = self.slots[bucket(rip) & 4095]?;
        (saved == stamp && entry.guest_rip == rip).then_some(entry)
    }
    pub fn evict(&mut self, rip: u64) {
        self.slots[bucket(rip) & 4095] = None;
    }
    pub fn fill(&mut self, entry: CompiledEntry, stamp: u64) {
        self.slots[bucket(entry.guest_rip) & 4095] = Some((stamp, entry));
    }
}

pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

pub fn publish(entry: CompiledEntry, ticket: u64) -> bool {
    unsafe { publish_trace(entry, ticket, Vec::new(), &[], false) }
}

/// # Safety
/// Hold the emitting epoch guard. Each link is a byte offset of an aligned,
/// chainable RET in this fresh WARD allocation and a guest target address.
/// A gated block must start with a dedicated NOP for SMC revocation.
pub unsafe fn publish_trace(
    entry: CompiledEntry,
    ticket: u64,
    ranges: Vec<(u64, usize)>,
    links: &[(u32, u64)],
    gated: bool,
) -> bool {
    unsafe { publish_inner(entry, ticket, ranges, links, gated, false) }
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
    unsafe { publish_inner(entry, ticket, ranges, links, gated, true) }
}

unsafe fn publish_inner(
    entry: CompiledEntry,
    ticket: u64,
    ranges: Vec<(u64, usize)>,
    links: &[(u32, u64)],
    gated: bool,
    persistent: bool,
) -> bool {
    let mut edges = Vec::with_capacity(links.len());
    for &(offset, target) in links {
        if offset % 4 != 0 || offset as usize + 4 > entry.host_len {
            return false;
        }
        let pc = entry.host_start + offset as usize;
        let original = unsafe { (pc as *const u32).read() };
        if if persistent {
            original & 0xffe0001f != 0xd2800006
        } else {
            original != RET
        } {
            return false;
        }
        edges.push(Box::new(Edge {
            target,
            pc,
            original,
            next: None,
        }));
    }
    let mut candidate = Some(Box::new(Node {
        gated,
        persistent,
        entry,
        ranges,
        next: None,
    }));
    let direct = candidate.as_ref().unwrap().direct();
    CACHE.with(|t| {
        if ticket != GENERATION.load(Ordering::Relaxed)
            || entry.guest_len == 0
            || entry.host_len == 0
            || RETIRING.load(Ordering::SeqCst) != 0
        {
            return false;
        }
        for &(ip, len) in &candidate.as_ref().unwrap().ranges {
            t.low = t.low.min(ip);
            t.high = t.high.max(ip as u128 + len as u128);
        }
        t.low = t.low.min(entry.guest_rip);
        t.high = t
            .high
            .max(entry.guest_rip as u128 + entry.guest_len as u128);
        let key = bucket(entry.guest_rip);
        let mut link = &mut t.heads[key];
        while link
            .as_ref()
            .is_some_and(|n| n.entry.guest_rip != entry.guest_rip)
        {
            link = &mut link.as_mut().unwrap().next;
        }
        if let Some(previous) = link {
            previous.stop();
            previous.gated = gated;
            previous.persistent = persistent;
            core::mem::swap(&mut previous.entry, &mut candidate.as_mut().unwrap().entry);
            core::mem::swap(
                &mut previous.ranges,
                &mut candidate.as_mut().unwrap().ranges,
            );
            GENERATION.fetch_add(1, Ordering::Release);
        } else {
            *link = candidate.take();
            t.stats.live_entries += 1;
        }
        let mut incoming = t.incoming[key].as_deref();
        while let Some(e) = incoming {
            if e.target == entry.guest_rip {
                t.stats.chains_patched += e.patch(Some(direct));
            }
            incoming = e.next.as_deref();
        }
        while let Some(mut edge) = edges.pop() {
            let key = bucket(edge.target);
            let mut node = t.heads[key].as_deref();
            while let Some(n) = node {
                if n.entry.guest_rip == edge.target {
                    t.stats.chains_patched += edge.patch(Some(n.direct()));
                    break;
                }
                node = n.next.as_deref();
            }
            edge.next = t.incoming[key].take();
            t.incoming[key] = Some(edge);
        }
        true
    })
}

/// Zero length denotes an unknown extent, including whole-view unmaps.
/// SMC invalidation removes nodes but leaves executing code and unwind maps
/// intact until the next physical retirement.
pub fn invalidate_range(addr: u64, size: usize) {
    let mut removed = Removed::default();
    CACHE.with(|t| t.invalidate(addr, size, &mut removed));
}
pub fn invalidate_all() {
    invalidate_range(0, 0);
}

#[cfg(test)]
mod tests;
