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
            // ARMv8-A B2.2.5: order code writes globally before branch-gate publication or ISB
            // even when CTR_EL0.IDC=1 && DIC=1.
            asm!("dsb ish", options(nostack, preserves_flags));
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
            asm!("dsb ish", options(nostack, preserves_flags));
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
fn reserve_va(mut size: usize) -> usize {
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
    if unsafe { NtAllocateVirtualMemory(-1, &mut base, 0, &mut size, 0x2000, 0x01) } < 0 {
        0
    } else {
        base
    }
}

#[cfg(windows)]
fn commit_va(mut base: usize, mut size: usize) -> bool {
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
    unsafe { NtAllocateVirtualMemory(-1, &mut base, 0, &mut size, 0x1000, 0x40) >= 0 }
}

#[cfg(windows)]
fn decommit_va(mut base: usize, mut size: usize) -> bool {
    unsafe extern "system" {
        fn NtFreeVirtualMemory(
            process: isize,
            base: *mut usize,
            size: *mut usize,
            flags: u32,
        ) -> i32;
    }
    unsafe { NtFreeVirtualMemory(-1, &mut base, &mut size, 0x4000) >= 0 }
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
fn reserve_va(_size: usize) -> usize {
    0
}
#[cfg(any(target_os = "linux", target_os = "android"))]
fn commit_va(_base: usize, _size: usize) -> bool {
    false
}
#[cfg(any(target_os = "linux", target_os = "android"))]
fn decommit_va(_base: usize, _size: usize) -> bool {
    false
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
fn reserve_va(_: usize) -> usize {
    0
}
#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
fn commit_va(_: usize, _: usize) -> bool {
    false
}
#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
fn decommit_va(_: usize, _: usize) -> bool {
    false
}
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PicSite {
    pub gate_off: u32,
    pub ibc_off: u32,
    pub ret_pad_off: u32,
    pub train_off: u32,
    pub treg: u8,
    pub is_call: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PicStats {
    pub sites_registered: usize,
    pub installs_1way: usize,
    pub installs_2way: usize,
    pub installs_3way: usize,
    pub megamorphic_frozen: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PicAction {
    Installed(u8),
    Frozen,
    Ignored,
}

/// Shift `PicSite` byte offsets into the cold chunk after `try_emit_split_unflushed`.
pub fn rebase_pic_sites(
    sites: &mut [PicSite],
    hot_bytes: usize,
    cold_start: usize,
    hot_start: usize,
) {
    if cold_start == 0 || sites.is_empty() {
        return;
    }
    let delta = cold_start as isize - (hot_start + hot_bytes) as isize;
    for s in sites.iter_mut() {
        if (s.gate_off as usize) >= hot_bytes {
            s.gate_off = (s.gate_off as isize + delta) as u32;
        }
        if (s.ibc_off as usize) >= hot_bytes {
            s.ibc_off = (s.ibc_off as isize + delta) as u32;
        }
        if s.is_call && (s.ret_pad_off as usize) >= hot_bytes {
            s.ret_pad_off = (s.ret_pad_off as isize + delta) as u32;
        }
        if (s.train_off as usize) >= hot_bytes {
            s.train_off = (s.train_off as isize + delta) as u32;
        }
    }
}

const SLAB: usize = 1 << 20;
const CHUNK: usize = 32 * 1024;
const BUCKETS: usize = 1 << 14;

// Contiguous 64 MiB VA reservation so all JIT slabs stay strictly within
// ARM64's ±128 MiB B/BL direct-branch range (0 bytes physical RAM until committed).
const VA_ARENA_SIZE: usize = 64 * SLAB;
static VA_BASE: AtomicUsize = AtomicUsize::new(0);
static VA_END: AtomicUsize = AtomicUsize::new(0);
static VA_CURSOR: AtomicUsize = AtomicUsize::new(0);

fn map_slab(cap: usize) -> usize {
    if cfg!(windows) && cap <= VA_ARENA_SIZE {
        let mut base = VA_BASE.load(Ordering::Acquire);
        if base == 0 {
            let r = reserve_va(VA_ARENA_SIZE);
            if r != 0 {
                if VA_BASE
                    .compare_exchange(0, r, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    VA_END.store(r + VA_ARENA_SIZE, Ordering::Release);
                    VA_CURSOR.store(r, Ordering::Release);
                    base = r;
                } else {
                    unmap(r, VA_ARENA_SIZE);
                    base = VA_BASE.load(Ordering::Acquire);
                }
            }
        }
        if base != 0 {
            let end = VA_END.load(Ordering::Acquire);
            loop {
                let cur = VA_CURSOR.load(Ordering::Acquire);
                if cur == 0 || cur + cap > end {
                    break;
                }
                if VA_CURSOR
                    .compare_exchange_weak(cur, cur + cap, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    if commit_va(cur, cap) {
                        return cur;
                    }
                    break;
                }
            }
        }
    }
    map(cap)
}

fn unmap_slab(base: usize, cap: usize) -> bool {
    let va_base = VA_BASE.load(Ordering::Acquire);
    let va_end = VA_END.load(Ordering::Acquire);
    if va_base != 0 && base >= va_base && base + cap <= va_end {
        decommit_va(base, cap)
    } else {
        unmap(base, cap)
    }
}

const CHUNKS_PER_SLAB: usize = SLAB / CHUNK; // 32

struct Slab {
    base: usize,
    cap: usize,
    /// Number of 32 KiB chunks opened in this slab (`0` for dedicated oversize slabs).
    open_chunks: u8,
    /// True when `REVOKE_STUB` is installed at `base + 0..SLAB_REVOKE_BYTES`.
    has_revoke: bool,
    /// Hot (upward) and cold (downward) byte cursors for each 32 KiB chunk.
    chunk_hot: [u16; CHUNKS_PER_SLAB],
    chunk_cold: [u16; CHUNKS_PER_SLAB],
    epoch: u64,
    next: Option<Box<Slab>>,
}

impl Slab {
    fn try_alloc(&mut self, hot_size: usize, cold_size: usize) -> Option<(usize, usize)> {
        let max_chunks = (self.cap / CHUNK).min(CHUNKS_PER_SLAB);
        if self.open_chunks == 0 || hot_size + cold_size > CHUNK {
            return None;
        }
        let open = self.open_chunks as usize;
        // Scan all open chunks in the slab (up to 32, newest first) to pack into leftover holes
        // before touching fresh 32 KiB RWX pages.
        for c in (0..open).rev() {
            let h = self.chunk_hot[c] as usize;
            let cd = self.chunk_cold[c] as usize;
            if h + hot_size + cold_size <= cd {
                let chunk_base = self.base + c * CHUNK;
                let hot_addr = chunk_base + h;
                self.chunk_hot[c] = (h + hot_size) as u16;
                self.chunk_cold[c] = (cd - cold_size) as u16;
                let cold_addr = chunk_base + (cd - cold_size);
                return Some((hot_addr, cold_addr));
            }
        }
        if open >= max_chunks {
            return None;
        }
        let c = open;
        self.open_chunks = (open + 1) as u8;
        self.chunk_hot[c] = hot_size as u16;
        self.chunk_cold[c] = (CHUNK - cold_size) as u16;
        let chunk_base = self.base + c * CHUNK;
        Some((chunk_base, chunk_base + CHUNK - cold_size))
    }
}

const NONE: u32 = u32::MAX;
const EDGE_NONE: u32 = 0x000f_ffff;
const EDGE_PC_OVF: u32 = 1 << 24;
const EDGE_TGT_OVF: u32 = 1 << 30;
const PAGE_NONE: u32 = 0x000f_ffff;
const PAGE_MASK: u64 = (1u64 << 44) - 1;

#[inline]
fn is_canonical48(rip: u64) -> bool {
    (((rip as i64) << 16) >> 16) as u64 == rip
}

// Compact 16-byte reverse edge (down from 24 B; -33% RAM across ~97k edges).
// Encodes Windows VA-arena PCs as 24-bit word offsets and canonical 48-bit targets inline;
// falls back to SlabPool overflow tables for out-of-arena PCs or non-canonical test RIPs.
#[derive(Clone, Copy)]
struct Edge {
    original: u32,
    pc_meta: u32,
    target_next_lo: u64,
}

const _: () = assert!(core::mem::size_of::<Edge>() == 16);

impl Edge {
    const fn empty() -> Self {
        Self {
            original: 0,
            pc_meta: (EDGE_NONE >> 15) << 25,
            target_next_lo: ((EDGE_NONE & 0x7fff) as u64) << 48,
        }
    }
    #[inline]
    fn next_idx(&self) -> u32 {
        let raw = (((self.target_next_lo >> 48) & 0x7fff) as u32)
            | (((self.pc_meta >> 25) & 0x1f) << 15);
        if raw == EDGE_NONE { NONE } else { raw }
    }
    #[inline]
    fn target(&self, tgt_ovf: &SlabPool<u64, 10>) -> u64 {
        if (self.pc_meta & EDGE_TGT_OVF) == 0 {
            (((self.target_next_lo as i64) << 16) >> 16) as u64
        } else {
            *tgt_ovf.get((self.target_next_lo & 0xffff_ffff) as u32)
        }
    }
    #[inline]
    fn pc(&self, va_base: usize, pc_ovf: &SlabPool<usize, 10>) -> usize {
        if (self.pc_meta & EDGE_PC_OVF) == 0 {
            va_base + (((self.pc_meta & 0x00ff_ffff) as usize) << 2)
        } else {
            *pc_ovf.get(self.pc_meta & 0x00ff_ffff)
        }
    }
    fn make(
        target: u64,
        pc: usize,
        original: u32,
        next: u32,
        va_base: usize,
        va_end: usize,
        pc_ovf: &mut SlabPool<usize, 10>,
        tgt_ovf: &mut SlabPool<u64, 10>,
    ) -> Self {
        let next_raw = if next == NONE { EDGE_NONE } else { next };
        let pc_field = if va_base != 0
            && pc >= va_base
            && pc < va_end
            && ((pc - va_base) & 3) == 0
            && ((pc - va_base) >> 2) < (1 << 24)
        {
            ((pc - va_base) >> 2) as u32
        } else {
            let idx = pc_ovf.alloc_slot(|_| NONE);
            *pc_ovf.get_mut(idx) = pc;
            EDGE_PC_OVF | idx
        };
        let (tgt_field, tgt_flag) = if is_canonical48(target) {
            (target & 0x0000_ffff_ffff_ffff, 0u32)
        } else {
            let idx = tgt_ovf.alloc_slot(|_| NONE);
            *tgt_ovf.get_mut(idx) = target;
            (idx as u64, EDGE_TGT_OVF)
        };
        Self {
            original,
            pc_meta: pc_field | tgt_flag | (((next_raw >> 15) & 0x1f) << 25),
            target_next_lo: tgt_field | (((next_raw & 0x7fff) as u64) << 48),
        }
    }
}

const RET: u32 = 0xd65f03c0;
const SLAB_REVOKE_BYTES: usize = 16;
// Shared per-slab revocation stub written at `slab.base + 0`: exits via `hex_v2_exit`
// regardless of active Hardware RAS depth (`x30`).
const REVOKE_STUB: [u32; 4] = [
    0xd280_0007, // mov x7, #0 (ExitKind::Continue)
    0xd280_0009, // mov x9, #0 (aux = 0)
    0xf85b_820a, // ldur x10, [x16, #-0x48] (&hex_v2_exit in V2ThreadCtx)
    0xd61f_0140, // br x10
];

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
    fn patch_deferred(
        &self,
        dest: Option<usize>,
        va_base: usize,
        pc_ovf: &SlabPool<usize, 10>,
    ) -> Option<(usize, usize)> {
        let pc = self.pc(va_base, pc_ovf);
        let word = dest
            .and_then(|d| patch_branch_word(self.original, pc, d))
            .unwrap_or(self.original);
        // SAFETY: publish_trace requires an aligned writable site in a live
        // slab. The cache lock serialises patches with epoch detachment.
        unsafe {
            let site = AtomicU32::from_ptr(pc as *mut u32);
            if site.load(Ordering::Relaxed) == word {
                return None;
            }
            site.store(word, Ordering::Release);
        }
        Some((pc, usize::from(word != self.original)))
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

// Compact packed-range encoder: stores merged `(ip, len)` ranges (8 B each for 48-bit VA
// with len <= 65535; 3-word escape otherwise) and optional overflow `pad_gates` in `Table.range_arena`,
// eliminating per-trace & per-alt-entry heap `Box` allocations and sharing ranges across `alt_entries`.
struct EncodedRanges {
    stack: [u64; 48],
    len: usize,
    heap: Vec<u64>,
    has_gates: bool,
}

impl EncodedRanges {
    fn encode(
        s: &[(u64, usize)],
        primary: (u64, usize),
        pad_gates: &[u32],
        force_ranges: bool,
    ) -> Self {
        let mut merged_stack = [(0u64, 0usize); 16];
        let mut merged_heap = Vec::new();
        let mut mlen = 0usize;
        if s.len() <= merged_stack.len() {
            for &r in s {
                if r.1 != 0 {
                    merged_stack[mlen] = r;
                    mlen += 1;
                }
            }
            merged_stack[..mlen].sort_unstable_by_key(|&(ip, _)| ip);
            let mut w = 0usize;
            for r in 0..mlen {
                let (ip, len) = merged_stack[r];
                if w > 0 {
                    let (pip, plen) = merged_stack[w - 1];
                    let pend = pip.saturating_add(plen as u64);
                    if ip <= pend {
                        let nend = pend.max(ip.saturating_add(len as u64));
                        merged_stack[w - 1].1 = (nend - pip) as usize;
                        continue;
                    }
                }
                merged_stack[w] = (ip, len);
                w += 1;
            }
            mlen = w;
        } else {
            merged_heap.extend(s.iter().copied().filter(|&(_, l)| l != 0));
            merged_heap.sort_unstable_by_key(|&(ip, _)| ip);
            let mut w = 0usize;
            for r in 0..merged_heap.len() {
                let (ip, len) = merged_heap[r];
                if w > 0 {
                    let (pip, plen) = merged_heap[w - 1];
                    let pend = pip.saturating_add(plen as u64);
                    if ip <= pend {
                        let nend = pend.max(ip.saturating_add(len as u64));
                        merged_heap[w - 1].1 = (nend - pip) as usize;
                        continue;
                    }
                }
                merged_heap[w] = (ip, len);
                w += 1;
            }
            merged_heap.truncate(w);
        }
        let primary_slice = [primary];
        let norm: &[(u64, usize)] = if !merged_heap.is_empty() {
            &merged_heap
        } else if mlen != 0 {
            &merged_stack[..mlen]
        } else if force_ranges {
            &primary_slice
        } else {
            &[]
        };
        let needs_ranges =
            force_ranges || !(norm.is_empty() || (norm.len() == 1 && norm[0] == primary));
        let mut out = Self {
            stack: [0; 48],
            len: 0,
            heap: Vec::new(),
            has_gates: !pad_gates.is_empty(),
        };
        if !needs_ranges && pad_gates.is_empty() {
            return out;
        }
        out.push(0); // placeholder header word
        if needs_ranges {
            for &(ip, len) in norm {
                if ip < (1u64 << 48) && len <= 0xffff && !(ip == 0xffff_ffff_ffff && len == 0xffff)
                {
                    out.push(ip | ((len as u64) << 48));
                } else {
                    out.push(u64::MAX);
                    out.push(ip);
                    out.push(len as u64);
                }
            }
        }
        let range_words = out.as_slice().len() - 1;
        debug_assert!(range_words <= u16::MAX as usize);
        let gate_count = pad_gates.len().min(u16::MAX as usize);
        for pair in pad_gates[..gate_count].chunks(2) {
            let lo = pair[0] as u64;
            let hi = pair.get(1).copied().unwrap_or(0) as u64;
            out.push(lo | (hi << 32));
        }
        let hdr = (range_words as u64) | ((gate_count as u64) << 16);
        if out.heap.is_empty() {
            out.stack[0] = hdr;
        } else {
            out.heap[0] = hdr;
        }
        out
    }
    #[inline]
    fn push(&mut self, w: u64) {
        if !self.heap.is_empty() {
            self.heap.push(w);
        } else if self.len < self.stack.len() {
            self.stack[self.len] = w;
            self.len += 1;
        } else {
            self.heap.reserve(self.stack.len() * 2);
            self.heap.extend_from_slice(&self.stack[..self.len]);
            self.heap.push(w);
        }
    }
    #[inline]
    fn as_slice(&self) -> &[u64] {
        if !self.heap.is_empty() {
            &self.heap
        } else {
            &self.stack[..self.len]
        }
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }
}

fn range_arena_for_each(
    arena: &SlabPool<u64, 12>,
    range_ref: u32,
    mut f: impl FnMut(u64, usize) -> bool,
) -> bool {
    if range_ref == NONE {
        return false;
    }
    let hdr = *arena.get(range_ref);
    let range_words = (hdr & 0xffff) as u32;
    let mut k = 0u32;
    while k < range_words {
        let w = *arena.get(range_ref + 1 + k);
        k += 1;
        let (ip, len) = if w == u64::MAX && k + 1 < range_words {
            let ip = *arena.get(range_ref + 1 + k);
            let len = *arena.get(range_ref + 1 + k + 1) as usize;
            k += 2;
            (ip, len)
        } else {
            (w & 0x0000_ffff_ffff_ffff, (w >> 48) as usize)
        };
        if f(ip, len) {
            return true;
        }
    }
    false
}

fn range_arena_has_ranges(arena: &SlabPool<u64, 12>, range_ref: u32) -> bool {
    range_ref != NONE && (*arena.get(range_ref) & 0xffff) != 0
}

fn range_arena_for_each_gate(
    arena: &SlabPool<u64, 12>,
    range_ref: u32,
    mut f: impl FnMut(u32),
) {
    if range_ref == NONE {
        return;
    }
    let hdr = *arena.get(range_ref);
    let range_words = (hdr & 0xffff) as u32;
    let gate_count = ((hdr >> 16) & 0xffff) as u32;
    let base = range_ref + 1 + range_words;
    let mut g = 0u32;
    while g < gate_count {
        let w = *arena.get(base + (g >> 1));
        f(w as u32);
        if g + 1 < gate_count {
            f((w >> 32) as u32);
        }
        g += 2;
    }
}

const NODE_GATED: u32 = 1 << 28;
const NODE_PERSISTENT: u32 = 1 << 29;
const NODE_ALT_ENTRY: u32 = 1 << 30;
const NODE_OVERFLOW_GATES: u32 = 1 << 31;
const HOST_LEN_W_MASK: u32 = 0x0007_ffff; // 19 bits of 4-byte words (up to 2 MiB)
const INSN_SHIFT: u32 = 19;
const INSN_MASK: u32 = 0x1ff; // 9 bits (0..511 instructions)

struct Node {
    // Compact 32-byte node (down from 48 B in v0.2.0; 2 nodes per 64 B cache line).
    // `gate_or_delta` stores `pad_gate0` for primary entries and `direct_delta_w as u16` for alt entries.
    guest_rip: u64,
    host_start: usize,
    meta: u32,
    next: u32,
    range_ref: u32,
    guest_len: u16,
    gate_or_delta: u16,
}

const _: () = assert!(core::mem::size_of::<Node>() == 32);

impl Node {
    const fn empty() -> Self {
        Self {
            guest_rip: 0,
            host_start: 0,
            meta: 0,
            next: NONE,
            range_ref: NONE,
            guest_len: 0,
            gate_or_delta: 0,
        }
    }
    #[inline]
    fn host_len(&self) -> usize {
        ((self.meta & HOST_LEN_W_MASK) as usize) << 2
    }
    #[inline]
    fn instructions(&self) -> usize {
        ((self.meta >> INSN_SHIFT) & INSN_MASK) as usize
    }
    #[inline]
    fn is_gated(&self) -> bool {
        (self.meta & NODE_GATED) != 0
    }
    #[inline]
    fn is_persistent(&self) -> bool {
        (self.meta & NODE_PERSISTENT) != 0
    }
    #[inline]
    fn is_alt_entry(&self) -> bool {
        (self.meta & NODE_ALT_ENTRY) != 0
    }
    #[inline]
    fn has_overflow_gates(&self) -> bool {
        (self.meta & NODE_OVERFLOW_GATES) != 0
    }
    #[inline]
    fn has_any_gate(&self) -> bool {
        self.is_gated()
            || (!self.is_alt_entry() && self.gate_or_delta != 0)
            || self.has_overflow_gates()
    }
    #[inline]
    fn entry(&self) -> CompiledEntry {
        CompiledEntry {
            guest_rip: self.guest_rip,
            guest_len: self.guest_len as usize,
            instructions: self.instructions(),
            host_start: self.host_start,
            host_len: self.host_len(),
        }
    }
    #[inline]
    fn set_entry(
        &mut self,
        e: CompiledEntry,
        gated: bool,
        persistent: bool,
        alt_entry: bool,
        has_overflow_gates: bool,
        direct_pc: usize,
        pad_gate0: u16,
        range_ref: u32,
    ) {
        self.guest_rip = e.guest_rip;
        self.host_start = e.host_start;
        self.range_ref = range_ref;
        let words = ((e.host_len >> 2) as u32) & HOST_LEN_W_MASK;
        let insns = (e.instructions.min(INSN_MASK as usize) as u32) << INSN_SHIFT;
        self.meta = words
            | insns
            | if gated { NODE_GATED } else { 0 }
            | if persistent { NODE_PERSISTENT } else { 0 }
            | if alt_entry { NODE_ALT_ENTRY } else { 0 }
            | if has_overflow_gates {
                NODE_OVERFLOW_GATES
            } else {
                0
            };
        self.guest_len = e.guest_len.min(u16::MAX as usize) as u16;
        if alt_entry {
            let dw = (direct_pc as isize - e.host_start as isize) >> 2;
            debug_assert!((i16::MIN as isize..=i16::MAX as isize).contains(&dw));
            self.gate_or_delta = (dw as i16) as u16;
        } else {
            self.gate_or_delta = pad_gate0;
        }
    }
}

// Compact 16-byte page index entry (down from 24 B; -33% RAM).
// Packs 44-bit page number (covers 56-bit guest VA) + 20-bit SlabPool index.
#[derive(Clone, Copy)]
struct PageNode {
    page_next: u64,
    guest_rip: u64,
}

const _: () = assert!(core::mem::size_of::<PageNode>() == 16);

impl PageNode {
    const fn empty() -> Self {
        Self {
            page_next: (PAGE_NONE as u64) << 44,
            guest_rip: 0,
        }
    }
    #[inline]
    fn new(page: u64, guest_rip: u64, next: u32) -> Self {
        let raw = if next == NONE { PAGE_NONE } else { next };
        Self {
            page_next: (page & PAGE_MASK) | ((raw as u64) << 44),
            guest_rip,
        }
    }
    #[inline]
    fn page(&self) -> u64 {
        self.page_next & PAGE_MASK
    }
    #[inline]
    fn next_idx(&self) -> u32 {
        let raw = (self.page_next >> 44) as u32;
        if raw == PAGE_NONE { NONE } else { raw }
    }
    #[inline]
    fn set_next(&mut self, next: u32) {
        let raw = if next == NONE { PAGE_NONE } else { next };
        self.page_next = (self.page_next & PAGE_MASK) | ((raw as u64) << 44);
    }
}

const POOL_MAX_CHUNKS: usize = 512;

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
    fn alloc_copy(&mut self, data: &[T]) -> u32
    where
        T: Copy,
    {
        debug_assert_eq!(self.free_head, NONE);
        let start = self.bump;
        for &item in data {
            let idx = self.bump;
            self.bump += 1;
            *self.get_mut(idx) = item;
        }
        start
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
    fn drain_excess(&mut self, out: &mut [Option<Box<[T]>>; 16]) {
        let mut slot = 0;
        while self.num_chunks > 1 && slot < out.len() {
            self.num_chunks -= 1;
            out[slot] = self.chunks[self.num_chunks].take();
            slot += 1;
        }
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

const PIC_BUCKETS: usize = 1024;
const PIC_FLAG_CALL: u8 = 1;
const PIC_FLAG_FROZEN: u8 = 2;
const NOP: u32 = 0xd503_201f;

#[inline]
fn pic_bucket(train_pc: usize) -> usize {
    (((train_pc as u64).wrapping_mul(0x9e3779b97f4a7c15)) >> (64 - 10)) as usize
}

#[derive(Clone, Copy)]
struct PicEntry {
    caller_rip: u64,
    caller_host: usize,
    gate_delta: i32,
    ibc_delta: i32,
    ret_pad_delta: i32,
    train_delta: i32,
    targets: [u64; 3],
    count: u8,
    misses: u8,
    treg: u8,
    flags: u8,
    next: u32,
}

const _: () = assert!(core::mem::size_of::<PicEntry>() == 64);

impl PicEntry {
    const fn empty() -> Self {
        Self {
            caller_rip: 0,
            caller_host: 0,
            gate_delta: 0,
            ibc_delta: 0,
            ret_pad_delta: 0,
            train_delta: 0,
            targets: [0; 3],
            count: 0,
            misses: 0,
            treg: 0,
            flags: 0,
            next: NONE,
        }
    }
    #[inline]
    fn gate_pc(&self) -> usize {
        self.caller_host.wrapping_add_signed(self.gate_delta as isize)
    }
    #[inline]
    fn ibc_pc(&self) -> usize {
        self.caller_host.wrapping_add_signed(self.ibc_delta as isize)
    }
    #[inline]
    fn ret_pad_pc(&self) -> usize {
        if self.is_call() {
            self.caller_host
                .wrapping_add_signed(self.ret_pad_delta as isize)
        } else {
            0
        }
    }
    #[inline]
    fn train_pc(&self) -> usize {
        self.caller_host.wrapping_add_signed(self.train_delta as isize)
    }
    #[inline]
    fn is_call(&self) -> bool {
        (self.flags & PIC_FLAG_CALL) != 0
    }
    #[inline]
    fn is_frozen(&self) -> bool {
        (self.flags & PIC_FLAG_FROZEN) != 0
    }
}

// Neither the heap nor virtual memory calls are safe under the cache lock:
// Wine can synchronously re-enter invalidate_range from either.
struct Removed {
    nodes: [Option<Box<[Node]>>; 16],
    edges: [Option<Box<[Edge]>>; 16],
    pages: [Option<Box<[PageNode]>>; 16],
    ranges: [Option<Box<[u64]>>; 16],
    edge_pc_ovf: [Option<Box<[usize]>>; 16],
    edge_tgt_ovf: [Option<Box<[u64]>>; 16],
    pic_entries: [Option<Box<[PicEntry]>>; 16],
}
impl Default for Removed {
    fn default() -> Self {
        Self {
            nodes: [const { None }; 16],
            edges: [const { None }; 16],
            pages: [const { None }; 16],
            ranges: [const { None }; 16],
            edge_pc_ovf: [const { None }; 16],
            edge_tgt_ovf: [const { None }; 16],
            pic_entries: [const { None }; 16],
        }
    }
}

struct Table {
    incoming: [u32; BUCKETS],
    heads: [u32; BUCKETS],
    page_heads: [u32; PAGE_BUCKETS],
    pic_heads: [u32; PIC_BUCKETS],
    nodes: SlabPool<Node, 9>,
    edges: SlabPool<Edge, 10>,
    pages: SlabPool<PageNode, 10>,
    range_arena: SlabPool<u64, 12>,
    edge_pc_ovf: SlabPool<usize, 10>,
    edge_tgt_ovf: SlabPool<u64, 10>,
    pic_entries: SlabPool<PicEntry, 8>,
    pic_stats: PicStats,
    high_page_overflow: bool,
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
    pic_heads: [NONE; PIC_BUCKETS],
    nodes: SlabPool::new(),
    edges: SlabPool::new(),
    pages: SlabPool::new(),
    range_arena: SlabPool::new(),
    edge_pc_ovf: SlabPool::new(),
    edge_tgt_ovf: SlabPool::new(),
    pic_entries: SlabPool::new(),
    pic_stats: PicStats {
        sites_registered: 0,
        installs_1way: 0,
        installs_2way: 0,
        installs_3way: 0,
        megamorphic_frozen: 0,
    },
    high_page_overflow: false,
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
        if self.is_alt_entry() {
            self.host_start
                .wrapping_add_signed(((self.gate_or_delta as i16) as isize) * 4)
        } else {
            self.host_start + usize::from(self.is_persistent() && self.is_gated()) * 4
        }
    }
    fn stop_deferred(
        &self,
        slab_base: Option<usize>,
        range_arena: &SlabPool<u64, 12>,
        batch: &mut FlushBatch,
    ) {
        let word_for = |pc: usize| -> u32 {
            if self.is_persistent()
                && let Some(base) = slab_base
            {
                let d = base as isize - pc as isize;
                let words = d >> 2;
                if d % 4 == 0 && (-(1 << 25)..(1 << 25)).contains(&words) {
                    return 0x1400_0000 | (words as u32 & 0x03ff_ffff);
                }
            }
            RET
        };
        if self.is_gated() {
            let pc = self.host_start;
            unsafe {
                AtomicU32::from_ptr(pc as *mut u32).store(word_for(pc), Ordering::Release);
            }
            batch.push(pc);
        }
        if !self.is_alt_entry() && self.gate_or_delta != 0 {
            let pc = self.host_start + (self.gate_or_delta as usize) * 4;
            unsafe {
                AtomicU32::from_ptr(pc as *mut u32).store(word_for(pc), Ordering::Release);
            }
            batch.push(pc);
        }
        if self.has_overflow_gates() {
            range_arena_for_each_gate(range_arena, self.range_ref, |gate_off| {
                let pc = self.host_start + gate_off as usize;
                unsafe {
                    AtomicU32::from_ptr(pc as *mut u32).store(word_for(pc), Ordering::Release);
                }
                batch.push(pc);
            });
        }
    }
}

impl Table {
    fn slab_base_of(&self, pc: usize) -> Option<usize> {
        let mut cur = self.slabs.as_deref();
        while let Some(s) = cur {
            if s.has_revoke && pc >= s.base + SLAB_REVOKE_BYTES && pc < s.base + s.cap {
                return Some(s.base);
            }
            cur = s.next.as_deref();
        }
        None
    }

    fn invalidate(&mut self, addr: u64, size: usize) {
        // Even an empty table can have a translation in flight.
        GENERATION.fetch_add(1, Ordering::Release);
        let end = addr as u128 + size as u128;
        if self.stats.live_entries == 0
            || (size != 0 && (addr as u128 >= self.high || end <= self.low as u128))
        {
            return;
        }
        let va_base = VA_BASE.load(Ordering::Acquire);
        let mut batch = FlushBatch::new();
        if size != 0 && size <= 64 * 1024 && !self.high_page_overflow {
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
                    let pn_next = pn.next_idx();
                    if pn.page() != page {
                        prev_pn = cur_pn;
                        cur_pn = pn_next;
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
                        if n_ref.guest_rip != rip {
                            prev_n = cur_n;
                            cur_n = n_next;
                            continue;
                        }
                        let e = n_ref.entry();
                        let hit = if !range_arena_has_ranges(&self.range_arena, n_ref.range_ref) {
                            overlaps(&(e.guest_rip, e.guest_len))
                        } else {
                            range_arena_for_each(&self.range_arena, n_ref.range_ref, |ip, len| {
                                overlaps(&(ip, len))
                            })
                        };
                        if hit {
                            let hit_range_ref = n_ref.range_ref;
                            let hit_is_alt = n_ref.is_alt_entry();
                            let sb = (n_ref.is_persistent() && n_ref.has_any_gate())
                                .then(|| self.slab_base_of(n_ref.host_start))
                                .flatten();
                            self.nodes
                                .get(cur_n)
                                .stop_deferred(sb, &self.range_arena, &mut batch);
                            hint_clear(e.guest_rip);
                            let mut ei = self.incoming[key];
                            while ei != NONE {
                                let site = self.edges.get(ei);
                                if site.target(&self.edge_tgt_ovf) == e.guest_rip
                                    && let Some((pc, _)) =
                                        site.patch_deferred(None, va_base, &self.edge_pc_ovf)
                                {
                                    batch.push(pc);
                                }
                                ei = site.next_idx();
                            }
                            if prev_n == NONE {
                                self.heads[key] = n_next;
                            } else {
                                self.nodes.get_mut(prev_n).next = n_next;
                            }
                            self.nodes.get_mut(cur_n).range_ref = NONE;
                            self.nodes.free_slot(cur_n, |n, nxt| n.next = nxt);
                            self.stats.live_entries -= 1;
                            self.stats.reclaimed_blocks += 1;
                            if !hit_is_alt {
                                self.remove_alt_entries_of(hit_range_ref, va_base, &mut batch);
                            }
                        } else {
                            remove_page_node = false;
                        }
                        break;
                    }
                    if remove_page_node {
                        if prev_pn == NONE {
                            self.page_heads[pb] = pn_next;
                        } else {
                            self.pages.get_mut(prev_pn).set_next(pn_next);
                        }
                        self.pages.free_slot(cur_pn, |p, nxt| p.set_next(nxt));
                        cur_pn = pn_next;
                    } else {
                        prev_pn = cur_pn;
                        cur_pn = pn_next;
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
            self.range_arena.reset_all();
            self.high_page_overflow = false;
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
                let e = n_ref.entry();
                let overlaps = |&(ip, len): &(u64, usize)| {
                    (ip as u128) < end && (addr as u128) < ip as u128 + len as u128
                };
                if size == 0
                    || if !range_arena_has_ranges(&self.range_arena, n_ref.range_ref) {
                        overlaps(&(e.guest_rip, e.guest_len))
                    } else {
                        range_arena_for_each(&self.range_arena, n_ref.range_ref, |ip, len| {
                            overlaps(&(ip, len))
                        })
                    }
                {
                    let sb = (n_ref.is_persistent() && n_ref.has_any_gate())
                        .then(|| self.slab_base_of(n_ref.host_start))
                        .flatten();
                    self.nodes
                        .get(cur_n)
                        .stop_deferred(sb, &self.range_arena, &mut batch);
                    if size != 0 {
                        hint_clear(e.guest_rip);
                    }
                    let mut ei = self.incoming[key];
                    while ei != NONE {
                        let site = self.edges.get(ei);
                        if site.target(&self.edge_tgt_ovf) == e.guest_rip
                            && let Some((pc, _)) =
                                site.patch_deferred(None, va_base, &self.edge_pc_ovf)
                        {
                            batch.push(pc);
                        }
                        ei = site.next_idx();
                    }
                    if prev_n == NONE {
                        self.heads[key] = n_next;
                    } else {
                        self.nodes.get_mut(prev_n).next = n_next;
                    }
                    self.nodes.get_mut(cur_n).range_ref = NONE;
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

    fn remove_alt_entries_of(
        &mut self,
        primary_range_ref: u32,
        va_base: usize,
        batch: &mut FlushBatch,
    ) {
        if primary_range_ref == NONE {
            return;
        }
        let hdr = *self.range_arena.get(primary_range_ref);
        let range_words = (hdr & 0xffff) as u32;
        let gate_count = ((hdr >> 16) & 0xffff) as u32;
        let alt_count = ((hdr >> 32) & 0xffff) as u32;
        if alt_count == 0 {
            return;
        }
        let alt_base = primary_range_ref + 1 + range_words + gate_count.div_ceil(2);
        let mut a = 0u32;
        while a < alt_count {
            let w = *self.range_arena.get(alt_base + (a >> 1));
            let ids = [w as u32, (w >> 32) as u32];
            let take = (alt_count - a).min(2) as usize;
            for &alt_nidx in &ids[..take] {
                let (alt_rip, valid) = {
                    let n = self.nodes.get(alt_nidx);
                    (
                        n.guest_rip,
                        n.is_alt_entry() && n.range_ref == primary_range_ref,
                    )
                };
                if !valid {
                    continue;
                }
                let akey = bucket(alt_rip);
                let mut prev_n = NONE;
                let mut cur_n = self.heads[akey];
                while cur_n != NONE {
                    let next_n = self.nodes.get(cur_n).next;
                    if cur_n == alt_nidx {
                        let sb = {
                            let n_ref = self.nodes.get(cur_n);
                            (n_ref.is_persistent() && n_ref.has_any_gate())
                                .then(|| self.slab_base_of(n_ref.host_start))
                                .flatten()
                        };
                        self.nodes
                            .get(cur_n)
                            .stop_deferred(sb, &self.range_arena, batch);
                        hint_clear(alt_rip);
                        let mut ei = self.incoming[akey];
                        while ei != NONE {
                            let site = self.edges.get(ei);
                            if site.target(&self.edge_tgt_ovf) == alt_rip
                                && let Some((pc, _)) =
                                    site.patch_deferred(None, va_base, &self.edge_pc_ovf)
                            {
                                batch.push(pc);
                            }
                            ei = site.next_idx();
                        }
                        if prev_n == NONE {
                            self.heads[akey] = next_n;
                        } else {
                            self.nodes.get_mut(prev_n).next = next_n;
                        }
                        self.nodes.get_mut(cur_n).range_ref = NONE;
                        self.nodes.free_slot(cur_n, |n, nxt| n.next = nxt);
                        self.stats.live_entries -= 1;
                        self.stats.reclaimed_blocks += 1;
                        break;
                    }
                    prev_n = cur_n;
                    cur_n = next_n;
                }
            }
            a += 2;
        }
    }

    fn retire(&mut self, removed: &mut Removed) {
        self.invalidate(0, 0);
        if RETIRING.load(Ordering::SeqCst) != 0 {
            return;
        }
        self.incoming.fill(NONE);
        self.pic_heads.fill(NONE);
        self.edges.reset_all();
        self.nodes.reset_all();
        self.range_arena.reset_all();
        self.edge_pc_ovf.reset_all();
        self.edge_tgt_ovf.reset_all();
        self.pic_entries.reset_all();
        self.high_page_overflow = false;
        self.nodes.drain_excess(&mut removed.nodes);
        self.edges.drain_excess(&mut removed.edges);
        self.pages.drain_excess(&mut removed.pages);
        self.range_arena.drain_excess(&mut removed.ranges);
        self.edge_pc_ovf.drain_excess(&mut removed.edge_pc_ovf);
        self.edge_tgt_ovf.drain_excess(&mut removed.edge_tgt_ovf);
        self.pic_entries.drain_excess(&mut removed.pic_entries);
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
        if unmap_slab(slab.base, slab.cap) {
            CACHE.with(|t| {
                t.stats.total_mapped_bytes -= slab.cap;
                t.stats.reclaimed_slabs += 1;
                if t.stats.total_mapped_bytes == 0 && t.mapping == 0 {
                    let va_base = VA_BASE.load(Ordering::Acquire);
                    if va_base != 0 {
                        VA_CURSOR.store(va_base, Ordering::Release);
                    }
                }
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
    let oversize = hot_size + cold_size + SLAB_REVOKE_BYTES > CHUNK;
    let base_cap = (hot_size + cold_size)
        .checked_add(SLAB - 1)
        .ok_or(EmitError::TooLarge)?
        & !(SLAB - 1);
    let has_revoke = !oversize
        || prepend_nop
        || hot_size
            .checked_add(cold_size)
            .and_then(|s| s.checked_add(SLAB_REVOKE_BYTES))
            .is_some_and(|s| s <= base_cap);
    let revoke_bytes = if has_revoke { SLAB_REVOKE_BYTES } else { 0 };
    let cap = (hot_size + cold_size + revoke_bytes)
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
                let base = map_slab(cap);
                if base == 0 {
                    CACHE.with(|t| t.mapping -= cap);
                    return Err(EmitError::MapFailed);
                }
                if has_revoke {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            REVOKE_STUB.as_ptr(),
                            base as *mut u32,
                            REVOKE_STUB.len(),
                        );
                        icache::flush(base as *const u8, SLAB_REVOKE_BYTES);
                    }
                }
                let mut slab = if oversize {
                    Box::new(Slab {
                        base,
                        cap,
                        open_chunks: 0,
                        has_revoke,
                        chunk_hot: [0; CHUNKS_PER_SLAB],
                        chunk_cold: [0; CHUNKS_PER_SLAB],
                        epoch: guard.epoch(),
                        next: None,
                    })
                } else {
                    let mut chunk_hot = [0u16; CHUNKS_PER_SLAB];
                    let mut chunk_cold = [0u16; CHUNKS_PER_SLAB];
                    chunk_hot[0] = (SLAB_REVOKE_BYTES + hot_size) as u16;
                    chunk_cold[0] = (CHUNK - cold_size) as u16;
                    Box::new(Slab {
                        base,
                        cap,
                        open_chunks: 1,
                        has_revoke: true,
                        chunk_hot,
                        chunk_cold,
                        epoch: guard.epoch(),
                        next: None,
                    })
                };
                let hot_addr = base + revoke_bytes;
                let cold_addr = if oversize {
                    hot_addr + hot_size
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
                (hot_addr, cold_addr)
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
            if node.guest_rip == rip {
                return Ok(node.entry());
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
    unsafe { publish_inner(entry, ticket, &ranges, links, &[], gated, false, &[]) }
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
    unsafe { publish_inner(entry, ticket, &ranges, links, &[], gated, true, &[]) }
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
    unsafe { publish_inner(entry, ticket, &ranges, links, alt_entries, gated, true, &[]) }
}

/// # Safety
/// Same as `publish_v2_multi`, additionally flushing `pending_flush` (`hot` and `cold` newly
/// emitted ranges from `try_emit_split_unflushed`) AFTER patching outgoing links inside the new
/// block and BEFORE patching incoming branches in existing blocks.
pub unsafe fn publish_v2_multi_flushed(
    entry: CompiledEntry,
    ticket: u64,
    ranges: &[(u64, usize)],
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
    ranges: &[(u64, usize)],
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
        for &(ip, len) in ranges {
            push_pages(ip, len);
        }
        push_pages(entry.guest_rip, entry.guest_len);
    }
    let unique_pages: &[u64] = if page_heap.is_empty() {
        &page_stack[..page_len]
    } else {
        &page_heap
    };

    // Prepare packed ranges & inline landing-pad gates OUTSIDE the CACHE lock!
    // Post-call landing-pad gates (`direct_off == u32::MAX`) attach directly to the parent
    // trace Node (4 B each) instead of allocating separate Nodes/PageNodes/range clones!
    let mut pad_gates_stack = [0u32; 16];
    let mut pad_gates_len = 0usize;
    let mut pad_gates_heap = Vec::new();
    let mut alt_specs_stack = [(0u64, 0usize, 0usize); 32];
    let mut alt_specs_len = 0usize;
    if persistent && !alt_entries.is_empty() {
        for &(alt_rip, gate_off, direct_off) in alt_entries {
            let is_pad_gate = direct_off == u32::MAX;
            let gate_len = if is_pad_gate {
                4
            } else {
                4 * (1 + usize::from(gated))
            };
            let gate_in_bounds = (gate_off as usize) + gate_len <= entry.host_len
                || (persistent && (gate_off as usize) + gate_len <= CHUNK);
            if !gate_in_bounds {
                continue;
            }
            if is_pad_gate {
                if pad_gates_heap.is_empty() {
                    if pad_gates_len < pad_gates_stack.len() {
                        pad_gates_stack[pad_gates_len] = gate_off;
                        pad_gates_len += 1;
                    } else {
                        pad_gates_heap.extend_from_slice(&pad_gates_stack);
                        pad_gates_heap.push(gate_off);
                    }
                } else {
                    pad_gates_heap.push(gate_off);
                }
                continue;
            }
            if alt_rip == entry.guest_rip
                || (direct_off as usize) + 4 > entry.host_len
                || alt_specs_len >= alt_specs_stack.len()
            {
                continue;
            }
            let alt_host_start = entry.host_start + gate_off as usize;
            let alt_direct = entry.host_start + direct_off as usize;
            let alt_dw = (alt_direct as isize - alt_host_start as isize) >> 2;
            if !(i16::MIN as isize..=i16::MAX as isize).contains(&alt_dw) {
                continue;
            }
            alt_specs_stack[alt_specs_len] = (alt_rip, alt_host_start, alt_direct);
            alt_specs_len += 1;
        }
    }
    let pad_gates: &[u32] = if pad_gates_heap.is_empty() {
        &pad_gates_stack[..pad_gates_len]
    } else {
        &pad_gates_heap
    };
    let (primary_pad_gate0, overflow_pad_gates): (u16, &[u32]) =
        if let Some(&first) = pad_gates.first()
            && first != 0
            && first % 4 == 0
            && (first / 4) <= u16::MAX as u32
        {
            ((first / 4) as u16, &pad_gates[1..])
        } else {
            (0, pad_gates)
        };
    let alt_specs = &alt_specs_stack[..alt_specs_len];
    for &(alt_rip, _, _) in alt_specs {
        debug_assert!(
            unique_pages.contains(&(alt_rip >> 12)),
            "alt entry RIP {alt_rip:#x} page missing from primary unique_pages"
        );
    }
    let encoded_ranges = EncodedRanges::encode(
        ranges,
        (entry.guest_rip, entry.guest_len),
        overflow_pad_gates,
        !alt_specs.is_empty(),
    );
    let primary_direct = entry.host_start + usize::from(persistent && gated) * 4;
    let va_base = VA_BASE.load(Ordering::Acquire);
    let va_end = VA_END.load(Ordering::Acquire);
    let need_nodes = 1 + alt_specs.len();
    let need_edges = edge_specs.len();
    // Only primary entries are indexed in `t.pages`; alt entries are linked via `range_arena`.
    let need_pages = unique_pages.len();
    let need_range_words = encoded_ranges.as_slice().len() + alt_specs.len().div_ceil(2);
    let need_pc_ovf = edge_specs
        .iter()
        .filter(|&&(_, pc, _)| {
            !(va_base != 0
                && pc >= va_base
                && pc < va_end
                && ((pc - va_base) & 3) == 0
                && ((pc - va_base) >> 2) < (1 << 24))
        })
        .count();
    let need_tgt_ovf = edge_specs
        .iter()
        .filter(|&&(target, _, _)| !is_canonical48(target))
        .count();

    enum PublishStep {
        Done(bool),
        NeedPool {
            nodes: bool,
            edges: bool,
            pages: bool,
            ranges: bool,
            pc_ovf: bool,
            tgt_ovf: bool,
        },
    }

    loop {
        let step = CACHE.with(|t| {
            if ticket != GENERATION.load(Ordering::Relaxed)
                || entry.guest_len == 0
                || entry.guest_len > u16::MAX as usize
                || entry.host_len == 0
                || entry.host_len % 4 != 0
                || (entry.host_len >> 2) > HOST_LEN_W_MASK as usize
                || RETIRING.load(Ordering::SeqCst) != 0
            {
                return PublishStep::Done(false);
            }
            let short_n = t.nodes.avail() < need_nodes;
            let short_e = t.edges.avail() < need_edges;
            let short_p = t.pages.avail() < need_pages;
            let short_r = t.range_arena.avail() < need_range_words;
            let short_po = t.edge_pc_ovf.avail() < need_pc_ovf;
            let short_to = t.edge_tgt_ovf.avail() < need_tgt_ovf;
            if short_n || short_e || short_p || short_r || short_po || short_to {
                if (short_n && t.nodes.num_chunks >= POOL_MAX_CHUNKS)
                    || (short_e && t.edges.num_chunks >= POOL_MAX_CHUNKS)
                    || (short_p && t.pages.num_chunks >= POOL_MAX_CHUNKS)
                    || (short_r && t.range_arena.num_chunks >= POOL_MAX_CHUNKS)
                    || (short_po && t.edge_pc_ovf.num_chunks >= POOL_MAX_CHUNKS)
                    || (short_to && t.edge_tgt_ovf.num_chunks >= POOL_MAX_CHUNKS)
                {
                    return PublishStep::Done(false);
                }
                return PublishStep::NeedPool {
                    nodes: short_n,
                    edges: short_e,
                    pages: short_p,
                    ranges: short_r,
                    pc_ovf: short_po,
                    tgt_ovf: short_to,
                };
            }
            let key = bucket(entry.guest_rip);
            let mut cur = t.heads[key];
            let mut found = NONE;
            while cur != NONE {
                let n = t.nodes.get(cur);
                if n.guest_rip == entry.guest_rip {
                    found = cur;
                    break;
                }
                cur = n.next;
            }
            if found != NONE {
                // If another thread already published a live persistent trace for this exact
                // guest RIP while we were compiling, keep the winning entry intact! Replacing it
                // would revoke its `pad_gates` while leaving its `alt_entries` pointing into the
                // revoked body (causing repeated REVOKE_STUB exits on every iteration).
                let existing_persistent = {
                    let prev = t.nodes.get(found);
                    persistent && prev.is_persistent() && !prev.is_alt_entry()
                };
                if existing_persistent {
                    return PublishStep::Done(false);
                }
            }
            let mut batch = FlushBatch::new();
            if found != NONE {
                let (sb, prev_range_ref, prev_is_alt) = {
                    let prev = t.nodes.get(found);
                    let sb = (prev.is_persistent() && prev.has_any_gate())
                        .then(|| t.slab_base_of(prev.host_start))
                        .flatten();
                    (sb, prev.range_ref, prev.is_alt_entry())
                };
                t.nodes
                    .get(found)
                    .stop_deferred(sb, &t.range_arena, &mut batch);
                if !prev_is_alt {
                    t.remove_alt_entries_of(prev_range_ref, va_base, &mut batch);
                }
            }
            let mut inserted_alts: [(u64, usize, usize); 32] = [(0, 0, 0); 32];
            let mut inserted_alt_nidxs: [u32; 32] = [NONE; 32];
            let mut inserted_alt_len = 0usize;
            for &(alt_rip, alt_host_start, alt_direct) in alt_specs {
                let alt_key = bucket(alt_rip);
                let mut acur = t.heads[alt_key];
                let mut exists = false;
                while acur != NONE {
                    let n = t.nodes.get(acur);
                    if n.guest_rip == alt_rip {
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
                slot.set_entry(
                    CompiledEntry {
                        instructions: 1,
                        guest_rip: alt_rip,
                        guest_len: 1,
                        host_start: alt_host_start,
                        host_len: 4 * (1 + usize::from(gated)),
                    },
                    gated,
                    persistent,
                    true,
                    false,
                    alt_direct,
                    0,
                    NONE,
                );
                slot.next = ahead;
                t.heads[alt_key] = nidx;
                t.stats.live_entries += 1;
                inserted_alts[inserted_alt_len] = (alt_rip, alt_key, alt_direct);
                inserted_alt_nidxs[inserted_alt_len] = nidx;
                inserted_alt_len += 1;
            }
            let primary_range_ref = if encoded_ranges.is_empty() {
                NONE
            } else {
                let base_ref = t.range_arena.alloc_copy(encoded_ranges.as_slice());
                if inserted_alt_len > 0 {
                    *t.range_arena.get_mut(base_ref) |= (inserted_alt_len as u64) << 32;
                    let mut packed = [0u64; 16];
                    let mut pw = 0usize;
                    let mut k = 0usize;
                    while k < inserted_alt_len {
                        let lo = inserted_alt_nidxs[k] as u64;
                        let hi = if k + 1 < inserted_alt_len {
                            inserted_alt_nidxs[k + 1] as u64
                        } else {
                            0
                        };
                        packed[pw] = lo | (hi << 32);
                        pw += 1;
                        k += 2;
                    }
                    let _ = t.range_arena.alloc_copy(&packed[..pw]);
                    for &nidx in &inserted_alt_nidxs[..inserted_alt_len] {
                        t.nodes.get_mut(nidx).range_ref = base_ref;
                    }
                }
                base_ref
            };
            range_arena_for_each(&t.range_arena, primary_range_ref, |ip, len| {
                record_guest_range(ip, len);
                t.low = t.low.min(ip);
                t.high = t.high.max(ip as u128 + len as u128);
                false
            });
            record_guest_range(entry.guest_rip, entry.guest_len);
            t.low = t.low.min(entry.guest_rip);
            t.high = t
                .high
                .max(entry.guest_rip as u128 + entry.guest_len as u128);
            if found != NONE {
                let prev = t.nodes.get_mut(found);
                prev.set_entry(
                    entry,
                    gated,
                    persistent,
                    false,
                    encoded_ranges.has_gates,
                    primary_direct,
                    primary_pad_gate0,
                    primary_range_ref,
                );
                GENERATION.fetch_add(1, Ordering::Release);
            } else {
                let nidx = t.nodes.alloc_slot(|n| n.next);
                let head = t.heads[key];
                let slot = t.nodes.get_mut(nidx);
                slot.set_entry(
                    entry,
                    gated,
                    persistent,
                    false,
                    encoded_ranges.has_gates,
                    primary_direct,
                    primary_pad_gate0,
                    primary_range_ref,
                );
                slot.next = head;
                t.heads[key] = nidx;
                t.stats.live_entries += 1;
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
                    if n.guest_rip == target {
                        found_direct = Some(n.direct());
                        break;
                    }
                    ncur = n.next;
                }
                let eidx = t.edges.alloc_slot(|e| e.next_idx());
                let ehead = t.incoming[ekey];
                let edge_val = Edge::make(
                    target,
                    pc,
                    original,
                    ehead,
                    va_base,
                    va_end,
                    &mut t.edge_pc_ovf,
                    &mut t.edge_tgt_ovf,
                );
                *t.edges.get_mut(eidx) = edge_val;
                if let Some(d) = found_direct
                    && let Some((patched_pc, patched)) =
                        edge_val.patch_deferred(Some(d), va_base, &t.edge_pc_ovf)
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
                if page > PAGE_MASK {
                    t.high_page_overflow = true;
                    continue;
                }
                let pidx = t.pages.alloc_slot(|p| p.next_idx());
                let pb = page_bucket(page);
                let phead = t.page_heads[pb];
                *t.pages.get_mut(pidx) = PageNode::new(page, entry.guest_rip, phead);
                t.page_heads[pb] = pidx;
            }
            let mut ei = t.incoming[key];
            while ei != NONE {
                let e = t.edges.get(ei);
                if e.target(&t.edge_tgt_ovf) == entry.guest_rip
                    && let Some((pc, patched)) =
                        e.patch_deferred(Some(primary_direct), va_base, &t.edge_pc_ovf)
                {
                    t.stats.chains_patched += patched;
                    batch.push(pc);
                }
                ei = e.next_idx();
            }
            for &(alt_rip, alt_key, alt_direct) in &inserted_alts[..inserted_alt_len] {
                hint_set(alt_rip);
                let mut inc = t.incoming[alt_key];
                while inc != NONE {
                    let e = t.edges.get(inc);
                    if e.target(&t.edge_tgt_ovf) == alt_rip
                        && let Some((pc, patched)) =
                            e.patch_deferred(Some(alt_direct), va_base, &t.edge_pc_ovf)
                    {
                        t.stats.chains_patched += patched;
                        batch.push(pc);
                    }
                    inc = e.next_idx();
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
                ranges,
                pc_ovf,
                tgt_ovf,
            } => {
                // Allocate pool chunks strictly OUTSIDE the CACHE lock!
                let mut n_chunk = nodes.then(|| {
                    let mut v = Vec::with_capacity(SlabPool::<Node, 9>::CHUNK_LEN);
                    v.resize_with(SlabPool::<Node, 9>::CHUNK_LEN, Node::empty);
                    v.into_boxed_slice()
                });
                let mut e_chunk = edges.then(|| {
                    vec![Edge::empty(); SlabPool::<Edge, 10>::CHUNK_LEN].into_boxed_slice()
                });
                let mut p_chunk = pages.then(|| {
                    vec![PageNode::empty(); SlabPool::<PageNode, 10>::CHUNK_LEN].into_boxed_slice()
                });
                let mut r_chunk = ranges.then(|| {
                    vec![0u64; SlabPool::<u64, 12>::CHUNK_LEN].into_boxed_slice()
                });
                let mut po_chunk = pc_ovf.then(|| {
                    vec![0usize; SlabPool::<usize, 10>::CHUNK_LEN].into_boxed_slice()
                });
                let mut to_chunk = tgt_ovf.then(|| {
                    vec![0u64; SlabPool::<u64, 10>::CHUNK_LEN].into_boxed_slice()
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
                    if let Some(c) = r_chunk.take() {
                        r_chunk = t.range_arena.push_chunk(c);
                    }
                    if let Some(c) = po_chunk.take() {
                        po_chunk = t.edge_pc_ovf.push_chunk(c);
                    }
                    if let Some(c) = to_chunk.take() {
                        to_chunk = t.edge_tgt_ovf.push_chunk(c);
                    }
                });
                drop((n_chunk, e_chunk, p_chunk, r_chunk, po_chunk, to_chunk));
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
    CACHE.with(|t| t.invalidate(addr, size));
}
pub fn invalidate_all() {
    invalidate_range(0, 0);
}

pub fn pic_stats() -> PicStats {
    CACHE.with(|t| t.pic_stats)
}

fn find_pic_idx(t: &Table, train_pc: usize) -> u32 {
    let mut cur = t.pic_heads[pic_bucket(train_pc)];
    while cur != NONE {
        let e = t.pic_entries.get(cur);
        if e.train_pc() == train_pc {
            return cur;
        }
        cur = e.next;
    }
    NONE
}

fn find_live_node_direct(t: &Table, rip: u64) -> Option<usize> {
    let mut cur = t.heads[bucket(rip)];
    while cur != NONE {
        let n = t.nodes.get(cur);
        if n.guest_rip == rip {
            return Some(n.direct());
        }
        cur = n.next;
    }
    None
}

fn live_caller_len(t: &Table, caller_rip: u64, caller_host: usize) -> Option<usize> {
    let mut cur = t.heads[bucket(caller_rip)];
    while cur != NONE {
        let n = t.nodes.get(cur);
        if n.guest_rip == caller_rip && n.host_start == caller_host {
            return Some(n.host_len());
        }
        cur = n.next;
    }
    None
}

fn is_caller_live(t: &Table, caller_rip: u64, caller_host: usize) -> bool {
    live_caller_len(t, caller_rip, caller_host).is_some()
}

fn slab_bounds_of(t: &Table, pc: usize) -> Option<(usize, usize)> {
    let mut cur = t.slabs.as_deref();
    while let Some(s) = cur {
        if pc >= s.base && pc < s.base + s.cap {
            return Some((s.base, s.base + s.cap));
        }
        cur = s.next.as_deref();
    }
    None
}

fn validate_pic_site(
    t: &Table,
    caller_host: usize,
    caller_host_len: usize,
    s: &PicSite,
) -> Option<(usize, usize, usize, usize)> {
    if (s.gate_off | s.ibc_off | s.train_off) & 3 != 0
        || (s.is_call && (s.ret_pad_off & 3) != 0)
        || (!s.is_call && s.ret_pad_off != 0)
    {
        return None;
    }
    let gate_off = s.gate_off as usize;
    let ibc_off = s.ibc_off as usize;
    let ret_pad_off = s.ret_pad_off as usize;
    let train_off = s.train_off as usize;
    if gate_off.checked_add(4)? > caller_host_len
        || ibc_off.checked_add(4)? > caller_host_len
        || (s.is_call && ret_pad_off.checked_add(4)? > caller_host_len)
        || train_off.checked_add(4)? > caller_host_len.max(CHUNK)
    {
        return None;
    }
    let (slab_lo, slab_hi) = slab_bounds_of(t, caller_host)?;
    let gate_pc = caller_host.checked_add(gate_off)?;
    let ibc_pc = caller_host.checked_add(ibc_off)?;
    let ret_pad_pc = if s.is_call {
        caller_host.checked_add(ret_pad_off)?
    } else {
        0
    };
    let train_pc = caller_host.checked_add(train_off)?;
    if gate_pc < slab_lo
        || gate_pc.checked_add(4)? > slab_hi
        || ibc_pc < slab_lo
        || ibc_pc.checked_add(4)? > slab_hi
        || train_pc < slab_lo
        || train_pc.checked_add(4)? > slab_hi
        || (s.is_call && (ret_pad_pc < slab_lo || ret_pad_pc.checked_add(4)? > slab_hi))
    {
        return None;
    }
    let gate_word = unsafe { (gate_pc as *const u32).read() };
    if (gate_word & 0xfc00_0000) != 0x1400_0000 {
        return None;
    }
    Some((gate_pc, ibc_pc, ret_pad_pc, train_pc))
}

#[inline]
fn patch_pic_gate(gate_pc: usize, word: u32) {
    unsafe {
        AtomicU32::from_ptr(gate_pc as *mut u32).store(word, Ordering::Release);
        icache::flush_pcs(&[gate_pc]);
    }
}

/// Allocate an aligned RWX slot of `bytes` in the active epoch without triggering cache retirement.
fn alloc_raw_slot(bytes: usize, expected_epoch: u64) -> Result<usize, EmitError> {
    let size = bytes.checked_add(3).ok_or(EmitError::TooLarge)? & !3;
    if size == 0 {
        return Err(EmitError::Empty);
    }
    if size + SLAB_REVOKE_BYTES > CHUNK {
        return Err(EmitError::TooLarge);
    }
    let cap = SLAB;
    let guard = pin();
    if guard.epoch() != expected_epoch {
        return Err(EmitError::Retry);
    }
    let reservation = CACHE.with(|t| {
        if RETIRING.load(Ordering::SeqCst) != 0 || t.stats.epoch != expected_epoch {
            return Reservation::Failed(EmitError::Retry);
        }
        let mut next = t.slabs.as_deref_mut();
        let mut scanned = 0u32;
        while let Some(slab) = next {
            if let Some((hot_addr, _)) = slab.try_alloc(size, 0) {
                t.stats.live_code_bytes += size;
                return Reservation::Address(hot_addr, 0);
            }
            scanned += 1;
            if scanned >= 8 {
                break;
            }
            next = slab.next.as_deref_mut();
        }
        let bounded = BOUNDED.load(Ordering::Acquire);
        if bounded
            && cap
                > t.budget
                    .saturating_sub(t.stats.total_mapped_bytes + t.mapping)
        {
            return Reservation::Failed(EmitError::Retry);
        }
        t.mapping += cap;
        Reservation::Map(cap)
    });
    match reservation {
        Reservation::Address(addr, _) => Ok(addr),
        Reservation::Failed(err) => Err(err),
        Reservation::Reset => Err(EmitError::Retry),
        Reservation::Map(cap) => {
            let base = map_slab(cap);
            if base == 0 {
                CACHE.with(|t| t.mapping -= cap);
                return Err(EmitError::MapFailed);
            }
            unsafe {
                core::ptr::copy_nonoverlapping(
                    REVOKE_STUB.as_ptr(),
                    base as *mut u32,
                    REVOKE_STUB.len(),
                );
                icache::flush(base as *const u8, SLAB_REVOKE_BYTES);
            }
            let mut chunk_hot = [0u16; CHUNKS_PER_SLAB];
            let chunk_cold = [CHUNK as u16; CHUNKS_PER_SLAB];
            chunk_hot[0] = (SLAB_REVOKE_BYTES + size) as u16;
            let mut slab = Box::new(Slab {
                base,
                cap,
                open_chunks: 1,
                has_revoke: true,
                chunk_hot,
                chunk_cold,
                epoch: guard.epoch(),
                next: None,
            });
            let addr = base + SLAB_REVOKE_BYTES;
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
                t.stats.live_code_bytes += size;
                true
            });
            if accepted {
                Ok(addr)
            } else {
                Err(EmitError::Retry)
            }
        }
    }
}

/// Register PIC sites belonging to a freshly published v2 trace in `epoch`.
///
/// # Safety
/// Every `PicSite` must describe a valid patchable `B` gate and IBC/trainer offsets inside the
/// published trace at `caller_host` in `epoch`, and the caller must hold a live `JitGuard`.
pub unsafe fn register_pic_sites(
    caller_rip: u64,
    caller_host: usize,
    epoch: u64,
    sites: &[PicSite],
) {
    if sites.is_empty() {
        return;
    }
    loop {
        let need_chunk = CACHE.with(|t| {
            if t.stats.epoch != epoch || RETIRING.load(Ordering::SeqCst) != 0 {
                return None;
            }
            let Some(caller_host_len) = live_caller_len(t, caller_rip, caller_host) else {
                return None;
            };
            if t.pic_entries.avail() < sites.len() {
                if t.pic_entries.num_chunks >= POOL_MAX_CHUNKS {
                    // Pool exhausted: neutralize every valid gate to NOP so it never traps to Rust.
                    for s in sites {
                        if let Some((gate_pc, _, _, _)) =
                            validate_pic_site(t, caller_host, caller_host_len, s)
                        {
                            patch_pic_gate(gate_pc, NOP);
                            t.pic_stats.megamorphic_frozen += 1;
                        }
                    }
                    return None;
                }
                return Some(true);
            }
            for s in sites {
                let Some((gate_pc, ibc_pc, ret_pad_pc, train_pc)) =
                    validate_pic_site(t, caller_host, caller_host_len, s)
                else {
                    continue;
                };
                if find_pic_idx(t, train_pc) != NONE {
                    continue;
                }
                let (Ok(gate_delta), Ok(ibc_delta), Ok(train_delta)) = (
                    i32::try_from(gate_pc.wrapping_sub(caller_host) as isize),
                    i32::try_from(ibc_pc.wrapping_sub(caller_host) as isize),
                    i32::try_from(train_pc.wrapping_sub(caller_host) as isize),
                ) else {
                    patch_pic_gate(gate_pc, NOP);
                    t.pic_stats.megamorphic_frozen += 1;
                    continue;
                };
                let ret_pad_delta = if s.is_call {
                    let Ok(d) = i32::try_from(ret_pad_pc.wrapping_sub(caller_host) as isize) else {
                        patch_pic_gate(gate_pc, NOP);
                        t.pic_stats.megamorphic_frozen += 1;
                        continue;
                    };
                    d
                } else {
                    0
                };
                let idx = t.pic_entries.alloc_slot(|e| e.next);
                let b = pic_bucket(train_pc);
                let head = t.pic_heads[b];
                *t.pic_entries.get_mut(idx) = PicEntry {
                    caller_rip,
                    caller_host,
                    gate_delta,
                    ibc_delta,
                    ret_pad_delta,
                    train_delta,
                    targets: [0; 3],
                    count: 0,
                    misses: 0,
                    treg: s.treg,
                    flags: if s.is_call { PIC_FLAG_CALL } else { 0 },
                    next: head,
                };
                t.pic_heads[b] = idx;
                t.pic_stats.sites_registered += 1;
            }
            Some(false)
        });
        match need_chunk {
            Some(true) => {
                let mut chunk = Some(
                    vec![PicEntry::empty(); SlabPool::<PicEntry, 8>::CHUNK_LEN].into_boxed_slice(),
                );
                CACHE.with(|t| {
                    if let Some(c) = chunk.take() {
                        chunk = t.pic_entries.push_chunk(c);
                    }
                });
                drop(chunk);
            }
            _ => return,
        }
    }
}

/// Record an unpatchable target at `train_pc` and freeze the gate to `NOP` after repeated misses.
pub fn pic_note_unpatchable(train_pc: usize) {
    if train_pc == 0 {
        return;
    }
    CACHE.with(|t| {
        if RETIRING.load(Ordering::SeqCst) != 0 {
            return;
        }
        let idx = find_pic_idx(t, train_pc);
        if idx == NONE {
            return;
        }
        let (caller_rip, caller_host, gate_pc, frozen) = {
            let e = t.pic_entries.get(idx);
            (e.caller_rip, e.caller_host, e.gate_pc(), e.is_frozen())
        };
        if frozen || !is_caller_live(t, caller_rip, caller_host) {
            return;
        }
        let e = t.pic_entries.get_mut(idx);
        e.misses = e.misses.saturating_add(1);
        if e.misses >= 2 {
            e.flags |= PIC_FLAG_FROZEN;
            patch_pic_gate(gate_pc, NOP);
            t.pic_stats.megamorphic_frozen += 1;
        }
    });
}

/// Observe `target_rip` at indirect PIC site `train_pc`, installing an immutable 1..=3 way stub
/// or freezing the gate to `NOP` once the site becomes megamorphic (>3 distinct targets).
pub fn pic_observe_target<M, F>(
    train_pc: usize,
    target_rip: u64,
    max_bytes_fn: M,
    emit_stub: F,
) -> PicAction
where
    M: Fn(usize, bool) -> usize,
    F: Fn(usize, usize, usize, usize, u8, bool, &[u64]) -> Option<(Vec<u32>, Vec<(u32, u64)>)>,
{
    if train_pc == 0 || target_rip == 0 {
        return PicAction::Ignored;
    }
    let _guard = pin();
    struct Plan {
        epoch: u64,
        caller_rip: u64,
        caller_host: usize,
        gate_pc: usize,
        ibc_pc: usize,
        ret_pad_pc: usize,
        treg: u8,
        is_call: bool,
        expected_count: u8,
        targets: [u64; 3],
        new_count: usize,
    }
    let plan = CACHE.with(|t| {
        if RETIRING.load(Ordering::SeqCst) != 0 || t.stats.epoch != _guard.epoch() {
            return Err(PicAction::Ignored);
        }
        let idx = find_pic_idx(t, train_pc);
        if idx == NONE {
            return Err(PicAction::Ignored);
        }
        let snap = *t.pic_entries.get(idx);
        if snap.is_frozen() {
            return Err(PicAction::Ignored);
        }
        let gate_pc = snap.gate_pc();
        if !is_caller_live(t, snap.caller_rip, snap.caller_host) {
            t.pic_entries.get_mut(idx).flags |= PIC_FLAG_FROZEN;
            patch_pic_gate(gate_pc, NOP);
            return Err(PicAction::Ignored);
        }
        let count = snap.count as usize;
        if snap.targets[..count].contains(&target_rip) {
            return Err(PicAction::Ignored);
        }
        if count >= 3 {
            t.pic_entries.get_mut(idx).flags |= PIC_FLAG_FROZEN;
            patch_pic_gate(gate_pc, NOP);
            t.pic_stats.megamorphic_frozen += 1;
            return Err(PicAction::Frozen);
        }
        if find_live_node_direct(t, target_rip).is_none() {
            let e = t.pic_entries.get_mut(idx);
            e.misses = e.misses.saturating_add(1);
            if e.misses >= 4 {
                e.flags |= PIC_FLAG_FROZEN;
                patch_pic_gate(gate_pc, NOP);
                t.pic_stats.megamorphic_frozen += 1;
                return Err(PicAction::Frozen);
            }
            return Err(PicAction::Ignored);
        }
        let mut targets = snap.targets;
        targets[count] = target_rip;
        Ok(Plan {
            epoch: t.stats.epoch,
            caller_rip: snap.caller_rip,
            caller_host: snap.caller_host,
            gate_pc,
            ibc_pc: snap.ibc_pc(),
            ret_pad_pc: snap.ret_pad_pc(),
            treg: snap.treg,
            is_call: snap.is_call(),
            expected_count: snap.count,
            targets,
            new_count: count + 1,
        })
    });
    let plan = match plan {
        Ok(p) => p,
        Err(act) => return act,
    };

    let freeze_site = || -> PicAction {
        CACHE.with(|t| {
            if t.stats.epoch != plan.epoch || RETIRING.load(Ordering::SeqCst) != 0 {
                return PicAction::Ignored;
            }
            let idx = find_pic_idx(t, train_pc);
            if idx == NONE {
                return PicAction::Ignored;
            }
            let e = t.pic_entries.get_mut(idx);
            if e.is_frozen() {
                return PicAction::Ignored;
            }
            e.flags |= PIC_FLAG_FROZEN;
            patch_pic_gate(plan.gate_pc, NOP);
            t.pic_stats.megamorphic_frozen += 1;
            PicAction::Frozen
        })
    };

    let max_bytes = max_bytes_fn(plan.new_count, plan.is_call);
    let stub_pc = match alloc_raw_slot(max_bytes, plan.epoch) {
        Ok(pc) => pc,
        Err(EmitError::MapFailed | EmitError::TooLarge | EmitError::Empty) => return freeze_site(),
        Err(EmitError::Retry) => {
            return CACHE.with(|t| {
                if t.stats.epoch != plan.epoch || RETIRING.load(Ordering::SeqCst) != 0 {
                    return PicAction::Ignored;
                }
                let idx = find_pic_idx(t, train_pc);
                if idx == NONE {
                    return PicAction::Ignored;
                }
                let e = t.pic_entries.get_mut(idx);
                if e.is_frozen() {
                    return PicAction::Ignored;
                }
                e.misses = e.misses.saturating_add(1);
                if e.misses >= 4 {
                    e.flags |= PIC_FLAG_FROZEN;
                    patch_pic_gate(plan.gate_pc, NOP);
                    t.pic_stats.megamorphic_frozen += 1;
                    return PicAction::Frozen;
                }
                PicAction::Ignored
            });
        }
    };
    let Some((words, edge_sites)) = emit_stub(
        stub_pc,
        plan.ibc_pc,
        plan.ret_pad_pc,
        train_pc,
        plan.treg,
        plan.is_call,
        &plan.targets[..plan.new_count],
    ) else {
        return freeze_site();
    };
    if words.is_empty()
        || words.len() * 4 > max_bytes
        || edge_sites
            .iter()
            .any(|&(off, _)| off % 4 != 0 || off as usize + 4 > words.len() * 4)
    {
        return freeze_site();
    }
    let Some(gate_word) = patch_branch_word(0x1400_0000, plan.gate_pc, stub_pc) else {
        return freeze_site();
    };

    // Copy the immutable stub outside the lock; nothing can reach `stub_pc` until `gate_pc` flips.
    unsafe {
        core::ptr::copy_nonoverlapping(words.as_ptr(), stub_pc as *mut u32, words.len());
    }
    let stub_bytes = words.len() * 4;
    let va_base = VA_BASE.load(Ordering::Acquire);
    let va_end = VA_END.load(Ordering::Acquire);
    let need_edges = edge_sites.len();
    let need_pc_ovf = edge_sites
        .iter()
        .filter(|&&(off, _)| {
            let pc = stub_pc + off as usize;
            !(va_base != 0
                && pc >= va_base
                && pc < va_end
                && ((pc - va_base) & 3) == 0
                && ((pc - va_base) >> 2) < (1 << 24))
        })
        .count();
    let need_tgt_ovf = edge_sites
        .iter()
        .filter(|&&(_, tgt)| !is_canonical48(tgt))
        .count();

    enum CommitStep {
        Done(PicAction),
        NeedPool {
            edges: bool,
            pc_ovf: bool,
            tgt_ovf: bool,
        },
    }

    loop {
        let step = CACHE.with(|t| {
            if t.stats.epoch != plan.epoch || RETIRING.load(Ordering::SeqCst) != 0 {
                return CommitStep::Done(PicAction::Ignored);
            }
            let idx = find_pic_idx(t, train_pc);
            if idx == NONE {
                return CommitStep::Done(PicAction::Ignored);
            }
            let cur = *t.pic_entries.get(idx);
            if cur.is_frozen()
                || cur.count != plan.expected_count
                || !is_caller_live(t, plan.caller_rip, plan.caller_host)
            {
                return CommitStep::Done(PicAction::Ignored);
            }
            let short_e = t.edges.avail() < need_edges;
            let short_po = t.edge_pc_ovf.avail() < need_pc_ovf;
            let short_to = t.edge_tgt_ovf.avail() < need_tgt_ovf;
            if short_e || short_po || short_to {
                if (short_e && t.edges.num_chunks >= POOL_MAX_CHUNKS)
                    || (short_po && t.edge_pc_ovf.num_chunks >= POOL_MAX_CHUNKS)
                    || (short_to && t.edge_tgt_ovf.num_chunks >= POOL_MAX_CHUNKS)
                {
                    // Edge pool exhausted: freeze gate_pc to NOP so site falls straight to IBC.
                    t.pic_entries.get_mut(idx).flags |= PIC_FLAG_FROZEN;
                    patch_pic_gate(plan.gate_pc, NOP);
                    t.pic_stats.megamorphic_frozen += 1;
                    return CommitStep::Done(PicAction::Frozen);
                }
                return CommitStep::NeedPool {
                    edges: short_e,
                    pc_ovf: short_po,
                    tgt_ovf: short_to,
                };
            }
            for &(off, tgt) in &edge_sites {
                let pc = stub_pc + off as usize;
                let original = unsafe { (pc as *const u32).read() };
                let ekey = bucket(tgt);
                let found_direct = find_live_node_direct(t, tgt);
                let eidx = t.edges.alloc_slot(|e| e.next_idx());
                let ehead = t.incoming[ekey];
                let edge_val = Edge::make(
                    tgt,
                    pc,
                    original,
                    ehead,
                    va_base,
                    va_end,
                    &mut t.edge_pc_ovf,
                    &mut t.edge_tgt_ovf,
                );
                *t.edges.get_mut(eidx) = edge_val;
                if let Some(d) = found_direct
                    && let Some((_, patched)) =
                        edge_val.patch_deferred(Some(d), va_base, &t.edge_pc_ovf)
                {
                    t.stats.chains_patched += patched;
                }
                t.incoming[ekey] = eidx;
            }
            // Make stub + linked target branches globally visible in icache BEFORE flipping gate_pc.
            unsafe {
                icache::flush_ranges_no_isb(&[(stub_pc, stub_bytes)]);
            }
            patch_pic_gate(plan.gate_pc, gate_word);
            let e = t.pic_entries.get_mut(idx);
            e.targets = plan.targets;
            e.count = plan.new_count as u8;
            match plan.new_count {
                1 => t.pic_stats.installs_1way += 1,
                2 => t.pic_stats.installs_2way += 1,
                _ => t.pic_stats.installs_3way += 1,
            }
            CommitStep::Done(PicAction::Installed(plan.new_count as u8))
        });
        match step {
            CommitStep::Done(act) => return act,
            CommitStep::NeedPool {
                edges,
                pc_ovf,
                tgt_ovf,
            } => {
                let mut e_chunk = edges.then(|| {
                    vec![Edge::empty(); SlabPool::<Edge, 10>::CHUNK_LEN].into_boxed_slice()
                });
                let mut po_chunk = pc_ovf.then(|| {
                    vec![0usize; SlabPool::<usize, 10>::CHUNK_LEN].into_boxed_slice()
                });
                let mut to_chunk = tgt_ovf.then(|| {
                    vec![0u64; SlabPool::<u64, 10>::CHUNK_LEN].into_boxed_slice()
                });
                CACHE.with(|t| {
                    if let Some(c) = e_chunk.take() {
                        e_chunk = t.edges.push_chunk(c);
                    }
                    if let Some(c) = po_chunk.take() {
                        po_chunk = t.edge_pc_ovf.push_chunk(c);
                    }
                    if let Some(c) = to_chunk.take() {
                        to_chunk = t.edge_tgt_ovf.push_chunk(c);
                    }
                });
                drop((e_chunk, po_chunk, to_chunk));
            }
        }
    }
}

#[cfg(test)]
mod tests;
