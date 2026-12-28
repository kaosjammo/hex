#![cfg_attr(not(feature = "std"), no_std)]
//! Process-lifetime JIT slabs. Invalidation removes lookup entries, never
//! memory that a different thread might still be executing.

extern crate alloc;
use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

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

#[cfg(target_os = "linux")]
fn map(size: usize) -> usize {
    unsafe extern "C" {
        fn mmap(base: usize, size: usize, prot: i32, flags: i32, fd: i32, off: i64) -> usize;
    }
    let base = unsafe { mmap(0, size, 7, 0x22, -1, 0) };
    if base == usize::MAX { 0 } else { base }
}

/// Append a block and return its executable host address. Slabs are never
/// recycled while a translated PC or an unwind table could refer to them.
#[cfg(any(windows, target_os = "linux"))]
pub fn emit(code: &[u32]) -> Option<usize> {
    static ARENA: Lock<(usize, usize)> = Lock::new((0, 0));
    let bytes = core::mem::size_of_val(code);
    if bytes == 0 {
        return None;
    }
    let size = bytes.checked_add(15)? & !15;
    let mut start = ARENA.with(|(next, left)| {
        if size > *left {
            return 0;
        }
        let start = *next;
        *next += size;
        *left -= size;
        start
    });
    if start == 0 {
        // Allocation can itself trigger Wine callbacks. Hold no locks here.
        let cap = size.max(1 << 20);
        start = map(cap);
        if start == 0 {
            return None;
        }
        ARENA.with(|arena| *arena = (start + size, cap - size));
    }
    unsafe {
        core::ptr::copy_nonoverlapping(code.as_ptr(), start as *mut u32, code.len());
        icache::flush(start as *const u8, bytes);
    }
    Some(start)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompiledEntry {
    pub guest_rip: u64,
    pub guest_len: usize,
    pub instructions: usize,
    pub host_start: usize,
    pub host_len: usize,
}

// Hash chains grow with the workload. Allocate candidate nodes before taking
// the lock, as the Windows allocator may itself notify the emulator.
const BUCKETS: usize = 1 << 16;
struct Node {
    entry: CompiledEntry,
    epoch: u64,
    next: Option<Box<Node>>,
}
struct Table {
    heads: [Option<Box<Node>>; BUCKETS],
    generation: u64,
    epoch: u64,
    low: u64,
    high: u128,
}
fn bucket(rip: u64) -> usize {
    (rip.wrapping_mul(0x9e3779b97f4a7c15) >> (64 - BUCKETS.ilog2())) as usize
}
impl Table {
    fn invalidate(&mut self, addr: u64, size: usize) {
        // Even an empty table can have a translation in flight.
        self.generation = self.generation.wrapping_add(1);
        if size == 0 {
            self.epoch = self.epoch.checked_add(1).expect("cache epoch exhausted");
            self.low = u64::MAX;
            self.high = 0;
            return;
        }
        let end = addr as u128 + size as u128;
        // Wine notifies us about every file read and heap mapping. Avoid
        // walking the cache for ranges outside the translated code envelope.
        if addr as u128 >= self.high || end <= self.low as u128 {
            return;
        }
        for head in &mut self.heads {
            let mut link = head.as_deref_mut();
            while let Some(node) = link {
                let e = node.entry;
                if (e.guest_rip as u128) < end
                    && (addr as u128) < e.guest_rip as u128 + e.guest_len as u128
                {
                    node.epoch = 0;
                }
                link = node.next.as_deref_mut();
            }
        }
    }
}

static CACHE: Lock<Table> = Lock::new(Table {
    heads: [const { None }; BUCKETS],
    generation: 0,
    epoch: 1,
    low: u64::MAX,
    high: 0,
});

/// On a miss return a ticket to detect invalidation during compilation.
pub fn lookup(rip: u64) -> Result<CompiledEntry, u64> {
    CACHE.with(|t| {
        let mut link = t.heads[bucket(rip)].as_deref();
        while let Some(node) = link {
            if node.epoch == t.epoch && node.entry.guest_rip == rip {
                return Ok(node.entry);
            }
            link = node.next.as_deref();
        }
        Err(t.generation)
    })
}

pub fn publish(entry: CompiledEntry, ticket: u64) -> bool {
    let mut candidate = Some(Box::new(Node {
        entry,
        epoch: 0,
        next: None,
    }));
    CACHE.with(|t| {
        if ticket != t.generation || entry.guest_len == 0 || entry.host_len == 0 {
            return false;
        }
        t.low = t.low.min(entry.guest_rip);
        t.high = t
            .high
            .max(entry.guest_rip as u128 + entry.guest_len as u128);
        let head = &mut t.heads[bucket(entry.guest_rip)];
        // A concurrent compiler may have won publication for this address.
        // Check the entire chain before reusing an earlier invalidated slot.
        let mut scan = head.as_deref_mut();
        while let Some(node) = scan {
            if node.epoch == t.epoch && node.entry.guest_rip == entry.guest_rip {
                node.entry = entry;
                return true;
            }
            scan = node.next.as_deref_mut();
        }
        let mut link = head;
        while let Some(node) = link {
            if node.epoch != t.epoch {
                node.entry = entry;
                node.epoch = t.epoch;
                return true;
            }
            link = &mut node.next;
        }
        candidate.as_mut().unwrap().epoch = t.epoch;
        *link = candidate.take();
        true
    })
}

/// Zero length denotes an unknown extent, including whole-view unmaps.
pub fn invalidate_range(addr: u64, size: usize) {
    CACHE.with(|t| t.invalidate(addr, size));
}
pub fn invalidate_all() {
    invalidate_range(0, 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overlap_and_racing_publication() {
        let entry = CompiledEntry {
            guest_rip: 100,
            guest_len: 8,
            instructions: 2,
            host_start: 16,
            host_len: 4,
        };
        let ticket = lookup(100).unwrap_err();
        assert!(publish(entry, ticket));
        invalidate_range(108, 1);
        assert_eq!(lookup(100), Ok(entry));
        invalidate_range(107, 1);
        assert!(lookup(100).is_err());
        assert!(!publish(entry, ticket));
        let high = CompiledEntry {
            guest_rip: u64::MAX - 7,
            ..entry
        };
        assert!(publish(high, lookup(high.guest_rip).unwrap_err()));
        invalidate_range(u64::MAX, 1);
        assert!(lookup(high.guest_rip).is_err());
        assert!(publish(entry, lookup(100).unwrap_err()));
        invalidate_all();
        assert!(lookup(100).is_err());
        // More than four times the old table capacity, including collisions.
        for i in 0..70000 {
            let rip = i * 16;
            assert!(publish(
                CompiledEntry {
                    guest_rip: rip,
                    ..entry
                },
                lookup(rip).unwrap_err()
            ));
        }
        invalidate_range(159, 2);
        for i in 0..70000 {
            assert_eq!(lookup(i * 16).is_ok(), i != 10);
        }
        invalidate_all();
        assert!((0..70000).all(|i| lookup(i * 16).is_err()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn executable_arena() {
        assert_eq!(emit(&[]), None);
        #[cfg(target_arch = "x86_64")]
        let code = [0x00002ab8, 0x9090c300]; // mov eax,42; ret
        #[cfg(target_arch = "aarch64")]
        let code = [0x52800540, 0xd65f03c0];
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        unsafe {
            let f: unsafe extern "C" fn() -> u32 = core::mem::transmute(emit(&code).unwrap());
            assert_eq!(f(), 42);
        }
    }
}
