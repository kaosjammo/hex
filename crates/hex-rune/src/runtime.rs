//! Loader-safe runtime. No TLS, lazy CRT initialisation or kernel32 calls.
use core::{
    alloc::{GlobalAlloc, Layout},
    fmt::{self, Write},
    ptr,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::*},
};

unsafe extern "system" {
    fn RtlAllocateHeap(heap: usize, flags: u32, bytes: usize) -> *mut u8;
    fn RtlFreeHeap(heap: usize, flags: u32, p: *mut u8) -> u8;
    fn NtAllocateVirtualMemory(
        process: isize,
        base: *mut usize,
        zero: usize,
        size: *mut usize,
        flags: u32,
        protection: u32,
    ) -> i32;
    fn NtFreeVirtualMemory(
        process: isize,
        base: *mut usize,
        size: *mut usize,
        flags: u32,
    ) -> i32;
    fn NtWriteFile(
        handle: usize,
        event: usize,
        apc: usize,
        ctx: usize,
        iosb: *mut usize,
        buf: *const u8,
        len: u32,
        offset: usize,
        key: usize,
    ) -> i32;
    fn NtTerminateProcess(handle: isize, status: i32) -> i32;
    fn hex_teb() -> usize;
}

pub fn teb() -> usize {
    unsafe { hex_teb() }
}
pub fn peb() -> usize {
    unsafe { *((teb() + 0x60) as *const usize) }
}
pub fn area() -> usize {
    unsafe { *((teb() + 0x1788) as *const usize) }
}
fn heap() -> usize {
    unsafe { *((peb() + 0x30) as *const usize) }
}

// Fast internal power-of-two slab allocator (16 B ..= 4 KiB) + coalesced 1 MiB page-granular
// arena pool (8 KiB ..= 64 KiB) backed by NtAllocateVirtualMemory.
// Eliminates Wine ntdll!RtlAllocateHeap churn and collapses hundreds of 4/16/32/64 KiB VMAs
// into a handful of contiguous demand-paged VMAs without holding any lock across OS VM calls.
const NUM_TLS_CLASSES: usize = 6; // 16 ..= 512 bytes cached per thread
const NUM_CLASSES: usize = 9; // 16 ..= 4096 bytes
const MAX_SMALL: usize = 4096;
const CHUNK_SIZE: usize = 4 * 1024;
const ARENA_SIZE: usize = 256 * 1024;

static CLASS_LOCKS: [AtomicBool; NUM_CLASSES] = [const { AtomicBool::new(false) }; NUM_CLASSES];
static CLASS_HEADS: [AtomicUsize; NUM_CLASSES] = [const { AtomicUsize::new(0) }; NUM_CLASSES];
static CLASS_BUMP_CUR: [AtomicUsize; NUM_CLASSES] = [const { AtomicUsize::new(0) }; NUM_CLASSES];
static CLASS_BUMP_END: [AtomicUsize; NUM_CLASSES] = [const { AtomicUsize::new(0) }; NUM_CLASSES];
static ARENA_LOCK: AtomicBool = AtomicBool::new(false);
static ARENA_CUR: AtomicUsize = AtomicUsize::new(0);
static ARENA_END: AtomicUsize = AtomicUsize::new(0);
static LARGE_POOL: crate::runtime_arena::LargeArenaPool =
    crate::runtime_arena::LargeArenaPool::new();

#[inline]
fn os_alloc_rw(mut size: usize) -> usize {
    let mut base = 0usize;
    if unsafe { NtAllocateVirtualMemory(-1, &mut base, 0, &mut size, 0x3000, 0x04) } < 0 {
        0
    } else {
        base
    }
}

#[inline]
fn os_free_rw(mut base: usize) {
    let mut size = 0usize;
    unsafe {
        NtFreeVirtualMemory(-1, &mut base, &mut size, 0x8000);
    }
}

#[inline]
fn is_large_pooled(layout: Layout) -> bool {
    layout.align() <= crate::runtime_arena::PAGE_SIZE
        && layout.size() >= crate::runtime_arena::LARGE_MIN_BYTES
        && layout.size() <= crate::runtime_arena::LARGE_MAX_BYTES
}

#[inline]
fn lock(l: &AtomicBool) {
    while l.compare_exchange_weak(false, true, Acquire, Relaxed).is_err() {
        core::hint::spin_loop();
    }
}

#[inline]
fn unlock(l: &AtomicBool) {
    l.store(false, Release);
}

#[inline]
fn size_class(layout: Layout) -> Option<(usize, usize)> {
    let need = layout.size().max(layout.align()).max(16);
    if need > MAX_SMALL {
        return None;
    }
    let size = need.next_power_of_two();
    let idx = (size.trailing_zeros() - 4) as usize;
    Some((idx, size))
}

unsafe fn alloc_chunk() -> usize {
    lock(&ARENA_LOCK);
    let cur = ARENA_CUR.load(Relaxed);
    let end = ARENA_END.load(Relaxed);
    if end.saturating_sub(cur) >= CHUNK_SIZE {
        ARENA_CUR.store(cur + CHUNK_SIZE, Relaxed);
        unlock(&ARENA_LOCK);
        return cur;
    }
    unlock(&ARENA_LOCK);

    let mut base = 0usize;
    let mut size = ARENA_SIZE;
    let status = unsafe { NtAllocateVirtualMemory(-1, &mut base, 0, &mut size, 0x3000, 0x04) };
    if status < 0 || base == 0 || size < CHUNK_SIZE {
        return 0;
    }
    lock(&ARENA_LOCK);
    let rem_cur = ARENA_CUR.load(Relaxed);
    let rem_end = ARENA_END.load(Relaxed);
    if size - CHUNK_SIZE > rem_end.saturating_sub(rem_cur) {
        ARENA_CUR.store(base + CHUNK_SIZE, Relaxed);
        ARENA_END.store(base + size, Relaxed);
    }
    unlock(&ARENA_LOCK);
    base
}

pub fn drain_tls_cache(heads: &mut [usize; NUM_TLS_CLASSES], counts: &mut [u8; NUM_TLS_CLASSES]) {
    for idx in 0..NUM_TLS_CLASSES {
        let head = heads[idx];
        if head == 0 {
            continue;
        }
        heads[idx] = 0;
        counts[idx] = 0;
        let mut tail = head;
        loop {
            let next = unsafe { *(tail as *const usize) };
            if next == 0 {
                break;
            }
            tail = next;
        }
        lock(&CLASS_LOCKS[idx]);
        let old = CLASS_HEADS[idx].load(Relaxed);
        unsafe { *(tail as *mut usize) = old };
        CLASS_HEADS[idx].store(head, Relaxed);
        unlock(&CLASS_LOCKS[idx]);
    }
}

struct Heap;
#[cfg(not(feature = "std"))]
#[global_allocator]
static HEAP: Heap = Heap;

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if let Some((idx, size)) = size_class(layout) {
            if idx < NUM_TLS_CLASSES {
                let a = area();
                if a != 0 {
                    let loc = unsafe { *((a + 0x38) as *const *mut crate::profile::Local) };
                    if !loc.is_null() {
                        let head = unsafe { (*loc).alloc_heads[idx] };
                        if head != 0 {
                            unsafe {
                                (*loc).alloc_heads[idx] = *(head as *const usize);
                                (*loc).alloc_counts[idx] -= 1;
                            }
                            return head as *mut u8;
                        }
                    }
                }
            }
            lock(&CLASS_LOCKS[idx]);
            let head = CLASS_HEADS[idx].load(Relaxed);
            if head != 0 {
                let next = unsafe { *(head as *const usize) };
                CLASS_HEADS[idx].store(next, Relaxed);
                unlock(&CLASS_LOCKS[idx]);
                return head as *mut u8;
            }
            let cur = CLASS_BUMP_CUR[idx].load(Relaxed);
            let end = CLASS_BUMP_END[idx].load(Relaxed);
            if cur < end {
                CLASS_BUMP_CUR[idx].store(cur + size, Relaxed);
                unlock(&CLASS_LOCKS[idx]);
                return cur as *mut u8;
            }
            unlock(&CLASS_LOCKS[idx]);

            let chunk = unsafe { alloc_chunk() };
            if chunk == 0 {
                return ptr::null_mut();
            }
            if CHUNK_SIZE > size {
                lock(&CLASS_LOCKS[idx]);
                if CLASS_BUMP_CUR[idx].load(Relaxed) >= CLASS_BUMP_END[idx].load(Relaxed) {
                    CLASS_BUMP_CUR[idx].store(chunk + size, Relaxed);
                    CLASS_BUMP_END[idx].store(chunk + CHUNK_SIZE, Relaxed);
                    unlock(&CLASS_LOCKS[idx]);
                } else {
                    unlock(&CLASS_LOCKS[idx]);
                    // Rare concurrent refill race: link remaining slots into freelist.
                    let count = CHUNK_SIZE / size;
                    for k in 1..count - 1 {
                        let c = chunk + k * size;
                        unsafe { *(c as *mut usize) = c + size };
                    }
                    let first = chunk + size;
                    let last = chunk + (count - 1) * size;
                    lock(&CLASS_LOCKS[idx]);
                    let old_head = CLASS_HEADS[idx].load(Relaxed);
                    unsafe { *(last as *mut usize) = old_head };
                    CLASS_HEADS[idx].store(first, Relaxed);
                    unlock(&CLASS_LOCKS[idx]);
                }
            }
            return chunk as *mut u8;
        }
        if is_large_pooled(layout) {
            let (p, _) = LARGE_POOL.alloc(layout.size(), os_alloc_rw, os_free_rw);
            return p as *mut u8;
        }
        let align = layout.align();
        if align <= 4096 {
            return os_alloc_rw(layout.size()) as *mut u8;
        }
        let Some(size) = layout.size().checked_add(align) else {
            return ptr::null_mut();
        };
        unsafe {
            let raw = RtlAllocateHeap(heap(), 0, size);
            if raw.is_null() {
                return raw;
            }
            let p = raw.add(align).map_addr(|a| a & !(align - 1));
            p.cast::<*mut u8>().sub(1).write(raw);
            p
        }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if is_large_pooled(layout) {
            let (p, needs_zero) = LARGE_POOL.alloc(layout.size(), os_alloc_rw, os_free_rw);
            if p != 0 && needs_zero {
                unsafe { ptr::write_bytes(p as *mut u8, 0, layout.size()) };
            }
            return p as *mut u8;
        }
        if size_class(layout).is_none() && layout.align() <= 4096 {
            // NtAllocateVirtualMemory returns OS-zeroed pages.
            return os_alloc_rw(layout.size()) as *mut u8;
        }
        let p = unsafe { self.alloc(layout) };
        if !p.is_null() {
            unsafe { ptr::write_bytes(p, 0, layout.size()) };
        }
        p
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) {
            if let (Some((old_idx, _)), Some((new_idx, _))) =
                (size_class(layout), size_class(new_layout))
                && old_idx == new_idx
            {
                return p;
            }
            if is_large_pooled(layout)
                && is_large_pooled(new_layout)
                && layout.size().div_ceil(crate::runtime_arena::PAGE_SIZE)
                    == new_size.div_ceil(crate::runtime_arena::PAGE_SIZE)
            {
                return p;
            }
        }
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return ptr::null_mut();
        };
        let new_p = unsafe { self.alloc(new_layout) };
        if !new_p.is_null() {
            unsafe {
                ptr::copy_nonoverlapping(p, new_p, layout.size().min(new_size));
                self.dealloc(p, layout);
            }
        }
        new_p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        if let Some((idx, _)) = size_class(layout) {
            let addr = p as usize;
            if idx < NUM_TLS_CLASSES {
                let a = area();
                if a != 0 {
                    let loc = unsafe { *((a + 0x38) as *const *mut crate::profile::Local) };
                    if !loc.is_null() && unsafe { (*loc).alloc_counts[idx] } < 64 {
                        unsafe {
                            *(addr as *mut usize) = (*loc).alloc_heads[idx];
                            (*loc).alloc_heads[idx] = addr;
                            (*loc).alloc_counts[idx] += 1;
                        }
                        return;
                    }
                }
            }
            lock(&CLASS_LOCKS[idx]);
            let head = CLASS_HEADS[idx].load(Relaxed);
            unsafe { *(addr as *mut usize) = head };
            CLASS_HEADS[idx].store(addr, Relaxed);
            unlock(&CLASS_LOCKS[idx]);
            return;
        }
        if is_large_pooled(layout) {
            if !LARGE_POOL.dealloc(p as usize, layout.size(), os_free_rw) {
                os_free_rw(p as usize);
            }
            return;
        }
        if layout.align() <= 4096 {
            os_free_rw(p as usize);
            return;
        }
        unsafe {
            let raw = p.cast::<*mut u8>().sub(1).read();
            RtlFreeHeap(heap(), 0, raw);
        }
    }
}

struct Line([u8; 384], usize);
impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(self.0.len() - 1 - self.1);
        self.0[self.1..self.1 + n].copy_from_slice(&s.as_bytes()[..n]);
        self.1 += n;
        Ok(())
    }
}

pub fn log(args: fmt::Arguments<'_>) {
    let mut line = Line([0; 384], 0);
    let _ = write!(line, "[HEX] {args}");
    line.0[line.1] = b'\n';
    unsafe {
        let params = *((peb() + 0x20) as *const usize);
        if params == 0 {
            return;
        }
        let stderr = *((params + 0x30) as *const usize);
        let mut iosb = [0usize; 2];
        NtWriteFile(
            stderr,
            0,
            0,
            0,
            iosb.as_mut_ptr(),
            line.0.as_ptr(),
            line.1 as u32 + 1,
            0,
            0,
        );
    }
}

macro_rules! trace {
    ($($arg:tt)*) => { if cfg!(feature="trace") { $crate::runtime::log(format_args!($($arg)*)) } }
}

pub fn fatal(args: fmt::Arguments<'_>) -> ! {
    crate::dispatch::report();
    log(args);
    unsafe {
        NtTerminateProcess(-1, 0xc000001du32 as i32);
    }
    loop {
        core::hint::spin_loop()
    }
}

#[cfg(not(feature = "std"))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    fatal(format_args!("panic: {info}"))
}
