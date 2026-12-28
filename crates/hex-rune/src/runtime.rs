//! Loader-safe runtime. No TLS, lazy CRT initialisation or kernel32 calls.
use core::{
    alloc::{GlobalAlloc, Layout},
    fmt::{self, Write},
    ptr,
};

unsafe extern "system" {
    fn RtlAllocateHeap(heap: usize, flags: u32, bytes: usize) -> *mut u8;
    fn RtlFreeHeap(heap: usize, flags: u32, p: *mut u8) -> u8;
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

struct Heap;
#[cfg(not(feature = "std"))]
#[global_allocator]
static HEAP: Heap = Heap;

// SAFETY: RtlAllocateHeap supplies 16-byte alignment on 64-bit Windows.
// For over-aligned requests the preceding word owns the original pointer.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align();
        if align <= 16 {
            return unsafe { RtlAllocateHeap(heap(), 0, layout.size()) };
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
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe {
            let raw = if layout.align() > 16 {
                p.cast::<*mut u8>().sub(1).read()
            } else {
                p
            };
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
