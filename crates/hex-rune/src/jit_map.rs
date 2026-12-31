//! Opt-in zero-hot-path-overhead JIT address map exporter (`HEX_JIT_MAP=<path>`).
//!
//! Emits standard perf-map lines (`<host_hex> <len_hex> guest:0x<rip> [main+0x<rva>] <hot|cold> insns=<n> blocks=<b>`)
//! when translated traces are published. When `HEX_JIT_MAP` is unset, `record()` executes a single
//! relaxed atomic load with zero allocations, zero locks, and zero syscalls.

use alloc::vec::Vec;
use core::fmt::Write as _;

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl core::fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let take = bytes.len().min(avail);
        self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
        self.len += take;
        if take < bytes.len() {
            Err(core::fmt::Error)
        } else {
            Ok(())
        }
    }
}

/// Convert a UTF-16 Unix (`/path`), Windows (`C:\path`), or NT (`\??\...`) path to an NT object path.
pub(crate) fn build_nt_path(raw: &[u16]) -> Option<Vec<u16>> {
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with(&[92, 63, 63, 92]) {
        return Some(raw.to_vec());
    }
    let mut out: Vec<u16> = r"\??\".encode_utf16().collect();
    if raw[0] == 47 {
        out.extend("Z:".encode_utf16());
    }
    out.extend(raw.iter().map(|&c| if c == 47 { 92 } else { c }));
    Some(out)
}

/// Format one perf-map line into a fixed stack buffer without heap allocation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn format_record(
    out: &mut [u8; 160],
    host_start: usize,
    host_len: usize,
    guest_rip: u64,
    img_base: u64,
    img_end: u64,
    cold: bool,
    insns: usize,
    blocks: usize,
) -> usize {
    let tag = if cold { "cold" } else { "hot" };
    let mut w = SliceWriter { buf: out, len: 0 };
    let _ = if img_base != 0 && guest_rip >= img_base && guest_rip < img_end {
        let rva = guest_rip - img_base;
        writeln!(
            w,
            "{host_start:x} {host_len:x} guest:{guest_rip:#x} main+{rva:#x} {tag} insns={insns} blocks={blocks}"
        )
    } else {
        writeln!(
            w,
            "{host_start:x} {host_len:x} guest:{guest_rip:#x} {tag} insns={insns} blocks={blocks}"
        )
    };
    w.len
}

#[cfg(target_arch = "arm64ec")]
mod runtime_map {
    use super::*;
    use crate::runtime::peb;
    use core::{
        cell::UnsafeCell,
        hint::spin_loop,
        mem::size_of,
        sync::atomic::{AtomicBool, AtomicU64, Ordering},
    };

    struct Lock<T> {
        locked: AtomicBool,
        value: UnsafeCell<T>,
    }
    unsafe impl<T: Send> Sync for Lock<T> {}
    impl<T> Lock<T> {
        const fn new(value: T) -> Self {
            Self {
                locked: AtomicBool::new(false),
                value: UnsafeCell::new(value),
            }
        }
        fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
            while self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                spin_loop();
            }
            let r = f(unsafe { &mut *self.value.get() });
            self.locked.store(false, Ordering::Release);
            r
        }
    }

    #[repr(C)]
    struct Unicode {
        len: u16,
        cap: u16,
        data: *const u16,
    }
    #[repr(C)]
    struct Attributes {
        len: u32,
        root: usize,
        name: *const Unicode,
        flags: u32,
        sd: usize,
        qos: usize,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtCreateFile(
            file: *mut usize,
            access: u32,
            attr: *const Attributes,
            io: *mut usize,
            alloc_size: *const i64,
            file_attr: u32,
            share: u32,
            disp: u32,
            options: u32,
            ea: usize,
            ea_len: u32,
        ) -> i32;
        fn NtWriteFile(
            file: usize,
            event: usize,
            apc: usize,
            ctx: usize,
            io: *mut usize,
            buf: *const u8,
            len: u32,
            offset: usize,
            key: usize,
        ) -> i32;
        fn NtClose(handle: usize) -> i32;
    }

    struct Handle(usize);
    impl Drop for Handle {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    NtClose(self.0);
                }
            }
        }
    }

    struct JitMapWriter {
        file: Handle,
        buf: Vec<u8>,
    }

    impl JitMapWriter {
        fn flush(&mut self) {
            if self.buf.is_empty() {
                return;
            }
            let mut done = 0usize;
            let mut io = [0usize; 2];
            while done < self.buf.len() {
                let st = unsafe {
                    NtWriteFile(
                        self.file.0,
                        0,
                        0,
                        0,
                        io.as_mut_ptr(),
                        self.buf.as_ptr().add(done),
                        (self.buf.len() - done) as u32,
                        0,
                        0,
                    )
                };
                if st < 0 || io[1] == 0 {
                    break;
                }
                done += io[1];
            }
            self.buf.clear();
        }
    }

    const FLUSH_THRESHOLD: usize = 4096;

    static ENABLED: AtomicBool = AtomicBool::new(false);
    static IMG_BASE: AtomicU64 = AtomicU64::new(0);
    static IMG_END: AtomicU64 = AtomicU64::new(0);
    static WRITER: Lock<Option<JitMapWriter>> = Lock::new(None);

    fn probe_image_bounds() -> (u64, u64) {
        let base = unsafe { *((peb() + 0x10) as *const u64) };
        if base < 0x1_0000 {
            return (0, 0);
        }
        let mut dos = [0u8; 64];
        if crate::dispatch::read(base, &mut dos) != 64 || dos[0] != b'M' || dos[1] != b'Z' {
            return (base, base);
        }
        let lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
        let mut nt = [0u8; 88];
        if crate::dispatch::read(base.wrapping_add(lfanew), &mut nt) != 88
            || !nt.starts_with(b"PE\0\0\x64\x86")
        {
            return (base, base);
        }
        let size_of_image = u32::from_le_bytes([nt[80], nt[81], nt[82], nt[83]]) as u64;
        (base, base.saturating_add(size_of_image))
    }

    pub fn init(path: &[u16]) {
        let Some(nt_path) = build_nt_path(path) else {
            return;
        };
        let Some(len_u16) = u16::try_from(nt_path.len() * 2).ok() else {
            return;
        };
        let unicode = Unicode {
            len: len_u16,
            cap: len_u16,
            data: nt_path.as_ptr(),
        };
        let attr = Attributes {
            len: size_of::<Attributes>() as u32,
            root: 0,
            name: &unicode,
            flags: 64,
            sd: 0,
            qos: 0,
        };
        let mut io = [0usize; 2];
        let mut handle = 0usize;
        // FILE_APPEND_DATA (0x4) | SYNCHRONIZE (0x100000) ensures POSIX O_APPEND
        // semantics under Wine so concurrent child processes never overwrite each other.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                0x0010_0004,
                &attr,
                io.as_mut_ptr(),
                core::ptr::null(),
                0x80,
                7,
                3,
                0x60,
                0,
                0,
            )
        };
        if status < 0 || handle == 0 {
            crate::runtime::log(format_args!("jit_map open failed status={status:#x}"));
            return;
        }
        let (base, end) = probe_image_bounds();
        IMG_BASE.store(base, Ordering::Release);
        IMG_END.store(end, Ordering::Release);
        WRITER.with(|slot| {
            *slot = Some(JitMapWriter {
                file: Handle(handle),
                buf: Vec::with_capacity(FLUSH_THRESHOLD * 2),
            });
        });
        ENABLED.store(true, Ordering::Release);
    }

    #[inline]
    pub fn record(
        host_start: usize,
        host_len: usize,
        cold_start: usize,
        cold_len: usize,
        guest_rip: u64,
        insns: usize,
        blocks: usize,
    ) {
        if !ENABLED.load(Ordering::Relaxed) {
            return;
        }
        record_slow(
            host_start,
            host_len,
            cold_start,
            cold_len,
            guest_rip,
            insns,
            blocks,
        );
    }

    #[cold]
    fn record_slow(
        host_start: usize,
        host_len: usize,
        cold_start: usize,
        cold_len: usize,
        guest_rip: u64,
        insns: usize,
        blocks: usize,
    ) {
        let base = IMG_BASE.load(Ordering::Acquire);
        let end = IMG_END.load(Ordering::Acquire);
        let mut hot_line = [0u8; 160];
        let hot_n = if host_start != 0 && host_len != 0 {
            format_record(
                &mut hot_line,
                host_start,
                host_len,
                guest_rip,
                base,
                end,
                false,
                insns,
                blocks,
            )
        } else {
            0
        };
        let mut cold_line = [0u8; 160];
        let cold_n = if cold_start != 0 && cold_len != 0 {
            format_record(
                &mut cold_line,
                cold_start,
                cold_len,
                guest_rip,
                base,
                end,
                true,
                insns,
                blocks,
            )
        } else {
            0
        };
        WRITER.with(|slot| {
            if let Some(w) = slot.as_mut() {
                if hot_n != 0 {
                    w.buf.extend_from_slice(&hot_line[..hot_n]);
                }
                if cold_n != 0 {
                    w.buf.extend_from_slice(&cold_line[..cold_n]);
                }
                if w.buf.len() >= FLUSH_THRESHOLD {
                    w.flush();
                }
            }
        });
    }

    pub fn flush_and_close() {
        if !ENABLED.swap(false, Ordering::AcqRel) {
            return;
        }
        let writer = WRITER.with(|slot| slot.take());
        if let Some(mut w) = writer {
            w.flush();
        }
    }
}

#[cfg(target_arch = "arm64ec")]
pub use runtime_map::{flush_and_close, init, record};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nt_path_conversion_handles_unix_windows_and_nt() {
        let to_u16 = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        let from_u16 = |v: Vec<u16>| alloc::string::String::from_utf16(&v).unwrap();
        assert_eq!(build_nt_path(&[]), None);
        assert_eq!(
            from_u16(build_nt_path(&to_u16("/tmp/hex.jitmap")).unwrap()),
            r"\??\Z:\tmp\hex.jitmap"
        );
        assert_eq!(
            from_u16(build_nt_path(&to_u16(r"C:\temp\hex.jitmap")).unwrap()),
            r"\??\C:\temp\hex.jitmap"
        );
        assert_eq!(
            from_u16(build_nt_path(&to_u16(r"\??\Z:\already\nt.map")).unwrap()),
            r"\??\Z:\already\nt.map"
        );
    }

    #[test]
    fn format_record_emits_main_rva_and_external_guest_rip() {
        let mut buf = [0u8; 160];
        let n = format_record(
            &mut buf,
            0x7000_1000,
            0x180,
            0x14000_1250,
            0x14000_0000,
            0x14100_0000,
            false,
            18,
            3,
        );
        assert_eq!(
            core::str::from_utf8(&buf[..n]).unwrap(),
            "70001000 180 guest:0x140001250 main+0x1250 hot insns=18 blocks=3\n"
        );
        let m = format_record(
            &mut buf,
            0x7003_f000,
            0x40,
            0x7fff_0000_4321,
            0x14000_0000,
            0x14100_0000,
            true,
            18,
            3,
        );
        assert_eq!(
            core::str::from_utf8(&buf[..m]).unwrap(),
            "7003f000 40 guest:0x7fff00004321 cold insns=18 blocks=3\n"
        );
    }
}
