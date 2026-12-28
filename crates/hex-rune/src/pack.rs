//! Trusted, opt-in HEXPACK. Keep a read-only NT section for process lifetime.
//! Only the directory and blocks requested by a guest are touched in the view.
use crate::{
    dispatch::read,
    runtime::{log, peb},
};
use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{
    AtomicPtr, AtomicU64,
    Ordering::{Acquire, Release},
};
use hex_magic::grimoire::{Grimoire, LazyPack};

static PACK: AtomicPtr<LazyPack<'static>> = AtomicPtr::new(core::ptr::null_mut());
static BASE: AtomicU64 = AtomicU64::new(0);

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

unsafe extern "system" {
    fn NtOpenFile(
        file: *mut usize,
        access: u32,
        attr: *const Attributes,
        io: *mut usize,
        share: u32,
        options: u32,
    ) -> i32;
    fn NtQueryInformationFile(
        file: usize,
        io: *mut usize,
        buf: *mut u64,
        len: u32,
        class: u32,
    ) -> i32;
    fn NtReadFile(
        file: usize,
        event: usize,
        apc: usize,
        ctx: usize,
        io: *mut usize,
        buf: *mut u8,
        len: u32,
        offset: *const i64,
        key: usize,
    ) -> i32;
    fn NtCreateSection(
        section: *mut usize,
        access: u32,
        attr: usize,
        size: usize,
        protect: u32,
        flags: u32,
        file: usize,
    ) -> i32;
    fn NtMapViewOfSection(
        section: usize,
        process: isize,
        base: *mut usize,
        zero: usize,
        commit: usize,
        offset: usize,
        len: *mut usize,
        inherit: u32,
        alloc: u32,
        protect: u32,
    ) -> i32;
    fn NtUnmapViewOfSection(process: isize, base: usize) -> i32;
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

fn open(path: &[u16]) -> Option<LazyPack<'static>> {
    let mut name: Vec<u16> = r"\??\".encode_utf16().collect();
    if path.first() == Some(&47) {
        name.extend("Z:".encode_utf16());
    }
    name.extend(path.iter().map(|&c| if c == 47 { 92 } else { c }));
    let len = u16::try_from(name.len() * 2).ok()?;
    let string = Unicode {
        len,
        cap: len,
        data: name.as_ptr(),
    };
    let attr = Attributes {
        len: size_of::<Attributes>() as u32,
        root: 0,
        name: &string,
        flags: 64,
        sd: 0,
        qos: 0,
    };
    let mut io = [0; 2];
    let mut file = Handle(0);
    let mut section = Handle(0);
    unsafe {
        if NtOpenFile(&mut file.0, 0x100081, &attr, io.as_mut_ptr(), 1, 0x60) < 0 {
            return None;
        }
        let mut info = [0u64; 3];
        if NtQueryInformationFile(file.0, io.as_mut_ptr(), info.as_mut_ptr(), 24, 5) < 0 {
            return None;
        }
        let size = info[1] as usize;
        if size == 0
            || size > isize::MAX as usize
            || NtCreateSection(&mut section.0, 4, 0, 0, 2, 0x8000000, file.0) < 0
        {
            return None;
        }
        let mut addr = 0;
        let mut len = 0;
        if NtMapViewOfSection(section.0, -1, &mut addr, 0, 0, 0, &mut len, 2, 0, 2) < 0 {
            return None;
        }
        if len >= size {
            let bytes = core::slice::from_raw_parts(addr as *const u8, size);
            if let Ok(pack) = LazyPack::open(bytes, |offset, buf| {
                NtReadFile(
                    file.0,
                    0,
                    0,
                    0,
                    io.as_mut_ptr(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &(offset as i64),
                    0,
                ) == 0
                    && io[1] == buf.len()
            }) {
                let c = crate::config::get().charm;
                let flags = c.dead_flags as u32
                    | (c.reg_pinning as u32) << 1
                    | (c.trace_fusion as u32) << 2;
                if pack.header.charm_flags & !flags == 0 {
                    return Some(pack);
                }
            }
        }
        NtUnmapViewOfSection(-1, addr);
    }
    None
}

pub fn init(path: &[u16]) {
    if let Some(pack) = open(path) {
        PACK.store(Box::into_raw(Box::new(pack)), Release);
        mapped(unsafe { *((peb() + 0x10) as *const usize) });
    } else {
        log(format_args!("HEXPACK unavailable, invalid or incompatible"));
    }
}

pub fn mapped(base: usize) {
    let Some(pack) = (unsafe { PACK.load(Acquire).as_ref() }) else {
        return;
    };
    let mut dos = [0; 64];
    let mut nt = [0; 84];
    let word = |bytes: &[u8], i| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
    let id = pack.header.image;
    if read(base as u64, &mut dos) == 64
        && dos.starts_with(b"MZ")
        && read((base as u64).wrapping_add(word(&dos, 60) as u64), &mut nt) == 84
        && nt.starts_with(b"PE\0\0\x64\x86")
        && word(&nt, 8) == id.timestamp
        && word(&nt, 40) == id.entry_rva
        && word(&nt, 80) == id.size_of_image
    {
        BASE.store(base as u64, Release);
    }
}

pub fn dirty(addr: usize, len: usize) {
    let base = BASE.load(Acquire);
    if base != 0
        && let Some(pack) = unsafe { PACK.load(Acquire).as_ref() }
    {
        if len == 0
            || ((addr as u64) < base + pack.header.image.size_of_image as u64
                && addr.saturating_add(len) as u64 > base)
        {
            BASE.store(0, Release);
        }
    }
}

pub fn lookup(ip: u64) -> Option<(u64, Grimoire)> {
    let base = BASE.load(Acquire);
    if base == 0 {
        return None;
    }
    let pack = unsafe { PACK.load(Acquire).as_ref()? };
    let rva = u32::try_from(ip.checked_sub(base)?).ok()?;
    if rva >= pack.header.image.size_of_image {
        return None;
    }
    Some((base, pack.materialise(rva, base).ok()??))
}
