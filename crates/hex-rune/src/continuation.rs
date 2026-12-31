//! Resolve the ntdll context restoration entries used by RUNE. A Win64
//! caller can receive the public x64 address or the redirected EC address.
//! Both must go through the same EC entry thunk before the stack changes.
// Ntdll's ARM64EC load configuration points to a sorted table of RVA pairs.
// The metadata pointer is a relocated VA. All other offsets are image-relative.
fn redirect(base: u64, source: u64, word: impl Fn(u64) -> Option<u32>) -> Option<u64> {
    let rva = u32::try_from(source.checked_sub(base)?).ok()?;
    let pe = base.checked_add(word(base.checked_add(0x3c)?)? as u64)?;
    if word(pe)? != 0x4550 || word(pe.checked_add(0x18)?)? as u16 != 0x20b {
        return None;
    }
    let size = word(pe.checked_add(0x50)?)? as u64;
    let end = base.checked_add(size)?;
    let within = |addr: u64, n: u64| (addr >= base && addr.checked_add(n)? <= end).then_some(addr);
    within(source, 1)?;
    within(pe, 0xe0)?;
    let image = |offset: u32, n| within(base.checked_add(offset as u64)?, n);
    let config = image(word(pe + 0xd8)?, 0xd0)?;
    if config == base || word(config)? < 0xd0 {
        return None;
    }
    let meta = word(config + 0xc8)? as u64 | (word(config + 0xcc)? as u64) << 32;
    within(meta, 0x38)?;
    let mut lo = 0u64;
    let mut hi = word(meta + 0x34)? as u64;
    let table = image(word(meta + 0x10)?, hi * 8)?;
    if table == base {
        return None;
    }
    while lo < hi {
        let mid = (lo + hi) / 2;
        let pair = table + mid * 8;
        match word(pair)?.cmp(&rva) {
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
            core::cmp::Ordering::Equal => {
                let dst = word(pair + 4)?;
                if dst < 4 || dst & 3 != 0 || dst == rva {
                    return None;
                }
                return image(dst, 4);
            }
        }
    }
    None
}

// RtlRestoreContext can replace the non-volatile state from a jump buffer
// or call an unwind callback to select a new RIP. In both cases the input
// CONTEXT is provisional. Leave unreadable records to the system as well.
fn preserves_destination(record: u64, code: impl FnOnce(u64) -> Option<u32>) -> bool {
    const STATUS_LONGJUMP: u32 = 0x8000_0026;
    const STATUS_UNWIND_CONSOLIDATE: u32 = 0x8000_0029;
    record == 0
        || code(record).is_some_and(|c| !matches!(c, STATUS_LONGJUMP | STATUS_UNWIND_CONSOLIDATE))
}

#[cfg(target_arch = "arm64ec")]
pub use runtime::{init, is_import, target};

#[cfg(target_arch = "arm64ec")]
mod runtime {
    use super::redirect;
    use crate::dispatch::{ec, read};
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    #[repr(C)]
    struct AnsiString {
        length: u16,
        capacity: u16,
        buffer: *const u8,
    }

    unsafe extern "system" {
        fn LdrGetProcedureAddress(
            module: u64,
            name: *const AnsiString,
            ordinal: u32,
            result: *mut u64,
        ) -> i32;
        static __imp_aux_NtContinue: u64;
        static __imp_aux_RtlRestoreContext: u64;
        fn RtlPcToFileHeader(pc: u64, base: *mut u64) -> u64;
    }

    static EX_SOURCE: AtomicU64 = AtomicU64::new(0);
    static EX_TARGET: AtomicU64 = AtomicU64::new(0);
    static CONTINUE: AtomicU64 = AtomicU64::new(0);
    static RESTORE: AtomicU64 = AtomicU64::new(0);

    fn read_word(addr: u64) -> Option<u32> {
        let mut b = [0; 4];
        (read(addr, &mut b) == b.len()).then(|| u32::from_le_bytes(b))
    }

    // Resolve once during ProcessInit. Earlier versions of ntdll need
    // not export NtContinueEx, so do not add it to the DLL import table.
    fn extended(base: u64) -> Option<u64> {
        let symbol = c"NtContinueEx";
        let name = AnsiString {
            length: symbol.to_bytes().len() as u16,
            capacity: symbol.to_bytes_with_nul().len() as u16,
            buffer: symbol.as_ptr().cast(),
        };
        let mut address = 0;
        let status = unsafe { LdrGetProcedureAddress(base, &name, 0, &mut address) };
        (status == 0 && address != 0).then_some(address)
    }

    fn resolve(base: u64, source: u64) -> Option<u64> {
        let dst = redirect(base, source, read_word).unwrap_or(source);
        ec(dst).then_some(dst)
    }

    pub fn init() {
        for (source, slot) in unsafe {
            [
                (__imp_aux_NtContinue, &CONTINUE),
                (__imp_aux_RtlRestoreContext, &RESTORE),
            ]
        } {
            let mut base = 0;
            if unsafe { RtlPcToFileHeader(source, &mut base) } == 0 || base == 0 {
                continue;
            }
            if let Some(dst) = resolve(base, source) {
                slot.store(dst, Relaxed);
                trace!("continuation {source:#x} -> {dst:#x}");
            }
            if core::ptr::eq(slot, &CONTINUE)
                && let Some(addr) = extended(base)
                && let Some(dst) = resolve(base, addr)
            {
                EX_TARGET.store(dst, Relaxed);
                EX_SOURCE.store(addr, Relaxed);
                trace!("extended continuation {addr:#x} -> {dst:#x}");
            }
        }
    }

    pub fn is_import(pc: u64) -> bool {
        pc != 0
            && (unsafe { pc == __imp_aux_NtContinue || pc == __imp_aux_RtlRestoreContext }
                || pc == EX_SOURCE.load(Relaxed))
    }

    pub fn target(pc: u64, second: u64) -> Option<(u64, bool)> {
        let nt = CONTINUE.load(Relaxed);
        let ex = EX_TARGET.load(Relaxed);
        let restore = RESTORE.load(Relaxed);
        if nt != 0 && (pc == nt || pc == unsafe { __imp_aux_NtContinue }) {
            // NtContinue's second argument controls alert delivery.
            Some((nt, true))
        } else if ex != 0 && (pc == ex || pc == EX_SOURCE.load(Relaxed)) {
            // Leave the alert value or extended arguments in RDX for
            // ntdll. Both forms take the destination CONTEXT in RCX.
            Some((ex, true))
        } else if restore != 0 && (pc == restore || pc == unsafe { __imp_aux_RtlRestoreContext }) {
            Some((restore, super::preserves_destination(second, read_word)))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1234_0000_0000;

    fn lookup(rva: u64, replace: Option<(u64, u32)>) -> Option<u64> {
        redirect(BASE, BASE + rva, |addr| {
            let offset = addr.checked_sub(BASE)?;
            if let Some((pos, value)) = replace
                && offset == pos
            {
                return Some(value);
            }
            Some(match offset {
                0x3c => 0x80,
                0x80 => 0x4550,
                0x98 => 0x20b,
                0xd0 => 0x2000,
                0x158 => 0x200,
                0x200 => 0xd0,
                0x2c8 => 0x300,
                0x2cc => (BASE >> 32) as u32,
                0x310 => 0x400,
                0x334 => 3,
                0x400 => 0x800,
                0x404 => 0x1200,
                0x408 => 0x900,
                0x40c => 0x1400,
                0x410 => 0xa00,
                0x414 => 0x1600,
                _ => panic!("unexpected image read at {offset:#x}"),
            })
        })
    }

    #[test]
    fn ordinary_exception_records_preserve_destination() {
        assert!(preserves_destination(0, |_| panic!("null record read")));
        for code in [0xc000_0005, 0xc000_008e] {
            assert!(preserves_destination(0x1234, |addr| {
                assert_eq!(addr, 0x1234);
                Some(code)
            }));
        }
        for code in [None, Some(0x8000_0026), Some(0x8000_0029)] {
            assert!(!preserves_destination(0x1234, |_| code));
        }
    }

    #[test]
    fn continuation_requires_exact_export_address() {
        for (src, dst) in [(0x800, 0x1200), (0x900, 0x1400), (0xa00, 0x1600)] {
            assert_eq!(lookup(src, None), Some(BASE + dst));
            for delta in [-1, 1, 4] {
                assert_eq!(lookup(src.wrapping_add_signed(delta), None), None);
            }
        }
        assert_eq!(lookup(0x2000, None), None);
        assert_eq!(redirect(BASE, BASE + 0x800, |_| None), None);
        assert_eq!(redirect(u64::MAX, u64::MAX, |_| None), None);
    }

    #[test]
    fn continuation_rejects_invalid_metadata() {
        for (pos, value) in [
            (0x80, 0),
            (0x98, 0x10b),
            (0xd0, 0x100),
            (0x158, 0x1f80),
            (0x200, 0xcf),
            (0x2cc, 0),
            (0x310, 0x1ff0),
            (0x334, u32::MAX),
            (0x334, 0),
            (0x40c, 0),
            (0x40c, 0x900),
            (0x40c, 0x1201),
            (0x40c, 0x2000),
        ] {
            assert_eq!(
                lookup(0x900, Some((pos, value))),
                None,
                "{pos:#x} {value:#x}"
            );
        }
    }
}
