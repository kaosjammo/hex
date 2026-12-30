//! Optional, untimed census of translated entries (including chained hits).
//! Fixed process-lifetime storage stays valid across retirement and faults.
use alloc::{alloc::{Layout, alloc_zeroed, dealloc}, vec::Vec};
use core::sync::atomic::{
    AtomicPtr, AtomicU64, AtomicUsize,
    Ordering::{AcqRel, Acquire, Relaxed},
};
const N: usize = 131072;
static NEXT: AtomicUsize = AtomicUsize::new(0);
static TABLE: AtomicPtr<HotTable> = AtomicPtr::new(core::ptr::null_mut());

struct HotTable {
    hits: [AtomicU64; N],
    size: [AtomicUsize; N],
    rips: [AtomicU64; N],
}

fn table() -> &'static HotTable {
    let p = TABLE.load(Acquire);
    if !p.is_null() {
        return unsafe { &*p };
    }
    let layout = Layout::new::<HotTable>();
    let fresh = unsafe { alloc_zeroed(layout) as *mut HotTable };
    assert!(!fresh.is_null(), "hot census allocation failed");
    match TABLE.compare_exchange(core::ptr::null_mut(), fresh, AcqRel, Acquire) {
        Ok(_) => unsafe { &*fresh },
        Err(existing) => {
            unsafe { dealloc(fresh.cast::<u8>(), layout) };
            unsafe { &*existing }
        }
    }
}

pub fn prefix(rip: u64, bytes: usize) -> Vec<u32> {
    let t = table();
    let k = NEXT.fetch_add(1, Relaxed);
    assert!(k < N, "hot census capacity exceeded");
    t.size[k].store(bytes, Relaxed);
    t.rips[k].store(rip, Relaxed);
    hex_charm::v2::count_entry(t.hits[k].as_ptr() as u64)
}
pub fn report() {
    let p = TABLE.load(Acquire);
    if p.is_null() {
        return;
    }
    let t = unsafe { &*p };
    let mut rows: Vec<_> = t
        .hits
        .iter()
        .zip(&t.size)
        .zip(&t.rips)
        .filter_map(|((n, b), r)| {
            let hits = n.load(Relaxed);
            (hits > 0).then(|| (hits, b.load(Relaxed), r.load(Relaxed)))
        })
        .collect();
    rows.sort_unstable_by(|a, b| b.cmp(a));
    let total = rows.iter().map(|x| x.0).sum::<u64>();
    let (mut visits, mut bytes, mut blocks) = (0, 0, 0);
    for &(n, b, _) in &rows {
        visits += n;
        bytes += b;
        blocks += 1;
        if visits * 10 >= total * 9 {
            break;
        }
    }
    crate::runtime::log(format_args!(
        "hot_visits={total} hot_translations={} hot90_blocks={blocks} hot90_bytes={bytes}",
        rows.len()
    ));
    let image_base = unsafe { *((crate::runtime::peb() + 0x10) as *const u64) };
    crate::runtime::log(format_args!("hot_image_base={image_base:#x}"));
    for (idx, &(n, b, rip)) in rows.iter().take(40).enumerate() {
        let rva = rip.wrapping_sub(image_base);
        crate::runtime::log(format_args!(
            "hot_top[{idx}] hits={n} bytes={b} rip={rip:#x} rva={rva:#x}"
        ));
    }
}
