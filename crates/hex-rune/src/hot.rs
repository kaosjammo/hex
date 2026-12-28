//! Optional, untimed census of translated entries (including chained hits).
//! Fixed process-lifetime storage stays valid across retirement and faults.
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
const N: usize = 131072;
static NEXT: AtomicUsize = AtomicUsize::new(0);
static HITS: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];
static SIZE: [AtomicUsize; N] = [const { AtomicUsize::new(0) }; N];

pub fn prefix(bytes: usize) -> Vec<u32> {
    let k = NEXT.fetch_add(1, Relaxed);
    assert!(k < N, "hot census capacity exceeded");
    SIZE[k].store(bytes, Relaxed);
    hex_charm::v2::count_entry(HITS[k].as_ptr() as u64)
}
pub fn report() {
    let mut rows: Vec<_> = HITS
        .iter()
        .zip(&SIZE)
        .filter_map(|(n, b)| {
            let hits = n.load(Relaxed);
            (hits > 0).then(|| (hits, b.load(Relaxed)))
        })
        .collect();
    rows.sort_unstable_by(|a, b| b.cmp(a));
    let total = rows.iter().map(|x| x.0).sum::<u64>();
    let (mut visits, mut bytes, mut blocks) = (0, 0, 0);
    for (n, b) in &rows {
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
}
