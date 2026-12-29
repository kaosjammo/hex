#![cfg(target_os = "linux")]
extern crate alloc;

// Use the real CURSE registry without adding a workspace dependency.
#[path = "../../hex-curse/src/registry.rs"]
mod curse;

use curse::{UnwindEntry, lookup_host_pc};
use hex_ward::{self as ward, CompiledEntry};
use std::{
    sync::{
        Barrier, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    thread,
};

const THREADS: usize = 4;
const TOTAL: usize = 65_536;
const BUDGET: usize = 2 << 20;
const BYTES: usize = 256;
static LIVE: Mutex<Vec<(usize, u64)>> = Mutex::new(Vec::new());
static PEAK_MAPPED: AtomicUsize = AtomicUsize::new(0);
static PEAK_BLOCKS: AtomicUsize = AtomicUsize::new(0);
static SAMPLE: AtomicUsize = AtomicUsize::new(0);

fn verify(host: usize, rip: u64) {
    assert_eq!(lookup_host_pc(host), None);
    assert_eq!(lookup_host_pc(host + 8), Some((rip, 5)));
    assert_eq!(lookup_host_pc(host + 15), Some((rip, 5)));
    assert_eq!(lookup_host_pc(host + 16), Some((rip + 5, 1)));
    assert_eq!(lookup_host_pc(host + BYTES - 1), Some((rip + 5, 1)));
}

// Runs after the last old guard, before the OS can recycle any address.
fn reclaim(epoch: u64) {
    let mut live = LIVE.lock().unwrap();
    assert_eq!(curse::stats().live_blocks, live.len());
    assert_eq!(curse::stats().live_points, 2 * live.len());
    assert!(live.len() <= BUDGET / BYTES);
    PEAK_BLOCKS.fetch_max(live.len(), Relaxed);
    for &(host, rip) in live.iter() {
        verify(host, rip);
    }
    curse::reclaim_before_epoch(epoch);
    assert_eq!(curse::stats().live_blocks, 0);
    assert_eq!(curse::stats().live_points, 0);
    for (host, _) in live.drain(..) {
        assert_eq!(lookup_host_pc(host + 8), None);
        assert_eq!(lookup_host_pc(host + BYTES - 1), None);
    }
}

fn compile(i: usize) {
    let rip = 0x10000 + i as u64 * 16;
    let mut code = [0u32; BYTES / 4];
    #[cfg(target_arch = "x86_64")]
    {
        code[0] = 0xb8 | (i as u32) << 8; // mov eax, i
        code[1] = 0xc300; // ret
    }
    #[cfg(target_arch = "aarch64")]
    {
        code[0] = 0x52800000 | (i as u32) << 5; // movz w0, i
        code[1] = 0xd65f03c0; // ret
    }
    let (guard, ticket, host) = loop {
        let guard = ward::enter_jit();
        let ticket = ward::lookup(rip).unwrap_err();
        match ward::try_emit(&code) {
            Ok(host) => break (guard, ticket, host),
            Err(ward::EmitError::Retry) => (),
            Err(err) => panic!("unexpected emission failure: {err:?}"),
        }
        drop(guard);
        thread::yield_now();
    };
    let points = [
        UnwindEntry {
            host_offset: 8,
            guest_rip: rip,
            guest_len: 5,
        },
        UnwindEntry {
            host_offset: 16,
            guest_rip: rip + 5,
            guest_len: 1,
        },
    ];
    assert!(curse::register_block_with_epoch(
        host,
        BYTES,
        rip,
        guard.epoch(),
        &points
    ));
    LIVE.lock().unwrap().push((host, rip));
    SAMPLE.store(host + 16, Relaxed);
    let entry = CompiledEntry {
        guest_rip: rip,
        guest_len: 6,
        instructions: 2,
        host_start: host,
        host_len: BYTES,
    };
    // Another compiler can trigger retirement before we publish. Its reset
    // invalidates our ticket, but the guard still protects code and metadata.
    if !ward::publish(entry, ticket) {
        assert_ne!(guard.epoch(), ward::current_epoch());
    }
    verify(host, rip);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe {
        let f: unsafe extern "C" fn() -> u32 = core::mem::transmute(host);
        assert_eq!(f(), i as u32);
    }
    let stats = ward::stats();
    assert!(stats.total_mapped_bytes <= BUDGET);
    assert!(stats.live_entries <= BUDGET / BYTES);
    assert!(stats.live_code_bytes <= BUDGET);
    PEAK_MAPPED.fetch_max(stats.total_mapped_bytes, Relaxed);
}

#[test]
fn sustained_quiescent_reclamation() {
    ward::on_epoch_reset(reclaim);
    ward::set_budget_bytes(BUDGET);
    assert!(!curse::register_block(0, 0, 0, &[]));
    let start = Barrier::new(THREADS + 1);
    let done = AtomicBool::new(false);
    let queries = thread::scope(|scope| {
        let reader = scope.spawn(|| {
            start.wait();
            let mut hits = 0;
            while !done.load(Relaxed) {
                // No execution pin: race snapshot swaps, removal and reuse.
                // The sample may name any incarnation or a reclaimed address.
                if let Some((rip, len)) = lookup_host_pc(SAMPLE.load(Relaxed)) {
                    assert_eq!(rip & 15, 5);
                    assert_eq!(len, 1);
                    hits += 1;
                }
                thread::yield_now();
            }
            hits
        });
        let workers: Vec<_> = (0..THREADS)
            .map(|id| {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    for i in (id..TOTAL).step_by(THREADS) {
                        compile(i);
                    }
                })
            })
            .collect();
        let results: Vec<_> = workers.into_iter().map(|w| w.join()).collect();
        done.store(true, Relaxed);
        assert!(results.into_iter().all(|r| r.is_ok()));
        reader.join().unwrap()
    });
    assert!(queries > 0);
    let pressure = ward::stats();
    assert!(pressure.reclaimed_slabs > 0 && pressure.reclaimed_blocks > 0);
    assert!(curse::stats().reclaimed_blocks > 0);
    assert_eq!(PEAK_MAPPED.load(Relaxed), BUDGET);
    assert_eq!(
        PEAK_BLOCKS.load(Relaxed),
        (((1 << 20) - 16) / BYTES) * (BUDGET >> 20)
    );
    ward::flush_and_reclaim();
    let final_stats = ward::stats();
    assert_eq!(final_stats.total_mapped_bytes, 0);
    assert_eq!(final_stats.live_entries, 0);
    assert_eq!(curse::stats().reclaimed_blocks, TOTAL);
    println!(
        "cycled={TOTAL} peak_mapped={}/{} peak_unwind={} concurrent_hits={queries} pressure={pressure:?} final={final_stats:?} curse={:?}",
        PEAK_MAPPED.load(Relaxed),
        BUDGET,
        PEAK_BLOCKS.load(Relaxed),
        curse::stats()
    );
}
