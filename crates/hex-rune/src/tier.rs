//! Lightweight lock-free Tier-1 -> Tier-2 promotion state (`HEX_TIERED=1`).
//!
//! Cold x86-64 blocks compile with the fast single-block Tier-1 baseline compiler and
//! decrement a per-entry 32-bit countdown counter. When a block reaches `<= 0` visits,
//! it exits with `ExitKind::TierPromote`, marks its guest RIP promoted in the lock-free
//! open-addressed set, invalidates the Tier-1 code in `hex-ward`, and recompiles once
//! at full Tier-2 (multi-block trace fusion, cross-edge dead-flags, loop passes, PIC).
//!
//! All storage is allocated lazily on first use only when `HEX_TIERED=1` so default
//! single-tier execution incurs zero memory overhead.

use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use core::sync::atomic::{
    AtomicI32, AtomicPtr, AtomicU64, AtomicUsize,
    Ordering::{AcqRel, Acquire, Relaxed},
};

const COUNTER_SLOTS: usize = 65_536;
const PROMOTED_SLOTS: usize = 65_536; // power of two

struct TierTable {
    counters: [AtomicI32; COUNTER_SLOTS],
    promoted: [AtomicU64; PROMOTED_SLOTS],
    next_counter: AtomicUsize,
    tier1_compiled: AtomicU64,
    tier2_promoted: AtomicU64,
}

static TABLE: AtomicPtr<TierTable> = AtomicPtr::new(core::ptr::null_mut());

fn table() -> &'static TierTable {
    let p = TABLE.load(Acquire);
    if !p.is_null() {
        return unsafe { &*p };
    }
    let layout = Layout::new::<TierTable>();
    let fresh = unsafe { alloc_zeroed(layout) as *mut TierTable };
    assert!(!fresh.is_null(), "tier promotion table allocation failed");
    match TABLE.compare_exchange(core::ptr::null_mut(), fresh, AcqRel, Acquire) {
        Ok(_) => unsafe { &*fresh },
        Err(existing) => {
            unsafe { dealloc(fresh.cast::<u8>(), layout) };
            unsafe { &*existing }
        }
    }
}

#[inline]
fn hash_rip(rip: u64) -> usize {
    let mut x = rip.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x ^= x >> 32;
    (x as usize) & (PROMOTED_SLOTS - 1)
}

/// Returns `true` if `rip` has already been promoted to Tier-2.
pub fn is_promoted(rip: u64) -> bool {
    if rip == 0 {
        return true;
    }
    let p = TABLE.load(Acquire);
    if p.is_null() {
        return false;
    }
    let t = unsafe { &*p };
    let mut idx = hash_rip(rip);
    for _ in 0..32 {
        let cur = t.promoted[idx].load(Acquire);
        if cur == rip {
            return true;
        }
        if cur == 0 {
            return false;
        }
        idx = (idx + 1) & (PROMOTED_SLOTS - 1);
    }
    // Fail-safe to Tier-2 if the 32-slot probe window is saturated, preventing
    // any infinite Tier-1 compile -> TierPromote -> invalidate storm.
    true
}

/// Mark `rip` promoted to Tier-2 (idempotent). Returns `true` if newly marked.
pub fn mark_promoted(rip: u64) -> bool {
    if rip == 0 {
        return false;
    }
    let t = table();
    let mut idx = hash_rip(rip);
    for _ in 0..32 {
        let cur = t.promoted[idx].load(Acquire);
        if cur == rip {
            return false;
        }
        if cur == 0 {
            match t.promoted[idx].compare_exchange(0, rip, AcqRel, Acquire) {
                Ok(_) => {
                    t.tier2_promoted.fetch_add(1, Relaxed);
                    return true;
                }
                Err(existing) if existing == rip => return false,
                Err(_) => {}
            }
        }
        idx = (idx + 1) & (PROMOTED_SLOTS - 1);
    }
    // Table probe window saturated: fall back cleanly without hanging.
    t.tier2_promoted.fetch_add(1, Relaxed);
    true
}

/// Allocate a stable process-lifetime 32-bit countdown counter address for a Tier-1 block.
/// Returns `None` if counter capacity is exhausted (caller compiles directly at Tier-2).
pub fn alloc_counter(threshold: i32) -> Option<u64> {
    let t = table();
    if t.next_counter.load(Relaxed) >= COUNTER_SLOTS {
        return None;
    }
    let k = t.next_counter.fetch_add(1, Relaxed);
    if k >= COUNTER_SLOTS {
        return None;
    }
    t.counters[k].store(threshold.max(1), Relaxed);
    t.tier1_compiled.fetch_add(1, Relaxed);
    Some(t.counters[k].as_ptr() as u64)
}

/// Returns `(tier1_compiled, tier2_promoted)` counters for `HEX_PROFILE=1` diagnostics.
pub fn stats() -> (u64, u64) {
    let p = TABLE.load(Acquire);
    if p.is_null() {
        return (0, 0);
    }
    let t = unsafe { &*p };
    (
        t.tier1_compiled.load(Relaxed),
        t.tier2_promoted.load(Relaxed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_promotion_tracks_counters_and_idempotent_rips() {
        let rip_a = 0x1_4000_1234u64;
        let rip_b = 0x1_4000_5678u64;
        assert!(!is_promoted(rip_a));
        assert!(!is_promoted(rip_b));
        let ptr = alloc_counter(64).expect("counter slot");
        assert_ne!(ptr, 0);
        assert_eq!(unsafe { *(ptr as *const i32) }, 64);
        assert!(mark_promoted(rip_a));
        assert!(!mark_promoted(rip_a));
        assert!(is_promoted(rip_a));
        assert!(!is_promoted(rip_b));
        let (t1, t2) = stats();
        assert!(t1 >= 1);
        assert!(t2 >= 1);
    }

    #[test]
    fn saturated_probe_window_fails_safe_to_tier2() {
        // Fill all 32 slots in the probe window of `victim` with distinct non-zero RIPs.
        let victim = 0x1_5000_0000u64;
        let base_slot = hash_rip(victim);
        let t = table();
        let mut saved = [0u64; 32];
        for i in 0..32usize {
            let slot = (base_slot + i) & (PROMOTED_SLOTS - 1);
            saved[i] = t.promoted[slot].swap(0xdead_0000_0001u64 + i as u64, AcqRel);
        }
        let result = is_promoted(victim);
        for i in 0..32usize {
            let slot = (base_slot + i) & (PROMOTED_SLOTS - 1);
            t.promoted[slot].store(saved[i], core::sync::atomic::Ordering::Release);
        }
        assert!(result, "saturated probe window must fail-safe to Tier-2 (is_promoted == true)");
    }
}
