extern crate std;
use std::sync::Mutex;
static SERIAL: Mutex<()> = Mutex::new(());

use super::*;
#[test]
fn overlap_and_racing_publication() {
    let _serial = SERIAL.lock().unwrap();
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
    let _serial = SERIAL.lock().unwrap();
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

#[test]
fn l1_replacement_smc_and_reset() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    let mut l1 = ThreadCache::new();
    let mut entry = CompiledEntry {
        guest_rip: 0x1000,
        guest_len: 6,
        instructions: 2,
        host_start: 64,
        host_len: 16,
    };
    let rip = entry.guest_rip;
    let ticket = l1.lookup_fast(rip).unwrap_err();
    assert!(publish(entry, ticket));
    assert_eq!(l1.lookup_fast(rip), Ok(entry));
    assert_eq!(l1.lookup_fast(rip), Ok(entry));
    entry.host_start += 16;
    assert!(publish(entry, ticket));
    assert_eq!(l1.lookup_fast(rip), Ok(entry));
    invalidate_range(rip + 5, 1);
    assert!(l1.lookup_fast(rip).is_err());
    assert_eq!(stats().live_entries, 0);
    let ticket = lookup(rip).unwrap_err();
    assert!(publish(entry, ticket));
    assert_eq!(l1.lookup_fast(rip), Ok(entry));
    flush_and_reclaim();
    assert!(l1.lookup_fast(rip).is_err());
    assert!(!publish(entry, ticket));
}

#[cfg(target_os = "linux")]
#[test]
fn retirement_waits_only_for_older_guards() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    set_budget_bytes(1); // minimum is one MiB
    let before = stats();
    let guard = enter_jit();
    let address = emit(&[42]).unwrap();
    let ticket = lookup(111).unwrap_err();
    std::thread::spawn(flush_and_reclaim).join().unwrap();
    let newer = enter_jit();
    assert_eq!(newer.epoch(), guard.epoch() + 1);
    assert_eq!(stats().total_mapped_bytes, SLAB);
    assert_eq!(stats().live_code_bytes, 0);
    assert_eq!(try_emit(&[11]), Err(EmitError::Retry));
    assert_eq!(unsafe { (address as *const u32).read() }, 42);
    drop(guard);
    assert_eq!(stats().total_mapped_bytes, 0);
    assert_eq!(stats().reclaimed_slabs, before.reclaimed_slabs + 1);
    assert_ne!(lookup(111).unwrap_err(), ticket);
    assert_eq!(
        try_emit(&alloc::vec![0; SLAB / 4 + 1]),
        Err(EmitError::TooLarge)
    );
    assert!(emit(&alloc::vec![0; SLAB / 4]).is_some());
    assert_eq!(stats().live_code_bytes, SLAB);
    assert!(emit(&[12]).is_none());
    drop(newer);
    assert_eq!(stats().total_mapped_bytes, 0);
    set_budget_bytes(64 * SLAB);
}

#[cfg(target_os = "linux")]
#[test]
fn budget_reduction_retires_large_slab() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    set_budget_bytes(2 * SLAB);
    let guard = enter_jit();
    let large = alloc::vec![123; SLAB / 4 + 1];
    let host = try_emit(&large).unwrap();
    assert_eq!(stats().total_mapped_bytes, 2 * SLAB);
    set_budget_bytes(SLAB);
    assert_eq!(stats().total_mapped_bytes, 2 * SLAB);
    assert_eq!(unsafe { (host as *const u32).read() }, 123);
    drop(guard);
    assert_eq!(stats().total_mapped_bytes, 0);
    assert_eq!(try_emit(&large), Err(EmitError::TooLarge));
    // A quiescent caller can immediately replace a full arena.
    let epoch = current_epoch();
    assert!(emit(&large[1..]).is_some());
    assert!(emit(&[42]).is_some());
    assert_eq!(current_epoch(), epoch + 1);
    assert_eq!(stats().live_code_bytes, 4);
    flush_and_reclaim();
    set_budget_bytes(64 * SLAB);
}

#[test]
fn branch_bounds() {
    assert_eq!(branch(1 << 27, 0), Some(0x16000000));
    assert_eq!(branch(0, (1 << 27) - 4), Some(0x15ffffff));
    assert_eq!(branch(0, 1 << 27), None);
    assert_eq!(branch((1 << 27) + 4, 0), None);
    assert_eq!(branch(0, 2), None);
}

#[cfg(target_os = "linux")]
#[test]
fn chained_trace_secondary_range_and_retirement() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    let guard = enter_jit();
    let entry = |ip| CompiledEntry {
        guest_rip: ip,
        guest_len: 6,
        instructions: 2,
        host_start: emit(&[0xd503201f, RET]).unwrap(),
        host_len: 8,
    };
    let src = entry(100);
    let dest = entry(200);
    let word = |pc| unsafe { (pc as *const u32).read() };
    let ticket = lookup(100).unwrap_err();
    unsafe {
        assert!(publish_trace(src, ticket, vec![], &[(4, 200)], true));
        assert_eq!(word(src.host_start + 4), RET);
        assert!(publish_trace(
            dest,
            ticket,
            vec![(200, 3), (0x8000, 3)],
            &[],
            true
        ));
    }
    assert_eq!(
        word(src.host_start + 4),
        branch(src.host_start + 4, dest.host_start).unwrap()
    );
    invalidate_range(204, 1);
    assert!(lookup(200).is_ok());
    invalidate_range(0x8001, 1);
    assert!(lookup(200).is_err());
    assert_eq!(word(dest.host_start), RET);
    assert_eq!(word(src.host_start + 4), RET);
    flush_and_reclaim();
    assert_eq!(word(src.host_start), RET);
    drop(guard);
    assert_eq!(stats().total_mapped_bytes, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn persistent_edges_restore_exact_stub_across_invalidation_and_retirement() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    let guard = enter_jit();
    let nop = 0xd503201f;
    let stub = 0xd2800006 | (0xabcd << 5);
    let make = |guest_rip| CompiledEntry {
        guest_rip,
        guest_len: 3,
        host_start: emit(&[nop, stub, RET]).unwrap(),
        host_len: 12,
        instructions: 1,
    };
    let src = make(1);
    let site = src.host_start + 4;
    let word = |pc| unsafe { (pc as *const u32).read() };
    let target = make(0xabcd);
    let ticket = lookup(1).unwrap_err();
    unsafe {
        assert!(publish_v2(src, ticket, vec![], &[(4, 0xabcd)], true));
        assert_eq!(word(site), stub);
        assert!(publish_v2(target, ticket, vec![], &[], true));
    }
    assert_eq!(word(site), branch(site, target.host_start + 4).unwrap());
    invalidate_range(0xabce, 1);
    assert_eq!(word(site), stub);
    assert_eq!(word(target.host_start), RET);
    let fresh = make(0xabcd);
    unsafe {
        assert!(!publish_v2(fresh, ticket, vec![], &[], true));
        assert!(publish_v2(
            fresh,
            lookup(0xabcd).unwrap_err(),
            vec![],
            &[],
            true
        ));
    }
    assert_eq!(word(site), branch(site, fresh.host_start + 4).unwrap());
    flush_and_reclaim();
    assert_eq!(word(site), stub);
    assert_eq!(word(fresh.host_start), RET);
    assert_ne!(guard.epoch(), current_epoch());
    drop(guard);
    assert_eq!(stats().total_mapped_bytes, 0);
}
