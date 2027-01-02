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
    assert_eq!(word(target.host_start) & 0xfc00_0000, 0x1400_0000);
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
    assert_eq!(word(fresh.host_start) & 0xfc00_0000, 0x1400_0000);
    assert_ne!(guard.epoch(), current_epoch());
    drop(guard);
    assert_eq!(stats().total_mapped_bytes, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn split_emit_prepend_nop_rebases_branches_links_and_alts() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    let guard = enter_jit();
    let nop = 0xd503201f;
    // Hot: word 0 = `b +2` (points to cold word 0, index 2), word 1 = RET
    // Cold: word 2 = `nop`, word 3 = `b -2` (points back to hot word 1, index 1)
    let code = [0x1400_0002, RET, nop, 0x17ff_fffe];
    let cold_offset = 8; // 2 hot words (before prepend_nop)
    // Callers add +4 to offsets when prepend_nop=true: hot link at +4, cold alt gate at +12 -> hot +8
    let mut links = [(4u32, 0x2000u64)];
    let mut alts = [(0x1004u64, 12u32, 8u32)];
    let (hot_start, hot_len, cold_start, cold_len) =
        try_emit_split_unflushed(&code, cold_offset, &mut links, &mut alts, true).unwrap();
    assert_eq!(hot_len, 12); // prepended NOP + 2 hot words
    assert_eq!(cold_len, 8);
    assert!(cold_start > hot_start + hot_len);
    let word = |pc| unsafe { (pc as *const u32).read() };
    assert_eq!(word(hot_start), nop);
    // Hot branch at hot_start + 4 should now jump directly to cold_start!
    let expected_fwd = branch(hot_start + 4, cold_start).unwrap();
    assert_eq!(word(hot_start + 4), expected_fwd);
    // Cold branch at cold_start + 4 should jump directly back to hot_start + 8!
    let expected_back = branch(cold_start + 4, hot_start + 8).unwrap();
    assert_eq!(word(cold_start + 4), expected_back);
    // Hot link stayed at offset +4; cold alt gate rebased to cold_start!
    assert_eq!(links[0].0, 4);
    assert_eq!(hot_start + alts[0].1 as usize, cold_start);
    assert_eq!(alts[0].2, 8);
    drop(guard);
    flush_and_reclaim();
    assert_eq!(stats().total_mapped_bytes, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn slab_chunk_hole_reuse_and_compact_metadata() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    let guard = enter_jit();
    // Fill most of chunk 0 (~24 KiB), open chunk 1 with a 30 KiB block (leaving < 4 KiB in chunk 1),
    // then verify a 4 KiB block packs back into chunk 0's leftover hole instead of opening chunk 2.
    let big24 = vec![RET; 6000]; // 24,000 B
    let big30 = vec![RET; 7500]; // 30,000 B
    let med4 = vec![RET; 1000]; // 4,000 B
    let a0 = emit(&big24).unwrap();
    let a1 = emit(&big30).unwrap();
    let a2 = emit(&med4).unwrap();
    let chunk0_base = a0 - SLAB_REVOKE_BYTES;
    assert_eq!(a1, chunk0_base + CHUNK);
    assert!(a2 >= chunk0_base && a2 < chunk0_base + CHUNK);
    // Also verify non-canonical 64-bit target RIPs and high-page invalidation work through compact Edge/PageNode.
    let weird_rip = 0x1234_5678_9abc_def0u64;
    let ticket = lookup(weird_rip).unwrap_err();
    let stub = 0xd280_0006u32;
    let src_host = emit(&[0xd503201f, stub]).unwrap();
    let src_entry = CompiledEntry {
        guest_rip: 0x4000,
        guest_len: 4,
        instructions: 1,
        host_start: src_host,
        host_len: 8,
    };
    assert!(unsafe { publish_v2(src_entry, ticket, vec![], &[(4, weird_rip)], true) });
    let dst_host = emit(&[0xd503201f, RET]).unwrap();
    let dst_entry = CompiledEntry {
        guest_rip: weird_rip,
        guest_len: 4,
        instructions: 1,
        host_start: dst_host,
        host_len: 8,
    };
    assert!(unsafe { publish_v2(dst_entry, lookup(weird_rip).unwrap_err(), vec![], &[], true) });
    let word = |pc| unsafe { (pc as *const u32).read() };
    assert_eq!(word(src_host + 4), branch(src_host + 4, dst_host + 4).unwrap());
    invalidate_range(weird_rip, 4);
    assert!(lookup(weird_rip).is_err());
    assert_eq!(word(src_host + 4), stub);
    drop(guard);
    flush_and_reclaim();
    assert_eq!(stats().total_mapped_bytes, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn shared_range_arena_alt_entries_and_overflow_pad_gates() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    let guard = enter_jit();
    let nop = 0xd503201f;
    // 10-word trace: [0]=primary gate, [1]=primary direct, [2]=pad_gate0, [3]=pad_gate1,
    // [4]=pad_gate2, [5]=alt0 gate, [6]=alt0 direct, [7]=alt1 gate, [8]=alt1 direct, [9]=RET
    let body = [nop, nop, nop, nop, nop, nop, nop, nop, nop, RET];
    let host = emit(&body).unwrap();
    let entry = CompiledEntry {
        guest_rip: 0x10000,
        guest_len: 8,
        instructions: 4,
        host_start: host,
        host_len: body.len() * 4,
    };
    let ticket = lookup(0x10000).unwrap_err();
    let ranges = [(0x10000u64, 8usize), (0x20000u64, 16usize)];
    let alts = [
        (0u64, 8u32, u32::MAX),   // pad_gate0 (inline)
        (0u64, 12u32, u32::MAX),  // overflow pad_gate1 (range_arena)
        (0u64, 16u32, u32::MAX),  // overflow pad_gate2 (range_arena)
        (0x20000u64, 20u32, 24u32), // alt0
        (0x20008u64, 28u32, 32u32), // alt1
    ];
    assert!(unsafe { publish_v2_multi(entry, ticket, ranges.to_vec(), &[], &alts, true) });
    assert!(lookup(0x10000).is_ok());
    assert!(lookup(0x20000).is_ok());
    assert!(lookup(0x20008).is_ok());
    let word = |pc| unsafe { (pc as *const u32).read() };
    // All gates start as NOP.
    for off in [0usize, 8, 12, 16, 20, 28] {
        assert_eq!(word(host + off), nop);
    }
    // Invalidating secondary range 0x20000..0x20010 must invalidate primary + both alts AND
    // revoke primary gate, pad_gate0, overflow pad_gate1/2, and both alt gates!
    invalidate_range(0x20000, 16);
    assert!(lookup(0x10000).is_err());
    assert!(lookup(0x20000).is_err());
    assert!(lookup(0x20008).is_err());
    for off in [0usize, 8, 12, 16, 20, 28] {
        assert_ne!(word(host + off), nop, "gate at +{off} was not revoked");
    }
    drop(guard);
    flush_and_reclaim();
    assert_eq!(stats().total_mapped_bytes, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn pic_1_to_3_way_upgrade_smc_unlink_relink_and_megamorphic_freeze() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    let guard = enter_jit();
    let base_stats = pic_stats();
    let word = |pc: usize| unsafe { (pc as *const u32).read() };
    let decode_b_dest = |pc: usize, w: u32| -> usize {
        assert_eq!(w & 0x7c00_0000, 0x1400_0000, "expected B/BL at {pc:#x}");
        let imm = ((w as i32) << 6) >> 6;
        pc.wrapping_add_signed((imm as isize) * 4)
    };

    // Caller block: [0]=NOP gate, [1]=pic gate (b train_pc), [2]=ibc, [3]=ret_pad, [4]=train_pc.
    let caller_rip = 0x50000u64;
    let caller_body = [NOP, 0x1400_0003u32, RET, RET, 0x1000_0009u32];
    let caller_host = emit(&caller_body).unwrap();
    let caller_entry = CompiledEntry {
        guest_rip: caller_rip,
        guest_len: 8,
        instructions: 2,
        host_start: caller_host,
        host_len: caller_body.len() * 4,
    };
    let caller_ticket = lookup(caller_rip).unwrap_err();
    assert!(unsafe { publish_v2(caller_entry, caller_ticket, vec![], &[], true) });

    let mut sites = [PicSite {
        gate_off: 4,
        ibc_off: 8,
        ret_pad_off: 12,
        train_off: 16,
        treg: 8,
        is_call: true,
    }];
    // Verify rebase_pic_sites shifts cold offsets while preserving hot offsets.
    let mut rebased = sites;
    rebase_pic_sites(&mut rebased, 16, caller_host + 0x100, caller_host);
    assert_eq!(rebased[0].gate_off, 4);
    assert_eq!(rebased[0].ibc_off, 8);
    assert_eq!(rebased[0].ret_pad_off, 12);
    assert_eq!(rebased[0].train_off, 0x100);
    sites[0].train_off = 16;

    unsafe { register_pic_sites(caller_rip, caller_host, guard.epoch(), &sites) };
    let gate_pc = caller_host + 4;
    let train_pc = caller_host + 16;

    let publish_target = |rip: u64| -> usize {
        let host = emit(&[NOP, RET]).unwrap();
        let entry = CompiledEntry {
            guest_rip: rip,
            guest_len: 4,
            instructions: 1,
            host_start: host,
            host_len: 8,
        };
        let ticket = lookup(rip).unwrap_err();
        assert!(unsafe { publish_v2(entry, ticket, vec![], &[], true) });
        host
    };
    let t1 = 0x60000u64;
    let t2 = 0x60100u64;
    let t3 = 0x60200u64;
    let t4 = 0x60300u64;
    let t1_host = publish_target(t1);
    let _t2_host = publish_target(t2);
    let _t3_host = publish_target(t3);
    let _t4_host = publish_target(t4);

    // Stub emitter: 1 word per target (`bl +1`, original = `0x9400_0001`) + trailing `RET`.
    let fake_stub =
        |_stub_pc: usize, _ibc: usize, _pad: usize, _tr: usize, _r: u8, _c: bool, tgts: &[u64]| {
            let mut words = Vec::with_capacity(tgts.len() + 1);
            let mut edges = Vec::with_capacity(tgts.len());
            for (i, &tgt) in tgts.iter().enumerate() {
                edges.push(((i * 4) as u32, tgt));
                words.push(0x9400_0001u32);
            }
            words.push(RET);
            Some((words, edges))
        };

    // 1-way install
    assert_eq!(
        pic_observe_target(train_pc, t1, |w, _| (w + 1) * 4, fake_stub),
        PicAction::Installed(1)
    );
    let stub1_pc = decode_b_dest(gate_pc, word(gate_pc));
    assert_eq!(decode_b_dest(stub1_pc, word(stub1_pc)), t1_host + 4);

    // Duplicate target observation is a benign no-op (does not freeze).
    assert_eq!(
        pic_observe_target(train_pc, t1, |w, _| (w + 1) * 4, fake_stub),
        PicAction::Ignored
    );

    // SMC invalidation of t1 unlinks stub1's edge back to original `0x9400_0001`,
    // and republishing t1 automatically relinks it to the new host target.
    invalidate_range(t1, 4);
    assert_eq!(word(stub1_pc), 0x9400_0001u32);
    let t1_host_new = publish_target(t1);
    assert_ne!(t1_host_new, t1_host);
    assert_eq!(decode_b_dest(stub1_pc, word(stub1_pc)), t1_host_new + 4);

    // 2-way & 3-way upgrades
    assert_eq!(
        pic_observe_target(train_pc, t2, |w, _| (w + 1) * 4, fake_stub),
        PicAction::Installed(2)
    );
    let stub2_pc = decode_b_dest(gate_pc, word(gate_pc));
    assert_ne!(stub2_pc, stub1_pc);
    assert_eq!(
        pic_observe_target(train_pc, t3, |w, _| (w + 1) * 4, fake_stub),
        PicAction::Installed(3)
    );
    let stub3_pc = decode_b_dest(gate_pc, word(gate_pc));
    assert_ne!(stub3_pc, stub2_pc);

    // 4th distinct target freezes gate_pc permanently to NOP.
    assert_eq!(
        pic_observe_target(train_pc, t4, |w, _| (w + 1) * 4, fake_stub),
        PicAction::Frozen
    );
    assert_eq!(word(gate_pc), NOP);
    assert_eq!(
        pic_observe_target(train_pc, t4, |w, _| (w + 1) * 4, fake_stub),
        PicAction::Ignored
    );

    let after = pic_stats();
    assert_eq!(after.sites_registered - base_stats.sites_registered, 1);
    assert_eq!(after.installs_1way - base_stats.installs_1way, 1);
    assert_eq!(after.installs_2way - base_stats.installs_2way, 1);
    assert_eq!(after.installs_3way - base_stats.installs_3way, 1);
    assert_eq!(after.megamorphic_frozen - base_stats.megamorphic_frozen, 1);

    // Stale-caller guard: invalidating caller freezes gate to NOP without installing a stub.
    let caller2_rip = 0x51000u64;
    let caller2_host = emit(&caller_body).unwrap();
    let c2_ticket = lookup(caller2_rip).unwrap_err();
    assert!(unsafe {
        publish_v2(
            CompiledEntry {
                guest_rip: caller2_rip,
                guest_len: 8,
                instructions: 2,
                host_start: caller2_host,
                host_len: caller_body.len() * 4,
            },
            c2_ticket,
            vec![],
            &[],
            true,
        )
    });
    unsafe { register_pic_sites(caller2_rip, caller2_host, guard.epoch(), &sites) };
    invalidate_range(caller2_rip, 8);
    assert_eq!(
        pic_observe_target(caller2_host + 16, t1, |w, _| (w + 1) * 4, fake_stub),
        PicAction::Ignored
    );
    assert_eq!(word(caller2_host + 4), NOP);

    drop(guard);
    flush_and_reclaim();
    assert_eq!(stats().total_mapped_bytes, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn pic_pool_exhaustion_freezes_gates_and_invalid_sites_rejected() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    let guard = enter_jit();
    let word = |pc: usize| unsafe { (pc as *const u32).read() };

    let caller_rip = 0x70000u64;
    let caller_body = [NOP, 0x1400_0003u32, RET, RET, 0x1000_0009u32];
    let caller_host = emit(&caller_body).unwrap();
    let ticket = lookup(caller_rip).unwrap_err();
    assert!(unsafe {
        publish_v2(
            CompiledEntry {
                guest_rip: caller_rip,
                guest_len: 8,
                instructions: 2,
                host_start: caller_host,
                host_len: caller_body.len() * 4,
            },
            ticket,
            vec![],
            &[],
            true,
        )
    });

    // Invalid PicSite descriptors must be ignored without touching code or stats.
    let before = pic_stats();
    let invalid_sites = [
        PicSite { gate_off: 5, ibc_off: 8, ret_pad_off: 12, train_off: 16, treg: 8, is_call: true },
        PicSite { gate_off: 0, ibc_off: 8, ret_pad_off: 12, train_off: 16, treg: 8, is_call: true }, // NOP, not B
        PicSite { gate_off: 4, ibc_off: 8, ret_pad_off: 12, train_off: 16, treg: 8, is_call: false }, // JMP with ret_pad_off != 0
        PicSite { gate_off: 20, ibc_off: 8, ret_pad_off: 0, train_off: 16, treg: 8, is_call: false }, // OOB gate_off
    ];
    unsafe { register_pic_sites(caller_rip, caller_host, guard.epoch(), &invalid_sites) };
    assert_eq!(pic_stats().sites_registered, before.sites_registered);
    assert_eq!(word(caller_host + 4), 0x1400_0003u32);

    // Exhaust pic_entries pool -> register_pic_sites must neutralize gate_pc to NOP.
    let valid_site = [PicSite {
        gate_off: 4,
        ibc_off: 8,
        ret_pad_off: 12,
        train_off: 16,
        treg: 8,
        is_call: true,
    }];
    let saved_pic = CACHE.with(|t| {
        let s = (t.pic_entries.num_chunks, t.pic_entries.bump, t.pic_entries.free_count);
        t.pic_entries.num_chunks = POOL_MAX_CHUNKS;
        t.pic_entries.bump = (POOL_MAX_CHUNKS << 8) as u32;
        t.pic_entries.free_count = 0;
        s
    });
    unsafe { register_pic_sites(caller_rip, caller_host, guard.epoch(), &valid_site) };
    CACHE.with(|t| {
        t.pic_entries.num_chunks = saved_pic.0;
        t.pic_entries.bump = saved_pic.1;
        t.pic_entries.free_count = saved_pic.2;
    });
    assert_eq!(word(caller_host + 4), NOP);

    // Exhaust edges pool during pic_observe_target -> must freeze gate_pc to NOP.
    let caller2_rip = 0x71000u64;
    let caller2_host = emit(&caller_body).unwrap();
    let ticket2 = lookup(caller2_rip).unwrap_err();
    assert!(unsafe {
        publish_v2(
            CompiledEntry {
                guest_rip: caller2_rip,
                guest_len: 8,
                instructions: 2,
                host_start: caller2_host,
                host_len: caller_body.len() * 4,
            },
            ticket2,
            vec![],
            &[],
            true,
        )
    });
    unsafe { register_pic_sites(caller2_rip, caller2_host, guard.epoch(), &valid_site) };
    let tgt_rip = 0x72000u64;
    let tgt_host = emit(&[NOP, RET]).unwrap();
    let tgt_ticket = lookup(tgt_rip).unwrap_err();
    assert!(unsafe {
        publish_v2(
            CompiledEntry {
                guest_rip: tgt_rip,
                guest_len: 4,
                instructions: 1,
                host_start: tgt_host,
                host_len: 8,
            },
            tgt_ticket,
            vec![],
            &[],
            true,
        )
    });
    let saved_edges = CACHE.with(|t| {
        let s = (t.edges.num_chunks, t.edges.bump, t.edges.free_count);
        t.edges.num_chunks = POOL_MAX_CHUNKS;
        t.edges.bump = (POOL_MAX_CHUNKS << 10) as u32;
        t.edges.free_count = 0;
        s
    });
    let act = pic_observe_target(
        caller2_host + 16,
        tgt_rip,
        |w, _| (w + 1) * 4,
        |_, _, _, _, _, _, tgts| Some((vec![0x9400_0001u32, RET], vec![(0, tgts[0])])),
    );
    CACHE.with(|t| {
        t.edges.num_chunks = saved_edges.0;
        t.edges.bump = saved_edges.1;
        t.edges.free_count = saved_edges.2;
    });
    assert_eq!(act, PicAction::Frozen);
    assert_eq!(word(caller2_host + 4), NOP);

    drop(guard);
    flush_and_reclaim();
    assert_eq!(stats().total_mapped_bytes, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn alt_entries_skip_page_nodes_and_revoke_across_smc_large_and_replace() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    let guard = enter_jit();
    let word = |pc: usize| unsafe { (pc as *const u32).read() };

    let body = [NOP, NOP, NOP, NOP, NOP, NOP, NOP, RET];
    let host = emit(&body).unwrap();
    let primary = 0x80000u64;
    let alt1 = 0x80020u64;
    let alt2 = 0x81000u64;
    let alt3 = 0x81040u64;
    let ranges = vec![(primary, 64), (alt2, 96)];
    let alts = [
        (alt1, 8u32, 12u32),
        (alt2, 16u32, 20u32),
        (alt3, 24u32, 28u32),
    ];

    let pages_before = CACHE.with(|t| t.pages.bump);
    let ticket = lookup(primary).unwrap_err();
    assert!(unsafe {
        publish_v2_multi(
            CompiledEntry {
                guest_rip: primary,
                guest_len: 64,
                instructions: 8,
                host_start: host,
                host_len: body.len() * 4,
            },
            ticket,
            ranges.clone(),
            &[],
            &alts,
            true,
        )
    });
    let pages_after = CACHE.with(|t| t.pages.bump);
    assert_eq!(
        pages_after - pages_before,
        2,
        "alt entries must not allocate duplicate PageNodes"
    );
    assert_eq!(stats().live_entries, 4);
    assert!(lookup(alt1).is_ok());
    assert!(lookup(alt2).is_ok());
    assert!(lookup(alt3).is_ok());

    // Link a caller edge to alt2 so we verify remove_alt_entries_of unlinks incoming edges.
    let caller_rip = 0xa0000u64;
    let caller_body = [NOP, 0x1400_0001u32, RET];
    let caller_host = emit(&caller_body).unwrap();
    let caller_ticket = lookup(caller_rip).unwrap_err();
    assert!(unsafe {
        publish_v2(
            CompiledEntry {
                guest_rip: caller_rip,
                guest_len: 8,
                instructions: 2,
                host_start: caller_host,
                host_len: caller_body.len() * 4,
            },
            caller_ticket,
            vec![],
            &[(4, alt2)],
            true,
        )
    });
    assert_ne!(word(caller_host + 4), 0x1400_0001u32);

    // Page-indexed SMC on page 2 revokes primary + all 3 alts and unlinks caller edge.
    invalidate_range(alt2 + 8, 1);
    assert!(lookup(primary).is_err());
    assert!(lookup(alt1).is_err());
    assert!(lookup(alt2).is_err());
    assert!(lookup(alt3).is_err());
    assert_eq!(word(caller_host + 4), 0x1400_0001u32);
    assert_eq!(stats().live_entries, 1);

    // Large-range (> 64 KiB) invalidation revokes primary and all alts cleanly.
    let host2 = emit(&body).unwrap();
    let t2 = lookup(primary).unwrap_err();
    assert!(unsafe {
        publish_v2_multi(
            CompiledEntry {
                guest_rip: primary,
                guest_len: 64,
                instructions: 8,
                host_start: host2,
                host_len: body.len() * 4,
            },
            t2,
            ranges,
            &[],
            &alts,
            true,
        )
    });
    invalidate_range(0x78000, 128 * 1024);
    assert!(lookup(primary).is_err());
    assert!(lookup(alt1).is_err());
    assert!(lookup(alt2).is_err());
    assert!(lookup(alt3).is_err());
    assert_eq!(stats().live_entries, 1);

    // Promoting an alt entry into a new persistent primary must NOT disturb sibling alt entries,
    // and replacing a persistent primary with a non-persistent block must revoke prior alts.
    let p_a = 0x90000u64;
    let a_alt1 = 0x90020u64;
    let a_alt2 = 0x90040u64;
    let h_a1 = emit(&body).unwrap();
    assert!(unsafe {
        publish_v2_multi(
            CompiledEntry {
                guest_rip: p_a,
                guest_len: 128,
                instructions: 6,
                host_start: h_a1,
                host_len: body.len() * 4,
            },
            lookup(p_a).unwrap_err(),
            vec![(p_a, 128)],
            &[],
            &[(a_alt1, 8, 12), (a_alt2, 16, 20)],
            true,
        )
    });
    assert!(lookup(a_alt1).is_ok());
    assert!(lookup(a_alt2).is_ok());

    // Promote a_alt1 into an independent persistent primary trace; sibling a_alt2 must stay alive.
    let h_promoted = emit(&body).unwrap();
    assert!(unsafe {
        publish_v2(
            CompiledEntry {
                guest_rip: a_alt1,
                guest_len: 16,
                instructions: 2,
                host_start: h_promoted,
                host_len: body.len() * 4,
            },
            lookup(0x99994).unwrap_err(),
            vec![],
            &[],
            true,
        )
    });
    assert!(lookup(a_alt2).is_ok());
    // Replacing p_a with a non-persistent block revokes p_a's remaining alt (a_alt2),
    // leaving promoted a_alt1 intact.
    let h_a2 = emit(&body).unwrap();
    assert!(unsafe {
        publish_inner(
            CompiledEntry {
                guest_rip: p_a,
                guest_len: 16,
                instructions: 2,
                host_start: h_a2,
                host_len: body.len() * 4,
            },
            lookup(0x99998).unwrap_err(),
            &[],
            &[],
            &[],
            false,
            false,
            &[],
        )
    });
    assert!(
        lookup(a_alt2).is_err(),
        "prior alt entry must be revoked when primary is replaced"
    );
    assert_eq!(lookup(p_a).unwrap().host_start, h_a2);
    assert_eq!(lookup(a_alt1).unwrap().host_start, h_promoted);

    drop(guard);
    flush_and_reclaim();
    assert_eq!(stats().total_mapped_bytes, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn oversize_slab_v2_revokes_to_revoke_stub_not_bare_ret() {
    let _serial = SERIAL.lock().unwrap();
    flush_and_reclaim();
    let guard = enter_jit();
    let nop = 0xd503201f;
    // Allocate a block larger than SLAB so it takes the oversize-slab path.
    let n_words = SLAB / 4 + 64;
    let mut body = vec![nop; n_words];
    body[n_words - 1] = RET;
    let host = emit(&body).unwrap();
    let rip = 0x9_0000u64;
    let ticket = lookup(rip).unwrap_err();
    let entry = CompiledEntry {
        guest_rip: rip,
        guest_len: 16,
        instructions: 4,
        host_start: host,
        host_len: body.len() * 4,
    };
    assert!(unsafe { publish_v2(entry, ticket, vec![], &[], true) });
    assert_eq!(unsafe { (host as *const u32).read() }, nop);
    // Invalidation MUST revoke the entry gate to a B targeting REVOKE_STUB (never bare RET!).
    invalidate_range(rip, 16);
    assert!(lookup(rip).is_err());
    let revoked = unsafe { (host as *const u32).read() };
    assert_ne!(revoked, nop, "oversize slab gate was not revoked");
    assert_ne!(
        revoked, RET,
        "oversize slab v2 gate must never revoke to bare RET (would corrupt caller LR/RAS)"
    );
    assert_eq!(
        revoked & 0xfc00_0000,
        0x1400_0000,
        "oversize slab v2 gate must revoke to unconditional B to REVOKE_STUB, got {revoked:#010x}"
    );
    drop(guard);
    flush_and_reclaim();
    assert_eq!(stats().total_mapped_bytes, 0);
}
