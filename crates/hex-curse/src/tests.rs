extern crate std;
use std::sync::Mutex;
static SERIAL: Mutex<()> = Mutex::new(());

use super::*;
#[test]
fn instruction_boundaries_and_prologue() {
    let _serial = SERIAL.lock().unwrap();
    let a = UnwindEntry {
        host_offset: 8,
        guest_rip: 100,
        guest_len: 5,
    };
    let b = UnwindEntry {
        host_offset: 16,
        guest_rip: 105,
        guest_len: 2,
    };
    assert!(!register_block(0x1000, 20, 100, &[b, a]));
    assert!(!register_block(usize::MAX, 20, 100, &[a]));
    assert!(register_block(0x1000, 20, 100, &[a, b]));
    assert_eq!(lookup_host_pc(0x1004), None);
    assert_eq!(lookup_host_pc(0x1008), Some((100, 5)));
    assert_eq!(lookup_host_pc(0x100f), Some((100, 5)));
    assert_eq!(lookup_host_pc(0x1010), Some((105, 2)));
    assert_eq!(lookup_host_pc(0x1014), None);
}

fn point(rip: u64) -> UnwindEntry {
    UnwindEntry {
        host_offset: 0,
        guest_rip: rip,
        guest_len: 3,
    }
}

#[test]
fn mixed_epochs_reuse_and_late_registration() {
    let _serial = SERIAL.lock().unwrap();
    // Use successive floors so test ordering never matters.
    let epoch = next_floor();
    let before = stats();
    assert!(register_block_with_epoch(64, 16, 10, epoch, &[point(10)]));
    assert!(register_block_with_epoch(
        80,
        16,
        20,
        epoch + 1,
        &[point(20)]
    ));
    assert!(!register_block_with_epoch(72, 16, 11, epoch, &[point(11)]));
    assert!(!register_block_with_epoch(48, 17, 11, epoch, &[point(11)]));
    assert!(!register_block(0, 10, 11, &[]));
    assert!(!register_block(0, 10, 11, &[point(11 + 65536)]));
    assert!(!register_block(
        0,
        10,
        11,
        &[UnwindEntry {
            guest_len: 16,
            ..point(11)
        }]
    ));
    reclaim_before_epoch(epoch + 1);
    assert_eq!(stats().reclaimed_blocks, before.reclaimed_blocks + 1);
    assert_eq!(stats().live_points, 1);
    assert_eq!(lookup_host_pc(79), None);
    assert_eq!(lookup_host_pc(80), Some((20, 3)));
    reclaim_before_epoch(epoch);
    assert!(!register_block_with_epoch(64, 16, 10, epoch, &[point(10)]));
    assert!(register_block(64, 16, 30, &[point(30), point(31)]));
    assert_eq!(lookup_host_pc(64), Some((31, 3)));
    reclaim_before_epoch(epoch + 2);
    assert_eq!(stats().live_blocks, 0);
    assert_eq!(stats().live_points, 0);
}

fn next_floor() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static NEXT: AtomicU64 = AtomicU64::new(10);
    let floor = NEXT.fetch_add(10_000, Relaxed);
    reclaim_before_epoch(floor);
    floor
}

#[test]
fn logarithmic_predecessor_search() {
    use super::registry::COMPARISONS;
    use core::sync::atomic::Ordering::Relaxed;
    let _serial = SERIAL.lock().unwrap();
    let epoch = next_floor();
    const N: usize = 100_000;
    for i in 0..N {
        let rip = i as u64 * 3;
        assert!(register_block_with_epoch(
            i * 32,
            24,
            rip,
            epoch,
            &[point(rip)]
        ));
    }
    let mut max = 0;
    for i in 0..N {
        COMPARISONS.store(0, Relaxed);
        assert_eq!(lookup_host_pc(i * 32 + 23), Some((i as u64 * 3, 3)));
        max = max.max(COMPARISONS.load(Relaxed));
        assert_eq!(lookup_host_pc(i * 32 + 24), None);
    }
    std::println!("CURSE {N} live blocks, maximum {max} key comparisons per hit");
    assert!(max <= 6 * N.ilog2() as usize);
    reclaim_before_epoch(epoch + 1);
    assert_eq!(stats().live_blocks, 0);
    assert!((0..N).all(|i| lookup_host_pc(i * 32).is_none()));
}

#[test]
fn concurrent_faults_across_address_reuse() {
    use core::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use std::{sync::Barrier, thread};
    let _serial = SERIAL.lock().unwrap();
    let floor = next_floor();
    let done = AtomicBool::new(false);
    let start = Barrier::new(3);
    let last = floor + 1024;
    assert!(register_block_with_epoch(
        0x2000,
        16,
        99,
        last,
        &[point(99)]
    ));
    thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                start.wait();
                while !done.load(Relaxed) {
                    // Surviving blocks cannot disappear during a swap.
                    assert_eq!(lookup_host_pc(0x2000), Some((99, 3)));
                    if let Some((rip, len)) = lookup_host_pc(0x1008) {
                        assert!((floor..last).contains(&rip));
                        assert_eq!(len, 1 + (rip % 15) as u8);
                    }
                }
            });
        }
        start.wait();
        for epoch in floor..last {
            let entry = UnwindEntry {
                guest_len: 1 + (epoch % 15) as u8,
                ..point(epoch)
            };
            assert!(register_block_with_epoch(
                0x1000,
                16,
                epoch,
                epoch,
                &[entry]
            ));
            reclaim_before_epoch(epoch + 1);
            assert_eq!(lookup_host_pc(0x1008), None);
        }
        done.store(true, Relaxed);
    });
    assert_eq!(stats().live_blocks, 1);
    reclaim_before_epoch(last + 1);
}

#[test]
fn pinned_discontinuous_fault_and_elided_block() {
    let _serial = SERIAL.lock().unwrap();
    let epoch = next_floor();
    let mut pins = [0; 16];
    pins[3] = 20;
    let mut second = point(0x1000);
    second.host_offset = 8;
    assert!(register_trace(
        64,
        16,
        epoch,
        &[point(0xabcd1234), second],
        pins
    ));
    assert_eq!(lookup_fault(68), Some((0xabcd1234, 3, pins)));
    assert_eq!(lookup_fault(72), Some((0x1000, 3, pins)));
    assert!(register_trace(80, 16, epoch, &[], pins));
    assert_eq!(lookup_fault(88), None);
    reclaim_before_epoch(epoch + 1);
    assert_eq!(lookup_fault(72), None);
}

#[test]
fn flag_op_round_trip_all_variants() {
    use hex_state::{FlagOp, FlagRecipe};
    let _serial = SERIAL.lock().unwrap();
    let epoch = next_floor();
    let ops = [
        FlagOp::None,
        FlagOp::Add,
        FlagOp::Sub,
        FlagOp::Cmp,
        FlagOp::Logic,
        FlagOp::Test,
        FlagOp::Inc,
        FlagOp::Dec,
        FlagOp::ZeroConst,
        FlagOp::IncCf0,
        FlagOp::IncCf1,
        FlagOp::DecCf0,
        FlagOp::DecCf1,
        FlagOp::IncCpsrC,
        FlagOp::IncCpsrCInv,
        FlagOp::DecCpsrC,
        FlagOp::DecCpsrCInv,
        FlagOp::Bt,
        FlagOp::Rol,
        FlagOp::Ror,
        FlagOp::Imul,
        FlagOp::Shl,
        FlagOp::Shr,
        FlagOp::Sar,
        FlagOp::FpCmp,
        FlagOp::CmpImmAdj,
        FlagOp::DecT2Cf,
        FlagOp::IncT2Cf,
    ];
    assert_eq!(FlagOp::from_u8(ops.len() as u8), None);
    let mut map = std::vec::Vec::new();
    let mut recipes = std::vec::Vec::new();
    for (idx, &op) in ops.iter().enumerate() {
        assert_eq!(op as u8, idx as u8);
        assert_eq!(FlagOp::from_u8(idx as u8), Some(op));
        let off = (idx as u32) * 8;
        map.push((off, 0x10000 + (idx as u64) * 4, 4u8));
        if op != FlagOp::None {
            recipes.push((
                off,
                FlagRecipe {
                    op,
                    width: 64,
                    lhs_reg: (idx % 16) as u8,
                    rhs_reg: if op == FlagOp::CmpImmAdj { 4 } else { 0xff },
                    imm: if idx % 2 == 0 { 0x1234 } else { -7 },
                },
            ));
        }
    }
    let host_base = 0x4000usize;
    let host_len = ops.len() * 8;
    assert!(register_trace_tuples_xmm(
        host_base,
        host_len,
        epoch,
        &map,
        hex_state::V2_GPRS,
        &recipes,
        [0xff, 0xff],
    ));
    for (idx, &op) in ops.iter().enumerate() {
        let pc = host_base + idx * 8;
        let (rip, len, pins, rec, xmm_remap) =
            lookup_fault_with_recipe_xmm(pc).expect("lookup registered point");
        assert_eq!(rip, 0x10000 + (idx as u64) * 4);
        assert_eq!(len, 4);
        assert_eq!(pins, hex_state::V2_GPRS);
        assert_eq!(xmm_remap, [0xff, 0xff]);
        if op == FlagOp::None {
            assert_eq!(rec, FlagRecipe::NONE);
        } else {
            assert_eq!(
                rec,
                FlagRecipe {
                    op,
                    width: 64,
                    lhs_reg: (idx % 16) as u8,
                    rhs_reg: if op == FlagOp::CmpImmAdj { 4 } else { 0xff },
                    imm: if idx % 2 == 0 { 0x1234 } else { -7 },
                },
                "FlagOp::{op:?} (discriminant {idx}) failed hex-curse SEH round-trip!"
            );
        }
    }
    reclaim_before_epoch(epoch + 1);
}
