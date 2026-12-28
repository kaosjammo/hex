#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UnwindEntry {
    pub host_offset: u32,
    pub guest_rip: u64,
    pub guest_len: u8,
}

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    sync::atomic::{
        AtomicBool, AtomicUsize,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CurseStats {
    pub live_blocks: usize,
    pub live_points: usize,
    pub reclaimed_blocks: usize,
}

struct Block {
    end: usize,
    epoch: u64,
    pins: [u8; 16],
    map: Box<[Point]>,
}

struct Point {
    host: u32,
    guest: u64,
    len: u8,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Start(usize);

// Count actual B-tree key comparisons in the large-registry unit test.
#[cfg(test)]
pub(crate) static COMPARISONS: AtomicUsize = AtomicUsize::new(0);

impl Ord for Start {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        #[cfg(test)]
        COMPARISONS.fetch_add(1, Relaxed);
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for Start {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct Registry {
    blocks: BTreeMap<Start, Arc<Block>>,
    floor: u64,
    stats: CurseStats,
}

// Two replicas share immutable blocks. A single writer updates the inactive
// index, switches readers to it, then mirrors the change after the old readers
// exit. Faults interrupting either edit always see a complete, immutable tree.
// No writer ever has to wait for readers that arrive after the switch.
struct Bank {
    readers: AtomicUsize,
    index: UnsafeCell<Registry>,
}

// SAFETY: only the serialised writer mutates a bank, and only after it
// becomes inactive and all readers of that bank have quiesced.
unsafe impl Sync for Bank {}

static BANKS: [Bank; 2] = [const {
    Bank {
        readers: AtomicUsize::new(0),
        index: UnsafeCell::new(Registry {
            blocks: BTreeMap::new(),
            floor: 0,
            stats: CurseStats {
                live_blocks: 0,
                live_points: 0,
                reclaimed_blocks: 0,
            },
        }),
    }
}; 2];
static CURRENT: AtomicUsize = AtomicUsize::new(0);
static WRITING: AtomicBool = AtomicBool::new(false);

struct ReadPin(&'static Bank);

impl Drop for ReadPin {
    fn drop(&mut self) {
        self.0.readers.fetch_sub(1, SeqCst);
    }
}

fn read<R>(f: impl FnOnce(&Registry) -> R) -> R {
    loop {
        let current = CURRENT.load(SeqCst);
        let pin = ReadPin(&BANKS[current]);
        pin.0.readers.fetch_add(1, SeqCst);
        // SC orders validation against the writer's switch and reader
        // count check. A failed validation never accesses the index.
        if CURRENT.load(SeqCst) == current {
            return f(unsafe { &*pin.0.index.get() });
        }
    }
}

struct Writer;

impl Drop for Writer {
    fn drop(&mut self) {
        WRITING.store(false, Release);
    }
}

impl Writer {
    fn acquire() -> Self {
        while WRITING
            .compare_exchange_weak(false, true, Acquire, Relaxed)
            .is_err()
        {
            spin_loop();
        }
        Self
    }

    fn update(&self, edit: impl Fn(&mut Registry)) {
        let old = CURRENT.load(SeqCst);
        for i in [old ^ 1, old] {
            let bank = &BANKS[i];
            while bank.readers.load(SeqCst) != 0 {
                spin_loop();
            }
            // SAFETY: this is the inactive bank. A late reader must pass
            // validation after publication before it can touch the tree.
            edit(unsafe { &mut *bank.index.get() });
            if i != old {
                CURRENT.store(i, SeqCst);
            }
        }
    }
}

pub fn stats() -> CurseStats {
    read(|index| index.stats)
}

/// Legacy registrations use the current reclamation floor.
pub fn register_block(
    host_start: usize,
    host_len: usize,
    guest_rip: u64,
    insn_map: &[UnwindEntry],
) -> bool {
    register(host_start, host_len, guest_rip, None, insn_map, None)
}

/// Register a disjoint host range before publishing its translation to WARD.
/// Hold the same JIT epoch guard through emission and registration. An
/// already reclaimed epoch is rejected, even if its address is free again.
pub fn register_block_with_epoch(
    host_start: usize,
    host_len: usize,
    guest_rip: u64,
    epoch: u64,
    insn_map: &[UnwindEntry],
) -> bool {
    register(host_start, host_len, guest_rip, Some(epoch), insn_map, None)
}

/// A trace can jump backwards or further than the legacy 16-bit offset.
pub fn register_trace(
    host: usize,
    len: usize,
    epoch: u64,
    map: &[UnwindEntry],
    pins: [u8; 16],
) -> bool {
    if pins != hex_state::V2_GPRS && pins.iter().any(|&r| !matches!(r, 0 | 20..=22 | 25..=27)) {
        return false;
    }
    register(host, len, 0, Some(epoch), map, Some(pins))
}

fn register(
    host_start: usize,
    host_len: usize,
    guest_rip: u64,
    epoch: Option<u64>,
    insn_map: &[UnwindEntry],
    pins: Option<[u8; 16]>,
) -> bool {
    let Some(end) = host_start.checked_add(host_len) else {
        return false;
    };
    // A trace of entirely elided instructions has no faultable guest PC.
    if insn_map.is_empty() && pins.is_none() {
        return false;
    }
    let mut map = Vec::with_capacity(insn_map.len());
    for entry in insn_map {
        if pins.is_none() && entry.guest_rip.wrapping_sub(guest_rip) > u16::MAX as u64 {
            return false;
        };
        if entry.host_offset as usize >= host_len
            || !(1..=15).contains(&entry.guest_len)
            || map
                .last()
                .is_some_and(|p: &Point| p.host > entry.host_offset)
        {
            return false;
        }
        map.push(Point {
            host: entry.host_offset,
            guest: entry.guest_rip,
            len: entry.guest_len,
        });
    }
    let writer = Writer::acquire();
    let (floor, overlap) = read(|index| {
        let overlap = index
            .blocks
            .range(..Start(end))
            .next_back()
            .is_some_and(|(_, b)| b.end > host_start);
        (index.floor, overlap)
    });
    let epoch = epoch.unwrap_or(floor);
    if epoch < floor || overlap {
        return false;
    }
    let block = Arc::new(Block {
        end,
        epoch,
        pins: pins.unwrap_or_default(),
        map: map.into_boxed_slice(),
    });
    writer.update(|index| {
        index.blocks.insert(Start(host_start), block.clone());
        index.stats.live_blocks += 1;
        index.stats.live_points += block.map.len();
    });
    true
}

/// Called by WARD after older JIT executions have quiesced. Both replicas
/// release retired maps before returning, including concurrent fault readers.
pub fn reclaim_before_epoch(min_live_epoch: u64) {
    let writer = Writer::acquire();
    if read(|index| index.floor >= min_live_epoch) {
        return;
    }
    writer.update(|index| {
        index.floor = min_live_epoch;
        index.blocks.retain(|_, b| {
            if b.epoch >= min_live_epoch {
                return true;
            }
            index.stats.live_blocks -= 1;
            index.stats.live_points -= b.map.len();
            index.stats.reclaimed_blocks += 1;
            false
        });
    });
}

/// Signal/SEH path. No locks, allocation, reference counting or deallocation.
/// One predecessor search and a binary search of the instruction boundaries.
/// Bytes before the first boundary belong to the native prologue.
pub fn lookup_host_pc(host_pc: usize) -> Option<(u64, u8)> {
    lookup_fault(host_pc).map(|(ip, len, _)| (ip, len))
}

pub fn lookup_fault(host_pc: usize) -> Option<(u64, u8, [u8; 16])> {
    read(|index| {
        let (start, block) = index.blocks.range(..=Start(host_pc)).next_back()?;
        if host_pc >= block.end {
            return None;
        }
        let offset = host_pc - start.0;
        let i = block.map.partition_point(|p| p.host as usize <= offset);
        let point = &block.map[i.checked_sub(1)?];
        Some((point.guest, point.len, block.pins))
    })
}
