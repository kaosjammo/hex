#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UnwindEntry {
    pub host_offset: u32,
    pub guest_rip: u64,
    pub guest_len: u8,
}

use alloc::{boxed::Box, vec::Vec};
use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    ptr::null_mut,
    sync::atomic::{
        AtomicBool, AtomicPtr, AtomicUsize,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CurseStats {
    pub live_blocks: usize,
    pub live_points: usize,
    pub reclaimed_blocks: usize,
}

#[derive(Clone, Copy)]
struct Point {
    host: u32,
    guest: u64,
    len: u8,
}

impl Point {
    const fn empty() -> Self {
        Self {
            host: 0,
            guest: 0,
            len: 0,
        }
    }
}

type RecipeEntry = (u32, hex_state::FlagRecipe);

const ARENA_CHUNK: usize = 4096;
const ARENA_MAX_CHUNKS: usize = 2048;

/// Lock-free append-only chunked arena for `Point` and `RecipeEntry`.
/// Readers access immutable slices via `Acquire` chunk pointers with zero locking or refcounting;
/// writers are serialized by `WRITING`. Reclaimed when all blocks across both banks are empty.
struct ChunkArena<T: Copy> {
    chunks: [AtomicPtr<T>; ARENA_MAX_CHUNKS],
    cur_chunk: UnsafeCell<usize>,
    cur_used: UnsafeCell<usize>,
}

unsafe impl<T: Copy + Send> Sync for ChunkArena<T> {}

impl<T: Copy> ChunkArena<T> {
    const fn new() -> Self {
        Self {
            chunks: [const { AtomicPtr::new(null_mut()) }; ARENA_MAX_CHUNKS],
            cur_chunk: UnsafeCell::new(0),
            cur_used: UnsafeCell::new(0),
        }
    }

    /// # Safety
    /// Caller must hold the `Writer` lock.
    unsafe fn append(&self, slice: &[T], default_val: T) -> Option<(u16, u16, u16)> {
        let len = slice.len();
        if len == 0 {
            return Some((0, 0, 0));
        }
        if len > ARENA_CHUNK || len > u16::MAX as usize {
            return None;
        }
        unsafe {
            let mut c = *self.cur_chunk.get();
            let mut used = *self.cur_used.get();
            let mut ptr = self.chunks[c].load(Relaxed);
            if ptr.is_null() {
                let mut v = Vec::with_capacity(ARENA_CHUNK);
                v.resize(ARENA_CHUNK, default_val);
                let boxed = v.into_boxed_slice();
                ptr = Box::into_raw(boxed) as *mut T;
                self.chunks[c].store(ptr, Release);
                used = 0;
            } else if used + len > ARENA_CHUNK {
                c += 1;
                if c >= ARENA_MAX_CHUNKS {
                    return None;
                }
                ptr = self.chunks[c].load(Relaxed);
                if ptr.is_null() {
                    let mut v = Vec::with_capacity(ARENA_CHUNK);
                    v.resize(ARENA_CHUNK, default_val);
                    let boxed = v.into_boxed_slice();
                    ptr = Box::into_raw(boxed) as *mut T;
                    self.chunks[c].store(ptr, Release);
                }
                used = 0;
            }
            core::ptr::copy_nonoverlapping(slice.as_ptr(), ptr.add(used), len);
            *self.cur_chunk.get() = c;
            *self.cur_used.get() = used + len;
            Some((c as u16, used as u16, len as u16))
        }
    }

    #[inline]
    fn get_slice(&self, chunk: u16, off: u16, len: u16) -> &[T] {
        if len == 0 {
            return &[];
        }
        let ptr = self.chunks[chunk as usize].load(Acquire);
        // SAFETY: writer published chunk with Release before exposing `(chunk, off, len)` in a bank.
        unsafe { core::slice::from_raw_parts(ptr.add(off as usize), len as usize) }
    }

    /// # Safety
    /// Caller must hold `Writer` and BOTH banks must have `live_blocks == 0` with zero readers
    /// observing any prior bank containing arena references.
    unsafe fn reset_cursors(&self) {
        unsafe {
            *self.cur_chunk.get() = 0;
            *self.cur_used.get() = 0;
        }
    }
}

static POINTS_ARENA: ChunkArena<Point> = ChunkArena::new();
static RECIPES_ARENA: ChunkArena<RecipeEntry> = ChunkArena::new();

#[derive(Clone, Copy, Eq, PartialEq)]
struct Start(usize);

// Count actual key comparisons in the large-registry unit test.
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

#[derive(Clone, Copy)]
struct BlockMeta {
    start: Start,
    end: usize,
    epoch: u64,
    pins: [u8; 16],
    pts_chunk: u16,
    pts_off: u16,
    pts_len: u16,
    rec_chunk: u16,
    rec_off: u16,
    rec_len: u16,
}

const SLAB_SHIFT: usize = 16; // 64 KiB shards keep per-shard Vecs small (<16 KiB)

struct SlabShard {
    slab_id: usize,
    blocks: Vec<BlockMeta>,
}

struct Registry {
    slabs: Vec<SlabShard>,
    floor: u64,
    stats: CurseStats,
}

impl Registry {
    /// Find the block with the greatest `start < limit` (strict predecessor).
    fn predecessor_strict(&self, limit: usize) -> Option<&BlockMeta> {
        if self.slabs.is_empty() || limit == 0 {
            return None;
        }
        let target_slab = (limit - 1) >> SLAB_SHIFT;
        let sidx = self.slabs.partition_point(|s| s.slab_id <= target_slab);
        if sidx == 0 {
            return None;
        }
        let slab = &self.slabs[sidx - 1];
        let pos = slab.blocks.partition_point(|b| b.start < Start(limit));
        if pos > 0 {
            Some(&slab.blocks[pos - 1])
        } else if sidx >= 2 {
            self.slabs[sidx - 2].blocks.last()
        } else {
            None
        }
    }

    /// Find the block with the greatest `start <= host_pc` (inclusive predecessor).
    fn predecessor_inclusive(&self, host_pc: usize) -> Option<&BlockMeta> {
        if self.slabs.is_empty() {
            return None;
        }
        let target_slab = host_pc >> SLAB_SHIFT;
        let sidx = self.slabs.partition_point(|s| s.slab_id <= target_slab);
        if sidx == 0 {
            return None;
        }
        let slab = &self.slabs[sidx - 1];
        let pos = slab.blocks.partition_point(|b| b.start <= Start(host_pc));
        if pos > 0 {
            Some(&slab.blocks[pos - 1])
        } else if sidx >= 2 {
            self.slabs[sidx - 2].blocks.last()
        } else {
            None
        }
    }

    fn insert_block(&mut self, meta: BlockMeta) {
        let slab_id = meta.start.0 >> SLAB_SHIFT;
        // Fast path: appending to the last slab in monotonic order (99.9% of JIT emissions!).
        if let Some(last) = self.slabs.last_mut()
            && last.slab_id == slab_id
        {
            if last.blocks.last().is_none_or(|b| b.start < meta.start) {
                last.blocks.push(meta);
            } else {
                let pos = last.blocks.partition_point(|b| b.start < meta.start);
                last.blocks.insert(pos, meta);
            }
            return;
        }
        match self.slabs.binary_search_by_key(&slab_id, |s| s.slab_id) {
            Ok(i) => {
                let blocks = &mut self.slabs[i].blocks;
                if blocks.last().is_none_or(|b| b.start < meta.start) {
                    blocks.push(meta);
                } else {
                    let pos = blocks.partition_point(|b| b.start < meta.start);
                    blocks.insert(pos, meta);
                }
            }
            Err(i) => {
                let mut blocks = Vec::with_capacity(64);
                blocks.push(meta);
                self.slabs.insert(i, SlabShard { slab_id, blocks });
            }
        }
    }
}

// Two replicas share immutable arena slices. A single writer updates the inactive
// index, switches readers to it, then mirrors the change after the old readers
// exit. Faults interrupting either edit always see a complete, immutable index.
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
            slabs: Vec::new(),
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
            // validation after publication before it can touch the index.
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
    register(host_start, host_len, guest_rip, None, insn_map, None, &[])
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
    register(
        host_start,
        host_len,
        guest_rip,
        Some(epoch),
        insn_map,
        None,
        &[],
    )
}

/// A trace can jump backwards or further than the legacy 16-bit offset.
pub fn register_trace(
    host: usize,
    len: usize,
    epoch: u64,
    map: &[UnwindEntry],
    pins: [u8; 16],
) -> bool {
    register_trace_with_recipes(host, len, epoch, map, pins, &[])
}

pub fn register_trace_with_recipes(
    host: usize,
    len: usize,
    epoch: u64,
    map: &[UnwindEntry],
    pins: [u8; 16],
    recipes: &[(u32, hex_state::FlagRecipe)],
) -> bool {
    if pins != hex_state::V2_GPRS && pins.iter().any(|&r| !matches!(r, 0 | 20..=22 | 25..=27)) {
        return false;
    }
    register(host, len, 0, Some(epoch), map, Some(pins), recipes)
}

/// Zero-copy tuple variant avoiding intermediate `Vec<UnwindEntry>` allocation in dispatcher.
pub fn register_trace_tuples(
    host: usize,
    len: usize,
    epoch: u64,
    map: &[(u32, u64, u8)],
    pins: [u8; 16],
    recipes: &[(u32, hex_state::FlagRecipe)],
) -> bool {
    if pins != hex_state::V2_GPRS && pins.iter().any(|&r| !matches!(r, 0 | 20..=22 | 25..=27)) {
        return false;
    }
    let Some(end) = host.checked_add(len) else {
        return false;
    };
    let mut stack_pts = [Point::empty(); 64];
    let mut heap_pts = Vec::new();
    let use_heap = map.len() > stack_pts.len();
    if use_heap {
        heap_pts.reserve(map.len());
    }
    let mut prev_off = 0u32;
    for (idx, &(host_offset, guest_rip, guest_len)) in map.iter().enumerate() {
        if host_offset as usize >= len
            || !(1..=15).contains(&guest_len)
            || (idx > 0 && prev_off > host_offset)
        {
            return false;
        }
        prev_off = host_offset;
        let pt = Point {
            host: host_offset,
            guest: guest_rip,
            len: guest_len,
        };
        if use_heap {
            heap_pts.push(pt);
        } else {
            stack_pts[idx] = pt;
        }
    }
    let pts: &[Point] = if use_heap {
        &heap_pts
    } else {
        &stack_pts[..map.len()]
    };
    let writer = Writer::acquire();
    let (floor, overlap) = read(|index| {
        let overlap = index
            .predecessor_strict(end)
            .is_some_and(|b| b.end > host);
        (index.floor, overlap)
    });
    if epoch < floor || overlap {
        return false;
    }
    let Some((pts_chunk, pts_off, pts_len)) = (unsafe { POINTS_ARENA.append(pts, Point::empty()) })
    else {
        return false;
    };
    let Some((rec_chunk, rec_off, rec_len)) =
        (unsafe { RECIPES_ARENA.append(recipes, (0, hex_state::FlagRecipe::NONE)) })
    else {
        return false;
    };
    let meta = BlockMeta {
        start: Start(host),
        end,
        epoch,
        pins,
        pts_chunk,
        pts_off,
        pts_len,
        rec_chunk,
        rec_off,
        rec_len,
    };
    writer.update(|index| {
        index.insert_block(meta);
        index.stats.live_blocks += 1;
        index.stats.live_points += pts_len as usize;
    });
    true
}

fn register(
    host_start: usize,
    host_len: usize,
    guest_rip: u64,
    epoch: Option<u64>,
    insn_map: &[UnwindEntry],
    pins: Option<[u8; 16]>,
    recipes: &[(u32, hex_state::FlagRecipe)],
) -> bool {
    let Some(end) = host_start.checked_add(host_len) else {
        return false;
    };
    // A trace of entirely elided instructions has no faultable guest PC.
    if insn_map.is_empty() && pins.is_none() {
        return false;
    }
    let mut stack_pts = [Point::empty(); 64];
    let mut heap_pts = Vec::new();
    let use_heap = insn_map.len() > stack_pts.len();
    if use_heap {
        heap_pts.reserve(insn_map.len());
    }
    let mut prev_off = 0u32;
    for (idx, entry) in insn_map.iter().enumerate() {
        if pins.is_none() && entry.guest_rip.wrapping_sub(guest_rip) > u16::MAX as u64 {
            return false;
        }
        if entry.host_offset as usize >= host_len
            || !(1..=15).contains(&entry.guest_len)
            || (idx > 0 && prev_off > entry.host_offset)
        {
            return false;
        }
        prev_off = entry.host_offset;
        let pt = Point {
            host: entry.host_offset,
            guest: entry.guest_rip,
            len: entry.guest_len,
        };
        if use_heap {
            heap_pts.push(pt);
        } else {
            stack_pts[idx] = pt;
        }
    }
    let pts: &[Point] = if use_heap {
        &heap_pts
    } else {
        &stack_pts[..insn_map.len()]
    };
    let writer = Writer::acquire();
    let (floor, overlap) = read(|index| {
        let overlap = index
            .predecessor_strict(end)
            .is_some_and(|b| b.end > host_start);
        (index.floor, overlap)
    });
    let epoch = epoch.unwrap_or(floor);
    if epoch < floor || overlap {
        return false;
    }
    let Some((pts_chunk, pts_off, pts_len)) = (unsafe { POINTS_ARENA.append(pts, Point::empty()) })
    else {
        return false;
    };
    let Some((rec_chunk, rec_off, rec_len)) =
        (unsafe { RECIPES_ARENA.append(recipes, (0, hex_state::FlagRecipe::NONE)) })
    else {
        return false;
    };
    let meta = BlockMeta {
        start: Start(host_start),
        end,
        epoch,
        pins: pins.unwrap_or_default(),
        pts_chunk,
        pts_off,
        pts_len,
        rec_chunk,
        rec_off,
        rec_len,
    };
    writer.update(|index| {
        index.insert_block(meta);
        index.stats.live_blocks += 1;
        index.stats.live_points += pts_len as usize;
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
        index.slabs.retain_mut(|slab| {
            slab.blocks.retain(|b| {
                if b.epoch >= min_live_epoch {
                    return true;
                }
                index.stats.live_blocks -= 1;
                index.stats.live_points -= b.pts_len as usize;
                index.stats.reclaimed_blocks += 1;
                false
            });
            !slab.blocks.is_empty()
        });
    });
    if read(|index| index.stats.live_blocks == 0) {
        // Both banks now have 0 live blocks and zero readers on the old bank;
        // reset arena cursors so memory is reused on the next epoch.
        unsafe {
            POINTS_ARENA.reset_cursors();
            RECIPES_ARENA.reset_cursors();
        }
    }
}

/// Signal/SEH path. No locks, allocation, reference counting or deallocation.
/// One predecessor search and a binary search of the instruction boundaries.
/// Bytes before the first boundary belong to the native prologue.
pub fn lookup_host_pc(host_pc: usize) -> Option<(u64, u8)> {
    lookup_fault(host_pc).map(|(ip, len, _)| (ip, len))
}

pub fn lookup_fault(host_pc: usize) -> Option<(u64, u8, [u8; 16])> {
    lookup_fault_with_recipe(host_pc).map(|(ip, len, pins, _)| (ip, len, pins))
}

pub fn lookup_fault_with_recipe(
    host_pc: usize,
) -> Option<(u64, u8, [u8; 16], hex_state::FlagRecipe)> {
    read(|index| {
        let block = index.predecessor_inclusive(host_pc)?;
        if host_pc >= block.end {
            return None;
        }
        let offset = host_pc - block.start.0;
        let map = POINTS_ARENA.get_slice(block.pts_chunk, block.pts_off, block.pts_len);
        let i = map.partition_point(|p| p.host as usize <= offset);
        let point = &map[i.checked_sub(1)?];
        let recipe = if block.rec_len == 0 {
            hex_state::FlagRecipe::NONE
        } else {
            let recipes = RECIPES_ARENA.get_slice(block.rec_chunk, block.rec_off, block.rec_len);
            recipes
                .binary_search_by_key(&point.host, |&(h, _)| h)
                .ok()
                .map_or(hex_state::FlagRecipe::NONE, |k| recipes[k].1)
        };
        Some((point.guest, point.len, block.pins, recipe))
    })
}
