#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UnwindEntry {
    pub host_offset: u32,
    pub guest_rip: u64,
    pub guest_len: u8,
}

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    ptr::null_mut,
    sync::atomic::{
        AtomicBool, AtomicPtr, AtomicUsize,
        Ordering::{AcqRel, Acquire, Relaxed, Release, SeqCst},
    },
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CurseStats {
    pub live_blocks: usize,
    pub live_points: usize,
    pub reclaimed_blocks: usize,
}

const UNWIND_SHIFT: usize = 16;
const UNWIND_CHUNK: usize = 1 << UNWIND_SHIFT; // 64 KiB
const ARENA_MAX_CHUNKS: usize = 512;

/// Lock-free append-only byte chunk arena.
/// Readers access immutable slices via `Acquire` chunk pointers with zero locking or refcounting;
/// writers are serialized by `WRITING`. Reclaimed when all blocks across both banks are empty.
struct ByteChunkArena<const SHIFT: usize> {
    chunks: [AtomicPtr<u8>; ARENA_MAX_CHUNKS],
    cur_chunk: UnsafeCell<usize>,
    cur_used: UnsafeCell<usize>,
}

unsafe impl<const SHIFT: usize> Sync for ByteChunkArena<SHIFT> {}

impl<const SHIFT: usize> ByteChunkArena<SHIFT> {
    const CHUNK_LEN: usize = 1 << SHIFT;
    const OFF_MASK: u32 = (Self::CHUNK_LEN as u32) - 1;

    const fn new() -> Self {
        Self {
            chunks: [const { AtomicPtr::new(null_mut()) }; ARENA_MAX_CHUNKS],
            cur_chunk: UnsafeCell::new(0),
            cur_used: UnsafeCell::new(0),
        }
    }

    /// # Safety
    /// Caller must hold the `Writer` lock.
    unsafe fn append(&self, slice: &[u8]) -> Option<u32> {
        let len = slice.len();
        if len == 0 {
            return Some(0);
        }
        if len > Self::CHUNK_LEN {
            return None;
        }
        unsafe {
            let mut c = *self.cur_chunk.get();
            let mut used = *self.cur_used.get();
            let mut ptr = self.chunks[c].load(Relaxed);
            if ptr.is_null() {
                let mut v = Vec::with_capacity(Self::CHUNK_LEN);
                v.resize(Self::CHUNK_LEN, 0u8);
                let boxed = v.into_boxed_slice();
                ptr = Box::into_raw(boxed) as *mut u8;
                self.chunks[c].store(ptr, Release);
                used = 0;
            } else if used + len > Self::CHUNK_LEN {
                c += 1;
                if c >= ARENA_MAX_CHUNKS {
                    return None;
                }
                ptr = self.chunks[c].load(Relaxed);
                if ptr.is_null() {
                    let mut v = Vec::with_capacity(Self::CHUNK_LEN);
                    v.resize(Self::CHUNK_LEN, 0u8);
                    let boxed = v.into_boxed_slice();
                    ptr = Box::into_raw(boxed) as *mut u8;
                    self.chunks[c].store(ptr, Release);
                }
                used = 0;
            }
            core::ptr::copy_nonoverlapping(slice.as_ptr(), ptr.add(used), len);
            *self.cur_chunk.get() = c;
            *self.cur_used.get() = used + len;
            Some(((c as u32) << SHIFT) | (used as u32))
        }
    }

    /// Return a raw `(ptr, max_remaining_bytes)` pair into the immutable chunk prefix starting at `loc`.
    /// Callers read the varlen header via raw pointers and build `&[u8]` strictly over the exact
    /// immutable payload range so references never overlap bytes appended concurrently by another thread.
    #[inline]
    fn get_raw(&self, loc: u32) -> Option<(*const u8, usize)> {
        let chunk = (loc >> SHIFT) as usize;
        let off = (loc & Self::OFF_MASK) as usize;
        let ptr = self.chunks[chunk].load(Acquire);
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `off < Self::CHUNK_LEN` and writer published chunk with Release before `loc`.
        Some((unsafe { ptr.add(off) }, Self::CHUNK_LEN - off))
    }

    /// # Safety
    /// Caller must hold `Writer` and BOTH banks must have `live_blocks == 0` with zero readers.
    unsafe fn reset_cursors(&self) {
        unsafe {
            *self.cur_chunk.get() = 0;
            *self.cur_used.get() = 0;
            for c in 1..ARENA_MAX_CHUNKS {
                let ptr = self.chunks[c].swap(null_mut(), AcqRel);
                if !ptr.is_null() {
                    drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                        ptr,
                        Self::CHUNK_LEN,
                    )));
                }
            }
        }
    }
}

static UNWIND_ARENA: ByteChunkArena<UNWIND_SHIFT> = ByteChunkArena::new();

#[derive(Clone, Copy, Eq, PartialEq)]
struct StartOff(u32);

// Count actual key comparisons in the large-registry unit test.
#[cfg(test)]
pub(crate) static COMPARISONS: AtomicUsize = AtomicUsize::new(0);

impl Ord for StartOff {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        #[cfg(test)]
        COMPARISONS.fetch_add(1, Relaxed);
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for StartOff {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

const FLAG_V2_PINS: u16 = 0x8000;
const FLAG_XMM_REMAP: u16 = 0x4000;
const FLAG_HAS_RECIPES: u16 = 0x2000;
const POINT_COUNT_MASK: u16 = 0x1fff;

/// Compact 16-byte block metadata across both RCU banks; self-delimiting blobs live in `UNWIND_ARENA`.
#[derive(Clone, Copy)]
struct BlockMeta {
    start_off: StartOff,
    host_len: u32,
    blob_loc: u32,
    epoch_delta: u16,
    count_flags: u16,
}

const _: () = assert!(core::mem::size_of::<BlockMeta>() == 16);

impl BlockMeta {
    #[inline]
    fn start(&self, slab_id: usize) -> usize {
        (slab_id << SLAB_SHIFT) | (self.start_off.0 as usize)
    }
    #[inline]
    fn end(&self, slab_id: usize) -> usize {
        self.start(slab_id).wrapping_add(self.host_len as usize)
    }
    #[inline]
    fn epoch(&self, base_epoch: u64) -> u64 {
        base_epoch.wrapping_add(self.epoch_delta as u64)
    }
    #[inline]
    fn is_v2(&self) -> bool {
        (self.count_flags & FLAG_V2_PINS) != 0
    }
    #[inline]
    fn has_xmm_remap(&self) -> bool {
        (self.count_flags & FLAG_XMM_REMAP) != 0
    }
    #[inline]
    fn has_recipes(&self) -> bool {
        (self.count_flags & FLAG_HAS_RECIPES) != 0
    }
    #[inline]
    fn point_count(&self) -> usize {
        (self.count_flags & POINT_COUNT_MASK) as usize
    }
}

#[inline]
fn push_varlen<const N: usize>(out: &mut SmallBytes<N>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        out.push(((len & 0x7f) as u8) | 0x80);
        out.push((len >> 7) as u8);
    }
}

#[inline]
unsafe fn read_varlen_raw(ptr: *const u8, avail: usize) -> Option<(usize, usize)> {
    if avail == 0 {
        return None;
    }
    let b0 = unsafe { ptr.read() } as usize;
    if (b0 & 0x80) == 0 {
        Some((b0, 1))
    } else {
        if avail < 2 {
            return None;
        }
        let b1 = unsafe { ptr.add(1).read() } as usize;
        Some(((b0 & 0x7f) | (b1 << 7), 2))
    }
}

const SLAB_SHIFT: usize = 20; // 1 MiB shards match WARD slabs
const SLAB_MASK: usize = (1 << SLAB_SHIFT) - 1;

struct FrozenShard {
    slab_id: usize,
    base_epoch: u64,
    blocks: Box<[BlockMeta]>,
}

struct ActiveShard {
    slab_id: usize,
    base_epoch: u64,
    blocks: Vec<BlockMeta>,
}

struct Registry {
    frozen: Vec<Arc<FrozenShard>>,
    active: Option<ActiveShard>,
    floor: u64,
    stats: CurseStats,
}

impl Registry {
    #[inline]
    fn predecessor_in_slice(
        slab_id: usize,
        blocks: &[BlockMeta],
        limit: usize,
        strict: bool,
    ) -> Option<(usize, &BlockMeta)> {
        if blocks.is_empty() {
            return None;
        }
        let key = if strict { limit - 1 } else { limit };
        let target_slab = key >> SLAB_SHIFT;
        if slab_id > target_slab {
            return None;
        }
        if slab_id < target_slab {
            return blocks.last().map(|b| (slab_id, b));
        }
        let pos = if strict {
            if (limit & SLAB_MASK) == 0 {
                blocks.len()
            } else {
                let off = StartOff((limit & SLAB_MASK) as u32);
                blocks.partition_point(|b| b.start_off < off)
            }
        } else {
            let off = StartOff((limit & SLAB_MASK) as u32);
            blocks.partition_point(|b| b.start_off <= off)
        };
        (pos > 0).then(|| (slab_id, &blocks[pos - 1]))
    }

    #[inline]
    fn pick_greater<'a>(
        a: Option<(usize, &'a BlockMeta)>,
        b: Option<(usize, &'a BlockMeta)>,
    ) -> Option<(usize, &'a BlockMeta)> {
        match (a, b) {
            (Some((sa, ba)), Some((sb, bb))) => {
                if ba.start(sa) >= bb.start(sb) {
                    Some((sa, ba))
                } else {
                    Some((sb, bb))
                }
            }
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        }
    }

    fn predecessor_in_frozen(&self, limit: usize, strict: bool) -> Option<(usize, &BlockMeta)> {
        if self.frozen.is_empty() {
            return None;
        }
        let key = if strict { limit - 1 } else { limit };
        let target_slab = key >> SLAB_SHIFT;
        let sidx = self.frozen.partition_point(|s| s.slab_id <= target_slab);
        if sidx == 0 {
            return None;
        }
        let slab = &self.frozen[sidx - 1];
        if let Some(hit) = Self::predecessor_in_slice(slab.slab_id, &slab.blocks, limit, strict) {
            Some(hit)
        } else if sidx >= 2 {
            let prev = &self.frozen[sidx - 2];
            prev.blocks.last().map(|b| (prev.slab_id, b))
        } else {
            None
        }
    }

    /// Find the block with the greatest `start < limit` (strict predecessor).
    fn predecessor_strict(&self, limit: usize) -> Option<(usize, &BlockMeta)> {
        if limit == 0 {
            return None;
        }
        let from_frozen = self.predecessor_in_frozen(limit, true);
        let from_active = self.active.as_ref().and_then(|a| {
            Self::predecessor_in_slice(a.slab_id, &a.blocks, limit, true)
        });
        Self::pick_greater(from_frozen, from_active)
    }

    /// Find the block with the greatest `start <= host_pc` (inclusive predecessor).
    fn predecessor_inclusive(&self, host_pc: usize) -> Option<(usize, &BlockMeta)> {
        let from_frozen = self.predecessor_in_frozen(host_pc, false);
        let from_active = self.active.as_ref().and_then(|a| {
            Self::predecessor_in_slice(a.slab_id, &a.blocks, host_pc, false)
        });
        Self::pick_greater(from_frozen, from_active)
    }

    fn insert_into_active(slab: &mut ActiveShard, mut meta: BlockMeta, epoch: u64) -> bool {
        if epoch < slab.base_epoch {
            let shift = slab.base_epoch - epoch;
            if shift > u16::MAX as u64 {
                return false;
            }
            for b in &mut slab.blocks {
                let Some(nd) = b.epoch_delta.checked_add(shift as u16) else {
                    return false;
                };
                b.epoch_delta = nd;
            }
            slab.base_epoch = epoch;
        }
        let Some(delta) = epoch.checked_sub(slab.base_epoch).and_then(|d| u16::try_from(d).ok()) else {
            return false;
        };
        meta.epoch_delta = delta;
        if slab.blocks.len() == slab.blocks.capacity() {
            let grow = (slab.blocks.capacity() / 2).clamp(16, 256);
            slab.blocks.reserve_exact(grow);
        }
        if slab.blocks.last().is_none_or(|b| b.start_off < meta.start_off) {
            slab.blocks.push(meta);
        } else {
            let pos = slab.blocks.partition_point(|b| b.start_off < meta.start_off);
            slab.blocks.insert(pos, meta);
        }
        true
    }

    fn insert_frozen_sorted(&mut self, shard: Arc<FrozenShard>) {
        let pos = self
            .frozen
            .partition_point(|s| s.slab_id < shard.slab_id);
        self.frozen.insert(pos, shard);
    }

    fn insert_block_shared(
        &mut self,
        slab_id: usize,
        meta: BlockMeta,
        epoch: u64,
        shared_frozen: &mut Option<Arc<FrozenShard>>,
    ) -> bool {
        if let Some(active) = self.active.as_mut() {
            if active.slab_id == slab_id {
                return Self::insert_into_active(active, meta, epoch);
            }
            let old = self.active.take().unwrap();
            let frozen = if let Some(arc) = shared_frozen.as_ref() {
                Arc::clone(arc)
            } else {
                let arc = Arc::new(FrozenShard {
                    slab_id: old.slab_id,
                    base_epoch: old.base_epoch,
                    blocks: old.blocks.into_boxed_slice(),
                });
                *shared_frozen = Some(Arc::clone(&arc));
                arc
            };
            self.insert_frozen_sorted(frozen);
        }
        if let Ok(pos) = self.frozen.binary_search_by_key(&slab_id, |s| s.slab_id) {
            let thawed = self.frozen.remove(pos);
            let mut active = ActiveShard {
                slab_id: thawed.slab_id,
                base_epoch: thawed.base_epoch,
                blocks: thawed.blocks.to_vec(),
            };
            let ok = Self::insert_into_active(&mut active, meta, epoch);
            self.active = Some(active);
            ok
        } else {
            let mut blocks = Vec::with_capacity(16);
            let mut m = meta;
            m.epoch_delta = 0;
            blocks.push(m);
            self.active = Some(ActiveShard {
                slab_id,
                base_epoch: epoch,
                blocks,
            });
            true
        }
    }
}

struct Bank {
    readers: AtomicUsize,
    index: UnsafeCell<Registry>,
}

unsafe impl Sync for Bank {}

static BANKS: [Bank; 2] = [const {
    Bank {
        readers: AtomicUsize::new(0),
        index: UnsafeCell::new(Registry {
            frozen: Vec::new(),
            active: None,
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

    fn update(&self, mut edit: impl FnMut(&mut Registry)) {
        let old = CURRENT.load(SeqCst);
        for i in [old ^ 1, old] {
            let bank = &BANKS[i];
            while bank.readers.load(SeqCst) != 0 {
                spin_loop();
            }
            edit(unsafe { &mut *bank.index.get() });
            if i != old {
                CURRENT.store(i, SeqCst);
            }
        }
    }
}

#[inline]
fn flag_op_from_u8(v: u8) -> hex_state::FlagOp {
    use hex_state::FlagOp::*;
    match v {
        1 => Add,
        2 => Sub,
        3 => Cmp,
        4 => Logic,
        5 => Test,
        6 => Inc,
        7 => Dec,
        8 => ZeroConst,
        9 => IncCf0,
        10 => IncCf1,
        11 => DecCf0,
        12 => DecCf1,
        13 => IncCpsrC,
        14 => IncCpsrCInv,
        15 => DecCpsrC,
        16 => DecCpsrCInv,
        17 => Bt,
        _ => None,
    }
}

/// Stack-backed growable byte buffer avoiding heap allocations for 99% of traces.
struct SmallBytes<const N: usize> {
    stack: [u8; N],
    len: usize,
    heap: Vec<u8>,
}

impl<const N: usize> SmallBytes<N> {
    #[inline]
    fn new() -> Self {
        Self {
            stack: [0; N],
            len: 0,
            heap: Vec::new(),
        }
    }
    #[inline]
    fn push(&mut self, b: u8) {
        if !self.heap.is_empty() {
            self.heap.push(b);
        } else if self.len < N {
            self.stack[self.len] = b;
            self.len += 1;
        } else {
            self.heap.reserve(N * 2);
            self.heap.extend_from_slice(&self.stack[..self.len]);
            self.heap.push(b);
        }
    }
    #[inline]
    fn extend_from_slice(&mut self, s: &[u8]) {
        if !self.heap.is_empty() {
            self.heap.extend_from_slice(s);
        } else if self.len + s.len() <= N {
            self.stack[self.len..self.len + s.len()].copy_from_slice(s);
            self.len += s.len();
        } else {
            self.heap.reserve((self.len + s.len()).max(N * 2));
            self.heap.extend_from_slice(&self.stack[..self.len]);
            self.heap.extend_from_slice(s);
        }
    }
    #[inline]
    fn as_slice(&self) -> &[u8] {
        if !self.heap.is_empty() {
            &self.heap
        } else {
            &self.stack[..self.len]
        }
    }
}

fn encode_points_into<const N: usize>(
    out: &mut SmallBytes<N>,
    pins: [u8; 16],
    is_v2: bool,
    host_len: usize,
    guest_rip_check: Option<u64>,
    mut iter: impl Iterator<Item = (u32, u64, u8)>,
) -> Option<u16> {
    if !is_v2 {
        out.extend_from_slice(&pins);
    }
    let Some((host0, rip0, len0)) = iter.next() else {
        return Some(0);
    };
    if let Some(base) = guest_rip_check
        && rip0.wrapping_sub(base) > u16::MAX as u64
    {
        return None;
    }
    if host0 as usize >= host_len || !(1..=15).contains(&len0) {
        return None;
    }
    out.extend_from_slice(&rip0.to_le_bytes());
    if host0 < 255 {
        out.push(host0 as u8);
    } else {
        out.push(0xff);
        out.extend_from_slice(&host0.to_le_bytes());
    }
    out.push(len0);
    let mut prev_host = host0;
    let mut prev_rip = rip0;
    let mut prev_len = len0;
    let mut count = 1usize;

    for (host, rip, len) in iter {
        if let Some(base) = guest_rip_check
            && rip.wrapping_sub(base) > u16::MAX as u64
        {
            return None;
        }
        if host as usize >= host_len || !(1..=15).contains(&len) || host < prev_host {
            return None;
        }
        let dh = host - prev_host;
        let seq = rip == prev_rip.wrapping_add(prev_len as u64);
        let word_aligned = (dh & 3) == 0;
        let dh_w = dh >> 2;
        if seq && word_aligned && dh_w < 16 {
            out.push(((dh_w as u8) << 4) | len);
        } else if seq && word_aligned && dh_w < 256 {
            out.push(0x00);
            out.push(dh_w as u8);
            out.push(len);
        } else if seq && word_aligned && dh_w <= u16::MAX as u32 {
            out.push(0x10);
            out.extend_from_slice(&(dh_w as u16).to_le_bytes());
            out.push(len);
        } else if word_aligned
            && dh_w < 256
            && let Ok(dr) = i32::try_from(rip.wrapping_sub(prev_rip) as i64)
        {
            out.push(0x20);
            out.push(dh_w as u8);
            out.extend_from_slice(&dr.to_le_bytes());
            out.push(len);
        } else {
            out.push(0x30);
            out.extend_from_slice(&dh.to_le_bytes());
            out.extend_from_slice(&rip.to_le_bytes());
            out.push(len);
        }
        prev_host = host;
        prev_rip = rip;
        prev_len = len;
        count += 1;
    }
    u16::try_from(count).ok()
}

fn encode_recipes_into<const N: usize>(
    out: &mut SmallBytes<N>,
    recipes: &[(u32, hex_state::FlagRecipe)],
) {
    for &(host_off, r) in recipes {
        let has_imm = r.imm != 0;
        let word_off = (host_off & 3) == 0 && (host_off >> 2) <= u16::MAX as u32;
        let tag = ((r.op as u8) & 0x3f)
            | (u8::from(has_imm) << 6)
            | (u8::from(!word_off) << 7);
        out.push(tag);
        if word_off {
            out.extend_from_slice(&((host_off >> 2) as u16).to_le_bytes());
        } else {
            out.extend_from_slice(&host_off.to_le_bytes());
        }
        out.push(r.width);
        out.push(r.lhs_reg);
        out.push(r.rhs_reg);
        if has_imm {
            out.extend_from_slice(&r.imm.to_le_bytes());
        }
    }
}

#[inline]
fn read_u16_le(s: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([s[i], s[i + 1]])
}
#[inline]
fn read_u32_le(s: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([s[i], s[i + 1], s[i + 2], s[i + 3]])
}
#[inline]
fn read_u64_le(s: &[u8], i: usize) -> u64 {
    u64::from_le_bytes([
        s[i],
        s[i + 1],
        s[i + 2],
        s[i + 3],
        s[i + 4],
        s[i + 5],
        s[i + 6],
        s[i + 7],
    ])
}

/// Zero-allocation, lock-free decoder for compressed point streams.
fn decode_point_at(data: &[u8], count: usize, offset: usize) -> Option<(u32, u64, u8)> {
    if count == 0 || data.len() < 10 {
        return None;
    }
    let mut cur_rip = read_u64_le(data, 0);
    let mut pos = 8usize;
    let mut cur_host = if data[pos] < 255 {
        let h = data[pos] as u32;
        pos += 1;
        h
    } else {
        if pos + 5 > data.len() {
            return None;
        }
        let h = read_u32_le(data, pos + 1);
        pos += 5;
        h
    };
    if pos >= data.len() {
        return None;
    }
    let mut cur_len = data[pos];
    pos += 1;
    if cur_host as usize > offset {
        return None;
    }
    let mut best = (cur_host, cur_rip, cur_len);
    for _ in 1..count {
        if pos >= data.len() {
            break;
        }
        let b = data[pos];
        pos += 1;
        let low = b & 0x0f;
        let (dh, next_rip, next_len) = if low != 0 {
            let dh = ((b >> 4) as u32) << 2;
            (dh, cur_rip.wrapping_add(cur_len as u64), low)
        } else {
            match b {
                0x00 => {
                    if pos + 2 > data.len() {
                        break;
                    }
                    let dh = (data[pos] as u32) << 2;
                    let len = data[pos + 1];
                    pos += 2;
                    (dh, cur_rip.wrapping_add(cur_len as u64), len)
                }
                0x10 => {
                    if pos + 3 > data.len() {
                        break;
                    }
                    let dh = (read_u16_le(data, pos) as u32) << 2;
                    let len = data[pos + 2];
                    pos += 3;
                    (dh, cur_rip.wrapping_add(cur_len as u64), len)
                }
                0x20 => {
                    if pos + 6 > data.len() {
                        break;
                    }
                    let dh = (data[pos] as u32) << 2;
                    let dr = read_u32_le(data, pos + 1) as i32;
                    let len = data[pos + 5];
                    pos += 6;
                    (dh, cur_rip.wrapping_add_signed(dr as i64), len)
                }
                _ => {
                    if pos + 13 > data.len() {
                        break;
                    }
                    let dh = read_u32_le(data, pos);
                    let rip = read_u64_le(data, pos + 4);
                    let len = data[pos + 12];
                    pos += 13;
                    (dh, rip, len)
                }
            }
        };
        cur_host = cur_host.wrapping_add(dh);
        cur_rip = next_rip;
        cur_len = next_len;
        if cur_host as usize > offset {
            break;
        }
        best = (cur_host, cur_rip, cur_len);
    }
    Some(best)
}

fn decode_recipe_at(data: &[u8], target_host: u32) -> hex_state::FlagRecipe {
    let mut pos = 0usize;
    while pos < data.len() {
        let tag = data[pos];
        pos += 1;
        let op = flag_op_from_u8(tag & 0x3f);
        let has_imm = (tag & 0x40) != 0;
        let wide_off = (tag & 0x80) != 0;
        let host_off = if wide_off {
            if pos + 4 > data.len() {
                break;
            }
            let h = read_u32_le(data, pos);
            pos += 4;
            h
        } else {
            if pos + 2 > data.len() {
                break;
            }
            let h = (read_u16_le(data, pos) as u32) << 2;
            pos += 2;
            h
        };
        if pos + 3 > data.len() {
            break;
        }
        let width = data[pos];
        let lhs_reg = data[pos + 1];
        let rhs_reg = data[pos + 2];
        pos += 3;
        let imm = if has_imm {
            if pos + 4 > data.len() {
                break;
            }
            let v = read_u32_le(data, pos) as i32;
            pos += 4;
            v
        } else {
            0
        };
        if host_off == target_host {
            return hex_state::FlagRecipe {
                op,
                width,
                lhs_reg,
                rhs_reg,
                imm,
            };
        }
        if host_off > target_host {
            break;
        }
    }
    hex_state::FlagRecipe::NONE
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

fn commit_encoded(
    host: usize,
    len: usize,
    epoch: Option<u64>,
    is_v2: bool,
    has_xmm_remap: bool,
    point_count: u16,
    pts_bytes: &[u8],
    rec_bytes: &[u8],
) -> bool {
    let Ok(host_len_u32) = u32::try_from(len) else {
        return false;
    };
    let Some(end) = host.checked_add(len) else {
        return false;
    };
    if point_count > POINT_COUNT_MASK
        || pts_bytes.len() > 0x7fff
        || rec_bytes.len() > 0x7fff
    {
        return false;
    }
    let has_recipes = !rec_bytes.is_empty();
    let mut blob = SmallBytes::<384>::new();
    push_varlen(&mut blob, pts_bytes.len());
    blob.extend_from_slice(pts_bytes);
    if has_recipes {
        push_varlen(&mut blob, rec_bytes.len());
        blob.extend_from_slice(rec_bytes);
    }
    if blob.as_slice().len() > UNWIND_CHUNK {
        return false;
    }
    let writer = Writer::acquire();
    let (floor, overlap) = read(|index| {
        let overlap = index
            .predecessor_strict(end)
            .is_some_and(|(sid, b)| b.end(sid) > host);
        (index.floor, overlap)
    });
    let epoch = epoch.unwrap_or(floor);
    if epoch < floor || overlap {
        return false;
    }
    let Some(blob_loc) = (unsafe { UNWIND_ARENA.append(blob.as_slice()) }) else {
        return false;
    };
    let count_flags = point_count
        | if is_v2 { FLAG_V2_PINS } else { 0 }
        | if has_xmm_remap { FLAG_XMM_REMAP } else { 0 }
        | if has_recipes { FLAG_HAS_RECIPES } else { 0 };
    let meta = BlockMeta {
        start_off: StartOff((host & SLAB_MASK) as u32),
        host_len: host_len_u32,
        blob_loc,
        epoch_delta: 0,
        count_flags,
    };
    let slab_id = host >> SLAB_SHIFT;
    let mut shared_frozen: Option<Arc<FrozenShard>> = None;
    writer.update(|index| {
        if index.insert_block_shared(slab_id, meta, epoch, &mut shared_frozen) {
            index.stats.live_blocks += 1;
            index.stats.live_points += point_count as usize;
        }
    });
    true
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
    register_trace_tuples_xmm(host, len, epoch, map, pins, recipes, [0xff, 0xff])
}

pub fn register_trace_tuples_xmm(
    host: usize,
    len: usize,
    epoch: u64,
    map: &[(u32, u64, u8)],
    pins: [u8; 16],
    recipes: &[(u32, hex_state::FlagRecipe)],
    xmm_remap: [u8; 2],
) -> bool {
    let is_v2 = pins == hex_state::V2_GPRS;
    if !is_v2 && pins.iter().any(|&r| !matches!(r, 0 | 20..=22 | 25..=27)) {
        return false;
    }
    let has_xmm_remap = is_v2 && (xmm_remap[0] < 14 || xmm_remap[1] < 14);
    let mut pts_buf = SmallBytes::<256>::new();
    if has_xmm_remap {
        pts_buf.extend_from_slice(&xmm_remap);
    }
    let Some(point_count) = encode_points_into(
        &mut pts_buf,
        pins,
        is_v2,
        len,
        None,
        map.iter().copied(),
    ) else {
        return false;
    };
    let mut rec_buf = SmallBytes::<128>::new();
    encode_recipes_into(&mut rec_buf, recipes);
    commit_encoded(
        host,
        len,
        Some(epoch),
        is_v2,
        has_xmm_remap,
        point_count,
        pts_buf.as_slice(),
        rec_buf.as_slice(),
    )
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
    if insn_map.is_empty() && pins.is_none() {
        return false;
    }
    let actual_pins = pins.unwrap_or_default();
    let is_v2 = actual_pins == hex_state::V2_GPRS;
    let mut pts_buf = SmallBytes::<256>::new();
    let Some(point_count) = encode_points_into(
        &mut pts_buf,
        actual_pins,
        is_v2,
        host_len,
        pins.is_none().then_some(guest_rip),
        insn_map
            .iter()
            .map(|e| (e.host_offset, e.guest_rip, e.guest_len)),
    ) else {
        return false;
    };
    let mut rec_buf = SmallBytes::<128>::new();
    encode_recipes_into(&mut rec_buf, recipes);
    commit_encoded(
        host_start,
        host_len,
        epoch,
        is_v2,
        false,
        point_count,
        pts_buf.as_slice(),
        rec_buf.as_slice(),
    )
}

/// Called by WARD after older JIT executions have quiesced. Both replicas
/// release retired maps before returning, including concurrent fault readers.
pub fn reclaim_before_epoch(min_live_epoch: u64) {
    let writer = Writer::acquire();
    if read(|index| index.floor >= min_live_epoch) {
        return;
    }
    let mut shared_frozen: Option<(Vec<Arc<FrozenShard>>, usize, usize)> = None;
    writer.update(|index| {
        index.floor = min_live_epoch;
        if let Some(active) = index.active.as_mut() {
            let base = active.base_epoch;
            active.blocks.retain(|b| {
                if b.epoch(base) >= min_live_epoch {
                    return true;
                }
                index.stats.live_blocks -= 1;
                index.stats.live_points -= b.point_count();
                index.stats.reclaimed_blocks += 1;
                false
            });
            if active.blocks.is_empty() {
                index.active = None;
            }
        }
        if let Some((ref new_frozen, dropped_blocks, dropped_points)) = shared_frozen {
            index.frozen = new_frozen.clone();
            index.stats.live_blocks -= dropped_blocks;
            index.stats.live_points -= dropped_points;
            index.stats.reclaimed_blocks += dropped_blocks;
        } else {
            let mut new_frozen = Vec::with_capacity(index.frozen.len());
            let mut dropped_blocks = 0usize;
            let mut dropped_points = 0usize;
            for shard in &index.frozen {
                let base = shard.base_epoch;
                if shard.blocks.iter().all(|b| b.epoch(base) >= min_live_epoch) {
                    new_frozen.push(Arc::clone(shard));
                } else {
                    let mut kept = Vec::new();
                    for &b in shard.blocks.iter() {
                        if b.epoch(base) >= min_live_epoch {
                            kept.push(b);
                        } else {
                            dropped_blocks += 1;
                            dropped_points += b.point_count();
                        }
                    }
                    if !kept.is_empty() {
                        new_frozen.push(Arc::new(FrozenShard {
                            slab_id: shard.slab_id,
                            base_epoch: shard.base_epoch,
                            blocks: kept.into_boxed_slice(),
                        }));
                    }
                }
            }
            if new_frozen.is_empty() {
                new_frozen.shrink_to_fit();
            }
            index.frozen = new_frozen.clone();
            index.stats.live_blocks -= dropped_blocks;
            index.stats.live_points -= dropped_points;
            index.stats.reclaimed_blocks += dropped_blocks;
            shared_frozen = Some((new_frozen, dropped_blocks, dropped_points));
        }
    });
    if read(|index| index.stats.live_blocks == 0) {
        unsafe {
            UNWIND_ARENA.reset_cursors();
        }
    }
}

/// Signal/SEH path. No locks, allocation, reference counting or deallocation.
pub fn lookup_host_pc(host_pc: usize) -> Option<(u64, u8)> {
    lookup_fault(host_pc).map(|(ip, len, _)| (ip, len))
}

pub fn lookup_fault(host_pc: usize) -> Option<(u64, u8, [u8; 16])> {
    lookup_fault_with_recipe(host_pc).map(|(ip, len, pins, _)| (ip, len, pins))
}

pub fn lookup_fault_with_recipe(
    host_pc: usize,
) -> Option<(u64, u8, [u8; 16], hex_state::FlagRecipe)> {
    lookup_fault_with_recipe_xmm(host_pc).map(|(ip, len, pins, rec, _)| (ip, len, pins, rec))
}

pub fn lookup_fault_with_recipe_xmm(
    host_pc: usize,
) -> Option<(u64, u8, [u8; 16], hex_state::FlagRecipe, [u8; 2])> {
    read(|index| {
        let (sid, block) = index.predecessor_inclusive(host_pc)?;
        if host_pc >= block.end(sid) {
            return None;
        }
        let offset = host_pc - block.start(sid);
        let (base_ptr, avail) = UNWIND_ARENA.get_raw(block.blob_loc)?;
        // SAFETY: writer finished initializing `[0..hdr+pts_len]` (and optional recipe range)
        // before Release-publishing `block` in the RCU bank; slices never extend past the blob.
        let (pts_len, hdr) = unsafe { read_varlen_raw(base_ptr, avail)? };
        if hdr + pts_len > avail {
            return None;
        }
        let raw = unsafe { core::slice::from_raw_parts(base_ptr.add(hdr), pts_len) };
        let (pins, xmm_remap, pts_data) = if block.is_v2() {
            if block.has_xmm_remap() {
                if raw.len() < 2 {
                    return None;
                }
                (hex_state::V2_GPRS, [raw[0], raw[1]], &raw[2..])
            } else {
                (hex_state::V2_GPRS, [0xff, 0xff], raw)
            }
        } else {
            if raw.len() < 16 {
                return None;
            }
            let mut p = [0u8; 16];
            p.copy_from_slice(&raw[..16]);
            (p, [0xff, 0xff], &raw[16..])
        };
        let (point_host, point_guest, point_len) =
            decode_point_at(pts_data, block.point_count(), offset)?;
        let recipe = if !block.has_recipes() {
            hex_state::FlagRecipe::NONE
        } else {
            let rec_off = hdr + pts_len;
            let rec_avail = avail - rec_off;
            let rec_ptr = unsafe { base_ptr.add(rec_off) };
            if let Some((rec_len, rhdr)) = unsafe { read_varlen_raw(rec_ptr, rec_avail) }
                && rhdr + rec_len <= rec_avail
            {
                let rec_slice = unsafe { core::slice::from_raw_parts(rec_ptr.add(rhdr), rec_len) };
                decode_recipe_at(rec_slice, point_host)
            } else {
                hex_state::FlagRecipe::NONE
            }
        };
        Some((point_guest, point_len, pins, recipe, xmm_remap))
    })
}
