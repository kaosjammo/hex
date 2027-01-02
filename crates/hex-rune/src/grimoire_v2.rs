//! Grimoire v2 — Persistent, self-validating disk cache for RUNE v2 traces.
//!
//! Stores compiled ARM64 v2 trace code, unwind maps, fault flag recipes, chain
//! link sites, secondary canonical entries, guest ranges, and discovered
//! unaligned `LDAPR`/`STLR` sites for the main PE image.
//!
//! Soundness invariants:
//! - Validated against exact PE identity (`image_base`, `img_anchor`,
//!   `timestamp`, `entry_rva`, `size_of_image`, executable-section hash),
//!   full host+compiler `abi_flags` + `CODEGEN_REV`, and full-file 64-bit hash.
//! - Only traces strictly inside committed read-only main-image sections with
//!   no external IAT devirtualization and no unimplemented stops are cached.
//! - Any SMC / protection / unmap callback touching `[image_base, image_end)`
//!   immediately disables both lookup and persistence for the process.
//! - Unaligned sites discovered on earlier runs pre-seed `tso_guard` before
//!   execution starts (`misalign_healed = 0` on warm runs); any newly discovered
//!   unaligned site rejects stale cached entries containing that RIP and
//!   overwrites them on exit.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use hex_charm::{LinkSite, PicSiteSpec, v2::V2Scratch};
use hex_state::{FlagOp, FlagRecipe};

pub const MAGIC: [u8; 8] = *b"HEXGRIM2";
pub const FORMAT_VERSION: u32 = 1;
/// Bump whenever RUNE v2 codegen, register mapping, or ABI layout changes.
pub const CODEGEN_REV: u32 = 89;
pub const HEADER_SIZE: usize = 88;
pub const DIR_ENTRY_SIZE: usize = 16;
pub const TRACE_HDR_SIZE: usize = 24;
/// Auto-enable cache for main PE images >= 256 KiB (unless `HEX_CACHE=0`).
#[allow(dead_code)]
pub const AUTO_MIN_IMAGE_SIZE: u32 = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageIdentity {
    pub image_base: u64,
    pub img_anchor: u64,
    pub timestamp: u32,
    pub size_of_image: u32,
    pub entry_rva: u32,
    pub text_hash: u64,
    pub abi_flags: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u32,
    pub codegen_rev: u32,
    pub file_checksum: u64,
    pub image_base: u64,
    pub img_anchor: u64,
    pub timestamp: u32,
    pub size_of_image: u32,
    pub entry_rva: u32,
    pub unaligned_count: u32,
    pub text_hash: u64,
    pub abi_flags: u64,
    pub unaligned_off: u32,
    pub entry_count: u32,
    pub dir_off: u32,
    pub reserved: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub guest_rva: u32,
    pub payload_off: u32,
    pub payload_len: u32,
    pub reserved: u32,
}

/// Fast 64-bit word-wise FNV/wy-style hash over arbitrary bytes (~1 ms per 10 MiB on ARM64).
pub struct FastHasher64 {
    acc: u64,
    total_len: usize,
    tail: [u8; 8],
    tail_len: usize,
}

impl FastHasher64 {
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;
    const K2: u64 = 0xbf58_476d_1ce4_e5b9;

    pub const fn new(seed: u64) -> Self {
        Self {
            acc: seed,
            total_len: 0,
            tail: [0; 8],
            tail_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len();
        if self.tail_len > 0 {
            let need = (8 - self.tail_len).min(data.len());
            self.tail[self.tail_len..self.tail_len + need].copy_from_slice(&data[..need]);
            self.tail_len += need;
            data = &data[need..];
            if self.tail_len == 8 {
                let w = u64::from_le_bytes(self.tail);
                self.acc = (self.acc ^ w).wrapping_mul(Self::K1);
                self.acc ^= self.acc >> 31;
                self.tail_len = 0;
            }
        }
        let mut chunks = data.chunks_exact(8);
        for c in &mut chunks {
            let w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
            self.acc = (self.acc ^ w).wrapping_mul(Self::K1);
            self.acc ^= self.acc >> 31;
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.tail[..rem.len()].copy_from_slice(rem);
            self.tail_len = rem.len();
        }
    }

    pub fn finish(mut self) -> u64 {
        if self.tail_len > 0 {
            let mut t = [0u8; 8];
            t[..self.tail_len].copy_from_slice(&self.tail[..self.tail_len]);
            let w = u64::from_le_bytes(t) ^ ((self.tail_len as u64) << 56);
            self.acc = (self.acc ^ w).wrapping_mul(Self::K2);
            self.acc ^= self.acc >> 29;
        }
        self.acc = (self.acc ^ (self.total_len as u64)).wrapping_mul(Self::K2);
        self.acc ^ (self.acc >> 32)
    }
}

pub fn fast_hash64(acc: u64, data: &[u8]) -> u64 {
    let mut h = FastHasher64::new(acc);
    h.update(data);
    h.finish()
}

pub fn compute_abi_flags(
    ibc: bool,
    chain: bool,
    c: hex_charm::CharmConfig,
) -> u64 {
    (ibc as u64)
        | ((chain as u64) << 1)
        | ((c.dead_flags as u64) << 2)
        | ((c.trace_fusion as u64) << 3)
        | ((c.has_lrcpc as u64) << 4)
        | ((c.has_lse as u64) << 5)
        | ((c.has_lse2 as u64) << 6)
        | ((c.gs_is_x18 as u64) << 7)
        | ((c.escape_tso as u64) << 8)
        | ((c.v2_diag_no_barriers as u64) << 9)
        | ((c.has_lrcpc2 as u64) << 10)
        | ((c.has_crc32 as u64) << 11)
        | ((c.single_thread as u64) << 12)
        | ((c.daz_active as u64) << 13)
        | ((c.fp_exact as u64) << 14)
        | ((c.strict_fp_nan as u64) << 15)
        | (((c.max_trace_blocks as u64) & 0xff) << 16)
        | (((c.max_trace_insns as u64) & 0xffff) << 24)
        | ((c.indirect_pic as u64) << 40)
        | (((c.loop_align as u64) & 0x3f) << 41)
        | ((c.fp_widen as u64) << 47)
        | ((CODEGEN_REV as u64) << 48)
}

#[inline]
fn read_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let s = bytes.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
fn read_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn flag_op_from_u8(v: u8) -> Option<FlagOp> {
    FlagOp::from_u8(v)
}

/// Encode a single pre-IBC trace from `V2Scratch` into `out` and return its byte length.
pub fn encode_trace_payload(
    out: &mut Vec<u8>,
    image_base: u64,
    guest_len: usize,
    cold_offset: usize,
    scratch: &V2Scratch,
) -> Option<usize> {
    let code_words = u32::try_from(scratch.code.len()).ok()?;
    let map_count = u16::try_from(scratch.insn_map.len()).ok()?;
    let recipe_count = u16::try_from(scratch.flag_recipes.len()).ok()?;
    let link_count = u16::try_from(scratch.link_sites.len()).ok()?;
    let alt_count = u16::try_from(scratch.alt_entries.len()).ok()?;
    let range_count = u16::try_from(scratch.guest_ranges.len()).ok()?;
    let pic_count = u16::try_from(scratch.pic_sites.len()).ok()?;
    let guest_len_u32 = u32::try_from(guest_len).ok()?;
    let cold_off_u32 = u32::try_from(cold_offset).ok()?;

    let start = out.len();
    let payload_size = TRACE_HDR_SIZE
        + (code_words as usize) * 4
        + (map_count as usize) * 9
        + (recipe_count as usize) * 12
        + (link_count as usize) * 12
        + (alt_count as usize) * 12
        + (range_count as usize) * 8
        + (pic_count as usize) * 18;
    out.reserve(payload_size);

    out.extend_from_slice(&guest_len_u32.to_le_bytes());
    out.extend_from_slice(&cold_off_u32.to_le_bytes());
    out.extend_from_slice(&code_words.to_le_bytes());
    out.extend_from_slice(&map_count.to_le_bytes());
    out.extend_from_slice(&recipe_count.to_le_bytes());
    out.extend_from_slice(&link_count.to_le_bytes());
    out.extend_from_slice(&alt_count.to_le_bytes());
    out.extend_from_slice(&range_count.to_le_bytes());
    out.extend_from_slice(&pic_count.to_le_bytes());

    for &w in &scratch.code {
        out.extend_from_slice(&w.to_le_bytes());
    }
    for &(host_off, rip, len) in &scratch.insn_map {
        let rva = u32::try_from(rip.checked_sub(image_base)?).ok()?;
        out.extend_from_slice(&host_off.to_le_bytes());
        out.extend_from_slice(&rva.to_le_bytes());
        out.push(len);
    }
    for &(host_off, r) in &scratch.flag_recipes {
        out.extend_from_slice(&host_off.to_le_bytes());
        out.push(r.op as u8);
        out.push(r.width);
        out.push(r.lhs_reg);
        out.push(r.rhs_reg);
        out.extend_from_slice(&r.imm.to_le_bytes());
    }
    for l in &scratch.link_sites {
        out.extend_from_slice(&l.host_offset.to_le_bytes());
        out.extend_from_slice(&l.target_rip.to_le_bytes());
    }
    for &(alt_rip, gate_off, hot_off) in &scratch.alt_entries {
        let rva = u32::try_from(alt_rip.checked_sub(image_base)?).ok()?;
        out.extend_from_slice(&rva.to_le_bytes());
        out.extend_from_slice(&gate_off.to_le_bytes());
        out.extend_from_slice(&hot_off.to_le_bytes());
    }
    for &(r_ip, r_len) in &scratch.guest_ranges {
        let rva = u32::try_from(r_ip.checked_sub(image_base)?).ok()?;
        let len_u32 = u32::try_from(r_len).ok()?;
        out.extend_from_slice(&rva.to_le_bytes());
        out.extend_from_slice(&len_u32.to_le_bytes());
    }
    for p in &scratch.pic_sites {
        out.extend_from_slice(&p.gate_off.to_le_bytes());
        out.extend_from_slice(&p.ibc_off.to_le_bytes());
        out.extend_from_slice(&p.ret_pad_off.to_le_bytes());
        out.extend_from_slice(&p.train_off.to_le_bytes());
        out.push(p.treg);
        out.push(u8::from(p.is_call));
    }
    Some(out.len() - start)
}

/// Decode a trace payload directly into `V2Scratch` (zero steady-state heap allocations).
/// Returns `Some((guest_len, cold_offset))` on success.
pub fn decode_trace_payload(
    payload: &[u8],
    image_base: u64,
    scratch: &mut V2Scratch,
) -> Option<(usize, usize)> {
    if payload.len() < TRACE_HDR_SIZE {
        return None;
    }
    let guest_len = read_u32(payload, 0)? as usize;
    let cold_offset = read_u32(payload, 4)? as usize;
    let code_words = read_u32(payload, 8)? as usize;
    let map_count = read_u16(payload, 12)? as usize;
    let recipe_count = read_u16(payload, 14)? as usize;
    let link_count = read_u16(payload, 16)? as usize;
    let alt_count = read_u16(payload, 18)? as usize;
    let range_count = read_u16(payload, 20)? as usize;
    let pic_count = read_u16(payload, 22)? as usize;

    let expected = TRACE_HDR_SIZE
        .checked_add(code_words.checked_mul(4)?)?
        .checked_add(map_count.checked_mul(9)?)?
        .checked_add(recipe_count.checked_mul(12)?)?
        .checked_add(link_count.checked_mul(12)?)?
        .checked_add(alt_count.checked_mul(12)?)?
        .checked_add(range_count.checked_mul(8)?)?
        .checked_add(pic_count.checked_mul(18)?)?;
    if payload.len() != expected {
        return None;
    }

    scratch.code.clear();
    scratch.insn_map.clear();
    scratch.flag_recipes.clear();
    scratch.link_sites.clear();
    scratch.links.clear();
    scratch.alt_entries.clear();
    scratch.guest_ranges.clear();
    scratch.pic_sites.clear();

    let mut pos = TRACE_HDR_SIZE;
    scratch.code.reserve(code_words);
    for _ in 0..code_words {
        scratch.code.push(read_u32(payload, pos)?);
        pos += 4;
    }
    scratch.insn_map.reserve(map_count);
    for _ in 0..map_count {
        let host_off = read_u32(payload, pos)?;
        let rva = read_u32(payload, pos + 4)?;
        let len = payload[pos + 8];
        scratch
            .insn_map
            .push((host_off, image_base.wrapping_add(rva as u64), len));
        pos += 9;
    }
    scratch.flag_recipes.reserve(recipe_count);
    for _ in 0..recipe_count {
        let host_off = read_u32(payload, pos)?;
        let op = flag_op_from_u8(payload[pos + 4])?;
        let width = payload[pos + 5];
        let lhs_reg = payload[pos + 6];
        let rhs_reg = payload[pos + 7];
        let imm = read_u32(payload, pos + 8)? as i32;
        scratch.flag_recipes.push((
            host_off,
            FlagRecipe {
                op,
                width,
                lhs_reg,
                rhs_reg,
                imm,
            },
        ));
        pos += 12;
    }
    scratch.link_sites.reserve(link_count);
    for _ in 0..link_count {
        let host_offset = read_u32(payload, pos)?;
        let target_rip = read_u64(payload, pos + 4)?;
        scratch.link_sites.push(LinkSite {
            host_offset,
            target_rip,
            is_call: false,
        });
        pos += 12;
    }
    scratch.alt_entries.reserve(alt_count);
    for _ in 0..alt_count {
        let rva = read_u32(payload, pos)?;
        let gate_off = read_u32(payload, pos + 4)?;
        let hot_off = read_u32(payload, pos + 8)?;
        scratch
            .alt_entries
            .push((image_base.wrapping_add(rva as u64), gate_off, hot_off));
        pos += 12;
    }
    scratch.guest_ranges.reserve(range_count);
    for _ in 0..range_count {
        let rva = read_u32(payload, pos)?;
        let len = read_u32(payload, pos + 4)? as usize;
        scratch
            .guest_ranges
            .push((image_base.wrapping_add(rva as u64), len));
        pos += 8;
    }
    let code_bytes = code_words.checked_mul(4)?;
    scratch.pic_sites.reserve(pic_count);
    for _ in 0..pic_count {
        let gate_off = read_u32(payload, pos)?;
        let ibc_off = read_u32(payload, pos + 4)?;
        let ret_pad_off = read_u32(payload, pos + 8)?;
        let train_off = read_u32(payload, pos + 12)?;
        let treg = payload[pos + 16];
        let is_call = match payload[pos + 17] {
            0 => false,
            1 => true,
            _ => return None,
        };
        if (gate_off | ibc_off | ret_pad_off | train_off) & 3 != 0
            || (gate_off as usize) >= code_bytes
            || (ibc_off as usize) >= code_bytes
            || (train_off as usize) >= code_bytes
            || (is_call && (ret_pad_off as usize) >= code_bytes)
            || (!is_call && ret_pad_off != 0)
            || (scratch.code[(gate_off / 4) as usize] & 0xfc00_0000) != 0x1400_0000
            || !hex_charm::v2::pic::is_valid_pic_treg(treg)
        {
            return None;
        }
        scratch.pic_sites.push(PicSiteSpec {
            gate_off,
            ibc_off,
            ret_pad_off,
            train_off,
            treg,
            is_call,
        });
        pos += 18;
    }
    Some((guest_len, cold_offset))
}

/// Validated read-only view over a mapped `HEXGRIM2` cache image.
pub struct LoadedGrimoire<'a> {
    pub bytes: &'a [u8],
    pub header: Header,
}

impl<'a> LoadedGrimoire<'a> {
    #[allow(dead_code)]
    pub fn parse_and_validate(bytes: &'a [u8], expected: ImageIdentity) -> Option<Self> {
        if bytes.len() < HEADER_SIZE || bytes[..8] != MAGIC {
            return None;
        }
        let version = read_u32(bytes, 8)?;
        let codegen_rev = read_u32(bytes, 12)?;
        if version != FORMAT_VERSION || codegen_rev != CODEGEN_REV {
            return None;
        }
        let file_checksum = read_u64(bytes, 16)?;
        let image_base = read_u64(bytes, 24)?;
        let img_anchor = read_u64(bytes, 32)?;
        let timestamp = read_u32(bytes, 40)?;
        let size_of_image = read_u32(bytes, 44)?;
        let entry_rva = read_u32(bytes, 48)?;
        let unaligned_count = read_u32(bytes, 52)?;
        let text_hash = read_u64(bytes, 56)?;
        let abi_flags = read_u64(bytes, 64)?;
        let unaligned_off = read_u32(bytes, 72)?;
        let entry_count = read_u32(bytes, 76)?;
        let dir_off = read_u32(bytes, 80)?;
        let reserved = read_u32(bytes, 84)?;

        if image_base != expected.image_base
            || img_anchor != expected.img_anchor
            || timestamp != expected.timestamp
            || size_of_image != expected.size_of_image
            || entry_rva != expected.entry_rva
            || text_hash != expected.text_hash
            || abi_flags != expected.abi_flags
        {
            return None;
        }
        let actual_checksum = fast_hash64(0xcbf2_9ce4_8422_2325, &bytes[24..]);
        if actual_checksum != file_checksum {
            return None;
        }
        let unaligned_end = (unaligned_off as usize)
            .checked_add((unaligned_count as usize).checked_mul(8)?)?;
        let dir_end = (dir_off as usize)
            .checked_add((entry_count as usize).checked_mul(DIR_ENTRY_SIZE)?)?;
        if unaligned_off as usize > bytes.len()
            || unaligned_end > bytes.len()
            || dir_off as usize > bytes.len()
            || dir_end > bytes.len()
        {
            return None;
        }
        Some(Self {
            bytes,
            header: Header {
                version,
                codegen_rev,
                file_checksum,
                image_base,
                img_anchor,
                timestamp,
                size_of_image,
                entry_rva,
                unaligned_count,
                text_hash,
                abi_flags,
                unaligned_off,
                entry_count,
                dir_off,
                reserved,
            },
        })
    }

    #[allow(dead_code)]
    pub fn unaligned_sites(&self, out: &mut Vec<u64>) {
        let base = self.header.unaligned_off as usize;
        let count = self.header.unaligned_count as usize;
        out.reserve(count);
        for i in 0..count {
            if let Some(rip) = read_u64(self.bytes, base + i * 8) {
                out.push(rip);
            }
        }
    }

    #[inline]
    pub fn dir_entry(&self, idx: usize) -> Option<DirEntry> {
        if idx >= self.header.entry_count as usize {
            return None;
        }
        let off = self.header.dir_off as usize + idx * DIR_ENTRY_SIZE;
        Some(DirEntry {
            guest_rva: read_u32(self.bytes, off)?,
            payload_off: read_u32(self.bytes, off + 4)?,
            payload_len: read_u32(self.bytes, off + 8)?,
            reserved: read_u32(self.bytes, off + 12)?,
        })
    }

    /// O(log N) binary search by `guest_rva`.
    #[allow(dead_code)]
    pub fn find_payload(&self, guest_rva: u32) -> Option<&'a [u8]> {
        let mut lo = 0usize;
        let mut hi = self.header.entry_count as usize;
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let e = self.dir_entry(mid)?;
            if e.guest_rva < guest_rva {
                lo = mid + 1;
            } else if e.guest_rva > guest_rva {
                hi = mid;
            } else {
                let start = e.payload_off as usize;
                let end = start.checked_add(e.payload_len as usize)?;
                return self.bytes.get(start..end);
            }
        }
        None
    }

    #[allow(dead_code)]
    pub fn lookup_into(&self, rip: u64, scratch: &mut V2Scratch) -> Option<(usize, usize)> {
        let rva = u32::try_from(rip.checked_sub(self.header.image_base)?).ok()?;
        if rva >= self.header.size_of_image {
            return None;
        }
        let payload = self.find_payload(rva)?;
        decode_trace_payload(payload, self.header.image_base, scratch)
    }
}

/// Build a complete serialized `HEXGRIM2` file by merging optional existing loaded
/// entries with newly recorded traces (last write per `guest_rva` wins, so
/// self-healed unaligned recompilations supersede earlier entries).
#[allow(dead_code)]
pub fn build_file(
    id: ImageIdentity,
    unaligned: &[u64],
    existing: Option<&LoadedGrimoire<'_>>,
    new_records: &[(u32, u32, u32)], // (guest_rva, buf_off, buf_len)
    new_buf: &[u8],
) -> Vec<u8> {
    // Source tag: false = existing, true = new_buf; seq = insertion order so latest wins.
    let mut entries: Vec<(u32, u32, bool, u32, u32)> = Vec::new();
    if let Some(ex) = existing {
        for i in 0..ex.header.entry_count as usize {
            if let Some(de) = ex.dir_entry(i) {
                entries.push((de.guest_rva, 0, false, de.payload_off, de.payload_len));
            }
        }
    }
    for (seq, &(rva, off, len)) in new_records.iter().enumerate() {
        entries.push((rva, (seq as u32).saturating_add(1), true, off, len));
    }
    entries.sort_unstable_by_key(|&(rva, seq, _, _, _)| (rva, seq));

    // Deduplicate by `guest_rva`, keeping the LAST (highest `seq`) entry.
    let mut dedup: Vec<(u32, bool, u32, u32)> = Vec::with_capacity(entries.len());
    for (rva, _, is_new, off, len) in entries {
        if let Some(last) = dedup.last_mut()
            && last.0 == rva
        {
            *last = (rva, is_new, off, len);
        } else {
            dedup.push((rva, is_new, off, len));
        }
    }

    let unaligned_off = HEADER_SIZE;
    let dir_off = unaligned_off + unaligned.len() * 8;
    let payload_base = dir_off + dedup.len() * DIR_ENTRY_SIZE;
    let total_payload: usize = dedup.iter().map(|e| e.3 as usize).sum();
    let mut out = Vec::with_capacity(payload_base + total_payload);
    out.resize(HEADER_SIZE, 0);

    for &rip in unaligned {
        out.extend_from_slice(&rip.to_le_bytes());
    }
    let mut cur_off = payload_base as u32;
    for &(rva, _, _, len) in &dedup {
        out.extend_from_slice(&rva.to_le_bytes());
        out.extend_from_slice(&cur_off.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        cur_off = cur_off.wrapping_add(len);
    }
    for &(_, is_new, off, len) in &dedup {
        let slice = if is_new {
            &new_buf[off as usize..(off + len) as usize]
        } else {
            &existing.unwrap().bytes[off as usize..(off + len) as usize]
        };
        out.extend_from_slice(slice);
    }

    // Write header fields.
    out[0..8].copy_from_slice(&MAGIC);
    out[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    out[12..16].copy_from_slice(&CODEGEN_REV.to_le_bytes());
    out[24..32].copy_from_slice(&id.image_base.to_le_bytes());
    out[32..40].copy_from_slice(&id.img_anchor.to_le_bytes());
    out[40..44].copy_from_slice(&id.timestamp.to_le_bytes());
    out[44..48].copy_from_slice(&id.size_of_image.to_le_bytes());
    out[48..52].copy_from_slice(&id.entry_rva.to_le_bytes());
    out[52..56].copy_from_slice(&(unaligned.len() as u32).to_le_bytes());
    out[56..64].copy_from_slice(&id.text_hash.to_le_bytes());
    out[64..72].copy_from_slice(&id.abi_flags.to_le_bytes());
    out[72..76].copy_from_slice(&(unaligned_off as u32).to_le_bytes());
    out[76..80].copy_from_slice(&(dedup.len() as u32).to_le_bytes());
    out[80..84].copy_from_slice(&(dir_off as u32).to_le_bytes());
    out[84..88].copy_from_slice(&0u32.to_le_bytes());
    let checksum = fast_hash64(0xcbf2_9ce4_8422_2325, &out[24..]);
    out[16..24].copy_from_slice(&checksum.to_le_bytes());
    out
}

/// Process-wide SMC / invalidation gate (shared by runtime & unit tests).
static DISABLED: AtomicBool = AtomicBool::new(false);
static IMG_BASE: AtomicU64 = AtomicU64::new(0);
static IMG_SIZE: AtomicU64 = AtomicU64::new(0);
static CODE_BASE: AtomicU64 = AtomicU64::new(0);
static CODE_END: AtomicU64 = AtomicU64::new(0);
static DISABLE_REASON: AtomicU64 = AtomicU64::new(0);

pub fn mark_dirty_range(addr: usize, len: usize) {
    let base = CODE_BASE.load(Ordering::Acquire);
    let end = CODE_END.load(Ordering::Acquire);
    if base == 0 || end <= base {
        return;
    }
    if len == 0 && addr == 0 {
        // Ignore global flushes before guest code has started running.
        return;
    }
    if len == 0
        || ((addr as u64) < end && (addr.saturating_add(len) as u64) > base)
    {
        DISABLE_REASON.store(addr as u64, Ordering::Relaxed);
        DISABLED.store(true, Ordering::Release);
    }
}

#[cfg(target_arch = "arm64ec")]
mod runtime_cache {
    use super::*;
    use crate::{
        config::Config,
        dispatch::read,
        runtime::{log, peb},
    };
    use alloc::format;
    use core::cell::UnsafeCell;
    use core::sync::atomic::Ordering::*;

    struct SpinLock<T> {
        locked: AtomicBool,
        data: UnsafeCell<T>,
    }
    unsafe impl<T: Send> Sync for SpinLock<T> {}
    impl<T> SpinLock<T> {
        const fn new(v: T) -> Self {
            Self {
                locked: AtomicBool::new(false),
                data: UnsafeCell::new(v),
            }
        }
        fn lock(&self) -> SpinGuard<'_, T> {
            while self
                .locked
                .compare_exchange_weak(false, true, Acquire, Relaxed)
                .is_err()
            {
                core::hint::spin_loop();
            }
            SpinGuard(self)
        }
    }
    struct SpinGuard<'a, T>(&'a SpinLock<T>);
    impl<T> core::ops::Deref for SpinGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            unsafe { &*self.0.data.get() }
        }
    }
    impl<T> core::ops::DerefMut for SpinGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            unsafe { &mut *self.0.data.get() }
        }
    }
    impl<T> Drop for SpinGuard<'_, T> {
        fn drop(&mut self) {
            self.0.locked.store(false, Release);
        }
    }

    #[repr(C)]
    struct Unicode {
        len: u16,
        cap: u16,
        data: *const u16,
    }
    #[repr(C)]
    struct Attributes {
        len: u32,
        root: usize,
        name: *const Unicode,
        flags: u32,
        sd: usize,
        qos: usize,
    }

    unsafe extern "system" {
        fn NtOpenFile(
            file: *mut usize,
            access: u32,
            attr: *const Attributes,
            io: *mut usize,
            share: u32,
            options: u32,
        ) -> i32;
        fn NtCreateFile(
            file: *mut usize,
            access: u32,
            attr: *const Attributes,
            io: *mut usize,
            alloc_size: *const i64,
            file_attrs: u32,
            share: u32,
            disposition: u32,
            options: u32,
            ea_buf: usize,
            ea_len: u32,
        ) -> i32;
        fn NtReadFile(
            file: usize,
            event: usize,
            apc: usize,
            ctx: usize,
            io: *mut usize,
            buf: *mut u8,
            len: u32,
            offset: *const i64,
            key: usize,
        ) -> i32;
        fn NtWriteFile(
            file: usize,
            event: usize,
            apc: usize,
            ctx: usize,
            io: *mut usize,
            buf: *const u8,
            len: u32,
            offset: usize,
            key: usize,
        ) -> i32;
        fn NtQueryInformationFile(
            file: usize,
            io: *mut usize,
            buf: *mut u64,
            len: u32,
            class: u32,
        ) -> i32;
        fn NtClose(handle: usize) -> i32;
    }

    struct Handle(usize);
    impl Drop for Handle {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    NtClose(self.0);
                }
            }
        }
    }

    const STREAM_WIN_SIZE: usize = 64 * 1024;

    struct StreamedGrimoire {
        file: Handle,
        header: Header,
        file_len: usize,
        dir: Vec<(u32, u32, u32)>,
        win_off: usize,
        win_len: usize,
        win_buf: Vec<u8>,
        tmp_buf: Vec<u8>,
    }

    impl StreamedGrimoire {
        fn read_exact_at(file: usize, offset: usize, dst: &mut [u8]) -> bool {
            let mut done = 0usize;
            let mut io = [0usize; 2];
            while done < dst.len() {
                let off = (offset + done) as i64;
                let chunk = (dst.len() - done).min(4 * 1024 * 1024);
                let st = unsafe {
                    NtReadFile(
                        file,
                        0,
                        0,
                        0,
                        io.as_mut_ptr(),
                        dst.as_mut_ptr().add(done),
                        chunk as u32,
                        &off as *const i64,
                        0,
                    )
                };
                if st < 0 || io[1] == 0 {
                    return false;
                }
                done += io[1];
            }
            true
        }

        fn lookup_into(&mut self, rip: u64, scratch: &mut V2Scratch) -> Option<(usize, usize)> {
            let base = self.header.image_base;
            let rva = u32::try_from(rip.checked_sub(base)?).ok()?;
            let idx = self.dir.binary_search_by_key(&rva, |&(k, _, _)| k).ok()?;
            let (_, off_u32, len_u32) = self.dir[idx];
            let off = off_u32 as usize;
            let len = len_u32 as usize;
            let end = off.checked_add(len)?;
            if end > self.file_len {
                return None;
            }
            if off >= self.win_off && end <= self.win_off + self.win_len {
                let s = off - self.win_off;
                return decode_trace_payload(&self.win_buf[s..s + len], base, scratch);
            }
            if len <= self.win_buf.len() {
                let want = self.win_buf.len().min(self.file_len - off);
                if !Self::read_exact_at(self.file.0, off, &mut self.win_buf[..want]) {
                    self.win_len = 0;
                    return None;
                }
                self.win_off = off;
                self.win_len = want;
                return decode_trace_payload(&self.win_buf[..len], base, scratch);
            }
            self.tmp_buf.resize(len, 0);
            if !Self::read_exact_at(self.file.0, off, &mut self.tmp_buf) {
                return None;
            }
            decode_trace_payload(&self.tmp_buf, base, scratch)
        }
    }

    struct RecordState {
        identity: Option<ImageIdentity>,
        nt_path: Vec<u16>,
        records: Vec<(u32, u32, u32)>,
        buf: Vec<u8>,
        spill_file: Option<Handle>,
        spilled_bytes: u64,
        spill_failed: bool,
        initial_unaligned_count: usize,
    }

    static STREAM: SpinLock<Option<StreamedGrimoire>> = SpinLock::new(None);
    static ACTIVE: AtomicBool = AtomicBool::new(false);
    static VIEW_CLOSING: AtomicBool = AtomicBool::new(false);
    static ENTRY_COUNT: AtomicU64 = AtomicU64::new(0);
    static LAST_HIT_TICK: AtomicU64 = AtomicU64::new(0);
    static HIT_COUNT: AtomicU64 = AtomicU64::new(0);
    static CNTFRQ_CACHED: AtomicU64 = AtomicU64::new(0);
    static REC: SpinLock<RecordState> = SpinLock::new(RecordState {
        identity: None,
        nt_path: Vec::new(),
        records: Vec::new(),
        buf: Vec::new(),
        spill_file: None,
        spilled_bytes: 0,
        spill_failed: false,
        initial_unaligned_count: 0,
    });

    #[inline]
    fn cntvct() -> u64 {
        let v: u64;
        unsafe {
            core::arch::asm!("mrs {}, cntvct_el0", out(reg) v, options(nostack, preserves_flags));
        }
        v
    }

    #[inline]
    fn cntfrq() -> u64 {
        let cached = CNTFRQ_CACHED.load(Relaxed);
        if cached != 0 {
            return cached;
        }
        let hz: u64;
        unsafe {
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack, preserves_flags));
        }
        let hz = hz.max(1);
        CNTFRQ_CACHED.store(hz, Relaxed);
        hz
    }

    fn probe_main_pe(cfg: Config) -> Option<(ImageIdentity, u64, u64)> {
        let base = unsafe { *((peb() + 0x10) as *const u64) };
        if base < 0x1_0000 {
            return None;
        }
        let mut dos = [0u8; 64];
        if read(base, &mut dos) != 64 || !dos.starts_with(b"MZ") {
            return None;
        }
        let lfanew = read_u32(&dos, 60)? as u64;
        if lfanew > 0x4000 {
            return None;
        }
        let mut nt = [0u8; 88];
        if read(base.wrapping_add(lfanew), &mut nt) != 88 || !nt.starts_with(b"PE\0\0\x64\x86") {
            return None;
        }
        let num_sections = read_u16(&nt, 6)? as usize;
        let timestamp = read_u32(&nt, 8)?;
        let opt_size = read_u16(&nt, 20)? as u64;
        let entry_rva = read_u32(&nt, 40)?;
        let size_of_image = read_u32(&nt, 80)?;
        if size_of_image == 0 || num_sections == 0 || num_sections > 96 {
            return None;
        }
        // Wine may write a randomized ASLR ImageBase into OptionalHeader.ImageBase (nt[48..56])
        // even when mapping at a fixed base; exclude those 8 bytes from the static PE hash.
        nt[48..56].fill(0);
        let mut text_hash = fast_hash64(0xcbf2_9ce4_8422_2325, &nt);
        let sec_table = base.wrapping_add(lfanew).wrapping_add(24).wrapping_add(opt_size);
        let mut sec = [0u8; 40];
        let mut chunk = [0u8; 4096];
        let mut hashed_bytes = 0usize;
        let mut code_lo = u64::MAX;
        let mut code_hi = 0u64;
        const MAX_HASH_BYTES: usize = 32 * 1024 * 1024;
        for s in 0..num_sections {
            if read(sec_table.wrapping_add((s * 40) as u64), &mut sec) != 40 {
                return None;
            }
            let vsize = read_u32(&sec, 8)? as usize;
            let vaddr = read_u32(&sec, 12)? as u64;
            let chars = read_u32(&sec, 36)?;
            text_hash = fast_hash64(text_hash, &sec);
            // Hash all executable code sections (`IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE`).
            if (chars & 0x2000_0020) != 0 && vsize > 0 && hashed_bytes < MAX_HASH_BYTES {
                let mut pos = 0usize;
                let limit = vsize.min(MAX_HASH_BYTES - hashed_bytes);
                let sec_base = base.wrapping_add(vaddr);
                code_lo = code_lo.min(sec_base);
                code_hi = code_hi.max(sec_base.saturating_add(vsize as u64));
                if crate::tso_guard::is_readonly(sec_base)
                    && let Some((_, ro_end)) = crate::tso_guard::ro_span_of(sec_base)
                    && ro_end >= sec_base.saturating_add(limit as u64)
                {
                    let slice = unsafe { core::slice::from_raw_parts(sec_base as *const u8, limit) };
                    text_hash = fast_hash64(text_hash, slice);
                    hashed_bytes += limit;
                } else {
                    while pos < limit {
                        let want = (limit - pos).min(chunk.len());
                        let got = read(sec_base.wrapping_add(pos as u64), &mut chunk[..want]);
                        if got == 0 {
                            break;
                        }
                        text_hash = fast_hash64(text_hash, &chunk[..got]);
                        pos += got;
                        hashed_bytes += got;
                    }
                }
            }
        }
        if code_lo >= code_hi {
            code_lo = base;
            code_hi = base.saturating_add(size_of_image as u64);
        }
        let abi_flags = compute_abi_flags(cfg.ibc, cfg.chain, cfg.charm);
        Some((
            ImageIdentity {
                image_base: base,
                img_anchor: cfg.charm.img_anchor,
                timestamp,
                size_of_image,
                entry_rva,
                text_hash,
                abi_flags,
            },
            code_lo,
            code_hi,
        ))
    }

    fn build_nt_path(dir: &[u16], id: ImageIdentity) -> Vec<u16> {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        h = fast_hash64(h, &id.image_base.to_le_bytes());
        h = fast_hash64(h, &id.timestamp.to_le_bytes());
        h = fast_hash64(h, &id.size_of_image.to_le_bytes());
        h = fast_hash64(h, &id.entry_rva.to_le_bytes());
        h = fast_hash64(h, &id.text_hash.to_le_bytes());
        h = fast_hash64(h, &id.abi_flags.to_le_bytes());

        let mut name: Vec<u16> = r"\??\".encode_utf16().collect();
        if dir.first() == Some(&47) {
            name.extend("Z:".encode_utf16());
        }
        name.extend(dir.iter().map(|&c| if c == 47 { 92 } else { c }));
        if name.last() != Some(&92) {
            name.push(92);
        }
        let fname = format!("hex-v2-{h:016x}.grim");
        name.extend(fname.encode_utf16());
        name
    }

    fn try_open_streamed(nt_path: &[u16], id: ImageIdentity) -> Option<(StreamedGrimoire, Vec<u64>)> {
        let len = u16::try_from(nt_path.len() * 2).ok()?;
        let unicode = Unicode {
            len,
            cap: len,
            data: nt_path.as_ptr(),
        };
        let attr = Attributes {
            len: size_of::<Attributes>() as u32,
            root: 0,
            name: &unicode,
            flags: 64,
            sd: 0,
            qos: 0,
        };
        let mut io = [0usize; 2];
        let mut file = Handle(0);
        unsafe {
            if NtOpenFile(&mut file.0, 0x100081, &attr, io.as_mut_ptr(), 5, 0x60) < 0 {
                return None;
            }
            let mut info = [0u64; 3];
            if NtQueryInformationFile(file.0, io.as_mut_ptr(), info.as_mut_ptr(), 24, 5) < 0 {
                return None;
            }
            let size = info[1] as usize;
            if size < HEADER_SIZE || size > 256 * 1024 * 1024 {
                return None;
            }
            let mut win_buf = alloc::vec![0u8; STREAM_WIN_SIZE];
            let first_len = size.min(STREAM_WIN_SIZE);
            if !StreamedGrimoire::read_exact_at(file.0, 0, &mut win_buf[..first_len]) {
                return None;
            }
            let hdr_bytes = &win_buf[..HEADER_SIZE];
            if hdr_bytes[..8] != MAGIC {
                return None;
            }
            let version = read_u32(hdr_bytes, 8)?;
            let codegen_rev = read_u32(hdr_bytes, 12)?;
            if version != FORMAT_VERSION || codegen_rev != CODEGEN_REV {
                return None;
            }
            let file_checksum = read_u64(hdr_bytes, 16)?;
            let image_base = read_u64(hdr_bytes, 24)?;
            let img_anchor = read_u64(hdr_bytes, 32)?;
            let timestamp = read_u32(hdr_bytes, 40)?;
            let size_of_image = read_u32(hdr_bytes, 44)?;
            let entry_rva = read_u32(hdr_bytes, 48)?;
            let unaligned_count = read_u32(hdr_bytes, 52)?;
            let text_hash = read_u64(hdr_bytes, 56)?;
            let abi_flags = read_u64(hdr_bytes, 64)?;
            let unaligned_off = read_u32(hdr_bytes, 72)?;
            let entry_count = read_u32(hdr_bytes, 76)?;
            let dir_off = read_u32(hdr_bytes, 80)?;
            let reserved = read_u32(hdr_bytes, 84)?;
            if image_base != id.image_base
                || img_anchor != id.img_anchor
                || timestamp != id.timestamp
                || size_of_image != id.size_of_image
                || entry_rva != id.entry_rva
                || text_hash != id.text_hash
                || abi_flags != id.abi_flags
            {
                return None;
            }
            let unaligned_end = (unaligned_off as usize)
                .checked_add((unaligned_count as usize).checked_mul(8)?)?;
            let dir_end = (dir_off as usize)
                .checked_add((entry_count as usize).checked_mul(DIR_ENTRY_SIZE)?)?;
            if unaligned_off as usize > size
                || unaligned_end > size
                || dir_off as usize > size
                || dir_end > size
            {
                return None;
            }
            // Stream-verify the full-file checksum in 64 KiB chunks (0 bytes mmap!).
            let mut hasher = FastHasher64::new(0xcbf2_9ce4_8422_2325);
            hasher.update(&win_buf[24..first_len]);
            let mut pos = first_len;
            while pos < size {
                let want = STREAM_WIN_SIZE.min(size - pos);
                if !StreamedGrimoire::read_exact_at(file.0, pos, &mut win_buf[..want]) {
                    return None;
                }
                hasher.update(&win_buf[..want]);
                pos += want;
            }
            if hasher.finish() != file_checksum {
                return None;
            }
            // Read unaligned sites and compact directory into small heap buffers (~260 KiB).
            let mut unaligned = Vec::with_capacity(unaligned_count as usize);
            if unaligned_count > 0 {
                let mut ubuf = alloc::vec![0u8; (unaligned_count as usize) * 8];
                if !StreamedGrimoire::read_exact_at(file.0, unaligned_off as usize, &mut ubuf) {
                    return None;
                }
                for c in ubuf.chunks_exact(8) {
                    unaligned.push(u64::from_le_bytes(c.try_into().ok()?));
                }
            }
            let mut dir = Vec::with_capacity(entry_count as usize);
            if entry_count > 0 {
                let total_dir = (entry_count as usize) * DIR_ENTRY_SIZE;
                let mut dpos = 0usize;
                while dpos < total_dir {
                    let want = ((total_dir - dpos).min(STREAM_WIN_SIZE) / DIR_ENTRY_SIZE) * DIR_ENTRY_SIZE;
                    if !StreamedGrimoire::read_exact_at(file.0, dir_off as usize + dpos, &mut win_buf[..want]) {
                        return None;
                    }
                    for c in win_buf[..want].chunks_exact(DIR_ENTRY_SIZE) {
                        let rva = u32::from_le_bytes(c[0..4].try_into().ok()?);
                        let off = u32::from_le_bytes(c[4..8].try_into().ok()?);
                        let len = u32::from_le_bytes(c[8..12].try_into().ok()?);
                        dir.push((rva, off, len));
                    }
                    dpos += want;
                }
            }
            let header = Header {
                version,
                codegen_rev,
                file_checksum,
                image_base,
                img_anchor,
                timestamp,
                size_of_image,
                entry_rva,
                unaligned_count,
                text_hash,
                abi_flags,
                unaligned_off,
                entry_count,
                dir_off,
                reserved,
            };
            Some((
                StreamedGrimoire {
                    file,
                    header,
                    file_len: size,
                    dir,
                    win_off: 0,
                    win_len: 0,
                    win_buf,
                    tmp_buf: Vec::new(),
                },
                unaligned,
            ))
        }
    }

    pub fn init(cfg: Config, cache_dir: &[u16], explicit_enable: bool) {
        if !cfg.v2 || cfg.hot || !cfg.cache {
            return;
        }
        let Some((id, code_lo, code_hi)) = probe_main_pe(cfg) else {
            return;
        };
        if !explicit_enable && id.size_of_image < AUTO_MIN_IMAGE_SIZE {
            return;
        }
        let dir: Vec<u16> = if !cache_dir.is_empty() {
            cache_dir.to_vec()
        } else {
            r"C:\windows\temp".encode_utf16().collect()
        };
        let nt_path = build_nt_path(&dir, id);
        IMG_BASE.store(id.image_base, Release);
        IMG_SIZE.store(id.size_of_image as u64, Release);
        CODE_BASE.store(code_lo, Release);
        CODE_END.store(code_hi, Release);
        DISABLED.store(false, Release);

        let mut initial_unaligned_count = 0usize;
        if let Some((streamed, unaligned)) = try_open_streamed(&nt_path, id) {
            initial_unaligned_count = unaligned.len();
            if !unaligned.is_empty() {
                crate::tso_guard::seed_unaligned(&unaligned);
            }
            let cnt = streamed.header.entry_count;
            ENTRY_COUNT.store(cnt as u64, Release);
            *STREAM.lock() = Some(streamed);
            VIEW_CLOSING.store(false, Release);
            LAST_HIT_TICK.store(cntvct(), Relaxed);
            // Pre-enable MULTI_THREADED only for large multithreaded applications
            // (>= 4,096 cached MT traces spanning >= 1 MiB of guest code, e.g. OpenTTD)
            // so warm launches hit Grimoire v2 from trace #1 instead of compiling and
            // flushing thousands of ST traces before the first CreateThread, while
            // keeping smaller/mixed binaries (e.g. multi-kernel suites) barrier-free
            // on their single-threaded phases.
            if cnt >= 4096 && code_hi.saturating_sub(code_lo) >= 1024 * 1024 {
                crate::dispatch::mark_multi_threaded_from_cache();
            }
        }

        let mut rec = REC.lock();
        rec.identity = Some(id);
        rec.nt_path = nt_path;
        rec.initial_unaligned_count = initial_unaligned_count;
        ACTIVE.store(true, Release);
    }

    #[inline]
    pub fn is_active() -> bool {
        ACTIVE.load(Acquire) && !DISABLED.load(Acquire)
    }

    pub fn lookup_into(rip: u64, scratch: &mut V2Scratch) -> Option<(usize, usize)> {
        if !is_active() || VIEW_CLOSING.load(Acquire) {
            return None;
        }
        let mut closed_now = false;
        let res = {
            let mut guard = STREAM.lock();
            if let Some(s) = guard.as_mut() {
                let r = s.lookup_into(rip, scratch);
                if r.is_some() {
                    let hits = HIT_COUNT.fetch_add(1, Relaxed) + 1;
                    LAST_HIT_TICK.store(cntvct(), Relaxed);
                    let total = ENTRY_COUNT.load(Relaxed);
                    if total >= 500 && hits * 100 >= total * 98 {
                        VIEW_CLOSING.store(true, Release);
                        *guard = None;
                        closed_now = true;
                    }
                }
                r
            } else {
                None
            }
        };
        if closed_now {
            trim_recorder_after_close();
        }
        let res = res?;
        // If a brand-new unaligned site was discovered during this run, reject any
        // cached trace whose instruction map contains that site so it recompiles cleanly.
        if crate::tso_guard::new_unaligned_count() > 0 {
            for &(_, ip, _) in &scratch.insn_map {
                if crate::tso_guard::is_new_unaligned(ip) {
                    return None;
                }
            }
        }
        Some(res)
    }

    fn trim_recorder_after_close() {
        let mut rec = REC.lock();
        if !rec.buf.is_empty() && !rec.spill_failed {
            if rec.spill_file.is_none() {
                rec.spill_file = open_spill_file(&rec.nt_path);
                if rec.spill_file.is_none() {
                    rec.spill_failed = true;
                }
            }
            if let Some(ref f) = rec.spill_file {
                if write_exact_at(f.0, rec.spilled_bytes as usize, &rec.buf) {
                    rec.spilled_bytes = rec.spilled_bytes.saturating_add(rec.buf.len() as u64);
                    rec.buf = Vec::new();
                } else {
                    rec.spill_failed = true;
                }
            }
        } else if rec.buf.is_empty() && rec.buf.capacity() > 0 {
            rec.buf = Vec::new();
        }
        rec.records.shrink_to_fit();
    }

    /// Release the streamed `.grim` reader (~320 KiB dir+window) and spill/shrink
    /// the recorder staging buffer once warmup settles.
    pub fn maybe_release_view() {
        if VIEW_CLOSING.load(Relaxed) {
            return;
        }
        if HIT_COUNT.load(Relaxed) < 1000 {
            return;
        }
        let last = LAST_HIT_TICK.load(Relaxed);
        let now = cntvct();
        if now.saturating_sub(last) < cntfrq() {
            return;
        }
        if VIEW_CLOSING
            .compare_exchange(false, true, SeqCst, Relaxed)
            .is_err()
        {
            return;
        }
        *STREAM.lock() = None;
        trim_recorder_after_close();
    }

    pub fn record_trace(
        rip: u64,
        guest_len: usize,
        cold_offset: usize,
        has_ext_iat: bool,
        unimplemented_rip: Option<u64>,
        scratch: &V2Scratch,
    ) {
        if !is_active()
            || VIEW_CLOSING.load(Acquire)
            || has_ext_iat
            || unimplemented_rip.is_some()
        {
            return;
        }
        let base = IMG_BASE.load(Acquire);
        let size = IMG_SIZE.load(Acquire);
        let end = base.saturating_add(size);
        if rip < base || rip >= end {
            return;
        }
        for &(r_ip, r_len) in &scratch.guest_ranges {
            if r_ip < base
                || r_ip.saturating_add(r_len as u64) > end
                || !crate::tso_guard::is_readonly(r_ip)
            {
                return;
            }
        }
        for &(alt_rip, _, _) in &scratch.alt_entries {
            if alt_rip < base || alt_rip >= end {
                return;
            }
        }
        for &(_, ip, _) in &scratch.insn_map {
            if ip < base || ip >= end {
                return;
            }
        }
        let rva = (rip - base) as u32;
        let mut rec = REC.lock();
        let local_off = rec.buf.len();
        let abs_off = rec.spilled_bytes.saturating_add(local_off as u64);
        if let Some(len) = encode_trace_payload(&mut rec.buf, base, guest_len, cold_offset, scratch)
            && let (Ok(off_u32), Ok(len_u32)) = (u32::try_from(abs_off), u32::try_from(len))
        {
            rec.records.push((rva, off_u32, len_u32));
            if rec.buf.len() >= STREAM_WIN_SIZE && !rec.spill_failed {
                if rec.spill_file.is_none() {
                    rec.spill_file = open_spill_file(&rec.nt_path);
                    if rec.spill_file.is_none() {
                        rec.spill_failed = true;
                    }
                }
                if let Some(ref f) = rec.spill_file {
                    if write_exact_at(f.0, rec.spilled_bytes as usize, &rec.buf) {
                        rec.spilled_bytes = rec.spilled_bytes.saturating_add(rec.buf.len() as u64);
                        rec.buf.clear();
                        if rec.buf.capacity() > STREAM_WIN_SIZE * 2 {
                            rec.buf.shrink_to(STREAM_WIN_SIZE);
                        }
                    } else {
                        rec.spill_failed = true;
                    }
                }
            }
        } else {
            rec.buf.truncate(local_off);
        }
    }

    fn open_spill_file(nt_path: &[u16]) -> Option<Handle> {
        let mut path = nt_path.to_vec();
        path.extend(".rec".encode_utf16());
        let len_u16 = u16::try_from(path.len() * 2).ok()?;
        let unicode = Unicode {
            len: len_u16,
            cap: len_u16,
            data: path.as_ptr(),
        };
        let attr = Attributes {
            len: size_of::<Attributes>() as u32,
            root: 0,
            name: &unicode,
            flags: 64,
            sd: 0,
            qos: 0,
        };
        let mut io = [0usize; 2];
        let mut handle = Handle(0);
        // DELETE | FILE_GENERIC_READ | FILE_GENERIC_WRITE with FILE_DELETE_ON_CLOSE so
        // abnormal process termination never leaves orphaned spill files behind.
        let status = unsafe {
            NtCreateFile(
                &mut handle.0,
                0x13019f,
                &attr,
                io.as_mut_ptr(),
                core::ptr::null(),
                0x80,
                0,
                5,
                0x1060,
                0,
                0,
            )
        };
        (status >= 0 && handle.0 != 0).then_some(handle)
    }

    fn write_exact_at(file: usize, offset: usize, src: &[u8]) -> bool {
        let mut done = 0usize;
        let mut io = [0usize; 2];
        while done < src.len() {
            let off = (offset + done) as i64;
            let chunk = (src.len() - done).min(4 * 1024 * 1024);
            let st = unsafe {
                NtWriteFile(
                    file,
                    0,
                    0,
                    0,
                    io.as_mut_ptr(),
                    src.as_ptr().add(done),
                    chunk as u32,
                    (&off as *const i64) as usize,
                    0,
                )
            };
            if st < 0 || io[1] == 0 {
                return false;
            }
            done += io[1];
        }
        true
    }

    pub fn flush_to_disk() {
        if DISABLED.load(Acquire) {
            log(format_args!(
                "grimoire_v2 disabled by dirty addr={:#x}",
                DISABLE_REASON.load(Relaxed)
            ));
            return;
        }
        if !ACTIVE.load(Acquire) {
            return;
        }
        ACTIVE.store(false, Release);
        let mut rec = REC.lock();
        let Some(id) = rec.identity else {
            return;
        };
        let unaligned = crate::tso_guard::snapshot_unaligned();
        let has_existing = ENTRY_COUNT.load(Acquire) > 0 || HIT_COUNT.load(Relaxed) > 0;
        if (rec.records.is_empty() || (has_existing && rec.records.len() < 128))
            && unaligned.len() <= rec.initial_unaligned_count
        {
            return;
        }
        VIEW_CLOSING.store(true, SeqCst);
        let mut existing_stream = STREAM.lock().take();
        if has_existing && existing_stream.is_none() {
            existing_stream = try_open_streamed(&rec.nt_path, id).map(|(s, _)| s);
        }

        // Build deduplicated directory without mapping or buffering the full file in RAM
        // (eliminates the ~37 MiB Peak PSS spike at ProcessTerm on large binaries like OpenTTD!).
        let ex_len = existing_stream.as_ref().map_or(0, |s| s.dir.len());
        let mut entries: Vec<(u32, u32, bool, u32, u32)> =
            Vec::with_capacity(ex_len + rec.records.len());
        if let Some(ex) = existing_stream.as_ref() {
            for &(rva, off, len) in &ex.dir {
                entries.push((rva, 0, false, off, len));
            }
        }
        for (seq, &(rva, off, len)) in rec.records.iter().enumerate() {
            entries.push((rva, (seq as u32).saturating_add(1), true, off, len));
        }
        entries.sort_unstable_by_key(|&(rva, seq, _, _, _)| (rva, seq));
        let mut dedup: Vec<(u32, bool, u32, u32)> = Vec::with_capacity(entries.len());
        for (rva, _, is_new, off, len) in entries {
            if let Some(last) = dedup.last_mut()
                && last.0 == rva
            {
                *last = (rva, is_new, off, len);
            } else {
                dedup.push((rva, is_new, off, len));
            }
        }

        let unaligned_off = HEADER_SIZE;
        let dir_off = unaligned_off + unaligned.len() * 8;
        let payload_base = dir_off + dedup.len() * DIR_ENTRY_SIZE;
        let mut hdr = [0u8; HEADER_SIZE];
        hdr[0..8].copy_from_slice(&MAGIC);
        hdr[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        hdr[12..16].copy_from_slice(&CODEGEN_REV.to_le_bytes());
        hdr[24..32].copy_from_slice(&id.image_base.to_le_bytes());
        hdr[32..40].copy_from_slice(&id.img_anchor.to_le_bytes());
        hdr[40..44].copy_from_slice(&id.timestamp.to_le_bytes());
        hdr[44..48].copy_from_slice(&id.size_of_image.to_le_bytes());
        hdr[48..52].copy_from_slice(&id.entry_rva.to_le_bytes());
        hdr[52..56].copy_from_slice(&(unaligned.len() as u32).to_le_bytes());
        hdr[56..64].copy_from_slice(&id.text_hash.to_le_bytes());
        hdr[64..72].copy_from_slice(&id.abi_flags.to_le_bytes());
        hdr[72..76].copy_from_slice(&(unaligned_off as u32).to_le_bytes());
        hdr[76..80].copy_from_slice(&(dedup.len() as u32).to_le_bytes());
        hdr[80..84].copy_from_slice(&(dir_off as u32).to_le_bytes());
        hdr[84..88].copy_from_slice(&0u32.to_le_bytes());

        // When merging with an existing open file, stage to `<nt_path>.tmp` (FILE_DELETE_ON_CLOSE)
        // in 64 KiB chunks, close the existing reader, then stream-copy `.tmp` -> `<nt_path>`.
        // When writing fresh (no existing file), stream directly to `<nt_path>`!
        let needs_tmp = existing_stream.is_some();
        let mut target_path = rec.nt_path.clone();
        if needs_tmp {
            target_path.extend(".tmp".encode_utf16());
        }
        let Some(len_u16) = u16::try_from(target_path.len() * 2).ok() else {
            return;
        };
        let unicode = Unicode {
            len: len_u16,
            cap: len_u16,
            data: target_path.as_ptr(),
        };
        let attr = Attributes {
            len: size_of::<Attributes>() as u32,
            root: 0,
            name: &unicode,
            flags: 64,
            sd: 0,
            qos: 0,
        };
        let mut io = [0usize; 2];
        let mut out_file = Handle(0);
        // If `needs_tmp`: DELETE | FILE_GENERIC_READ | FILE_GENERIC_WRITE = 0x13019f,
        // options = FILE_DELETE_ON_CLOSE (0x1000) | FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE (0x60).
        let (access, options) = if needs_tmp {
            (0x13019fu32, 0x1060u32)
        } else {
            (0x120116u32, 0x60u32)
        };
        let status = unsafe {
            NtCreateFile(
                &mut out_file.0,
                access,
                &attr,
                io.as_mut_ptr(),
                core::ptr::null(),
                0x80,
                0,
                5,
                options,
                0,
                0,
            )
        };
        if status < 0 {
            log(format_args!("grimoire_v2 save open failed status={status:#x}"));
            return;
        }

        let mut hasher = FastHasher64::new(0xcbf2_9ce4_8422_2325);
        hasher.update(&hdr[24..]);
        let mut stage = alloc::vec![0u8; STREAM_WIN_SIZE];
        let mut stage_len = 0usize;
        let mut file_pos = 0usize;
        let flush_stage = |file: usize, buf: &[u8], len: &mut usize, pos: &mut usize| -> bool {
            if *len == 0 {
                return true;
            }
            let ok = write_exact_at(file, *pos, &buf[..*len]);
            *pos += *len;
            *len = 0;
            ok
        };
        let mut push_bytes = |data: &[u8], hash: bool| -> bool {
            if hash {
                hasher.update(data);
            }
            let mut rem = data;
            while !rem.is_empty() {
                let space = stage.len() - stage_len;
                let take = rem.len().min(space);
                stage[stage_len..stage_len + take].copy_from_slice(&rem[..take]);
                stage_len += take;
                rem = &rem[take..];
                if stage_len == stage.len()
                    && !flush_stage(out_file.0, &stage, &mut stage_len, &mut file_pos)
                {
                    return false;
                }
            }
            true
        };

        if !push_bytes(&hdr, false) {
            return;
        }
        for &rip in &unaligned {
            if !push_bytes(&rip.to_le_bytes(), true) {
                return;
            }
        }
        let mut cur_off = payload_base as u32;
        for &(rva, _, _, len) in &dedup {
            let mut de = [0u8; DIR_ENTRY_SIZE];
            de[0..4].copy_from_slice(&rva.to_le_bytes());
            de[4..8].copy_from_slice(&cur_off.to_le_bytes());
            de[8..12].copy_from_slice(&len.to_le_bytes());
            if !push_bytes(&de, true) {
                return;
            }
            cur_off = cur_off.wrapping_add(len);
        }
        let mut copy_buf = alloc::vec![0u8; STREAM_WIN_SIZE];
        for &(_, is_new, off, len) in &dedup {
            if is_new {
                let off_u64 = off as u64;
                if off_u64 < rec.spilled_bytes {
                    let Some(ref sf) = rec.spill_file else {
                        return;
                    };
                    let mut left = len as usize;
                    let mut roff = off as usize;
                    while left > 0 {
                        let take = left.min(copy_buf.len());
                        if !StreamedGrimoire::read_exact_at(sf.0, roff, &mut copy_buf[..take]) {
                            return;
                        }
                        if !push_bytes(&copy_buf[..take], true) {
                            return;
                        }
                        roff += take;
                        left -= take;
                    }
                } else {
                    let rel = (off_u64 - rec.spilled_bytes) as usize;
                    let slice = &rec.buf[rel..rel + len as usize];
                    if !push_bytes(slice, true) {
                        return;
                    }
                }
            } else if let Some(ex) = existing_stream.as_ref() {
                let mut left = len as usize;
                let mut roff = off as usize;
                while left > 0 {
                    let take = left.min(copy_buf.len());
                    if !StreamedGrimoire::read_exact_at(ex.file.0, roff, &mut copy_buf[..take]) {
                        return;
                    }
                    if !push_bytes(&copy_buf[..take], true) {
                        return;
                    }
                    roff += take;
                    left -= take;
                }
            } else {
                return;
            }
        }
        if !flush_stage(out_file.0, &stage, &mut stage_len, &mut file_pos) {
            return;
        }
        let checksum = hasher.finish();
        hdr[16..24].copy_from_slice(&checksum.to_le_bytes());
        if !write_exact_at(out_file.0, 0, &hdr) {
            return;
        }
        let total_written = file_pos;

        // Free recording buffers and close existing reader BEFORE overwriting final path.
        let new_count = rec.records.len();
        rec.records = Vec::new();
        rec.buf = Vec::new();
        rec.spill_file = None;
        rec.spilled_bytes = 0;
        drop(dedup);
        drop(existing_stream);

        if needs_tmp {
            let Some(flen_u16) = u16::try_from(rec.nt_path.len() * 2).ok() else {
                return;
            };
            let funicode = Unicode {
                len: flen_u16,
                cap: flen_u16,
                data: rec.nt_path.as_ptr(),
            };
            let fattr = Attributes {
                len: size_of::<Attributes>() as u32,
                root: 0,
                name: &funicode,
                flags: 64,
                sd: 0,
                qos: 0,
            };
            let mut final_file = Handle(0);
            let st = unsafe {
                NtCreateFile(
                    &mut final_file.0,
                    0x120116,
                    &fattr,
                    io.as_mut_ptr(),
                    core::ptr::null(),
                    0x80,
                    0,
                    5,
                    0x60,
                    0,
                    0,
                )
            };
            if st < 0 {
                log(format_args!("grimoire_v2 save final open failed status={st:#x}"));
                return;
            }
            let mut pos = 0usize;
            while pos < total_written {
                let take = (total_written - pos).min(copy_buf.len());
                if !StreamedGrimoire::read_exact_at(out_file.0, pos, &mut copy_buf[..take])
                    || !write_exact_at(final_file.0, pos, &copy_buf[..take])
                {
                    log(format_args!("grimoire_v2 save stream copy failed at {pos}"));
                    return;
                }
                pos += take;
            }
        }
        if cfg!(feature = "trace") {
            log(format_args!(
                "grimoire_v2 saved bytes={} records={} unaligned={}",
                total_written,
                new_count,
                unaligned.len()
            ));
        }
    }
}

#[cfg(target_arch = "arm64ec")]
pub use runtime_cache::{flush_to_disk, init, lookup_into, maybe_release_view, record_trace};

pub fn dirty(addr: usize, len: usize) {
    mark_dirty_range(addr, len);
}

/// Prototype ASLR-relocatable, `MAP_SHARED` RO+X Grimoire v2 bundle format (`HEXGRIM3`).
///
/// Unlike v1 (`HEXGRIM2`), which pins `image_base` + `img_anchor` and copies trace bytes
/// into per-process private RWX `hex-ward` slabs (`Private_Dirty`), `HEXGRIM3`:
/// 1. Keys validity strictly on base-independent PE identity (`timestamp`, `size_of_image`,
///    `entry_rva`, `anchor_rva`, `text_hash`, `abi_flags`, `CODEGEN_REV`) so ASLR rebases
///    never invalidate the cache.
/// 2. Places all compiled ARM64 code in a 4 KiB-aligned read-only executable section
///    (`code_off..code_off+code_len`) that multiple processes can `mmap(PROT_READ|PROT_EXEC, MAP_SHARED)`
///    simultaneously with zero `Private_Dirty` COW overhead.
/// 3. Pre-links intra-bundle direct edges (`LinkSite`s whose target RVA is present in the
///    bundle) as immutable PC-relative `B #imm26` instructions at pack time; in-image guest
///    addresses within `±16 MiB` of `anchor_rva` already use `x11` (`img_anchor`), requiring
///    zero runtime patching across arbitrary guest ASLR bases.
#[allow(dead_code)]
pub mod reloc {
    use super::{CODEGEN_REV, FastHasher64, fast_hash64, read_u32, read_u64};
    use alloc::vec::Vec;

    pub const RELOC_MAGIC: [u8; 8] = *b"HEXGRIM3";
    pub const RELOC_FORMAT_VERSION: u32 = 2;
    pub const RELOC_HEADER_SIZE: usize = 80;
    pub const RELOC_DIR_ENTRY_SIZE: usize = 20;
    pub const PAGE_SIZE: usize = 4096;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RelocImageIdentity {
        pub timestamp: u32,
        pub size_of_image: u32,
        pub entry_rva: u32,
        pub anchor_rva: u32,
        pub text_hash: u64,
        pub abi_flags: u64,
    }

    impl RelocImageIdentity {
        /// Compute the runtime `x11` (`img_anchor`) register value for any ASLR `image_base`.
        #[inline]
        pub const fn runtime_anchor(&self, image_base: u64) -> u64 {
            image_base.wrapping_add(self.anchor_rva as u64) & !0xfff
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RelocDirEntry {
        pub guest_rva: u32,
        pub code_off: u32,
        pub code_len: u32,
        pub guest_len: u32,
        pub ext_links: u32,
    }

    /// Input trace record for building a shared RO+X `HEXGRIM3` bundle.
    pub struct RelocTraceInput<'a> {
        pub guest_rva: u32,
        pub guest_len: u32,
        /// Pure-PIC ARM64 code words (in-image guest addresses materialized via `x11` anchor).
        pub code: &'a [u32],
        /// Direct link sites: `(byte_offset_in_code, target_guest_rva)`.
        pub links: &'a [(u32, u32)],
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RelocBuildStats {
        pub trace_count: usize,
        pub code_bytes: usize,
        pub intra_links_patched: usize,
        pub external_links_kept: usize,
    }

    /// Pack traces into a 4 KiB-aligned `HEXGRIM3` shared RO+X bundle with PC-relative
    /// intra-bundle direct chaining resolved once at pack time.
    ///
    /// Returns `None` on invalid inputs: unaligned `anchor_rva`, empty/duplicate/OOB `guest_rva`,
    /// link site whose instruction is neither `B` (`0x1400_0000`) nor `BL` (`0x9400_0000`),
    /// or checked size/offset overflow.
    pub fn build_reloc_bundle(
        id: RelocImageIdentity,
        traces: &[RelocTraceInput<'_>],
    ) -> Option<(Vec<u8>, RelocBuildStats)> {
        if (id.anchor_rva as usize) % PAGE_SIZE != 0 {
            return None;
        }
        let mut order: Vec<usize> = (0..traces.len()).collect();
        order.sort_unstable_by_key(|&i| traces[i].guest_rva);

        // Reject duplicate or out-of-bounds `guest_rva`, and empty code slices.
        for (pos, &idx) in order.iter().enumerate() {
            let tr = &traces[idx];
            if tr.code.is_empty() || tr.guest_rva >= id.size_of_image {
                return None;
            }
            if pos > 0 && traces[order[pos - 1]].guest_rva == tr.guest_rva {
                return None;
            }
        }

        // Assign contiguous 4-byte-aligned offsets in the RO+X code section using checked math.
        let mut entries: Vec<RelocDirEntry> = Vec::with_capacity(order.len());
        let mut code_words: Vec<u32> = Vec::new();
        for &idx in &order {
            let tr = &traces[idx];
            let code_off_usize = code_words.len().checked_mul(4)?;
            let code_len_usize = tr.code.len().checked_mul(4)?;
            let code_off = u32::try_from(code_off_usize).ok()?;
            let code_len = u32::try_from(code_len_usize).ok()?;
            code_off.checked_add(code_len)?;
            code_words.extend_from_slice(tr.code);
            entries.push(RelocDirEntry {
                guest_rva: tr.guest_rva,
                code_off,
                code_len,
                guest_len: tr.guest_len,
                ext_links: 0,
            });
        }

        // Pre-link every intra-bundle LinkSite to an immutable PC-relative `B`/`BL #imm26`,
        // preserving the original opcode (`B` vs `BL`) and rejecting any non-branch opcode.
        let mut intra_links_patched = 0usize;
        let mut external_links_kept = 0usize;
        for (pos, &idx) in order.iter().enumerate() {
            let tr = &traces[idx];
            let base_word = (entries[pos].code_off / 4) as usize;
            let trace_bytes = tr.code.len().checked_mul(4)?;
            let mut ext = 0u32;
            for &(byte_off, target_rva) in tr.links {
                if byte_off % 4 != 0 || (byte_off as usize).checked_add(4)? > trace_bytes {
                    return None;
                }
                let src_word = base_word.checked_add((byte_off / 4) as usize)?;
                let orig = code_words[src_word];
                // Must be ARM64 unconditional `B` (0x1400_0000) or `BL` (0x9400_0000).
                if (orig & 0x7c00_0000) != 0x1400_0000 {
                    return None;
                }
                if let Ok(tgt_pos) = entries.binary_search_by_key(&target_rva, |e| e.guest_rva) {
                    let dst_word = (entries[tgt_pos].code_off / 4) as usize;
                    let delta = (dst_word as i64) - (src_word as i64);
                    if (-0x0200_0000..0x0200_0000).contains(&delta) {
                        let op = orig & 0xfc00_0000;
                        code_words[src_word] = op | ((delta as u32) & 0x03ff_ffff);
                        intra_links_patched += 1;
                        continue;
                    }
                }
                ext = ext.checked_add(1)?;
                external_links_kept += 1;
            }
            entries[pos].ext_links = ext;
        }

        let dir_off = RELOC_HEADER_SIZE;
        let dir_bytes = entries.len().checked_mul(RELOC_DIR_ENTRY_SIZE)?;
        let dir_end = dir_off.checked_add(dir_bytes)?;
        let code_off = dir_end.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
        let code_bytes = code_words.len().checked_mul(4)?;
        let code_padded = code_bytes.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
        let total_size = code_off.checked_add(code_padded)?;

        let entry_count_u32 = u32::try_from(entries.len()).ok()?;
        let dir_off_u32 = u32::try_from(dir_off).ok()?;
        let code_off_u32 = u32::try_from(code_off).ok()?;
        let code_bytes_u32 = u32::try_from(code_bytes).ok()?;

        let mut out = Vec::with_capacity(total_size);
        out.resize(RELOC_HEADER_SIZE, 0);
        for e in &entries {
            out.extend_from_slice(&e.guest_rva.to_le_bytes());
            out.extend_from_slice(&e.code_off.to_le_bytes());
            out.extend_from_slice(&e.code_len.to_le_bytes());
            out.extend_from_slice(&e.guest_len.to_le_bytes());
            out.extend_from_slice(&e.ext_links.to_le_bytes());
        }
        out.resize(code_off, 0);
        for &w in &code_words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.resize(total_size, 0);

        out[0..8].copy_from_slice(&RELOC_MAGIC);
        out[8..12].copy_from_slice(&RELOC_FORMAT_VERSION.to_le_bytes());
        out[12..16].copy_from_slice(&CODEGEN_REV.to_le_bytes());
        // [16..24] checksum written below
        out[24..28].copy_from_slice(&id.timestamp.to_le_bytes());
        out[28..32].copy_from_slice(&id.size_of_image.to_le_bytes());
        out[32..36].copy_from_slice(&id.entry_rva.to_le_bytes());
        out[36..40].copy_from_slice(&id.anchor_rva.to_le_bytes());
        out[40..48].copy_from_slice(&id.text_hash.to_le_bytes());
        out[48..56].copy_from_slice(&id.abi_flags.to_le_bytes());
        out[56..60].copy_from_slice(&entry_count_u32.to_le_bytes());
        out[60..64].copy_from_slice(&dir_off_u32.to_le_bytes());
        out[64..68].copy_from_slice(&code_off_u32.to_le_bytes());
        out[68..72].copy_from_slice(&code_bytes_u32.to_le_bytes());
        let csum = fast_hash64(0xcbf2_9ce4_8422_2325, &out[24..]);
        out[16..24].copy_from_slice(&csum.to_le_bytes());

        let stats = RelocBuildStats {
            trace_count: entries.len(),
            code_bytes,
            intra_links_patched,
            external_links_kept,
        };
        Some((out, stats))
    }

    /// Read-only view over a validated, page-aligned `HEXGRIM3` shared bundle.
    pub struct MappedRelocBundle<'a> {
        bytes: &'a [u8],
        pub id: RelocImageIdentity,
        entry_count: usize,
        dir_off: usize,
        code_off: usize,
        code_bytes: usize,
    }

    impl<'a> MappedRelocBundle<'a> {
        pub fn parse_and_validate(bytes: &'a [u8], expected: RelocImageIdentity) -> Option<Self> {
            if bytes.len() < RELOC_HEADER_SIZE || bytes[..8] != RELOC_MAGIC {
                return None;
            }
            let version = read_u32(bytes, 8)?;
            let rev = read_u32(bytes, 12)?;
            if version != RELOC_FORMAT_VERSION || rev != CODEGEN_REV {
                return None;
            }
            let csum = read_u64(bytes, 16)?;
            let id = RelocImageIdentity {
                timestamp: read_u32(bytes, 24)?,
                size_of_image: read_u32(bytes, 28)?,
                entry_rva: read_u32(bytes, 32)?,
                anchor_rva: read_u32(bytes, 36)?,
                text_hash: read_u64(bytes, 40)?,
                abi_flags: read_u64(bytes, 48)?,
            };
            if id != expected || (id.anchor_rva as usize) % PAGE_SIZE != 0 {
                return None;
            }
            let actual = fast_hash64(0xcbf2_9ce4_8422_2325, &bytes[24..]);
            if actual != csum {
                return None;
            }
            let entry_count = read_u32(bytes, 56)? as usize;
            let dir_off = read_u32(bytes, 60)? as usize;
            let code_off = read_u32(bytes, 64)? as usize;
            let code_bytes = read_u32(bytes, 68)? as usize;
            if dir_off < RELOC_HEADER_SIZE || code_off % PAGE_SIZE != 0 || code_bytes % 4 != 0 {
                return None;
            }
            let dir_end = dir_off.checked_add(entry_count.checked_mul(RELOC_DIR_ENTRY_SIZE)?)?;
            let code_end = code_off.checked_add(code_bytes)?;
            if dir_end > code_off || code_end > bytes.len() {
                return None;
            }
            let bundle = Self {
                bytes,
                id,
                entry_count,
                dir_off,
                code_off,
                code_bytes,
            };
            // Validate strictly increasing unique guest_rva < size_of_image and
            // 4-byte-aligned non-empty in-bounds code spans for every directory entry.
            let mut prev_rva: Option<u32> = None;
            for i in 0..entry_count {
                let e = bundle.dir_entry(i)?;
                if e.guest_rva >= id.size_of_image {
                    return None;
                }
                if prev_rva.is_some_and(|p| e.guest_rva <= p) {
                    return None;
                }
                prev_rva = Some(e.guest_rva);
                if e.code_off % 4 != 0 || e.code_len % 4 != 0 || e.code_len == 0 {
                    return None;
                }
                let span_end = (e.code_off as usize).checked_add(e.code_len as usize)?;
                if span_end > code_bytes {
                    return None;
                }
            }
            Some(bundle)
        }

        /// Immutable 4 KiB-aligned RO+X code section (suitable for `MAP_SHARED | PROT_READ | PROT_EXEC`).
        #[inline]
        pub fn code_section(&self) -> &'a [u8] {
            &self.bytes[self.code_off..self.code_off + self.code_bytes]
        }

        /// Hash of the immutable RO+X code section (proves zero COW mutation across processes).
        pub fn code_section_hash(&self) -> u64 {
            let mut h = FastHasher64::new(0x517c_c1b7_2722_0a95);
            h.update(self.code_section());
            h.finish()
        }

        fn dir_entry(&self, idx: usize) -> Option<RelocDirEntry> {
            let off = self.dir_off + idx * RELOC_DIR_ENTRY_SIZE;
            Some(RelocDirEntry {
                guest_rva: read_u32(self.bytes, off)?,
                code_off: read_u32(self.bytes, off + 4)?,
                code_len: read_u32(self.bytes, off + 8)?,
                guest_len: read_u32(self.bytes, off + 12)?,
                ext_links: read_u32(self.bytes, off + 16)?,
            })
        }

        /// Look up a guest RIP under ANY runtime ASLR `image_base`, returning its byte offset
        /// inside `code_section()` without copying or mutating a single byte of code.
        pub fn lookup_at_aslr_base(&self, rip: u64, runtime_image_base: u64) -> Option<RelocDirEntry> {
            let rva = u32::try_from(rip.checked_sub(runtime_image_base)?).ok()?;
            if rva >= self.id.size_of_image {
                return None;
            }
            let (mut lo, mut hi) = (0usize, self.entry_count);
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let e = self.dir_entry(mid)?;
                if e.guest_rva < rva {
                    lo = mid + 1;
                } else if e.guest_rva > rva {
                    hi = mid;
                } else {
                    return Some(e);
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_id() -> ImageIdentity {
        ImageIdentity {
            image_base: 0x14000_0000,
            img_anchor: 0x140a0_0000,
            timestamp: 0x6789_abcd,
            size_of_image: 0x0100_0000,
            entry_rva: 0x1234,
            text_hash: 0xdead_beef_cafe_babe,
            abi_flags: compute_abi_flags(true, true, hex_charm::CharmConfig::default()),
        }
    }

    fn make_scratch(base: u64, rva: u64, code_word: u32) -> V2Scratch {
        let mut s = V2Scratch::default();
        // [0]=body, [1]=pic gate (B +3 -> [4]), [2]=ibc, [3]=ret_pad, [4]=train (adr x9, .)
        s.code
            .extend_from_slice(&[code_word, 0x1400_0003, 0xd65f_03c0, 0xd503_201f, 0x1000_0009]);
        s.insn_map.push((0, base + rva, 3));
        s.flag_recipes.push((
            0,
            FlagRecipe {
                op: FlagOp::Sub,
                width: 64,
                lhs_reg: 0,
                rhs_reg: 1,
                imm: -4,
            },
        ));
        s.link_sites.push(LinkSite {
            host_offset: 4,
            target_rip: base + rva + 0x20,
            is_call: false,
        });
        s.alt_entries.push((base + rva + 0x10, 8, 4));
        s.guest_ranges.push((base + rva, 16));
        s.pic_sites.push(PicSiteSpec {
            gate_off: 4,
            ibc_off: 8,
            ret_pad_off: 12,
            train_off: 16,
            treg: 8,
            is_call: true,
        });
        s
    }

    #[test]
    fn grimoire_v2_roundtrip_merge_dedup_and_validation() {
        let id = sample_id();
        let s1 = make_scratch(id.image_base, 0x2000, 0x9100_0400);
        let s2 = make_scratch(id.image_base, 0x1000, 0x8b01_0000);
        let s2_healed = make_scratch(id.image_base, 0x1000, 0xaa02_03e0);

        let mut buf = Vec::new();
        let mut recs = Vec::new();
        for (rva, s) in [(0x2000u32, &s1), (0x1000u32, &s2), (0x1000u32, &s2_healed)] {
            let off = buf.len() as u32;
            let len = encode_trace_payload(&mut buf, id.image_base, 16, 4, s).unwrap() as u32;
            recs.push((rva, off, len));
        }
        let unaligned = [id.image_base + 0x1004, id.image_base + 0x2008];
        let file = build_file(id, &unaligned, None, &recs, &buf);

        let loaded = LoadedGrimoire::parse_and_validate(&file, id).expect("valid grimoire");
        assert_eq!(loaded.header.entry_count, 2);
        let mut got_unaligned = Vec::new();
        loaded.unaligned_sites(&mut got_unaligned);
        assert_eq!(got_unaligned, unaligned);

        // Verify healed entry (last write wins) for 0x1000 and normal entry for 0x2000.
        let mut out = V2Scratch::default();
        let (glen, coff) = loaded
            .lookup_into(id.image_base + 0x1000, &mut out)
            .expect("hit 0x1000");
        assert_eq!((glen, coff), (16, 4));
        assert_eq!(out.code, s2_healed.code);
        assert_eq!(out.insn_map, s2_healed.insn_map);
        assert_eq!(out.flag_recipes, s2_healed.flag_recipes);
        assert_eq!(out.link_sites.len(), 1);
        assert_eq!(out.link_sites[0].target_rip, s2_healed.link_sites[0].target_rip);
        assert_eq!(out.alt_entries, s2_healed.alt_entries);
        assert_eq!(out.guest_ranges, s2_healed.guest_ranges);
        assert_eq!(out.pic_sites, s2_healed.pic_sites);

        assert!(loaded.lookup_into(id.image_base + 0x2000, &mut out).is_some());
        assert_eq!(out.code, s1.code);
        assert!(loaded.lookup_into(id.image_base + 0x3000, &mut out).is_none());

        // Merge with an additional trace and verify all 3 survive.
        let s3 = make_scratch(id.image_base, 0x3000, 0x1400_0001);
        let mut buf2 = Vec::new();
        let len3 = encode_trace_payload(&mut buf2, id.image_base, 24, 8, &s3).unwrap() as u32;
        let merged = build_file(id, &unaligned, Some(&loaded), &[(0x3000, 0, len3)], &buf2);
        let loaded2 = LoadedGrimoire::parse_and_validate(&merged, id).expect("valid merged");
        assert_eq!(loaded2.header.entry_count, 3);
        assert!(loaded2.lookup_into(id.image_base + 0x3000, &mut out).is_some());
        assert_eq!(out.code, s3.code);

        // Corruption rejection: flipping any byte fails validation.
        let mut corrupt = merged.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0x01;
        assert!(LoadedGrimoire::parse_and_validate(&corrupt, id).is_none());

        // ASLR base / ABI / text_hash mismatch rejection.
        let mut wrong_base = id;
        wrong_base.image_base += 0x10000;
        assert!(LoadedGrimoire::parse_and_validate(&merged, wrong_base).is_none());

        let mut wrong_abi = id;
        wrong_abi.abi_flags ^= 1 << 4;
        assert!(LoadedGrimoire::parse_and_validate(&merged, wrong_abi).is_none());

        let mut wrong_text = id;
        wrong_text.text_hash ^= 1;
        assert!(LoadedGrimoire::parse_and_validate(&merged, wrong_text).is_none());
    }

    #[test]
    fn flag_op_roundtrip_all_variants() {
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
        for (i, &op) in ops.iter().enumerate() {
            assert_eq!(op as u8, i as u8);
            assert_eq!(flag_op_from_u8(op as u8), Some(op));
        }
        assert_eq!(flag_op_from_u8(ops.len() as u8), None);
    }

    #[test]
    fn grimoire_v2_dirty_revokes_on_overlap_only() {
        IMG_BASE.store(0x14000_0000, Ordering::Release);
        IMG_SIZE.store(0x0010_0000, Ordering::Release);
        CODE_BASE.store(0x14000_1000, Ordering::Release);
        CODE_END.store(0x14008_0000, Ordering::Release);
        DISABLED.store(false, Ordering::Release);

        // Unrelated heap address or non-code section (.idata/.data) does not disable.
        dirty(0x2000_0000, 0x1000);
        dirty(0x14009_0000, 0x1000);
        assert!(!DISABLED.load(Ordering::Acquire));

        // Overlapping executable code section immediately disables.
        dirty(0x14005_0000, 16);
        assert!(DISABLED.load(Ordering::Acquire));
    }

    #[test]
    fn compute_abi_flags_loop_align_uses_bits_41_to_47_without_colliding() {
        let mut c0 = hex_charm::CharmConfig::default();
        c0.indirect_pic = false;
        c0.loop_align = 0;
        let mut c32 = c0;
        c32.indirect_pic = true;
        c32.loop_align = 32;
        let f0 = compute_abi_flags(true, true, c0);
        let f32 = compute_abi_flags(true, true, c32);
        // Bit 40 encodes indirect PIC, bits 41..=47 encode `loop_align`, bits 48..=63 encode CODEGEN_REV.
        assert_eq!((f0 >> 40) & 1, 0);
        assert_eq!((f32 >> 40) & 1, 1);
        assert_eq!((f0 >> 41) & 0x7f, 0);
        assert_eq!((f32 >> 41) & 0x7f, 32);
        assert_eq!(f0 >> 48, CODEGEN_REV as u64);
        assert_eq!(f32 >> 48, CODEGEN_REV as u64);
        assert_ne!(f0, f32);
    }

    #[test]
    fn decode_trace_payload_rejects_corrupt_pic_sites() {
        let id = sample_id();
        let fresh = || make_scratch(id.image_base, 0x1000, 0x9100_0400);
        let mut out = V2Scratch::default();

        let encode = |s: &V2Scratch| {
            let mut buf = Vec::new();
            encode_trace_payload(&mut buf, id.image_base, 16, 16, s).unwrap();
            buf
        };
        assert!(decode_trace_payload(&encode(&fresh()), id.image_base, &mut out).is_some());

        // Unaligned gate_off
        let mut bad = fresh();
        bad.pic_sites[0].gate_off = 5;
        assert!(decode_trace_payload(&encode(&bad), id.image_base, &mut out).is_none());

        // OOB train_off
        let mut bad = fresh();
        bad.pic_sites[0].train_off = 20;
        assert!(decode_trace_payload(&encode(&bad), id.image_base, &mut out).is_none());

        // OOB ret_pad_off for CALL
        let mut bad = fresh();
        bad.pic_sites[0].ret_pad_off = 20;
        assert!(decode_trace_payload(&encode(&bad), id.image_base, &mut out).is_none());

        // Non-zero ret_pad_off for JMP
        let mut bad = fresh();
        bad.pic_sites[0].is_call = false;
        assert!(decode_trace_payload(&encode(&bad), id.image_base, &mut out).is_none());

        // gate_off pointing to non-B instruction (index 0 is ADD)
        let mut bad = fresh();
        bad.pic_sites[0].gate_off = 0;
        assert!(decode_trace_payload(&encode(&bad), id.image_base, &mut out).is_none());

        // Invalid treg (IMG_ANCHOR x11, ARM64EC forbidden x13, OOB 32)
        for bad_reg in [11u8, 13, 28, 32] {
            let mut bad = fresh();
            bad.pic_sites[0].treg = bad_reg;
            assert!(
                decode_trace_payload(&encode(&bad), id.image_base, &mut out).is_none(),
                "must reject treg={bad_reg}"
            );
        }
    }

    #[test]
    fn reloc_grimoire_v2_serves_multiple_aslr_bases_with_zero_code_mutation() {
        use super::reloc::*;
        let id = RelocImageIdentity {
            timestamp: 0x6789_abcd,
            size_of_image: 0x0120_0000, // 18 MiB (OpenTTD-class)
            entry_rva: 0x1000,
            anchor_rva: 0x00a0_0000,
            text_hash: 0xfeed_face_cafe_beef,
            abi_flags: compute_abi_flags(true, true, hex_charm::CharmConfig::default()),
        };
        // Trace A at RVA 0x1000 has:
        // - word 1 (byte 4): B placeholder -> intra-bundle Trace B (RVA 0x2000)
        // - word 2 (byte 8): BL placeholder -> intra-bundle Trace B (RVA 0x2000)
        // - word 3 (byte 12): B placeholder -> external RVA 0x9000 (not in bundle)
        let code_a = [0x9100_0400u32, 0x1400_0000, 0x9400_0000, 0x1400_0000];
        let code_b = [0x9100_0800u32, 0xd65f_03c0];
        let (bundle, stats) = build_reloc_bundle(
            id,
            &[
                RelocTraceInput {
                    guest_rva: 0x2000,
                    guest_len: 8,
                    code: &code_b,
                    links: &[],
                },
                RelocTraceInput {
                    guest_rva: 0x1000,
                    guest_len: 16,
                    code: &code_a,
                    links: &[(4, 0x2000), (8, 0x2000), (12, 0x9000)],
                },
            ],
        )
        .expect("valid bundle build");
        assert_eq!(stats.trace_count, 2);
        assert_eq!(stats.intra_links_patched, 2);
        assert_eq!(stats.external_links_kept, 1);
        assert_eq!(bundle.len() % PAGE_SIZE, 0);

        // Two distinct processes map the exact same RO+X bundle at two different ASLR bases.
        let view_a = MappedRelocBundle::parse_and_validate(&bundle, id).expect("valid bundle A");
        let view_b = MappedRelocBundle::parse_and_validate(&bundle, id).expect("valid bundle B");
        let aslr_base_1 = 0x0000_0001_4000_0000u64;
        let aslr_base_2 = 0x0000_7ff6_2100_0000u64;
        assert_eq!(id.runtime_anchor(aslr_base_1), 0x0000_0001_40a0_0000);
        assert_eq!(id.runtime_anchor(aslr_base_2), 0x0000_7ff6_21a0_0000);

        let ea1 = view_a.lookup_at_aslr_base(aslr_base_1 + 0x1000, aslr_base_1).unwrap();
        let ea2 = view_b.lookup_at_aslr_base(aslr_base_2 + 0x1000, aslr_base_2).unwrap();
        let eb2 = view_b.lookup_at_aslr_base(aslr_base_2 + 0x2000, aslr_base_2).unwrap();
        assert_eq!(ea1, ea2);
        assert_eq!(ea1.code_off, 0);
        assert_eq!(eb2.code_off, 16);
        assert_eq!(ea1.ext_links, 1);

        // Word 1 (src word 1 -> dst word 4) preserved `B` (+3); word 2 (src word 2 -> dst word 4) preserved `BL` (+2).
        let w1 = u32::from_le_bytes(view_a.code_section()[4..8].try_into().unwrap());
        let w2 = u32::from_le_bytes(view_a.code_section()[8..12].try_into().unwrap());
        let w3 = u32::from_le_bytes(view_a.code_section()[12..16].try_into().unwrap());
        assert_eq!(w1, 0x1400_0003);
        assert_eq!(w2, 0x9400_0002);
        assert_eq!(w3, 0x1400_0000); // external link untouched
        assert_eq!(view_a.code_section_hash(), view_b.code_section_hash());

        // Builder rejections: duplicate guest_rva, non-B/BL link opcode, unaligned anchor_rva.
        assert!(
            build_reloc_bundle(
                id,
                &[
                    RelocTraceInput { guest_rva: 0x1000, guest_len: 8, code: &code_b, links: &[] },
                    RelocTraceInput { guest_rva: 0x1000, guest_len: 8, code: &code_b, links: &[] },
                ],
            )
            .is_none()
        );
        let bad_link_code = [0xd280_0006u32, 0xd65f_03c0];
        assert!(
            build_reloc_bundle(
                id,
                &[RelocTraceInput { guest_rva: 0x1000, guest_len: 8, code: &bad_link_code, links: &[(0, 0x2000)] }],
            )
            .is_none()
        );
        assert!(
            build_reloc_bundle(
                RelocImageIdentity { anchor_rva: 0x00a0_0004, ..id },
                &[RelocTraceInput { guest_rva: 0x1000, guest_len: 8, code: &code_b, links: &[] }],
            )
            .is_none()
        );

        // Parser rejections on malformed bundles (recomputed checksum to test structural validation).
        let rehash = |buf: &mut [u8]| {
            let csum = fast_hash64(0xcbf2_9ce4_8422_2325, &buf[24..]);
            buf[16..24].copy_from_slice(&csum.to_le_bytes());
        };
        // 1. dir_off overlapping header (< RELOC_HEADER_SIZE)
        let mut bad_dir = bundle.clone();
        bad_dir[60..64].copy_from_slice(&16u32.to_le_bytes());
        rehash(&mut bad_dir);
        assert!(MappedRelocBundle::parse_and_validate(&bad_dir, id).is_none());
        // 2. Unsorted / duplicate directory guest_rva
        let mut bad_order = bundle.clone();
        bad_order[RELOC_HEADER_SIZE + RELOC_DIR_ENTRY_SIZE..RELOC_HEADER_SIZE + RELOC_DIR_ENTRY_SIZE + 4]
            .copy_from_slice(&0x1000u32.to_le_bytes());
        rehash(&mut bad_order);
        assert!(MappedRelocBundle::parse_and_validate(&bad_order, id).is_none());
        // 3. Directory entry code_len == 0
        let mut bad_len = bundle.clone();
        bad_len[RELOC_HEADER_SIZE + 8..RELOC_HEADER_SIZE + 12].copy_from_slice(&0u32.to_le_bytes());
        rehash(&mut bad_len);
        assert!(MappedRelocBundle::parse_and_validate(&bad_len, id).is_none());
        // 4. Directory entry code_off unaligned
        let mut bad_align = bundle.clone();
        bad_align[RELOC_HEADER_SIZE + 4..RELOC_HEADER_SIZE + 8].copy_from_slice(&2u32.to_le_bytes());
        rehash(&mut bad_align);
        assert!(MappedRelocBundle::parse_and_validate(&bad_align, id).is_none());
        // 5. Directory entry span past code_bytes
        let mut bad_oob = bundle.clone();
        bad_oob[RELOC_HEADER_SIZE + 8..RELOC_HEADER_SIZE + 12].copy_from_slice(&4096u32.to_le_bytes());
        rehash(&mut bad_oob);
        assert!(MappedRelocBundle::parse_and_validate(&bad_oob, id).is_none());

        // Strict invalidation on SMC / text_hash / anchor_rva / abi_flags mismatch or byte flip.
        let bad_hash = RelocImageIdentity { text_hash: id.text_hash ^ 1, ..id };
        assert!(MappedRelocBundle::parse_and_validate(&bundle, bad_hash).is_none());
        let bad_anchor = RelocImageIdentity { anchor_rva: 0x0080_0000, ..id };
        assert!(MappedRelocBundle::parse_and_validate(&bundle, bad_anchor).is_none());
        let mut tampered = bundle.clone();
        tampered[4096] ^= 1;
        assert!(MappedRelocBundle::parse_and_validate(&tampered, id).is_none());
    }
}
