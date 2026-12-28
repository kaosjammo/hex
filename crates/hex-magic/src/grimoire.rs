//! HEXPACK v1. Integers are little-endian, with no implicit padding. The
//! header and directory are followed by code, relocations, links, unwind
//! points and a trailing FNV-1a-64 over all preceding bytes. This detects
//! corruption only. Execute code exclusively from a trusted cache after
//! checking the image identity and compiler flags.
//!
//! Relocation word offsets are global. Link and unwind byte offsets are
//! relative to their block, as in CHARM. After rebasing, copy the code in
//! one operation to executable storage and flush its instruction cache.
use alloc::vec::Vec;
use core::fmt;

pub const MAGIC: &[u8; 8] = b"HEXPACK\0";
pub const VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Magic,
    Version,
    Length,
    Checksum,
    Directory,
    Relocation,
    Link,
    Unwind,
    AddressOverflow,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid HEXPACK ({self:?})")
    }
}
impl core::error::Error for Error {}

// Define each record's wire layout once. Never cast a possibly unaligned
// input slice to a native struct or serialise Rust padding.
trait Wire: Sized {
    const SIZE: usize;
    fn read(src: &mut &[u8]) -> Result<Self, Error>;
    fn write(&self, dst: &mut Vec<u8>);
}
impl<const N: usize> Wire for [u8; N] {
    const SIZE: usize = N;
    fn read(src: &mut &[u8]) -> Result<Self, Error> {
        let (bytes, tail) = src.split_first_chunk::<N>().ok_or(Error::Length)?;
        *src = tail;
        Ok(*bytes)
    }
    fn write(&self, dst: &mut Vec<u8>) {
        dst.extend_from_slice(self);
    }
}
macro_rules! integer {
    ($($ty:ty),*) => {$(
        impl Wire for $ty {
            const SIZE: usize = size_of::<Self>();
            fn read(src: &mut &[u8]) -> Result<Self, Error> {
                Ok(Self::from_le_bytes(Wire::read(src)?))
            }
            fn write(&self, dst: &mut Vec<u8>) { self.to_le_bytes().write(dst); }
        }
    )*};
}
integer!(u8, u16, u32, u64);
macro_rules! record {
    ($name:ident { $($field:ident: $ty:ty),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct $name { $(pub $field: $ty),+ }
        impl Wire for $name {
            const SIZE: usize = 0 $(+ <$ty>::SIZE)+;
            fn read(src: &mut &[u8]) -> Result<Self, Error> {
                Ok(Self { $($field: Wire::read(src)?),+ })
            }
            fn write(&self, dst: &mut Vec<u8>) { $(self.$field.write(dst);)+ }
        }
    };
}
record!(ImageId {
    timestamp: u32,
    size_of_image: u32,
    entry_rva: u32,
    code_crc64: u64,
});
record!(Header {
    image: ImageId,
    preferred_base: u64,
    charm_flags: u32,
    block_count: u32,
    code_words_len: u32,
    reloc_count: u32,
    link_site_count: u32,
    unwind_count: u32,
});
record!(Block {
    guest_rva: u32,
    guest_len: u32,
    insn_count: u16,
    pins: [u8; 16],
    code_word_offset: u32,
    code_word_len: u32,
    reloc_start: u32,
    reloc_len: u32,
    link_start: u32,
    link_len: u32,
    unwind_start: u32,
    unwind_len: u32,
});
record!(VaReloc {
    word_offset: u32,
    rva: u32,
    reg: u8
});
record!(LinkSiteRva {
    host_offset: u32,
    target_rva: u32,
    is_call: u8
});
record!(UnwindPoint {
    host_offset: u32,
    guest_rva: u32,
    guest_len: u8
});

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Grimoire {
    pub image: ImageId,
    pub preferred_base: u64,
    pub charm_flags: u32,
    pub blocks: Vec<Block>,
    pub code: Vec<u32>,
    pub relocs: Vec<VaReloc>,
    pub links: Vec<LinkSiteRva>,
    pub unwind: Vec<UnwindPoint>,
}

fn checksum(bytes: &[u8]) -> u64 {
    update_checksum(0xcbf29ce484222325, bytes)
}
fn update_checksum(sum: u64, bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(sum, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x100000001b3))
}

fn words(reg: u8, va: u64) -> [u32; 4] {
    core::array::from_fn(|i| {
        let op = if i == 0 { 0xd2800000 } else { 0xf2800000 };
        op | ((i as u32) << 21) | (((va >> (16 * i)) as u32 & 0xffff) << 5) | u32::from(reg)
    })
}

/// Validate every site before changing any words. Accepts repeated rebases.
/// Sites must be sorted, disjoint and point at the specified X register.
pub fn patch_va_relocs(
    code: &mut [u32],
    relocs: &[VaReloc],
    actual_base: u64,
) -> Result<(), Error> {
    let mut end = 0;
    for r in relocs {
        let start = r.word_offset as usize;
        end = site_end(r, end, code.len())?;
        let expected = words(r.reg, 0);
        if code[start..end]
            .iter()
            .zip(expected)
            .any(|(word, op)| word & !(0xffff << 5) != op)
        {
            return Err(Error::Relocation);
        }
        actual_base
            .checked_add(r.rva.into())
            .ok_or(Error::AddressOverflow)?;
    }
    for r in relocs {
        let start = r.word_offset as usize;
        code[start..start + 4].copy_from_slice(&words(r.reg, actual_base + u64::from(r.rva)));
    }
    Ok(())
}

fn site_end(r: &VaReloc, min: usize, limit: usize) -> Result<usize, Error> {
    let start = r.word_offset as usize;
    if r.reg >= 31 || start < min || limit.saturating_sub(start) < 4 {
        return Err(Error::Relocation);
    }
    Ok(start + 4)
}

impl Header {
    fn file_size(&self) -> Result<usize, Error> {
        let mut n = MAGIC.len() + u32::SIZE + Self::SIZE + u64::SIZE;
        for (count, width) in [
            (self.block_count, Block::SIZE),
            (self.code_words_len, u32::SIZE),
            (self.reloc_count, VaReloc::SIZE),
            (self.link_site_count, LinkSiteRva::SIZE),
            (self.unwind_count, UnwindPoint::SIZE),
        ] {
            let len = (count as usize).checked_mul(width).ok_or(Error::Length)?;
            n = n.checked_add(len).ok_or(Error::Length)?;
        }
        Ok(n)
    }
}

fn read_array<T: Wire>(src: &mut &[u8], n: u32) -> Result<Vec<T>, Error> {
    let mut items = Vec::new();
    items
        .try_reserve_exact(n as usize)
        .map_err(|_| Error::Length)?;
    for _ in 0..n {
        items.push(T::read(src)?);
    }
    Ok(items)
}

pub(crate) fn count(n: usize) -> Result<u32, Error> {
    n.try_into().map_err(|_| Error::Length)
}

impl Grimoire {
    pub fn lookup(&self, guest_rva: u32) -> Option<&Block> {
        let k = self
            .blocks
            .binary_search_by_key(&guest_rva, |b| b.guest_rva)
            .ok()?;
        self.blocks.get(k)
    }

    pub fn rebase(&mut self, actual_base: u64) -> Result<(), Error> {
        patch_va_relocs(&mut self.code, &self.relocs, actual_base)
    }

    /// Serialise a pack containing the original preferred-base code.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let header = Header {
            image: self.image,
            preferred_base: self.preferred_base,
            charm_flags: self.charm_flags,
            block_count: count(self.blocks.len())?,
            code_words_len: count(self.code.len())?,
            reloc_count: count(self.relocs.len())?,
            link_site_count: count(self.links.len())?,
            unwind_count: count(self.unwind.len())?,
        };
        self.validate()?;
        let mut out = Vec::with_capacity(header.file_size()?);
        MAGIC.write(&mut out);
        VERSION.write(&mut out);
        header.write(&mut out);
        for b in &self.blocks {
            b.write(&mut out);
        }
        for w in &self.code {
            w.write(&mut out);
        }
        for r in &self.relocs {
            r.write(&mut out);
        }
        for l in &self.links {
            l.write(&mut out);
        }
        for u in &self.unwind {
            u.write(&mut out);
        }
        checksum(&out).write(&mut out);
        Ok(out)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, Error> {
        let (payload, trailer) = data.split_last_chunk::<8>().ok_or(Error::Length)?;
        let mut src = payload.strip_prefix(MAGIC).ok_or(Error::Magic)?;
        if u32::read(&mut src)? != VERSION {
            return Err(Error::Version);
        }
        let h = Header::read(&mut src)?;
        // Reject impossible counts before allocating even the first table.
        if h.file_size()? != data.len() {
            return Err(Error::Length);
        }
        if checksum(payload) != u64::from_le_bytes(*trailer) {
            return Err(Error::Checksum);
        }
        let pack = Self {
            image: h.image,
            preferred_base: h.preferred_base,
            charm_flags: h.charm_flags,
            blocks: read_array(&mut src, h.block_count)?,
            code: read_array(&mut src, h.code_words_len)?,
            relocs: read_array(&mut src, h.reloc_count)?,
            links: read_array(&mut src, h.link_site_count)?,
            unwind: read_array(&mut src, h.unwind_count)?,
        };
        pack.validate()?;
        Ok(pack)
    }

    fn validate(&self) -> Result<(), Error> {
        let size = self.image.size_of_image;
        if size == 0 || self.image.entry_rva >= size {
            return Err(Error::Directory);
        }
        self.preferred_base
            .checked_add(u64::from(size - 1))
            .ok_or(Error::AddressOverflow)?;
        let mut previous = None;
        let mut ends = [0usize; 4];
        for b in &self.blocks {
            if previous.is_some_and(|rva| rva >= b.guest_rva)
                || b.insn_count == 0
                || b.guest_len < u32::from(b.insn_count)
                || b.guest_len > 15 * u32::from(b.insn_count)
                || b.guest_len > size.saturating_sub(b.guest_rva)
                || b.code_word_len == 0
                || b.unwind_len > u32::from(b.insn_count)
            {
                return Err(Error::Directory);
            }
            previous = Some(b.guest_rva);
            let mut used = 0u32;
            for &reg in b.pins.iter().filter(|&&r| r != 0) {
                if !matches!(reg, 20..=22 | 25..=27) || used & (1 << reg) != 0 {
                    return Err(Error::Directory);
                }
                used |= 1 << reg;
            }
            let [c, r, l, u] = ends;
            for (i, (start, len, limit)) in [
                (b.code_word_offset, b.code_word_len, self.code.len()),
                (b.reloc_start, b.reloc_len, self.relocs.len()),
                (b.link_start, b.link_len, self.links.len()),
                (b.unwind_start, b.unwind_len, self.unwind.len()),
            ]
            .into_iter()
            .enumerate()
            {
                if start as usize != ends[i] || len as usize > limit - ends[i] {
                    return Err(Error::Directory);
                }
                ends[i] += len as usize;
            }
            let code = &self.code[c..ends[0]];
            let mut min = c;
            for site in &self.relocs[r..ends[1]] {
                min = site_end(site, min, ends[0])?;
                if site.rva >= size
                    || self.code[min - 4..min]
                        != words(site.reg, self.preferred_base + u64::from(site.rva))
                {
                    return Err(Error::Relocation);
                }
            }
            for link in &self.links[l..ends[2]] {
                if link.is_call > 1
                    || link.target_rva >= size
                    || link.host_offset % 4 != 0
                    || code.get(link.host_offset as usize / 4) != Some(&0xd65f03c0)
                {
                    return Err(Error::Link);
                }
            }
            let mut last = None;
            for point in &self.unwind[u..ends[3]] {
                if point.host_offset % 4 != 0
                    || point.host_offset / 4 >= b.code_word_len
                    || last.is_some_and(|o| o >= point.host_offset)
                    || !(1..=15).contains(&point.guest_len)
                    || point.guest_rva < b.guest_rva
                    || u32::from(point.guest_len)
                        > (b.guest_rva + b.guest_len).saturating_sub(point.guest_rva)
                {
                    return Err(Error::Unwind);
                }
                last = Some(point.host_offset);
            }
        }
        if ends
            != [
                self.code.len(),
                self.relocs.len(),
                self.links.len(),
                self.unwind.len(),
            ]
        {
            return Err(Error::Directory);
        }
        Ok(())
    }
}

/// Immutable file-backed index. Only the selected block is deserialised.
/// The reader must see the same file contents for the lifetime of the view.
pub struct LazyPack<'a> {
    pub header: Header,
    dir: &'a [u8],
    code: &'a [u8],
    reloc: &'a [u8],
    link: &'a [u8],
    unwind: &'a [u8],
}

fn take_table<'a, T: Wire>(src: &mut &'a [u8], n: u32) -> Result<&'a [u8], Error> {
    let len = (n as usize).checked_mul(T::SIZE).ok_or(Error::Length)?;
    let (head, tail) = src.split_at_checked(len).ok_or(Error::Length)?;
    *src = tail;
    Ok(head)
}

fn subset<T: Wire>(src: &[u8], start: u32, n: u32) -> Result<Vec<T>, Error> {
    let mut src = src;
    take_table::<T>(&mut src, start)?;
    read_array(&mut take_table::<T>(&mut src, n)?, n)
}

impl<'a> LazyPack<'a> {
    /// Stream the integrity pass through a bounded scratch buffer so it does
    /// not fault every page of a large read-only mapping into the process.
    pub fn open(
        data: &'a [u8],
        mut read: impl FnMut(usize, &mut [u8]) -> bool,
    ) -> Result<Self, Error> {
        let (payload, trailer) = data.split_last_chunk::<8>().ok_or(Error::Length)?;
        let mut src = payload.strip_prefix(MAGIC).ok_or(Error::Magic)?;
        if u32::read(&mut src)? != VERSION {
            return Err(Error::Version);
        }
        let h = Header::read(&mut src)?;
        if h.file_size()? != data.len() {
            return Err(Error::Length);
        }
        let mut buf = alloc::vec![0;65536];
        let mut sum = 0xcbf29ce484222325;
        for pos in (0..payload.len()).step_by(buf.len()) {
            let n = buf.len().min(payload.len() - pos);
            if !read(pos, &mut buf[..n]) {
                return Err(Error::Length);
            }
            sum = update_checksum(sum, &buf[..n]);
        }
        if sum != u64::from_le_bytes(*trailer) {
            return Err(Error::Checksum);
        }
        let dir = take_table::<Block>(&mut src, h.block_count)?;
        let mut prev = None;
        for item in dir.chunks_exact(Block::SIZE) {
            let rva = u32::read(&mut &item[..])?;
            if prev.is_some_and(|v| v >= rva) || rva >= h.image.size_of_image {
                return Err(Error::Directory);
            }
            prev = Some(rva);
        }
        Ok(Self {
            header: h,
            dir,
            code: take_table::<u32>(&mut src, h.code_words_len)?,
            reloc: take_table::<VaReloc>(&mut src, h.reloc_count)?,
            link: take_table::<LinkSiteRva>(&mut src, h.link_site_count)?,
            unwind: take_table::<UnwindPoint>(&mut src, h.unwind_count)?,
        })
    }

    pub fn materialise(&self, rva: u32, base: u64) -> Result<Option<Grimoire>, Error> {
        let (mut lo, mut hi) = (0, self.header.block_count as usize);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mut b = Block::read(&mut &self.dir[mid * Block::SIZE..])?;
            match b.guest_rva.cmp(&rva) {
                core::cmp::Ordering::Less => {
                    lo = mid + 1;
                    continue;
                }
                core::cmp::Ordering::Greater => {
                    hi = mid;
                    continue;
                }
                _ => {}
            }
            let h = &self.header;
            let mut pack = Grimoire {
                image: h.image,
                preferred_base: h.preferred_base,
                charm_flags: h.charm_flags,
                blocks: Vec::new(),
                code: subset(self.code, b.code_word_offset, b.code_word_len)?,
                relocs: subset(self.reloc, b.reloc_start, b.reloc_len)?,
                links: subset(self.link, b.link_start, b.link_len)?,
                unwind: subset(self.unwind, b.unwind_start, b.unwind_len)?,
            };
            for site in &mut pack.relocs {
                site.word_offset = site
                    .word_offset
                    .checked_sub(b.code_word_offset)
                    .ok_or(Error::Relocation)?;
            }
            b.code_word_offset = 0;
            b.reloc_start = 0;
            b.link_start = 0;
            b.unwind_start = 0;
            pack.blocks.push(b);
            pack.validate()?;
            pack.rebase(base)?;
            return Ok(Some(pack));
        }
        Ok(None)
    }
}
