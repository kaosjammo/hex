//! Discover direct control flow independently of CHARM support. Bound each
//! compilation at the next entry so every loop header, return continuation
//! and side exit has a separate dispatchable block.
use crate::{grimoire::*, image::exception_records};
use hex_charm::{CharmConfig, CompiledCharm, compile_block};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
use object::{LittleEndian as LE, pe, read::pe::PeFile64};
use std::{
    collections::{BTreeMap, HashSet},
    io,
};

#[derive(Clone, Copy, Default)]
pub struct Options {
    pub max_functions: Option<usize>,
    /// Allow CHARM's default fusion within a block (e.g. a loop back edge).
    pub charm_default: bool,
}

pub struct Compilation {
    pub functions_scanned: usize,
    pub pack: Grimoire,
}

// CRC-64/ECMA-182, non-reflected, initial value and final xor both zero.
fn crc64(mut crc: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        crc ^= u64::from(b) << 56;
        for _ in 0..8 {
            crc = (crc << 1)
                ^ if crc >> 63 != 0 {
                    0x42f0_e1eb_a9ea_3693
                } else {
                    0
                };
        }
    }
    crc
}

fn executable(section: &pe::ImageSectionHeader) -> bool {
    section.characteristics.get(LE) & pe::IMAGE_SCN_MEM_EXECUTE != 0
}

pub fn compile(data: &[u8], options: Options) -> io::Result<Compilation> {
    let file = PeFile64::parse(data)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let mut functions = exception_records(&file)?;
    if let Some(limit) = options.max_functions {
        functions.truncate(limit);
    }
    let nt = file.nt_headers();
    let base = nt.optional_header.image_base.get(LE);
    let size = nt.optional_header.size_of_image.get(LE);
    if size == 0 || base.checked_add(size.into()).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid PE image range",
        ));
    }
    let sections = file.section_table();
    let mut crc = 0;
    for section in sections.iter().filter(|s| executable(s)) {
        let bytes = section
            .pe_data(data)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        crc = crc64(crc, bytes);
    }
    let cfg = CharmConfig {
        trace_fusion: options.charm_default,
        reloc_range: Some((base, size)),
        ..Default::default()
    };
    let mut pack = Grimoire {
        image: ImageId {
            timestamp: nt.file_header.time_date_stamp.get(LE),
            size_of_image: size,
            entry_rva: nt.optional_header.address_of_entry_point.get(LE),
            code_crc64: crc,
        },
        preferred_base: base,
        charm_flags: u32::from(cfg.dead_flags)
            | (u32::from(cfg.reg_pinning) << 1)
            | (u32::from(cfg.trace_fusion) << 2)
            | (u32::from(cfg.escape_tso) << 3),
        ..Default::default()
    };
    let mut ranges = BTreeMap::new();
    for f in &functions {
        let (start, end) = (f.begin_address, f.end_address);
        if start >= end || end > size {
            continue;
        }
        let Some(code) = sections
            .section_containing(start)
            .filter(|s| executable(s))
            .and_then(|s| s.pe_data_at(data, start))
            .and_then(|tail| tail.get(..(end - start) as usize))
        else {
            continue;
        };
        discover(&mut ranges, start, code, cfg.max_trace_insns);
    }
    let mut entries = ranges.into_iter().peekable();
    while let Some((start, mut end)) = entries.next() {
        if let Some(&(next, _)) = entries.peek() {
            end = end.min(next);
        }
        if let Some(bytes) = sections
            .pe_data_at(data, start)
            .and_then(|tail| tail.get(..(end - start) as usize))
        {
            compile_range(&mut pack, cfg, start, bytes).map_err(io::Error::other)?;
        }
    }
    Ok(Compilation {
        functions_scanned: functions.len(),
        pack,
    })
}

fn discover(ranges: &mut BTreeMap<u32, u32>, begin: u32, code: &[u8], limit: usize) {
    let end = begin + code.len() as u32;
    let mut pending = vec![begin];
    let mut seen = HashSet::new();
    while let Some(start) = pending.pop() {
        if !seen.insert(start) {
            continue;
        }
        let mut fallthrough = true;
        let mut d = Decoder::with_ip(
            64,
            &code[(start - begin) as usize..],
            start.into(),
            DecoderOptions::NONE,
        );
        let mut stop = start;
        for _ in 0..limit {
            if !d.can_decode() {
                break;
            }
            let i = d.decode();
            if i.is_invalid() {
                fallthrough = false;
                break;
            }
            stop = i.next_ip() as u32;
            if i.op0_kind() == OpKind::NearBranch64
                && (u64::from(begin)..u64::from(end)).contains(&i.near_branch_target())
            {
                pending.push(i.near_branch_target() as u32);
            }
            match i.flow_control() {
                FlowControl::Next
                    if !matches!(
                        i.mnemonic(),
                        Mnemonic::Cpuid | Mnemonic::Rdtsc | Mnemonic::Rdtscp | Mnemonic::Xgetbv
                    ) =>
                {
                    continue;
                }
                FlowControl::Next
                | FlowControl::ConditionalBranch
                | FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::XbeginXabortXend => {}
                _ => fallthrough = false,
            }
            break;
        }
        if stop != start {
            ranges.insert(start, stop);
            if fallthrough && stop < end {
                pending.push(stop);
            }
        }
    }
}

fn compile_range(
    pack: &mut Grimoire,
    cfg: CharmConfig,
    mut start: u32,
    mut bytes: &[u8],
) -> Result<(), Error> {
    while !bytes.is_empty() {
        let ip = pack.preferred_base + u64::from(start);
        let mut block = compile_block(ip, bytes, cfg);
        let mut advance = block.guest_len;
        if let Some(bad) = block.unimplemented_rip {
            // Keep a supported prefix, let the dispatcher handle the rejected
            // instruction and resume at its successor when the length is known.
            let prefix = (bad - ip) as usize;
            let i = Decoder::new(64, &bytes[prefix..], DecoderOptions::NONE).decode();
            if i.is_invalid() {
                advance = bytes.len();
            }
            if prefix == 0 {
                bytes = &bytes[advance..];
                start += advance as u32;
                continue;
            }
            block = compile_block(ip, &bytes[..prefix], cfg);
        }
        let mut count = 0;
        let mut safe = true;
        let image = pack.preferred_base..pack.preferred_base + u64::from(pack.image.size_of_image);
        for i in Decoder::with_ip(64, &bytes[..block.guest_len], ip, DecoderOptions::NONE) {
            count += 1;
            // A PC-relative address outside the image cannot use a v1 RVA.
            safe &= (!i.is_ip_rel_memory_operand() || image.contains(&i.ip_rel_memory_address()))
                && (i.op0_kind() != OpKind::NearBranch64
                    || image.contains(&i.near_branch_target()));
        }
        if safe
            && block
                .link_sites
                .iter()
                .all(|l| image.contains(&l.target_rip))
        {
            append(pack, start, count, block)?;
        }
        bytes = &bytes[advance..];
        start += advance as u32;
    }
    Ok(())
}

fn append(
    pack: &mut Grimoire,
    guest_rva: u32,
    insn_count: u16,
    block: CompiledCharm,
) -> Result<(), Error> {
    let offset = count(pack.code.len())?;
    let b = Block {
        guest_rva,
        guest_len: count(block.guest_len)?,
        insn_count,
        pins: block.pins,
        code_word_offset: offset,
        code_word_len: count(block.code.len())?,
        reloc_start: count(pack.relocs.len())?,
        reloc_len: count(block.relocs.len())?,
        link_start: count(pack.links.len())?,
        link_len: count(block.link_sites.len())?,
        unwind_start: count(pack.unwind.len())?,
        unwind_len: count(block.insn_map.len())?,
    };
    offset.checked_add(b.code_word_len).ok_or(Error::Length)?;
    pack.blocks.push(b);
    pack.code.extend(block.code);
    pack.relocs
        .extend(block.relocs.into_iter().map(|r| VaReloc {
            word_offset: offset + r.word_offset,
            rva: r.rva,
            reg: r.reg,
        }));
    pack.links
        .extend(block.link_sites.into_iter().map(|l| LinkSiteRva {
            host_offset: l.host_offset,
            target_rva: (l.target_rip - pack.preferred_base) as u32,
            is_call: l.is_call.into(),
        }));
    pack.unwind.extend(
        block
            .insn_map
            .into_iter()
            .map(|(host_offset, ip, guest_len)| UnwindPoint {
                host_offset,
                guest_rva: (ip - pack.preferred_base) as u32,
                guest_len,
            }),
    );
    Ok(())
}
