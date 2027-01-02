//! Measure Tier-1 fast baseline vs Tier-2 full trace compile speed and code size
//! across all `.pdata` functions in a real Win64 PE image (e.g. OpenTTD).
use hex_charm::{
    CharmConfig,
    v2::{V2Scratch, compile_trace_into_scratch},
};
use object::{Object, ObjectSection, read::pe::PeFile64};
use std::time::Instant;

fn main() {
    let path = std::env::args_os().nth(1).expect("usage: tier_bench <pe-path>");
    let bytes = std::fs::read(path).expect("read PE");
    let pe = PeFile64::parse(bytes.as_slice()).expect("parse PE64");
    let section = pe.section_by_name(".text").expect(".text section");
    let text = section.data().expect(".text bytes");
    let text_va = section.address();
    let text_end = text_va + text.len() as u64;
    let img_base = pe.relative_address_base();
    let img_anchor = img_base.wrapping_add(0x00a0_0000) & !0xfff;
    let functions = hex_magic::runtime_functions(&pe).expect(".pdata functions");

    let mut entries: Vec<u64> = Vec::with_capacity(functions.len());
    for f in &functions {
        let ip = img_base + f.begin_address as u64;
        if ip >= text_va && ip < text_end {
            entries.push(ip);
        }
    }

    let read_text = |ip: u64, out: &mut [u8]| -> usize {
        if ip < text_va || ip >= text_end {
            return 0;
        }
        let off = (ip - text_va) as usize;
        let n = (text.len() - off).min(out.len());
        out[..n].copy_from_slice(&text[off..off + n]);
        n
    };
    let is_ro = |ip: u64| ip >= text_va && ip < text_end;

    let base_cfg = CharmConfig {
        dead_flags: true,
        reg_pinning: true,
        trace_fusion: true,
        escape_tso: true,
        single_thread: true,
        daz_active: false,
        fp_exact: false,
        has_lrcpc: true,
        has_lrcpc2: true,
        has_lse: true,
        has_lse2: true,
        has_crc32: true,
        has_crypto: true,
        strict_fp_nan: false,
        gs_is_x18: true,
        indirect_pic: true,
        max_trace_blocks: 8,
        max_trace_insns: 96,
        img_anchor,
        ..Default::default()
    };

    let mut dummy_counter = 128i32;
    let counter_addr = (&mut dummy_counter as *mut i32) as u64;

    let modes: &[(&str, CharmConfig)] = &[
        (
            "Tier-2 (v0.4.0 stock: 8blk/96ins, deadflags, trace, PIC)",
            base_cfg,
        ),
        (
            "Tier-1 (HEX_TIERED fast baseline: 1blk, zero-alloc, countdown)",
            CharmConfig {
                fast_tier1: true,
                trace_fusion: false,
                max_trace_blocks: 1,
                dead_flags: false,
                indirect_pic: false,
                tier1_counter: Some(counter_addr),
                ..base_cfg
            },
        ),
        (
            "Tier-1 (no countdown, pure baseline)",
            CharmConfig {
                fast_tier1: true,
                trace_fusion: false,
                max_trace_blocks: 1,
                dead_flags: false,
                indirect_pic: false,
                tier1_counter: None,
                ..base_cfg
            },
        ),
    ];

    println!(
        "PE .pdata entries in .text: {} ({:.2} MiB .text)",
        entries.len(),
        text.len() as f64 / (1024.0 * 1024.0)
    );

    let mut scratch = V2Scratch::default();
    for (label, cfg) in modes {
        let t0 = Instant::now();
        let mut ok = 0usize;
        let mut guest_bytes = 0usize;
        let mut hot_bytes = 0usize;
        let mut total_bytes = 0usize;
        for &ip in &entries {
            let meta = compile_trace_into_scratch(
                &mut scratch,
                ip,
                *cfg,
                true,
                read_text,
                |_| false,
                is_ro,
                |_| false,
                |_| false,
            );
            if meta.guest_len > 0 {
                ok += 1;
                guest_bytes += meta.guest_len;
                let cold = if meta.cold_offset == 0 || meta.cold_offset > scratch.code.len() * 4 {
                    scratch.code.len() * 4
                } else {
                    meta.cold_offset
                };
                hot_bytes += cold;
                total_bytes += scratch.code.len() * 4;
            }
        }
        let dt = t0.elapsed();
        let ms = dt.as_secs_f64() * 1000.0;
        let us_per_fn = (dt.as_secs_f64() * 1e6) / (ok.max(1) as f64);
        println!(
            "{label}\n  compiled={ok} time={ms:.2} ms ({us_per_fn:.2} us/entry) guest={guest_bytes} B hot={hot_bytes} B total={total_bytes} B ratio={:.2}x",
            total_bytes as f64 / guest_bytes.max(1) as f64
        );
    }
}
