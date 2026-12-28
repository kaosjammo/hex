use super::*;
use hex_spell::arm64::DMB;
use iced_x86::{Decoder, DecoderOptions, RflagsBits as F};

fn compile(bytes: &[u8]) -> CompiledCharm {
    compile_block(0x1000, bytes, CharmConfig::default())
}

fn decode(bytes: &[u8]) -> Trace {
    Trace::decode(0, CharmConfig::default(), |ip, out| {
        let rest = &bytes[ip as usize..];
        let n = out.len().min(rest.len());
        out[..n].copy_from_slice(&rest[..n]);
        n
    })
}

#[test]
fn liveness_carry_faults_partial_writes_and_zero_counts() {
    for (bytes, expected) in [
        (&[0x01, 0xd8, 0x01, 0xc8][..], 0),
        (&[0x01, 0xd8, 0x11, 0xc8], F::CF), // ADC
        (&[0x01, 0xd8, 0xff, 0xc1], F::CF), // INC
        (&[0x01, 0xd8, 0x0f, 0x94, 0xc0, 0x01, 0xd8], F::ZF),
        (&[0x01, 0xd8, 0x03, 0x06], liveness::ALL),
        (&[0x01, 0xd8, 0xf7, 0xf3], liveness::ALL),
        (&[0x01, 0xd8, 0xd3, 0xe0], liveness::ALL),
        (&[0x01, 0xd8, 0xc1, 0xe0, 0x20], liveness::ALL),
        (&[0x01, 0xd8, 0xf4], liveness::ALL),
    ] {
        let l = liveness::analyse(&decode(bytes));
        assert_eq!(l.out[0], expected, "{bytes:x?}");
        assert_eq!(l.out.last(), Some(&liveness::ALL));
    }
}

#[test]
fn dead_arithmetic_and_pinning_are_independent() {
    let bytes = [0x48, 0x01, 0xd8].repeat(12);
    let fast = compile(&bytes);
    assert_eq!(fast.pins.iter().filter(|&&h| h != 0).count(), 2);
    let slow = compile_block(
        0x1000,
        &bytes,
        CharmConfig {
            dead_flags: false,
            ..Default::default()
        },
    );
    let unpinned = compile_block(
        0x1000,
        &bytes,
        CharmConfig {
            reg_pinning: false,
            ..Default::default()
        },
    );
    assert!(fast.code.len() * 3 < slow.code.len());
    assert!(fast.code.len() < unpinned.code.len());
    assert_eq!(unpinned.pins, [0; 16]);
    // A single load per pin, a single store for RAX, none for read-only RBX.
    for (g, dirty) in [(0, true), (3, false)] {
        let addr = (g as u32) << 10 | STATE << 5 | u32::from(fast.pins[g]);
        let count = |op: u32| fast.code.iter().filter(|&&w| w == op | addr).count();
        assert_eq!(count(0xf9400000), 1);
        assert_eq!(count(0xf9000000), usize::from(dirty));
    }
    assert_eq!(fast.insn_map[1].0 - fast.insn_map[0].0, 4);
}

#[test]
fn six_pins_and_only_ec_safe_registers() {
    let bytes = [
        0x48, 0x01, 0xd8, 0x48, 0x01, 0xca, 0x49, 0x01, 0xf8, 0x49, 0x01, 0xf1,
    ]
    .repeat(4);
    let b = compile(&bytes);
    let mut hosts: Vec<_> = b.pins.into_iter().filter(|&h| h != 0).collect();
    hosts.sort_unstable();
    assert_eq!(hosts, regalloc::HOST_REGS);
}

#[test]
fn no_words_for_internal_jump_and_strict_fault_map() {
    let b = compile(&[0xeb, 2, 0xf4, 0xf4, 0x90, 0x90, 0x48, 0x8b, 0x06]);
    let direct = compile_block(0x1004, &[0x90, 0x90, 0x48, 0x8b, 0x06], Default::default());
    assert_eq!(b.code, direct.code);
    assert_eq!(b.guest_ranges, [(0x1000, 2), (0x1004, 5)]);
    assert_eq!(b.guest_len, 7);
    assert_eq!(b.block_count, 2);
    assert_eq!(b.insn_map, [(8, 0x1006, 3)]);
    assert_eq!(b.link_sites[0].target_rip, 0x1009);
}

#[test]
fn fusion_limits_and_unmapped_edges() {
    for cfg in [
        CharmConfig {
            trace_fusion: false,
            ..Default::default()
        },
        CharmConfig {
            max_trace_blocks: 1,
            ..Default::default()
        },
        CharmConfig {
            max_trace_insns: 1,
            ..Default::default()
        },
    ] {
        let b = compile_block(0x1000, &[0xeb, 1, 0xf4, 0x90], cfg);
        assert_eq!(b.guest_len, 2);
        assert_eq!(b.link_sites[0].target_rip, 0x1003);
    }
    let b = compile_trace(
        0,
        CharmConfig {
            max_trace_insns: usize::MAX,
            ..Default::default()
        },
        |_, out| {
            out.fill(0x90);
            out.len()
        },
    );
    assert_eq!(b.guest_len, 512);
    let b = compile_trace(1, Default::default(), |_, _| 0);
    assert_eq!(b.guest_len, 0);
    assert_eq!(b.link_sites[0].target_rip, 1);
    let b = compile(&[0xeb, 0xfe]);
    assert_eq!(b.guest_len, 2);
    assert!(b.link_sites.is_empty());
}

#[test]
fn loop_condition_uses_nzcv_and_defers_flag_publication() {
    let b = compile(&[0x48, 0xff, 0xc9, 0x75, 0xfb]);
    let head = b.insn_map[0].0 / 4;
    let branch = b.insn_map[1].0 / 4;
    assert!(branch - head <= 4);
    let branch_word = b.code[branch as usize];
    assert_eq!(branch_word & 0xff00001f, 0x54000001); // b.ne
    assert_eq!(
        (branch as i32) + ((branch_word as i32) << 8 >> 13),
        head as i32
    );
    assert_eq!(b.link_sites.len(), 1);
    assert_eq!(b.link_sites[0].target_rip, 0x1005);
}

#[test]
fn jcc_and_call_links_have_aligned_ret_slots() {
    let b = compile(&[0x75, 0x10, 0xe8, 1, 0, 0, 0]);
    assert_eq!(b.link_sites.len(), 2);
    for link in b.link_sites {
        assert_eq!(link.target_rip, if link.is_call { 0x1008 } else { 0x1012 });
        assert_eq!(link.host_offset % 4, 0);
        assert_eq!(b.code[link.host_offset as usize / 4], 0xd65f03c0);
    }
    assert!(compile(&[0xff, 0xe0]).link_sites.is_empty());
}

#[test]
fn memory_ordering_is_conservative_on_escape_and_atomics() {
    let cfg = CharmConfig {
        escape_tso: true,
        ..Default::default()
    };
    let barriers = |bytes: &[u8], cfg| {
        compile_block(0x1000, bytes, cfg)
            .code
            .into_iter()
            .filter(|&w| w == DMB)
            .count()
    };
    for bytes in [&[0x48, 0x8b, 4, 0x24][..], &[0x48, 0x89, 0x45, 8]] {
        assert_eq!(barriers(bytes, cfg), 0);
        assert_eq!(barriers(bytes, Default::default()), 1);
    }
    for bytes in [
        &[0x48, 0x8b, 6][..],
        &[0x48, 0x8b, 4, 0x4c],
        &[0x65, 0x48, 0x8b, 4, 0x24],
        &[0xf0, 0x48, 1, 4, 0x24],
        &[0x48, 0x87, 4, 0x24],
        &[0x0f, 0xae, 0xf0],
        &[0x48, 0x8d, 4, 0x24, 0x48, 0x8b, 4, 0x24],
        &[0x48, 0x89, 0xc5, 0x48, 0x8b, 0x45, 8],
    ] {
        assert!(barriers(bytes, cfg) > 0, "{bytes:x?}");
    }
    let rip = [0x48, 0x8b, 5, 0, 0, 0, 0];
    let i = Decoder::new(64, &rip, DecoderOptions::NONE).decode();
    assert_eq!(tso::classify(&i), tso::Access::RipRelativeLoad);
    assert!(!tso::is_thread_private(&i));
    assert_eq!(barriers(&rip, cfg), 1);
}

#[test]
fn arbitrary_decode_keeps_sorted_offsets_and_valid_links() {
    let mut x = 0x8ac301d34u64;
    for _ in 0..4096 {
        let mut bytes = [0; 32];
        for b in &mut bytes {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        let b = compile(&bytes);
        assert!(b.insn_map.windows(2).all(|pair| pair[0].0 < pair[1].0));
        for link in b.link_sites {
            assert_eq!(b.code[link.host_offset as usize / 4], 0xd65f03c0);
        }
    }
}

#[test]
fn persistent_fast_paths_and_materialisation() {
    let compile = |b: &[u8]| v2::compile_block(0x1000, b, Default::default(), true);
    let b = compile(&[0x48, 0x01, 0xc8, 0x48, 0x39, 0xd8, 0x75, 0x40]);
    assert_eq!(b.pins, hex_state::V2_GPRS);
    assert_eq!(b.insn_map[1].0, 4);
    assert_eq!(b.code[0], 0x8b000108); // add x8,x8,x0
    assert_eq!(b.code[1], 0xeb1b0106); // subs x6,x8,x27
    assert_eq!(
        b.code[b.insn_map[2].0 as usize / 4] & 0xff00001f,
        0x54000001
    );
    for l in &b.link_sites {
        assert_eq!(b.code[l.host_offset as usize / 4] & 0xffe0001f, 0xd2800006);
    }
    let b = compile(&[0x48, 0x8b, 0x54, 0x24, 0x20]);
    assert_eq!(&b.code[..2], &[0xf94011e1, DMB]); // ldr x1,[x15,#32]
    let b = compile(&[0x48, 0x01, 0xc8, 0x48, 0x8b, 0x54, 0x24, 0x20, 0x31, 0xc0]);
    let before_fault = &b.code[..b.insn_map[1].0 as usize / 4];
    assert!(before_fault.contains(&0xf9004629)); // str x9,[x17,#136]
}

#[test]
fn v2_diagnostic_only_removes_ordinary_memory_barriers() {
    let compile = |bytes: &[u8], cfg| {
        let b = v2::compile_block(0x1000, bytes, cfg, false);
        assert_eq!(b.unimplemented_rip, None);
        b.code
    };
    let normal = CharmConfig::default();
    let diagnostic = CharmConfig {
        v2_diag_no_barriers: true,
        ..normal
    };
    for bytes in [
        &[0x48, 0x8b, 0x01, 0x48, 0x89, 0x01][..], // fast MOV
        &[0x8a, 0x01, 0x88, 0x01],                 // byte MOV
        &[0x0f, 0x10, 0x01, 0x0f, 0x11, 0x01],     // MOVUPS
        &[0xe8, 0, 0, 0, 0],                       // direct CALL
        &[0xc3],                                   // RET
    ] {
        let mut ordered = compile(bytes, normal);
        assert!(ordered.contains(&DMB));
        ordered.retain(|&w| w != DMB);
        assert_eq!(compile(bytes, diagnostic), ordered);
    }
    for bytes in [
        &[0xf0, 0x48, 0x01, 0x01][..], // LOCK ADD
        &[0x48, 0x87, 0x01],           // implicit LOCK XCHG
        &[0x0f, 0xae, 0xf0],           // MFENCE
        &[0x0f, 0xae, 0xe8],           // LFENCE
        &[0x0f, 0xae, 0xf8],           // SFENCE
    ] {
        let ordered = compile(bytes, normal);
        assert!(ordered.contains(&DMB));
        assert_eq!(compile(bytes, diagnostic), ordered);
    }
}

#[test]
fn persistent_cache_layout_collision_and_generation() {
    assert_eq!(core::mem::size_of::<v2::IbcSlot>(), 16);
    let mut cache = v2::Ibc::default();
    let key = 0x7ff712345678;
    let slot = v2::index(key);
    let read = |c: &v2::Ibc| unsafe { c.ptr().add(slot).cast::<[u64; 2]>().read_unaligned() };
    cache.sync(7, 9);
    cache.fill(key, 0x40);
    cache.sync(7, 9);
    assert_eq!(read(&cache), [key, 0x40]);
    cache.fill(key + 1, 0x80);
    assert_eq!(read(&cache), [key + 1, 0x80]);
    cache.sync(7, 10);
    assert_eq!(read(&cache)[1], 0);
    cache.fill(key, 0x90);
    cache.sync(8, 10);
    assert_eq!(read(&cache)[1], 0);
}
