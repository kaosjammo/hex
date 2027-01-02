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
    use hex_spell::arm64::DMB_LD;
    let compile = |b: &[u8]| v2::compile_block(0x1000, b, Default::default(), true);
    let b = compile(&[0x48, 0x01, 0xc8, 0x48, 0x39, 0xd8, 0x75, 0x40]);
    assert_eq!(b.pins, hex_state::V2_GPRS);
    assert_eq!(b.insn_map[1].0, 4);
    assert_eq!(b.code[0], 0x8b000108); // add x8,x8,x0
    assert!(b.code.contains(&0xeb1b011f)); // cmp x8,x27
    assert_eq!(
        b.code[b.insn_map[2].0 as usize / 4] & 0xff00001f,
        0x54000001
    );
    for l in &b.link_sites {
        let w = b.code[l.host_offset as usize / 4];
        assert!(
            w & 0xffe0001f == 0xd2800006
                || w & 0x7c000000 == 0x14000000
                || w & 0xff000010 == 0x54000000
                || w & 0x7e000000 == 0x34000000
                || w & 0x7e000000 == 0x36000000
        );
    }
    let b = compile(&[0x48, 0x8b, 0x54, 0x24, 0x20]);
    assert_eq!(&b.code[..2], &[0xf94011e1, DMB_LD]); // ldr x1,[x15,#32]; dmb ishld
    // add rax, rcx ; mov rdx, [rsp+32] ; xor eax, eax -> fault recipe defers flag computation!
    let b = compile(&[0x48, 0x01, 0xc8, 0x48, 0x8b, 0x54, 0x24, 0x20, 0x31, 0xc0]);
    let before_fault = &b.code[..b.insn_map[1].0 as usize / 4];
    assert_eq!(before_fault, &[0x8b000108]); // single add, zero RFLAGS traffic!
    assert_eq!(b.flag_recipes.len(), 1);
    assert_eq!(b.flag_recipes[0].0, b.insn_map[1].0);
    let mut gpr = [0u64; 16];
    gpr[hex_state::RAX] = 0x8000_0000_0000_0000;
    gpr[hex_state::RCX] = 1;
    let flags = b.flag_recipes[0].1.reconstruct(hex_state::rflags::DEFAULT, &gpr);
    assert_eq!(flags & 0xed7, 0xa96);
}

#[test]
fn v2_diagnostic_only_removes_ordinary_memory_barriers() {
    use hex_spell::arm64::{DMB_LD, DMB_ST};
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
    let is_ord_barrier = |w: u32| matches!(w, DMB | DMB_LD | DMB_ST);
    for bytes in [
        &[0x48, 0x8b, 0x01, 0x48, 0x89, 0x01][..], // fast MOV
        &[0x8a, 0x01, 0x88, 0x01],                 // byte MOV
        &[0x0f, 0x10, 0x01, 0x0f, 0x11, 0x01],     // MOVUPS
        &[0xe8, 0, 0, 0, 0],                       // direct CALL
        &[0xc3],                                   // RET
    ] {
        let mut ordered = compile(bytes, normal);
        assert!(ordered.iter().any(|&w| is_ord_barrier(w)));
        ordered.retain(|&w| !is_ord_barrier(w));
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
    let read = |c: &v2::Ibc, way: usize| unsafe {
        c.ptr()
            .add(slot * 2 + way)
            .cast::<[u64; 2]>()
            .read_unaligned()
    };
    cache.sync(7, 9);
    cache.fill(key, 0x40);
    cache.sync(7, 9);
    assert_eq!(read(&cache, 0), [key, 0x40]);
    let collide = key ^ (1 << 28);
    assert_eq!(v2::index(collide), slot);
    cache.fill(collide, 0x80);
    assert_eq!(read(&cache, 0), [collide, 0x80]);
    assert_eq!(read(&cache, 1), [key, 0x40]);
    cache.sync(7, 10);
    assert_eq!(read(&cache, 0)[1], 0);
    cache.fill(key, 0x90);
    cache.sync(8, 10);
    assert_eq!(read(&cache, 0)[1], 0);
}

#[test]
fn v2_ubfx_and_8bit_and_zext_fusion() {
    let cfg = CharmConfig {
        has_lrcpc: true,
        has_lse: true,
        escape_tso: true,
        ..Default::default()
    };
    // `shrq $2, %rdx; andl $0xf, %edx; xorl %eax, %eax; ret` -> single 64-bit UBFM `ubfx x_rdx, x_rdx, #2, #4`
    let ubfx_bytes = [0x48, 0xc1, 0xea, 0x02, 0x83, 0xe2, 0x0f, 0x31, 0xc0, 0xc3];
    let b = v2::compile_block(0x1000, &ubfx_bytes, cfg, false);
    assert_eq!(b.unimplemented_rip, None);
    let rdx = hex_state::V2_GPRS[hex_state::RDX] as u32;
    let expected_ubfm = 0xd340_0000 | (2 << 16) | (5 << 10) | (rdx << 5) | rdx;
    assert!(
        b.code.contains(&expected_ubfm),
        "expected UBFM {expected_ubfm:#x} in {:x?}",
        b.code
    );

    // `movzbl (%rdi), %ecx; andb $0x7, %cl; xorl %eax, %eax; ret` -> 1-insn `and w_rcx, w_rcx, #7` (no bfxil!)
    let and8_bytes = [0x0f, 0xb6, 0x0f, 0x80, 0xe1, 0x07, 0x31, 0xc0, 0xc3];
    let b2 = v2::compile_block(0x1000, &and8_bytes, cfg, false);
    assert_eq!(b2.unimplemented_rip, None);
    let rcx = hex_state::V2_GPRS[hex_state::RCX] as u32;
    let bfxil_mask = 0x7f80_0000u32;
    assert!(
        !b2.code.iter().any(|&w| (w & bfxil_mask) == 0x3300_0000),
        "unexpected BFM/BFXIL in {:x?}",
        b2.code
    );
    assert!(
        b2.code
            .iter()
            .any(|&w| (w & 0xff80_03ff) == (0x1200_0000 | (rcx << 5) | rcx)),
        "expected 1-insn AND imm on rcx in {:x?}",
        b2.code
    );
}

#[test]
fn v2_t0_cmp_zero_forwarding_and_rsp_mem_cache() {
    let cfg = CharmConfig {
        has_lrcpc: true,
        has_lse: true,
        escape_tso: true,
        ..Default::default()
    };
    // `cmpw $0, 0x132(%rsi); je +0x40; movzwl 0x132(%rsi), %r8d; ret`
    // Only ONE `ldaprh` should be emitted (the second load forwards from T0 = x6!).
    let cmp_fwd = [
        0x66, 0x83, 0xbe, 0x32, 0x01, 0x00, 0x00, 0x00, // cmpw $0, 0x132(%rsi)
        0x74, 0x40,                                     // je +0x40
        0x44, 0x0f, 0xb7, 0x86, 0x32, 0x01, 0x00, 0x00, // movzwl 0x132(%rsi), %r8d
        0xc3,                                           // ret
    ];
    let b = v2::compile_block(0x1000, &cmp_fwd, cfg, false);
    assert_eq!(b.unimplemented_rip, None);
    let ldaprh_count = b
        .code
        .iter()
        .filter(|&&w| (w & 0xffff_fc00) == 0x78bf_c000)
        .count();
    assert_eq!(ldaprh_count, 1, "expected 1 ldaprh, got {ldaprh_count} in {:x?}", b.code);

    // Private stack store-to-load forwarding: `movq %rax, 0x10(%rsp); movq 0x10(%rsp), %rcx; ret`
    // Should forward `mov x_rcx, x_rax` with zero LDR from [x15, #0x10]!
    let rsp_fwd = [
        0x48, 0x89, 0x44, 0x24, 0x10, // movq %rax, 0x10(%rsp)
        0x48, 0x8b, 0x4c, 0x24, 0x10, // movq 0x10(%rsp), %rcx
        0xc3,                         // ret
    ];
    let b2 = v2::compile_block(0x1000, &rsp_fwd, cfg, false);
    assert_eq!(b2.unimplemented_rip, None);
    // Count 64-bit unsigned-offset LDRs from x15 (RSP): should be 0 (RET uses ldr post-index)!
    let ldr_uimm_rsp = b2
        .code
        .iter()
        .filter(|&&w| (w & 0xffc0_03e0) == (0xf940_0000 | (15 << 5)))
        .count();
    assert_eq!(ldr_uimm_rsp, 0, "expected forwarded stack load in {:x?}", b2.code);
}

#[test]
fn v2_cf_only_and_incdec_nzcv_upgrade() {
    let cfg = CharmConfig {
        has_lrcpc: true,
        has_lse: true,
        escape_tso: true,
        ..Default::default()
    };
    // `cmpb $3, %al; je +0x40; decb %cl; ret` — Pattern 7 preserves Cpsr.C, so `decb %cl`
    // updates RFLAGS.CF inline without calling `blr x10` (`hex_v2_flush_cf`)!
    let cf_only_bytes = [0x3c, 0x03, 0x74, 0x40, 0xfe, 0xc9, 0xc3];
    let b = v2::compile_block(0x1000, &cf_only_bytes, cfg, false);
    assert_eq!(b.unimplemented_rip, None);
    assert!(
        !b.code.contains(&0xd63f_0140),
        "unexpected blr x10 flush call in {:x?}",
        b.code
    );

    // `subl %ecx, %eax; incl %edx; ret` — `incl %edx` upgrades `subl` to `subs`, avoiding flush!
    let inc_upgrade = [0x29, 0xc8, 0xff, 0xc2, 0xc3];
    let b2 = v2::compile_block(0x1000, &inc_upgrade, cfg, false);
    assert_eq!(b2.unimplemented_rip, None);
    assert!(
        !b2.code.contains(&0xd63f_0140),
        "unexpected blr x10 flush call in {:x?}",
        b2.code
    );
}

#[test]
fn v2_lrcpc2_and_hot_peepholes() {
    let cfg = CharmConfig {
        has_lrcpc: true,
        has_lrcpc2: true,
        has_lse: true,
        has_lse2: true,
        escape_tso: true,
        ..Default::default()
    };
    // `movq 0x10(%rdi), %rax; movslq -0x08(%rdi), %rcx; movq %rax, 0x20(%rdi); ret`
    // With FEAT_LRCPC2, all 3 ordered accesses must emit single-insn LDAPUR/LDAPURSW/STLUR!
    let rcpc2_bytes = [
        0x48, 0x8b, 0x47, 0x10, // movq 0x10(%rdi), %rax
        0x48, 0x63, 0x4f, 0xf8, // movslq -0x08(%rdi), %rcx
        0x48, 0x89, 0x47, 0x20, // movq %rax, 0x20(%rdi)
        0xc3,                   // ret
    ];
    let b = v2::compile_block(0x1000, &rcpc2_bytes, cfg, false);
    assert_eq!(b.unimplemented_rip, None);
    // LDAPUR X8, [X26, #16], LDAPURSW X0, [X26, #-8], STLUR X8, [X26, #32]
    assert!(b.code.contains(&(0xd940_0000 | (16 << 12) | (26 << 5) | 8)), "{:x?}", b.code);
    assert!(b.code.contains(&(0x9980_0000 | ((-8i32 as u32 & 0x1ff) << 12) | (26 << 5) | 0)), "{:x?}", b.code);
    assert!(b.code.contains(&(0xd900_0000 | (32 << 12) | (26 << 5) | 8)), "{:x?}", b.code);

    // 3-insn shifted ALU (`movl %esi, %ecx; shrl $13, %ecx; xorl %esi, %ecx; xorl %eax, %eax; ret`)
    // -> single `eor w0, w25, w25, lsr #13`!
    let shifted_alu = [0x89, 0xf1, 0xc1, 0xe9, 0x0d, 0x31, 0xf1, 0x31, 0xc0, 0xc3];
    let b2 = v2::compile_block(0x1000, &shifted_alu, cfg, false);
    assert_eq!(b2.unimplemented_rip, None);
    let expected_eor = 0x4a00_0000 | (1 << 22) | (25 << 16) | (13 << 10) | (25 << 5) | 0;
    assert!(b2.code.contains(&expected_eor), "expected shifted EOR in {:x?}", b2.code);

    // SIMD fusions: `movd %eax, %xmm0; pshufd $0, %xmm0, %xmm0; movdqa %xmm0, %xmm6; pxor %xmm1, %xmm6; ret`
    // -> `dup v0.4s, w8` + `eor v6.16b, v0.16b, v1.16b`!
    let simd_bytes = [
        0x66, 0x0f, 0x6e, 0xc0,       // movd %eax, %xmm0
        0x66, 0x0f, 0x70, 0xc0, 0x00, // pshufd $0, %xmm0, %xmm0
        0x66, 0x0f, 0x6f, 0xf0,       // movdqa %xmm0, %xmm6
        0x66, 0x0f, 0xef, 0xf1,       // pxor %xmm1, %xmm6
        0xc3,                         // ret
    ];
    let b3 = v2::compile_block(0x1000, &simd_bytes, cfg, false);
    assert_eq!(b3.unimplemented_rip, None);
    assert!(b3.code.contains(&(0x4e04_0c00 | (8 << 5) | 0)), "expected dup v0.4s, w8 in {:x?}", b3.code);
    assert!(b3.code.contains(&(0x6e20_1c00 | (1 << 16) | (0 << 5) | 6)), "expected 3-addr eor in {:x?}", b3.code);
}

#[test]
fn v2_alchemy_shift_not_mvn_and_crt_stubs() {
    let cfg = CharmConfig {
        has_crypto: true,
        single_thread: true,
        ..Default::default()
    };
    // ALCHEMY-proven `sarq $5, %rax; notq %rax; xorl %ecx, %ecx; ret` -> `mvn x8, x8, asr #5`
    let shift_not = [0x48, 0xc1, 0xf8, 0x05, 0x48, 0xf7, 0xd0, 0x31, 0xc9, 0xc3];
    let b = v2::compile_block(0x1000, &shift_not, cfg, false);
    assert_eq!(b.unimplemented_rip, None);
    let expected_mvn = 0xaa20_0000 | (2 << 22) | (8 << 16) | (5 << 10) | (31 << 5) | 8;
    assert!(b.code.contains(&expected_mvn), "expected mvn x8, x8, asr #5 in {:x?}", b.code);

    // Verify all inline CRT stubs start with revocable NOP gate and contain RAS ret.
    let stubs = [
        v2::compile_inline_memcpy_stub(false),
        v2::compile_inline_memcpy_stub(true),
        v2::compile_inline_memset_stub(false),
        v2::compile_inline_memcmp_stub(false),
        v2::compile_inline_strcmp_stub(false),
        v2::compile_inline_strlen_stub(false),
        v2::compile_inline_fabs_stub(false),
        v2::compile_inline_fabs_stub(true),
        v2::compile_inline_fp_round_stub(0x1e25_4000, false, 0x180010000, 0x180020000),
        v2::compile_inline_sqrt_stub(false, 0x180010000, 0x180020000),
        v2::compile_inline_sqrt_stub(true, 0x180010000, 0x180020000),
        v2::compile_inline_lroundf_stub(0x180010000, 0x180020000),
        v2::compile_inline_llround_stub(0x180010000, 0x180020000),
    ];
    for (idx, code) in stubs.iter().enumerate() {
        assert_eq!(code[0], 0xd503_201f, "stub {idx} missing revocable NOP gate");
        assert!(code.contains(&0xd65f_03c0), "stub {idx} missing RAS ret");
    }
    assert!(
        stubs[11].contains(&0x4a88_7d09),
        "lroundf stub must guard +2^31 / i32 saturation via 32-bit eor+adds+b.vs"
    );

    // Verify 2x interleaved AES-CTR loop optimizer emits LDP Q + adjacent AESE+AESMC pairs + STP Q.
    let aes_loop = [
        0x66, 0x4c, 0x0f, 0x6e, 0xe0,             // movq %rax, %xmm12
        0x66, 0x45, 0x0f, 0x6f, 0xeb,             // movdqa %xmm11, %xmm13
        0x66, 0x45, 0x0f, 0x6c, 0xec,             // punpcklqdq %xmm12, %xmm13
        0x66, 0x44, 0x0f, 0xef, 0xe8,             // pxor %xmm0, %xmm13
        0x66, 0x44, 0x0f, 0x38, 0xdc, 0xe9,       // aesenc %xmm1, %xmm13
        0x66, 0x44, 0x0f, 0x38, 0xdc, 0xea,       // aesenc %xmm2, %xmm13
        0x66, 0x44, 0x0f, 0x38, 0xdd, 0xeb,       // aesenclast %xmm3, %xmm13
        0xf3, 0x44, 0x0f, 0x6f, 0x21,             // movdqu (%rcx), %xmm12
        0x48, 0xff, 0xc0,                         // incq %rax
        0x66, 0x45, 0x0f, 0xef, 0xe5,             // pxor %xmm13, %xmm12
        0xf3, 0x44, 0x0f, 0x7f, 0x21,             // movdqu %xmm12, (%rcx)
        0x48, 0x83, 0xc1, 0x10,                   // addq $0x10, %rcx
        0x48, 0x3d, 0x01, 0x00, 0x08, 0x00,       // cmpq $0x80001, %rax
        0x75, 0xbc,                               // jne 0x1000 (-68 bytes)
    ];
    let mut scratch = v2::V2Scratch::default();
    let meta = v2::compile_trace_into_scratch(
        &mut scratch,
        0x1000,
        cfg,
        true,
        |ip, dst| {
            let off = ip.wrapping_sub(0x1000) as usize;
            if off < aes_loop.len() {
                let n = dst.len().min(aes_loop.len() - off);
                dst[..n].copy_from_slice(&aes_loop[off..off + n]);
                n
            } else {
                0
            }
        },
        |_| false,
        |_| true,
        |_| false,
        |_| false,
    );
    assert!(meta.guest_len > 0);
    // Check LDP q14, q15, [x0] and adjacent AESE+AESMC pair for v12 (0x4e28480c, 0x4e28698c).
    assert!(scratch.code.contains(&(0xad40_0000 | (15 << 10) | 14)), "missing ldp q14, q15 in {:x?}", scratch.code);
    assert!(
        scratch.code.windows(2).any(|w| w[0] == 0x4e28_480c && w[1] == 0x4e28_698c),
        "missing adjacent fused AESE+AESMC pair in {:x?}",
        scratch.code
    );
}

#[test]
fn v2_alchemy_silicon_cleared_rules_and_jit_push() {
    let cfg = CharmConfig {
        dead_flags: true,
        trace_fusion: true,
        single_thread: true,
        ..CharmConfig::default()
    };

    // 1. ALCHEMY `invert`: `NOT rd; SAR rd, #k -> MVN rd, rd, ASR #k` (64-bit & 32-bit).
    //    `not rax; sar rax, 5; xor ecx, ecx; ret`
    let not_sar64 = [0x48, 0xf7, 0xd0, 0x48, 0xc1, 0xf8, 0x05, 0x31, 0xc9, 0xc3];
    let b = v2::compile_block(0x1000, &not_sar64, cfg, false);
    let expected_mvn64 = 0xaa20_0000 | (2 << 22) | (8 << 16) | (5 << 10) | (31 << 5) | 8;
    assert!(b.code.contains(&expected_mvn64), "expected mvn x8, x8, asr #5 in {:x?}", b.code);

    //    `not eax; sar eax, 3; xor ecx, ecx; ret`
    let not_sar32 = [0xf7, 0xd0, 0xc1, 0xf8, 0x03, 0x31, 0xc9, 0xc3];
    let b = v2::compile_block(0x1000, &not_sar32, cfg, false);
    let expected_mvn32 = 0x2a20_0000 | (2 << 22) | (8 << 16) | (3 << 10) | (31 << 5) | 8;
    assert!(b.code.contains(&expected_mvn32), "expected mvn w8, w8, asr #3 in {:x?}", b.code);

    //    CRITICAL NEGATIVE TEST: logical shifts (`SHR`/`SHL`) MUST NEVER commute with `NOT`!
    //    `not rax; shr rax, 5; xor ecx, ecx; ret`
    let not_shr64 = [0x48, 0xf7, 0xd0, 0x48, 0xc1, 0xe8, 0x05, 0x31, 0xc9, 0xc3];
    let b = v2::compile_block(0x1000, &not_shr64, cfg, false);
    let bad_mvn_lsr = 0xaa20_0000 | (1 << 22) | (8 << 16) | (5 << 10) | (31 << 5) | 8;
    assert!(!b.code.contains(&bad_mvn_lsr), "NOT+SHR must NOT fuse into MVN LSR: {:x?}", b.code);

    //    `not rax; shl rax, 5; xor ecx, ecx; ret`
    let not_shl64 = [0x48, 0xf7, 0xd0, 0x48, 0xc1, 0xe0, 0x05, 0x31, 0xc9, 0xc3];
    let b = v2::compile_block(0x1000, &not_shl64, cfg, false);
    let bad_mvn_lsl = 0xaa20_0000 | (8 << 16) | (5 << 10) | (31 << 5) | 8;
    assert!(!b.code.contains(&bad_mvn_lsl), "NOT+SHL must NOT fuse into MVN LSL: {:x?}", b.code);

    // 2. ALCHEMY `shift_logic`: `shr rax, 4; xor rax, rcx; xor edx, edx; ret` -> `eor x8, x0, x8, lsr #4`
    let shift_xor = [0x48, 0xc1, 0xe8, 0x04, 0x48, 0x31, 0xc8, 0x31, 0xd2, 0xc3];
    let b = v2::compile_block(0x1000, &shift_xor, cfg, false);
    let expected_eor = 0xca00_0000 | (1 << 22) | (8 << 16) | (4 << 10) | 8; // eor x8, x0, x8, lsr #4
    assert!(b.code.contains(&expected_eor), "expected eor x8, x0, x8, lsr #4 in {:x?}", b.code);

    //    CRITICAL HARDWARE TRAP NEGATIVE TEST: `shift_add` must NOT fold into shifted ADD!
    //    `shl rax, 4; add rax, rcx; xor edx, edx; ret`
    let shift_add = [0x48, 0xc1, 0xe0, 0x04, 0x48, 0x01, 0xc8, 0x31, 0xd2, 0xc3];
    let b = v2::compile_block(0x1000, &shift_add, cfg, false);
    let bad_add_lsl = 0x8b00_0000 | (8 << 16) | (4 << 10) | 8; // add x8, x0, x8, lsl #4
    assert!(!b.code.contains(&bad_add_lsl), "shift_add must NOT fold on A78/X1: {:x?}", b.code);

    // 3. ALCHEMY `zero_set`: `xor eax, eax; cmp rcx, rdx; setg al; xor edx, edx; ret` -> `cmp x0, x1; cset w8, gt`
    let zero_set = [0x31, 0xc0, 0x48, 0x39, 0xd1, 0x0f, 0x9f, 0xc0, 0x31, 0xd2, 0xc3];
    let b = v2::compile_block(0x1000, &zero_set, cfg, false);
    let expected_cset_gt = 0x1a9f_07e0 | ((12 ^ 1) << 12) | 8; // cset w8, gt (GT=12 -> inv=13)
    assert!(b.code.contains(&expected_cset_gt), "expected cset w8, gt in {:x?}", b.code);

    // 4. ALCHEMY `copy_first` & `compare_first`:
    //    copy_first: `mov r8d, edx; cmp ecx, r9d; cmovne r8d, eax; xor edx, edx; ret`
    //    -> `cmp w0, w3; csel w2, w8, w1, ne`
    let copy_first = [0x41, 0x89, 0xd0, 0x44, 0x39, 0xc9, 0x44, 0x0f, 0x45, 0xc0, 0x31, 0xd2, 0xc3];
    let b = v2::compile_block(0x1000, &copy_first, cfg, false);
    let expected_csel_cf = 0x1a80_0000 | (1 << 16) | (1 << 12) | (8 << 5) | 2; // csel w2, w8, w1, ne
    assert!(b.code.contains(&expected_csel_cf), "expected csel w2, w8, w1, ne in {:x?}", b.code);

    //    compare_first (D aliases A!): `cmp ecx, r9d; mov ecx, edx; cmovne ecx, eax; xor edx, edx; ret`
    //    -> `cmp w0, w3; csel w0, w8, w1, ne`
    let cmp_first = [0x44, 0x39, 0xc9, 0x89, 0xd1, 0x0f, 0x45, 0xc8, 0x31, 0xd2, 0xc3];
    let b = v2::compile_block(0x1000, &cmp_first, cfg, false);
    let expected_csel_cmpf = 0x1a80_0000 | (1 << 16) | (1 << 12) | (8 << 5); // csel w0, w8, w1, ne
    assert!(b.code.contains(&expected_csel_cmpf), "expected csel w0, w8, w1, ne in {:x?}", b.code);

    // 5. ALCHEMY `narrow`: `add eax, ecx; mov eax, eax; xor edx, edx; ret` omits redundant `mov w8, w8`.
    let narrow = [0x01, 0xc8, 0x89, 0xc0, 0x31, 0xd2, 0xc3];
    let b = v2::compile_block(0x1000, &narrow, cfg, false);
    let mov_w8_w8 = 0x2a08_03e8;
    assert!(!b.code.contains(&mov_w8_w8), "redundant mov w8, w8 must be omitted: {:x?}", b.code);

    // 6. 1-insn `shufps xmm3, xmm2, 0xe4` -> `ins v3.d[1], v2.d[1]` (0x6e18_4443).
    let shuf_e4 = [0x0f, 0xc6, 0xda, 0xe4, 0xc3];
    let b = v2::compile_block(0x1000, &shuf_e4, cfg, false);
    assert!(b.code.contains(&0x6e18_4443), "expected ins v3.d[1], v2.d[1] in {:x?}", b.code);
}

#[test]
fn v2_wave2_fast_fp_density_and_forwarding() {
    let fast_cfg = CharmConfig {
        dead_flags: true,
        trace_fusion: true,
        single_thread: true,
        escape_tso: true,
        daz_active: false,
        fp_exact: false,
        strict_fp_nan: false,
        ..CharmConfig::default()
    };
    let strict_cfg = CharmConfig {
        strict_fp_nan: true,
        ..fast_cfg
    };

    // 1. `strict_fp_nan = false` (`fast_fp`) skips NaN checks; `strict_fp_nan = true` keeps them
    //    even inside back-edge loops (zero strict-mode loophole!).
    //    `mulsd xmm0, xmm1; addsd xmm2, xmm0; dec ecx; jne -12; ret`
    let fp_loop = [
        0xf2, 0x0f, 0x59, 0xc1, // mulsd xmm0, xmm1
        0xf2, 0x0f, 0x58, 0xd0, // addsd xmm2, xmm0
        0xff, 0xc9, // dec ecx
        0x75, 0xf4, // jne 0x1000
        0xc3, // ret
    ];
    let is_fcmp = |&w: &u32| (w & 0xff20_fc1f) == 0x1e20_2000;
    let b_fast = v2::compile_block(0x1000, &fp_loop, fast_cfg, false);
    let b_strict = v2::compile_block(0x1000, &fp_loop, strict_cfg, false);
    assert!(
        !b_fast.code.iter().any(is_fcmp),
        "fast_fp loop should emit zero fcmp NaN guards: {:x?}",
        b_fast.code
    );
    assert!(
        b_strict.code.iter().any(is_fcmp),
        "strict_fp_nan loop MUST emit fcmp NaN guard: {:x?}",
        b_strict.code
    );

    // 2. Non-NZCV-clobbering `emit_align16_check`: `ucomiss xmm0, xmm1; movaps xmm2, [rcx]; ja +1; nop; xor eax, eax; ret`
    let align_nzcv = [
        0x0f, 0x2e, 0xc1, // ucomiss xmm0, xmm1
        0x0f, 0x28, 0x11, // movaps xmm2, [rcx]
        0x77, 0x01, // ja +1 (to xor eax, eax)
        0x90, // nop
        0x31, 0xc0, // xor eax, eax (kills flags before ret)
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &align_nzcv, fast_cfg, false);
    assert!(
        b.code.contains(&0x1200_0c06),
        "expected non-NZCV-clobbering `and w6, w0, #0xf` (T0, preserving ea_extra x9) in {:x?}",
        b.code
    );
    assert!(
        !b.code.contains(&0x1200_0c09),
        "alignment check must not clobber T2/x9 (used by ea_extra[1]): {:x?}",
        b.code
    );
    assert!(
        !b.code.contains(&0xf240_0c1f),
        "alignment check must not emit NZCV-clobbering `tst x0, #0xf`: {:x?}",
        b.code
    );
    // `ucomiss` should NOT materialize RFLAGS into `[x17, #136]` when `movaps` preserves NZCV!
    let ldr_rflags_x9 = 0xf940_4629; // ldr x9, [x17, #136]
    assert!(
        !b.code[..b.code.len().min(12)].contains(&ldr_rflags_x9),
        "ucomiss + movaps + ja should keep hardware NZCV without RFLAGS materialization: {:x?}",
        b.code
    );

    // 3. `xorps xmm3, xmm3; cmpltps xmm3, xmm1; ret` -> 1-insn `fcmgt v3.4s, v1.4s, #0.0`.
    let cmp_zero = [0x0f, 0x57, 0xdb, 0x0f, 0xc2, 0xd9, 0x01, 0xc3];
    let b = v2::compile_block(0x1000, &cmp_zero, fast_cfg, false);
    assert!(
        b.code.contains(&0x4ea0_c823),
        "expected fcmgt v3.4s, v1.4s, #0.0 in {:x?}",
        b.code
    );

    // 4. `movmskps eax, xmm0; ret` -> single FP->GPR transfer (`xtn` + `fmov x6, d14`).
    let movmsk = [0x0f, 0x50, 0xc0, 0xc3];
    let b = v2::compile_block(0x1000, &movmsk, fast_cfg, false);
    assert!(b.code.contains(&0x0e61_29ce), "expected xtn v14.4h, v14.4s in {:x?}", b.code);
    assert!(b.code.contains(&0x9e66_01c6), "expected fmov x6, d14 in {:x?}", b.code);

    // 5. `zext8` 1-insn `shr dl, 4`: `movzx edx, byte ptr [rcx]; shr dl, 4; xor eax, eax; ret`.
    let shr_z8 = [0x0f, 0xb6, 0x11, 0xc0, 0xea, 0x04, 0x31, 0xc0, 0xc3];
    let b = v2::compile_block(0x1000, &shr_z8, fast_cfg, false);
    assert!(b.code.contains(&0x5304_7c21), "expected 1-insn `lsr w1, w1, #4` in {:x?}", b.code);

    // 6. Negative immediate lazy-flag packing (`add eax, -4; ret`) + exact `reconstruct` semantics.
    let add_neg4 = [0x83, 0xc0, 0xfc, 0xc3];
    let b = v2::compile_block(0x1000, &add_neg4, fast_cfg, false);
    let expected_enc = hex_state::lazy_flags::encode_neg_imm(hex_state::lazy_flags::KIND_ADD, 32, 4);
    let movz_x9_enc = 0xd280_0009 | ((expected_enc as u32) << 5);
    assert!(
        b.code.contains(&movz_x9_enc),
        "expected packed negative lazy immediate movz x9, #{expected_enc} in {:x?}",
        b.code
    );
    let rec_neg = hex_state::lazy_flags::reconstruct(hex_state::rflags::DEFAULT, expected_enc, 4, 0);
    let rec_raw = hex_state::lazy_flags::reconstruct(
        hex_state::rflags::DEFAULT,
        hex_state::lazy_flags::encode(hex_state::lazy_flags::KIND_ADD, 32),
        4,
        0xffff_fffc,
    );
    assert_eq!(rec_neg, rec_raw, "packed negative immediate must match raw 32-bit ADD flags");

    // 7. `rol r13d, 7; dec eax; ret`: `dec eax` skips `hex_v2_flush_cf` (`ldur x10, [x16, #-96]`)!
    let rol_dec = [0x41, 0xc1, 0xc5, 0x07, 0xff, 0xc8, 0xc3];
    let b = v2::compile_block(0x1000, &rol_dec, fast_cfg, false);
    let ldur_flush_cf = 0xf85a_020a; // ldur x10, [x16, #-96]
    assert!(
        !b.code.contains(&ldur_flush_cf),
        "dec eax after rol with cleared lazy_op must skip hex_v2_flush_cf: {:x?}",
        b.code
    );

    // 8. Private-stack `T3` RMW forwarding:
    //    `add [rsp+16], r9d; xor r13d, [rsp+16]; xor eax, eax; ret` -> `eor w20, w20, w10`!
    let rmw_fwd = [
        0x44, 0x01, 0x4c, 0x24, 0x10, // add [rsp+16], r9d
        0x44, 0x33, 0x6c, 0x24, 0x10, // xor r13d, [rsp+16]
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &rmw_fwd, fast_cfg, false);
    assert!(
        b.code.contains(&0x4a0a_0294),
        "expected T3-forwarded `eor w20, w20, w10` in {:x?}",
        b.code
    );
    let ldr_rsp16_count = b
        .code
        .iter()
        .filter(|&&w| (w & 0xffff_ffe0) == 0xb940_11e0) // ldr w*, [x15, #16]
        .count();
    assert_eq!(ldr_rsp16_count, 1, "expected only 1 load from [x15, #16], got {ldr_rsp16_count}");

    // 9. Spilled `xmm15` leading `movaps + scalar FP chain`:
    //    `movaps xmm15, xmm6; subss xmm15, xmm2; mulss xmm15, xmm11; addss xmm15, xmm1; ucomiss xmm3, xmm15; xorps xmm15, xmm15; ret`
    //    (use all xmm0..13? No, just check 0 intermediate `ldr q14, [x17, #432]` when remap is off!)
    //    Use `xmm0..13` briefly? Simpler: `v2::compile_block` remaps `xmm15` when a slot is free,
    //    so verify `movaps xmm15, xmm6; subss xmm15, xmm2; mulss xmm15, xmm11; addss xmm15, xmm1`
    //    emits zero intermediate `str q14; ldr q14` regardless of remap!
    let spilled_chain = [
        0x44, 0x0f, 0x28, 0xfe, // movaps xmm15, xmm6
        0xf3, 0x44, 0x0f, 0x5c, 0xfa, // subss xmm15, xmm2
        0xf3, 0x45, 0x0f, 0x59, 0xfb, // mulss xmm15, xmm11
        0xf3, 0x44, 0x0f, 0x58, 0xf9, // addss xmm15, xmm1
        0x41, 0x0f, 0x2e, 0xdf, // ucomiss xmm3, xmm15
        0x45, 0x0f, 0x57, 0xff, // xorps xmm15, xmm15
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &spilled_chain, fast_cfg, false);
    assert!(
        !b.code.contains(&0x3dc0_6e2e), // ldr q14, [x17, #432]
        "spilled scalar FP chain should not reload q14 mid-chain: {:x?}",
        b.code
    );
}

#[test]
fn v2_wave2_review_regression_guards_and_mov_not_sar() {
    let cfg = CharmConfig {
        dead_flags: true,
        trace_fusion: true,
        single_thread: true,
        escape_tso: true,
        daz_active: false,
        fp_exact: false,
        strict_fp_nan: false,
        ..CharmConfig::default()
    };

    // 1. Regression for Bug #1: 3 parallel indexed aligned `movaps` loads using `ea_extra[1]` (`x9`).
    //    `movaps xmm0,[r8+rax*4]; movaps xmm1,[r9+rax*4]; movaps xmm2,[r10+rax*4+0x10]; movaps xmm3,[r10+rax*4+0x20]; ret`
    let three_arr = [
        0x41, 0x0f, 0x28, 0x04, 0x80, // movaps xmm0, [r8+rax*4]
        0x41, 0x0f, 0x28, 0x0c, 0x81, // movaps xmm1, [r9+rax*4]
        0x41, 0x0f, 0x28, 0x54, 0x82, 0x10, // movaps xmm2, [r10+rax*4+0x10]
        0x41, 0x0f, 0x28, 0x5c, 0x82, 0x20, // movaps xmm3, [r10+rax*4+0x20]
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &three_arr, cfg, false);
    // `and w9, w9, #0xf` (0x1200_0d29) would wipe `ea_extra[1]` (`x9`) to 0 before `ldr q2/q3, [x9, #off]`!
    assert!(
        !b.code.contains(&0x1200_0d29),
        "emit_align16_check must NEVER clobber ea_extra[1] (x9): {:x?}",
        b.code
    );

    // 2a. Regression for Bug #2a: `SCRATCH_T1` in `exit_recipes` for `cmp eax, [rbx]; jne +0x40; ret`.
    //     Must sink `KIND_SUB(x8, x7)` (`stp x8, x7, [x16, #-120]` = 0xa938_9e08), NOT `KIND_SUB(x8, 0)`!
    let cmp_ext = [
        0x3b, 0x03, // cmp eax, [rbx]
        0x75, 0x40, // jne 0x1044 (external exit with live flags!)
        0x31, 0xc0, // xor eax, eax (kills flags on fall-through)
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &cmp_ext, cfg, false);
    let stp_x8_x7_lhs = 0xa938_9e08; // stp x8, x7, [x16, #-120]
    assert!(
        b.code.contains(&stp_x8_x7_lhs),
        "SCRATCH_T1 Cmp exit recipe must store T1 (x7), not imm 0: {:x?}",
        b.code
    );

    // 2b. Regression for Bug #2b: `MemValCache` must NOT forward `[rsp+8]` into `cmp eax, [rsp+8]`
    //     when `exit_recipes` uses `SCRATCH_T1` (`ldr w7, [x15, #8]` = 0xb940_09e7 must execute!).
    let cmp_memcache_ext = [
        0x89, 0x4c, 0x24, 0x08, // mov [rsp+8], ecx
        0x3b, 0x44, 0x24, 0x08, // cmp eax, [rsp+8]
        0x75, 0x40, // jne 0x104a (external exit!)
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &cmp_memcache_ext, cfg, false);
    let ldr_w7_rsp8 = 0xb940_09e7; // ldr w7, [x15, #8]
    assert!(
        b.code.contains(&ldr_w7_rsp8),
        "Cmp with SCRATCH_T1 exit recipe must load T1 (w7) instead of forwarding MemValCache: {:x?}",
        b.code
    );

    // 2c. Regression for Bug #2c: dead-flag `cmp eax, [rcx]` followed by faulting `mov edx, [rdx]`
    //     must load `[rcx]` into `T1` (`w7`), NOT `T0` (`w6`), to match `SCRATCH_T1` fault recipe!
    let cmp_dead_fault = [
        0x3b, 0x01, // cmp eax, [rcx]
        0x8b, 0x12, // mov edx, [rdx] (may fault -> needs Cmp fault recipe!)
        0x31, 0xc0, // xor eax, eax (kills flags)
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &cmp_dead_fault, cfg, false);
    let ldr_w7_x0 = 0xb940_0007; // ldr w7, [x0]
    let ldr_w6_x0 = 0xb940_0006; // ldr w6, [x0]
    assert!(
        b.code.contains(&ldr_w7_x0) && !b.code.contains(&ldr_w6_x0),
        "dead-flag `cmp eax, [rcx]` before faulting load must load into T1 (w7): {:x?}",
        b.code
    );
    assert!(
        b.flag_recipes
            .iter()
            .any(|&(_, r)| r.op == hex_state::FlagOp::Cmp && r.rhs_reg == hex_state::SCRATCH_T1),
        "expected FlagOp::Cmp with SCRATCH_T1 fault recipe, got {:?}",
        b.flag_recipes
    );

    // 3a. Regression for Bug #3 repro 1: indexed RSP write must invalidate `T3` cache!
    //     `add [rsp], eax; mov [rsp+rcx*4], ebx; add edx, [rsp]; xor eax, eax; ret`
    let repro_idx_rsp = [
        0x01, 0x04, 0x24, // add [rsp], eax
        0x89, 0x1c, 0x8c, // mov [rsp+rcx*4], ebx
        0x03, 0x14, 0x24, // add edx, [rsp]
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &repro_idx_rsp, cfg, false);
    let bad_add_w1_w10 = 0x0b0a_0021; // add w1, w1, w10 (stale T3!)
    assert!(
        !b.code.contains(&bad_add_w1_w10),
        "indexed RSP write must invalidate cached T3 before `add edx, [rsp]`: {:x?}",
        b.code
    );

    // 3b. Regression for Bug #3 repro 2: post-escape RSP write must invalidate cache!
    //     `mov [rsp+0x10], eax; lea rcx, [rsp+0x20]; mov [rsp+0x10], ebx; add edx, [rsp+0x10]; xor eax, eax; ret`
    let repro_post_esc = [
        0x89, 0x44, 0x24, 0x10, // mov [rsp+0x10], eax
        0x48, 0x8d, 0x4c, 0x24, 0x20, // lea rcx, [rsp+0x20]
        0x89, 0x5c, 0x24, 0x10, // mov [rsp+0x10], ebx
        0x03, 0x54, 0x24, 0x10, // add edx, [rsp+0x10]
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &repro_post_esc, cfg, false);
    let bad_add_w1_w8 = 0x0b08_0021; // add w1, w1, w8 (stale eax!)
    assert!(
        !b.code.contains(&bad_add_w1_w8),
        "post-escape RSP write must not forward stale eax: {:x?}",
        b.code
    );

    // 3c. Regression for Bug #3 repro 3: escaped alias write `[rcx]` must invalidate `[rsp+0x10]`!
    //     `mov [rsp+0x10], eax; lea rcx, [rsp+0x10]; mov [rcx], ebx; add edx, [rsp+0x10]; xor eax, eax; ret`
    let repro_alias = [
        0x89, 0x44, 0x24, 0x10, // mov [rsp+0x10], eax
        0x48, 0x8d, 0x4c, 0x24, 0x10, // lea rcx, [rsp+0x10]
        0x89, 0x19, // mov [rcx], ebx
        0x03, 0x54, 0x24, 0x10, // add edx, [rsp+0x10]
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &repro_alias, cfg, false);
    assert!(
        !b.code.contains(&bad_add_w1_w8),
        "escaped alias write `[rcx]` must not forward stale `[rsp+0x10]`: {:x?}",
        b.code
    );

    // 4. ALCHEMY Wave 2 lookahead: `MOV D, S; NOT D; SAR D, #k` -> single `MVN D, S, ASR #k`!
    let mov_not_sar64 = [
        0x48, 0x89, 0xc8, // mov rax, rcx
        0x48, 0xf7, 0xd0, // not rax
        0x48, 0xc1, 0xf8, 0x05, // sar rax, 5
        0x31, 0xd2, // xor edx, edx
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &mov_not_sar64, cfg, false);
    let expected_mvn64 = 0xaa20_0000 | (2 << 22) | (0 << 16) | (5 << 10) | (31 << 5) | 8;
    assert!(
        b.code.contains(&expected_mvn64),
        "expected mvn x8, x0, asr #5 in {:x?}",
        b.code
    );

    let mov_not_sar32 = [
        0x89, 0xc8, // mov eax, ecx
        0xf7, 0xd0, // not eax
        0xc1, 0xf8, 0x03, // sar eax, 3
        0x31, 0xd2, // xor edx, edx
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &mov_not_sar32, cfg, false);
    let expected_mvn32 = 0x2a20_0000 | (2 << 22) | (0 << 16) | (3 << 10) | (31 << 5) | 8;
    assert!(
        b.code.contains(&expected_mvn32),
        "expected mvn w8, w0, asr #3 in {:x?}",
        b.code
    );

    // Negative test: `MOV+NOT+SHR` MUST NEVER fuse into `MVN LSR`!
    let mov_not_shr64 = [
        0x48, 0x89, 0xc8, // mov rax, rcx
        0x48, 0xf7, 0xd0, // not rax
        0x48, 0xc1, 0xe8, 0x05, // shr rax, 5
        0x31, 0xd2, // xor edx, edx
        0xc3, // ret
    ];
    let b = v2::compile_block(0x1000, &mov_not_shr64, cfg, false);
    let bad_mvn_lsr = 0xaa20_0000 | (1 << 22) | (0 << 16) | (5 << 10) | (31 << 5) | 8;
    assert!(
        !b.code.contains(&bad_mvn_lsr),
        "MOV+NOT+SHR must NOT fuse into MVN LSR: {:x?}",
        b.code
    );
}

#[test]
fn v2_wave3_stp_pairing_store_buffer_fwd_and_private_frame_loop() {
    let st_cfg = CharmConfig {
        dead_flags: true,
        trace_fusion: true,
        single_thread: true,
        escape_tso: true,
        daz_active: false,
        fp_exact: false,
        strict_fp_nan: false,
        ..CharmConfig::default()
    };
    let mt_cfg = CharmConfig {
        single_thread: false,
        has_lrcpc: true,
        ..st_cfg
    };

    // 1. General 32-bit private-stack `STP` (works in BOTH MT and ST!).
    //    `mov [rsp+0x54], eax; mov [rsp+0x58], ebx; ret` -> `stp w8, w27, [x15, #0x54]` (0x290a_ede8)
    let stp32_rsp = [0x89, 0x44, 0x24, 0x54, 0x89, 0x5c, 0x24, 0x58, 0xc3];
    for cfg in [st_cfg, mt_cfg] {
        let b = v2::compile_block(0x1000, &stp32_rsp, cfg, false);
        assert!(
            b.code.contains(&0x290a_ede8),
            "expected 32-bit private-stack `stp w8, w27, [x15, #0x54]` in {:x?}",
            b.code
        );
    }

    // 2. Non-RSP 32-bit & 64-bit `STP` in ST mode, MUST NOT pair without TSO ordering in MT mode!
    //    `mov [rax], rax; mov [rax+8], rax; ret` -> `stp x8, x8, [x8]` (0xa900_2108) in ST only!
    let stp64_rax = [0x48, 0x89, 0x00, 0x48, 0x89, 0x40, 0x08, 0xc3];
    let b_st = v2::compile_block(0x1000, &stp64_rax, st_cfg, false);
    let b_mt = v2::compile_block(0x1000, &stp64_rax, mt_cfg, false);
    assert!(b_st.code.contains(&0xa900_2108), "expected `stp x8, x8, [x8]` in ST: {:x?}", b_st.code);
    assert!(!b_mt.code.contains(&0xa900_2108), "non-RSP STP must NOT bypass MT TSO: {:x?}", b_mt.code);

    // 3. Guardrail negative test: non-RSP 32-bit/64-bit `LDP` must NOT pair (ALCHEMY A55/A78 guardrail!).
    //    `mov rbx, [r11+0x10]; mov rdi, [r11+0x18]; ret`
    let ldp64_r11 = [0x49, 0x8b, 0x5b, 0x10, 0x49, 0x8b, 0x7b, 0x18, 0xc3];
    let b_ldp = v2::compile_block(0x1000, &ldp64_r11, st_cfg, false);
    assert!(
        !b_ldp.code.contains(&0xa941_68bb),
        "non-RSP LDP must stay disabled per A55/A78 guardrail: {:x?}",
        b_ldp.code
    );

    // 4. First-pair aligned `MOVAPS` prologue `STP Q` with ONE alignment guard (MT & ST!).
    //    `movaps [rsp+0x30], xmm1; movaps [rsp+0x20], xmm0; movaps [rsp+0x10], xmm3; movaps [rsp], xmm2; ret`
    let stp_movaps = [
        0x0f, 0x29, 0x4c, 0x24, 0x30, // movaps [rsp+0x30], xmm1
        0x0f, 0x29, 0x44, 0x24, 0x20, // movaps [rsp+0x20], xmm0
        0x0f, 0x29, 0x5c, 0x24, 0x10, // movaps [rsp+0x10], xmm3
        0x0f, 0x29, 0x14, 0x24, // movaps [rsp], xmm2
        0xc3,
    ];
    for cfg in [st_cfg, mt_cfg] {
        let b = v2::compile_block(0x1000, &stp_movaps, cfg, false);
        assert!(b.code.contains(&0xad01_05e0), "expected `stp q0, q1, [x15, #0x20]` in {:x?}", b.code);
        assert!(b.code.contains(&0xad00_0de2), "expected `stp q2, q3, [x15]` in {:x?}", b.code);
        let align_cnt = b.code.iter().filter(|&&w| w == 0x1200_0de6).count();
        assert_eq!(align_cnt, 1, "expected only 1 align16 check across 4 movaps: {:x?}", b.code);
    }

    // 5. Immediate zero + mixed reg/imm `STP` (`mov dword [rsp+0x10], 0; mov dword [rsp+0x14], 0; ret`).
    let stp_zero = [
        0xc7, 0x44, 0x24, 0x10, 0x00, 0x00, 0x00, 0x00, // mov dword [rsp+0x10], 0
        0xc7, 0x44, 0x24, 0x14, 0x00, 0x00, 0x00, 0x00, // mov dword [rsp+0x14], 0
        0xc3,
    ];
    let b = v2::compile_block(0x1000, &stp_zero, mt_cfg, false);
    assert!(b.code.contains(&0x2902_7dff), "expected `stp wzr, wzr, [x15, #0x10]` in {:x?}", b.code);

    // 6. 1-instruction TSO-legal store-buffer reload forwarding (works in BOTH MT and ST!).
    //    `mov [rdi], rax; mov rax, [rdi]; ret` -> 0 instructions for reload (no `ldapr`/`ldr`!)
    let store_reload_gpr = [0x48, 0x89, 0x07, 0x48, 0x8b, 0x07, 0xc3];
    let b_mt = v2::compile_block(0x1000, &store_reload_gpr, mt_cfg, false);
    assert!(
        !b_mt.code.iter().any(|&w| (w & 0xffff_fc00) == 0xf8bf_c000), // ldapr x*, [x*]
        "same-address store-then-reload must elide LDAPR in MT mode: {:x?}",
        b_mt.code
    );

    //    `movaps [rsp+0x20], xmm2; movaps xmm2, [rsp+0x20]; ret` -> 0 instructions for reload!
    let store_reload_xmm = [0x0f, 0x29, 0x54, 0x24, 0x20, 0x0f, 0x28, 0x54, 0x24, 0x20, 0xc3];
    let b = v2::compile_block(0x1000, &store_reload_xmm, mt_cfg, false);
    assert!(
        !b.code.contains(&0x3dc0_09e2), // ldr q2, [x15, #0x20]
        "same-address XMM store-then-reload must elide `ldr q2`: {:x?}",
        b.code
    );

    // 7. Private-frame self-loop spill hoisting + loop-dead reload sinking (`PrivateFrameLoop`).
    //    Loop with 2 invariant XMM spills (`xmm0`, `xmm1`) + 1 spill-insert-reload (`xmm2`)
    //    (saved_per_iter = 4 >= 4): steady-state Phase 1 skips all 4 128-bit stack ops and emits
    //    `ldr q2, [x15, #0x40]` once on loop exit!
    let pfl_loop = [
        0x45, 0x89, 0xca, // mov r10d, r9d (3)
        0x41, 0x83, 0xe2, 0x07, // and r10d, 7 (4)
        0x45, 0x01, 0xd2, // add r10d, r10d (3) -> 0..=14
        0x0f, 0x29, 0x44, 0x24, 0x20, // movaps [rsp+0x20], xmm0 (5, invariant)
        0x0f, 0x29, 0x4c, 0x24, 0x30, // movaps [rsp+0x30], xmm1 (5, invariant)
        0x46, 0x0f, 0xb6, 0x7c, 0x14, 0x20, // movzx r15d, byte ptr [rsp+r10+0x20] (6)
        0x0f, 0x29, 0x54, 0x24, 0x40, // movaps [rsp+0x40], xmm2 (5, spill-insert-reload)
        0x66, 0x46, 0x89, 0x7c, 0x14, 0x40, // mov [rsp+r10+0x40], r15w (6)
        0x0f, 0x28, 0x54, 0x24, 0x40, // movaps xmm2, [rsp+0x40] (5, sunk to exit!)
        0x41, 0xff, 0xc1, // inc r9d (3)
        0x41, 0x83, 0xf9, 0x08, // cmp r9d, 8 (4)
        0x75, 0xcd, // jne 0x1000 (-51 bytes) (2)
    ];
    let b = v2::compile_block(0x1000, &pfl_loop, st_cfg, false);
    // `str q0, [x15, #0x20]` / `stp q0, q1, [x15, #0x20]` must appear ONLY once (Phase 0), NOT in Phase 1!
    let stp_q0_q1 = 0xad01_05e0;
    let str_q0 = 0x3d80_09e0;
    assert_eq!(
        b.code.iter().filter(|&&w| w == stp_q0_q1 || w == str_q0).count(),
        1,
        "invariant XMM spill must be emitted only in Phase 0, skipped in Phase 1: {:x?}",
        b.code
    );
    // `ldr q2, [x15, #0x40]` appears twice: once in Phase 0 (iter-0 body) and once in Phase 1 exit reload!
    let ldr_q2 = 0x3dc0_11e2;
    assert_eq!(
        b.code.iter().filter(|&&w| w == ldr_q2).count(),
        2,
        "expected ldr q2 once in Phase 0 and once on Phase 1 exit: {:x?}",
        b.code
    );
    // Steady-state loop back-edge (`b.ne` with negative offset) must exist!
    assert!(
        b.code
            .iter()
            .any(|&w| (w & 0xff00_001f) == 0x5400_0001 && ((w >> 5) & 0x40000) != 0),
        "expected negative steady-state back-edge b.ne in {:x?}",
        b.code
    );
}

#[test]
fn v2_wave3_review_regression_guards() {
    let st_cfg = CharmConfig {
        dead_flags: true,
        trace_fusion: true,
        single_thread: true,
        escape_tso: true,
        daz_active: false,
        fp_exact: false,
        strict_fp_nan: false,
        ..CharmConfig::default()
    };

    // PFL emits a Phase-0/Phase-1 split with TWO `b.ne` instructions (Phase 0 -> Phase 1,
    // and Phase 1 back-edge); a normal un-split self-loop emits only ONE `b.ne`.
    let count_bne = |code: &[u32]| -> usize {
        code.iter()
            .filter(|&&w| (w & 0xff00_001f) == 0x5400_0001)
            .count()
    };

    // Bug 1: `try_fuse_stack_pair` + `update_ea_cache` must NOT fabricate stale `EaCache::BaseDisp`
    // in `x12` on negative displacements (`-1024..-257`).
    // `mov [rsp-512], rax; mov [rsp-504], rbx; mov rcx, [rsp-496]; ret`
    let neg_stp_repro = [
        0x48, 0x89, 0x84, 0x24, 0x00, 0xfe, 0xff, 0xff, // mov [rsp-512], rax
        0x48, 0x89, 0x9c, 0x24, 0x08, 0xfe, 0xff, 0xff, // mov [rsp-504], rbx
        0x48, 0x8b, 0x8c, 0x24, 0x10, 0xfe, 0xff, 0xff, // mov rcx, [rsp-496]
        0xc3,
    ];
    let b1 = v2::compile_block(0x1000, &neg_stp_repro, st_cfg, false);
    assert!(
        b1.code.contains(&0xa920_6de8),
        "expected `stp x8, x27, [x15, #-512]` in {:x?}",
        b1.code
    );
    // `sub x12, x15, #...` MUST be emitted before loading `rcx` (`x0`) from `[x12, ...]`!
    let sub_x12_idx = b1
        .code
        .iter()
        .position(|&w| (w & 0xff80_03ff) == 0xd100_01ec); // sub x12, x15, #imm
    let ldr_x0_from_x12_idx = b1
        .code
        .iter()
        .position(|&w| ((w & 0xffc0_03ff) == 0xf940_0180) || ((w & 0xffe0_0fff) == 0xf840_0180));
    assert!(
        sub_x12_idx.is_some(),
        "negative-disp STP must NOT fabricate x12 EaCache; expected `sub x12, x15, #...` in {:x?}",
        b1.code
    );
    if let (Some(si), Some(li)) = (sub_x12_idx, ldr_x0_from_x12_idx) {
        assert!(si < li, "x12 must be materialized before load from [x12]: {:x?}", b1.code);
    }

    // Bug 2: Mixed `movups [rax], xmm0; movaps [rax+16], xmm1` (when `rax` is not yet known aligned)
    // must NOT pair into `STP Q` with an alignment check at `movups`'s RIP!
    let mixed_ups_aps = [
        0x0f, 0x11, 0x00, // movups [rax], xmm0
        0x0f, 0x29, 0x48, 0x10, // movaps [rax+16], xmm1
        0xc3,
    ];
    let b2_bad = v2::compile_block(0x1000, &mixed_ups_aps, st_cfg, false);
    assert!(
        !b2_bad.code.contains(&0xad00_0500),
        "MOVUPS + MOVAPS on unproved base must NOT pair into `stp q0, q1, [x8]`: {:x?}",
        b2_bad.code
    );
    // Safe reverse (`movaps [rax], xmm0; movups [rax+16], xmm1`) STILL pairs because `i0` traps first!
    let mixed_aps_ups = [
        0x0f, 0x29, 0x00, // movaps [rax], xmm0
        0x0f, 0x11, 0x48, 0x10, // movups [rax+16], xmm1
        0xc3,
    ];
    let b2_ok = v2::compile_block(0x1000, &mixed_aps_ups, st_cfg, false);
    assert!(
        b2_ok.code.contains(&0xad00_0500),
        "MOVAPS + MOVUPS should still pair into `stp q0, q1, [x8]`: {:x?}",
        b2_ok.code
    );

    // Helper: builds a straight-line self-loop (`0x1000`) with a custom middle snippet and 4 invariant
    // XMM spills (or 2 invariant + 1 Case-B spill-insert-reload) and appends `inc r9d; cmp r9d, 8; jne 0x1000`.
    let make_loop = |body: &[u8]| -> Vec<u8> {
        let mut out = Vec::from(body);
        out.extend_from_slice(&[
            0x41, 0xff, 0xc1, // inc r9d
            0x41, 0x83, 0xf9, 0x08, // cmp r9d, 8
            0x75, 0x00, // jne rel8 (patched below)
        ]);
        let len = out.len();
        out[len - 1] = (-(len as i8)) as u8;
        out
    };

    // Bug 3a: YMM write (`vpaddd ymm0, ymm0, ymm1`) must mark `xmm0` written so Case A does not skip it!
    let pfl_ymm_write = make_loop(&[
        0x0f, 0x29, 0x44, 0x24, 0x20, // movaps [rsp+0x20], xmm0
        0x0f, 0x29, 0x4c, 0x24, 0x30, // movaps [rsp+0x30], xmm1
        0x0f, 0x29, 0x54, 0x24, 0x40, // movaps [rsp+0x40], xmm2
        0x0f, 0x29, 0x5c, 0x24, 0x50, // movaps [rsp+0x50], xmm3
        0xc5, 0xfd, 0xfe, 0xc1, // vpaddd ymm0, ymm0, ymm1 (modifies xmm0!)
    ]);
    let b3a = v2::compile_block(0x1000, &pfl_ymm_write, st_cfg, false);
    assert!(
        count_bne(&b3a.code) <= 1,
        "YMM write to ymm0 must disqualify xmm0 from invariant skip (saved=3 < 4): {:x?}",
        b3a.code
    );

    // Bug 3b: 3-operand VEX `op2` memory read (`vaddps xmm5, xmm6, [r8]`) must block Case C `exit_reloads`!
    let pfl_vex_op2_mem = make_loop(&[
        0x45, 0x89, 0xca, // mov r10d, r9d
        0x41, 0x83, 0xe2, 0x07, // and r10d, 7
        0x45, 0x01, 0xd2, // add r10d, r10d
        0x0f, 0x29, 0x44, 0x24, 0x20, // movaps [rsp+0x20], xmm0 (invariant #1)
        0x0f, 0x29, 0x4c, 0x24, 0x30, // movaps [rsp+0x30], xmm1 (invariant #2)
        0x0f, 0x29, 0x54, 0x24, 0x40, // movaps [rsp+0x40], xmm2 (Case B #3)
        0x66, 0x46, 0x89, 0x7c, 0x14, 0x40, // mov [rsp+r10+0x40], r15w
        0xc4, 0xc1, 0x48, 0x58, 0x28, // vaddps xmm5, xmm6, [r8] (unbounded op2 mem read!)
        0x0f, 0x28, 0x54, 0x24, 0x40, // movaps xmm2, [rsp+0x40] (must NOT sink!)
    ]);
    let b3b = v2::compile_block(0x1000, &pfl_vex_op2_mem, st_cfg, false);
    assert!(
        count_bne(&b3b.code) <= 1,
        "VEX op2 non-RSP memory read must disable Case C reload sinking (saved=3 < 4): {:x?}",
        b3b.code
    );

    // Bug 3c: `vzeroall` must disqualify PFL outright.
    let pfl_vzeroall = make_loop(&[
        0x0f, 0x29, 0x44, 0x24, 0x20, // movaps [rsp+0x20], xmm0
        0x0f, 0x29, 0x4c, 0x24, 0x30, // movaps [rsp+0x30], xmm1
        0x0f, 0x29, 0x54, 0x24, 0x40, // movaps [rsp+0x40], xmm2
        0x0f, 0x29, 0x5c, 0x24, 0x50, // movaps [rsp+0x50], xmm3
        0xc5, 0xfc, 0x77, // vzeroall
    ]);
    let b3c = v2::compile_block(0x1000, &pfl_vzeroall, st_cfg, false);
    assert!(
        count_bne(&b3c.code) <= 1,
        "vzeroall must disqualify PrivateFrameLoop: {:x?}",
        b3c.code
    );

    // Bug 4a: `xchg` writes op1 GPR and must disqualify PFL (`reg_max` cannot stay stale).
    let pfl_xchg = make_loop(&[
        0x45, 0x31, 0xd2, // xor r10d, r10d (reg_max[r10]=0)
        0x41, 0x92, // xchg eax, r10d (clobbers r10!)
        0x0f, 0x29, 0x44, 0x24, 0x20, // movaps [rsp+0x20], xmm0
        0x0f, 0x29, 0x4c, 0x24, 0x30, // movaps [rsp+0x30], xmm1
        0x0f, 0x29, 0x54, 0x24, 0x40, // movaps [rsp+0x40], xmm2
        0x0f, 0x29, 0x5c, 0x24, 0x50, // movaps [rsp+0x50], xmm3
        0x42, 0x89, 0x44, 0x14, 0x40, // mov [rsp+r10+0x40], eax
    ]);
    let b4a = v2::compile_block(0x1000, &pfl_xchg, st_cfg, false);
    assert!(
        count_bne(&b4a.code) <= 1,
        "xchg must disqualify PrivateFrameLoop: {:x?}",
        b4a.code
    );

    // Bug 4b: `shl` bit-overflow must NOT wrap `reg_max` down to 0!
    // `and r10, -1; shl r10, 63; shl r10, 1` -> unbounded `r10`, so indexed write rejects PFL!
    let pfl_shl_ovf = make_loop(&[
        0x49, 0x83, 0xe2, 0xff, // and r10, -1 (reg_max = u64::MAX)
        0x49, 0xc1, 0xe2, 0x3f, // shl r10, 63 (overflows!)
        0x49, 0xd1, 0xe2, // shl r10, 1 (would wrap to 0 under buggy checked_shl!)
        0x0f, 0x29, 0x44, 0x24, 0x20, // movaps [rsp+0x20], xmm0
        0x0f, 0x29, 0x4c, 0x24, 0x30, // movaps [rsp+0x30], xmm1
        0x0f, 0x29, 0x54, 0x24, 0x40, // movaps [rsp+0x40], xmm2
        0x0f, 0x29, 0x5c, 0x24, 0x50, // movaps [rsp+0x50], xmm3
        0x42, 0x89, 0x44, 0x14, 0x40, // mov [rsp+r10+0x40], eax
    ]);
    let b4b = v2::compile_block(0x1000, &pfl_shl_ovf, st_cfg, false);
    assert!(
        count_bne(&b4b.code) <= 1,
        "shl bit-overflow must invalidate reg_max and reject PFL: {:x?}",
        b4b.code
    );

    // Bug 5a: `ldmxcsr` inside loop must disqualify PFL (can trigger cold_traps / cold_daz_exits).
    let pfl_ldmxcsr = make_loop(&[
        0x0f, 0x29, 0x44, 0x24, 0x20, // movaps [rsp+0x20], xmm0
        0x0f, 0x29, 0x4c, 0x24, 0x30, // movaps [rsp+0x30], xmm1
        0x0f, 0x29, 0x54, 0x24, 0x40, // movaps [rsp+0x40], xmm2
        0x0f, 0x29, 0x5c, 0x24, 0x50, // movaps [rsp+0x50], xmm3
        0x0f, 0xae, 0x54, 0x24, 0x20, // ldmxcsr [rsp+0x20]
    ]);
    let b5a = v2::compile_block(0x1000, &pfl_ldmxcsr, st_cfg, false);
    assert!(
        count_bne(&b5a.code) <= 1,
        "ldmxcsr must disqualify PrivateFrameLoop: {:x?}",
        b5a.code
    );

    // Bug 5b: `movntps [rsp+0x40], xmm4` on a loop without proven 16-byte RSP alignment
    // (`movups` spills) must block Case C `exit_reloads` because `movntps` can `#GP`!
    let pfl_movntps = make_loop(&[
        0x0f, 0x11, 0x44, 0x24, 0x20, // movups [rsp+0x20], xmm0 (invariant #1, no align proof)
        0x0f, 0x11, 0x4c, 0x24, 0x30, // movups [rsp+0x30], xmm1 (invariant #2, no align proof)
        0x0f, 0x11, 0x54, 0x24, 0x40, // movups [rsp+0x40], xmm2 (Case B #3, no align proof)
        0x0f, 0x2b, 0x64, 0x24, 0x40, // movntps [rsp+0x40], xmm4 (requires 16B alignment -> #GP!)
        0x0f, 0x10, 0x54, 0x24, 0x40, // movups xmm2, [rsp+0x40] (must NOT sink!)
    ]);
    let b5b = v2::compile_block(0x1000, &pfl_movntps, st_cfg, false);
    assert!(
        count_bne(&b5b.code) <= 1,
        "movntps without proven RSP alignment must block Case C reload sinking (saved=3 < 4): {:x?}",
        b5b.code
    );

    // Bug 5c: `jrcxz` tail (ConditionCode::None) must disqualify PFL!
    let mut pfl_jrcxz = [
        0x0f, 0x29, 0x44, 0x24, 0x20, // movaps [rsp+0x20], xmm0
        0x0f, 0x29, 0x4c, 0x24, 0x30, // movaps [rsp+0x30], xmm1
        0x0f, 0x29, 0x54, 0x24, 0x40, // movaps [rsp+0x40], xmm2
        0x0f, 0x29, 0x5c, 0x24, 0x50, // movaps [rsp+0x50], xmm3
        0xe3, 0x00, // jrcxz 0x1000 (patched below)
    ];
    let jlen = pfl_jrcxz.len();
    pfl_jrcxz[jlen - 1] = (-(jlen as i8)) as u8;
    let b5c = v2::compile_block(0x1000, &pfl_jrcxz, st_cfg, false);
    // `cbz x0` must appear only ONCE (no Phase-0/Phase-1 PFL duplication).
    let cbz_x0_cnt = b5c
        .code
        .iter()
        .filter(|&&w| (w & 0xff00_001f) == 0xb400_0000)
        .count();
    assert!(
        cbz_x0_cnt <= 1,
        "jrcxz tail must disqualify PrivateFrameLoop: {:x?}",
        b5c.code
    );

    // Bug 6a/6b: SSE4.2 `pcmpistrm` (implicit XMM0 write) & `pcmpistri` (implicit RCX write)
    // must disqualify PrivateFrameLoop so neither XMM0 spills nor reg_max[RCX] go stale.
    let pfl_pcmpistrm = make_loop(&[
        0x0f, 0x29, 0x44, 0x24, 0x20, // movaps [rsp+0x20], xmm0
        0x0f, 0x29, 0x54, 0x24, 0x30, // movaps [rsp+0x30], xmm2
        0x0f, 0x29, 0x5c, 0x24, 0x40, // movaps [rsp+0x40], xmm3
        0x0f, 0x29, 0x64, 0x24, 0x50, // movaps [rsp+0x50], xmm4
        0x66, 0x0f, 0x3a, 0x62, 0xcd, 0x08, // pcmpistrm xmm1, xmm5, 0x08 (writes XMM0!)
    ]);
    let b6a = v2::compile_block(0x1000, &pfl_pcmpistrm, st_cfg, false);
    assert!(
        count_bne(&b6a.code) <= 1,
        "pcmpistrm implicit XMM0 write must disqualify PrivateFrameLoop: {:x?}",
        b6a.code
    );
    let pfl_pcmpistri = make_loop(&[
        0x31, 0xc9, // xor ecx, ecx (reg_max[rcx]=0)
        0x66, 0x0f, 0x3a, 0x63, 0xcd, 0x08, // pcmpistri xmm1, xmm5, 0x08 (writes ECX!)
        0x0f, 0x29, 0x54, 0x24, 0x20, // movaps [rsp+0x20], xmm2
        0x0f, 0x29, 0x5c, 0x24, 0x30, // movaps [rsp+0x30], xmm3
        0x0f, 0x29, 0x64, 0x24, 0x40, // movaps [rsp+0x40], xmm4
        0x0f, 0x29, 0x6c, 0x24, 0x50, // movaps [rsp+0x50], xmm5
        0x88, 0x44, 0x0c, 0x2f, // mov byte ptr [rsp+rcx+0x2f], al
    ]);
    let b6b = v2::compile_block(0x1000, &pfl_pcmpistri, st_cfg, false);
    assert!(
        count_bne(&b6b.code) <= 1,
        "pcmpistri implicit RCX write must disqualify PrivateFrameLoop: {:x?}",
        b6b.code
    );
}

#[test]
fn v2_wave4_shifts_fpcmp_alu8_and_pf_gpr_loop() {
    let st_cfg = CharmConfig {
        dead_flags: true,
        trace_fusion: true,
        single_thread: true,
        escape_tso: true,
        daz_active: false,
        fp_exact: false,
        strict_fp_nan: false,
        ..CharmConfig::default()
    };

    // 1. Direct 8/16-bit live-flag immediate shifts (no 61-insn `sub sp, sp, #512` SPELL fallback!).
    let shl8_live = [0xc0, 0xe0, 0x04, 0xc3]; // shl al, 4; ret
    let b1 = v2::compile_block(0x1000, &shl8_live, st_cfg, false);
    assert!(
        !b1.code.contains(&0xd108_03ff),
        "8-bit live-flag shl must not fall back to SPELL bit-loop: {:x?}",
        b1.code
    );
    assert!(
        b1.code.contains(&0xb241_014a),
        "expected `orr x10, x10, #(1<<63)` lazy-flag override in {:x?}",
        b1.code
    );

    //    8-bit dead-flag rotate: `rol al, 3; xor eax, eax; ret` -> direct `orr+lsr`!
    let rol8_dead = [0xc0, 0xc0, 0x03, 0x31, 0xc0, 0xc3];
    let b1r = v2::compile_block(0x1000, &rol8_dead, st_cfg, false);
    assert!(
        !b1r.code.contains(&0xd108_03ff),
        "8-bit dead-flag rol must not fall back to SPELL: {:x?}",
        b1r.code
    );

    // 2. 3-instruction `OP_FPCMP` lazy flags (`mrs x10, nzcv` = 0xd53b_420a, no `[x17, #136]` RMW!)
    //    + exact `hex_state::lazy_flags::reconstruct` for all 4 ARM64 `fcmp` NZCV states.
    let ucomiss_live = [0x0f, 0x2e, 0xc1, 0xc3]; // ucomiss xmm0, xmm1; ret
    let b2 = v2::compile_block(0x1000, &ucomiss_live, st_cfg, false);
    assert!(
        b2.code.contains(&0xd53b_420a),
        "expected `mrs x10, nzcv` lazy OP_FPCMP in {:x?}",
        b2.code
    );
    assert!(
        !b2.code.iter().any(|&w| (w & 0xffbf_fc00) == 0xf940_4620),
        "live ucomiss must not eagerly read [x17, #136]: {:x?}",
        b2.code
    );
    use hex_state::{lazy_flags, rflags};
    let base = rflags::DEFAULT | rflags::OF | rflags::SF | rflags::AF;
    assert_eq!(
        lazy_flags::reconstruct(base, lazy_flags::OP_FPCMP, 1u64 << 31, 0) & rflags::ARITH_MASK,
        rflags::CF
    );
    assert_eq!(
        lazy_flags::reconstruct(base, lazy_flags::OP_FPCMP, 3u64 << 29, 0) & rflags::ARITH_MASK,
        rflags::ZF
    );
    assert_eq!(
        lazy_flags::reconstruct(base, lazy_flags::OP_FPCMP, 1u64 << 29, 0) & rflags::ARITH_MASK,
        0
    );
    assert_eq!(
        lazy_flags::reconstruct(base, lazy_flags::OP_FPCMP, 3u64 << 28, 0) & rflags::ARITH_MASK,
        rflags::CF | rflags::PF | rflags::ZF
    );

    // 3. Low-bits `FlagRecipe` preservation across `movzx r8d, r8b` + 2-insn `add r8b, 0xd0; movzx r8d, r8b`!
    let alu8_movzx = [
        0x41, 0x80, 0xc0, 0xd0, // add r8b, 0xd0
        0x45, 0x0f, 0xb6, 0xc0, // movzx r8d, r8b
        0x0f, 0xb6, 0x07, // movzx eax, byte ptr [rdi] (faults -> needs fault_recipe from add r8b!)
        0x31, 0xd2, // xor edx, edx (kills flags)
        0xc3,
    ];
    let b3 = v2::compile_block(0x1000, &alu8_movzx, st_cfg, false);
    assert!(
        b3.code.contains(&0x1103_4042) && b3.code.contains(&0x1200_1c42),
        "expected 2-insn `add w2, w2, #208; and w2, w2, #0xff` in {:x?}",
        b3.code
    );
    assert!(
        b3.flag_recipes
            .iter()
            .any(|&(_, r)| r.op == hex_state::FlagOp::Add && r.width == 8 && r.lhs_reg == 8),
        "expected 8-bit Add fault_recipe preserved across movzx: {:?}",
        b3.flag_recipes
    );

    // 4. 8-bit `TEST r8, imm8` + `zero_set`: `xor ecx, ecx; test al, 1; sete cl; xor edx, edx; ret`
    let zero_set8 = [0x31, 0xc9, 0xa8, 0x01, 0x0f, 0x94, 0xc1, 0x31, 0xd2, 0xc3];
    let b4 = v2::compile_block(0x1000, &zero_set8, st_cfg, false);
    assert!(
        b4.code.contains(&0x7200_011f) && b4.code.contains(&0x1a9f_17e0),
        "expected `tst w8, #1; cset w0, eq` in {:x?}",
        b4.code
    );

    // 5. `movaps xmm14, xmm15; shufps xmm14, xmm15, 0; ret` -> 1 store to `xmm14` (`[x17, #416]`)!
    let shuf_spilled = [0x45, 0x0f, 0x28, 0xf7, 0x45, 0x0f, 0xc6, 0xf7, 0x00, 0xc3];
    let b5 = v2::compile_block(0x1000, &shuf_spilled, st_cfg, false);
    let str_xmm14 = 0x3d80_6a2e; // str q14, [x17, #416]
    assert_eq!(
        b5.code.iter().filter(|&&w| w == str_xmm14).count(),
        1,
        "movaps+shufps on xmm14/xmm15 must fuse to a single store to xmm14: {:x?}",
        b5.code
    );

    // 6. Loop-invariant Page-Span preservation + `PrivateFrameGprLoop` on an inner self-loop (`head > 0`)!
    //    Setup writes `[rsp+0x20]` & `[rsp+0x30]`, then inner loop performs 6 stack ops across 2 slots
    //    (`[rsp+0x24]` & `[rsp+0x28]` -> promoted to `x7`, `x9`; zero stack ops in Phase 1!).
    let mut pf_gpr_code = [
        0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20], eax (setup)
        0x89, 0x5c, 0x24, 0x30, // mov [rsp+0x30], ebx (setup)
        // loop head (offset 8):
        0x89, 0x44, 0x24, 0x24, // mov [rsp+0x24], eax (mem #1)
        0x01, 0x5c, 0x24, 0x24, // add [rsp+0x24], ebx (mem #2)
        0x8b, 0x4c, 0x24, 0x28, // mov ecx, [rsp+0x28] (mem #3)
        0x01, 0xc1, // add ecx, eax
        0x89, 0x4c, 0x24, 0x28, // mov [rsp+0x28], ecx (mem #4)
        0x33, 0x44, 0x24, 0x24, // xor eax, [rsp+0x24] (mem #5)
        0x8b, 0x5c, 0x24, 0x28, // mov ebx, [rsp+0x28] (mem #6)
        0xff, 0xca, // dec edx
        0x75, 0x00, // jne loop_head (offset 8, patched below)
        0x31, 0xc0, // xor eax, eax (kills flags on exit so loop body has mem_out == 0)
        0xc3, // ret
    ];
    let jne_idx = pf_gpr_code.len() - 4; // index of rel8 byte
    let back_disp = 8isize - ((jne_idx + 1) as isize);
    pf_gpr_code[jne_idx] = (back_disp as i8) as u8;
    let pf_cfg = CharmConfig {
        max_trace_blocks: 1,
        ..st_cfg
    };
    let b6 = v2::compile_block(0x1000, &pf_gpr_code, pf_cfg, false);
    let bne_positions: Vec<usize> = b6
        .code
        .iter()
        .enumerate()
        .filter_map(|(idx, &w)| ((w & 0xff00_001f) == 0x5400_0001).then_some(idx))
        .collect();
    assert_eq!(
        bne_positions.len(),
        2,
        "expected Phase-0 + Phase-1 `b.ne` in PrivateFrameGprLoop: {:x?}",
        b6.code
    );
    let p1_bne = bne_positions[1];
    let p1_target = (p1_bne as isize
        + ((((b6.code[p1_bne] >> 5) & 0x7ffff) as i32) << 13 >> 13) as isize)
        as usize;
    let p1_mem_ops = b6.code[p1_target..p1_bne]
        .iter()
        .filter(|&&w| (w & 0x3b80_03e0) == 0x3900_01e0)
        .count();
    assert_eq!(
        p1_mem_ops, 0,
        "Phase-1 PrivateFrameGprLoop must execute zero stack memory ops: {:x?}",
        &b6.code[p1_target..=p1_bne]
    );
}

#[test]
fn v2_wave4_review_regression_guards() {
    let st_cfg = CharmConfig {
        dead_flags: true,
        trace_fusion: true,
        single_thread: true,
        escape_tso: true,
        daz_active: false,
        fp_exact: false,
        strict_fp_nan: false,
        ..CharmConfig::default()
    };
    let count_bne = |code: &[u32]| -> usize {
        code.iter()
            .filter(|&&w| (w & 0xff00_001f) == 0x5400_0001)
            .count()
    };

    // Bug 1a: External conditional side-exit (`je +0x40`) inside `PrivateFrameGprLoop` `head..tail`
    // must disqualify promotion (otherwise dirty promoted slots are lost on side-exit!).
    let mut gpr_side_exit = [
        0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20], eax
        0x89, 0x5c, 0x24, 0x30, // mov [rsp+0x30], ebx
        // head (offset 8):
        0x89, 0x44, 0x24, 0x24, // mov [rsp+0x24], eax
        0x01, 0x5c, 0x24, 0x24, // add [rsp+0x24], ebx
        0x85, 0xc0, // test eax, eax
        0x74, 0x40, // je +0x40 (external side-exit!)
        0x8b, 0x4c, 0x24, 0x28, // mov ecx, [rsp+0x28]
        0x89, 0x4c, 0x24, 0x28, // mov [rsp+0x28], ecx
        0x33, 0x44, 0x24, 0x24, // xor eax, [rsp+0x24]
        0x8b, 0x5c, 0x24, 0x28, // mov ebx, [rsp+0x28]
        0xff, 0xca, // dec edx
        0x75, 0x00, // jne head (patched below)
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let jne_idx = gpr_side_exit.len() - 4;
    gpr_side_exit[jne_idx] = ((8isize - (jne_idx as isize + 1)) as i8) as u8;
    let b1a = v2::compile_block(
        0x1000,
        &gpr_side_exit,
        CharmConfig {
            max_trace_blocks: 2,
            ..st_cfg
        },
        false,
    );
    assert_eq!(
        count_bne(&b1a.code),
        1,
        "side-exit Jcc inside head..tail must disqualify PrivateFrameGprLoop: {:x?}",
        b1a.code
    );

    // Bug 1b: External conditional side-exit inside XMM `PrivateFrameLoop` must also disqualify PFL.
    let mut xmm_side_exit = [
        0x0f, 0x29, 0x44, 0x24, 0x20, // movaps [rsp+0x20], xmm0
        0x0f, 0x29, 0x4c, 0x24, 0x30, // movaps [rsp+0x30], xmm1
        0x0f, 0x29, 0x54, 0x24, 0x40, // movaps [rsp+0x40], xmm2
        0x0f, 0x29, 0x5c, 0x24, 0x50, // movaps [rsp+0x50], xmm3
        0x85, 0xc0, // test eax, eax
        0x74, 0x40, // je +0x40 (external side-exit!)
        0x41, 0xff, 0xc1, // inc r9d
        0x41, 0x83, 0xf9, 0x08, // cmp r9d, 8
        0x75, 0x00, // jne 0x1000 (patched below)
    ];
    let xlen = xmm_side_exit.len();
    xmm_side_exit[xlen - 1] = (-(xlen as i8)) as u8;
    let b1b = v2::compile_block(0x1000, &xmm_side_exit, st_cfg, false);
    assert!(
        count_bne(&b1b.code) <= 1,
        "side-exit Jcc inside body must disqualify PrivateFrameLoop: {:x?}",
        b1b.code
    );

    // Bug 2: Pre-loop branch targeting `Some(pg.head)` (`test edi, edi; je head; lea rax, [rax+1]; head: ...`)
    // MUST land at Phase 0 (`offsets[pg.head]`), NEVER at Phase 1 (`pfl_steady_head`)!
    let mut preloop_br = [
        0x85, 0xff, // 0: test edi, edi (2)
        0x74, 0x04, // 2: je +4 -> offset 8 (head!) (2)
        0x48, 0x8d, 0x40, 0x01, // 4: lea rax, [rax+1] (4)
        // head (offset 8):
        0x83, 0xc6, 0x01, // add esi, 1 (kills incoming flags at join; covered by FlagOp::Add!)
        0x89, 0x44, 0x24, 0x24, // mov [rsp+0x24], eax (#1)
        0x8b, 0x4c, 0x24, 0x28, // mov ecx, [rsp+0x28] (#2)
        0x89, 0x4c, 0x24, 0x28, // mov [rsp+0x28], ecx (#3)
        0x8b, 0x44, 0x24, 0x24, // mov eax, [rsp+0x24] (#4)
        0x89, 0x5c, 0x24, 0x24, // mov [rsp+0x24], ebx (#5)
        0x8b, 0x5c, 0x24, 0x28, // mov ebx, [rsp+0x28] (#6)
        0xff, 0xca, // dec edx
        0x75, 0x00, // jne head (offset 8, patched below)
        0x31, 0xc0, // xor eax, eax (outside trace via max_trace_blocks=2)
        0xc3,
    ];
    let jne2 = preloop_br.len() - 4;
    preloop_br[jne2] = ((8isize - (jne2 as isize + 1)) as i8) as u8;
    let b2 = v2::compile_block(
        0x1000,
        &preloop_br,
        CharmConfig {
            max_trace_blocks: 2,
            ..st_cfg
        },
        false,
    );
    let bne2: Vec<usize> = b2
        .code
        .iter()
        .enumerate()
        .filter_map(|(idx, &w)| ((w & 0xff00_001f) == 0x5400_0001).then_some(idx))
        .collect();
    assert_eq!(bne2.len(), 2, "expected PrivateFrameGprLoop to activate: {:x?}", b2.code);
    // Find pre-loop `cbz w26, #imm` (`test edi, edi; je head`) or `b.eq #imm` and verify its target
    // is BEFORE Phase 0's `b.ne` (`bne2[0]`), NOT Phase 1!
    let pre_br = b2
        .code
        .iter()
        .enumerate()
        .take(bne2[0])
        .find(|&(_, &w)| (w & 0xff00_001f) == 0x3400_001a || (w & 0xff00_001f) == 0x5400_0000);
    let (br_idx, br_word) = pre_br.expect("expected pre-loop cbz/b.eq to head");
    let br_imm = ((((br_word >> 5) & 0x7ffff) as i32) << 13) >> 13;
    let br_target = (br_idx as isize + br_imm as isize) as usize;
    assert!(
        br_target < bne2[0],
        "pre-loop branch to head must target Phase 0 (< {}), not Phase 1 (got {}): {:x?}",
        bne2[0],
        br_target,
        b2.code
    );

    // Bug 3: `addss xmm0, xmm1` with `strict_fp_nan: true` emits a `cold_fp_nans` stub clobbering
    // scratch GPRs -> Phase 1 post-emit guard must trigger `retry_no_pf_gpr` cleanly!
    let mut fp_nan_loop = [
        0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20], eax
        0x89, 0x5c, 0x24, 0x30, // mov [rsp+0x30], ebx
        // head (offset 8):
        0x89, 0x44, 0x24, 0x24, // mov [rsp+0x24], eax
        0x01, 0x5c, 0x24, 0x24, // add [rsp+0x24], ebx
        0x8b, 0x4c, 0x24, 0x28, // mov ecx, [rsp+0x28]
        0xf3, 0x0f, 0x58, 0xc1, // addss xmm0, xmm1 (emits cold_fp_nans under strict_fp_nan!)
        0x89, 0x4c, 0x24, 0x28, // mov [rsp+0x28], ecx
        0x33, 0x44, 0x24, 0x24, // xor eax, [rsp+0x24]
        0x8b, 0x5c, 0x24, 0x28, // mov ebx, [rsp+0x28]
        0xff, 0xca, // dec edx
        0x75, 0x00, // jne head (patched below)
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let jne3 = fp_nan_loop.len() - 4;
    fp_nan_loop[jne3] = ((8isize - (jne3 as isize + 1)) as i8) as u8;
    let b3 = v2::compile_block(
        0x1000,
        &fp_nan_loop,
        CharmConfig {
            strict_fp_nan: true,
            max_trace_blocks: 1,
            ..st_cfg
        },
        false,
    );
    assert_eq!(
        count_bne(&b3.code),
        1,
        "cold_fp_nans inside Phase 1 must trigger retry_no_pf_gpr: {:x?}",
        b3.code
    );

    // Bug 4: Dominated-loop Page-Span must NOT preserve `w_span[RSP]` when a block AFTER `max_back`
    // clobbers `RSP` and jumps back into `(k+1)..=max_back`!
    let back_entry_after_loop = [
        0x89, 0x44, 0x24, 0x20, // 0: mov [rsp+0x20], eax (4)
        0x89, 0x5c, 0x24, 0x30, // 4: mov [rsp+0x30], ebx (4)
        // k (offset 8):
        0x89, 0x44, 0x24, 0x24, // 8: mov [rsp+0x24], eax (4)
        // inner (offset 12):
        0x83, 0xc0, 0x01, // 12: add eax, 1 (3)
        0xff, 0xca, // 15: dec edx (2)
        0x75, 0xf5, // 17: jne offset 8 (-11 = 0xf5) (2)
        // after max_back (offset 19):
        0x48, 0x81, 0xec, 0x00, 0x20, 0x00, 0x00, // 19: sub rsp, 0x2000 (7)
        0xff, 0xce, // 26: dec esi (2)
        0x75, 0xec, // 28: jne offset 12 (12 - 30 = -18 = 0xee? wait: 12-30=-18=0xee!)
        0x31, 0xc0, // 30: xor eax, eax
        0xc3,
    ];
    let mut back_entry_code = back_entry_after_loop;
    back_entry_code[29] = ((12isize - 30isize) as i8) as u8;
    let b4 = v2::compile_block(0x1000, &back_entry_code, st_cfg, false);
    // Because `mov [rsp+0x24], eax` can fault after `sub rsp, 0x2000`, `dec edx` MUST preserve
    // or publish lazy flags (`mov x9, #22` = 0xd280_02c9) before `jne`!
    assert!(
        b4.code.contains(&0xd280_02c9),
        "back-entry from >max_back must block loop Page-Span preservation (expected lazy dec): {:x?}",
        b4.code
    );

    // Bug 5: Dominated-loop Page-Span must pin `1..=max_back` so an internal `alt_entry` in `1..k`
    // (`xor eax, eax` after a side-exit `je`) is NOT published bypassing `0..m`'s span proof!
    let alt_bypass_code = [
        0x89, 0x41, 0x20, // 0: mov [rcx+0x20], eax (3)
        0x89, 0x59, 0x30, // 3: mov [rcx+0x30], ebx (3) -> w_span[RCX] = [0x20, 0x34)
        0x85, 0xff, // 6: test edi, edi (2)
        0x74, 0x40, // 8: je +0x40 (external side-exit -> makes offset 10 a block head!) (2)
        0x31, 0xc0, // 10 (0x100a): xor eax, eax (in 1..k, must NOT become an alt_entry!) (2)
        // k (offset 12):
        0x89, 0x41, 0x24, // 12: mov [rcx+0x24], eax (3)
        0xff, 0xca, // 15: dec edx (2)
        0x75, 0xf9, // 17: jne offset 12 (12 - 19 = -7 = 0xf9) (2)
        0x31, 0xc0, // 19: xor eax, eax (2)
        0xc3, // 21: ret
    ];
    let b5 = v2::compile_block(0x1000, &alt_bypass_code, st_cfg, false);
    assert!(
        !b5.alt_entries.iter().any(|&(ip, _, _)| ip == 0x100a),
        "internal block head in 1..k must not be published as alt_entry when loop Page-Span is preserved: {:?}",
        b5.alt_entries
    );

    // Bug 6: `pcmpistri` implicitly writes `ECX`, so `clobbers_gpr` must prevent `w_span[RCX]`
    // from being preserved across the loop header!
    let pcmpistri_rcx_code = [
        0x89, 0x41, 0x20, // 0: mov [rcx+0x20], eax (3)
        0x89, 0x59, 0x30, // 3: mov [rcx+0x30], ebx (3)
        // k (offset 6):
        0x89, 0x41, 0x24, // 6: mov [rcx+0x24], eax (3) (must remain may_fault=true!)
        0x66, 0x0f, 0x3a, 0x63, 0xc1, 0x08, // 9: pcmpistri xmm0, xmm1, 0x08 (writes ECX!) (6)
        0xff, 0xca, // 15: dec edx (2)
        0x75, 0xf3, // 17: jne offset 6 (6 - 19 = -13 = 0xf3) (2)
        0x31, 0xc0, // 19: xor eax, eax (2)
        0xc3, // 21: ret
    ];
    let b6 = v2::compile_block(0x1000, &pcmpistri_rcx_code, st_cfg, false);
    // Since `mov [rcx+0x24], eax` can fault (RCX modified by pcmpistri!), `dec edx` MUST store
    // lazy flags (`mov x9, #22` = 0xd280_02c9) before looping back to `k`!
    assert!(
        b6.code.contains(&0xd280_02c9),
        "pcmpistri implicit RCX write must prevent w_span[RCX] loop preservation: {:x?}",
        b6.code
    );
}

#[test]
fn v2_wave5_zero_scan_leaf_inlining_and_backedge_recipes() {
    let st_cfg = CharmConfig {
        single_thread: true,
        dead_flags: true,
        reg_pinning: true,
        trace_fusion: true,
        has_lrcpc: true,
        has_lse: true,
        has_crc32: true,
        has_crypto: true,
        escape_tso: true,
        ..Default::default()
    };
    let mt_cfg = CharmConfig {
        single_thread: false,
        ..st_cfg
    };

    // 1. 2-pass backedge FlagRecipe merge (`cmp rsi, r13; je done; loop: cmp byte [rsi], 0; je done; inc rsi; cmp rsi, r13; jne loop`).
    let backedge_match = [
        0x4c, 0x39, 0xee, // 0: cmp rsi, r13
        0x74, 0x0d, // 3: je +13 (18)
        0x80, 0x3e, 0x00, // 5: cmp byte [rsi], 0
        0x74, 0x08, // 8: je +8 (18)
        0x48, 0xff, 0xc6, // 10: inc rsi
        0x4c, 0x39, 0xee, // 13: cmp rsi, r13
        0x75, 0xf3, // 16: jne 5 (-13 = 0xf3)
        0x48, 0x29, 0xfe, // 18: sub rsi, rdi (kills all flags)
        0xc3, // 21: ret
    ];
    let b_be = v2::compile_block(0x1000, &backedge_match, mt_cfg, false);
    // `mov x9, #15` (0xd280_01e9) lazy-flag store must NOT appear on either pre-loop or backedge
    // `cmp rsi, r13` (first 7 words = pre-loop + entire loop body before `sub rsi, rdi; ret`)!
    assert!(
        !b_be.code[..7].contains(&0xd280_01e9),
        "2-pass backedge FlagRecipe merge must eliminate lazy-flag spills on matching loop CMP: {:x?}",
        &b_be.code[..b_be.cold_offset / 4]
    );
    assert!(
        b_be.flag_recipes
            .iter()
            .any(|&(_, r)| r.op == hex_state::FlagOp::Cmp && r.lhs_reg == hex_state::RSI as u8 && r.rhs_reg == hex_state::R13 as u8),
        "loop header fault must carry merged Cmp(RSI, R13) FlagRecipe: {:?}",
        b_be.flag_recipes
    );

    // Negative: mismatching pre-loop (`cmp rsi, r12`) vs backedge (`cmp rsi, r13`) must NOT merge!
    let mut backedge_mismatch = backedge_match;
    backedge_mismatch[2] = 0xe6; // cmp rsi, r12
    let b_be_neg = v2::compile_block(0x1000, &backedge_mismatch, mt_cfg, false);
    assert!(
        b_be_neg.code[..10].contains(&0xd280_01e9),
        "mismatching pre-loop vs backedge CMP must keep lazy-flag stores: {:x?}",
        &b_be_neg.code[..b_be_neg.cold_offset / 4]
    );

    // 2. Distant loop-latch capture (>64B body) + `ByteZeroScanLoop` (aligned 8B/4B LDAPR in MT,
    //    16B LDP + 4B LDR with no DMB in ST) + `inv_internal` branch inversion (`cbnz`, no `cbz +8; b`).
    let mut zs_code = alloc::vec::Vec::new();
    // 0: cmp byte [rdi], 0 (3 bytes)
    zs_code.extend_from_slice(&[0x80, 0x3f, 0x00]);
    // 3: je +72 (near rel32: 6 bytes, target = 9 + 72 = 81)
    zs_code.extend_from_slice(&[0x0f, 0x84, 72, 0, 0, 0]);
    // 9..81: 72-byte non-zero body (`nop`s + `xor eax, eax; ret`)
    zs_code.resize(78, 0x90);
    zs_code.extend_from_slice(&[0x31, 0xc0, 0xc3]); // 78..81
    // 81: latch (`inc rbx; inc rdi; mov [rsp+0x60], rbx; cmp rbx, r12; jb 0`)
    zs_code.extend_from_slice(&[
        0x48, 0xff, 0xc3, // 81: inc rbx
        0x48, 0xff, 0xc7, // 84: inc rdi
        0x48, 0x89, 0x5c, 0x24, 0x60, // 87: mov [rsp+0x60], rbx
        0x4c, 0x39, 0xe3, // 92: cmp rbx, r12
        0x72, 0x9e, // 95: jb 0 (0 - 97 = -97 = 0x9f; patched below)
        0x31, 0xc0, // 97: xor eax, eax
        0xc3, // 99: ret
    ]);
    let jb_disp = (0isize - 97isize) as i8 as u8;
    zs_code[96] = jb_disp;

    let b_zs_mt = v2::compile_block(0x2000, &zs_code, mt_cfg, false);
    let b_zs_mt_nolrcpc = v2::compile_block(
        0x2000,
        &zs_code,
        CharmConfig {
            has_lrcpc: false,
            ..mt_cfg
        },
        false,
    );
    let b_zs_st = v2::compile_block(0x2000, &zs_code, st_cfg, false);
    // ST: `ldp x6, x7, [x26]` (0xa940_1f46) + `ldr w6, [x26]` (0xb940_0346), NO DMB_LD!
    // MT (TSO-sound): strictly aligned single-register acquire loads (`ldapr x6, [x26]` = 0xf8bf_c346,
    // `ldapr w6, [x26]` = 0xb8bf_c346), NEVER `ldp`!
    let ldp_x6_x7_x26 = 0xa940_1f46u32;
    let ldr_x6_x26 = 0xf940_0346u32;
    let ldr_w6_x26 = 0xb940_0346u32;
    let ldapr_x6_x26 = 0xf8bf_c346u32;
    let ldapr_w6_x26 = 0xb8bf_c346u32;
    assert!(
        b_zs_mt.code.contains(&ldapr_x6_x26)
            && b_zs_mt.code.contains(&ldapr_w6_x26)
            && !b_zs_mt.code.contains(&ldp_x6_x7_x26),
        "MT zero-scan loop (LRCPC) must emit aligned single-reg ldapr x6/w6 and NEVER ldp: {:x?}",
        b_zs_mt.code
    );
    assert!(
        b_zs_mt_nolrcpc.code.contains(&ldr_x6_x26)
            && b_zs_mt_nolrcpc.code.contains(&ldr_w6_x26)
            && b_zs_mt_nolrcpc.code.contains(&hex_spell::arm64::DMB_LD)
            && !b_zs_mt_nolrcpc.code.contains(&ldp_x6_x7_x26),
        "MT zero-scan loop (no LRCPC) must emit aligned single-reg ldr + DMB_LD and NEVER ldp: {:x?}",
        b_zs_mt_nolrcpc.code
    );
    assert!(
        b_zs_st.code.contains(&ldp_x6_x7_x26)
            && b_zs_st.code.contains(&ldr_w6_x26)
            && !b_zs_st.code.contains(&hex_spell::arm64::DMB_LD),
        "ST zero-scan wide probes must emit 16B ldp + 4B ldr without DMB_LD: {:x?}",
        b_zs_st.code
    );
    // Case B (`[rsp+0x60]` not proved mapped before loop): offset 0 MUST start with scalar `ldaprb w6, [x26]` (0x38bf_c346),
    // followed by inverted `cbnz w6, ...` (no `cbz w6, +8` = 0x3400_0046)!
    assert_eq!(
        b_zs_mt.code[0], 0x38bf_c346,
        "unproven stack store must run 1 scalar iter before wide_reentry (SEH safety): {:x?}",
        &b_zs_mt.code[..4]
    );
    assert_ne!(
        b_zs_mt.code[1], 0x3400_0046,
        "inv_internal must invert `cbz +8; b cold` into single `cbnz cold`: {:x?}",
        &b_zs_mt.code[..4]
    );

    // 3. Bounded no-SP memory-writing leaf inlining + `InlinedRet::Checked` sunk `exit_recipes`
    //    + negative guard for SP-modifying memory-writing leaf (e.g. security cookie helper).
    let mut mem = [0x90u8; 256];
    // 0x1000: add eax, edx; call 0x1040 (no-SP mem-writing leaf); xor eax, eax; ret
    mem[0..11].copy_from_slice(&[
        0x01, 0xd0, // 0x1000: add eax, edx
        0xe8, 0x39, 0x00, 0x00, 0x00, // 0x1002: call 0x1040 (0x1007 + 0x39)
        0x31, 0xc0, // 0x1007: xor eax, eax
        0xc3, // 0x1009: ret
        0x90,
    ]);
    // 0x1040: mov qword [rcx], 0; ret (no-SP memory-writing leaf!)
    mem[0x40..0x48].copy_from_slice(&[0x48, 0xc7, 0x01, 0x00, 0x00, 0x00, 0x00, 0xc3]);
    let b_leaf = v2::compile_trace_ex(
        0x1000,
        st_cfg,
        true,
        |ip, out| {
            let off = ip.wrapping_sub(0x1000) as usize;
            if off >= mem.len() {
                return 0;
            }
            let n = out.len().min(mem.len() - off);
            out[..n].copy_from_slice(&mem[off..off + n]);
            n
        },
        |_| true,
        |_| false,
        |_| false,
    );
    assert!(
        b_leaf.insn_map.iter().any(|&(_, ip, _)| ip == 0x1040),
        "no-SP memory-writing leaf must be inlined: {:?}",
        b_leaf.insn_map
    );
    // `add eax, edx` lazy store (`mov x9, #10` = 0xd280_0149) must NOT appear in hot path
    // because `InlinedRet::Checked` sinks it into `cold_checked_ret`!
    assert!(
        !b_leaf.code[..b_leaf.cold_offset / 4].contains(&0xd280_0149),
        "InlinedRet::Checked must sink live recipe to cold_checked_ret: {:x?}",
        &b_leaf.code[..b_leaf.cold_offset / 4]
    );
    // Cold path must preserve `x6` across `emit_recipe_to_lazy` (`mov x12, x6` = 0xaa06_03ec, `mov x6, x12` = 0xaa0c_03e6)!
    let cold = &b_leaf.code[b_leaf.cold_offset / 4..];
    assert!(
        cold.contains(&0xaa06_03ec) && cold.contains(&0xaa0c_03e6),
        "cold_checked_ret must preserve popped return address x6 across emit_recipe_to_lazy: {:x?}",
        cold
    );

    // Negative: SP-modifying memory-writing leaf (`sub rsp, 8; mov [rcx], rax; add rsp, 8; ret`) must NOT inline!
    mem[0x40..0x4f].copy_from_slice(&[
        0x48, 0x83, 0xec, 0x08, // sub rsp, 8
        0x48, 0x89, 0x01, // mov [rcx], rax
        0x48, 0x83, 0xc4, 0x08, // add rsp, 8
        0xc3, // ret
        0x90, 0x90, 0x90,
    ]);
    let b_sp_leaf = v2::compile_trace_ex(
        0x1000,
        st_cfg,
        true,
        |ip, out| {
            let off = ip.wrapping_sub(0x1000) as usize;
            if off >= mem.len() {
                return 0;
            }
            let n = out.len().min(mem.len() - off);
            out[..n].copy_from_slice(&mem[off..off + n]);
            n
        },
        |_| true,
        |_| false,
        |_| false,
    );
    assert!(
        !b_sp_leaf.insn_map.iter().any(|&(_, ip, _)| ip == 0x1040),
        "SP-modifying memory-writing leaf must NOT be inlined: {:?}",
        b_sp_leaf.insn_map
    );

    // 4. 32-byte `REP STOSB` (`stp q14, q14, [x26], #32` = 0xac81_3b4e),
    //    `SETcc` with `zext_hi56_zero`, and 8/16-bit contiguous zero-store pairing (ST only).
    let rep_stosb = [0xf3, 0xaa, 0xc3]; // rep stosb; ret
    let b_stos = v2::compile_block(0x3000, &rep_stosb, st_cfg, false);
    assert!(
        b_stos.code.contains(&0xac81_3b4e),
        "rep stosb must emit 32-byte post-index `stp q14, q14, [x26], #32`: {:x?}",
        b_stos.code
    );

    let setcc_zext = [
        0xb8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0 (sets zext_hi56_zero for RAX)
        0x85, 0xd2, // test edx, edx
        0x0f, 0x95, 0xc0, // setne al
        0xc3, // ret
    ];
    let b_setcc = v2::compile_block(0x3100, &setcc_zext, st_cfg, false);
    // Single `cset x8, ne` (0x9a9f_07e8), no `bfxil x8, x6, #0, #8` (0xb340_1cc8)!
    assert!(
        b_setcc.code.contains(&0x9a9f_07e8) && !b_setcc.code.contains(&0xb340_1cc8),
        "SETcc with zext_hi56_zero must emit single cset directly into dst: {:x?}",
        b_setcc.code
    );

    let zero_pair_8_16 = [
        0xc6, 0x01, 0x00, // mov byte [rcx], 0
        0xc6, 0x41, 0x01, 0x00, // mov byte [rcx+1], 0
        0x66, 0xc7, 0x41, 0x04, 0x00, 0x00, // mov word [rcx+4], 0
        0x66, 0xc7, 0x41, 0x06, 0x00, 0x00, // mov word [rcx+6], 0
        0xc3, // ret
    ];
    let b_zp_st = v2::compile_block(0x3200, &zero_pair_8_16, st_cfg, false);
    let b_zp_mt = v2::compile_block(0x3200, &zero_pair_8_16, mt_cfg, false);
    // ST: `strh wzr, [x0]` (0x7900_001f) + `str wzr, [x0, #4]` (0xb900_041f)!
    assert!(
        b_zp_st.code.contains(&0x7900_001f) && b_zp_st.code.contains(&0xb900_041f),
        "ST 8/16-bit contiguous zero stores must coalesce to strh/str wzr: {:x?}",
        b_zp_st.code
    );
    // MT: must NOT coalesce (preserves strict TSO release stores)!
    assert!(
        !b_zp_mt.code.contains(&0x7900_001f) && !b_zp_mt.code.contains(&0xb900_041f),
        "MT 8/16-bit zero stores must keep TSO release stores: {:x?}",
        b_zp_mt.code
    );
}

#[test]
fn v2_wave5_review_regression_guards() {
    let st_cfg = CharmConfig {
        single_thread: true,
        dead_flags: true,
        reg_pinning: true,
        trace_fusion: true,
        has_lrcpc: true,
        has_lse: true,
        has_crc32: true,
        has_crypto: true,
        escape_tso: true,
        ..Default::default()
    };

    // Bug 1: `xor eax, eax; mov ax, 0x1234; test edx, edx; setne al; ret`
    // `mov ax, 0x1234` writes non-zero `AH = 0x12`, so `zext[RAX]` must widen `8 -> 16`
    // and `setne al` MUST NOT emit `cset x8, ne` (0x9a9f_07e8), which would wipe `AH`!
    let mov16_setcc = [
        0x31, 0xc0, // xor eax, eax (zext[RAX] = 8)
        0x66, 0xb8, 0x34, 0x12, // mov ax, 0x1234 (AH = 0x12 -> zext[RAX] must become 16!)
        0x85, 0xd2, // test edx, edx
        0x0f, 0x95, 0xc0, // setne al (must preserve AH via bfxil x8, x6, #0, #8!)
        0xc3, // ret
    ];
    let b1 = v2::compile_block(0x1000, &mov16_setcc, st_cfg, false);
    assert!(
        b1.code.contains(&0xb340_1cc8) && !b1.code.contains(&0x9a9f_07e8),
        "mov ax, 0x1234 must widen zext 8->16 so setne al preserves AH via bfxil: {:x?}",
        b1.code
    );

    // Bug 2: `loop_hdr_cf[k]`-seeded loop header (agreeing CF=1 with st.recipe==None && st.nzcv==None)
    // must NOT be published as an `alt_entry` (`clean_entry[k]` requires `st.cf_known.is_none()`!).
    let cf_hdr_alt = [
        0x39, 0xf7, // 0 (0x1000): cmp edi, esi
        0x73, 0x40, // 2 (0x1002): jae +0x40 (external side-exit -> fallthrough CF=1!)
        0xbf, 0x01, 0x00, 0x00, 0x00, // 4 (0x1004): mov edi, 1 (kills Cmp(EDI,ESI) recipe; keeps CF=1)
        // hdr at offset 9 (0x1009):
        0x11, 0xd8, // 9 (0x1009): adc eax, ebx (consumes loop_hdr_cf = Some(true)!)
        0x39, 0xd1, // 11 (0x100b): cmp ecx, edx
        0x72, 0xfa, // 13 (0x100d): jb 9 (9 - 15 = -6 = 0xfa; taken CF=1!)
        0xc3, // 15 (0x100f): ret
    ];
    let b2 = v2::compile_block(0x1000, &cf_hdr_alt, st_cfg, false);
    assert!(
        !b2.alt_entries.iter().any(|&(ip, _, _)| ip == 0x1009),
        "loop_hdr_cf-seeded loop header must not be published as alt_entry: {:?}",
        b2.alt_entries
    );

    // Bug 3b: Escaped `[rsp+0x60]` (`lea rdx, [rsp+0x60]` before zero-scan loop) under MT
    // `escape_tso: true` MUST emit `DMB ISHST` (`0xd503_3abf`) before the wide-probe stack store!
    let mt_cfg = CharmConfig {
        single_thread: false,
        ..st_cfg
    };
    let mut zs_esc = alloc::vec::Vec::new();
    // 0: lea rdx, [rsp+0x60] (5 bytes -> marks rsp_escaped = true for all subsequent insns!)
    zs_esc.extend_from_slice(&[0x48, 0x8d, 0x54, 0x24, 0x60]);
    // 5: cmp byte [rdi], 0 (3 bytes)
    zs_esc.extend_from_slice(&[0x80, 0x3f, 0x00]);
    // 8: je +72 (near rel32: 6 bytes, target = 14 + 72 = 86)
    zs_esc.extend_from_slice(&[0x0f, 0x84, 72, 0, 0, 0]);
    // 14..86: 72-byte non-zero body
    zs_esc.resize(83, 0x90);
    zs_esc.extend_from_slice(&[0x31, 0xc0, 0xc3]);
    // 86: latch (`inc rbx; inc rdi; mov [rsp+0x60], rbx; cmp rbx, r12; jb 5`)
    zs_esc.extend_from_slice(&[
        0x48, 0xff, 0xc3, // 86: inc rbx
        0x48, 0xff, 0xc7, // 89: inc rdi
        0x48, 0x89, 0x5c, 0x24, 0x60, // 92: mov [rsp+0x60], rbx
        0x4c, 0x39, 0xe3, // 97: cmp rbx, r12
        0x72, 0x00, // 100: jb 5 (5 - 102 = -97; patched below)
        0x31, 0xc0, // 102: xor eax, eax
        0xc3, // 104: ret
    ]);
    zs_esc[101] = (5isize - 102isize) as i8 as u8;
    let b3_esc = v2::compile_block(0x2000, &zs_esc, mt_cfg, false);
    // Both wide probes (8B + 4B) must emit `DMB_ST` (`0xd503_3abf`) before `str x27, [x15, #0x60]`
    // (the scalar path uses `stlr x27, [x12]`), whereas an unescaped frame emits zero `DMB_ST`!
    let dmb_st_cnt = b3_esc
        .code
        .iter()
        .filter(|&&w| w == hex_spell::arm64::DMB_ST)
        .count();
    assert!(
        dmb_st_cnt >= 2,
        "escaped RSP in MT ByteZeroScanLoop must emit DMB_ST on 8B + 4B wide stack stores (got {}): {:x?}",
        dmb_st_cnt,
        b3_esc.code
    );

    // Bug 4 (HEX_V2_TRACE=0 crash `rip=0xffffffffff601636`): NO inline CRT stub may ever clobber
    // `x11` (resident `IMG_ANCHOR`), otherwise subsequent anchor-relative RIP/address synthesis
    // computes `(clobbered_x11 - img_anchor + target)`!
    let stubs: [(&str, alloc::vec::Vec<u32>); 12] = [
        ("memcpy_st", v2::compile_inline_memcpy_stub(false)),
        ("memcpy_mt", v2::compile_inline_memcpy_stub(true)),
        ("memset_st", v2::compile_inline_memset_stub(false)),
        ("memset_mt", v2::compile_inline_memset_stub(true)),
        ("memcmp_st", v2::compile_inline_memcmp_stub(false)),
        ("memcmp_mt", v2::compile_inline_memcmp_stub(true)),
        ("strcmp_st", v2::compile_inline_strcmp_stub(false)),
        ("strcmp_mt", v2::compile_inline_strcmp_stub(true)),
        ("strlen_st", v2::compile_inline_strlen_stub(false)),
        ("strlen_mt", v2::compile_inline_strlen_stub(true)),
        ("fabsf", v2::compile_inline_fabs_stub(false)),
        ("fabs", v2::compile_inline_fabs_stub(true)),
    ];
    for (name, code) in &stubs {
        for (idx, &w) in code.iter().enumerate() {
            let is_branch = (w & 0x1c00_0000) == 0x1400_0000;
            let is_store = (w & 0x0a00_0000) == 0x0800_0000 && (w & 0x0040_0000) == 0;
            let is_sys = (w & 0xffc0_0000) == 0xd500_0000;
            let is_fp = (w & 0x0e00_0000) == 0x0e00_0000;
            if !is_branch && !is_store && !is_sys && !is_fp {
                assert_ne!(
                    w & 31,
                    11,
                    "inline CRT stub `{name}` word {idx} ({w:#010x}) writes x11 (IMG_ANCHOR)!"
                );
            }
        }
    }

    // Bug 4b: `HEX_V2_TRACE=0` (`trace_fusion: false`) must support v2 ISA extensions (e.g. AES-NI
    // `aeskeygenassist xmm1, xmm0, 1`) via `fast_preflight` instead of marking them unimplemented!
    let aes_ka = [0x66, 0x0f, 0x3a, 0xdf, 0xc8, 0x01, 0xc3];
    let b_aes_notrace = v2::compile_block(
        0x4000,
        &aes_ka,
        CharmConfig {
            trace_fusion: false,
            ..st_cfg
        },
        false,
    );
    assert_eq!(
        b_aes_notrace.unimplemented_rip, None,
        "HEX_V2_TRACE=0 must not reject v2 ISA extensions like aeskeygenassist"
    );
}

#[test]
fn wave6_optimizations_and_soundness_guards() {
    let st_cfg = CharmConfig {
        single_thread: true,
        strict_fp_nan: false,
        daz_active: false,
        ..CharmConfig::default()
    };
    let mt_cfg = CharmConfig {
        single_thread: false,
        strict_fp_nan: false,
        daz_active: false,
        ..CharmConfig::default()
    };

    // 1. 1-EOR uniform IBC hash (`rip ^ (rip >> 11)`):
    assert_eq!(v2::index(0x14000_2a29), ((0x14000_2a29u64 ^ (0x14000_2a29u64 >> 11)) & 0x7ff) as usize);
    let jmp_rcx = [0xff, 0xe1]; // jmp rcx
    let b_ibc = v2::compile_block(0x4000, &jmp_rcx, st_cfg, true);
    assert!(
        b_ibc.code.contains(&0xca40_2c09),
        "expected 1-EOR IBC hash `eor x9, x0, x0, lsr #11` (0xca402c09), got {:08x?}",
        b_ibc.code
    );
    assert!(
        !b_ibc.code.iter().any(|&w| (w & 0xffe0_ffff) == 0xca40_3d29),
        "old 2-EOR `lsr #15` IBC hash must not be emitted"
    );

    // 2. 32-byte REP MOVSB (`ldp/stp q14, q15` non-post-index + `ccmp` page guard):
    let rep_movsb = [0xf3, 0xa4, 0xc3]; // rep movsb; ret
    let b_movs = v2::compile_block(0x4000, &rep_movsb, st_cfg, false);
    assert!(
        b_movs.code.contains(&0xad40_3f2e) && b_movs.code.contains(&0xad00_3f4e),
        "expected non-post-index 32-byte `ldp/stp q14, q15` in REP MOVSB"
    );
    assert!(
        b_movs.code.contains(&0xfa4c_90c2),
        "expected `ccmp x6, x12, #2, ls` combined page guard in REP MOVSB"
    );
    assert!(
        !b_movs.code.contains(&0xacc1_3f2e),
        "must not emit post-index `ldp q14, q15, [x25], #32` (unsafe on write fault!)"
    );

    // 3. In-place `lazy_op[63:61]` CF override for INC/DEC (zero `[x17, #136]` RMW):
    // xor ebx, ebx (CF=0); inc eax; ret
    let inc_known_cf = [0x31, 0xdb, 0xff, 0xc0, 0xc3];
    let b_inc = v2::compile_block(0x4000, &inc_known_cf, st_cfg, false);
    assert!(
        b_inc.code.contains(&0xf2f8_0009),
        "expected in-place `movk x9, #0xc000, lsl #48` CF=0 override on INC, got {:08x?}",
        b_inc.code
    );
    // Must NOT load/store GuestState.rflags (`[x17, #136]`: ldr=0xf940462*, str=0xf900462*).
    assert!(
        !b_inc.code.iter().any(|&w| (w & 0xffbf_ffe0) == 0xf900_4620),
        "in-place INC CF override must not RMW [x17, #136], got {:08x?}",
        b_inc.code
    );
    let op_inc_cf0 = hex_state::lazy_flags::encode(hex_state::lazy_flags::KIND_INC, 32) | (0xc000u64 << 48);
    let op_inc_cf1 = hex_state::lazy_flags::encode(hex_state::lazy_flags::KIND_INC, 32) | (0xe000u64 << 48);
    assert_eq!(hex_state::lazy_flags::reconstruct(1, op_inc_cf0, 0xffff_ffff, 0) & hex_state::rflags::CF, 0);
    assert_eq!(hex_state::lazy_flags::reconstruct(0, op_inc_cf1, 0xffff_ffff, 0) & hex_state::rflags::CF, hex_state::rflags::CF);

    // 4. `FlagOp::CmpImmAdj` across `LEA r, [r + 4]` (LZ4-style loop) + out-of-range negative guard:
    // 0: mov ecx, [rsi+r13]       (42 8b 0c 2e)
    // 4: cmp ecx, [r15]           (41 3b 0f)
    // 7: jne +0x20                (75 20)
    // 9: add r15, 4               (49 83 c7 04)
    // d: cmp r13, 0xfff3          (49 81 fd f3 ff 00 00)
    // 14: lea r13, [r13 + 4]      (4d 8d 6d 04)
    // 18: jle -0x1a (0)           (7e e6)
    // 1a: ret                     (c3)
    let lz4_loop = [
        0x42, 0x8b, 0x0c, 0x2e,
        0x41, 0x3b, 0x0f,
        0x75, 0x20,
        0x49, 0x83, 0xc7, 0x04,
        0x49, 0x81, 0xfd, 0xf3, 0xff, 0x00, 0x00,
        0x4d, 0x8d, 0x6d, 0x04,
        0x7e, 0xe6,
        0xc3,
    ];
    let b_lz4 = v2::compile_block(0x4000, &lz4_loop, st_cfg, false);
    assert!(
        b_lz4.flag_recipes.iter().any(|&(_, r)| {
            r.op == hex_state::FlagOp::CmpImmAdj
                && r.lhs_reg == hex_state::R13 as u8
                && r.rhs_reg == 4
                && r.imm == 0xfff3
        }),
        "expected CmpImmAdj(+4) fault recipe on peeled LZ4-style reentry, got {:?}",
        b_lz4.flag_recipes
    );
    // Verify `CmpImmAdj` reconstructs exact flags from post-LEA R13:
    let rec_adj = hex_state::FlagRecipe {
        op: hex_state::FlagOp::CmpImmAdj,
        width: 64,
        lhs_reg: hex_state::R13 as u8,
        rhs_reg: 4,
        imm: 0xfff3,
    };
    let mut gpr = [0u64; 16];
    gpr[hex_state::R13] = 0xfff7; // pre-LEA was 0xfff3 -> equal -> ZF=1, CF=0!
    let f_eq = rec_adj.reconstruct(0, &gpr);
    assert_ne!(f_eq & hex_state::rflags::ZF, 0);
    assert_eq!(f_eq & hex_state::rflags::CF, 0);
    gpr[hex_state::R13] = 0xfff6; // pre-LEA was 0xfff2 < 0xfff3 -> CF=1, SF=1!
    let f_lt = rec_adj.reconstruct(0, &gpr);
    assert_eq!(f_lt & hex_state::rflags::ZF, 0);
    assert_ne!(f_lt & hex_state::rflags::CF, 0);
    assert_ne!(f_lt & hex_state::rflags::SF, 0);
    // Negative guard: `lea r13, [r13 + 0x200]` (out of i8 range) must NOT produce CmpImmAdj!
    let lz4_big_lea = [
        0x42, 0x8b, 0x0c, 0x2e,
        0x41, 0x3b, 0x0f,
        0x75, 0x20,
        0x49, 0x83, 0xc7, 0x04,
        0x49, 0x81, 0xfd, 0xf3, 0xff, 0x00, 0x00,
        0x4d, 0x8d, 0xad, 0x00, 0x02, 0x00, 0x00, // lea r13, [r13 + 0x200]
        0x7e, 0xe3,
        0xc3,
    ];
    let b_lz4_big = v2::compile_block(0x4000, &lz4_big_lea, st_cfg, false);
    assert!(
        !b_lz4_big.flag_recipes.iter().any(|&(_, r)| r.op == hex_state::FlagOp::CmpImmAdj),
        "out-of-range LEA disp +0x200 must not produce CmpImmAdj"
    );

    // 5. Deferred-CF `DecT2Cf` loop (JSON B-tree style) + `reconstruct_with_t0_t1_t2_cpsr`:
    // 0: lea r9d, [rax - 1]        (44 8d 48 ff)
    // 4: cmp edx, [rcx + r9*4 + 8] (42 3b 54 89 08)
    // 9: jge +0x20                 (7d 20)
    // b: dec eax                   (ff c8)
    // d: jg -0xf (0)               (7f f1)
    // f: mov eax, [rcx]            (8b 01)  ; faulting fallthrough keeps flags live!
    // 11: ret                      (c3)
    let json_loop = [
        0x44, 0x8d, 0x48, 0xff,
        0x42, 0x3b, 0x54, 0x89, 0x08,
        0x7d, 0x20,
        0xff, 0xc8,
        0x7f, 0xf1,
        0x8b, 0x01,
        0xc3,
    ];
    let b_json = v2::compile_block(0x4000, &json_loop, st_cfg, false);
    assert!(
        b_json.flag_recipes.iter().any(|&(_, r)| {
            r.op == hex_state::FlagOp::DecT2Cf && r.lhs_reg == hex_state::RAX as u8 && r.width == 32
        }),
        "expected DecT2Cf fault recipe on peeled JSON-style loop, got {:?}",
        b_json.flag_recipes
    );
    assert!(
        b_json.code.contains(&0xb343_012a),
        "expected `bfi x10, x9, #61, #1` sunk onto loop exit fallthrough"
    );
    let rec_dec = hex_state::FlagRecipe {
        op: hex_state::FlagOp::DecT2Cf,
        width: 32,
        lhs_reg: hex_state::RAX as u8,
        rhs_reg: 0xff,
        imm: 0,
    };
    gpr[hex_state::RAX] = 0; // pre-dec was 1 -> ZF=1, CF comes from t2[0]!
    let d_cf0 = rec_dec.reconstruct_with_t0_t1_t2_cpsr(hex_state::rflags::CF, &gpr, 0, 0, 0, 0);
    let d_cf1 = rec_dec.reconstruct_with_t0_t1_t2_cpsr(0, &gpr, 0, 0, 1, 0);
    assert_ne!(d_cf0 & hex_state::rflags::ZF, 0);
    assert_eq!(d_cf0 & hex_state::rflags::CF, 0);
    assert_ne!(d_cf1 & hex_state::rflags::CF, 0);

    // 6. 8/16-bit zero-extended unsigned/equality CMP vs signed CMP negative guard:
    // movzx ecx, word [rdi]; movzx eax, word [rsi]; cmp cx, ax; cmovb ax, cx; xor edx, edx; ret
    let cmp16_unsigned = [
        0x0f, 0xb7, 0x0f,
        0x0f, 0xb7, 0x06,
        0x66, 0x39, 0xc1,
        0x66, 0x0f, 0x42, 0xc1,
        0x31, 0xd2,
        0xc3,
    ];
    let b_u16 = v2::compile_block(0x4000, &cmp16_unsigned, st_cfg, false);
    // Single `subs wzr, w0, w8` = 0x6b08_001f (no `lsl w*, #16` = 0x5310_3c**)!
    assert!(
        b_u16.code.contains(&0x6b08_001f),
        "expected unshifted `cmp w0, w8` for unsigned 16-bit zext CMP, got {:08x?}",
        b_u16.code
    );
    assert!(
        !b_u16.code.iter().any(|&w| (w & 0xffff_fc00) == 0x5310_3c00),
        "unsigned 16-bit zext CMP must not emit `lsl w*, #16`, got {:08x?}",
        b_u16.code
    );
    // Negative guard: signed `cmovl ax, cx` (0f 4c) MUST still emit `lsl w*, #16`!
    let cmp16_signed = [
        0x0f, 0xb7, 0x0f,
        0x0f, 0xb7, 0x06,
        0x66, 0x39, 0xc1,
        0x66, 0x0f, 0x4c, 0xc1,
        0x31, 0xd2,
        0xc3,
    ];
    let b_s16 = v2::compile_block(0x4000, &cmp16_signed, st_cfg, false);
    assert!(
        b_s16.code.iter().any(|&w| (w & 0xffff_fc00) == 0x5310_3c00),
        "signed 16-bit CMP (`cmovl`) MUST preserve `lsl w*, #16` for exact SF/OF!"
    );

    // 7. General-purpose `Fp64AxpyLoop` NEON `f64x2` vectorization (ZERO FMA) + negative guards:
    // 0: movsd xmm1, [r10 + rdi*8 - 0x10]   (f2 41 0f 10 4c fa f0)
    // 7: mulsd xmm1, xmm0                   (f2 0f 59 c8)
    // b: addsd xmm1, [rcx + rdi*8 - 0x10]   (f2 0f 58 4c f9 f0)
    // 11: movsd [rcx + rdi*8 - 0x10], xmm1  (f2 0f 11 4c f9 f0)
    // 17: movsd xmm1, [r10 + rdi*8 - 8]     (f2 41 0f 10 4c fa f8)
    // 1e: mulsd xmm1, xmm0                  (f2 0f 59 c8)
    // 22: addsd xmm1, [rcx + rdi*8 - 8]     (f2 0f 58 4c f9 f8)
    // 28: movsd [rcx + rdi*8 - 8], xmm1     (f2 0f 11 4c f9 f8)
    // 2e: movsd xmm1, [r10 + rdi*8]         (f2 41 0f 10 0c fa)
    // 34: mulsd xmm1, xmm0                  (f2 0f 59 c8)
    // 38: addsd xmm1, [rcx + rdi*8]         (f2 0f 58 0c f9)
    // 3d: movsd [rcx + rdi*8], xmm1         (f2 0f 11 0c f9)
    // 42: add rdi, 3                        (48 83 c7 03)
    // 46: cmp rdi, 0xc0                     (48 81 ff c0 00 00 00)
    // 4d: jne -0x4f (0)                     (75 b1)
    // 4f: ret                               (c3)
    let axpy_loop = [
        0xf2, 0x41, 0x0f, 0x10, 0x4c, 0xfa, 0xf0,
        0xf2, 0x0f, 0x59, 0xc8,
        0xf2, 0x0f, 0x58, 0x4c, 0xf9, 0xf0,
        0xf2, 0x0f, 0x11, 0x4c, 0xf9, 0xf0,
        0xf2, 0x41, 0x0f, 0x10, 0x4c, 0xfa, 0xf8,
        0xf2, 0x0f, 0x59, 0xc8,
        0xf2, 0x0f, 0x58, 0x4c, 0xf9, 0xf8,
        0xf2, 0x0f, 0x11, 0x4c, 0xf9, 0xf8,
        0xf2, 0x41, 0x0f, 0x10, 0x0c, 0xfa,
        0xf2, 0x0f, 0x59, 0xc8,
        0xf2, 0x0f, 0x58, 0x0c, 0xf9,
        0xf2, 0x0f, 0x11, 0x0c, 0xf9,
        0x48, 0x83, 0xc7, 0x03,
        0x48, 0x81, 0xff, 0xc0, 0x00, 0x00, 0x00,
        0x75, 0xb1,
        0xc3,
    ];
    let b_axpy = v2::compile_block(0x4000, &axpy_loop, st_cfg, false);
    assert!(
        b_axpy.code.contains(&0x4fc0_91ce) && b_axpy.code.contains(&0x4e6f_d5ce),
        "expected separate `fmul v14.2d, v14.2d, v0.d[0]` + `fadd v14.2d, v14.2d, v15.2d` in ST Fp64AxpyLoop"
    );
    assert!(
        b_axpy.code.contains(&0x5e18_0421),
        "expected `mov d1, v1.d[1]` exact 128-bit scalar restore after Fp64AxpyLoop"
    );
    // Must NEVER emit fused FMLA (0x4e6*_cc** / 0x4fc*_1***)!
    assert!(
        !b_axpy.code.iter().any(|&w| (w & 0xff20_fc00) == 0x4e20_cc00 || (w & 0xff80_f400) == 0x4f80_1000),
        "Fp64AxpyLoop must NEVER emit fused FMLA (breaks IEEE-754 double rounding!)"
    );
    // Negative guards: MT, strict_fp_nan, and daz_active must all disable Fp64AxpyLoop!
    for (label, cfg) in [
        ("MT", mt_cfg),
        ("strict_fp_nan", CharmConfig { strict_fp_nan: true, ..st_cfg }),
        ("daz_active", CharmConfig { daz_active: true, ..st_cfg }),
    ] {
        let b_neg = v2::compile_block(0x4000, &axpy_loop, cfg, false);
        assert!(
            !b_neg.code.contains(&0x4fc0_91ce),
            "Fp64AxpyLoop must NOT fire under {label}"
        );
    }

    // 8. Blocking review regression: outer loop targeting k = 0 (`loop_peel_len = 1`) wrapping
    // an inner `Fp64AxpyLoop`. Suppressing `loop_peel` MUST re-run liveness with peeling off
    // so the outer backedge (`sub r9, 1; jne 0`) still materializes lazy flags before `k = 0`!
    // 0:  mov rax, [r8]               (49 8b 00)         ; faulting k = 0
    // 3:  xor rdi, rdi                (48 31 ff)         ; non-faulting ALL flag killer
    // 6:  movsd xmm1, [r10 + rdi*8]   (f2 41 0f 10 0c fa); inner Fp64AxpyLoop (unroll = 1)
    // c:  mulsd xmm1, xmm0            (f2 0f 59 c8)
    // 10: addsd xmm1, [rcx + rdi*8]   (f2 0f 58 0c f9)
    // 15: movsd [rcx + rdi*8], xmm1   (f2 0f 11 0c f9)
    // 1a: add rdi, 1                  (48 83 c7 01)
    // 1e: cmp rdi, 0xc0               (48 81 ff c0 00 00 00)
    // 25: jne -0x21 (6)               (75 df)
    // 27: sub r9, 1                   (49 83 e9 01)      ; outer backedge flag producer!
    // 2b: jne -0x2d (0)               (75 d3)
    // 2d: ret                         (c3)
    let outer_plus_axpy = [
        0x49, 0x8b, 0x00,
        0x48, 0x31, 0xff,
        0xf2, 0x41, 0x0f, 0x10, 0x0c, 0xfa,
        0xf2, 0x0f, 0x59, 0xc8,
        0xf2, 0x0f, 0x58, 0x0c, 0xf9,
        0xf2, 0x0f, 0x11, 0x0c, 0xf9,
        0x48, 0x83, 0xc7, 0x01,
        0x48, 0x81, 0xff, 0xc0, 0x00, 0x00, 0x00,
        0x75, 0xdf,
        0x49, 0x83, 0xe9, 0x01,
        0x75, 0xd3,
        0xc3,
    ];
    let b_nested = v2::compile_block(0x4000, &outer_plus_axpy, st_cfg, false);
    // Inner Fp64AxpyLoop (unroll=1 -> step_vec=2 -> pairs=1 -> vd=v1) still vectorizes!
    assert!(
        b_nested.code.contains(&0x4fc0_9021),
        "expected inner Fp64AxpyLoop `fmul v1.2d, v1.2d, v0.d[0]` (0x4fc09021), got {:08x?}",
        b_nested.code
    );
    // k = 0 is NOT peeled (`flag_recipes` has no recipe at offset 0), so outer `sub r9, 1`
    // MUST materialize `KIND_SUB64_IMM(1)` (`stp x9, x3, [x16, #-128]` = 0xa938_0e09)!
    assert!(
        !b_nested.flag_recipes.iter().any(|&(off, _)| off == 0),
        "unpeeled k = 0 must not carry a loop_peel fault recipe"
    );
    assert!(
        b_nested.code.contains(&0xa938_0e09),
        "outer `sub r9, 1; jne 0` MUST materialize lazy flags (`stp x9, x3, [x16, #-128]` = 0xa9380e09) after loop_peel suppression retry, got {:08x?}",
        b_nested.code
    );
}

#[test]
fn v2_wave7_priv_stack_fold_strip_mine_and_loop_align() {
    let st_cfg = CharmConfig {
        single_thread: true,
        has_lrcpc: true,
        has_lse: true,
        strict_fp_nan: false,
        daz_active: false,
        ..CharmConfig::default()
    };
    let mt_cfg = CharmConfig {
        single_thread: false,
        has_lrcpc: true,
        has_lse: true,
        escape_tso: true,
        ..CharmConfig::default()
    };

    // 1. PrivStackBitSetFold positive (MT + ST): fresh `sub rsp, 0x18` frame + stack cookie +
    // immediate stack byte writes + multi-byte `nop [rax]` + 7-insn bit-set loop + faulting `test`.
    const FOLD_9EEF20: &[u8] = &[
        0x48, 0x83, 0xec, 0x18, 0x48, 0x31, 0xe0, 0x48, 0x89, 0x44, 0x24, 0x08, 0xc7, 0x04, 0x24,
        0x00, 0x01, 0x02, 0x03, 0xc6, 0x44, 0x24, 0x04, 0x04, 0x4c, 0x8d, 0x54, 0x24, 0x05, 0x30,
        0xc0, 0x48, 0x8d, 0x14, 0x24, 0x0f, 0x1f, 0x00, 0x0f, 0xb6, 0x0a, 0x41, 0xb8, 0x01, 0x00,
        0x00, 0x00, 0x49, 0xd3, 0xe0, 0x48, 0xff, 0xc2, 0x44, 0x08, 0xc0, 0x4c, 0x39, 0xd2, 0x75,
        0xe9, 0x41, 0x84, 0x41, 0x79, 0x0f, 0x95, 0xc0, 0xc3,
    ];
    for (label, cfg) in [("MT", mt_cfg), ("ST", st_cfg)] {
        let b = v2::compile_block(0x4000, FOLD_9EEF20, cfg, false);
        // Folded body must emit `orr x8, x8, #0x1f` (0xb240_1108), `mov x0, #4` (0xd280_0080),
        // `mov x2, #16` (0xd280_0202), and `mov x1, x4` (0xaa04_03e1).
        assert!(
            b.code.contains(&0xb240_1108)
                && b.code.contains(&0xd280_0080)
                && b.code.contains(&0xd280_0202)
                && b.code.contains(&0xaa04_03e1),
            "{label}: expected folded bit-set sequence (mask 0x1f, last_byte 4, last_shift 16, ptr=lim), got {:08x?}",
            b.code
        );
        // No backward `b.ne` loop branch remains!
        assert!(
            !b.code.iter().any(|&w| (w & 0xff00_001f) == 0x5400_0001 && ((w >> 5) & 0x4_0000) != 0),
            "{label}: folded bit-set loop must have zero backward b.ne branches"
        );
        // Preamble stores MUST be preserved (exact stack bytes observable after loop!).
        assert!(
            b.code.iter().any(|&w| w == 0xb900_01e9 || w == 0x889f_fde9),
            "{label}: preamble stack store `mov dword [rsp], 0x03020100` must be preserved"
        );
        // Must NEVER publish loop head (0x4026) or mid-preheader as alt_entries!
        assert!(
            !b.alt_entries.iter().any(|&(ip, _, _)| ip == 0x4026),
            "{label}: loop header must not be published as alt_entry when folded"
        );
    }

    // 2. PrivStackBitSetFold 32-bit zero-extension when 64-bit shift bits >= 32 make low32 mask == 0!
    // Bytes [0x20, 0x21] -> `1 << 32` / `1 << 33` -> low32(mask) == 0 -> `or eax, r8d` MUST still
    // emit `mov w8, w8` (0x2a08_03e8) to zero-extend RAX[63:32]!
    const FOLD_32_ZERO: &[u8] = &[
        0x48, 0x83, 0xec, 0x18, 0x66, 0xc7, 0x04, 0x24, 0x20, 0x21, 0x4c, 0x8d, 0x54, 0x24, 0x02,
        0x48, 0x8d, 0x14, 0x24, 0x0f, 0xb6, 0x0a, 0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x49, 0xd3,
        0xe0, 0x48, 0xff, 0xc2, 0x44, 0x09, 0xc0, 0x4c, 0x39, 0xd2, 0x75, 0xe9, 0xc3,
    ];
    let b_z32 = v2::compile_block(0x4000, FOLD_32_ZERO, mt_cfg, false);
    assert!(
        b_z32.code.contains(&0x2a08_03e8),
        "32-bit bit-set fold with mask==0 MUST emit `mov w8, w8` zero-extension, got {:08x?}",
        b_z32.code
    );
    assert!(
        !b_z32.code.iter().any(|&w| (w & 0xff00_001f) == 0x5400_0001 && ((w >> 5) & 0x4_0000) != 0),
        "32-bit bit-set loop should fold cleanly"
    );

    // 3. PrivStackBitSetFold negative controls:
    // (a) Direct side-entry at loop header (0x4026) with no preheader MUST stay scalar!
    let b_side = v2::compile_block(0x4026, &FOLD_9EEF20[0x26..], mt_cfg, false);
    assert!(
        b_side.code.iter().any(|&w| (w & 0xff00_001f) == 0x5400_0001 && ((w >> 5) & 0x4_0000) != 0),
        "side entry at loop header must compile a normal scalar loop"
    );
    // (b) Intervening unknown heap store (`mov [r9], eax`) between stack store and loop MUST NOT fold!
    const FOLD_HEAP_STORE_NEG: &[u8] = &[
        0x48, 0x83, 0xec, 0x18, 0xc7, 0x04, 0x24, 0x00, 0x01, 0x02, 0x03, 0x41, 0x89, 0x01, 0x4c,
        0x8d, 0x54, 0x24, 0x04, 0x48, 0x8d, 0x14, 0x24, 0x0f, 0xb6, 0x0a, 0x41, 0xb8, 0x01, 0x00,
        0x00, 0x00, 0x49, 0xd3, 0xe0, 0x48, 0xff, 0xc2, 0x44, 0x08, 0xc0, 0x4c, 0x39, 0xd2, 0x75,
        0xe9, 0xc3,
    ];
    let b_heap = v2::compile_block(0x4000, FOLD_HEAP_STORE_NEG, st_cfg, false);
    assert!(
        b_heap.code.iter().any(|&w| (w & 0xff00_001f) == 0x5400_0001 && ((w >> 5) & 0x4_0000) != 0),
        "intervening non-RSP store must reject private-stack fold"
    );
    // (c) MT mode with escaped RSP (`mov [r9], rsp`) and no fresh `sub rsp, N` MUST NOT fold!
    const FOLD_MT_ESCAPED_NEG: &[u8] = &[
        0x49, 0x89, 0x21, 0xc7, 0x04, 0x24, 0x00, 0x01, 0x02, 0x03, 0x4c, 0x8d, 0x54, 0x24, 0x04,
        0x48, 0x8d, 0x14, 0x24, 0x0f, 0xb6, 0x0a, 0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x49, 0xd3,
        0xe0, 0x48, 0xff, 0xc2, 0x44, 0x08, 0xc0, 0x4c, 0x39, 0xd2, 0x75, 0xe9, 0xc3,
    ];
    let b_esc = v2::compile_block(0x4000, FOLD_MT_ESCAPED_NEG, mt_cfg, false);
    assert!(
        b_esc.code.iter().any(|&w| (w & 0xff00_001f) == 0x5400_0001 && ((w >> 5) & 0x4_0000) != 0),
        "MT escaped-RSP trace without fresh frame must reject private-stack fold"
    );

    // 4. Unified CheckedStripMineLoop: FP32 contiguous map (`fmul.4s` + `fadd.4s`, ZERO FMLA)
    //    and negative guards (MT, strict_fp_nan, daz_active).
    const SM_FP32: &[u8] = &[
        0xf3, 0x0f, 0x10, 0x0c, 0x86, 0xf3, 0x0f, 0x59, 0xc8, 0xf3, 0x0f, 0x58, 0x0c, 0x87, 0xf3,
        0x0f, 0x11, 0x0c, 0x87, 0x48, 0x83, 0xc0, 0x01, 0x48, 0x39, 0xd0, 0x75, 0xe4, 0xc3,
    ];
    let b_fp32 = v2::compile_block(0x4000, SM_FP32, st_cfg, false);
    // `fmul v1.4s, v1.4s, v0.s[0]` = 0x4f80_9021, `fadd v1.4s, v1.4s, v15.4s` = 0x4e2f_d421,
    // `mov s1, v1.s[3]` = 0x5e1c_0421.
    assert!(
        b_fp32.code.contains(&0x4f80_9021)
            && b_fp32.code.contains(&0x4e2f_d421)
            && b_fp32.code.contains(&0x5e1c_0421),
        "expected FP32 strip-mined `fmul.4s` + `fadd.4s` + `mov s1, v1.s[3]`, got {:08x?}",
        b_fp32.code
    );
    assert!(
        !b_fp32
            .code
            .iter()
            .any(|&w| (w & 0xff20_fc00) == 0x4e20_cc00 || (w & 0xff80_f400) == 0x4f80_1000),
        "FP32 strip-mining must NEVER emit fused FMLA"
    );
    for (label, cfg) in [
        ("MT", mt_cfg),
        ("strict_fp_nan", CharmConfig { strict_fp_nan: true, ..st_cfg }),
        ("daz_active", CharmConfig { daz_active: true, ..st_cfg }),
    ] {
        let b_neg = v2::compile_block(0x4000, SM_FP32, cfg, false);
        assert!(
            !b_neg.code.contains(&0x4f80_9021),
            "FP32 strip-mining must NOT fire under {label}"
        );
    }

    // 5. Unified CheckedStripMineLoop: Integer `i32` 3-stream map (`add.4s`, `umov w8, v14.s[3]`,
    //    3-stream `cmp x6, x9, lsl #2`, touches ZERO guest `v0..v13`!).
    const SM_I32_3STREAM: &[u8] = &[
        0x8b, 0x04, 0x8e, 0x03, 0x04, 0x8f, 0x89, 0x04, 0x8a, 0x48, 0x83, 0xc1, 0x01, 0x4c, 0x39,
        0xc1, 0x75, 0xee, 0xc3,
    ];
    let b_i32 = v2::compile_block(0x4000, SM_I32_3STREAM, st_cfg, false);
    // `add v14.4s, v14.4s, v15.4s` = 0x4eaf_85ce, `umov w8, v14.s[3]` = 0x0e1c_3dc8,
    // `cmp x6, x9, lsl #2` = 0xeb09_08df.
    assert!(
        b_i32.code.contains(&0x4eaf_85ce)
            && b_i32.code.contains(&0x0e1c_3dc8)
            && b_i32.code.contains(&0xeb09_08df),
        "expected Int32 3-stream strip-mining (`add.4s`, `umov w8, v14.s[3]`, `cmp x6, x9, lsl #2`), got {:08x?}",
        b_i32.code
    );

    // 6. Unified CheckedStripMineLoop: Integer `i64` map with `sub rcx, 1; jne` latch (`eor.16b`,
    //    `dup v15.2d, x27`, `umov x8, v14.d[1]`).
    const SM_I64_SUB: &[u8] = &[
        0x48, 0x8b, 0x06, 0x48, 0x31, 0xd8, 0x48, 0x89, 0x07, 0x48, 0x83, 0xc6, 0x08, 0x48, 0x83,
        0xc7, 0x08, 0x48, 0x83, 0xe9, 0x01, 0x75, 0xe9, 0xc3,
    ];
    let b_i64 = v2::compile_block(0x4000, SM_I64_SUB, st_cfg, false);
    // `dup v15.2d, x27` = 0x4e08_0f6f, `eor v14.16b, v14.16b, v15.16b` = 0x6e2f_1dce,
    // `umov x8, v14.d[1]` = 0x4e18_3dc8.
    assert!(
        b_i64.code.contains(&0x4e08_0f6f)
            && b_i64.code.contains(&0x6e2f_1dce)
            && b_i64.code.contains(&0x4e18_3dc8),
        "expected Int64 strip-mining (`dup.2d`, `eor.16b`, `umov x8, v14.d[1]`), got {:08x?}",
        b_i64.code
    );

    // 7. Safe lookahead (AVCodec `8412c0`-style: load `[rcx+8]` before store `[rcx]`) ACCEPTED!
    const SM_8412C0_LOOKAHEAD: &[u8] = &[
        0xf2, 0x0f, 0x10, 0x49, 0x08, 0xf2, 0x0f, 0x59, 0xc8, 0xf2, 0x0f, 0x11, 0x09, 0x48, 0x83,
        0xc1, 0x08, 0x48, 0x39, 0xd1, 0x75, 0xea, 0xc3,
    ];
    let b_look = v2::compile_block(0x4000, SM_8412C0_LOOKAHEAD, st_cfg, false);
    // `ldur q1, [x12, #8]` = 0x3cc0_8181, `fmul v1.2d, v1.2d, v0.d[0]` = 0x4fc0_9021.
    assert!(
        b_look.code.contains(&0x3cc0_8181) && b_look.code.contains(&0x4fc0_9021),
        "safe lookahead (`8412c0`-style) must strip-mine with `ldur q1, [x12, #8]`, got {:08x?}",
        b_look.code
    );

    // 8. Negative control (AVCodec `8a150`-style store->load loop-carried dependency!):
    //    `mov eax, [rcx]; add eax, 1; mov [rcx+4], eax; add rcx, 4; cmp rcx, rdx; jne`
    //    Store at iter 0 (`[rcx+4]`) feeds Load at iter 1 (`[rcx+4]`): MUST BE REJECTED!
    const SM_8A150_HAZARD: &[u8] = &[
        0x8b, 0x01, 0x83, 0xc0, 0x01, 0x89, 0x41, 0x04, 0x48, 0x83, 0xc1, 0x04, 0x48, 0x39, 0xd1,
        0x75, 0xef, 0xc3,
    ];
    let b_haz = v2::compile_block(0x4000, SM_8A150_HAZARD, st_cfg, false);
    assert!(
        !b_haz.code.contains(&0x4eaf_85ce) && !b_haz.code.contains(&0x0e1c_3dc8),
        "store->load loop-carried dependency (`8a150`-style) MUST NOT vectorize, got {:08x?}",
        b_haz.code
    );

    // 9. Opt-in `HEX_LOOP_ALIGN` probe (`0` = default zero NOPs; `16` / `32` = aligned loop head).
    const LOOP_ALIGN_CASE: &[u8] = &[
        0xb8, 0x01, 0x00, 0x00, 0x00, 0x83, 0xc0, 0x01, 0x39, 0xd0, 0x75, 0xf9, 0xc3,
    ];
    let b_a0 = v2::compile_block(0x4000, LOOP_ALIGN_CASE, st_cfg, false);
    let b_a16 = v2::compile_block(
        0x4000,
        LOOP_ALIGN_CASE,
        CharmConfig { loop_align: 16, ..st_cfg },
        false,
    );
    let b_a32 = v2::compile_block(
        0x4000,
        LOOP_ALIGN_CASE,
        CharmConfig { loop_align: 32, ..st_cfg },
        false,
    );
    let head_off = |m: &[(u32, u64, u8)]| {
        m.iter()
            .find(|&&(_, ip, _)| ip == 0x4005)
            .map(|&(off, _, _)| off)
            .expect("loop header in insn_map")
    };
    assert_eq!(head_off(&b_a0.insn_map), 4, "default loop_align=0 must emit no NOP padding");
    assert_eq!(head_off(&b_a16.insn_map) % 16, 0, "loop_align=16 must align loop header to 16B");
    assert_eq!(head_off(&b_a32.insn_map) % 32, 0, "loop_align=32 must align loop header to 32B");
    assert!(head_off(&b_a16.insn_map) >= 16 && head_off(&b_a32.insn_map) >= 32);

    // 10. Wave 7 review regressions:
    // (a) 3-op VEX loop-carried recurrence (`vaddss xmm1, xmm0, xmm1`, `dst == op2`): MUST NOT strip-mine!
    const VEX_RECURRENCE_NEG: &[u8] = &[
        0xf3, 0x0f, 0x10, 0x01, 0xc5, 0xfa, 0x58, 0xc9, 0xf3, 0x0f, 0x11, 0x0a, 0x48, 0x83, 0xc1,
        0x04, 0x48, 0x83, 0xc2, 0x04, 0x4c, 0x39, 0xc1, 0x75, 0xe7, 0xc3,
    ];
    let b_vex_rec = v2::compile_block(0x4000, VEX_RECURRENCE_NEG, st_cfg, false);
    // Must NOT emit `fadd.4s` (0x4e2*_d4**) or `dup v15.4s, v1.s[0]` (0x4e04_042f)!
    assert!(
        !b_vex_rec
            .code
            .iter()
            .any(|&w| (w & 0xffe0_fc00) == 0x4e20_d400 || w == 0x4e04_042f),
        "3-op VEX loop-carried recurrence `vaddss xmm1, xmm0, xmm1` MUST NOT vectorize, got {:08x?}",
        b_vex_rec.code
    );

    // (b) MT `PrivStackBitSetFold` gap escape (`lea rdx, [rsp]; mov [r9], rdx; mov dword [rsp], ...`):
    //     MUST NOT fold in MT even though `pre_start..earliest_store` precedes the stack stores!
    const FOLD_MT_GAP_ESCAPE_NEG: &[u8] = &[
        0x48, 0x83, 0xec, 0x18, 0x48, 0x8d, 0x14, 0x24, 0x49, 0x89, 0x11, 0xc7, 0x04, 0x24, 0x00,
        0x01, 0x02, 0x03, 0x4c, 0x8d, 0x54, 0x24, 0x04, 0x0f, 0xb6, 0x0a, 0x41, 0xb8, 0x01, 0x00,
        0x00, 0x00, 0x49, 0xd3, 0xe0, 0x48, 0xff, 0xc2, 0x44, 0x08, 0xc0, 0x4c, 0x39, 0xd2, 0x75,
        0xe9, 0xc3,
    ];
    let b_gap_esc = v2::compile_block(0x4000, FOLD_MT_GAP_ESCAPE_NEG, mt_cfg, false);
    assert!(
        b_gap_esc
            .code
            .iter()
            .any(|&w| (w & 0xff00_001f) == 0x5400_0001 && ((w >> 5) & 0x4_0000) != 0),
        "MT escape in `pre_start..earliest_store` MUST reject private-stack fold"
    );

    // (c) MT `PrivStackBitSetFold` out-of-frame store (`mov [r9], rsp; sub rsp, 0x18; lea rdx, [rsp];
    //     mov [rsp + 0x18], rdx; ...`): writing to caller's escaped frame MUST NOT fold in MT!
    const FOLD_MT_OUT_OF_FRAME_NEG: &[u8] = &[
        0x49, 0x89, 0x21, 0x48, 0x83, 0xec, 0x18, 0x48, 0x8d, 0x14, 0x24, 0x48, 0x89, 0x54, 0x24,
        0x18, 0xc7, 0x04, 0x24, 0x00, 0x01, 0x02, 0x03, 0x4c, 0x8d, 0x54, 0x24, 0x04, 0x0f, 0xb6,
        0x0a, 0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x49, 0xd3, 0xe0, 0x48, 0xff, 0xc2, 0x44, 0x08,
        0xc0, 0x4c, 0x39, 0xd2, 0x75, 0xe9, 0xc3,
    ];
    let b_oof = v2::compile_block(0x4000, FOLD_MT_OUT_OF_FRAME_NEG, mt_cfg, false);
    assert!(
        b_oof
            .code
            .iter()
            .any(|&w| (w & 0xff00_001f) == 0x5400_0001 && ((w >> 5) & 0x4_0000) != 0),
        "MT out-of-frame `[rsp + frame_size]` store MUST reject private-stack fold"
    );

    // (d) Post-fold SEH fault recipe & NZCV/Cpsr.C preservation (`inc r9; mov rax, [r11]` and `sete r11b`):
    const FOLD_CPSR_CF_SEH: &[u8] = &[
        0x48, 0x83, 0xec, 0x18, 0xc7, 0x04, 0x24, 0x00, 0x01, 0x02, 0x03, 0x4c, 0x8d, 0x54, 0x24,
        0x04, 0x48, 0x8d, 0x14, 0x24, 0x0f, 0xb6, 0x0a, 0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x49,
        0xd3, 0xe0, 0x48, 0xff, 0xc2, 0x44, 0x08, 0xc0, 0x4c, 0x39, 0xd2, 0x75, 0xe9, 0x49, 0xff,
        0xc1, 0x49, 0x8b, 0x03, 0xc3,
    ];
    let b_cpsr = v2::compile_block(0x4000, FOLD_CPSR_CF_SEH, mt_cfg, false);
    assert!(
        !b_cpsr
            .code
            .iter()
            .any(|&w| (w & 0xff00_001f) == 0x5400_0001 && ((w >> 5) & 0x4_0000) != 0),
        "CpsrC SEH fold case should still fold the bit-set loop"
    );
    assert!(
        b_cpsr.flag_recipes.iter().any(|&(_, r)| matches!(
            r.op,
            hex_state::FlagOp::IncCf0 | hex_state::FlagOp::IncCpsrC | hex_state::FlagOp::IncCpsrCInv
        )),
        "expected IncCf0/IncCpsrC* fault recipe on post-fold `mov rax, [r11]`, got {:?}",
        b_cpsr.flag_recipes
    );
    const FOLD_NZCV_AFTER: &[u8] = &[
        0x48, 0x83, 0xec, 0x18, 0xc7, 0x04, 0x24, 0x00, 0x01, 0x02, 0x03, 0x4c, 0x8d, 0x54, 0x24,
        0x04, 0x48, 0x8d, 0x14, 0x24, 0x0f, 0xb6, 0x0a, 0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x49,
        0xd3, 0xe0, 0x48, 0xff, 0xc2, 0x44, 0x08, 0xc0, 0x4c, 0x39, 0xd2, 0x75, 0xe9, 0x41, 0x0f,
        0x94, 0xc3, 0xc3,
    ];
    let b_nzcv = v2::compile_block(0x4000, FOLD_NZCV_AFTER, mt_cfg, false);
    assert!(
        b_nzcv.code.contains(&0xeb04_003f),
        "PrivStackBitSetFold MUST emit `cmp x1, x4` (0xeb04003f) when post-fold NZCV is live, got {:08x?}",
        b_nzcv.code
    );

    // (e) Aligned loop header with `publish_alt`: IBC alt-entry hot target must match aligned header!
    const ALIGN_ALT_HEAD: &[u8] = &[
        0x85, 0xff, 0x74, 0x05, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x83, 0xc0, 0x01, 0x39, 0xd0, 0x75,
        0xf9, 0xc3,
    ];
    let b_alt_align = v2::compile_block(
        0x4000,
        ALIGN_ALT_HEAD,
        CharmConfig { loop_align: 32, ..st_cfg },
        false,
    );
    let head_byte_off = b_alt_align
        .insn_map
        .iter()
        .find(|&&(_, ip, _)| ip == 0x4009)
        .map(|&(off, _, _)| off)
        .expect("aligned loop header in insn_map");
    assert_eq!(head_byte_off % 32, 0, "loop header must be 32B-aligned");
    if let Some(&(_, _gate_off, hot_off)) = b_alt_align.alt_entries.iter().find(|&&(ip, _, _)| ip == 0x4009) {
        assert_eq!(
            hot_off, head_byte_off,
            "alt_entry hot target must land directly on the aligned loop header (after NOPs)"
        );
    }
}

#[test]
fn v2_wave8_insn_meta_parity_and_peepholes() {
    use crate::{liveness, trace::Trace};
    use iced_x86::Mnemonic::*;

    let st_cfg = CharmConfig {
        single_thread: true,
        has_lrcpc: true,
        has_lse: true,
        ..CharmConfig::default()
    };
    let mt_cfg = CharmConfig {
        single_thread: false,
        has_lrcpc: true,
        has_lse: true,
        escape_tso: true,
        ..CharmConfig::default()
    };

    // 1. Precomputed `InsnMeta` parity against legacy `liveness::{clobbers_gpr, writes, kills, may_fault}`
    // across a broad instruction corpus (ALU, shifts, implicit GPR/flag writers, SIMD, memory, RIP-rel).
    const META_CORPUS: &[&[u8]] = &[
        &[0x01, 0xd8, 0xc3],                               // add eax, ebx; ret
        &[0x48, 0x29, 0xd1, 0xc3],                         // sub rcx, rdx; ret
        &[0x48, 0x83, 0xc0, 0x05, 0xc3],                   // add rax, 5; ret
        &[0x48, 0x87, 0xc3, 0xc3],                         // xchg rax, rbx; ret
        &[0x48, 0x0f, 0xc1, 0xd8, 0xc3],                   // xadd rax, rbx; ret
        &[0x48, 0x0f, 0xb1, 0xd1, 0xc3],                   // cmpxchg rcx, rdx; ret
        &[0x48, 0x0f, 0xc7, 0x0f, 0xc3],                   // cmpxchg16b [rdi]; ret
        &[0x48, 0xf7, 0xe3, 0xc3],                         // mul rbx; ret
        &[0x48, 0xf7, 0xfb, 0xc3],                         // idiv rbx; ret
        &[0xc4, 0xe2, 0xe3, 0xf6, 0xc1, 0xc3],             // mulx eax, ebx, ecx; ret
        &[0x99, 0x48, 0x99, 0x98, 0x48, 0x98, 0xc3],       // cdq; cqo; cwde; cdqe; ret
        &[0x9f, 0x9e, 0xd7, 0xc3],                         // lahf; sahf; xlatb; ret
        &[0x0f, 0xa2, 0x0f, 0x31, 0x0f, 0x01, 0xf9, 0xc3], // cpuid; rdtsc; rdtscp; ret
        &[0x50, 0x5b, 0xc9, 0xc3],                         // push rax; pop rbx; leave; ret
        &[0xf3, 0xa4, 0xf3, 0x48, 0xab, 0xc3],             // rep movsb; rep stosq; ret
        &[0x48, 0x8b, 0x05, 0x10, 0x00, 0x00, 0x00, 0xc3], // mov rax, [rip+0x10]; ret
        &[0x48, 0x8d, 0x05, 0x10, 0x00, 0x00, 0x00, 0xc3], // lea rax, [rip+0x10]; ret
        &[0x0f, 0x1f, 0x00, 0x48, 0x89, 0x5c, 0x24, 0x08, 0xc3], // nop [rax]; mov [rsp+8], rbx; ret
        &[0x66, 0x0f, 0x3a, 0x63, 0xc1, 0x08, 0xc3],       // pcmpistri xmm0, xmm1, 8; ret
        &[0x66, 0x0f, 0x70, 0xd1, 0xd8, 0xc3],             // pshufd xmm2, xmm1, 0xd8; ret
        &[0x66, 0x0f, 0xf7, 0xc1, 0xc3],                   // maskmovdqu xmm0, xmm1; ret
        &[0x48, 0x19, 0xdb, 0x48, 0xff, 0xc0, 0xc3],       // sbb rbx, rbx; inc rax; ret
    ];
    for bytes in META_CORPUS {
        let t = Trace::decode(0x4000, st_cfg, |addr, dst| {
            let off = addr.wrapping_sub(0x4000) as usize;
            if off >= bytes.len() {
                return 0;
            }
            let n = (bytes.len() - off).min(dst.len());
            dst[..n].copy_from_slice(&bytes[off..off + n]);
            n
        });
        assert_eq!(t.insns.len(), t.meta.len());
        for (idx, ins) in t.insns.iter().enumerate() {
            let m = t.meta[idx];
            for r in 0..16u8 {
                assert_eq!(
                    m.clobbers_gpr(r),
                    liveness::clobbers_gpr(ins, r),
                    "clobbers_gpr mismatch for {ins:?} reg={r}"
                );
            }
            assert_eq!(m.flags_write as u32, liveness::writes(ins), "flags_write mismatch for {ins:?}");
            assert_eq!(m.flags_kill as u32, liveness::kills(ins), "flags_kill mismatch for {ins:?}");
            assert_eq!(
                m.flags_read as u32,
                ins.rflags_read() & liveness::ALL,
                "flags_read mismatch for {ins:?}"
            );
            assert_eq!(m.may_fault(), liveness::may_fault(ins), "may_fault mismatch for {ins:?}");
            if ins.mnemonic() == Maskmovdqu {
                assert!(m.writes_mem(), "maskmovdqu must set writes_mem");
            }
            if ins.mnemonic() == Lea || ins.mnemonic() == Nop {
                assert!(
                    !m.writes_mem() && (m.bits & crate::trace::META_READS_MEM) == 0,
                    "{ins:?} must not mark mem read/write"
                );
            }
        }
    }

    // 2. Optimal `PSHUFD` NEON lane lowering (OpenTTD 0x00bda606 mask 0xD8 + copy fusion + all 256 masks).
    // pshufd xmm2, xmm1, 0xd8; ret -> 2-insn `rev64 v2.4s, v1.4s` + `uzp1 v2.4s, v1.4s, v2.4s` (or `uzp2`)
    let pshufd_d8 = [0x66, 0x0f, 0x70, 0xd1, 0xd8, 0xc3];
    let b_d8 = v2::compile_block(0x4000, &pshufd_d8, mt_cfg, false);
    assert!(
        b_d8.code.contains(&0x4ea0_0822)
            && (b_d8.code.contains(&0x4e82_1822) || b_d8.code.contains(&0x4e81_5842)),
        "expected 2-insn `rev64 + uzp1/uzp2` for pshufd 0xd8, got {:08x?}",
        b_d8.code
    );
    // Copy + in-place PSHUFD (`movdqa xmm2, xmm1; pshufd xmm2, xmm2, 0xd8; ret`) -> same 2 words, NO copy!
    let mov_pshufd_d8 = [0x66, 0x0f, 0x6f, 0xd1, 0x66, 0x0f, 0x70, 0xd2, 0xd8, 0xc3];
    let b_mov_d8 = v2::compile_block(0x4000, &mov_pshufd_d8, mt_cfg, false);
    assert!(
        b_mov_d8.code.contains(&0x4ea0_0822)
            && (b_mov_d8.code.contains(&0x4e82_1822) || b_mov_d8.code.contains(&0x4e81_5842))
            && !b_mov_d8.code.contains(&0x4ea1_1c22),
        "movdqa+pshufd 0xd8 must fuse directly into rev64+uzp1/uzp2 without mov v2,v1, got {:08x?}",
        b_mov_d8.code
    );
    // Exhaustive 256-mask semantic simulation of the ACTUAL emitted AArch64 NEON machine words
    // across distinct-source, in-place, and fused `movdqa+pshufd` (768 end-to-end checks!).
    fn sim_neon_pshufd(words: &[u32], init_v: &[[u32; 4]; 16]) -> [[u32; 4]; 16] {
        let mut v = *init_v;
        for &w in words {
            // Stop once we reach the RET epilogue (`ldr x6, [x15], #8` = 0xf84085e6).
            if w == 0xf840_85e6 {
                break;
            }
            let rd = (w & 31) as usize;
            let rn = ((w >> 5) & 31) as usize;
            let rm = ((w >> 16) & 31) as usize;
            assert!(rd < 16 && rn < 16, "unexpected NEON register in {w:#010x}");
            if (w & 0xffff_fc00) == 0x4ea0_0800 {
                // rev64 vd.4s, vn.4s
                let s = v[rn];
                v[rd] = [s[1], s[0], s[3], s[2]];
            } else if (w & 0xffe0_fc00) == 0x4ea0_1c00 && rn == rm {
                // mov vd.16b, vn.16b (orr vd.16b, vn.16b, vn.16b)
                v[rd] = v[rn];
            } else if (w & 0xffe0_fc00) == 0x4e00_0400 {
                // dup vd.4s, vn.s[k] or dup vd.2d, vn.d[k]
                let imm5 = (w >> 16) & 31;
                let s = v[rn];
                if (imm5 & 7) == 4 {
                    let k = ((imm5 >> 3) & 3) as usize;
                    v[rd] = [s[k]; 4];
                } else if (imm5 & 15) == 8 {
                    let k = ((imm5 >> 4) & 1) as usize;
                    v[rd] = if k == 0 {
                        [s[0], s[1], s[0], s[1]]
                    } else {
                        [s[2], s[3], s[2], s[3]]
                    };
                } else {
                    panic!("unexpected dup imm5={imm5:#x} in {w:#010x}");
                }
            } else if (w & 0xffe0_8400) == 0x6e00_0400 && ((w >> 16) & 7) == 4 {
                // mov vd.s[j], vn.s[k] (INS element)
                let j = ((w >> 19) & 3) as usize;
                let k = ((w >> 13) & 3) as usize;
                v[rd][j] = v[rn][k];
            } else if (w & 0xffe0_8400) == 0x6e00_0000 {
                // ext vd.16b, vn.16b, vm.16b, #imm4
                let imm4 = ((w >> 11) & 15) as usize;
                assert_eq!(imm4 % 4, 0, "non-dword ext offset {imm4} in {w:#010x}");
                let j = imm4 / 4;
                let cat = [
                    v[rn][0], v[rn][1], v[rn][2], v[rn][3], v[rm][0], v[rm][1], v[rm][2], v[rm][3],
                ];
                v[rd] = [cat[j], cat[j + 1], cat[j + 2], cat[j + 3]];
            } else if (w & 0xffe0_8c00) == 0x4e80_0800 {
                // zip1/zip2/uzp1/uzp2/trn1/trn2 .4s
                let a = v[rn];
                let b = v[rm];
                v[rd] = match w & 0xffe0_fc00 {
                    0x4e80_3800 => [a[0], b[0], a[1], b[1]], // zip1
                    0x4e80_7800 => [a[2], b[2], a[3], b[3]], // zip2
                    0x4e80_1800 => [a[0], a[2], b[0], b[2]], // uzp1
                    0x4e80_5800 => [a[1], a[3], b[1], b[3]], // uzp2
                    0x4e80_2800 => [a[0], b[0], a[2], b[2]], // trn1
                    0x4e80_6800 => [a[1], b[1], a[3], b[3]], // trn2
                    _ => panic!("unexpected NEON perm {w:#010x}"),
                };
            } else {
                panic!("unexpected instruction {w:#010x} in PSHUFD sequence: {words:08x?}");
            }
        }
        v
    }

    let mut init_v = [[0xdead_beefu32; 4]; 16];
    init_v[0] = [0xa000, 0xa001, 0xa002, 0xa003];
    init_v[1] = [0x1111_0000, 0x2222_1111, 0x3333_2222, 0x4444_3333];
    init_v[2] = [0x9999_0000, 0x9999_1111, 0x9999_2222, 0x9999_3333];
    init_v[15] = [0x5555_0000, 0x5555_1111, 0x5555_2222, 0x5555_3333];

    for imm in 0..=255u8 {
        let expect = [
            init_v[1][(imm & 3) as usize],
            init_v[1][((imm >> 2) & 3) as usize],
            init_v[1][((imm >> 4) & 3) as usize],
            init_v[1][((imm >> 6) & 3) as usize],
        ];
        // (a) Distinct-source: `pshufd xmm2, xmm1, imm; ret` (<= 3 NEON insns, v1 & v15 untouched!)
        let dist = [0x66, 0x0f, 0x70, 0xd1, imm, 0xc3];
        let bd = v2::compile_block(0x4000, &dist, st_cfg, false);
        assert!(
            bd.code.len() <= 8,
            "distinct pshufd imm={imm:#04x} emitted too many words: {}",
            bd.code.len()
        );
        let out_d = sim_neon_pshufd(&bd.code, &init_v);
        assert_eq!(
            out_d[2], expect,
            "distinct pshufd imm={imm:#04x} wrong lanes: got {:08x?}, expect {:08x?}, code={:08x?}",
            out_d[2], expect, bd.code
        );
        assert_eq!(out_d[1], init_v[1], "distinct pshufd imm={imm:#04x} clobbered source v1");
        assert_eq!(out_d[15], init_v[15], "distinct pshufd imm={imm:#04x} clobbered v15");

        // (b) In-place: `pshufd xmm1, xmm1, imm; ret` (<= 4 NEON insns, v0 & v2 untouched!)
        let same = [0x66, 0x0f, 0x70, 0xc9, imm, 0xc3];
        let bs = v2::compile_block(0x4000, &same, st_cfg, false);
        assert!(
            bs.code.len() <= 9,
            "in-place pshufd imm={imm:#04x} emitted too many words: {}",
            bs.code.len()
        );
        let out_s = sim_neon_pshufd(&bs.code, &init_v);
        assert_eq!(
            out_s[1], expect,
            "in-place pshufd imm={imm:#04x} wrong lanes: got {:08x?}, expect {:08x?}, code={:08x?}",
            out_s[1], expect, bs.code
        );
        assert_eq!(out_s[0], init_v[0], "in-place pshufd imm={imm:#04x} clobbered v0");
        assert_eq!(out_s[2], init_v[2], "in-place pshufd imm={imm:#04x} clobbered v2");

        // (c) Fused copy + in-place: `movdqa xmm2, xmm1; pshufd xmm2, xmm2, imm; ret`
        let fused = [0x66, 0x0f, 0x6f, 0xd1, 0x66, 0x0f, 0x70, 0xd2, imm, 0xc3];
        let bf = v2::compile_block(0x4000, &fused, st_cfg, false);
        let out_f = sim_neon_pshufd(&bf.code, &init_v);
        assert_eq!(
            out_f[2], expect,
            "movdqa+pshufd imm={imm:#04x} wrong lanes: got {:08x?}, expect {:08x?}, code={:08x?}",
            out_f[2], expect, bf.code
        );
        assert_eq!(out_f[1], init_v[1], "movdqa+pshufd imm={imm:#04x} clobbered source v1");
    }

    // 3. Legacy SSE copy + PCMPEQ / PCMPGT / PMIN / PMAX / PUNPCK (including R == D self-aliasing!).
    let simd_cases: &[(&str, &[u8], u32)] = &[
        ("movdqa+pcmpeqd", &[0x66, 0x0f, 0x6f, 0xc1, 0x66, 0x0f, 0x76, 0xc2, 0xc3], 0x6ea2_8c20),
        ("movdqa+pcmpgtb", &[0x66, 0x0f, 0x6f, 0xc1, 0x66, 0x0f, 0x64, 0xc2, 0xc3], 0x4e22_3420),
        ("movdqa+pmaxsw", &[0x66, 0x0f, 0x6f, 0xc1, 0x66, 0x0f, 0xee, 0xc2, 0xc3], 0x4e62_6420),
        ("movdqa+pminub", &[0x66, 0x0f, 0x6f, 0xc1, 0x66, 0x0f, 0xda, 0xc2, 0xc3], 0x6e22_6c20),
        ("movdqa+punpcklbw", &[0x66, 0x0f, 0x6f, 0xc1, 0x66, 0x0f, 0x60, 0xc2, 0xc3], 0x4e02_3820),
        ("movdqa+punpckhwd", &[0x66, 0x0f, 0x6f, 0xc1, 0x66, 0x0f, 0x69, 0xc2, 0xc3], 0x4e42_7820),
        ("self-alias pcmpeqd", &[0x66, 0x0f, 0x6f, 0xc1, 0x66, 0x0f, 0x76, 0xc0, 0xc3], 0x6ea1_8c20),
        ("self-alias punpcklbw", &[0x66, 0x0f, 0x6f, 0xc1, 0x66, 0x0f, 0x60, 0xc0, 0xc3], 0x4e01_3820),
    ];
    for &(name, bytes, expect) in simd_cases {
        let b = v2::compile_block(0x4000, bytes, mt_cfg, false);
        assert!(
            b.code.contains(&expect) && !b.code.contains(&0x4ea1_1c20),
            "{name}: expected 3-addr NEON {expect:#010x} without mov v0,v1, got {:08x?}",
            b.code
        );
    }

    // 4. `carry_pair`: XOR D,D / CMP A,1 / SETAE D.lo8 / SBB T,T / ADD T,C -> CMP / CSET HS / ADD T,D,#(C-1).
    // ECX=x0, EDX=x1, EBX=x27 (V2_GPRS[RBX]=27).
    // Positive 32-bit (C=10): xor ecx,ecx; cmp edx,1; setae cl; sbb ebx,ebx; add ebx,10; xor eax,eax; ret
    let cp_pos32 = [
        0x31, 0xc9, 0x83, 0xfa, 0x01, 0x0f, 0x93, 0xc1, 0x19, 0xdb, 0x83, 0xc3, 0x0a, 0x31, 0xc0,
        0xc3,
    ];
    let b_cp32 = v2::compile_block(0x4000, &cp_pos32, mt_cfg, false);
    assert!(
        b_cp32.code.contains(&0x7100_043f)
            && b_cp32.code.contains(&0x1a9f_37e0)
            && b_cp32.code.contains(&0x1100_241b),
        "carry_pair 32-bit expected cmp w1,#1 + cset w0,hs + add w27,w0,#9, got {:08x?}",
        b_cp32.code
    );
    // Positive 64-bit (C=4095): xor ecx,ecx; cmp rdx,1; setae cl; sbb rbx,rbx; add rbx,4095; xor eax,eax; ret
    let cp_pos64 = [
        0x31, 0xc9, 0x48, 0x83, 0xfa, 0x01, 0x0f, 0x93, 0xc1, 0x48, 0x19, 0xdb, 0x48, 0x81, 0xc3,
        0xff, 0x0f, 0x00, 0x00, 0x31, 0xc0, 0xc3,
    ];
    let b_cp64 = v2::compile_block(0x4000, &cp_pos64, mt_cfg, false);
    assert!(
        b_cp64.code.contains(&0xf100_043f)
            && b_cp64.code.contains(&0x1a9f_37e0)
            && b_cp64.code.contains(&0x913f_f81b),
        "carry_pair 64-bit expected cmp x1,#1 + cset w0,hs + add x27,x0,#4094, got {:08x?}",
        b_cp64.code
    );
    // Negative controls: C=1, C=4096, live flags after ADD (`sete al`), and width mismatch (`sbb ebx,ebx; add rbx,10`).
    let cp_neg_c1 = [
        0x31, 0xc9, 0x83, 0xfa, 0x01, 0x0f, 0x93, 0xc1, 0x19, 0xdb, 0x83, 0xc3, 0x01, 0x31, 0xc0,
        0xc3,
    ];
    assert!(
        !v2::compile_block(0x4000, &cp_neg_c1, mt_cfg, false)
            .code
            .contains(&0x1100_001b),
        "carry_pair must reject C=1"
    );
    let cp_neg_live = [
        0x31, 0xc9, 0x83, 0xfa, 0x01, 0x0f, 0x93, 0xc1, 0x19, 0xdb, 0x83, 0xc3, 0x0a, 0x0f, 0x94,
        0xc0, 0xc3,
    ];
    assert!(
        !v2::compile_block(0x4000, &cp_neg_live, mt_cfg, false)
            .code
            .contains(&0x1100_241b),
        "carry_pair must reject live flags after ADD"
    );
    let cp_neg_wmismatch = [
        0x31, 0xc9, 0x83, 0xfa, 0x01, 0x0f, 0x93, 0xc1, 0x19, 0xdb, 0x48, 0x83, 0xc3, 0x0a, 0x31,
        0xc0, 0xc3,
    ];
    assert!(
        !v2::compile_block(0x4000, &cp_neg_wmismatch, mt_cfg, false)
            .code
            .contains(&0x9100_241b),
        "carry_pair must reject 32-bit SBB + 64-bit ADD width mismatch"
    );

    // 5. `select_neg`: MOV D,S / NEG D / TEST A,A / CMOVcc D,S -> TST / CSNEG D,S,S,cc.
    // Positive 8-bit TEST + CMOVE (ECX=x0, EDX=x1, SIL=w25):
    let sn_pos8 = [
        0x89, 0xd1, 0xf7, 0xd9, 0x40, 0x84, 0xf6, 0x0f, 0x44, 0xca, 0x31, 0xc0, 0xc3,
    ];
    let b_sn8 = v2::compile_block(0x4000, &sn_pos8, mt_cfg, false);
    assert!(
        b_sn8.code.contains(&0x7200_1f3f) && b_sn8.code.contains(&0x5a81_0420),
        "select_neg 8-bit expected tst w25,#0xff + csneg w0,w1,w1,eq, got {:08x?}",
        b_sn8.code
    );
    // Positive 64-bit MOV/NEG/CMOVNE + 32-bit TEST:
    let sn_pos64 = [
        0x48, 0x89, 0xd1, 0x48, 0xf7, 0xd9, 0x85, 0xf6, 0x48, 0x0f, 0x45, 0xca, 0x31, 0xc0, 0xc3,
    ];
    let b_sn64 = v2::compile_block(0x4000, &sn_pos64, mt_cfg, false);
    assert!(
        b_sn64.code.contains(&0x6a19_033f) && b_sn64.code.contains(&0xda81_1420),
        "select_neg 64-bit expected tst w25,w25 + csneg x0,x1,x1,ne, got {:08x?}",
        b_sn64.code
    );
    // Negative controls: live flags after CMOV (`sete al`), 8-bit CMOVG, high-byte `test ah, ah`.
    let sn_neg_live = [
        0x89, 0xd1, 0xf7, 0xd9, 0x40, 0x84, 0xf6, 0x0f, 0x44, 0xca, 0x0f, 0x94, 0xc0, 0xc3,
    ];
    assert!(
        !v2::compile_block(0x4000, &sn_neg_live, mt_cfg, false)
            .code
            .contains(&0x5a81_0420),
        "select_neg must reject live flags after CMOV"
    );
    let sn_neg_8gt = [
        0x89, 0xd1, 0xf7, 0xd9, 0x40, 0x84, 0xf6, 0x0f, 0x4f, 0xca, 0x31, 0xc0, 0xc3,
    ];
    assert!(
        !v2::compile_block(0x4000, &sn_neg_8gt, mt_cfg, false)
            .code
            .contains(&0x7200_1f3f),
        "select_neg must reject 8-bit TEST with CMOVG"
    );
    let sn_neg_ah = [
        0x89, 0xd1, 0xf7, 0xd9, 0x84, 0xe4, 0x0f, 0x44, 0xca, 0x31, 0xc0, 0xc3,
    ];
    assert!(
        !v2::compile_block(0x4000, &sn_neg_ah, mt_cfg, false)
            .code
            .contains(&0x5a81_0420),
        "select_neg must reject high-byte AH"
    );

    // 6. `extract`: MOV D,S / SHR D,#k / AND D,#mask -> UBFX D,S,#k,#m.
    // 32-bit: mov ecx, edx; shr ecx, 5; and ecx, 0x3f; xor eax, eax; ret -> ubfx w0, w1, #5, #6 (0x53052820)
    let ext_pos32 = [0x89, 0xd1, 0xc1, 0xe9, 0x05, 0x83, 0xe1, 0x3f, 0x31, 0xc0, 0xc3];
    let b_ext32 = v2::compile_block(0x4000, &ext_pos32, mt_cfg, false);
    assert!(
        b_ext32.code.contains(&0x5305_2820),
        "extract 32-bit expected ubfx w0,w1,#5,#6 (0x53052820), got {:08x?}",
        b_ext32.code
    );
    // 64-bit: mov rcx, rdx; shr rcx, 12; and rcx, 0xff; xor eax, eax; ret -> ubfx x0, x1, #12, #8 (0xd34c4c20)
    let ext_pos64 = [
        0x48, 0x89, 0xd1, 0x48, 0xc1, 0xe9, 0x0c, 0x48, 0x81, 0xe1, 0xff, 0x00, 0x00, 0x00, 0x31,
        0xc0, 0xc3,
    ];
    let b_ext64 = v2::compile_block(0x4000, &ext_pos64, mt_cfg, false);
    assert!(
        b_ext64.code.contains(&0xd34c_4c20),
        "extract 64-bit expected ubfx x0,x1,#12,#8 (0xd34c4c20), got {:08x?}",
        b_ext64.code
    );
    // Negative controls: non-contiguous mask 0x5 (must fall back to lsr + separate and, NOT fused ubfx), live flags (`sete al`).
    let ext_neg_mask = [0x89, 0xd1, 0xc1, 0xe9, 0x05, 0x83, 0xe1, 0x05, 0x31, 0xc0, 0xc3];
    let b_ext_neg_mask = v2::compile_block(0x4000, &ext_neg_mask, mt_cfg, false);
    assert!(
        b_ext_neg_mask.code.contains(&0x5305_7c20),
        "extract must reject non-contiguous mask 0x5 and keep lsr w0,w1,#5 (0x53057c20), got {:08x?}",
        b_ext_neg_mask.code
    );
    let ext_neg_live = [
        0x89, 0xd1, 0xc1, 0xe9, 0x05, 0x83, 0xe1, 0x3f, 0x0f, 0x94, 0xc0, 0xc3,
    ];
    assert!(
        !v2::compile_block(0x4000, &ext_neg_live, mt_cfg, false)
            .code
            .contains(&0x5305_2820),
        "extract must reject live flags after AND"
    );

    // 7. `select_zero`: XOR D,D / TEST A,A / CMOVcc D,X -> TST A,A / CSEL D,X,ZR,cc.
    // Positive 8-bit TEST + CMOVNE (dead flags):
    let sz_pos8 = [0x31, 0xc9, 0x40, 0x84, 0xf6, 0x0f, 0x45, 0xca, 0x31, 0xc0, 0xc3];
    let b_sz8 = v2::compile_block(0x4000, &sz_pos8, mt_cfg, false);
    assert!(
        b_sz8.code.contains(&0x7200_1f3f) && b_sz8.code.contains(&0x1a9f_1020),
        "select_zero 8-bit expected tst w25,#0xff + csel w0,w1,wzr,ne, got {:08x?}",
        b_sz8.code
    );
    // Positive 32-bit TEST + CMOVG:
    let sz_pos32_gt = [0x31, 0xc9, 0x85, 0xf6, 0x0f, 0x4f, 0xca, 0x31, 0xc0, 0xc3];
    let b_sz32 = v2::compile_block(0x4000, &sz_pos32_gt, mt_cfg, false);
    assert!(
        b_sz32.code.contains(&0x6a19_033f) && b_sz32.code.contains(&0x1a9f_c020),
        "select_zero 32-bit CMOVG expected tst w25,w25 + csel w0,w1,wzr,gt, got {:08x?}",
        b_sz32.code
    );
    // Negative controls: 8-bit TEST + CMOVG, 8-bit TEST with live SF (`sets al`), high-byte AH.
    let sz_neg_8gt = [0x31, 0xc9, 0x40, 0x84, 0xf6, 0x0f, 0x4f, 0xca, 0x31, 0xc0, 0xc3];
    assert!(
        !v2::compile_block(0x4000, &sz_neg_8gt, mt_cfg, false)
            .code
            .contains(&0x7200_1f3f),
        "select_zero must reject 8-bit TEST with CMOVG"
    );
    let sz_neg_8live = [
        0x31, 0xc9, 0x40, 0x84, 0xf6, 0x0f, 0x45, 0xca, 0x0f, 0x98, 0xc0, 0xc3,
    ];
    assert!(
        !v2::compile_block(0x4000, &sz_neg_8live, mt_cfg, false)
            .code
            .contains(&0x7200_1f3f),
        "select_zero must reject 8-bit TEST when SF/flags live after CMOV"
    );
    let sz_neg_ah = [0x31, 0xc9, 0x84, 0xe4, 0x0f, 0x45, 0xca, 0x31, 0xc0, 0xc3];
    assert!(
        !v2::compile_block(0x4000, &sz_neg_ah, mt_cfg, false)
            .code
            .contains(&0x1a9f_1020),
        "select_zero must reject high-byte AH"
    );
}

#[test]
fn v2_wave9_transfer_div_liveness_and_ea() {
    let mut mt_cfg = CharmConfig::default();
    mt_cfg.dead_flags = true;
    mt_cfg.reg_pinning = true;
    mt_cfg.trace_fusion = true;
    mt_cfg.has_lrcpc = true;
    mt_cfg.has_lse = true;
    mt_cfg.single_thread = false;
    mt_cfg.escape_tso = true;
    mt_cfg.max_trace_blocks = 8;
    mt_cfg.max_trace_insns = 96;

    let mut st_cfg = mt_cfg;
    st_cfg.single_thread = true;

    let compile_mt = |code: &[u8], is_unaligned: fn(u64) -> bool| {
        let base = 0x4000u64;
        v2::compile_trace_dedup(
            base,
            mt_cfg,
            true,
            |va, out| {
                if va >= base && va < base + code.len() as u64 {
                    let off = (va - base) as usize;
                    let n = (code.len() - off).min(out.len());
                    out[..n].copy_from_slice(&code[off..off + n]);
                    n
                } else {
                    0
                }
            },
            is_unaligned,
            |_| false,
            |_| false,
            |_| false,
        )
    };

    // 1. `arm64_may_write_gpr` fix: MT `stlr` must NOT clobber `EaCache` (`x12 = r8 + rdx`).
    // mov eax, [r8+rdx]; mov [r9], eax; movzx eax, byte [r8+rdx+4]; ret
    // R8=x2, RDX=x1, R9=x3. With EaCache preserved across `stlr w8, [x3]`, `[r8+rdx+4]`
    // emits `add x12, x12, #4` (0x9100_118c) and ONLY ONE `add x12, x2, x1` (0x8b01_004c)!
    let ea_stlr = [
        0x41, 0x8b, 0x04, 0x10, 0x41, 0x89, 0x01, 0x41, 0x0f, 0xb6, 0x44, 0x10, 0x04, 0xc3,
    ];
    let b_ea = compile_mt(&ea_stlr, |_| false);
    let add_base_idx = b_ea.code.iter().filter(|&&w| w == 0x8b01_004c).count();
    assert_eq!(
        add_base_idx, 1,
        "MT stlr must preserve EaCache x12=r8+rdx (expected 1 `add x12,x2,x1`), got {:08x?}",
        b_ea.code
    );
    assert!(
        b_ea.code.contains(&0x9100_118c),
        "second `[r8+rdx+4]` should emit `add x12, x12, #4` (0x9100118c), got {:08x?}",
        b_ea.code
    );

    // 2. `[base + idx*scale + large_disp]` UImm12 folding + `BaseIdxDisp` EaCache reuse.
    // mov rax, [r14+rcx*8+0xE60890]; mov rdx, [r14+rcx*8+0xE60898]; ret
    // R14=x21, RCX=x0. 0xE60890 = (0xE60 << 12) + 0x890 (2192 = 274*8).
    // 1st load: `add x12, x12, #0xE60, lsl #12` (0x9179_818c) + `ldr x8, [x12, #2192]` (0xf944_4988)
    // 2nd load reuses x12 directly: `ldr x1, [x12, #2200]` (0xf944_4d81)!
    let big_disp = [
        0x49, 0x8b, 0x84, 0xce, 0x90, 0x08, 0xe6, 0x00, 0x49, 0x8b, 0x94, 0xce, 0x98, 0x08, 0xe6,
        0x00, 0xc3,
    ];
    let b_disp = v2::compile_block(0x4000, &big_disp, st_cfg, false);
    assert!(
        b_disp.code.contains(&0x9179_818c)
            && b_disp.code.contains(&0xf944_4988)
            && b_disp.code.contains(&0xf944_4d81),
        "large `[r14+rcx*8+disp]` should fold UImm12 and reuse x12 on adjacent load, got {:08x?}",
        b_disp.code
    );
    assert_eq!(
        b_disp.code.iter().filter(|&&w| w == 0x9179_818c).count(),
        1,
        "high disp `add x12, x12, #0xE60, lsl #12` should only be emitted once, got {:08x?}",
        b_disp.code
    );

    // 3. `try_fuse_div_prep`: `CDQ; IDIV r32`, `CQO; IDIV r64`, `XOR EDX,EDX; DIV r32` + negatives.
    // 3a. `cdq; idiv edi; ret` -> 32-bit `sdiv w9, w8, w26` (0x1ada_0d09), cold `movz w9, #0x8000, lsl #16` (0x52b0_0009) + `asr w1, w8, #31` (0x131f_7d01)
    let div_cdq = [0x99, 0xf7, 0xff, 0xc3];
    let b_cdq = compile_mt(&div_cdq, |_| false);
    assert!(
        b_cdq.code.contains(&0x1ada_0d09)
            && b_cdq.code.contains(&0x52b0_0009)
            && b_cdq.code.contains(&0x131f_7d01),
        "cdq; idiv edi should emit fused 32-bit sdiv + cold INT_MIN/asr trap, got {:08x?}",
        b_cdq.code
    );
    // 3b. `cqo; idiv rbx; ret` -> 64-bit `sdiv x9, x8, x27` (0x9adb_0d09), cold `movz x9, #0x8000, lsl #48` (0xd2f0_0009), NO 48-word restoring loop!
    let div_cqo = [0x48, 0x99, 0x48, 0xf7, 0xfb, 0xc3];
    let b_cqo = compile_mt(&div_cqo, |_| false);
    assert!(
        b_cqo.code.contains(&0x9adb_0d09) && b_cqo.code.contains(&0xd2f0_0009),
        "cqo; idiv rbx should emit fused 64-bit sdiv + cold INT64_MIN trap, got {:08x?}",
        b_cqo.code
    );
    assert!(
        b_cqo.code.len() <= 24,
        "cqo; idiv rbx must eliminate the 128-bit restoring cold loop (len={}), got {:08x?}",
        b_cqo.code.len(),
        b_cqo.code
    );
    // 3c. `xor edx, edx; div edi; ret` -> 32-bit `udiv w9, w8, w26` (0x1ada_0909), cold `mov x1, xzr` (0xaa1f_03e1) + lazy logic store!
    let div_xor = [0x31, 0xd2, 0xf7, 0xf7, 0xc3];
    let b_xor = compile_mt(&div_xor, |_| false);
    assert!(
        b_xor.code.contains(&0x1ada_0909) && b_xor.code.contains(&0xaa1f_03e1),
        "xor edx,edx; div edi should emit fused 32-bit udiv + cold RDX zeroing, got {:08x?}",
        b_xor.code
    );
    // 3d. `cdq; idiv eax; ret` (divisor == RAX is safe!)
    let div_rax = [0x99, 0xf7, 0xf8, 0xc3];
    let b_drax = compile_mt(&div_rax, |_| false);
    assert!(
        b_drax.code.contains(&0x1ac8_0d09),
        "cdq; idiv eax should emit fused `sdiv w9, w8, w8` (0x1ac80d09), got {:08x?}",
        b_drax.code
    );
    // 3e. Negative controls: divisor == EDX (`cdq; idiv edx`), wrong xor reg (`xor eax, eax; div edi`), mem divisor (`cdq; idiv dword [rcx]`).
    let div_neg_rdx = [0x99, 0xf7, 0xfa, 0xc3];
    assert!(
        !compile_mt(&div_neg_rdx, |_| false).code.contains(&0x52b0_0009),
        "cdq; idiv edx must NOT fuse"
    );
    let div_neg_eax = [0x31, 0xc0, 0xf7, 0xf7, 0xc3];
    assert!(
        !compile_mt(&div_neg_eax, |_| false).code.contains(&0x1ada_0909),
        "xor eax,eax; div edi must NOT fuse"
    );
    let div_neg_mem = [0x99, 0xf7, 0x39, 0xc3];
    assert!(
        !compile_mt(&div_neg_mem, |_| false).code.contains(&0x52b0_0009),
        "cdq; idiv [rcx] must NOT fuse"
    );

    // 4. `proven_mod16` MT alignment proof + negative control (`is_unaligned`).
    // mov [rbx+0x11c], eax; cmp edx, ecx; cmovl edx, ecx; mov [rbx+0x11c], edx; xor eax, eax; ret
    // Second `[rbx+0x11c]` is proven non-faulting when first store is aligned -> `cmp edx, ecx`
    // does NOT emit `stur x9, [x16, #-128]` (0xf818_0209)!
    let mod16_seq = [
        0x89, 0x83, 0x1c, 0x01, 0x00, 0x00, 0x39, 0xca, 0x0f, 0x4c, 0xd1, 0x89, 0x93, 0x1c, 0x01,
        0x00, 0x00, 0x31, 0xc0, 0xc3,
    ];
    let b_m16_ok = compile_mt(&mod16_seq, |_| false);
    assert!(
        !b_m16_ok.code.contains(&0xf818_0209),
        "proven_mod16 MT repeat store should eliminate dead lazy-flag store on cmp, got {:08x?}",
        b_m16_ok.code
    );
    let b_m16_unaligned = compile_mt(&mod16_seq, |_| true);
    assert!(
        b_m16_unaligned.code.contains(&0xf818_0209),
        "unaligned first store must NOT prove mod16 alignment (lazy-flag store must stay!), got {:08x?}",
        b_m16_unaligned.code
    );

    // 5. `loop_hdr_cf_bridge`: `mov eax, ecx; inc ecx; cdq; idiv edi; cmp ecx, eax; jl 0x4000; ret`
    // Entry bridge flushes lazy flags ONCE before loop header; `inc ecx` packs `OVR_CF_ONLY`
    // (`movk x9, #0xc000, lsl #48` = 0xf2f8_0009, `cset x10, lo` = 0x9a9f_27ea) with ZERO `blr`
    // inside the loop body (`0xd63f_0140` only appears in entry bridge before `mov w8, w0`)!
    let cf_loop = [
        0x89, 0xc8, // 0x4000: mov eax, ecx
        0xff, 0xc1, // 0x4002: inc ecx
        0x99, // 0x4004: cdq
        0xf7, 0xff, // 0x4005: idiv edi
        0x39, 0xc1, // 0x4007: cmp ecx, eax
        0x7c, 0xf5, // 0x4009: jl 0x4000
        0xc3, // 0x400b: ret
    ];
    let b_cf = compile_mt(&cf_loop, |_| false);
    let mov_w8_w0 = b_cf
        .code
        .iter()
        .position(|&w| w == 0x2a00_03e8)
        .expect("loop header `mov w8, w0`");
    let blr_pos = b_cf
        .code
        .iter()
        .position(|&w| w == 0xd63f_0140)
        .expect("entry CF bridge `blr x10`");
    assert!(
        blr_pos < mov_w8_w0,
        "CF bridge `blr x10` must be BEFORE loop header `mov w8, w0`, got {:08x?}",
        b_cf.code
    );
    assert!(
        !b_cf.code[mov_w8_w0..b_cf.cold_offset / 4].contains(&0xd63f_0140),
        "loop body must contain ZERO `blr x10` calls, got {:08x?}",
        &b_cf.code[mov_w8_w0..b_cf.cold_offset / 4]
    );
    assert!(
        b_cf.code[mov_w8_w0..b_cf.cold_offset / 4].contains(&0xf2f8_0009)
            && b_cf.code[mov_w8_w0..b_cf.cold_offset / 4].contains(&0x9a9f_27ea),
        "loop header `inc ecx` MUST pack OVR_CF_ONLY from live NZCV.C on every iteration, got {:08x?}",
        &b_cf.code[mov_w8_w0..b_cf.cold_offset / 4]
    );
    // Negative control: faulting `mov eax, [rsi]` at k=0 before `inc ecx` must NOT emit CF bridge!
    let cf_loop_fault = [
        0x8b, 0x06, // 0x4000: mov eax, [rsi] (can fault!)
        0xff, 0xc1, // 0x4002: inc ecx
        0x99, // 0x4004: cdq
        0xf7, 0xff, // 0x4005: idiv edi
        0x39, 0xc1, // 0x4007: cmp ecx, eax
        0x7c, 0xf5, // 0x4009: jl 0x4000
        0xc3, // 0x400b: ret
    ];
    let b_cf_neg = compile_mt(&cf_loop_fault, |_| false);
    assert!(
        b_cf_neg.code[0] != 0xf858_0209,
        "faulting k=0 before inc must NOT hoist CF bridge before offsets[0], got {:08x?}",
        &b_cf_neg.code[..12.min(b_cf_neg.code.len())]
    );

    // 6. `ras_checked_in` forward CFG propagation + negative control.
    // Two sequential direct calls (non-inlined): only 1 `mov x9, sp` (0x9100_03e9)!
    let two_calls = [
        0xe8, 0xfb, 0x0f, 0x00, 0x00, // 0x4000: call 0x5000
        0xe8, 0xf6, 0x10, 0x00, 0x00, // 0x4005: call 0x5100
        0xc3, // 0x400a: ret
    ];
    let b_ras = compile_mt(&two_calls, |_| false);
    let ras_chks = b_ras.code[..b_ras.cold_offset / 4]
        .iter()
        .filter(|&&w| w == 0x9100_03e9)
        .count();
    assert_eq!(
        ras_chks, 1,
        "dominated second CALL should reuse RAS guard (expected 1 `mov x9, sp`), got {:08x?}",
        &b_ras.code[..b_ras.cold_offset / 4]
    );
    // Negative control: `test eax, eax; je +5; call 0x5000; call 0x5100; ret` (2nd call NOT dominated!)
    let two_calls_join = [
        0x85, 0xc0, // 0x4000: test eax, eax
        0x74, 0x05, // 0x4002: je 0x4009 (skips 1st call!)
        0xe8, 0xf7, 0x0f, 0x00, 0x00, // 0x4004: call 0x5000
        0xe8, 0xf2, 0x10, 0x00, 0x00, // 0x4009: call 0x5100
        0xc3,
    ];
    let b_ras_join = compile_mt(&two_calls_join, |_| false);
    let ras_chks_join = b_ras_join.code[..b_ras_join.cold_offset / 4]
        .iter()
        .filter(|&&w| w == 0x9100_03e9)
        .count();
    assert_eq!(
        ras_chks_join, 2,
        "non-dominated second CALL must keep its own RAS guard (expected 2 `mov x9, sp`), got {:08x?}",
        &b_ras_join.code[..b_ras_join.cold_offset / 4]
    );

    // 7. `direct_exits` deduplication: two branches to the same external RIP share ONE cold stub!
    let dedup_exits = [
        0x83, 0xf8, 0x01, // 0x4000: cmp eax, 1
        0x0f, 0x84, 0xf7, 0x4f, 0x00, 0x00, // 0x4003: je 0x9000
        0x83, 0xf8, 0x02, // 0x4009: cmp eax, 2
        0x0f, 0x84, 0xee, 0x4f, 0x00, 0x00, // 0x400c: je 0x9000
        0xc3, // 0x4012: ret
    ];
    let b_dedup = compile_mt(&dedup_exits, |_| false);
    let mov_9000 = b_dedup.code[b_dedup.cold_offset / 4..]
        .iter()
        .filter(|&&w| w == 0xd292_0006) // mov x6, #0x9000
        .count();
    assert_eq!(
        mov_9000, 1,
        "duplicate direct_exits to 0x9000 must share 1 cold stub, got cold {:08x?}",
        &b_dedup.code[b_dedup.cold_offset / 4..]
    );

    // 8. 16-bit `CMOVcc` `zext` preservation + 8/16-bit reg-dest `emit_alu` (`lazy_before_write` + `direct_lsr_dst`).
    // movzx eax, word [rdi]; movzx ecx, word [rdi+2]; cmp cx, ax; cmovb ax, cx; sub ax, r15w; mov [rdi], ax; jne 0x9000; ret
    let cmov16_sub = [
        0x0f, 0xb7, 0x07, // movzx eax, word [rdi]
        0x0f, 0xb7, 0x4f, 0x02, // movzx ecx, word [rdi+2]
        0x66, 0x39, 0xc1, // cmp cx, ax
        0x66, 0x0f, 0x42, 0xc1, // cmovb ax, cx
        0x66, 0x44, 0x29, 0xf8, // sub ax, r15w
        0x66, 0x89, 0x07, // mov [rdi], ax
        0x0f, 0x85, 0xe5, 0x4f, 0x00, 0x00, // jne 0x9000
        0xc3,
    ];
    let b_c16 = v2::compile_block(0x4000, &cmov16_sub, st_cfg, false);
    assert!(
        b_c16.code.contains(&0x5310_7d48),
        "16-bit cmovb + sub ax, r15w should emit direct `lsr w8, w10, #16` (0x53107d48), got {:08x?}",
        b_c16.code
    );
    assert!(
        !b_c16.code.contains(&0xd340_3d06) && !b_c16.code.contains(&0xb340_3d48),
        "16-bit reg-dest sub must omit both `ubfx x6, x8, #0, #16` and `bfxil x8, x10, #0, #16`, got {:08x?}",
        b_c16.code
    );
    // Negative control: without `movzx`, upper 48 bits of RAX are unknown -> `bfxil x8, x10, #0, #16` MUST remain!
    let cmov16_neg = [
        0x66, 0x39, 0xc1, // cmp cx, ax
        0x66, 0x0f, 0x42, 0xc1, // cmovb ax, cx
        0x66, 0x44, 0x29, 0xf8, // sub ax, r15w
        0x66, 0x89, 0x07, // mov [rdi], ax
        0x0f, 0x85, 0xec, 0x4f, 0x00, 0x00, // jne 0x9000
        0xc3,
    ];
    let b_c16_neg = v2::compile_block(0x4000, &cmov16_neg, st_cfg, false);
    assert!(
        b_c16_neg.code.contains(&0xb340_3d48),
        "unknown upper bits of RAX must keep `bfxil x8, x10, #0, #16` (0xb3403d48), got {:08x?}",
        b_c16_neg.code
    );
    // Negative control (SEH): `sub word [rdi], r15w; jne 0x9000; ret` -> lazy store MUST stay AFTER `strh`!
    let sub16_mem = [
        0x66, 0x44, 0x29, 0x3f, // sub word [rdi], r15w
        0x0f, 0x85, 0xf6, 0x4f, 0x00, 0x00, // jne 0x9000
        0xc3,
    ];
    let b_s16m = v2::compile_block(0x4000, &sub16_mem, st_cfg, false);
    let strh_pos = b_s16m
        .code
        .iter()
        .position(|&w| w == 0x7900_034a) // strh w10, [x26]
        .expect("strh w10, [x26]");
    let lazy_pos = b_s16m
        .code
        .iter()
        .position(|&w| w == 0xf818_0209) // stur x9, [x16, #-128]
        .expect("lazy op store");
    assert!(
        lazy_pos > strh_pos,
        "mem_dest 16-bit sub MUST emit lazy-flag store AFTER strh for SEH precision, got {:08x?}",
        b_s16m.code
    );
}

#[test]
fn v2_wave9_review_regression_guards() {
    let mut mt_cfg = CharmConfig::default();
    mt_cfg.dead_flags = true;
    mt_cfg.reg_pinning = true;
    mt_cfg.trace_fusion = true;
    mt_cfg.has_lrcpc = true;
    mt_cfg.has_lse = true;
    mt_cfg.single_thread = false;
    mt_cfg.escape_tso = true;
    mt_cfg.max_trace_blocks = 12;
    mt_cfg.max_trace_insns = 96;

    let mut st_cfg = mt_cfg;
    st_cfg.single_thread = true;

    let compile_with = |cfg: CharmConfig, base: u64, code: &[u8]| {
        v2::compile_trace_dedup(
            base,
            cfg,
            true,
            |va, out| {
                if va >= base && va < base + code.len() as u64 {
                    let off = (va - base) as usize;
                    let n = (code.len() - off).min(out.len());
                    out[..n].copy_from_slice(&code[off..off + n]);
                    n
                } else {
                    0
                }
            },
            |_| false,
            |_| false,
            |_| false,
            |_| false,
        )
    };

    // Blocker #1: FEAT_LRCPC2 `EaCache::BaseIdxDisp` must record `ea_disp = 0` when `mem_addr`
    // returns `Addr::SImm9 { base: x12, simm9: disp }` so a subsequent `!force_base` op
    // (`movups xmm0, [r8+rdx+16]`) applies `+16` instead of `delta = 0`!
    let mut lrcpc2_cfg = mt_cfg;
    lrcpc2_cfg.has_lrcpc2 = true;
    // mov eax, [r8+rdx+16]; movups xmm0, [r8+rdx+16]; ret
    let lrcpc2_seq = [
        0x41, 0x8b, 0x44, 0x10, 0x10, 0x41, 0x0f, 0x10, 0x44, 0x10, 0x10, 0xc3,
    ];
    let b_lr2 = compile_with(lrcpc2_cfg, 0x4000, &lrcpc2_seq);
    assert!(
        !b_lr2.code.contains(&0x3dc0_0180),
        "FEAT_LRCPC2 must NOT emit zero-offset `ldr q0, [x12]` for `[r8+rdx+16]`, got {:08x?}",
        b_lr2.code
    );
    assert!(
        b_lr2.code.contains(&0x3dc0_0580) || b_lr2.code.contains(&0x3c41_0180),
        "FEAT_LRCPC2 `movups xmm0, [r8+rdx+16]` must apply +16 offset on x12, got {:08x?}",
        b_lr2.code
    );

    // Blocker #2: `POP RSP` must invalidate `RSP`'s page-span proof!
    // mov [rsp], eax; pop rsp; cmp edx, ecx; mov [rsp+8], edx; xor eax, eax; ret
    let pop_rsp_seq = [
        0x89, 0x04, 0x24, // mov [rsp], eax (establishes w_span[RSP] = [0, 4))
        0x5c, // pop rsp (overwrites RSP with unknown pointer!)
        0x39, 0xca, // cmp edx, ecx (must stay live across potentially-faulting `[rsp+8]`!)
        0x89, 0x54, 0x24, 0x08, // mov [rsp+8], edx
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_prsp = compile_with(st_cfg, 0x4000, &pop_rsp_seq);
    assert!(
        !b_prsp.flag_recipes.is_empty() || b_prsp.code.contains(&0xf818_0209),
        "pop rsp must invalidate RSP span so subsequent `[rsp+8]` preserves cmp flags, got {:08x?}",
        b_prsp.code
    );

    // Blocker #3a: `leaf_entry_push[k].is_some()` with a proven-mapped `[rdi]` memory op must
    // NOT suppress `mf = true` for `leaf_entry_push`'s stack store when `w_span[RSP]` is empty!
    // 0x4000: mov eax, [rdi]; cmp edx, ecx; call 0x4010; ret
    // 0x4010: mov eax, [rdi]; xor ecx, ecx; ret (read-only leaf -> needs_push = true!)
    let mut leaf_mem_buf = [0x90u8; 32];
    let caller_a = [
        0x8b, 0x07, // 0x4000: mov eax, [rdi] (r_span[RDI] = [0, 4), w_span[RSP] empty!)
        0x39, 0xca, // 0x4002: cmp edx, ecx
        0xe8, 0x07, 0x00, 0x00, 0x00, // 0x4004: call 0x4010
        0xc3, // 0x4009: ret
    ];
    let leaf_a = [
        0x8b, 0x07, // 0x4010: mov eax, [rdi] (leaf_entry_push!)
        0x31, 0xc9, // 0x4012: xor ecx, ecx
        0xc3, // 0x4014: ret
    ];
    leaf_mem_buf[..caller_a.len()].copy_from_slice(&caller_a);
    leaf_mem_buf[0x10..0x10 + leaf_a.len()].copy_from_slice(&leaf_a);
    let b_leaf_a = compile_with(st_cfg, 0x4000, &leaf_mem_buf);
    assert!(
        b_leaf_a.insn_map.iter().any(|&(_, ip, _)| ip == 0x4010),
        "test setup: leaf 0x4010 must be inlined (got insn_map {:x?})",
        b_leaf_a.insn_map
    );
    assert!(
        !b_leaf_a.flag_recipes.is_empty() || b_leaf_a.code.contains(&0xf818_0209),
        "leaf_entry_push with proven `[rdi]` load must keep push faulting and preserve cmp flags, got {:08x?}",
        b_leaf_a.code
    );

    // Blocker #3b: `leaf_entry_push[k].is_some()` on a memory-writing leaf (`mov [rdi], eax`)
    // where caller already proved `w_span[RDI] = [0, 4)` must still keep `leaf_entry_push`
    // faulting when `w_span[RSP]` is empty!
    let mut leaf_wr_buf = [0x90u8; 32];
    let caller_b = [
        0x89, 0x07, // 0x4000: mov [rdi], eax (w_span[RDI] = [0, 4), w_span[RSP] empty!)
        0x39, 0xca, // 0x4002: cmp edx, ecx
        0xe8, 0x07, 0x00, 0x00, 0x00, // 0x4004: call 0x4010
        0xc3, // 0x4009: ret
    ];
    let leaf_b = [
        0x89, 0x07, // 0x4010: mov [rdi], eax (leaf_entry_push!)
        0x31, 0xc9, // 0x4012: xor ecx, ecx
        0xc3, // 0x4014: ret
    ];
    leaf_wr_buf[..caller_b.len()].copy_from_slice(&caller_b);
    leaf_wr_buf[0x10..0x10 + leaf_b.len()].copy_from_slice(&leaf_b);
    let b_leaf_b = compile_with(st_cfg, 0x4000, &leaf_wr_buf);
    assert!(
        b_leaf_b.insn_map.iter().any(|&(_, ip, _)| ip == 0x4010),
        "test setup: leaf 0x4010 must be inlined (got insn_map {:x?})",
        b_leaf_b.insn_map
    );
    assert!(
        !b_leaf_b.flag_recipes.is_empty() || b_leaf_b.code.contains(&0xf818_0209),
        "leaf_entry_push with proven `[rdi]` store must keep push faulting and preserve cmp flags, got {:08x?}",
        b_leaf_b.code
    );

    // Blocker #4: `proven_mod16` must NOT be populated by non-alignment-faulting instructions (`fld`).
    // fld qword ptr [rdi]; cmp edx, ecx; cmovl edx, ecx; add eax, [rdi]; xor eax, eax; ret
    let fld_add = [
        0xdd, 0x07, // fld qword ptr [rdi] (plain VLDR, never alignment-faults!)
        0x39, 0xca, // cmp edx, ecx
        0x0f, 0x4c, 0xd1, // cmovl edx, ecx
        0x03, 0x07, // add eax, [rdi] (MT LDAPR w -> CAN alignment-fault!)
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_fld = compile_with(mt_cfg, 0x4000, &fld_add);
    assert!(
        !b_fld.flag_recipes.is_empty() || b_fld.code.contains(&0xf818_0209),
        "`fld [rdi]` must NOT populate proven_mod16 for following MT `add eax, [rdi]`, got {:08x?}",
        b_fld.code
    );

    // Blocker #5: `ras_checked_in` fixpoint must converge past 8 blocks without exiting early.
    // Build a 10-block chain where block 0 can jump past call_1 via a chain of backward-indexed
    // blocks (`call_1` at block 0, `call_2` after 9 intermediate hops) so an unguarded path
    // from block 0 reaches `call_2` -> BOTH calls must keep `mov x9, sp` (0x9100_03e9)!
    let ras_chain = [
        0x85, 0xc0, // 0x4000: test eax, eax
        0x74, 0x05, // 0x4002: je 0x4009 (unguarded path skips call_1!)
        0xe8, 0xf7, 0x0f, 0x00, 0x00, // 0x4004: call 0x5000 (call_1)
        0x85, 0xc9, 0x74, 0x00, // 0x4009: test ecx, ecx; je +0
        0x85, 0xd2, 0x74, 0x00, // 0x400d: test edx, edx; je +0
        0x85, 0xdb, 0x74, 0x00, // 0x4011: test ebx, ebx; je +0
        0x85, 0xf6, 0x74, 0x00, // 0x4015: test esi, esi; je +0
        0x85, 0xff, 0x74, 0x00, // 0x4019: test edi, edi; je +0
        0x85, 0xc0, 0x74, 0x00, // 0x401d: test eax, eax; je +0
        0x85, 0xc9, 0x74, 0x00, // 0x4021: test ecx, ecx; je +0
        0x85, 0xd2, 0x74, 0x00, // 0x4025: test edx, edx; je +0
        0x85, 0xdb, 0x74, 0x00, // 0x4029: test ebx, ebx; je +0
        0xe8, 0xd2, 0x10, 0x00, 0x00, // 0x402d: call 0x5104 (call_2)
        0xc3,
    ];
    let b_ras10 = compile_with(mt_cfg, 0x4000, &ras_chain);
    let ras_chks = b_ras10.code[..b_ras10.cold_offset / 4]
        .iter()
        .filter(|&&w| w == 0x9100_03e9)
        .count();
    assert_eq!(
        ras_chks, 2,
        "10-hop unguarded path must reach call_2 and keep 2 RAS guards, got {:08x?}",
        &b_ras10.code[..b_ras10.cold_offset / 4]
    );

    // Final Review Fix #1: `ADC`/`SBB` with live flags falls back to hex-spell plain `LDR`+`DMB`
    // and must NOT populate `proven_mod16` for a following MT `LDAPR` (`add eax, [rdi]`)!
    // adc eax, [rdi]; jc +0; cmp edx, ecx; cmovl edx, ecx; add eax, [rdi]; xor eax, eax; ret
    let adc_add = [
        0x13, 0x07, // adc eax, [rdi] (falls back to hex-spell when CF is live!)
        0x72, 0x00, // jc +0 (makes ADC's CF live -> mask != 0!)
        0x39, 0xca, // cmp edx, ecx
        0x0f, 0x4c, 0xd1, // cmovl edx, ecx
        0x03, 0x07, // add eax, [rdi] (MT LDAPR w -> CAN alignment-fault!)
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_adc = compile_with(mt_cfg, 0x4000, &adc_add);
    assert!(
        !b_adc.flag_recipes.is_empty() || b_adc.code.contains(&0xf818_0209),
        "`adc eax, [rdi]` with live flags must NOT populate proven_mod16 for following MT `add`, got {:08x?}",
        b_adc.code
    );

    // Final Review Fix #2: Multi-predecessor join immediately after `call_1` must load
    // `ras_checked_in[k]` unconditionally so unguarded jumps to `call_2` keep their RAS guard!
    let ras_post_call_join = [
        0x85, 0xc0, // 0x4000: test eax, eax
        0x74, 0x09, // 0x4002: je 0x400d (unguarded path #1 to call_2!)
        0x85, 0xc9, // 0x4004: test ecx, ecx
        0x74, 0x05, // 0x4006: je 0x400d (unguarded path #2 to call_2!)
        0xe8, 0xf3, 0x0f, 0x00, 0x00, // 0x4008: call 0x5000 (call_1 right before call_2!)
        0xe8, 0xee, 0x10, 0x00, 0x00, // 0x400d: call 0x5100 (call_2: multi-pred join!)
        0xc3,
    ];
    let b_ras_join2 = compile_with(mt_cfg, 0x4000, &ras_post_call_join);
    let ras_chks_join2 = b_ras_join2.code[..b_ras_join2.cold_offset / 4]
        .iter()
        .filter(|&&w| w == 0x9100_03e9)
        .count();
    assert_eq!(
        ras_chks_join2, 2,
        "multi-pred join immediately after call_1 must NOT elide call_2's RAS guard, got {:08x?}",
        &b_ras_join2.code[..b_ras_join2.cold_offset / 4]
    );

    // Final Review Fix #3: Pure non-faulting inlined leaf (`InlinedRet::Unchecked { needs_pop: false }`)
    // leaves RSP unchanged and must NOT shift `w_span[RSP]` by +8 (which would falsely shift `[rsp+8]` to `[rsp]`)!
    // 0x4000: mov [rsp+8], eax; call 0x4020; cmp edx, ecx; mov [rsp], edx; xor eax, eax; ret
    // 0x4020: inc r8d; ret
    let mut pure_leaf_buf = [0x90u8; 40];
    let caller_p = [
        0x89, 0x44, 0x24, 0x08, // 0x4000: mov [rsp+8], eax (w_span[RSP] = [8, 12))
        0xe8, 0x17, 0x00, 0x00, 0x00, // 0x4004: call 0x4020 (pure leaf -> needs_pop = false!)
        0x39, 0xca, // 0x4009: cmp edx, ecx
        0x89, 0x14, 0x24, // 0x400b: mov [rsp], edx (unproven `[rsp]` -> MUST stay faulting!)
        0x31, 0xc0, // 0x400e: xor eax, eax
        0xc3, // 0x4010: ret
    ];
    let leaf_p = [
        0x41, 0xff, 0xc0, // 0x4020: inc r8d (pure non-faulting leaf!)
        0xc3, // 0x4023: ret
    ];
    pure_leaf_buf[..caller_p.len()].copy_from_slice(&caller_p);
    pure_leaf_buf[0x20..0x20 + leaf_p.len()].copy_from_slice(&leaf_p);
    let b_pure = compile_with(st_cfg, 0x4000, &pure_leaf_buf);
    assert!(
        b_pure.insn_map.iter().any(|&(_, ip, _)| ip == 0x4020),
        "test setup: pure leaf 0x4020 must be inlined (got insn_map {:x?})",
        b_pure.insn_map
    );
    assert!(
        !b_pure.flag_recipes.is_empty() || b_pure.code.contains(&0xf818_0209),
        "InlinedRet::Unchecked(needs_pop=false) must NOT shift w_span[RSP] by +8 onto `[rsp]`, got {:08x?}",
        b_pure.code
    );
}

#[test]
fn v2_unified_v040_cross_branch_soundness_guards() {
    let strict_cfg = CharmConfig {
        strict_fp_nan: true,
        single_thread: true,
        ..CharmConfig::default()
    };
    let compile_with = |cfg: CharmConfig, base: u64, code: &[u8], ro: bool| {
        v2::compile_trace_dedup(
            base,
            cfg,
            true,
            |va, out| {
                if va >= base && va < base + code.len() as u64 {
                    let off = (va - base) as usize;
                    let n = (code.len() - off).min(out.len());
                    out[..n].copy_from_slice(&code[off..off + n]);
                    n
                } else {
                    0
                }
            },
            |_| false,
            move |_| ro,
            |_| false,
            |_| false,
        )
    };
    // 1. Register-only waiting x87 (`fwait`) and MMX (`paddd mm0, mm1`) can raise #MF
    // without a memory operand, so `InsnMeta::may_fault` MUST preserve preceding live flags!
    // cmp eax, ebx; fwait; xor eax, eax; ret
    let fwait_code = [
        0x39, 0xd8, // cmp eax, ebx
        0x9b, // fwait (waiting x87, no mem operand)
        0x31, 0xc0, // xor eax, eax (kills flags after fwait)
        0xc3, // ret
    ];
    let b_fwait = compile_with(strict_cfg, 0x4000, &fwait_code, false);
    assert!(
        !b_fwait.flag_recipes.is_empty() || b_fwait.code.contains(&0xf818_0209),
        "fwait must be treated as may_fault so cmp flags survive #MF: {:08x?}",
        b_fwait.code
    );

    // cmp eax, ebx; paddd mm0, mm1; xor eax, eax; ret
    let mmx_code = [
        0x39, 0xd8, // cmp eax, ebx
        0x0f, 0xfe, 0xc1, // paddd mm0, mm1 (MMX, no mem operand)
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    let b_mmx = compile_with(strict_cfg, 0x4000, &mmx_code, false);
    assert!(
        !b_mmx.flag_recipes.is_empty() || b_mmx.code.contains(&0xf818_0209),
        "register-only MMX op must be treated as may_fault so cmp flags survive #MF: {:08x?}",
        b_mmx.code
    );

    // 2. RIP-relative RO MMX load must NOT set `ro_safe` (can still raise #MF):
    // cmp eax, ebx; movq mm0, [rip+0x10]; xor eax, eax; ret
    let mmx_ro_code = [
        0x39, 0xd8, // cmp eax, ebx
        0x0f, 0x6f, 0x05, 0x10, 0x00, 0x00, 0x00, // movq mm0, [rip+0x10]
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    let b_mmx_ro = compile_with(strict_cfg, 0x4000, &mmx_ro_code, true);
    assert!(
        !b_mmx_ro.flag_recipes.is_empty() || b_mmx_ro.code.contains(&0xf818_0209),
        "RIP-relative RO MMX load must NOT clear may_fault via ro_safe: {:08x?}",
        b_mmx_ro.code
    );

    // 3a. `ScalarMiss::emit` cold path clobbers `x9` (`T2`, `ea_extra[1]`).
    // Positive control: two indexed loads populate `ea_extra[0]` (`x12`) and `ea_extra[1]` (`x9`),
    // so a third load of the `x9`-cached indexed address reuses `x9` directly (`ldr w*, [x9]`).
    // With strict `addsd xmm0, xmm0` (hot path writes only T0/T1; cold ScalarMiss writes T2=x9),
    // the third load MUST NOT reuse `x9`!
    let ea_cfg = CharmConfig {
        strict_fp_nan: true,
        single_thread: true,
        escape_tso: true,
        ..CharmConfig::default()
    };
    let ea_ctrl = [
        // 3 distinct indexed `[base + idx*4 + 0x10]` loads writing disjoint r8d/r9d/r10d
        // so `ea_cache` (x12), `ea_extra[0]` (x10), AND `ea_extra[1]` (`x9` = rbp + rcx*4) stay live!
        0x44, 0x8b, 0x44, 0x96, 0x10, // 0x4000: mov r8d, [rsi + rdx*4 + 0x10] -> x12
        0x44, 0x8b, 0x4c, 0x9f, 0x10, // 0x4005: mov r9d, [rdi + rbx*4 + 0x10] -> x10 (ea_extra[0])
        0x44, 0x8b, 0x54, 0x8d, 0x10, // 0x400a: mov r10d, [rbp + rcx*4 + 0x10] -> x9  (ea_extra[1])
        0x8b, 0x44, 0x8d, 0x14, // 0x400f: mov eax, [rbp + rcx*4 + 0x14] -> MUST reuse x9 (`ldr w*, [x9, #0x14]`)!
        0xc3, // 0x4013: ret
    ];
    let b_ea_ctrl = compile_with(ea_cfg, 0x4000, &ea_ctrl, false);
    let ctrl_add_off = b_ea_ctrl
        .insn_map
        .iter()
        .find(|&&(_, ip, _)| ip == 0x400f)
        .map(|&(off, _, _)| off as usize / 4)
        .expect("control mov in insn_map");
    let ctrl_ret_off = b_ea_ctrl
        .insn_map
        .iter()
        .find(|&&(_, ip, _)| ip == 0x4013)
        .map(|&(off, _, _)| off as usize / 4)
        .expect("control ret in insn_map");
    assert!(
        b_ea_ctrl.code[ctrl_add_off..ctrl_ret_off]
            .iter()
            .any(|&w| (w & 0xffff_ffe0) == 0xb940_1520),
        "positive control must reuse x9 (`ldr w*, [x9, #0x14]`): {:08x?}",
        &b_ea_ctrl.code[ctrl_add_off..ctrl_ret_off]
    );

    let ea_x9_code = [
        0x44, 0x8b, 0x44, 0x96, 0x10, // 0x4000: mov r8d, [rsi + rdx*4 + 0x10] -> x12
        0x44, 0x8b, 0x4c, 0x9f, 0x10, // 0x4005: mov r9d, [rdi + rbx*4 + 0x10] -> x10
        0x44, 0x8b, 0x54, 0x8d, 0x10, // 0x400a: mov r10d, [rbp + rcx*4 + 0x10] -> x9
        0xf2, 0x0f, 0x58, 0xc0, // 0x400f: addsd xmm0, xmm0 -> strict ScalarMiss writes T2 (`x9`)!
        0x8b, 0x44, 0x8d, 0x14, // 0x4013: mov eax, [rbp + rcx*4 + 0x14] -> MUST NOT reuse x9!
        0xc3, // 0x4017: ret
    ];
    let b_ea = compile_with(ea_cfg, 0x4000, &ea_x9_code, false);
    let add_off = b_ea
        .insn_map
        .iter()
        .find(|&&(_, ip, _)| ip == 0x4013)
        .map(|&(off, _, _)| off as usize / 4)
        .expect("mov eax, [rbp+rcx*4+0x14] in insn_map");
    let ret_off = b_ea
        .insn_map
        .iter()
        .find(|&&(_, ip, _)| ip == 0x4017)
        .map(|&(off, _, _)| off as usize / 4)
        .expect("ret in insn_map");
    let add_words = &b_ea.code[add_off..ret_off];
    assert!(
        !add_words.iter().any(|&w| (w & 0xffff_ffe0) == 0xb940_1520),
        "mov eax, [rbp+rcx*4+0x14] after strict addsd xmm0,xmm0 must NOT reuse clobbered x9: {:08x?}",
        add_words
    );

    // 3b. `x87::scalar_pair` cold path writes `T3` (`x10`, `mem_cache` forwarding).
    // Positive control (with `escape_tso: true` and `xor edx, edx` killing flags so `mask == 0`):
    // `add [rsp+8], eax; xor edx, edx; mov ecx, [rsp+8]; ret` forwards from `x10` (`mov w1, w10` = 0x2a0a_03e1).
    let t3_ctrl = [
        0x01, 0x44, 0x24, 0x08, // add [rsp+8], eax (mask == 0 -> populates mem_cache T3 = x10)
        0x31, 0xd2, // xor edx, edx (kills flags from add!)
        0x8b, 0x4c, 0x24, 0x08, // mov ecx, [rsp+8] -> positive control: MUST forward `mov w1, w10`!
        0xc3,
    ];
    let b_t3_ctrl = compile_with(ea_cfg, 0x4000, &t3_ctrl, false);
    let ctrl_mov_off = b_t3_ctrl
        .insn_map
        .iter()
        .find(|&&(_, ip, _)| ip == 0x4006)
        .map(|&(off, _, _)| off as usize / 4)
        .expect("t3 control mov in insn_map");
    let ctrl_t3_ret_off = b_t3_ctrl
        .insn_map
        .iter()
        .find(|&&(_, ip, _)| ip == 0x400a)
        .map(|&(off, _, _)| off as usize / 4)
        .expect("t3 control ret in insn_map");
    assert!(
        b_t3_ctrl.code[ctrl_mov_off..ctrl_t3_ret_off].contains(&0x2a0a_03e0),
        "positive control must forward T3 (`mov w0, w10` = 0x2a0a_03e0): {:08x?}",
        &b_t3_ctrl.code[ctrl_mov_off..ctrl_t3_ret_off]
    );

    let t3_code = [
        0x01, 0x44, 0x24, 0x08, // add [rsp+8], eax (populates mem_cache T3 = x10)
        0x31, 0xd2, // xor edx, edx (kills flags from add!)
        0xf2, 0x0f, 0x58, 0xc1, // addsd xmm0, xmm1 (scalar_pair -> cold path writes x10!)
        0xf2, 0x0f, 0x58, 0xc2, // addsd xmm0, xmm2
        0x8b, 0x4c, 0x24, 0x08, // mov ecx, [rsp+8] -> MUST reload from [x15, #8], NOT mov w0, w10!
        0xc3,
    ];
    let b_t3 = compile_with(ea_cfg, 0x4000, &t3_code, false);
    let mov_off = b_t3
        .insn_map
        .iter()
        .find(|&&(_, ip, _)| ip == 0x400e)
        .map(|&(off, _, _)| off as usize / 4)
        .expect("mov ecx, [rsp+8] in insn_map");
    let t3_ret_off = b_t3
        .insn_map
        .iter()
        .find(|&&(_, ip, _)| ip == 0x4012)
        .map(|&(off, _, _)| off as usize / 4)
        .expect("ret in insn_map");
    let mov_words = &b_t3.code[mov_off..t3_ret_off];
    assert!(
        !mov_words.contains(&0x2a0a_03e0),
        "mov ecx, [rsp+8] after scalar_pair must NOT reuse clobbered x10 (T3): {:08x?}",
        mov_words
    );
}

#[test]
fn v2_wave10_atomics_switches_and_escape() {
    let mut mt_cfg = CharmConfig::default();
    mt_cfg.dead_flags = true;
    mt_cfg.reg_pinning = true;
    mt_cfg.trace_fusion = true;
    mt_cfg.has_lrcpc = true;
    mt_cfg.has_lse = true;
    mt_cfg.single_thread = false;
    mt_cfg.escape_tso = true;
    mt_cfg.max_trace_blocks = 12;
    mt_cfg.max_trace_insns = 96;
    mt_cfg.img_anchor = 0x140a0_0000;

    let mut st_cfg = mt_cfg;
    st_cfg.single_thread = true;

    let mut no_lse_cfg = mt_cfg;
    no_lse_cfg.has_lse = false;

    let compile_with = |cfg: CharmConfig, base: u64, code: &[u8], ro: bool| {
        v2::compile_trace_dedup(
            base,
            cfg,
            true,
            |va, out| {
                if va >= base && va < base + code.len() as u64 {
                    let off = (va - base) as usize;
                    let n = (code.len() - off).min(out.len());
                    out[..n].copy_from_slice(&code[off..off + n]);
                    n
                } else {
                    0
                }
            },
            |_| false,
            move |_| ro,
            |_| false,
            |_| false,
        )
    };

    // 1. `LOCK INC` inline `OVR_CF_ONLY` (eliminates `BLR hex_v2_flush_flags`) + tight 64/32-bit
    // `LOCK CMPXCHG` + 8/16-bit LSE (`casalb`/`swpalb`/`ldaddalh`/`ldaddalb`) + `has_lse=false` fallback
    // + 32/64-bit `LOCK BTS/BTR/BTC [mem], imm8`.
    // 1a. `cmp edx, ecx; je ext; lock inc qword [rdi]; jne ext; ret` (cur_nzcv live at LOCK INC,
    //     external `jne` requires live CF preserved via inline `OVR_CF_ONLY`!):
    let lock_inc_cf = [
        0x39, 0xca, // cmp edx, ecx (sets cur_nzcv via je!)
        0x0f, 0x84, 0xf8, 0x4f, 0x00, 0x00, // je 0x140009000
        0xf0, 0x48, 0xff, 0x07, // lock inc qword [rdi]
        0x0f, 0x85, 0xec, 0x4f, 0x00, 0x00, // jne 0x140009000
        0xc3,
    ];
    let b_linc = compile_with(mt_cfg, 0x14000_4000, &lock_inc_cf, false);
    assert!(
        b_linc.code.iter().any(|&w| (w & 0xffff_ffff) == 0xf8e7_0346), // ldaddal x7, x6, [x26]
        "LOCK INC qword [rdi] must emit ldaddal x7, x6, [x26], got {:08x?}",
        b_linc.code
    );
    assert!(
        !b_linc.code[..b_linc.cold_offset / 4].contains(&0xd63f_0140), // blr x10 (hex_v2_flush_flags)
        "LOCK INC with live cur_nzcv CF must inline OVR_CF_ONLY without BLR hex_v2_flush_flags, got {:08x?}",
        b_linc.code
    );
    assert!(
        b_linc.code.contains(&0xf2f8_0009), // movk x9, #0xc000, lsl #48 (OVR_CF_ONLY)
        "LOCK INC inline OVR_CF_ONLY must set bits [63:62] in lazy_op, got {:08x?}",
        b_linc.code
    );

    // 1b. 64-bit `LOCK CMPXCHG [rdi], rcx` with dead flags (followed by `jne +0; xor eax, eax; ret`):
    let cmpx64 = [
        0xf0, 0x48, 0x0f, 0xb1, 0x0f, // lock cmpxchg [rdi], rcx
        0x75, 0x00, // jne +0 (consumes NZCV only -> mask == 0!)
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_cx64 = compile_with(mt_cfg, 0x14000_4000, &cmpx64, false);
    assert!(
        b_cx64.code.contains(&0xc8e6_ff40), // casal x6, x0, [x26]
        "64-bit LOCK CMPXCHG must emit casal x6, x0, [x26], got {:08x?}",
        b_cx64.code
    );
    assert!(
        !b_cx64.code.contains(&0xaa08_03e7), // mov x7, x8 (unnecessary when mask == 0)
        "64-bit LOCK CMPXCHG with mask == 0 must omit `mov x7, x8`, got {:08x?}",
        b_cx64.code
    );
    assert!(
        b_cx64.code.contains(&0xaa06_03e8), // mov x8, x6 (replaces csel!)
        "64-bit LOCK CMPXCHG must emit `mov x8, x6` instead of csel, got {:08x?}",
        b_cx64.code
    );

    // 1c. 32-bit `LOCK CMPXCHG [rdi], ecx` with dead flags: no `mov w7, w8` and no `mov w9, w6`:
    let cmpx32 = [
        0xf0, 0x0f, 0xb1, 0x0f, // lock cmpxchg [rdi], ecx
        0x75, 0x00, // jne +0
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_cx32 = compile_with(mt_cfg, 0x14000_4000, &cmpx32, false);
    assert!(
        b_cx32.code.contains(&0x88e6_ff40), // casal w6, w0, [x26]
        "32-bit LOCK CMPXCHG must emit casal w6, w0, [x26], got {:08x?}",
        b_cx32.code
    );
    assert!(
        !b_cx32.code.contains(&0x2a08_03e7) && !b_cx32.code.contains(&0x2a06_03e9),
        "32-bit LOCK CMPXCHG with mask == 0 must omit `mov w7, w8` and `mov w9, w6`, got {:08x?}",
        b_cx32.code
    );

    // 1d. 8-bit & 16-bit LSE atomics (`casalb`, `swpalb`, `ldaddalh`, `ldaddalb`) + `has_lse=false` fallback!
    let lse_8_16 = [
        0xf0, 0x0f, 0xb0, 0x0f, // lock cmpxchg byte [rdi], cl
        0x86, 0x07, // xchg byte [rdi], al
        0xf0, 0x66, 0x0f, 0xc1, 0x0f, // lock xadd word [rdi], cx
        0xf0, 0xfe, 0x07, // lock inc byte [rdi]
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_lse8 = compile_with(mt_cfg, 0x14000_4000, &lse_8_16, false);
    assert!(
        b_lse8.code.iter().any(|&w| (w & 0xfffe_03e0) == 0x08e6_0340), // casalb w6, w*, [x26]
        "8-bit LOCK CMPXCHG with has_lse=true must emit casalb, got {:08x?}",
        b_lse8.code
    );
    assert!(
        b_lse8.code.iter().any(|&w| (w & 0xffe0_ffff) == 0x38e0_8346), // swpalb w*, w6, [x26]
        "8-bit XCHG [mem], reg with has_lse=true must emit swpalb, got {:08x?}",
        b_lse8.code
    );
    assert!(
        b_lse8.code.contains(&0x78e7_0346), // ldaddalh w7, w6, [x26]
        "16-bit LOCK XADD with has_lse=true must emit ldaddalh, got {:08x?}",
        b_lse8.code
    );
    assert!(
        b_lse8.code.contains(&0x38e7_0346), // ldaddalb w7, w6, [x26]
        "8-bit LOCK INC with has_lse=true must emit ldaddalb, got {:08x?}",
        b_lse8.code
    );
    // `has_lse=false` MUST NOT emit any LSE `casal*`/`ldaddal*`/`swpal*` instructions (must use LL/SC):
    let b_nolse8 = compile_with(no_lse_cfg, 0x14000_4000, &lse_8_16, false);
    assert!(
        !b_nolse8.code.iter().any(|&w| (w & 0x3fa0_7c00) == 0x08a0_7c00
            || (w & 0x3f20_0c00) == 0x3820_0000),
        "has_lse=false must NOT emit LSE instructions, got {:08x?}",
        b_nolse8.code
    );
    assert!(
        b_nolse8.code.iter().any(|&w| (w & 0x3fff_fc00) == 0x085f_fc00), // ldaxrb/h/w/x
        "has_lse=false must fall back to LL/SC ldaxr*, got {:08x?}",
        b_nolse8.code
    );

    // 1e. 32/64-bit `LOCK BTS/BTR/BTC [rdi], imm8` -> `ldsetal`/`ldclral`/`ldeoral` + `ubfx` + `subs`:
    let lock_bt = [
        0xf0, 0x0f, 0xba, 0x2f, 0x03, // lock bts dword [rdi], 3
        0x72, 0x00, // jc +0
        0xf0, 0x48, 0x0f, 0xba, 0x37, 0x05, // lock btr qword [rdi], 5
        0x72, 0x00, // jc +0
        0xf0, 0x0f, 0xba, 0x3f, 0x01, // lock btc dword [rdi], 1
        0x72, 0x00, // jc +0
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_lbt = compile_with(mt_cfg, 0x14000_4000, &lock_bt, false);
    assert!(
        b_lbt.code.contains(&0xb8e7_3346) // ldsetal w7, w6, [x26]
            && b_lbt.code.contains(&0xf8e7_1346) // ldclral x7, x6, [x26]
            && b_lbt.code.contains(&0xb8e7_2346), // ldeoral w7, w6, [x26]
        "LOCK BTS/BTR/BTC must emit ldsetal/ldclral/ldeoral, got {:08x?}",
        b_lbt.code
    );
    let b_lbt_nolse = compile_with(no_lse_cfg, 0x14000_4000, &lock_bt, false);
    assert!(
        !b_lbt_nolse.code.contains(&0xb8e7_3346)
            && !b_lbt_nolse.code.contains(&0xf8e7_1346)
            && !b_lbt_nolse.code.contains(&0xb8e7_2346),
        "has_lse=false must NOT emit ldsetal/ldclral/ldeoral, got {:08x?}",
        b_lbt_nolse.code
    );

    // 2. Multi-byte `NOP` (`0F 1F`) non-faulting + RIP-relative same-page proof + Loop-Invariant `EA`
    // backedge reuse (`mt_lock_worker` exact loop pattern) + negative controls!
    let lock_worker = [
        0x81, 0xfb, 0x64, 0x00, 0x00, 0x00, // 0x4000: cmp ebx, 100
        0x74, 0x29, // 0x4006: je 0x4031 (exit)
        0xf0, 0x48, 0xff, 0x05, 0xf0, 0x0f, 0x00, 0x00, // 0x4008: lock inc qword [0x140005000]
        0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00, // 0x4010: nop word ptr [rax+rax*1+0]
        0x48, 0x8b, 0x05, 0xeb, 0x0f, 0x00, 0x00, // 0x4016: mov rax, [0x140005008] (same 4KiB page!)
        0x48, 0x8d, 0x48, 0x01, // 0x401d: lea rcx, [rax+1]
        0xf0, 0x48, 0x0f, 0xb1, 0x0d, 0xde, 0x0f, 0x00, 0x00, // 0x4021: lock cmpxchg [0x140005008], rcx
        0x75, 0xea, // 0x402a: jne 0x4016 (CAS retry loop!)
        0x83, 0xc3, 0x01, // 0x402c: add ebx, 1
        0xeb, 0xcf, // 0x402f: jmp 0x4000
        0x31, 0xc0, // 0x4031: xor eax, eax
        0xc3, // 0x4033: ret
    ];
    let b_lw = compile_with(mt_cfg, 0x14000_4000, &lock_worker, false);
    let lw_hot = &b_lw.code[..b_lw.cold_offset / 4];
    assert!(
        !lw_hot.contains(&0xd63f_0140) && !lw_hot.contains(&0xf818_0209),
        "mt_lock_worker hot loop must have ZERO BLR hex_v2_flush_flags and ZERO lazy-flag stores, got {:08x?}",
        lw_hot
    );
    // Verify Loop-Invariant `EA` backedge reuse: `b.ne` must jump directly to `ldapr x8, [x12]`
    // (`0xf8bf_c188`), skipping `sub/add x12`!
    let bne_pos = lw_hot
        .iter()
        .position(|&w| (w & 0xff00_001f) == 0x5400_0001 && ((w as i32) << 8 >> 13) < 0)
        .expect("backedge b.ne in CAS spin loop");
    let bne_rel = ((lw_hot[bne_pos] as i32) << 8) >> 13;
    let bne_tgt = (bne_pos as isize + bne_rel as isize) as usize;
    assert_eq!(
        lw_hot[bne_tgt], 0xf8bf_c188,
        "CAS retry b.ne must jump directly to `ldapr x8, [x12]` (skipping x12 materialization), landed on {:08x} in {:08x?}",
        lw_hot[bne_tgt], lw_hot
    );

    // 2b. Negative control: unaligned RIP-relative access (`0x140005003`, sz=8) & cross-4KiB-page
    // (`0x140005ffc`, sz=8) MUST NOT be marked non-faulting (must keep flag recipe or lazy store)!
    let rip_unaligned = [
        0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, // 0x4000: mov rax, [0x140005000] (proves page 0x140005)
        0x39, 0xca, // 0x4007: cmp edx, ecx
        0x48, 0x8b, 0x05, 0xf1, 0x0f, 0x00, 0x00, // 0x4009: mov rax, [0x140005001] (UNALIGNED!)
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_rip_u = compile_with(mt_cfg, 0x14000_4000, &rip_unaligned, false);
    assert!(
        !b_rip_u.flag_recipes.is_empty() || b_rip_u.code.contains(&0xf818_0209),
        "unaligned RIP-relative load MUST stay faulting and preserve cmp flags, got {:08x?}",
        b_rip_u.code
    );
    let rip_cross_page = [
        0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, // 0x4000: mov rax, [0x140005000] (proves page 0x140005)
        0x39, 0xca, // 0x4007: cmp edx, ecx
        0x48, 0x8b, 0x05, 0xec, 0x1f, 0x00, 0x00, // 0x4009: mov rax, [0x140005ffc] (crosses 4KiB page!)
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_rip_cp = compile_with(mt_cfg, 0x14000_4000, &rip_cross_page, false);
    assert!(
        !b_rip_cp.flag_recipes.is_empty() || b_rip_cp.code.contains(&0xf818_0209),
        "cross-4KiB-page RIP-relative load MUST stay faulting, got {:08x?}",
        b_rip_cp.code
    );

    // 3. Verified Read-Only Jump-Table Switch Dispatch (`RoSwitchTable`):
    // 3a. Positive (MSVC pattern: `cmp r8d, 3; ja default; lea rcx, [rip+base]; movsxd r9, r8d;
    //     mov r10d, [rcx+r9*4+0x40]; add r10, rcx; jmp r10`), with RO table at `base + 0x40`!
    let sw_base = 0x14000_4000u64;
    let mut msvc_sw = alloc::vec![0x90u8; 0x100];
    let msvc_code = [
        0x41, 0x83, 0xf8, 0x03, // 0x4000: cmp r8d, 3
        0x77, 0x24, // 0x4004: ja 0x402a (default)
        0x48, 0x8d, 0x0d, 0xf3, 0xff, 0xff, 0xff, // 0x4006: lea rcx, [0x140004000]
        0x4d, 0x63, 0xc8, // 0x400d: movsxd r9, r8d
        0x46, 0x8b, 0x54, 0x89, 0x40, // 0x4010: mov r10d, [rcx+r9*4+0x40]
        0x49, 0x01, 0xca, // 0x4015: add r10, rcx
        0x41, 0xff, 0xe2, // 0x4018: jmp r10
    ];
    msvc_sw[..msvc_code.len()].copy_from_slice(&msvc_code);
    // Default block at +0x2a (`xor eax, eax; ret`):
    msvc_sw[0x2a..0x2d].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    // 4-entry RO jump table at +0x40 pointing to cases at +0x60, +0x70, +0x80, +0x90:
    for (ci, off) in [0x60u32, 0x70, 0x80, 0x90].iter().enumerate() {
        msvc_sw[0x40 + ci * 4..0x44 + ci * 4].copy_from_slice(&off.to_le_bytes());
        // Each case starts with `xor eax, eax; ret` (kills all flags -> exit_flags == 0!):
        msvc_sw[*off as usize..*off as usize + 3].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    }
    let b_sw_msvc = compile_with(mt_cfg, sw_base, &msvc_sw, true);
    let sw_hot = &b_sw_msvc.code[..b_sw_msvc.cold_offset / 4];
    assert!(
        sw_hot.contains(&0x1000_006c) && sw_hot.contains(&0xd61f_0180),
        "RO MSVC switch must emit `adr x12, .+12` + `br x12`, got {:08x?}",
        sw_hot
    );
    assert!(
        !sw_hot.contains(&0xf818_0209),
        "RO MSVC switch where all cases kill flags must emit ZERO lazy-flag stores, got {:08x?}",
        sw_hot
    );
    assert!(
        b_sw_msvc
            .guest_ranges
            .iter()
            .any(|&(va, len)| va == sw_base + 0x40 && len == 16),
        "RO switch must record jump table in guest_ranges for SMC protection, got {:x?}",
        b_sw_msvc.guest_ranges
    );
    for target in [0x60u64, 0x70, 0x80, 0x90] {
        assert!(
            b_sw_msvc
                .link_sites
                .iter()
                .any(|ls| ls.target_rip == sw_base + target && !ls.is_call),
            "RO switch must create LinkSite for target {:#x}, got {:x?}",
            sw_base + target,
            b_sw_msvc.link_sites
        );
    }
    assert!(
        !b_sw_msvc
            .alt_entries
            .iter()
            .any(|&(ip, _, _)| ip > sw_base && ip <= sw_base + 0x18),
        "RO switch must suppress alt_entries inside (anchor..=jmp), got {:x?}",
        b_sw_msvc.alt_entries
    );

    // 3b. Positive (Clang pattern: `and r8d, 3; lea r9, [rip+base]; movsxd r8, [r9+r8*4+0x2000];
    //     add r8, r9; jmp r8`) — exercises `dst_reg == idx_reg` AND large displacement (`0x2000`)
    //     proving `mem_addr` runs BEFORE saving `w_idx` into `w7` (`T1`)!
    let mut clang_sw = alloc::vec![0x90u8; 0x2080];
    let clang_code = [
        0x41, 0x83, 0xe0, 0x03, // 0x4000: and r8d, 3
        0x4c, 0x8d, 0x0d, 0xf5, 0xff, 0xff, 0xff, // 0x4004: lea r9, [0x140004000]
        0x4f, 0x63, 0x84, 0x81, 0x00, 0x20, 0x00, 0x00, // 0x400b: movsxd r8, [r9+r8*4+0x2000]
        0x4d, 0x01, 0xc8, // 0x4013: add r8, r9
        0x41, 0xff, 0xe0, // 0x4016: jmp r8
    ];
    clang_sw[..clang_code.len()].copy_from_slice(&clang_code);
    for (ci, off) in [0x40i32, 0x50, 0x60, 0x70].iter().enumerate() {
        clang_sw[0x2000 + ci * 4..0x2004 + ci * 4].copy_from_slice(&off.to_le_bytes());
        clang_sw[*off as usize..*off as usize + 3].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    }
    let b_sw_clang = compile_with(mt_cfg, sw_base, &clang_sw, true);
    let cl_hot = &b_sw_clang.code[..b_sw_clang.cold_offset / 4];
    let mov_w7_pos = cl_hot
        .iter()
        .position(|&w| w == 0x2a02_03e7) // mov w7, w2 (R8 -> x2)
        .expect("dst==idx switch must save w_idx in w7");
    let ldrsw_pos = cl_hot
        .iter()
        .position(|&w| (w & 0xffc0_001f) == 0xb980_0002 || (w & 0xffe0_0c1f) == 0xb880_0002 || (w & 0xffe0_0c1f) == 0xb8a0_0802)
        .expect("ldrsw x2, [...] in Clang switch");
    assert!(
        mov_w7_pos + 1 == ldrsw_pos,
        "mov w7, w2 must be emitted AFTER large-disp mem_addr and right BEFORE ldrsw, got {:08x?}",
        cl_hot
    );
    assert!(
        cl_hot.contains(&0x8b27_498c) && cl_hot.contains(&0x1000_006c),
        "dst==idx Clang switch must dispatch via `add x12, x12, w7, uxtw #2`, got {:08x?}",
        cl_hot
    );

    // 3c. Negative controls for `RoSwitchTable`: non-RO memory AND `n_cases > 32` MUST NOT emit `adr x12, .+12`!
    let b_sw_nonro = compile_with(mt_cfg, sw_base, &msvc_sw, false);
    assert!(
        !b_sw_nonro.code.contains(&0x1000_006c),
        "non-RO jump table must NOT use RoSwitchTable dispatch, got {:08x?}",
        b_sw_nonro.code
    );
    let mut big_sw = msvc_sw.clone();
    big_sw[3] = 40; // `cmp r8d, 40` -> 41 cases (> 32)
    let b_sw_big = compile_with(mt_cfg, sw_base, &big_sw, true);
    assert!(
        !b_sw_big.code.contains(&0x1000_006c),
        "n_cases > 32 must NOT use RoSwitchTable dispatch, got {:08x?}",
        b_sw_big.code
    );

    // 4. `rsp_pub_escaped` (thread-publication escape) positive & negative controls:
    // 4a. Positive: `lea rdx, [rsp+0x20]; movdqu [rsp+0x20], xmm0; call ext; mov [rsp+0x20], eax; ret`
    //     Pre-call `movdqu [rsp+0x20], xmm0` has NO `dmb ishst` (`0xd503_3abf`), while post-call
    //     `mov [rsp+0x20], eax` MUST emit `stlr` (because `rdx` crossed `call`)!
    let pub_ok = [
        0x48, 0x8d, 0x54, 0x24, 0x20, // lea rdx, [rsp+0x20]
        0xf3, 0x0f, 0x7f, 0x44, 0x24, 0x20, // movdqu [rsp+0x20], xmm0 (still thread-private!)
        0xe8, 0x00, 0x10, 0x00, 0x00, // call +0x1000 (publishes rdx!)
        0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20], eax (post-call -> MUST use STLR!)
        0xc3,
    ];
    let b_pub_ok = compile_with(mt_cfg, 0x14000_4000, &pub_ok, false);
    let pub_hot = &b_pub_ok.code[..b_pub_ok.cold_offset / 4];
    assert!(
        !pub_hot.contains(&0xd503_3abf), // DMB ISHST
        "pre-call movdqu [rsp+0x20] after lea rdx, [rsp+0x20] must omit DMB ISHST, got {:08x?}",
        pub_hot
    );
    assert!(
        pub_hot.iter().any(|&w| (w & 0x3fff_fc00) == 0x089f_fc00), // stlr
        "post-call mov [rsp+0x20], eax must emit STLR after rdx crossed call, got {:08x?}",
        pub_hot
    );

    // 4b. Negative controls: storing `rdx` to memory, `push rdx`, `movq xmm0, rdx`, and partial
    // `mov dl, 0; call ext` MUST all mark subsequent `[rsp+0x20]` writes as `STLR`!
    let pub_neg_cases: [(&str, &[u8]); 4] = [
        (
            "store alias to [rdi]",
            &[
                0x48, 0x8d, 0x54, 0x24, 0x20, // lea rdx, [rsp+0x20]
                0x48, 0x89, 0x17, // mov [rdi], rdx
                0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20], eax
                0xc3,
            ],
        ),
        (
            "push alias",
            &[
                0x48, 0x8d, 0x54, 0x24, 0x20, // lea rdx, [rsp+0x20]
                0x52, // push rdx
                0x89, 0x44, 0x24, 0x28, // mov [rsp+0x28], eax
                0xc3,
            ],
        ),
        (
            "smuggle alias into XMM",
            &[
                0x48, 0x8d, 0x54, 0x24, 0x20, // lea rdx, [rsp+0x20]
                0x66, 0x48, 0x0f, 0x6e, 0xc2, // movq xmm0, rdx
                0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20], eax
                0xc3,
            ],
        ),
        (
            "partial-reg write must not clear alias before call",
            &[
                0x48, 0x8d, 0x54, 0x24, 0x20, // lea rdx, [rsp+0x20]
                0xb2, 0x00, // mov dl, 0 (upper 56 bits still hold stack ptr!)
                0xe8, 0x00, 0x10, 0x00, 0x00, // call +0x1000
                0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20], eax
                0xc3,
            ],
        ),
    ];
    for (name, bytes) in pub_neg_cases {
        let b = compile_with(mt_cfg, 0x14000_4000, bytes, false);
        let hot = &b.code[..b.cold_offset / 4];
        assert!(
            hot.iter().any(|&w| (w & 0x3fff_fc00) == 0x089f_fc00),
            "rsp_pub_escaped negative case '{name}' MUST emit STLR for [rsp+disp], got {:08x?}",
            hot
        );
    }

    // 4c. Intra-thread alias safety in `MemValCache` MUST still use strict `rsp_escaped`:
    // `mov [rsp+0x10], eax; lea rcx, [rsp+0x10]; mov [rcx], ebx; add edx, [rsp+0x10]; ret`
    // MUST reload `[rsp+0x10]` instead of forwarding stale `eax`!
    let mem_alias = [
        0x89, 0x44, 0x24, 0x10, // mov [rsp+0x10], eax
        0x48, 0x8d, 0x4c, 0x24, 0x10, // lea rcx, [rsp+0x10]
        0x89, 0x19, // mov [rcx], ebx
        0x03, 0x54, 0x24, 0x10, // add edx, [rsp+0x10]
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_ma = compile_with(st_cfg, 0x14000_4000, &mem_alias, false);
    assert!(
        b_ma.code.iter().any(|&w| (w & 0xffff_ffe0) == 0xb940_11e0), // ldr w*, [x15, #0x10]
        "MemValCache must keep strict rsp_escaped and reload [rsp+0x10] after [rcx] write, got {:08x?}",
        b_ma.code
    );

    // 5. `emit_const_anchor` 1-word page-aligned + `EaCache::Const` delta reuse + low-8/16-bit `zext`:
    // 5a. `lea r14, [0x140000000]` with `img_anchor = 0x140a00000` -> 1-word `sub x21, x11, #2560, lsl #12`!
    let lea_base = [
        0x4c, 0x8d, 0x35, 0xf9, 0xbf, 0xff, 0xff, // 0x140004000: lea r14, [0x140000000]
        0xc3,
    ];
    let b_lea = compile_with(st_cfg, 0x14000_4000, &lea_base, false);
    assert!(
        b_lea.code.contains(&0xd168_0175), // sub x21, x11, #0xa00, lsl #12
        "page-aligned `lea r14, [0x140000000]` must emit 1-word `sub x21, x11, #0xa00, lsl #12`, got {:08x?}",
        b_lea.code
    );
    // 5b. `EaCache::Const` delta reuse: consecutive RIP-relative loads 4 bytes apart reuse `x12`!
    let rip_pair = [
        0x8b, 0x0d, 0xfa, 0x0f, 0x00, 0x00, // 0x140004000: mov ecx, [0x140005000]
        0x8b, 0x15, 0xf8, 0x0f, 0x00, 0x00, // 0x140004006: mov edx, [0x140005004]
        0xc3,
    ];
    let b_rp = compile_with(st_cfg, 0x14000_4000, &rip_pair, false);
    assert!(
        b_rp.code.contains(&0xb940_0581), // ldr w1, [x12, #4]
        "consecutive RIP-relative loads must reuse EaCache::Const (`ldr w1, [x12, #4]`), got {:08x?}",
        b_rp.code
    );
    // 5c. Low-8-bit `zext` preservation across `inc r8b`:
    // `movzx r8d, byte [rcx]; inc r8b; cmp r8b, dl; jb +0; xor eax, eax; ret`
    let zext8 = [
        0x44, 0x0f, 0xb6, 0x01, // movzx r8d, byte [rcx]
        0x41, 0xfe, 0xc0, // inc r8b (preserves zext[R8] == 8!)
        0x41, 0x38, 0xd0, // cmp r8b, dl (no `ubfx x6, x2, #0, #8`!)
        0x72, 0x00, // jb +0
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_z8 = compile_with(st_cfg, 0x14000_4000, &zext8, false);
    assert!(
        !b_z8.code.contains(&0xd340_1c46), // ubfx x6, x2, #0, #8
        "low-8-bit `inc r8b` after `movzx` must preserve zext[R8]=8 and omit `ubfx x6, x2, #0, #8`, got {:08x?}",
        b_z8.code
    );
}

#[test]
fn v2_wave10_review_regression_guards() {
    let mut mt_cfg = CharmConfig::default();
    mt_cfg.dead_flags = true;
    mt_cfg.reg_pinning = true;
    mt_cfg.trace_fusion = true;
    mt_cfg.has_lrcpc = true;
    mt_cfg.has_lse = true;
    mt_cfg.single_thread = false;
    mt_cfg.escape_tso = true;
    mt_cfg.max_trace_blocks = 12;
    mt_cfg.max_trace_insns = 96;
    mt_cfg.img_anchor = 0x140a0_0000;

    let mut st_cfg = mt_cfg;
    st_cfg.single_thread = true;

    let compile_with = |cfg: CharmConfig, base: u64, code: &[u8]| {
        v2::compile_trace_dedup(
            base,
            cfg,
            true,
            |va, out| {
                if va >= base && va < base + code.len() as u64 {
                    let off = (va - base) as usize;
                    let n = (code.len() - off).min(out.len());
                    out[..n].copy_from_slice(&code[off..off + n]);
                    n
                } else {
                    0
                }
            },
            |_| false,
            |_| false,
            |_| false,
            |_| false,
        )
    };

    // CRITICAL-1: `addr_to_reg` must shift by `w.trailing_zeros() - 3` (NOT hardcoded 3!)
    // when `!force_base` (`st_cfg` / `!has_lrcpc`) produces `Addr::Reg { scaled: true }`.
    // 1a. `lock add word ptr [rbx+rcx*2], ax` (w=16 -> `add x12, x27, x0, lsl #1` = 0x8b00076c!)
    let add16_idx = [
        0xf0, 0x66, 0x01, 0x04, 0x4b, // lock add word ptr [rbx+rcx*2], ax
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_add16 = compile_with(st_cfg, 0x14000_4000, &add16_idx);
    assert!(
        b_add16.code.contains(&0x8b00_076c) && !b_add16.code.contains(&0x8b00_0f6c),
        "16-bit lock add [rbx+rcx*2] must emit `lsl #1` (0x8b00076c), not `lsl #3`, got {:08x?}",
        b_add16.code
    );
    // 1b. `xchg word ptr [rbx+rcx*2], ax` (w=16 -> `lsl #1`!)
    let xchg16_idx = [
        0x66, 0x87, 0x04, 0x4b, // xchg word ptr [rbx+rcx*2], ax
        0xc3,
    ];
    let b_xchg16 = compile_with(st_cfg, 0x14000_4000, &xchg16_idx);
    assert!(
        b_xchg16.code.contains(&0x8b00_076c) && !b_xchg16.code.contains(&0x8b00_0f6c),
        "16-bit xchg [rbx+rcx*2] must emit `lsl #1` (0x8b00076c), not `lsl #3`, got {:08x?}",
        b_xchg16.code
    );
    // 1c. `lock bts dword ptr [rbx+rcx*4], 3` (w=32 -> `add x12, x27, x0, lsl #2` = 0x8b000b6c!)
    let bts32_idx = [
        0xf0, 0x0f, 0xba, 0x2c, 0x8b, 0x03, // lock bts dword ptr [rbx+rcx*4], 3
        0x31, 0xc0, // xor eax, eax
        0xc3,
    ];
    let b_bts32 = compile_with(st_cfg, 0x14000_4000, &bts32_idx);
    assert!(
        b_bts32.code.contains(&0x8b00_0b6c) && !b_bts32.code.contains(&0x8b00_0f6c),
        "32-bit lock bts [rbx+rcx*4] must emit `lsl #2` (0x8b000b6c), not `lsl #3`, got {:08x?}",
        b_bts32.code
    );
    // Positive control: `lock add qword ptr [rbx+rcx*8], rax` (w=64 -> `lsl #3` = 0x8b000f6c!)
    let add64_idx = [
        0xf0, 0x48, 0x01, 0x04, 0xcb, // lock add qword ptr [rbx+rcx*8], rax
        0x31, 0xc0,
        0xc3,
    ];
    let b_add64 = compile_with(st_cfg, 0x14000_4000, &add64_idx);
    assert!(
        b_add64.code.contains(&0x8b00_0f6c),
        "64-bit lock add [rbx+rcx*8] must emit `lsl #3` (0x8b000f6c), got {:08x?}",
        b_add64.code
    );

    // CRITICAL-2: Stale `ctx.ea` must NOT be reused after `emit_flush_lazy` clobbers `x12`!
    // `mov rax, [0x140005000]; cmp edx, ecx; lock inc qword [0x140005000]; jc 0x140009000; ret`
    let flush_ea_lock = [
        0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, // 0x4000: mov rax, [0x140005000] (sets EaCache::Const)
        0x39, 0xca, // 0x4007: cmp edx, ecx (lazy flags only, cur_nzcv == None)
        0xf0, 0x48, 0xff, 0x05, 0xef, 0x0f, 0x00, 0x00, // 0x4009: lock inc qword [0x140005000]
        0x0f, 0x82, 0xe9, 0x4f, 0x00, 0x00, // 0x4011: jc 0x140009000
        0xc3,
    ];
    let b_fea = compile_with(st_cfg, 0x14000_4000, &flush_ea_lock);
    let hot_fea = &b_fea.code[..b_fea.cold_offset / 4];
    let blr_pos = hot_fea
        .iter()
        .position(|&w| w == 0xd63f_0140)
        .expect("lock inc with non-inlinable CF must emit blr x10 flush");
    let ldadd_pos = hot_fea
        .iter()
        .position(|&w| w == 0xf8e7_0186) // ldaddal x7, x6, [x12]
        .expect("lock inc must emit ldaddal x7, x6, [x12]");
    assert!(
        ldadd_pos > blr_pos
            && hot_fea[blr_pos + 1..ldadd_pos]
                .iter()
                .any(|&w| (w & 31) == 12),
        "x12 MUST be re-materialized AFTER `blr x10` flush and BEFORE `ldaddal [x12]`, got {:08x?}",
        hot_fea
    );

    let preserves_cmp_flags = |b: &CompiledCharm| {
        b.flag_recipes
            .iter()
            .any(|&(_, r)| r.op == hex_state::FlagOp::Cmp)
            || b.code[..b.cold_offset / 4].contains(&0xf818_0209)
    };

    // CRITICAL-3: Read-only `op0 == Memory` ops (`mul [rip+disp]`, `fld [rip+disp]`) must NOT
    // poison `rip_w_pages`!
    let mul_ro_store = [
        0x48, 0xf7, 0x25, 0xf9, 0x0f, 0x00, 0x00, // 0x4000: mul qword ptr [0x140005000] (READ-ONLY!)
        0x39, 0xca, // 0x4007: cmp edx, ecx
        0x89, 0x05, 0xf9, 0x0f, 0x00, 0x00, // 0x4009: mov [0x140005008], eax (WRITE -> MUST stay faulting!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_mul_ro = compile_with(mt_cfg, 0x14000_4000, &mul_ro_store);
    assert!(
        preserves_cmp_flags(&b_mul_ro),
        "`mul [rip+P]` must NOT add P to rip_w_pages for following store, recipes={:?} code={:08x?}",
        b_mul_ro.flag_recipes,
        b_mul_ro.code
    );
    let fld_ro_store = [
        0xdd, 0x05, 0xfa, 0x0f, 0x00, 0x00, // 0x4000: fld qword ptr [0x140005000] (READ-ONLY!)
        0x39, 0xca, // 0x4006: cmp edx, ecx
        0x89, 0x05, 0xfa, 0x0f, 0x00, 0x00, // 0x4008: mov [0x140005008], eax (WRITE -> MUST stay faulting!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_fld_ro = compile_with(mt_cfg, 0x14000_4000, &fld_ro_store);
    assert!(
        preserves_cmp_flags(&b_fld_ro),
        "`fld [rip+P]` must NOT add P to rip_w_pages for following store, recipes={:?} code={:08x?}",
        b_fld_ro.flag_recipes,
        b_fld_ro.code
    );
    // Positive control: a real store `mov [0x140005000], ebx` DOES prove `rip_w_pages[P]`,
    // making the second aligned store on the same page non-faulting!
    let store_then_store = [
        0x89, 0x1d, 0xfa, 0x0f, 0x00, 0x00, // 0x4000: mov [0x140005000], ebx (proves rip_w_pages!)
        0x39, 0xca, // 0x4006: cmp edx, ecx
        0x89, 0x05, 0xfa, 0x0f, 0x00, 0x00, // 0x4008: mov [0x140005008], eax (non-faulting!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_sts = compile_with(mt_cfg, 0x14000_4000, &store_then_store);
    assert!(
        !preserves_cmp_flags(&b_sts),
        "prior store on page P should prove rip_w_pages for second same-page store, recipes={:?} code={:08x?}",
        b_sts.flag_recipes,
        b_sts.code
    );

    // CRITICAL-4: `XCHG reg, [rip+disp]` (op1 == Memory, no explicit LOCK prefix) MUST require
    // `rip_w_pages` AND act as an atomic barrier invalidating other pages!
    let read_then_xchg = [
        0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, // 0x4000: mov rax, [0x140005000] (rip_r_pages ONLY!)
        0x39, 0xca, // 0x4007: cmp edx, ecx
        0x87, 0x05, 0xf9, 0x0f, 0x00, 0x00, // 0x4009: xchg eax, [0x140005008] (WRITE -> MUST stay faulting!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_rx = compile_with(mt_cfg, 0x14000_4000, &read_then_xchg);
    assert!(
        preserves_cmp_flags(&b_rx),
        "`xchg eax, [rip+P]` must require rip_w_pages (stay faulting after read-only load), recipes={:?} code={:08x?}",
        b_rx.flag_recipes,
        b_rx.code
    );
    let xchg_invalidates_other_page = [
        0x89, 0x05, 0xfa, 0x0f, 0x00, 0x00, // 0x4000: mov [0x140005000], eax (proves page 0x140005)
        0x87, 0x1d, 0xf4, 0x1f, 0x00, 0x00, // 0x4006: xchg ebx, [0x140006000] (atomic on page 0x140006 -> clears 0x140005!)
        0x39, 0xca, // 0x400c: cmp edx, ecx
        0x89, 0x05, 0xf4, 0x0f, 0x00, 0x00, // 0x400e: mov [0x140005008], eax (MUST stay faulting!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_xi = compile_with(mt_cfg, 0x14000_4000, &xchg_invalidates_other_page);
    assert!(
        preserves_cmp_flags(&b_xi),
        "`xchg ebx, [rip+Q]` must invalidate page P from rip_w_pages, recipes={:?} code={:08x?}",
        b_xi.flag_recipes,
        b_xi.code
    );

    // CRITICAL-5: `BT/BTS/BTR/BTC [rip+disp], reg` (register bit index) can reach arbitrary pages
    // and MUST be excluded from both `rip_*_pages` lookup and `rip_add`!
    let bt_reg_after_store = [
        0x89, 0x05, 0xfa, 0x0f, 0x00, 0x00, // 0x4000: mov [0x140005000], eax (proves page 0x140005)
        0x39, 0xca, // 0x4006: cmp edx, ecx
        0x48, 0x0f, 0xa3, 0x35, 0xf8, 0x0f, 0x00, 0x00, // 0x4008: bt [0x140005008], rsi (UNBOUNDED!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_btr1 = compile_with(mt_cfg, 0x14000_4000, &bt_reg_after_store);
    assert!(
        preserves_cmp_flags(&b_btr1),
        "`bt [rip+P], rsi` must NOT be marked non-faulting via rip_*_pages, recipes={:?} code={:08x?}",
        b_btr1.flag_recipes,
        b_btr1.code
    );
    let bt_reg_before_load = [
        0x48, 0x0f, 0xa3, 0x35, 0xf8, 0x0f, 0x00, 0x00, // 0x4000: bt [0x140005000], rsi (must NOT prove page 0x140005!)
        0x39, 0xca, // 0x4008: cmp edx, ecx
        0x8b, 0x05, 0xf8, 0x0f, 0x00, 0x00, // 0x400a: mov eax, [0x140005008] (MUST stay faulting!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_btr2 = compile_with(mt_cfg, 0x14000_4000, &bt_reg_before_load);
    assert!(
        preserves_cmp_flags(&b_btr2),
        "`bt [rip+P], rsi` must NOT populate rip_r_pages for following load, recipes={:?} code={:08x?}",
        b_btr2.flag_recipes,
        b_btr2.code
    );

    // HIGH-6: Linear `rip_*_pages` proof across a `Jcc` must pin `span_pinned[(prov+1)..=k]` so
    // `publish_alt` cannot publish an intermediate block head that bypasses `prov`!
    let rip_jcc_alt = [
        0x8b, 0x05, 0xfa, 0x0f, 0x00, 0x00, // 0x4000: mov eax, [0x140005000] (prov = 0)
        0x0f, 0x84, 0xf4, 0x4f, 0x00, 0x00, // 0x4006: jz 0x140009000 (external exit -> next insn is block head!)
        0x83, 0xc3, 0x01, // 0x400c: add ebx, 1 (clean_entry would be true WITHOUT span_pinned!)
        0x8b, 0x0d, 0xef, 0x0f, 0x00, 0x00, // 0x400f: mov ecx, [0x140005004] (uses prov=0 -> pins 1..=3!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_rja = compile_with(st_cfg, 0x14000_4000, &rip_jcc_alt);
    assert!(
        !b_rja
            .alt_entries
            .iter()
            .any(|&(ip, _, _)| ip == 0x14000_400c || ip == 0x14000_400f),
        "linear rip_*_pages proof across Jcc must suppress alt_entries at 0x400c/0x400f, got {:x?}",
        b_rja.alt_entries
    );
    // Positive control for HIGH-6: when the second load is on a DIFFERENT page (`0x140006004`),
    // it does NOT depend on `prov = 0`, so `0x400c` IS published as an alt_entry!
    let mut rip_jcc_alt_ctrl = rip_jcc_alt;
    rip_jcc_alt_ctrl[18] = 0x1f; // disp +0x1fef -> 0x140006004 (different page!)
    let b_rja_ctrl = compile_with(st_cfg, 0x14000_4000, &rip_jcc_alt_ctrl);
    assert!(
        b_rja_ctrl.alt_entries.iter().any(|&(ip, _, _)| ip == 0x14000_400c),
        "HIGH-6 positive control: independent second page must allow alt_entry at 0x400c, got {:x?}",
        b_rja_ctrl.alt_entries
    );

    // HIGH-7: `rip_*_pages` must check 16B alignment for legacy 128-bit SSE (`addps`), allow
    // unaligned `movups`, and NEVER suppress `mf` on non-memory-faulting `ldmxcsr`!
    let sse_unaligned_addps = [
        0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, // 0x4000: mov rax, [0x140005000]
        0x39, 0xca, // 0x4007: cmp edx, ecx
        0x0f, 0x58, 0x05, 0xf4, 0x0f, 0x00, 0x00, // 0x4009: addps xmm0, [0x140005004] (16B UNALIGNED -> #GP!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_addps_u = compile_with(mt_cfg, 0x14000_4000, &sse_unaligned_addps);
    assert!(
        preserves_cmp_flags(&b_addps_u),
        "unaligned 16B `addps xmm0, [rip+0x5004]` must stay faulting, recipes={:?} code={:08x?}",
        b_addps_u.flag_recipes,
        b_addps_u.code
    );
    // Positive control: unaligned-ok `movups xmm0, [0x140005004]` on proven page IS non-faulting!
    let sse_unaligned_movups = [
        0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, // 0x4000: mov rax, [0x140005000]
        0x39, 0xca, // 0x4007: cmp edx, ecx
        0x0f, 0x10, 0x05, 0xf4, 0x0f, 0x00, 0x00, // 0x4009: movups xmm0, [0x140005004] (unaligned OK!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_movups_u = compile_with(mt_cfg, 0x14000_4000, &sse_unaligned_movups);
    assert!(
        !preserves_cmp_flags(&b_movups_u),
        "unaligned `movups xmm0, [rip+0x5004]` on proven page should be non-faulting, recipes={:?} code={:08x?}",
        b_movups_u.flag_recipes,
        b_movups_u.code
    );
    // `ldmxcsr [0x140005008]` can `#GP(0)` on reserved MXCSR bits -> MUST stay faulting
    // even when `rip_w_pages` IS populated by a prior store on the same page!
    let ldmxcsr_same_page = [
        0x48, 0x89, 0x05, 0xf9, 0x0f, 0x00, 0x00, // 0x4000: mov [0x140005000], rax (proves rip_w_pages!)
        0x39, 0xca, // 0x4007: cmp edx, ecx
        0x0f, 0xae, 0x15, 0xf8, 0x0f, 0x00, 0x00, // 0x4009: ldmxcsr [0x140005008]
        0x31, 0xc0,
        0xc3,
    ];
    let b_ldmx = compile_with(mt_cfg, 0x14000_4000, &ldmxcsr_same_page);
    assert!(
        preserves_cmp_flags(&b_ldmx),
        "`ldmxcsr [rip+P]` can #GP on reserved bits and must stay faulting, recipes={:?} code={:08x?}",
        b_ldmx.flag_recipes,
        b_ldmx.code
    );

    // HIGH-8: `step_pub` must propagate RSP-alias taint through implicit GPR reads even when
    // `mk.has_mem_op()` is true (including when the implicit value reg is ALSO the memory base!).
    let pub_implicit_cases: [(&str, &[u8]); 3] = [
        (
            "mulx rcx, rax, [rsi] (implicit RDX read + mem op)",
            &[
                0x48, 0x8d, 0x54, 0x24, 0x20, // lea rdx, [rsp+0x20]
                0xc4, 0xe2, 0xfb, 0xf6, 0x0e, // mulx rcx, rax, qword ptr [rsi]
                0x48, 0x89, 0x07, // mov [rdi], rax (publishes tainted rax!)
                0x89, 0x5c, 0x24, 0x20, // mov [rsp+0x20], ebx (MUST use STLR!)
                0xc3,
            ],
        ),
        (
            "1-op mul [rsi] (implicit RAX read + mem op)",
            &[
                0x48, 0x8d, 0x44, 0x24, 0x20, // lea rax, [rsp+0x20]
                0x48, 0xf7, 0x26, // mul qword ptr [rsi]
                0x48, 0x89, 0x07, // mov [rdi], rax (publishes tainted rax!)
                0x89, 0x5c, 0x24, 0x20, // mov [rsp+0x20], ebx (MUST use STLR!)
                0xc3,
            ],
        ),
        (
            "mulx rcx, rax, [rdx] (implicit RDX read == memory base!)",
            &[
                0x48, 0x8d, 0x54, 0x24, 0x20, // lea rdx, [rsp+0x20]
                0xc4, 0xe2, 0xfb, 0xf6, 0x0a, // mulx rcx, rax, qword ptr [rdx]
                0x48, 0x89, 0x07, // mov [rdi], rax (publishes tainted rax!)
                0x89, 0x5c, 0x24, 0x20, // mov [rsp+0x20], ebx (MUST use STLR!)
                0xc3,
            ],
        ),
    ];
    for (name, bytes) in pub_implicit_cases {
        let b = compile_with(mt_cfg, 0x14000_4000, bytes);
        let hot = &b.code[..b.cold_offset / 4];
        // Expect `stlr` for BOTH `mov [rdi], rax` (64-bit: 0xc89f_fc00) AND `mov [rsp+0x20], ebx`
        // (32-bit: 0x889f_fc00) -> specifically check a 32-bit `stlr w*` (`(w & 0xffff_fc00) == 0x889f_fc00`)!
        assert!(
            hot.iter().any(|&w| (w & 0xffff_fc00) == 0x889f_fc00),
            "HIGH-8 `{name}` must emit 32-bit STLR for [rsp+0x20], got {:08x?}",
            hot
        );
    }
    // Positive control for HIGH-8: without publishing `rax` to `[rdi]`, `[rsp+0x20]` stays private!
    let pub_implicit_ctrl = [
        0x48, 0x8d, 0x54, 0x24, 0x20, // lea rdx, [rsp+0x20]
        0xc4, 0xe2, 0xfb, 0xf6, 0x0e, // mulx rcx, rax, qword ptr [rsi]
        0x89, 0x5c, 0x24, 0x20, // mov [rsp+0x20], ebx (still thread-private -> plain STR!)
        0xc3,
    ];
    let b_pic = compile_with(mt_cfg, 0x14000_4000, &pub_implicit_ctrl);
    assert!(
        !b_pic.code[..b_pic.cold_offset / 4]
            .iter()
            .any(|&w| (w & 0xffff_fc00) == 0x889f_fc00),
        "HIGH-8 positive control: unpublished mulx result must keep [rsp+0x20] barrier-free, got {:08x?}",
        &b_pic.code[..b_pic.cold_offset / 4]
    );

    // Signoff Fix #1 (CRITICAL-4 bounded-index): `xchg dword ptr [rsp + rcx*2], eax` on private
    // RSP with bounded `rcx` can STILL alignment-fault on odd `rcx` via `SWPAL`/`LDAXR` and MUST
    // stay faulting! (Positive control: plain `mov dword ptr [rsp + rcx*2], eax` is non-faulting.)
    let xchg_rsp_idx = [
        0x89, 0x1c, 0x24, // mov [rsp], ebx (w_span[RSP] = [0, 4))
        0x89, 0x5c, 0x24, 0x10, // mov [rsp+0x10], ebx (w_span[RSP] = [0, 0x14))
        0x83, 0xe1, 0x03, // and ecx, 3 (gpr_max_u[RCX] = 3 -> [0..10) within [0..0x14))
        0x44, 0x39, 0xc2, // cmp edx, r8d
        0x87, 0x04, 0x4c, // xchg dword ptr [rsp+rcx*2], eax (atomic -> MUST stay faulting!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_xri = compile_with(mt_cfg, 0x14000_4000, &xchg_rsp_idx);
    assert!(
        preserves_cmp_flags(&b_xri),
        "bounded-index `xchg dword ptr [rsp+rcx*2], eax` must stay faulting, recipes={:?} code={:08x?}",
        b_xri.flag_recipes,
        b_xri.code
    );
    let mut mov_rsp_idx = xchg_rsp_idx;
    mov_rsp_idx[13] = 0x89; // `mov dword ptr [rsp+rcx*2], eax` (plain private-RSP store -> non-faulting!)
    let b_mri = compile_with(mt_cfg, 0x14000_4000, &mov_rsp_idx);
    assert!(
        !preserves_cmp_flags(&b_mri),
        "positive control: bounded-index plain `mov [rsp+rcx*2], eax` should be non-faulting, recipes={:?} code={:08x?}",
        b_mri.flag_recipes,
        b_mri.code
    );

    // Signoff Fix #2 (CRITICAL-2 `emit_setcc`): `setp byte ptr [0x140005000]` flushes lazy flags
    // via `resolve_cond` (`blr x10`) BEFORE `mem_addr` and MUST re-materialize `x12` after `blr`!
    let setp_ea_flush = [
        0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, // 0x4000: mov rax, [0x140005000] (sets EaCache::Const)
        0x39, 0xca, // 0x4007: cmp edx, ecx
        0x0f, 0x9a, 0x05, 0xf0, 0x0f, 0x00, 0x00, // 0x4009: setp byte ptr [0x140005000] (flushes via blr x10!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_setp = compile_with(st_cfg, 0x14000_4000, &setp_ea_flush);
    let hot_setp = &b_setp.code[..b_setp.cold_offset / 4];
    let setp_blr = hot_setp
        .iter()
        .position(|&w| w == 0xd63f_0140)
        .expect("setp after cmp must flush lazy flags via blr x10");
    let setp_strb = hot_setp
        .iter()
        .position(|&w| w == 0x3900_0186) // strb w6, [x12]
        .expect("setp [0x140005000] must emit strb w6, [x12]");
    assert!(
        setp_strb > setp_blr
            && hot_setp[setp_blr + 1..setp_strb]
                .iter()
                .any(|&w| (w & 31) == 12),
        "emit_setcc MUST re-materialize x12 AFTER `blr x10` flush and BEFORE `strb w6, [x12]`, got {:08x?}",
        hot_setp
    );

    // Signoff Fix #4 (CRITICAL-4 Pass 2 `saw_plain_rsp_fault`): bracketed `[rsp + disp]`
    // `XCHG` must stay faulting in Pass 2 as well — both for alignment faults (`[rsp+2]`)
    // and for read-only write faults (`xchg eax, [rsp+4]` where memory is op1!).
    let xchg_rsp_br_align = [
        0x89, 0x1c, 0x24, // mov [rsp], ebx
        0x89, 0x5c, 0x24, 0x10, // mov [rsp+0x10], ebx
        0x44, 0x39, 0xc2, // cmp edx, r8d
        0x87, 0x44, 0x24, 0x02, // xchg dword ptr [rsp+2], eax (unaligned atomic -> MUST fault!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_xba = compile_with(mt_cfg, 0x14000_4000, &xchg_rsp_br_align);
    assert!(
        preserves_cmp_flags(&b_xba),
        "Pass 2 bracketed `xchg dword ptr [rsp+2], eax` must stay faulting, recipes={:?} code={:08x?}",
        b_xba.flag_recipes,
        b_xba.code
    );
    let mut mov_rsp_br_align = xchg_rsp_br_align;
    mov_rsp_br_align[10] = 0x89; // positive control: plain `mov dword ptr [rsp+2], eax` -> non-faulting
    let b_mba = compile_with(mt_cfg, 0x14000_4000, &mov_rsp_br_align);
    assert!(
        !preserves_cmp_flags(&b_mba),
        "Pass 2 positive control: plain bracketed `mov [rsp+2], eax` should be non-faulting, recipes={:?}",
        b_mba.flag_recipes
    );

    let xchg_rsp_br_ro = [
        0x8b, 0x1c, 0x24, // mov ebx, [rsp] (read-only proof [0, 4))
        0x8b, 0x5c, 0x24, 0x10, // mov ebx, [rsp+0x10] (read-only proof [0, 0x14))
        0x44, 0x39, 0xc2, // cmp edx, r8d
        0x87, 0x44, 0x24, 0x04, // xchg dword ptr [rsp+4], eax (writes memory -> MUST fault on RO!)
        0x31, 0xc0,
        0xc3,
    ];
    let b_xbro = compile_with(mt_cfg, 0x14000_4000, &xchg_rsp_br_ro);
    assert!(
        preserves_cmp_flags(&b_xbro),
        "Pass 2 bracketed `xchg [rsp+4], eax` after RO loads must stay faulting, recipes={:?}",
        b_xbro.flag_recipes
    );
    let mut mov_rsp_br_ro = xchg_rsp_br_ro;
    mov_rsp_br_ro[10] = 0x8b; // positive control: plain `mov eax, dword ptr [rsp+4]` -> non-faulting
    let b_mbro = compile_with(mt_cfg, 0x14000_4000, &mov_rsp_br_ro);
    assert!(
        !preserves_cmp_flags(&b_mbro),
        "Pass 2 positive control: plain bracketed `mov eax, [rsp+4]` should be non-faulting, recipes={:?}",
        b_mbro.flag_recipes
    );
}

#[test]
fn v2_unified_v050_cross_branch_soundness_guards() {
    let mut mt_cfg = CharmConfig::default();
    mt_cfg.dead_flags = true;
    mt_cfg.reg_pinning = true;
    mt_cfg.trace_fusion = true;
    mt_cfg.has_lrcpc = true;
    mt_cfg.has_lse = true;
    mt_cfg.single_thread = false;
    mt_cfg.escape_tso = true;
    mt_cfg.max_trace_blocks = 12;
    mt_cfg.max_trace_insns = 96;
    mt_cfg.img_anchor = 0x140a0_0000;

    let compile_with = |cfg: CharmConfig, base: u64, code: &[u8]| {
        v2::compile_trace_dedup(
            base,
            cfg,
            true,
            |va, out| {
                if va >= base && va < base + code.len() as u64 {
                    let off = (va - base) as usize;
                    let n = (code.len() - off).min(out.len());
                    out[..n].copy_from_slice(&code[off..off + n]);
                    n
                } else {
                    0
                }
            },
            |_| false,
            |_| false,
            |_| false,
            |_| false,
        )
    };
    let preserves_cmp_flags = |b: &CompiledCharm| {
        b.flag_recipes
            .iter()
            .any(|&(_, r)| r.op == hex_state::FlagOp::Cmp)
            || b.code[..b.cold_offset / 4].contains(&0xf818_0209)
    };

    // 1. Area 2: RIP-relative MMX (`movq mm0, [rip+disp]`) and waiting x87 (`fld qword [rip+disp]`)
    // sharing a 4 KiB page with an earlier RIP-relative `mov` MUST stay faulting (#MF/#XM)!
    // 0x4000: mov rax, [0x140005000] (48 8b 05 f9 0f 00 00, 7B -> next 0x4007)
    // 0x4007: cmp edx, r8d           (44 39 c2, 3B -> next 0x400a)
    // 0x400a: movq mm0, [0x140005008](0f 6f 05 f7 0f 00 00, 7B -> next 0x4011, 0x4011+0xff7=0x5008)
    // 0x4011: xor eax, eax; ret      (31 c0 c3)
    let rip_mmx_same_page = [
        0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, // mov rax, [rip+0xff9] -> 0x140005000
        0x44, 0x39, 0xc2, // cmp edx, r8d
        0x0f, 0x6f, 0x05, 0xf7, 0x0f, 0x00, 0x00, // movq mm0, [rip+0xff7] -> 0x140005008
        0x31, 0xc0, 0xc3,
    ];
    let b_rmmx = compile_with(mt_cfg, 0x14000_4000, &rip_mmx_same_page);
    assert!(
        preserves_cmp_flags(&b_rmmx),
        "RIP-relative MMX load on same 4 KiB page must stay faulting (#MF), recipes={:?}",
        b_rmmx.flag_recipes
    );

    // 0x400a: fld qword ptr [0x140005008] (dd 05 f8 0f 00 00, 6B -> next 0x4010, 0x4010+0xff8=0x5008)
    let rip_x87_same_page = [
        0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, // mov rax, [rip+0xff9] -> 0x140005000
        0x44, 0x39, 0xc2, // cmp edx, r8d
        0xdd, 0x05, 0xf8, 0x0f, 0x00, 0x00, // fld qword ptr [rip+0xff8] -> 0x140005008
        0x31, 0xc0, 0xc3,
    ];
    let b_rx87 = compile_with(mt_cfg, 0x14000_4000, &rip_x87_same_page);
    assert!(
        preserves_cmp_flags(&b_rx87),
        "RIP-relative waiting x87 load on same 4 KiB page must stay faulting (#MF), recipes={:?}",
        b_rx87.flag_recipes
    );

    // Positive control: plain `mov rcx, [0x140005008]` on same 4 KiB page IS non-faulting!
    let rip_mov_same_page = [
        0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, // mov rax, [rip+0xff9] -> 0x140005000
        0x44, 0x39, 0xc2, // cmp edx, r8d
        0x48, 0x8b, 0x0d, 0xf7, 0x0f, 0x00, 0x00, // mov rcx, [rip+0xff7] -> 0x140005008
        0x31, 0xc0, 0xc3,
    ];
    let b_rmov = compile_with(mt_cfg, 0x14000_4000, &rip_mov_same_page);
    assert!(
        !preserves_cmp_flags(&b_rmov),
        "positive control: plain RIP-relative mov on same 4 KiB page should be non-faulting, recipes={:?}",
        b_rmov.flag_recipes
    );

    // 2. Area 2: Bracketed `[rsp+8]` waiting x87 (`fld qword ptr [rsp+8]`) MUST stay faulting
    // in both Pass 1 and Pass 2 (positive control: plain `mov rax, [rsp+8]` is non-faulting).
    let rsp_x87_br = [
        0x48, 0x8b, 0x1c, 0x24, // mov rbx, [rsp]
        0x48, 0x8b, 0x5c, 0x24, 0x10, // mov rbx, [rsp+0x10]
        0x44, 0x39, 0xc2, // cmp edx, r8d
        0xdd, 0x44, 0x24, 0x08, // fld qword ptr [rsp+8] (waiting x87 -> MUST fault!)
        0x31, 0xc0, 0xc3,
    ];
    let b_rsp_x87 = compile_with(mt_cfg, 0x14000_4000, &rsp_x87_br);
    assert!(
        preserves_cmp_flags(&b_rsp_x87),
        "bracketed `[rsp+8]` waiting x87 load must stay faulting (#MF), recipes={:?}",
        b_rsp_x87.flag_recipes
    );
    let rsp_mov_br = [
        0x48, 0x8b, 0x1c, 0x24, // mov rbx, [rsp]
        0x48, 0x8b, 0x5c, 0x24, 0x10, // mov rbx, [rsp+0x10]
        0x44, 0x39, 0xc2, // cmp edx, r8d
        0x48, 0x8b, 0x44, 0x24, 0x08, // mov rax, [rsp+8]
        0x31, 0xc0, 0xc3,
    ];
    let b_rsp_mov = compile_with(mt_cfg, 0x14000_4000, &rsp_mov_br);
    assert!(
        !preserves_cmp_flags(&b_rsp_mov),
        "positive control: bracketed `[rsp+8]` plain mov should be non-faulting, recipes={:?}",
        b_rsp_mov.flag_recipes
    );

    // 3. Area 4: `rsp_pub_escaped` folds into `rsp_escaped`, so after `lock add [rdi], 1`,
    // `mov [rsp+8], ebx` must NOT populate `MemValCache` as private-stack and forward across
    // an intervening non-RSP load (`mov edx, [rsi]`)!
    // (Positive control: without `lock`, `[rsp+8]` forwards directly from `ebx` -> `ecx`,
    // emitting neither `ldapr w0` nor `ldr w0, [x15, #8]` (`0xb940_09e0`).)
    let lock_then_rsp_load = [
        0xf0, 0x83, 0x07, 0x01, // lock add dword ptr [rdi], 1 (sets rsp_pub_escaped = true!)
        0x89, 0x5c, 0x24, 0x08, // mov [rsp+8], ebx
        0x8b, 0x16, // mov edx, [rsi] (intervening non-RSP load; clears prev_store, keeps private mem_cache)
        0x8b, 0x4c, 0x24, 0x08, // mov ecx, [rsp+8] (MUST load ordered LDAPR w0, NOT forward ebx!)
        0xc3,
    ];
    let b_ltrl = compile_with(mt_cfg, 0x14000_4000, &lock_then_rsp_load);
    let hot_ltrl = &b_ltrl.code[..b_ltrl.cold_offset / 4];
    assert!(
        hot_ltrl.contains(&0xb8bf_c180) || hot_ltrl.contains(&0xb8bf_c1e0),
        "mov ecx, [rsp+8] after `lock add` must emit ordered LDAPR w0 (not MemValCache forward), got {:08x?}",
        hot_ltrl
    );
    let unlocked_rsp_load = [
        0x83, 0x07, 0x01, // add dword ptr [rdi], 1 (no lock -> stack stays private!)
        0x89, 0x5c, 0x24, 0x08, // mov [rsp+8], ebx
        0x8b, 0x16, // mov edx, [rsi]
        0x8b, 0x4c, 0x24, 0x08, // mov ecx, [rsp+8] (forwarded from ebx via MemValCache!)
        0xc3,
    ];
    let b_url = compile_with(mt_cfg, 0x14000_4000, &unlocked_rsp_load);
    let hot_url = &b_url.code[..b_url.cold_offset / 4];
    assert!(
        !hot_url.contains(&0xb8bf_c180)
            && !hot_url.contains(&0xb8bf_c1e0)
            && !hot_url.contains(&0xb940_09e0),
        "positive control: unlocked stack load must forward via MemValCache (no LDAPR or LDR w0,[x15,#8]), got {:08x?}",
        hot_url
    );
}

#[test]
fn realworld_p0_leaf_inlining_and_sp_soundness() {
    use crate::v2;

    let cfg = CharmConfig {
        dead_flags: true,
        reg_pinning: true,
        trace_fusion: true,
        escape_tso: false,
        strict_fp_nan: true,
        ..Default::default()
    };

    // 1. Block-exiting leaves (`xgetbv`, `cpuid`, `rdtsc`) MUST NOT be inlined by `try_decode_leaf`:
    //    `x264_cpu_xgetbv` (`0f 01 d0; 48 c1 e2 20; 48 09 d0; c3`) has `FlowControl::Next` and
    //    `may_fault == false`, so inlining it omitted the caller's return-address push and crashed
    //    when standalone post-`xgetbv` `ret` popped garbage from the caller's stack!
    for (name, callee_bytes) in [
        (
            "xgetbv",
            &[0x0f, 0x01, 0xd0, 0x48, 0xc1, 0xe2, 0x20, 0x48, 0x09, 0xd0, 0xc3][..],
        ),
        ("cpuid", &[0x0f, 0xa2, 0xc3][..]),
        ("rdtsc", &[0x0f, 0x31, 0xc3][..]),
    ] {
        let mut img = [0u8; 0x80];
        // 0x4000: xor ecx, ecx; call 0x4020; mov rdx, rax; ret
        img[0..11].copy_from_slice(&[
            0x31, 0xc9, // xor ecx, ecx
            0xe8, 0x19, 0x00, 0x00, 0x00, // call +0x19 -> 0x4020
            0x48, 0x89, 0xc2, // mov rdx, rax
            0xc3, // ret
        ]);
        img[0x20..0x20 + callee_bytes.len()].copy_from_slice(callee_bytes);
        let b = v2::compile_trace_dedup(
            0x4000,
            cfg,
            true,
            |ip, out| {
                if ip >= 0x4000 && ip < 0x4080 {
                    let off = (ip - 0x4000) as usize;
                    let n = out.len().min(img.len() - off);
                    out[..n].copy_from_slice(&img[off..off + n]);
                    n
                } else {
                    0
                }
            },
            |_| false,
            |_| true,
            |_| false,
            |_| false,
        );
        assert!(
            !b.insn_map.iter().any(|&(_, ip, _)| ip == 0x4020),
            "leaf containing block-exiting `{name}` must NOT be inlined into caller trace"
        );
        assert!(
            b.insn_map.iter().any(|&(_, ip, _)| ip == 0x4002),
            "caller `call {name}` must remain a real CALL instruction"
        );
    }

    // 2. Pure register-only FP leaf (`addsd xmm0, xmm1; mulsd xmm0, xmm2; ret`) can trigger
    //    `ColdFpDeopt` under `strict_fp_nan`, so if inlined it MUST emit `leaf_entry_push`
    //    (pushing `ret_ip` onto `[RSP]` via `str x6, [x15, #-8]!`, encoding `0xf81f_8de6`).
    {
        let mut img = [0u8; 0x80];
        img[0..8].copy_from_slice(&[
            0xe8, 0x1b, 0x00, 0x00, 0x00, // 0x4000: call 0x4020
            0x48, 0x89, 0xc0, // 0x4005: mov rax, rax
        ]);
        img[8] = 0xc3; // 0x4008: ret
        img[0x20..0x29].copy_from_slice(&[
            0xf2, 0x0f, 0x58, 0xc1, // addsd xmm0, xmm1
            0xf2, 0x0f, 0x59, 0xc2, // mulsd xmm0, xmm2
            0xc3, // ret
        ]);
        let b = v2::compile_trace_dedup(
            0x4000,
            cfg,
            true,
            |ip, out| {
                if ip >= 0x4000 && ip < 0x4080 {
                    let off = (ip - 0x4000) as usize;
                    let n = out.len().min(img.len() - off);
                    out[..n].copy_from_slice(&img[off..off + n]);
                    n
                } else {
                    0
                }
            },
            |_| false,
            |_| true,
            |_| false,
            |_| false,
        );
        if b.insn_map.iter().any(|&(_, ip, _)| ip == 0x4020) {
            assert!(
                b.code.contains(&0xf81f_8de6),
                "inlined spec-FP leaf must push caller return address (`str x6, [x15, #-8]!`)"
            );
        }
    }

    // 3. `leaf_entry_push` modifies `x15` (`RSP -= 8`) and MUST invalidate any cached RSP-based
    //    `EaCache` AND `aligned16_mask` so an inlined callee instruction reading `[rsp+0x5000]`
    //    (outside 32-bit UImm12 range, so `0x4000` populates `EaCache::BaseDisp(15, 0x5000)` in x12)
    //    or `movaps xmm1, [rsp]` cannot reuse the pre-push EA or pre-push 16-byte alignment proof!
    {
        let mut img = [0u8; 0x80];
        // 0x4000: mov eax, [rsp+0x5000]; movaps xmm0, [rsp]; call 0x4020; ret
        img[0..17].copy_from_slice(&[
            0x8b, 0x84, 0x24, 0x00, 0x50, 0x00, 0x00, // 0x4000: mov eax, [rsp+0x5000] (populates EaCache in x12)
            0x0f, 0x28, 0x04, 0x24, // 0x4007: movaps xmm0, [rsp] (sets aligned16_mask for RSP)
            0xe8, 0x10, 0x00, 0x00, 0x00, // 0x400b: call 0x4020 (pre-EC wrapper with leaf_entry_push!)
            0xc3, // 0x4010: ret
        ]);
        // 0x4020: pre-EC wrapper reading `[rsp+0x5000]` + `movaps xmm1, [rsp]` before `call [rip+0x10]` -> EC 0x9000!
        img[0x20..0x32].copy_from_slice(&[
            0x8b, 0x8c, 0x24, 0x00, 0x50, 0x00, 0x00, // 0x4020: mov ecx, [rsp+0x5000]
            0x0f, 0x28, 0x0c, 0x24, // 0x4027: movaps xmm1, [rsp] (RSP shifted by -8 -> MUST re-check alignment!)
            0xff, 0x15, 0x0f, 0x00, 0x00, 0x00, // 0x402b: call qword ptr [0x4040]
            0xc3, // 0x4031: ret
        ]);
        img[0x40..0x48].copy_from_slice(&0x9000u64.to_le_bytes());
        let b = v2::compile_trace_dedup(
            0x4000,
            cfg,
            true,
            |ip, out| {
                if ip >= 0x4000 && ip < 0x4080 {
                    let off = (ip - 0x4000) as usize;
                    let n = out.len().min(img.len() - off);
                    out[..n].copy_from_slice(&img[off..off + n]);
                    n
                } else {
                    0
                }
            },
            |_| false,
            |_| true,
            |ip| ip == 0x9000,
            |_| false,
        );
        let pre_load_off = b
            .insn_map
            .iter()
            .find(|&&(_, ip, _)| ip == 0x4000)
            .map(|&(off, _, _)| off as usize / 4)
            .expect("0x4000 mov eax, [rsp+0x5000] must be present");
        let pre_movaps_off = b
            .insn_map
            .iter()
            .find(|&&(_, ip, _)| ip == 0x4007)
            .map(|&(off, _, _)| off as usize / 4)
            .expect("0x4007 movaps xmm0, [rsp] must be present");
        let push_pos = b
            .code
            .iter()
            .position(|&w| w == 0xf81f_8de6)
            .expect("expected pre-EC wrapper to inline with leaf_entry_push (`str x6, [x15, #-8]!`)");
        let load_word_off = b
            .insn_map
            .iter()
            .find(|&&(_, ip, _)| ip == 0x4020)
            .map(|&(off, _, _)| off as usize / 4)
            .expect("0x4020 mov ecx, [rsp+0x5000] must be inlined");
        let movaps_word_off = b
            .insn_map
            .iter()
            .find(|&&(_, ip, _)| ip == 0x4027)
            .map(|&(off, _, _)| off as usize / 4)
            .expect("0x4027 movaps xmm1, [rsp] must be inlined");
        let call_word_off = b
            .insn_map
            .iter()
            .find(|&&(_, ip, _)| ip == 0x402b)
            .map(|&(off, _, _)| off as usize / 4)
            .expect("0x402b call [iat] must be inlined");
        assert!(load_word_off > push_pos);
        // Non-vacuity precondition: `0x4000` MUST materialize `add x12, x15, #5, lsl #12`
        // (`0x9140_15ec`) into `EaCache::BaseDisp(15, 0x5000)`!
        let pre_slice = &b.code[pre_load_off..pre_movaps_off];
        assert!(
            pre_slice.contains(&0x9140_15ec),
            "precondition: 0x4000 `mov eax, [rsp+0x5000]` must populate EaCache via `add x12, x15, #5, lsl #12`: {pre_slice:08x?}"
        );
        // `0x4020` after `leaf_entry_push` MUST re-emit `add x12, x15, #5, lsl #12` (`0x9140_15ec`)
        // instead of reusing stale pre-push `x12`!
        let load_slice = &b.code[load_word_off..movaps_word_off];
        assert!(
            load_slice.contains(&0x9140_15ec),
            "0x4020 `mov ecx, [rsp+0x5000]` reused stale pre-push EaCache x12 instead of re-emitting `add x12, x15, #5, lsl #12`: {load_slice:08x?}"
        );
        // `movaps xmm1, [rsp]` after `leaf_entry_push` MUST emit the 16-byte alignment check
        // (`and w6, w15, #0xf` = `0x1200_0de6`), NOT skip it due to pre-push `aligned16_mask`!
        let movaps_slice = &b.code[movaps_word_off..call_word_off];
        assert!(
            movaps_slice.contains(&0x1200_0de6),
            "0x4027 `movaps xmm1, [rsp]` skipped alignment check due to stale pre-push aligned16_mask: {movaps_slice:08x?}"
        );
    }
}

#[test]
fn movnt_and_vmovnt_preserve_alignment_fault_flag_reconstruction() {
    use crate::v2;

    let cfg = CharmConfig {
        dead_flags: true,
        reg_pinning: true,
        trace_fusion: true,
        escape_tso: false,
        strict_fp_nan: true,
        ..Default::default()
    };
    let compile_ro = |code: &[u8], ro: bool| {
        v2::compile_trace_dedup(
            0x4000,
            cfg,
            true,
            |ip, out| {
                if ip >= 0x4000 && ip < 0x4000 + code.len() as u64 {
                    let off = (ip - 0x4000) as usize;
                    let n = out.len().min(code.len() - off);
                    out[..n].copy_from_slice(&code[off..off + n]);
                    n
                } else {
                    0
                }
            },
            |_| false,
            move |_| ro,
            |_| false,
            |_| false,
        )
    };
    // Exact, non-vacuous check: verifies `FlagOp::Cmp` is preserved specifically at `[fault_ip, next_ip)`
    // (either via a `FlagOp::Cmp` fault recipe at `fault_ip`'s host offset range OR a lazy-flag store
    // emitted between `cmp_ip` and `fault_ip`), ignoring unrelated trailing `ret` `ZeroConst` recipes.
    let preserves_cmp_at = |b: &CompiledCharm, cmp_ip: u64, fault_ip: u64, next_ip: u64| -> bool {
        let fault_byte_off = b
            .insn_map
            .iter()
            .find(|&&(_, ip, _)| ip == fault_ip)
            .map(|&(o, _, _)| o)
            .expect("fault_ip in insn_map");
        let next_byte_off = b
            .insn_map
            .iter()
            .find(|&&(_, ip, _)| ip == next_ip)
            .map(|&(o, _, _)| o)
            .unwrap_or(b.cold_offset as u32);
        let fault_word_off = fault_byte_off as usize / 4;
        let has_recipe = b.flag_recipes.iter().any(|&(off, r)| {
            off >= fault_byte_off && off < next_byte_off && r.op == hex_state::FlagOp::Cmp
        });
        let has_lazy_store = b
            .insn_map
            .iter()
            .find(|&&(_, ip, _)| ip == cmp_ip)
            .is_some_and(|&(o, _, _)| {
                let cmp_word_off = o as usize / 4;
                cmp_word_off <= fault_word_off
                    && b.code[cmp_word_off..fault_word_off].contains(&0xf818_0209)
            });
        has_recipe || has_lazy_store
    };

    // 0. Positive control (proves non-vacuity): `movups [rdi], xmm0; cmp eax, ebx; movups [rdi], xmm0; xor eax, eax; ret`
    //    Second `movups [rdi]` is proven non-faulting so `cmp` flags are dead and MUST NOT be preserved!
    let c_ctrl = [
        0x0f, 0x11, 0x07, // 0x4000: movups [rdi], xmm0
        0x39, 0xd8, // 0x4003: cmp eax, ebx
        0x0f, 0x11, 0x07, // 0x4005: movups [rdi], xmm0
        0x31, 0xc0, // 0x4008: xor eax, eax
        0xc3, // 0x400a: ret
    ];
    let b0 = compile_ro(&c_ctrl, false);
    assert!(
        !preserves_cmp_at(&b0, 0x4003, 0x4005, 0x4008),
        "positive control: proven non-faulting movups [rdi] should elide cmp flags: recipes={:?}",
        b0.flag_recipes
    );

    // 1. `movups [rdi], xmm0; cmp eax, ebx; movntdq [rdi], xmm0; xor eax, eax; ret`
    //    `movups` proves [rdi..rdi+16) is writable, NOT 16-byte aligned!
    //    `movntdq` can still #GP(0), so `cmp eax, ebx` MUST preserve fault-time RFLAGS.
    let c_movntdq = [
        0x0f, 0x11, 0x07, // 0x4000: movups [rdi], xmm0
        0x39, 0xd8, // 0x4003: cmp eax, ebx
        0x66, 0x0f, 0xe7, 0x07, // 0x4005: movntdq [rdi], xmm0
        0x31, 0xc0, // 0x4009: xor eax, eax
        0xc3, // 0x400b: ret
    ];
    let b1 = compile_ro(&c_movntdq, false);
    assert!(
        preserves_cmp_at(&b1, 0x4003, 0x4005, 0x4009),
        "movntdq [rdi] after movups [rdi] must keep faulting and preserve cmp flags: recipes={:?} code={:08x?}",
        b1.flag_recipes,
        b1.code
    );

    // 2. 256-bit `vmovntdq [rdi], ymm0` requires 32-byte alignment: even after 16-byte-aligned
    //    `movaps [rdi], xmm0` and `movaps [rdi+16], xmm0`, `vmovntdq` can still #GP(0)!
    let c_vmovntdq256 = [
        0x0f, 0x29, 0x07, // 0x4000: movaps [rdi], xmm0 (proves 16B alignment only!)
        0x0f, 0x29, 0x47, 0x10, // 0x4003: movaps [rdi+16], xmm0 (proves [0..32) writable!)
        0x39, 0xd8, // 0x4007: cmp eax, ebx
        0xc5, 0xfd, 0xe7, 0x07, // 0x4009: vmovntdq [rdi], ymm0 (requires 32B alignment!)
        0x31, 0xc0, // 0x400d: xor eax, eax
        0xc3, // 0x400f: ret
    ];
    let b2 = compile_ro(&c_vmovntdq256, false);
    assert!(
        preserves_cmp_at(&b2, 0x4007, 0x4009, 0x400d),
        "256-bit vmovntdq [rdi] after 16B-aligned movaps must keep faulting and preserve cmp flags: recipes={:?} code={:08x?}",
        b2.flag_recipes,
        b2.code
    );

    // 3. `plain_rsp` path: `movups xmm0, [rsp]; cmp eax, ebx; movntdqa xmm1, [rsp]; xor eax, eax; ret`
    let c_rsp_movntdqa = [
        0x0f, 0x10, 0x04, 0x24, // 0x4000: movups xmm0, [rsp]
        0x39, 0xd8, // 0x4004: cmp eax, ebx
        0x66, 0x0f, 0x38, 0x2a, 0x0c, 0x24, // 0x4006: movntdqa xmm1, [rsp]
        0x31, 0xc0, // 0x400c: xor eax, eax
        0xc3, // 0x400e: ret
    ];
    let b3 = compile_ro(&c_rsp_movntdqa, false);
    assert!(
        preserves_cmp_at(&b3, 0x4004, 0x4006, 0x400c),
        "movntdqa [rsp] after movups [rsp] must not suppress alignment fault: recipes={:?} code={:08x?}",
        b3.flag_recipes,
        b3.code
    );

    // 4. Bounded-index path: `movups [rdi], xmm0; movups [rdi+16], xmm0; and ecx, 1; cmp eax, ebx; movntdq [rdi+rcx*8], xmm0; xor eax, eax; ret`
    let c_idx_movntdq = [
        0x0f, 0x11, 0x07, // 0x4000: movups [rdi], xmm0
        0x0f, 0x11, 0x47, 0x10, // 0x4003: movups [rdi+16], xmm0
        0x83, 0xe1, 0x01, // 0x4007: and ecx, 1 (proves 0 <= rcx <= 1)
        0x39, 0xd8, // 0x400a: cmp eax, ebx
        0x66, 0x0f, 0xe7, 0x04, 0xcf, // 0x400c: movntdq [rdi+rcx*8], xmm0
        0x31, 0xc0, // 0x4011: xor eax, eax
        0xc3, // 0x4013: ret
    ];
    let b4 = compile_ro(&c_idx_movntdq, false);
    assert!(
        preserves_cmp_at(&b4, 0x400a, 0x400c, 0x4011),
        "indexed movntdq [rdi+rcx*8] must be excluded from bounded-index fault suppression: recipes={:?} code={:08x?}",
        b4.flag_recipes,
        b4.code
    );

    // 5. RIP-relative read-only `.rodata` alignment guard (`ro_safe`):
    //    Unaligned `movntdqa [0x5004]` (16B misaligned) and 256-bit `vmovntdqa [0x5010]` (32B misaligned)
    //    MUST NOT get `ro_safe = true`, while 32B-aligned `vmovntdqa [0x5000]` on `.rodata` IS safe!
    let c_ro_movntdqa_unaligned = [
        0x39, 0xd8, // 0x4000: cmp eax, ebx
        0x66, 0x0f, 0x38, 0x2a, 0x0d, 0xf9, 0x0f, 0x00, 0x00, // 0x4002: movntdqa xmm1, [0x5004] (unaligned 16B!)
        0x31, 0xc0, // 0x400b: xor eax, eax
        0xc3,
    ];
    let b5a = compile_ro(&c_ro_movntdqa_unaligned, true);
    assert!(
        preserves_cmp_at(&b5a, 0x4000, 0x4002, 0x400b),
        "unaligned RIP-relative rodata movntdqa [0x5004] must NOT set ro_safe=true: recipes={:?}",
        b5a.flag_recipes
    );

    let c_ro_vmovntdqa256_unaligned = [
        0x39, 0xd8, // 0x4000: cmp eax, ebx
        0xc4, 0xe2, 0x7d, 0x2a, 0x0d, 0x05, 0x10, 0x00, 0x00, // 0x4002: vmovntdqa ymm1, [0x5010] (16B, not 32B!)
        0x31, 0xc0, // 0x400b: xor eax, eax
        0xc3,
    ];
    let b5b = compile_ro(&c_ro_vmovntdqa256_unaligned, true);
    assert!(
        preserves_cmp_at(&b5b, 0x4000, 0x4002, 0x400b),
        "16B-aligned (32B-unaligned) RIP-relative rodata vmovntdqa ymm1, [0x5010] must NOT set ro_safe=true: recipes={:?}",
        b5b.flag_recipes
    );

    let c_ro_vmovntdqa256_aligned = [
        0x39, 0xd8, // 0x4000: cmp eax, ebx
        0xc4, 0xe2, 0x7d, 0x2a, 0x0d, 0xf5, 0x0f, 0x00, 0x00, // 0x4002: vmovntdqa ymm1, [0x5000] (32B aligned!)
        0x31, 0xc0, // 0x400b: xor eax, eax
        0xc3,
    ];
    let b5c = compile_ro(&c_ro_vmovntdqa256_aligned, true);
    assert!(
        !preserves_cmp_at(&b5c, 0x4000, 0x4002, 0x400b),
        "positive control: 32B-aligned RIP-relative rodata vmovntdqa ymm1, [0x5000] should set ro_safe=true: recipes={:?}",
        b5c.flag_recipes
    );
}
