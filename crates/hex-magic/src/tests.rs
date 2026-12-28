use super::*;
use iced_x86::{Code, Mnemonic};

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

const EXCEPTION: usize = 0x108 + 3 * 8;

// A tiny PE32+ built in memory so tests don't require the toolchain cache.
// The exception and import directories share a padded section.
fn fixture() -> Vec<u8> {
    let mut b = vec![0; 0x600];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x88].copy_from_slice(b"PE\0\0\x64\x86\x02\0");
    b[0x94] = 0xf0; // size of optional header
    b[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    put32(&mut b, 0x104, 16);
    put32(&mut b, EXCEPTION, 0x2000);
    put32(&mut b, EXCEPTION + 4, 24);
    put32(&mut b, 0x110, 0x2040);
    put32(&mut b, 0x114, 40);
    for (header, name, size, rva, raw) in [
        (0x188, ".text", 6, 0x1000, 0x200),
        (0x1b0, ".pdata", 0x100, 0x2000, 0x400),
    ] {
        b[header..header + name.len()].copy_from_slice(name.as_bytes());
        put32(&mut b, header + 8, size);
        put32(&mut b, header + 12, rva);
        put32(&mut b, header + 16, 0x200);
        put32(&mut b, header + 20, raw);
    }
    b[0x200..0x206].copy_from_slice(&[0x48, 0x89, 0xc8, 0xc3, 0xcc, 0x90]);
    for (n, value) in [0x1000, 0x1004, 0x2020, 0x1005, 0x1006, 0x2024]
        .into_iter()
        .enumerate()
    {
        put32(&mut b, 0x400 + 4 * n, value);
    }
    // No original thunk array. Read the named and ordinal imports from the IAT.
    put32(&mut b, 0x44c, 0x2080);
    put32(&mut b, 0x450, 0x2090);
    b[0x480..0x488].copy_from_slice(b"test.dll");
    put32(&mut b, 0x490, 0x20b0);
    b[0x498..0x4a0].copy_from_slice(&0x8000000000000017u64.to_le_bytes());
    b[0x4b2..0x4b6].copy_from_slice(b"Test");
    b
}

#[test]
fn extracts_records_imports_and_separate_sweeps() {
    let p = scan(&fixture()).unwrap();
    assert_eq!(
        p.functions,
        [
            RuntimeFunction {
                begin_address: 0x1000,
                end_address: 0x1004,
                unwind_info_address: 0x2020
            },
            RuntimeFunction {
                begin_address: 0x1005,
                end_address: 0x1006,
                unwind_info_address: 0x2024
            }
        ]
    );
    assert_eq!(p.imports["test.dll"], ["Test", "#23"]);
    assert_eq!(p.text_range, 0x1000..0x1006);
    assert_eq!(p.covered_bytes, 5);
    assert_eq!(p.pdata.instructions, 3);
    assert_eq!(p.text.instructions, 4);
    assert_eq!(p.pdata.forms[&Code::Mov_rm64_r64], 1);
    assert!(!p.pdata.mnemonics.contains_key(&Mnemonic::Int3));
    assert_eq!(p.text.mnemonics[&Mnemonic::Int3], 1);
}

#[test]
fn resets_at_function_boundaries_and_keeps_invalid_rvas() {
    let mut b = fixture();
    b[0x200..0x206].copy_from_slice(&[0x90, 0x90, 0x90, 0x0f, 0x0b, 0xc3]);
    let p = scan(&b).unwrap();
    assert_eq!(p.pdata.invalid, [0x1003..0x1004]);
    assert_eq!(p.pdata.mnemonics[&Mnemonic::Ret], 1);
    assert_eq!(p.text.mnemonics[&Mnemonic::Ud2], 1);
    assert!(p.text.invalid.is_empty());
}

#[test]
fn overlap_only_counts_once_towards_coverage() {
    let mut b = fixture();
    put32(&mut b, 0x40c, 0x1003);
    let p = scan(&b).unwrap();
    assert_eq!(p.covered_bytes, 6);
    assert_eq!(p.pdata.mnemonics[&Mnemonic::Ret], 2);
}

#[test]
fn missing_directory_still_profiles_leaf_code() {
    let mut b = fixture();
    b[EXCEPTION..EXCEPTION + 8].fill(0);
    let p = scan(&b).unwrap();
    assert!(p.functions.is_empty());
    assert_eq!(p.covered_bytes, 0);
    assert_eq!(p.text.instructions, 4);
    let mut output = vec![];
    p.markdown("test.exe", &mut output).unwrap();
    assert!(String::from_utf8(output).unwrap().contains("`#23`"));
}

#[test]
fn rejects_non_amd64_partial_records_and_unmapped_ranges() {
    for (offset, value) in [
        (0x84, 0x0002aa64),
        (EXCEPTION + 4, 23),
        (0x404, 0x1000),
        (0x404, 0x1200),
    ] {
        let mut b = fixture();
        put32(&mut b, offset, value);
        assert!(scan(&b).is_err(), "offset {offset:#x}");
    }
    assert!(scan(b"MZ").is_err());
}

#[test]
fn categories_use_forms_and_prefixes() {
    let mut c = Counts::default();
    c.decode(
        0x1000,
        &[
            0xf3, 0xa5, // rep movsd
            0xf2, 0x0f, 0x10, 0xc1, // movsd xmm0,xmm1
            0xf0, 0xff, 0x00, // lock inc [rax]
            0x87, 0x08, // xchg [rax],ecx
            0x87, 0xc8, // xchg eax,ecx
            0xd9, 0xf8, // fprem
            0xc5, 0xf8, 0x77, // vzeroupper
            0xc5, 0xe5, 0x74, 0x09, // vpcmpeqb ymm1,ymm3,[rcx]
            0xf3, 0x0f, 0xbc, 0xc0, // tzcnt eax,eax
            0xcc, // int3
        ],
    );
    assert_eq!(c.mnemonics[&Mnemonic::Movsd], 2);
    assert_eq!(c.categories[&Category::Atomics], 2);
    for category in [
        Category::String,
        Category::Sse2,
        Category::Base,
        Category::X87,
        Category::Avx,
        Category::Avx2,
        Category::Bmi1,
        Category::System,
    ] {
        assert_eq!(c.categories[&category], 1);
    }
    assert_eq!(c.instructions, 10);
    assert_eq!(c.forms.len(), 9);
    // Memory and register XCHG share a Code, but only the memory form is atomic.
    assert_eq!(c.forms[&Code::Xchg_rm32_r32], 2);
    assert!(c.invalid.is_empty());
}

use grimoire::{Error, Grimoire, patch_va_relocs};

const PREFERRED: u64 = 0x1_4000_0000;
const ACTUAL: u64 = 0x7ff7_9c00_0000;
const CALL: &[u8] = &[
    0x48, 0x8d, 0x05, 0x34, 0x02, 0, 0, // lea rax,[rip+0x234]
    0x48, 0x8d, 0x15, 0xf2, 0xef, 0xff, 0xff, // lea rdx,[rip-0x100e]
    0xe8, 0x40, 0, 0, 0, // call base+0x1053
];

fn executable(code: &[u8]) -> Vec<u8> {
    let mut b = fixture();
    b[0xb0..0xb8].copy_from_slice(&PREFERRED.to_le_bytes());
    put32(&mut b, 0xd0, 0x3000);
    put32(&mut b, 0xa8, 0x1000);
    put32(&mut b, 0x188 + 36, 0x60000020);
    put32(&mut b, 0x188 + 8, code.len() as u32);
    put32(&mut b, EXCEPTION + 4, 12);
    put32(&mut b, 0x404, 0x1000 + code.len() as u32);
    b[0x200..0x200 + code.len()].copy_from_slice(code);
    b
}

fn pack(code: &[u8]) -> Grimoire {
    aot::compile(&executable(code), Default::default())
        .unwrap()
        .pack
}

#[test]
fn follows_loops_calls_and_branch_arms_without_sweeping_data() {
    let code = [
        0x90, // entry
        0x48, 0xff, 0xc9, 0x75, 0xfb, // 1: dec rcx; jne 1
        0xe8, 0x04, 0, 0, 0, // 6: call 15
        0xeb, 0x03, // 11: jmp 16
        0x90, 0x90, // unreachable
        0xc3, 0xc3,
    ];
    let p = pack(&code);
    assert_eq!(
        p.blocks
            .iter()
            .map(|b| b.guest_rva - 0x1000)
            .collect::<Vec<_>>(),
        [0, 1, 6, 11, 15, 16]
    );
    assert_eq!(p.lookup(0x1000).unwrap().guest_len, 1);
    assert_eq!(p.lookup(0x1001).unwrap().insn_count, 2);
    assert_eq!(p.lookup(0x1001).unwrap().link_len, 2);
    assert!(p.lookup(0x100d).is_none());
    assert!(
        p.links
            .iter()
            .any(|l| l.is_call == 1 && l.target_rva == 0x100f)
    );
    assert_eq!(Grimoire::from_bytes(&p.to_bytes().unwrap()).unwrap(), p);
    let fused = aot::compile(
        &executable(&code),
        aot::Options {
            charm_default: true,
            max_functions: Some(1),
        },
    )
    .unwrap()
    .pack;
    assert_eq!(fused.lookup(0x1001).unwrap().link_len, 1);
    assert_ne!(p.charm_flags, fused.charm_flags);
    assert_eq!(fused.blocks.len(), p.blocks.len());
    fused.to_bytes().unwrap();
}

#[test]
fn skips_bad_records_unsupported_instructions_and_non_executable_data() {
    let mut b = executable(&[0x90, 0xf4, 0xc3]); // HLT unsupported by SPELL
    put32(&mut b, EXCEPTION + 4, 36);
    put32(&mut b, 0x40c, 0x2000);
    put32(&mut b, 0x410, 0x2008);
    put32(&mut b, 0x418, 0x1001);
    put32(&mut b, 0x41c, 0x1000);
    let result = aot::compile(&b, Default::default()).unwrap();
    assert_eq!(result.functions_scanned, 3);
    assert_eq!(result.pack.blocks.len(), 2);
    assert_eq!(result.pack.lookup(0x1000).unwrap().guest_len, 1);
    assert!(result.pack.lookup(0x1001).is_none());
    assert!(result.pack.lookup(0x1002).is_some());
    let limited = aot::compile(
        &b,
        aot::Options {
            max_functions: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(limited.functions_scanned, 1);
    assert_eq!(limited.pack, result.pack);
    let long = pack(&[0x90; 257]);
    assert_eq!(long.blocks.len(), 3);
    assert_eq!(long.blocks[0].insn_count, 128);
    assert_eq!(long.blocks[0].unwind_len, 0);
}

#[test]
fn fixed_sequences_rebase_all_lanes_and_preserve_other_words() {
    let mut p = pack(CALL);
    assert_eq!(
        p.relocs.iter().map(|r| r.rva).collect::<Vec<_>>(),
        [0x123b, 0, 0x1053, 0x1013]
    );
    let original = p.code.clone();
    for base in [0, ACTUAL, 0xabcd_ffff_ffff_f000, PREFERRED] {
        p.rebase(base).unwrap();
        for r in &p.relocs {
            let va = base + u64::from(r.rva);
            for (k, op) in [0xd2800000, 0xf2a00000, 0xf2c00000, 0xf2e00000]
                .into_iter()
                .enumerate()
            {
                assert_eq!(
                    p.code[r.word_offset as usize + k],
                    op | (((va >> (k * 16)) as u32 & 0xffff) << 5) | u32::from(r.reg)
                );
            }
        }
    }
    assert_eq!(p.code, original);
    let mut bad = p.relocs.clone();
    bad[3].word_offset = u32::MAX;
    assert_eq!(
        patch_va_relocs(&mut p.code, &bad, ACTUAL),
        Err(Error::Relocation)
    );
    assert_eq!(p.rebase(u64::MAX), Err(Error::AddressOverflow));
    assert_eq!(p.code, original);
    // A literal exactly at the exclusive upper bound must stay compact.
    let mut bytes = vec![0x48, 0xb8];
    bytes.extend_from_slice(&(PREFERRED + 0x3000).to_le_bytes());
    bytes.push(0xc3);
    let p = pack(&bytes);
    assert!(p.relocs.is_empty());
    assert_eq!(
        p.code,
        hex_charm::compile_block(PREFERRED + 0x1000, &bytes, Default::default()).code
    );
}

#[test]
fn rejects_corrupt_truncated_and_inconsistent_packs() {
    let mut p = pack(CALL);
    let mut raw = p.to_bytes().unwrap();
    assert_eq!(&raw[..8], grimoire::MAGIC);
    for i in 0..raw.len() {
        assert!(Grimoire::from_bytes(&raw[..i]).is_err());
    }
    raw[0] ^= 1;
    assert_eq!(Grimoire::from_bytes(&raw), Err(Error::Magic));
    raw[0] ^= 1;
    raw[8] ^= 1;
    assert_eq!(Grimoire::from_bytes(&raw), Err(Error::Version));
    raw[8] ^= 1;
    raw[80] ^= 1;
    assert_eq!(Grimoire::from_bytes(&raw), Err(Error::Checksum));
    put32(&mut raw, 44, u32::MAX);
    assert_eq!(Grimoire::from_bytes(&raw), Err(Error::Length));
    p.blocks[0].code_word_offset = u32::MAX;
    assert_eq!(p.to_bytes(), Err(Error::Directory));
    p.blocks[0].code_word_offset = 0;
    p.relocs[0].reg = 31;
    assert_eq!(p.to_bytes(), Err(Error::Relocation));
    p.relocs[0].reg = 12;
    p.links[0].host_offset = 1;
    assert_eq!(p.to_bytes(), Err(Error::Link));
    p.links[0].host_offset = (p.code.len() as u32 - 1) * 4;
    p.unwind[0].guest_len = 0;
    assert_eq!(p.to_bytes(), Err(Error::Unwind));
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
#[test]
fn aarch64_rebased_hexpack_executes_bit_exactly_like_runtime_jit() {
    use hex_state::{BlockFn, ExitKind, GuestState, RAX, RDX, RSP};
    unsafe extern "C" {
        fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
        fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
        fn munmap(addr: *mut u8, len: usize) -> i32;
        fn __clear_cache(start: *mut u8, end: *mut u8);
    }
    let bytes = pack(CALL).to_bytes().unwrap();
    let mut loaded = Grimoire::from_bytes(&bytes).unwrap();
    assert_eq!(loaded.preferred_base, PREFERRED);
    loaded.rebase(ACTUAL).unwrap();
    let ip = ACTUAL + 0x1000;
    let jit = hex_charm::compile_block(ip, CALL, Default::default());
    assert!(jit.relocs.is_empty());
    assert_ne!(jit.code, loaded.code);
    let mut stack = [0u64; 8];
    let mut run = |code: &[u32]| {
        stack.fill(0);
        let mut state = GuestState {
            rip: ip,
            ..Default::default()
        };
        state.gpr[RSP] = stack.as_mut_ptr().wrapping_add(stack.len()) as u64;
        let n = std::mem::size_of_val(code);
        // SAFETY: only locally compiled fixture code is executed. Its sole
        // memory operand pushes into the live stack above. Transition RW to
        // RX and synchronise the I-cache before calling the BlockFn entry.
        unsafe {
            let p = mmap(std::ptr::null_mut(), n, 3, 0x22, -1, 0);
            assert_ne!(p as isize, -1);
            std::ptr::copy_nonoverlapping(code.as_ptr(), p.cast(), code.len());
            assert_eq!(mprotect(p, n, 5), 0);
            __clear_cache(p, p.add(n));
            let entry: BlockFn = std::mem::transmute(p);
            entry(&mut state);
            assert_eq!(munmap(p, n), 0);
        }
        (state, stack)
    };
    let result = run(&loaded.code);
    assert_eq!(result, run(&jit.code));
    let (state, stack) = result;
    assert_eq!(state.gpr[RAX], ACTUAL + 0x123b);
    assert_eq!(state.gpr[RDX], ACTUAL);
    assert_eq!(state.rip, ACTUAL + 0x1053);
    assert_eq!(state.exit_kind, ExitKind::Call as u32);
    assert_eq!(stack[7], ACTUAL + 0x1013);
}

#[test]
fn lazy_pack_validates_and_rebases_only_the_selected_block() {
    let mut pack = pack(&[CALL, CALL, &[0xc3]].concat());
    let mut bytes = pack.to_bytes().unwrap();
    let open = |data: &[u8]| {
        let pack = grimoire::LazyPack::open(data, |pos, out| {
            out.copy_from_slice(&data[pos..pos + out.len()]);
            true
        })?;
        Ok::<_, grimoire::Error>(pack.header)
    };
    assert!(open(&bytes).unwrap().block_count >= 2);
    let view = grimoire::LazyPack::open(&bytes, |pos, out| {
        out.copy_from_slice(&bytes[pos..pos + out.len()]);
        true
    })
    .unwrap();
    assert!(view.materialise(0, ACTUAL).unwrap().is_none());
    pack.rebase(ACTUAL).unwrap();
    for b in &pack.blocks {
        let single = view.materialise(b.guest_rva, ACTUAL).unwrap().unwrap();
        let start = b.code_word_offset as usize;
        assert_eq!(single.blocks.len(), 1);
        assert_eq!(
            single.code,
            pack.code[start..start + b.code_word_len as usize]
        );
        assert_eq!(single.blocks[0].pins, b.pins);
        assert_eq!(single.unwind.len(), b.unwind_len as usize);
    }
    bytes[80] ^= 1;
    assert_eq!(open(&bytes), Err(grimoire::Error::Checksum));
}
