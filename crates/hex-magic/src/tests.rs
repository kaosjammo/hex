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
