//! Verified inline ARM64EC fast paths for Windows QPC/QPF exports and
//! statically-linked MSVC CRT routines (`_Query_perf_counter`, `memcmp`,
//! `memcpy`/`memmove`, `memset`, `strlen`, `strcmp`).
//!
//! Every match checks full read-only coverage, exact machine code bytes, and
//! relocation/jump-table invariants, and records all code/IAT/jump-table ranges
//! with `hex-ward` so SMC or IAT hooks revoke the stub automatically.

use alloc::vec::Vec;
use hex_spell::arm64::{Asm, ZR};

#[cfg(target_arch = "arm64ec")]
use core::sync::atomic::{AtomicU64, Ordering};

const DMB_ST: u32 = 0xd503_3abf;

#[cfg(target_arch = "arm64ec")]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryPerformanceCounter(counter: *mut u64, freq: *mut u64) -> i32;
}

#[cfg(target_arch = "arm64ec")]
unsafe extern "C" {
    #[link_name = "#hex_v2_fast_qpc"]
    fn hex_v2_fast_qpc();
}

#[cfg(target_arch = "arm64ec")]
#[unsafe(no_mangle)]
pub extern "C" fn hex_rune_query_perf_counter(out: *mut u64) -> i32 {
    unsafe { NtQueryPerformanceCounter(out, core::ptr::null_mut()) }
}

#[cfg(target_arch = "arm64ec")]
static WINE_QPC_FREQ: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "arm64ec")]
pub fn wine_qpc_frequency() -> Option<u64> {
    let cached = WINE_QPC_FREQ.load(Ordering::Acquire);
    if cached != 0 {
        return (cached != u64::MAX).then_some(cached);
    }
    let mut counter = 0u64;
    let mut freq = 0u64;
    let status = unsafe { NtQueryPerformanceCounter(&mut counter, &mut freq) };
    if status >= 0 && freq != 0 && freq != u64::MAX {
        WINE_QPC_FREQ.store(freq, Ordering::Release);
        Some(freq)
    } else {
        WINE_QPC_FREQ.store(u64::MAX, Ordering::Release);
        None
    }
}

#[cfg(target_arch = "arm64ec")]
pub fn fast_qpc_trampoline() -> usize {
    hex_v2_fast_qpc as *const () as usize
}

/// Inline `QueryPerformanceFrequency(rcx=out) -> eax=1` / `RtlQueryPerformanceFrequency`.
/// Falls back to the native ARM64EC export on NULL so exact Wine exception/error semantics hold.
pub fn compile_inline_qpf_stub(
    freq: u64,
    target_f: u64,
    entry_thunk: u64,
    order_memory: bool,
) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate (offset 0)
    let null_br = a.cbz(0, 64);
    a.imm(9, freq);
    if order_memory {
        a.emit(DMB_ST);
    }
    a.str_uimm(9, 0, 0, 64); // store before popping RSP for exact SEH on bad pointers
    a.imm(8, 1);
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    a.patch(null_br);
    let fallback = hex_charm::v2::compile_ec_stub(target_f, entry_thunk);
    for &w in &fallback[1..] {
        a.emit(w);
    }
    a.code
}

/// Inline `QueryPerformanceCounter(rcx=out) -> eax=1` / `RtlQueryPerformanceCounter`.
/// Calls `NtQueryPerformanceCounter` directly via `#hex_v2_fast_qpc`, bypassing the
/// ARM64EC entry_thunk + kernel32 + kernelbase + RetToEntryThunk round-trip while
/// preserving Wine's exact clock source, monotonicity, ABI, and SEH behavior.
pub fn compile_inline_qpc_stub(
    fast_qpc_fn: usize,
    target_f: u64,
    entry_thunk: u64,
    order_memory: bool,
) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate (offset 0)
    let null_br = a.cbz(0, 64);
    a.stp_pre(30, 0, 31, -16);
    let ldr_pos = a.pos();
    a.emit(0); // patched to: ldr x10, .Lfn_lit
    a.emit(0xd63f_0140); // blr x10 (#hex_v2_fast_qpc -> x9=counter, w10=NTSTATUS)
    a.ldp_post(30, 0, 31, 16);
    let err_br = a.cbnz(10, 32);
    if order_memory {
        a.emit(DMB_ST);
    }
    a.str_uimm(9, 0, 0, 64);
    a.imm(8, 1);
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    let lit_pos = a.pos();
    a.emit(fast_qpc_fn as u32);
    a.emit((fast_qpc_fn as u64 >> 32) as u32);
    a.code[ldr_pos] = 0x5800_0000 | (((lit_pos - ldr_pos) as u32) << 5) | 10;
    a.patch(null_br);
    a.patch(err_br);
    let fallback = hex_charm::v2::compile_ec_stub(target_f, entry_thunk);
    for &w in &fallback[1..] {
        a.emit(w);
    }
    a.code
}

/// Inline MSVC `_Query_perf_counter() -> rax` wrapper stub.
/// Mirrors the exact `[rsp + 8]` home-space write before popping guest RSP.
pub fn compile_inline_qpc_wrapper_stub(fast_qpc_fn: usize, order_memory: bool) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate (offset 0)
    a.str_pre(30, 31, -16, 64);
    let ldr_pos = a.pos();
    a.emit(0); // patched to: ldr x10, .Lfn_lit
    a.emit(0xd63f_0140); // blr x10
    a.ldr_post(30, 31, 16, 64);
    let err_br = a.cbnz(10, 32);
    if order_memory {
        a.emit(DMB_ST);
    }
    a.str_uimm(9, 15, 8, 64);
    a.mov(8, 9);
    let done_br = a.b_uncond();
    a.patch(err_br);
    a.ldr_uimm(8, 15, 8, 64);
    a.patch(done_br);
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    let lit_pos = a.pos();
    a.emit(fast_qpc_fn as u32);
    a.emit((fast_qpc_fn as u64 >> 32) as u32);
    a.code[ldr_pos] = 0x5800_0000 | (((lit_pos - ldr_pos) as u32) << 5) | 10;
    a.code
}

/// Inline MSVC `_Query_perf_frequency() -> rax` wrapper stub.
pub fn compile_inline_qpf_wrapper_stub(freq: u64, order_memory: bool) -> Vec<u32> {
    let mut a = Asm::default();
    a.emit(0xd503_201f); // revocable NOP gate (offset 0)
    a.imm(9, freq);
    if order_memory {
        a.emit(DMB_ST);
    }
    a.str_uimm(9, 15, 8, 64);
    a.mov(8, 9);
    a.stur(ZR, 16, hex_state::lazy_flags::OP_OFF, 64);
    a.ldr_post(6, 15, 8, 64);
    a.emit(0xd65f_03c0);
    a.code
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaticQpcIat {
    None,
    Counter,
    Frequency,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaticCrtKind {
    QueryPerfCounterWrapper,
    QueryPerfFrequencyWrapper,
    Memcmp,
    Memcpy,
    Memset,
    Strlen,
    Strcmp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticCrtMatch {
    pub kind: StaticCrtKind,
    pub guest_len: usize,
    pub extra_range: Option<(u64, usize)>,
}

const QPC_WRAP_PREFIX: [u8; 11] = [
    0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
    0x48, 0x8d, 0x4c, 0x24, 0x30, // lea rcx, [rsp + 0x30]
    0xff, 0x15, // call [rip + disp32]
];
const QPC_WRAP_SUFFIX: [u8; 10] = [
    0x48, 0x8b, 0x44, 0x24, 0x30, // mov rax, [rsp + 0x30]
    0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
    0xc3, // ret
];

// MSVC VCRUNTIME x64 `memcmp` (199 bytes, 100% position-independent).
const MSVC_MEMCMP: [u8; 199] = [
    0x48, 0x2b, 0xd1, 0x49, 0x83, 0xf8, 0x08, 0x72, 0x22, 0xf6, 0xc1, 0x07, 0x74, 0x14, 0x66, 0x90,
    0x8a, 0x01, 0x3a, 0x04, 0x11, 0x75, 0x2c, 0x48, 0xff, 0xc1, 0x49, 0xff, 0xc8, 0xf6, 0xc1, 0x07,
    0x75, 0xee, 0x4d, 0x8b, 0xc8, 0x49, 0xc1, 0xe9, 0x03, 0x75, 0x1f, 0x4d, 0x85, 0xc0, 0x74, 0x0f,
    0x8a, 0x01, 0x3a, 0x04, 0x11, 0x75, 0x0c, 0x48, 0xff, 0xc1, 0x49, 0xff, 0xc8, 0x75, 0xf1, 0x48,
    0x33, 0xc0, 0xc3, 0x1b, 0xc0, 0x83, 0xd8, 0xff, 0xc3, 0x90, 0x49, 0xc1, 0xe9, 0x02, 0x74, 0x37,
    0x48, 0x8b, 0x01, 0x48, 0x3b, 0x04, 0x11, 0x75, 0x5b, 0x48, 0x8b, 0x41, 0x08, 0x48, 0x3b, 0x44,
    0x11, 0x08, 0x75, 0x4c, 0x48, 0x8b, 0x41, 0x10, 0x48, 0x3b, 0x44, 0x11, 0x10, 0x75, 0x3d, 0x48,
    0x8b, 0x41, 0x18, 0x48, 0x3b, 0x44, 0x11, 0x18, 0x75, 0x2e, 0x48, 0x83, 0xc1, 0x20, 0x49, 0xff,
    0xc9, 0x75, 0xcd, 0x49, 0x83, 0xe0, 0x1f, 0x4d, 0x8b, 0xc8, 0x49, 0xc1, 0xe9, 0x03, 0x74, 0x9b,
    0x48, 0x8b, 0x01, 0x48, 0x3b, 0x04, 0x11, 0x75, 0x1b, 0x48, 0x83, 0xc1, 0x08, 0x49, 0xff, 0xc9,
    0x75, 0xee, 0x49, 0x83, 0xe0, 0x07, 0xeb, 0x83, 0x48, 0x83, 0xc1, 0x08, 0x48, 0x83, 0xc1, 0x08,
    0x48, 0x83, 0xc1, 0x08, 0x48, 0x8b, 0x0c, 0x0a, 0x48, 0x0f, 0xc8, 0x48, 0x0f, 0xc9, 0x48, 0x3b,
    0xc1, 0x1b, 0xc0, 0x83, 0xd8, 0xff, 0xc3,
];

// MSVC VCRUNTIME x64 `strlen` (168 bytes, 100% position-independent).
const MSVC_STRLEN: [u8; 168] = [
    0x48, 0x8b, 0xc1, 0x48, 0xf7, 0xd9, 0x48, 0xa9, 0x07, 0x00, 0x00, 0x00, 0x74, 0x0f, 0x66, 0x90,
    0x8a, 0x10, 0x48, 0xff, 0xc0, 0x84, 0xd2, 0x74, 0x5f, 0xa8, 0x07, 0x75, 0xf3, 0x49, 0xb8, 0xff,
    0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0x7e, 0x49, 0xbb, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x81, 0x48, 0x8b, 0x10, 0x4d, 0x8b, 0xc8, 0x48, 0x83, 0xc0, 0x08, 0x4c, 0x03, 0xca, 0x48, 0xf7,
    0xd2, 0x49, 0x33, 0xd1, 0x49, 0x23, 0xd3, 0x74, 0xe8, 0x48, 0x8b, 0x50, 0xf8, 0x84, 0xd2, 0x74,
    0x51, 0x84, 0xf6, 0x74, 0x47, 0x48, 0xc1, 0xea, 0x10, 0x84, 0xd2, 0x74, 0x39, 0x84, 0xf6, 0x74,
    0x2f, 0x48, 0xc1, 0xea, 0x10, 0x84, 0xd2, 0x74, 0x21, 0x84, 0xf6, 0x74, 0x17, 0xc1, 0xea, 0x10,
    0x84, 0xd2, 0x74, 0x0a, 0x84, 0xf6, 0x75, 0xb9, 0x48, 0x8d, 0x44, 0x08, 0xff, 0xc3, 0x48, 0x8d,
    0x44, 0x08, 0xfe, 0xc3, 0x48, 0x8d, 0x44, 0x08, 0xfd, 0xc3, 0x48, 0x8d, 0x44, 0x08, 0xfc, 0xc3,
    0x48, 0x8d, 0x44, 0x08, 0xfb, 0xc3, 0x48, 0x8d, 0x44, 0x08, 0xfa, 0xc3, 0x48, 0x8d, 0x44, 0x08,
    0xf9, 0xc3, 0x48, 0x8d, 0x44, 0x08, 0xf8, 0xc3,
];

// MSVC VCRUNTIME x64 `strcmp` (103 bytes, 100% position-independent).
const MSVC_STRCMP: [u8; 103] = [
    0x48, 0x2b, 0xd1, 0xf6, 0xc1, 0x07, 0x74, 0x14, 0x0f, 0xb6, 0x01, 0x3a, 0x04, 0x0a, 0x75, 0x4f,
    0x48, 0xff, 0xc1, 0x84, 0xc0, 0x74, 0x45, 0xf6, 0xc1, 0x07, 0x75, 0xec, 0x49, 0xbb, 0x80, 0x80,
    0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x49, 0xba, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe,
    0x67, 0x8d, 0x04, 0x0a, 0x25, 0xff, 0x0f, 0x00, 0x00, 0x3d, 0xf8, 0x0f, 0x00, 0x00, 0x77, 0xc8,
    0x48, 0x8b, 0x01, 0x48, 0x3b, 0x04, 0x0a, 0x75, 0xbf, 0x4e, 0x8d, 0x0c, 0x10, 0x48, 0xf7, 0xd0,
    0x48, 0x83, 0xc1, 0x08, 0x49, 0x23, 0xc1, 0x49, 0x85, 0xc3, 0x74, 0xd4, 0x33, 0xc0, 0xc3, 0x48,
    0x1b, 0xc0, 0x48, 0x83, 0xc8, 0x01, 0xc3,
];

// MSVC VCRUNTIME x64 `memcpy`/`memmove` (1661 B total).
// Relocatable fields in first 338 B: [6..10] __ImageBase disp32, [36..40] jump-table RVA.
const MSVC_MEMCPY_LEN: usize = 1661;
const MSVC_MEMCPY_P0: [u8; 6] = [0x48, 0x8b, 0xc1, 0x4c, 0x8d, 0x15];
const MSVC_MEMCPY_P1: [u8; 26] = [
    0x49, 0x83, 0xf8, 0x0f, 0x0f, 0x87, 0x0c, 0x01, 0x00, 0x00, 0x66, 0x66, 0x66, 0x66, 0x0f, 0x1f,
    0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x47, 0x8b, 0x8c, 0x82,
];
const MSVC_MEMCPY_P2: [u8; 298] = [
    0x4d, 0x03, 0xca, 0x41, 0xff, 0xe1, 0xc3, 0x90, 0x4c, 0x8b, 0x02, 0x8b, 0x4a, 0x08, 0x44, 0x0f,
    0xb7, 0x4a, 0x0c, 0x44, 0x0f, 0xb6, 0x52, 0x0e, 0x4c, 0x89, 0x00, 0x89, 0x48, 0x08, 0x66, 0x44,
    0x89, 0x48, 0x0c, 0x44, 0x88, 0x50, 0x0e, 0xc3, 0x4c, 0x8b, 0x02, 0x0f, 0xb7, 0x4a, 0x08, 0x44,
    0x0f, 0xb6, 0x4a, 0x0a, 0x4c, 0x89, 0x00, 0x66, 0x89, 0x48, 0x08, 0x44, 0x88, 0x48, 0x0a, 0xc3,
    0x0f, 0xb7, 0x0a, 0x66, 0x89, 0x08, 0xc3, 0x90, 0x8b, 0x0a, 0x44, 0x0f, 0xb7, 0x42, 0x04, 0x44,
    0x0f, 0xb6, 0x4a, 0x06, 0x89, 0x08, 0x66, 0x44, 0x89, 0x40, 0x04, 0x44, 0x88, 0x48, 0x06, 0xc3,
    0x4c, 0x8b, 0x02, 0x8b, 0x4a, 0x08, 0x44, 0x0f, 0xb7, 0x4a, 0x0c, 0x4c, 0x89, 0x00, 0x89, 0x48,
    0x08, 0x66, 0x44, 0x89, 0x48, 0x0c, 0xc3, 0x0f, 0xb7, 0x0a, 0x44, 0x0f, 0xb6, 0x42, 0x02, 0x66,
    0x89, 0x08, 0x44, 0x88, 0x40, 0x02, 0xc3, 0x90, 0x4c, 0x8b, 0x02, 0x8b, 0x4a, 0x08, 0x44, 0x0f,
    0xb6, 0x4a, 0x0c, 0x4c, 0x89, 0x00, 0x89, 0x48, 0x08, 0x44, 0x88, 0x48, 0x0c, 0xc3, 0x4c, 0x8b,
    0x02, 0x0f, 0xb7, 0x4a, 0x08, 0x4c, 0x89, 0x00, 0x66, 0x89, 0x48, 0x08, 0xc3, 0x4c, 0x8b, 0x02,
    0x0f, 0xb6, 0x4a, 0x08, 0x4c, 0x89, 0x00, 0x88, 0x48, 0x08, 0xc3, 0x4c, 0x8b, 0x02, 0x8b, 0x4a,
    0x08, 0x4c, 0x89, 0x00, 0x89, 0x48, 0x08, 0xc3, 0x8b, 0x0a, 0x44, 0x0f, 0xb7, 0x42, 0x04, 0x89,
    0x08, 0x66, 0x44, 0x89, 0x40, 0x04, 0xc3, 0x8b, 0x0a, 0x44, 0x0f, 0xb6, 0x42, 0x04, 0x89, 0x08,
    0x44, 0x88, 0x40, 0x04, 0xc3, 0x48, 0x8b, 0x0a, 0x48, 0x89, 0x08, 0xc3, 0x0f, 0xb6, 0x0a, 0x88,
    0x08, 0xc3, 0x8b, 0x0a, 0x89, 0x08, 0xc3, 0x90, 0x49, 0x83, 0xf8, 0x20, 0x77, 0x17, 0xf3, 0x0f,
    0x6f, 0x0a, 0xf3, 0x42, 0x0f, 0x6f, 0x54, 0x02, 0xf0, 0xf3, 0x0f, 0x7f, 0x09, 0xf3, 0x42, 0x0f,
    0x7f, 0x54, 0x01, 0xf0, 0xc3, 0x4e, 0x8d, 0x0c, 0x02, 0x48, 0x3b, 0xca, 0x4c, 0x0f, 0x46, 0xc9,
    0x49, 0x3b, 0xc9, 0x0f, 0x82, 0x4f, 0x04, 0x00, 0x00, 0x83,
];
const MSVC_MEMCPY_END: [u8; 16] = [
    0xc9, 0x75, 0xf0, 0x49, 0x83, 0xe0, 0x0f, 0x74, 0x03, 0x0f, 0x11, 0x10, 0x0f, 0x11, 0x01, 0xc3,
];
const MSVC_MEMCPY_JT_REL: [u32; 16] = [
    0x2e, 0x114, 0x68, 0x9f, 0x11a, 0xff, 0xf0, 0x70, 0x10d, 0xd5, 0xc6, 0x50, 0xe3, 0xb0, 0x88,
    0x30,
];

// MSVC VCRUNTIME x64 `memset` (904 B total).
// Relocatable fields in first 200 B: [9..13] __ImageBase disp32, [55..59] jump-table RVA.
const MSVC_MEMSET_LEN: usize = 904;
const MSVC_MEMSET_P0: [u8; 9] = [0x48, 0x8b, 0xc1, 0x4c, 0x8b, 0xc9, 0x4c, 0x8d, 0x15];
const MSVC_MEMSET_P1: [u8; 42] = [
    0x0f, 0xb6, 0xd2, 0x49, 0xbb, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x4c, 0x0f, 0xaf,
    0xda, 0x66, 0x49, 0x0f, 0x6e, 0xc3, 0x49, 0x83, 0xf8, 0x0f, 0x0f, 0x87, 0x83, 0x00, 0x00, 0x00,
    0x0f, 0x1f, 0x00, 0x49, 0x03, 0xc8, 0x47, 0x8b, 0x8c, 0x82,
];
const MSVC_MEMSET_P2: [u8; 141] = [
    0x4d, 0x03, 0xca, 0x41, 0xff, 0xe1, 0x4c, 0x89, 0x59, 0xf1, 0x44, 0x89, 0x59, 0xf9, 0x66, 0x44,
    0x89, 0x59, 0xfd, 0x44, 0x88, 0x59, 0xff, 0xc3, 0x4c, 0x89, 0x59, 0xf2, 0x44, 0x89, 0x59, 0xfa,
    0x66, 0x44, 0x89, 0x59, 0xfe, 0xc3, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x0f, 0x1f, 0x84,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x89, 0x59, 0xf3, 0x44, 0x89, 0x59, 0xfb, 0x44, 0x88, 0x59,
    0xff, 0xc3, 0x0f, 0x1f, 0x00, 0x4c, 0x89, 0x59, 0xf4, 0x44, 0x89, 0x59, 0xfc, 0xc3, 0x4c, 0x89,
    0x59, 0xf5, 0x66, 0x44, 0x89, 0x59, 0xfd, 0x44, 0x88, 0x59, 0xff, 0xc3, 0x4c, 0x89, 0x59, 0xf7,
    0x44, 0x88, 0x59, 0xff, 0xc3, 0x4c, 0x89, 0x59, 0xf6, 0x66, 0x44, 0x89, 0x59, 0xfe, 0xc3, 0x4c,
    0x89, 0x59, 0xf8, 0xc3, 0x90, 0x66, 0x0f, 0x6c, 0xc0, 0x49, 0x83, 0xf8, 0x20, 0x77, 0x0c, 0xf3,
    0x0f, 0x7f, 0x01, 0xf3, 0x42, 0x0f, 0x7f, 0x44, 0x01, 0xf0, 0xc3, 0x83, 0x3d,
];
const MSVC_MEMSET_END: [u8; 16] = [
    0x7f, 0x44, 0x09, 0xe0, 0xf3, 0x42, 0x0f, 0x7f, 0x44, 0x01, 0xf0, 0xf3, 0x0f, 0x7f, 0x00, 0xc3,
];
const MSVC_MEMSET_JT_REL: [u32; 16] = [
    0x52, 0x4e, 0x5b, 0x49, 0x84, 0x74, 0x57, 0x45, 0xaa, 0x97, 0xa0, 0x89, 0x80, 0x70, 0x53, 0x41,
];

fn is_range_ro(addr: u64, len: usize, is_ro: &impl Fn(u64) -> bool) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = addr.checked_add(len as u64 - 1) else {
        return false;
    };
    let mut page = addr & !0xfff;
    let last_page = end & !0xfff;
    loop {
        if !is_ro(page) {
            return false;
        }
        if page == last_page {
            return true;
        }
        page = page.wrapping_add(0x1000);
    }
}

fn verify_image_jump_table(
    rip: u64,
    disp_end: u64,
    img_disp: i32,
    jt_rva: u32,
    expected_rel: &[u32; 16],
    read_mem: &impl Fn(u64, &mut [u8]) -> usize,
    is_ro: &impl Fn(u64) -> bool,
) -> Option<u64> {
    let img_base = disp_end.wrapping_add_signed(img_disp as i64);
    if img_base == 0 || (img_base & 0xfff) != 0 || rip <= img_base {
        return None;
    }
    let func_rva = u32::try_from(rip - img_base).ok()?;
    let mut mz = [0u8; 2];
    if read_mem(img_base, &mut mz) != 2 || mz != *b"MZ" {
        return None;
    }
    let jt_addr = img_base.checked_add(jt_rva as u64)?;
    if !is_range_ro(jt_addr, 64, is_ro) {
        return None;
    }
    let mut jt_buf = [0u8; 64];
    if read_mem(jt_addr, &mut jt_buf) != 64 {
        return None;
    }
    for (i, &rel) in expected_rel.iter().enumerate() {
        let entry = u32::from_le_bytes(jt_buf[i * 4..i * 4 + 4].try_into().ok()?);
        if entry != func_rva.checked_add(rel)? {
            return None;
        }
    }
    Some(jt_addr)
}

/// Match a read-only x86-64 entrypoint against verified static MSVC CRT routines.
pub fn match_static_crt(
    rip: u64,
    read_mem: impl Fn(u64, &mut [u8]) -> usize,
    is_ro: impl Fn(u64) -> bool,
    classify_iat_qpc: impl Fn(u64) -> StaticQpcIat,
) -> Option<StaticCrtMatch> {
    let mut head = [0u8; 16];
    if read_mem(rip, &mut head) != 16 || head[0] != 0x48 {
        return None;
    }
    match head[1] {
        0x83 => {
            if head[..11] != QPC_WRAP_PREFIX {
                return None;
            }
            if !is_range_ro(rip, 25, &is_ro) {
                return None;
            }
            let mut full = [0u8; 25];
            if read_mem(rip, &mut full) != 25 || full[15..25] != QPC_WRAP_SUFFIX {
                return None;
            }
            let disp = i32::from_le_bytes(full[11..15].try_into().ok()?);
            let iat_addr = rip.wrapping_add(15).wrapping_add_signed(disp as i64);
            if !is_range_ro(iat_addr, 8, &is_ro) {
                return None;
            }
            let mut target_b = [0u8; 8];
            if read_mem(iat_addr, &mut target_b) != 8 {
                return None;
            }
            let iat_target = u64::from_le_bytes(target_b);
            let kind = match classify_iat_qpc(iat_target) {
                StaticQpcIat::Counter => StaticCrtKind::QueryPerfCounterWrapper,
                StaticQpcIat::Frequency => StaticCrtKind::QueryPerfFrequencyWrapper,
                StaticQpcIat::None => return None,
            };
            Some(StaticCrtMatch {
                kind,
                guest_len: 25,
                extra_range: Some((iat_addr, 8)),
            })
        }
        0x2b => {
            if head[2] != 0xd1 {
                return None;
            }
            if head[3] == 0x49 {
                if !is_range_ro(rip, MSVC_MEMCMP.len(), &is_ro) {
                    return None;
                }
                let mut buf = [0u8; MSVC_MEMCMP.len()];
                if read_mem(rip, &mut buf) == buf.len() && buf == MSVC_MEMCMP {
                    return Some(StaticCrtMatch {
                        kind: StaticCrtKind::Memcmp,
                        guest_len: MSVC_MEMCMP.len(),
                        extra_range: None,
                    });
                }
            } else if head[3] == 0xf6 {
                if !is_range_ro(rip, MSVC_STRCMP.len(), &is_ro) {
                    return None;
                }
                let mut buf = [0u8; MSVC_STRCMP.len()];
                if read_mem(rip, &mut buf) == buf.len() && buf == MSVC_STRCMP {
                    return Some(StaticCrtMatch {
                        kind: StaticCrtKind::Strcmp,
                        guest_len: MSVC_STRCMP.len(),
                        extra_range: None,
                    });
                }
            }
            None
        }
        0x8b => {
            if head[2] != 0xc1 {
                return None;
            }
            if head[..6] == MSVC_MEMCPY_P0 && head[10..16] == MSVC_MEMCPY_P1[..6] {
                if !is_range_ro(rip, MSVC_MEMCPY_LEN, &is_ro) {
                    return None;
                }
                let mut buf = [0u8; 338];
                if read_mem(rip, &mut buf) != buf.len()
                    || buf[..6] != MSVC_MEMCPY_P0
                    || buf[10..36] != MSVC_MEMCPY_P1
                    || buf[40..338] != MSVC_MEMCPY_P2
                {
                    return None;
                }
                let mut tail = [0u8; 16];
                if read_mem(rip + (MSVC_MEMCPY_LEN - 16) as u64, &mut tail) != 16
                    || tail != MSVC_MEMCPY_END
                {
                    return None;
                }
                let img_disp = i32::from_le_bytes(buf[6..10].try_into().ok()?);
                let jt_rva = u32::from_le_bytes(buf[36..40].try_into().ok()?);
                let jt_addr = verify_image_jump_table(
                    rip,
                    rip + 10,
                    img_disp,
                    jt_rva,
                    &MSVC_MEMCPY_JT_REL,
                    &read_mem,
                    &is_ro,
                )?;
                return Some(StaticCrtMatch {
                    kind: StaticCrtKind::Memcpy,
                    guest_len: MSVC_MEMCPY_LEN,
                    extra_range: Some((jt_addr, 64)),
                });
            }
            if head[..9] == MSVC_MEMSET_P0 && head[13..16] == MSVC_MEMSET_P1[..3] {
                if !is_range_ro(rip, MSVC_MEMSET_LEN, &is_ro) {
                    return None;
                }
                let mut buf = [0u8; 200];
                if read_mem(rip, &mut buf) != buf.len()
                    || buf[..9] != MSVC_MEMSET_P0
                    || buf[13..55] != MSVC_MEMSET_P1
                    || buf[59..200] != MSVC_MEMSET_P2
                {
                    return None;
                }
                let mut tail = [0u8; 16];
                if read_mem(rip + (MSVC_MEMSET_LEN - 16) as u64, &mut tail) != 16
                    || tail != MSVC_MEMSET_END
                {
                    return None;
                }
                let img_disp = i32::from_le_bytes(buf[9..13].try_into().ok()?);
                let jt_rva = u32::from_le_bytes(buf[55..59].try_into().ok()?);
                let jt_addr = verify_image_jump_table(
                    rip,
                    rip + 13,
                    img_disp,
                    jt_rva,
                    &MSVC_MEMSET_JT_REL,
                    &read_mem,
                    &is_ro,
                )?;
                return Some(StaticCrtMatch {
                    kind: StaticCrtKind::Memset,
                    guest_len: MSVC_MEMSET_LEN,
                    extra_range: Some((jt_addr, 64)),
                });
            }
            if head[3..6] == [0x48, 0xf7, 0xd9] {
                if !is_range_ro(rip, MSVC_STRLEN.len(), &is_ro) {
                    return None;
                }
                let mut buf = [0u8; MSVC_STRLEN.len()];
                if read_mem(rip, &mut buf) == buf.len() && buf == MSVC_STRLEN {
                    return Some(StaticCrtMatch {
                        kind: StaticCrtKind::Strlen,
                        guest_len: MSVC_STRLEN.len(),
                        extra_range: None,
                    });
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slice_reader(base: u64, img: &[u8]) -> impl Fn(u64, &mut [u8]) -> usize + '_ {
        move |addr, out| {
            let Some(off) = addr.checked_sub(base) else {
                return 0;
            };
            let off = off as usize;
            if off >= img.len() {
                return 0;
            }
            let n = out.len().min(img.len() - off);
            out[..n].copy_from_slice(&img[off..off + n]);
            n
        }
    }

    #[test]
    fn matches_qpc_and_qpf_wrappers_and_rejects_mutations() {
        let base = 0x1_4000_0000u64;
        let mut img = alloc::vec![0u8; 0x4000];
        let fn_off = 0x1000usize;
        let iat_off = 0x2000usize;
        let disp = (iat_off as i64 - (fn_off as i64 + 15)) as i32;
        img[fn_off..fn_off + 11].copy_from_slice(&QPC_WRAP_PREFIX);
        img[fn_off + 11..fn_off + 15].copy_from_slice(&disp.to_le_bytes());
        img[fn_off + 15..fn_off + 25].copy_from_slice(&QPC_WRAP_SUFFIX);
        img[iat_off..iat_off + 8].copy_from_slice(&0x7ff8_0000_1234u64.to_le_bytes());

        let m = match_static_crt(
            base + fn_off as u64,
            slice_reader(base, &img),
            |_| true,
            |t| {
                if t == 0x7ff8_0000_1234 {
                    StaticQpcIat::Counter
                } else {
                    StaticQpcIat::None
                }
            },
        );
        assert_eq!(
            m,
            Some(StaticCrtMatch {
                kind: StaticCrtKind::QueryPerfCounterWrapper,
                guest_len: 25,
                extra_range: Some((base + iat_off as u64, 8)),
            })
        );
        let m_freq = match_static_crt(
            base + fn_off as u64,
            slice_reader(base, &img),
            |_| true,
            |t| {
                if t == 0x7ff8_0000_1234 {
                    StaticQpcIat::Frequency
                } else {
                    StaticQpcIat::None
                }
            },
        );
        assert_eq!(
            m_freq,
            Some(StaticCrtMatch {
                kind: StaticCrtKind::QueryPerfFrequencyWrapper,
                guest_len: 25,
                extra_range: Some((base + iat_off as u64, 8)),
            })
        );

        // Non-RO IAT must be rejected.
        let m_rw_iat = match_static_crt(
            base + fn_off as u64,
            slice_reader(base, &img),
            |a| a < base + iat_off as u64,
            |_| StaticQpcIat::Counter,
        );
        assert_eq!(m_rw_iat, None);

        // 1-byte mutation in suffix must be rejected.
        img[fn_off + 24] = 0x90;
        let m_mut = match_static_crt(
            base + fn_off as u64,
            slice_reader(base, &img),
            |_| true,
            |_| StaticQpcIat::Counter,
        );
        assert_eq!(m_mut, None);
    }

    #[test]
    fn matches_static_memcmp_strlen_strcmp_and_rejects_mutation() {
        let base = 0x1_4000_0000u64;
        for (bytes, expected) in [
            (MSVC_MEMCMP.as_slice(), StaticCrtKind::Memcmp),
            (MSVC_STRLEN.as_slice(), StaticCrtKind::Strlen),
            (MSVC_STRCMP.as_slice(), StaticCrtKind::Strcmp),
        ] {
            let mut buf = bytes.to_vec();
            let m = match_static_crt(
                base,
                slice_reader(base, &buf),
                |_| true,
                |_| StaticQpcIat::None,
            );
            assert_eq!(
                m,
                Some(StaticCrtMatch {
                    kind: expected,
                    guest_len: bytes.len(),
                    extra_range: None,
                })
            );
            let last = buf.len() - 1;
            buf[last] ^= 1;
            let bad = match_static_crt(
                base,
                slice_reader(base, &buf),
                |_| true,
                |_| StaticQpcIat::None,
            );
            assert_eq!(bad, None);
        }
    }

    #[test]
    fn matches_static_memcpy_and_memset_with_jump_tables() {
        let base = 0x1_4000_0000u64;
        let mut img = alloc::vec![0u8; 0x8000];
        img[0] = b'M';
        img[1] = b'Z';

        // Place memcpy at rva 0x1000, jump table at rva 0x4000.
        let mc_rva = 0x1000usize;
        let mc_jt = 0x4000usize;
        img[mc_rva..mc_rva + 6].copy_from_slice(&MSVC_MEMCPY_P0);
        img[mc_rva + 6..mc_rva + 10].copy_from_slice(&(-((mc_rva + 10) as i32)).to_le_bytes());
        img[mc_rva + 10..mc_rva + 36].copy_from_slice(&MSVC_MEMCPY_P1);
        img[mc_rva + 36..mc_rva + 40].copy_from_slice(&(mc_jt as u32).to_le_bytes());
        img[mc_rva + 40..mc_rva + 338].copy_from_slice(&MSVC_MEMCPY_P2);
        img[mc_rva + MSVC_MEMCPY_LEN - 16..mc_rva + MSVC_MEMCPY_LEN]
            .copy_from_slice(&MSVC_MEMCPY_END);
        for (i, &rel) in MSVC_MEMCPY_JT_REL.iter().enumerate() {
            img[mc_jt + i * 4..mc_jt + i * 4 + 4]
                .copy_from_slice(&(mc_rva as u32 + rel).to_le_bytes());
        }

        // Place memset at rva 0x2000, jump table at rva 0x4100.
        let ms_rva = 0x2000usize;
        let ms_jt = 0x4100usize;
        img[ms_rva..ms_rva + 9].copy_from_slice(&MSVC_MEMSET_P0);
        img[ms_rva + 9..ms_rva + 13].copy_from_slice(&(-((ms_rva + 13) as i32)).to_le_bytes());
        img[ms_rva + 13..ms_rva + 55].copy_from_slice(&MSVC_MEMSET_P1);
        img[ms_rva + 55..ms_rva + 59].copy_from_slice(&(ms_jt as u32).to_le_bytes());
        img[ms_rva + 59..ms_rva + 200].copy_from_slice(&MSVC_MEMSET_P2);
        img[ms_rva + MSVC_MEMSET_LEN - 16..ms_rva + MSVC_MEMSET_LEN]
            .copy_from_slice(&MSVC_MEMSET_END);
        for (i, &rel) in MSVC_MEMSET_JT_REL.iter().enumerate() {
            img[ms_jt + i * 4..ms_jt + i * 4 + 4]
                .copy_from_slice(&(ms_rva as u32 + rel).to_le_bytes());
        }

        assert_eq!(
            match_static_crt(
                base + mc_rva as u64,
                slice_reader(base, &img),
                |_| true,
                |_| StaticQpcIat::None,
            ),
            Some(StaticCrtMatch {
                kind: StaticCrtKind::Memcpy,
                guest_len: MSVC_MEMCPY_LEN,
                extra_range: Some((base + mc_jt as u64, 64)),
            })
        );
        assert_eq!(
            match_static_crt(
                base + ms_rva as u64,
                slice_reader(base, &img),
                |_| true,
                |_| StaticQpcIat::None,
            ),
            Some(StaticCrtMatch {
                kind: StaticCrtKind::Memset,
                guest_len: MSVC_MEMSET_LEN,
                extra_range: Some((base + ms_jt as u64, 64)),
            })
        );

        // Corrupting one jump-table entry must reject the match.
        img[mc_jt] ^= 1;
        assert_eq!(
            match_static_crt(
                base + mc_rva as u64,
                slice_reader(base, &img),
                |_| true,
                |_| StaticQpcIat::None,
            ),
            None
        );
    }

    #[test]
    fn qpc_and_qpf_stubs_encode_valid_gates_and_literals() {
        let fast_fn = 0x0000_7ff8_1234_5678usize;
        let qpf = compile_inline_qpf_stub(10_000_000, 0x1000, 0x2000, true);
        assert_eq!(qpf[0], 0xd503_201f);
        assert!(qpf.contains(&DMB_ST));

        let qpc = compile_inline_qpc_stub(fast_fn, 0x1000, 0x2000, true);
        assert_eq!(qpc[0], 0xd503_201f);
        let ldr_idx = qpc
            .iter()
            .position(|&w| (w & 0xff00_001f) == 0x5800_000a)
            .expect("ldr x10 literal");
        let imm19 = ((qpc[ldr_idx] >> 5) & 0x7ffff) as usize;
        let lit_idx = ldr_idx + imm19;
        let decoded = (qpc[lit_idx] as u64) | ((qpc[lit_idx + 1] as u64) << 32);
        assert_eq!(decoded, fast_fn as u64);

        let wrap = compile_inline_qpc_wrapper_stub(fast_fn, false);
        assert_eq!(wrap[0], 0xd503_201f);
        let w_ldr = wrap
            .iter()
            .position(|&w| (w & 0xff00_001f) == 0x5800_000a)
            .expect("wrapper ldr x10 literal");
        let w_lit = w_ldr + (((wrap[w_ldr] >> 5) & 0x7ffff) as usize);
        let w_dec = (wrap[w_lit] as u64) | ((wrap[w_lit + 1] as u64) << 32);
        assert_eq!(w_dec, fast_fn as u64);

        let fwrap = compile_inline_qpf_wrapper_stub(10_000_000, true);
        assert_eq!(fwrap[0], 0xd503_201f);
        assert!(fwrap.contains(&DMB_ST));
    }
}
