use crate::{
    config, context, continuation, cpu,
    profile::{self, Phase::*},
    runtime::{area, fatal, teb},
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::{self, Relaxed}};
use hex_state::*;
use hex_ward::CompiledEntry;

static BLOCKS: AtomicU64 = AtomicU64::new(0);
static INSNS: AtomicU64 = AtomicU64::new(0);
static GUEST: AtomicU64 = AtomicU64::new(0);
static AOT: AtomicU64 = AtomicU64::new(0);
static CALLS: AtomicU64 = AtomicU64::new(0);
static COMPILED: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
pub static THREADS: AtomicU64 = AtomicU64::new(0);
static LIVE_THREADS: AtomicU64 = AtomicU64::new(0);
static MAX_LIVE_THREADS: AtomicU64 = AtomicU64::new(0);
static MULTI_THREADED: AtomicBool = AtomicBool::new(false);
static DAZ_ACTIVE: AtomicBool = AtomicBool::new(false);
static FP_EXACT_ALL: AtomicBool = AtomicBool::new(false);
const FP_EXACT_CAP: usize = 256;
static FP_EXACT_SITES: [AtomicU64; FP_EXACT_CAP] = [const { AtomicU64::new(0) }; FP_EXACT_CAP];
static EXIT_KINDS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
static ENTRY_SOURCES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

#[inline]
pub fn effective_single_thread(cfg: config::Config) -> bool {
    cfg.v2
        && cfg.single_thread
        && !cfg.strict_tso
        && !cfg.charm.v2_diag_no_barriers
        && !MULTI_THREADED.load(Ordering::Acquire)
}

#[inline]
pub fn effective_daz_active() -> bool {
    DAZ_ACTIVE.load(Ordering::Acquire)
}

#[inline]
pub fn note_mxcsr_daz(mxcsr: u32) {
    if (mxcsr & 0x40) != 0 && !DAZ_ACTIVE.swap(true, Ordering::SeqCst) {
        if config::get().v2 {
            hex_ward::flush_and_reclaim();
        } else {
            hex_ward::invalidate_all();
        }
    }
}

#[inline]
fn is_fp_exact_site(rip: u64) -> bool {
    if FP_EXACT_ALL.load(Ordering::Acquire) {
        return true;
    }
    if rip == 0 {
        return false;
    }
    let start = ((rip ^ (rip >> 12)) as usize) & (FP_EXACT_CAP - 1);
    for probe in 0..16 {
        let v = FP_EXACT_SITES[(start + probe) & (FP_EXACT_CAP - 1)].load(Ordering::Acquire);
        if v == rip {
            return true;
        }
        if v == 0 {
            return false;
        }
    }
    false
}

fn mark_fp_exact_site(rip: u64) {
    if rip == 0 || FP_EXACT_ALL.load(Ordering::Relaxed) {
        return;
    }
    let start = ((rip ^ (rip >> 12)) as usize) & (FP_EXACT_CAP - 1);
    for probe in 0..16 {
        let slot = &FP_EXACT_SITES[(start + probe) & (FP_EXACT_CAP - 1)];
        let cur = slot.load(Ordering::Acquire);
        if cur == rip {
            return;
        }
        if cur == 0
            && slot
                .compare_exchange(0, rip, Ordering::SeqCst, Ordering::Acquire)
                .is_ok()
        {
            return;
        }
        if slot.load(Ordering::Acquire) == rip {
            return;
        }
    }
    FP_EXACT_ALL.store(true, Ordering::SeqCst);
    hex_ward::invalidate_all();
}

pub fn enter_multithreaded() {
    if !MULTI_THREADED.swap(true, Ordering::SeqCst) {
        if config::get().v2 {
            hex_ward::flush_and_reclaim();
        } else {
            hex_ward::invalidate_all();
        }
    }
}

/// Called during `ProcessInit` when a large multithreaded Grimoire v2 cache
/// (`>= 4096` cached MT traces and `>= 1 MiB` `.text` span) is loaded for the
/// current image. Avoids compiling and immediately discarding thousands of
/// single-threaded startup traces before the application's first `CreateThread`,
/// without forcing MT barriers on small single-threaded or mixed test binaries.
pub fn mark_multi_threaded_from_cache() {
    MULTI_THREADED.store(true, Ordering::Release);
}

pub fn on_thread_init() {
    let prev_threads = THREADS.fetch_add(1, Ordering::SeqCst);
    let live = LIVE_THREADS.fetch_add(1, Relaxed) + 1;
    if prev_threads >= 1 || live > 1 {
        enter_multithreaded();
    }
    let mut prev = MAX_LIVE_THREADS.load(Relaxed);
    while live > prev {
        match MAX_LIVE_THREADS.compare_exchange_weak(prev, live, Relaxed, Relaxed) {
            Ok(_) => break,
            Err(p) => prev = p,
        }
    }
}

pub fn on_thread_term() {
    let mut cur = LIVE_THREADS.load(Relaxed);
    while cur > 0 {
        match LIVE_THREADS.compare_exchange_weak(cur, cur - 1, Relaxed, Relaxed) {
            Ok(_) => break,
            Err(c) => cur = c,
        }
    }
}

pub fn report() {
    let (insns, returns) = profile::report(BLOCKS.load(Relaxed));
    let stats = hex_ward::stats();
    let cfg = config::get();
    if cfg.hot {
        crate::hot::report()
    }
    crate::runtime::log(format_args!(
        "hot={} engine={} chain={} ibc={} regpin={} deadflags={} trace={} cache_mb={} profile={} diag_no_barriers={} host_arm64_features={} mt={}",
        cfg.hot as u8,
        if cfg.v2 {
            2
        } else if cfg.legacy() {
            0
        } else {
            1
        },
        cfg.chain as u8,
        cfg.ibc as u8,
        cfg.charm.reg_pinning as u8,
        cfg.charm.dead_flags as u8,
        cfg.charm.trace_fusion as u8,
        cfg.mb,
        cfg.profile as u8,
        cfg.charm.v2_diag_no_barriers as u8,
        cfg.host_arm64_features,
        MULTI_THREADED.load(Relaxed) as u8
    ));
    crate::runtime::log(format_args!(
        "ward_live_bytes={} guest_bytes={} host_bytes={} chains_patched={} grimoire_hits={} ward_reclaimed_slabs={} curse_reclaimed_blocks={}",
        stats.live_code_bytes,
        GUEST.load(Relaxed),
        BYTES.load(Relaxed),
        stats.chains_patched,
        AOT.load(Relaxed),
        stats.reclaimed_slabs,
        hex_curse::stats().reclaimed_blocks
    ));
    if cfg.tiered {
        let (t1, t2) = crate::tier::stats();
        crate::runtime::log(format_args!(
            "tiered=1 tier2_threshold={} tier1_compiled={t1} tier2_promoted={t2}",
            cfg.tier2_threshold
        ));
    }
    let pic = hex_ward::pic_stats();
    if cfg.charm.indirect_pic || pic.sites_registered != 0 {
        crate::runtime::log(format_args!(
            "pic_sites={} pic_1way={} pic_2way={} pic_3way={} pic_frozen={}",
            pic.sites_registered,
            pic.installs_1way,
            pic.installs_2way,
            pic.installs_3way,
            pic.megamorphic_frozen
        ));
    }
    let healed = crate::tso_guard::new_unaligned_count();
    if healed > 0 {
        crate::runtime::log(format_args!("misalign_healed={healed}"));
    }
    crate::runtime::log(format_args!(
        "exits=[c:{},call:{},ret:{},ij:{},cpuid:{},rdtsc:{},other:{}] entries=[e2x:{},ret:{},dj:{},bs:{}]",
        EXIT_KINDS[0].load(Relaxed),
        EXIT_KINDS[1].load(Relaxed),
        EXIT_KINDS[2].load(Relaxed),
        EXIT_KINDS[3].load(Relaxed),
        EXIT_KINDS[4].load(Relaxed),
        EXIT_KINDS[5].load(Relaxed),
        EXIT_KINDS[7].load(Relaxed),
        ENTRY_SOURCES[0].load(Relaxed),
        ENTRY_SOURCES[1].load(Relaxed),
        ENTRY_SOURCES[2].load(Relaxed),
        ENTRY_SOURCES[3].load(Relaxed),
    ));
    crate::runtime::log(format_args!(
        "blocks={} instructions={} ec_calls={} compiled={} code_bytes={} threads={} max_live_threads={}",
        returns + BLOCKS.load(Relaxed),
        insns + INSNS.load(Relaxed),
        CALLS.load(Relaxed),
        COMPILED.load(Relaxed),
        BYTES.load(Relaxed),
        THREADS.load(Relaxed),
        MAX_LIVE_THREADS.load(Relaxed)
    ));
}

unsafe extern "system" {
    fn RtlIsEcCode(pc: u64) -> u8;
    fn NtReadVirtualMemory(
        handle: isize,
        addr: u64,
        buf: *mut u8,
        size: usize,
        read: *mut usize,
    ) -> i32;
    fn hex_rune_call_ec(state: *mut GuestState, entry: u64, lr: u64) -> !;
    fn hex_run_block(state: *mut GuestState, block: usize);
    fn ProcessPendingCrossProcessEmulatorWork();
}

// Never take a Rust slice directly over arbitrary (possibly mutable or
// inaccessible) guest memory. Fast-path committed read-only pages cached by
// `tso_guard` (invalidated on VirtualProtect/Free/Unmap) to avoid hundreds of
// thousands of `NtReadVirtualMemory` syscalls during JIT compilation.
pub fn read(mut addr: u64, mut buf: &mut [u8]) -> usize {
    let mut total = 0;
    while !buf.is_empty() {
        if let Some(n) = crate::tso_guard::read_ro_or_probe(addr, buf) {
            total += n;
            addr = addr.wrapping_add(n as u64);
            buf = &mut buf[n..];
            continue;
        }
        let n = buf.len().min(4096 - (addr as usize & 4095));
        let mut copied = 0;
        let status = unsafe { NtReadVirtualMemory(-1, addr, buf.as_mut_ptr(), n, &mut copied) };
        if status < 0 || copied != n {
            break;
        }
        total += n;
        addr = addr.wrapping_add(n as u64);
        buf = &mut buf[n..];
    }
    total
}

fn fail_at(reason: &str, rip: u64, len: usize) -> ! {
    let mut code = [0; 15];
    let n = read(rip, &mut code);
    fatal(format_args!(
        "{reason} rip={rip:#x} bytes={:02x?}",
        &code[..n.min(len)]
    ))
}

pub(crate) fn ec(pc: u64) -> bool {
    pc < 0x0000_8000_0000_0000 && unsafe { RtlIsEcCode(pc) != 0 }
}

// Hangover may omit x87 from the subsequent NtContinue. Sample the live
// exception context on return from a nested guest callback, before Wine
// releases it. Never follow a pointer supplied by the guest handler.
unsafe fn callback_frame(state: &GuestState) -> Option<(usize, usize)> {
    unsafe {
        let frame = *((area() + 0x30) as *const usize);
        if frame != core::ptr::from_ref(state) as usize {
            return None;
        }
        let size = core::mem::size_of::<GuestState>();
        let parent = *((frame + size) as *const usize);
        // The trampoline allocates a 32 KiB stack and four link words.
        if parent != frame + size + 32 + 0x8000 {
            return None;
        }
        let ctx = *((parent + size + 8) as *const usize);
        let rsp = state.gpr[RSP];
        if rsp < (frame + size + 32) as u64 || ctx < rsp as usize || ctx > parent - 0x1a0 {
            return None;
        }
        Some((parent, ctx))
    }
}

unsafe fn finish_callback(state: &GuestState) {
    unsafe {
        let Some((parent, ctx)) = callback_frame(state) else {
            return;
        };
        let mut image = [0; 0x1a0];
        if read(ctx as u64, &mut image) == image.len() {
            context::handler_return(&mut *(parent as *mut GuestState), &image);
        }
    }
}

const EC_RETURN: u32 = 0xd63f0200; // blr x16

fn ec_hint(f: u64) -> u32 {
    let mut hint = [0; 4];
    if f < 4 || f & 3 != 0 || read(f - 4, &mut hint) != 4 {
        fail_at("invalid EC target", f, 15)
    }
    u32::from_le_bytes(hint)
}

fn transfer(state: &mut GuestState, word: u32) -> ! {
    let f = state.rip;
    if word == EC_RETURN {
        if state.gpr[RSP] & 15 != 0 {
            fail_at("unaligned continuation", f, 15)
        }
        trace!("EC continuation rip={f:#x} rsp={:#x}", state.gpr[RSP]);
        unsafe {
            (*profile::local()).switch(Ec);
            finish_callback(state);
            hex_rune_call_ec(state, 0, f)
        }
    }
    let entry = f.wrapping_add_signed((word & !3) as i32 as i64);
    let mut hint = [0; 4];
    let mut ret = [0; 8];
    if entry == f
        || !ec(entry)
        || read(entry, &mut hint) != 4
        || read(state.gpr[RSP], &mut ret) != 8
    {
        fail_at("invalid EC entry thunk", f, 15)
    }
    CALLS.fetch_add(1, Relaxed);
    let lr = u64::from_le_bytes(ret);
    state.gpr[RSP] = state.gpr[RSP].wrapping_add(8);
    trace!(
        "EC call rip={f:#x} thunk={entry:#x} lr={lr:#x} rsp={:#x}",
        state.gpr[RSP]
    );
    unsafe {
        (*profile::local()).switch(Ec);
        hex_rune_call_ec(state, entry, lr)
    }
}

const DECODE_WINDOW: usize = 256;

// Keep the all-off SPELL lookup, emission and publication sequence.
fn stage2_block(rip: u64) -> CompiledEntry {
    loop {
        let ticket = match hex_ward::lookup(rip) {
            Ok(entry) => return entry,
            Err(ticket) => ticket,
        };
        let mut code = [0; DECODE_WINDOW];
        let n = read(rip, &mut code);
        if n == 0 {
            fail_at("unreadable guest code", rip, 15)
        }
        let spell = hex_spell::compile_block(rip, &code[..n]);
        let host_start = hex_ward::emit(&spell.code).expect("cannot allocate JIT memory");
        let host_len = spell.code.len() * 4;
        let map: Vec<_> = spell
            .insn_map
            .iter()
            .map(
                |&(host_offset, guest_rip, guest_len)| hex_curse::UnwindEntry {
                    host_offset,
                    guest_rip,
                    guest_len,
                },
            )
            .collect();
        assert!(
            hex_curse::register_block(host_start, host_len, rip, &map),
            "invalid instruction map"
        );
        COMPILED.fetch_add(1, Relaxed);
        GUEST.fetch_add(spell.guest_len as u64, Relaxed);
        BYTES.fetch_add(host_len as u64, Relaxed);
        let entry = CompiledEntry {
            instructions: spell.insn_map.len(),
            guest_rip: rip,
            guest_len: spell.guest_len,
            host_start,
            host_len,
        };
        if hex_ward::publish(entry, ticket) {
            return entry;
        }
    }
}

#[derive(Default)]
struct Translation {
    code: Vec<u32>,
    cold_offset: usize,
    len: usize,
    map: Vec<(u32, u64, u8)>,
    recipes: Vec<(u32, hex_state::FlagRecipe)>,
    links: Vec<(u32, u64)>,
    alt_entries: Vec<(u64, u32, u32)>,
    ranges: Vec<(u64, usize)>,
    pins: [u8; 16],
    aot: bool,
}

fn translate(rip: u64, cfg: config::Config) -> Translation {
    if !cfg.v2
        && let Some((base, pack)) = crate::pack::lookup(rip)
    {
        let b = pack.blocks[0];
        return Translation {
            code: pack.code,
            len: b.guest_len as usize,
            map: pack
                .unwind
                .iter()
                .map(|u| (u.host_offset, base + u.guest_rva as u64, u.guest_len))
                .collect(),
            links: pack
                .links
                .iter()
                .map(|l| (l.host_offset, base + l.target_rva as u64))
                .collect(),
            pins: b.pins,
            aot: true,
            ..Default::default()
        };
    }
    if cfg.spell() {
        let mut bytes = [0; DECODE_WINDOW];
        let n = read(rip, &mut bytes);
        if n == 0 {
            fail_at("unreadable guest code", rip, 15);
        }
        let b = hex_spell::compile_block(rip, &bytes[..n]);
        return Translation {
            code: b.code,
            len: b.guest_len,
            map: b.insn_map,
            ..Default::default()
        };
    }
    // Fast-path cached read-only `.text`/`.rdata` pages directly without eager 256-byte
    // `read(rip, &mut bytes)` copies! Avoid per-instruction `RtlIsEcCode` calls (caching
    // the 4 KiB non-EC page) and avoid `RO_SLOTS` scans inside the same `.text` section.
    let mut bytes = [0u8; DECODE_WINDOW];
    let mut start = 0u64;
    let mut n = 0usize;
    let mut last_non_ec_page = rip >> 12;
    let mut ro0 = crate::tso_guard::ro_span_of_or_probe(rip).unwrap_or((0, 0));
    let mut ro1 = (0u64, 0u64);
    let read_guest = |ip: u64, out: &mut [u8]| {
        let page = ip >> 12;
        if page != last_non_ec_page {
            if ip != rip && ec(ip) {
                return 0;
            }
            last_non_ec_page = page;
        }
        if ip >= ro0.0 && ip < ro0.1 {
            let avail = (ro0.1 - ip) as usize;
            if avail >= out.len() {
                unsafe {
                    core::ptr::copy_nonoverlapping(ip as *const u8, out.as_mut_ptr(), out.len());
                }
                return out.len();
            }
        } else if ip >= ro1.0 && ip < ro1.1 {
            let avail = (ro1.1 - ip) as usize;
            if avail >= out.len() {
                unsafe {
                    core::ptr::copy_nonoverlapping(ip as *const u8, out.as_mut_ptr(), out.len());
                }
                return out.len();
            }
        } else if let Some(span) = crate::tso_guard::ro_span_of(ip) {
            ro1 = ro0;
            ro0 = span;
            let avail = (span.1 - ip) as usize;
            if avail >= out.len() {
                unsafe {
                    core::ptr::copy_nonoverlapping(ip as *const u8, out.as_mut_ptr(), out.len());
                }
                return out.len();
            }
        }
        let mut pos = ip.wrapping_sub(start) as usize;
        if n == 0 || ip < start || n.saturating_sub(pos) < out.len() {
            start = ip;
            n = read(ip, &mut bytes);
            pos = 0;
        }
        let count = out.len().min(n - pos);
        out[..count].copy_from_slice(&bytes[pos..pos + count]);
        count
    };
    let mut charm_cfg = cfg.charm;
    charm_cfg.single_thread = effective_single_thread(cfg);
    charm_cfg.daz_active = effective_daz_active();
    charm_cfg.fp_exact = charm_cfg.daz_active || is_fp_exact_site(rip);
    let b = if cfg.v2 {
        hex_charm::v2::compile_trace_dedup(
            rip,
            charm_cfg,
            cfg.ibc,
            read_guest,
            crate::tso_guard::is_unaligned,
            crate::tso_guard::is_readonly,
            ec,
            hex_ward::contains,
        )
    } else {
        hex_charm::compile_trace(rip, charm_cfg, read_guest)
    };
    if b.guest_len == 0 && b.unimplemented_rip.is_none() {
        fail_at("unreadable guest code", rip, 15);
    }
    Translation {
        code: b.code,
        cold_offset: b.cold_offset,
        len: b.guest_len,
        map: b.insn_map,
        recipes: b.flag_recipes,
        links: b
            .link_sites
            .iter()
            .map(|l| (l.host_offset, l.target_rip))
            .collect(),
        alt_entries: b.alt_entries,
        ranges: b.guest_ranges,
        pins: b.pins,
        aot: false,
    }
}

enum StaticCrtOutcome {
    NotMatched,
    Retry,
    Compiled(CompiledEntry),
}

fn try_compile_static_crt_entry(
    rip: u64,
    ticket: u64,
    epoch: u64,
    cfg: config::Config,
) -> StaticCrtOutcome {
    if !cfg.crt_intrinsics
        || !cfg.ibc
        || cfg.profile
        || cfg.hot
        || !crate::tso_guard::is_readonly(rip)
    {
        return StaticCrtOutcome::NotMatched;
    }
    let read_mem = |addr: u64, out: &mut [u8]| -> usize {
        if let Some((_, hi)) = crate::tso_guard::ro_span_of(addr) {
            let avail = (hi - addr) as usize;
            if avail >= out.len() {
                unsafe {
                    core::ptr::copy_nonoverlapping(addr as *const u8, out.as_mut_ptr(), out.len());
                }
                return out.len();
            }
        }
        read(addr, out)
    };
    let Some(m) = crate::crt_inline::match_static_crt(
        rip,
        read_mem,
        crate::tso_guard::is_readonly,
        |iat_target| {
            if iat_target == 0 || !ec(iat_target) {
                return crate::crt_inline::StaticQpcIat::None;
            }
            match classify_ec_export(iat_target) {
                EcExportKind::QueryPerfCounter => crate::crt_inline::StaticQpcIat::Counter,
                EcExportKind::QueryPerfFrequency => crate::crt_inline::StaticQpcIat::Frequency,
                _ => crate::crt_inline::StaticQpcIat::None,
            }
        },
    ) else {
        return StaticCrtOutcome::NotMatched;
    };
    let order_mem = !effective_single_thread(cfg) && !cfg.charm.v2_diag_no_barriers;
    let code = match m.kind {
        crate::crt_inline::StaticCrtKind::QueryPerfCounterWrapper => {
            if crate::crt_inline::wine_qpc_frequency().is_none() {
                return StaticCrtOutcome::NotMatched;
            }
            crate::crt_inline::compile_inline_qpc_wrapper_stub(
                crate::crt_inline::fast_qpc_trampoline(),
                order_mem,
            )
        }
        crate::crt_inline::StaticCrtKind::QueryPerfFrequencyWrapper => {
            let Some(freq) = crate::crt_inline::wine_qpc_frequency() else {
                return StaticCrtOutcome::NotMatched;
            };
            crate::crt_inline::compile_inline_qpf_wrapper_stub(freq, order_mem)
        }
        crate::crt_inline::StaticCrtKind::Memcmp => {
            hex_charm::v2::compile_inline_memcmp_stub(order_mem)
        }
        crate::crt_inline::StaticCrtKind::Memcpy => {
            hex_charm::v2::compile_inline_memcpy_stub(order_mem)
        }
        crate::crt_inline::StaticCrtKind::Memset => {
            hex_charm::v2::compile_inline_memset_stub(order_mem)
        }
        crate::crt_inline::StaticCrtKind::Strlen => {
            hex_charm::v2::compile_inline_strlen_stub(order_mem)
        }
        crate::crt_inline::StaticCrtKind::Strcmp => {
            hex_charm::v2::compile_inline_strcmp_stub(order_mem)
        }
    };
    let host_start = match hex_ward::try_emit(&code) {
        Ok(addr) => addr,
        Err(hex_ward::EmitError::Retry) => return StaticCrtOutcome::Retry,
        Err(reason) => fatal(format_args!("JIT allocation failed {reason:?}")),
    };
    let host_len = code.len() * 4;
    let map = [hex_curse::UnwindEntry {
        host_offset: 0,
        guest_rip: rip,
        guest_len: m.guest_len.min(15) as u8,
    }];
    assert!(
        hex_curse::register_trace(host_start, host_len, epoch, &map, hex_state::V2_GPRS),
        "invalid static CRT stub map"
    );
    let entry = CompiledEntry {
        instructions: 1,
        guest_rip: rip,
        guest_len: m.guest_len,
        host_start,
        host_len,
    };
    let mut ranges = alloc::vec![(rip, m.guest_len)];
    ranges.extend_from_slice(m.extras());
    if !unsafe { hex_ward::publish_v2(entry, ticket, ranges, &[], cfg.ibc) } {
        return StaticCrtOutcome::Retry;
    }
    crate::jit_map::record(host_start, host_len, 0, 0, rip, 1, 1);
    COMPILED.fetch_add(1, Relaxed);
    BYTES.fetch_add(host_len as u64, Relaxed);
    GUEST.fetch_add(m.guest_len as u64, Relaxed);
    StaticCrtOutcome::Compiled(entry)
}

fn compile_v2_fast(
    rip: u64,
    ticket: u64,
    epoch: u64,
    cfg: config::Config,
) -> Option<CompiledEntry> {
    match try_compile_static_crt_entry(rip, ticket, epoch, cfg) {
        StaticCrtOutcome::Compiled(entry) => return Some(entry),
        StaticCrtOutcome::Retry => return None,
        StaticCrtOutcome::NotMatched => {}
    }
    let st = effective_single_thread(cfg);
    let t = unsafe { &mut *profile::local() };
    t.last_compile_turn = t.turns;
    t.last_compile_tick = profile::ticks();
    let scratch = t
        .scratch
        .get_or_insert_with(|| alloc::boxed::Box::new(hex_charm::v2::V2Scratch::default()));
    let (guest_len, raw_cold_offset, from_grimoire, xmm_remap) =
        if !st && let Some((glen, coff)) = crate::grimoire_v2::lookup_into(rip, scratch) {
            (glen, coff, true, [0xff, 0xff])
        } else {
            let mut bytes = [0u8; DECODE_WINDOW];
            let mut start = 0u64;
            let mut n = 0usize;
            let mut last_non_ec_page = rip >> 12;
            let mut ro0 = crate::tso_guard::ro_span_of(rip).unwrap_or((0, 0));
            if ro0.0 == 0 && crate::tso_guard::is_readonly(rip) {
                ro0 = crate::tso_guard::ro_span_of(rip).unwrap_or((0, 0));
            }
            let mut ro1 = (0u64, 0u64);
            let read_guest = |ip: u64, out: &mut [u8]| {
                if ip != rip && continuation::is_import(ip) {
                    return 0;
                }
                let page = ip >> 12;
                if page != last_non_ec_page {
                    if ip != rip && ec(ip) {
                        return 0;
                    }
                    last_non_ec_page = page;
                }
                if ip >= ro0.0 && ip < ro0.1 {
                    let avail = (ro0.1 - ip) as usize;
                    if avail >= out.len() {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                ip as *const u8,
                                out.as_mut_ptr(),
                                out.len(),
                            );
                        }
                        return out.len();
                    }
                } else if ip >= ro1.0 && ip < ro1.1 {
                    let avail = (ro1.1 - ip) as usize;
                    if avail >= out.len() {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                ip as *const u8,
                                out.as_mut_ptr(),
                                out.len(),
                            );
                        }
                        return out.len();
                    }
                } else if let Some(span) = crate::tso_guard::ro_span_of(ip) {
                    ro1 = ro0;
                    ro0 = span;
                    let avail = (span.1 - ip) as usize;
                    if avail >= out.len() {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                ip as *const u8,
                                out.as_mut_ptr(),
                                out.len(),
                            );
                        }
                        return out.len();
                    }
                }
                let mut pos = ip.wrapping_sub(start) as usize;
                if n == 0 || ip < start || n.saturating_sub(pos) < out.len() {
                    start = ip;
                    n = read(ip, &mut bytes);
                    pos = 0;
                }
                let count = out.len().min(n - pos);
                out[..count].copy_from_slice(&bytes[pos..pos + count]);
                count
            };
            let mut charm_cfg = cfg.charm;
            charm_cfg.single_thread = st;
            charm_cfg.daz_active = effective_daz_active();
            charm_cfg.fp_exact = charm_cfg.daz_active || is_fp_exact_site(rip);
            let is_tier1 = if cfg.tiered && !crate::tier::is_promoted(rip) {
                if let Some(counter_addr) = crate::tier::alloc_counter(cfg.tier2_threshold) {
                    charm_cfg.fast_tier1 = true;
                    charm_cfg.trace_fusion = false;
                    charm_cfg.max_trace_blocks = 1;
                    charm_cfg.dead_flags = false;
                    charm_cfg.indirect_pic = false;
                    charm_cfg.tier1_counter = Some(counter_addr);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            let meta = hex_charm::v2::compile_trace_into_scratch(
                scratch,
                rip,
                charm_cfg,
                cfg.ibc,
                read_guest,
                crate::tso_guard::is_unaligned,
                crate::tso_guard::is_readonly,
                |ip| continuation::is_import(ip) || ec(ip),
                hex_ward::contains,
            );
            if meta.guest_len == 0 && meta.unimplemented_rip.is_none() {
                fail_at("unreadable guest code", rip, 15);
            }
            let raw_cold = if meta.cold_offset == 0 || meta.cold_offset > scratch.code.len() * 4 {
                scratch.code.len() * 4
            } else {
                meta.cold_offset
            };
            if !is_tier1 && !st && !charm_cfg.fp_exact && !charm_cfg.daz_active && meta.xmm_remap == [0xff, 0xff] {
                crate::grimoire_v2::record_trace(
                    rip,
                    meta.guest_len,
                    raw_cold,
                    meta.has_ext_iat,
                    meta.unimplemented_rip,
                    scratch,
                );
            }
            (meta.guest_len, raw_cold, false, meta.xmm_remap)
        };
    let cold_offset = if raw_cold_offset == 0 || raw_cold_offset > scratch.code.len() * 4 {
        scratch.code.len() * 4
    } else {
        raw_cold_offset
    };
    let ibc_shift = 4 * u32::from(cfg.ibc);
    if cfg.ibc {
        for point in &mut scratch.insn_map {
            point.0 += 4;
        }
        for r in &mut scratch.flag_recipes {
            r.0 += 4;
        }
        for alt in &mut scratch.alt_entries {
            alt.1 += 4;
            if alt.2 != u32::MAX {
                alt.2 += 4;
            }
        }
    }
    scratch.links.clear();
    for l in &scratch.link_sites {
        scratch.links.push((l.host_offset + ibc_shift, l.target_rip));
    }
    let mut ward_pic_stack = [hex_ward::PicSite {
        gate_off: 0,
        ibc_off: 0,
        ret_pad_off: 0,
        train_off: 0,
        treg: 0,
        is_call: false,
    }; 8];
    let mut ward_pic_heap = Vec::new();
    let mut ward_pic_len = 0usize;
    if cfg.charm.indirect_pic && !scratch.pic_sites.is_empty() {
        for p in &scratch.pic_sites {
            let (Some(gate_off), Some(ibc_off), Some(train_off)) = (
                p.gate_off.checked_add(ibc_shift),
                p.ibc_off.checked_add(ibc_shift),
                p.train_off.checked_add(ibc_shift),
            ) else {
                continue;
            };
            let ret_pad_off = if p.is_call {
                let Some(rp) = p.ret_pad_off.checked_add(ibc_shift) else {
                    continue;
                };
                rp
            } else {
                0
            };
            let site = hex_ward::PicSite {
                gate_off,
                ibc_off,
                ret_pad_off,
                train_off,
                treg: p.treg,
                is_call: p.is_call,
            };
            if ward_pic_heap.is_empty() && ward_pic_len < ward_pic_stack.len() {
                ward_pic_stack[ward_pic_len] = site;
                ward_pic_len += 1;
            } else {
                if ward_pic_heap.is_empty() {
                    ward_pic_heap.extend_from_slice(&ward_pic_stack[..ward_pic_len]);
                }
                ward_pic_heap.push(site);
            }
        }
    }
    let (host_start, host_len, cold_start, cold_len) = match hex_ward::try_emit_split_unflushed(
        &scratch.code,
        cold_offset,
        &mut scratch.links,
        &mut scratch.alt_entries,
        cfg.ibc,
    ) {
        Ok(quad) => quad,
        Err(hex_ward::EmitError::Retry) => return None,
        Err(reason) => fatal(format_args!("JIT allocation failed {reason:?}")),
    };
    let ward_pic_sites: &mut [hex_ward::PicSite] = if !ward_pic_heap.is_empty() {
        &mut ward_pic_heap
    } else {
        &mut ward_pic_stack[..ward_pic_len]
    };
    if !ward_pic_sites.is_empty() {
        hex_ward::rebase_pic_sites(ward_pic_sites, host_len, cold_start, host_start);
    }
    let insn_count = scratch.insn_map.len();
    assert!(
        hex_curse::register_trace_tuples_xmm(
            host_start,
            host_len,
            epoch,
            &scratch.insn_map,
            hex_state::V2_GPRS,
            &scratch.flag_recipes,
            xmm_remap,
        ),
        "invalid instruction map"
    );
    let entry = CompiledEntry {
        instructions: insn_count,
        guest_rip: rip,
        guest_len,
        host_start,
        host_len,
    };
    let links = if cfg.chain {
        scratch.links.as_slice()
    } else {
        &[]
    };
    let pending = [(host_start, host_len), (cold_start, cold_len)];
    let published = unsafe {
        hex_ward::publish_v2_multi_flushed(
            entry,
            ticket,
            &scratch.guest_ranges,
            links,
            &scratch.alt_entries,
            cfg.ibc,
            &pending,
        )
    };
    if !published {
        return None;
    }
    if !ward_pic_sites.is_empty() {
        unsafe {
            hex_ward::register_pic_sites(rip, host_start, epoch, ward_pic_sites);
        }
    }
    crate::jit_map::record(
        host_start,
        host_len,
        cold_start,
        cold_len,
        rip,
        insn_count,
        scratch.guest_ranges.len().max(1),
    );
    if from_grimoire {
        AOT.fetch_add(1, Relaxed);
    } else {
        COMPILED.fetch_add(1, Relaxed);
    }
    scratch.trim_if_oversized();
    BYTES.fetch_add(host_len as u64, Relaxed);
    GUEST.fetch_add(guest_len as u64, Relaxed);
    Some(entry)
}

fn compile(rip: u64, ticket: u64, epoch: u64, cfg: config::Config) -> Option<CompiledEntry> {
    if cfg.v2 && !cfg.hot {
        return compile_v2_fast(rip, ticket, epoch, cfg);
    }
    let mut t = translate(rip, cfg);
    if t.cold_offset == 0 || t.cold_offset > t.code.len() * 4 {
        t.cold_offset = t.code.len() * 4;
    }
    if cfg.hot {
        let mut prefix = crate::hot::prefix(rip, t.cold_offset + 4 * usize::from(cfg.ibc));
        let delta = (prefix.len() * 4) as u32;
        for m in &mut t.map {
            m.0 += delta
        }
        for r in &mut t.recipes {
            r.0 += delta
        }
        for l in &mut t.links {
            l.0 += delta
        }
        t.cold_offset += delta as usize;
        t.alt_entries.clear();
        prefix.append(&mut t.code);
        t.code = prefix;
    }
    let prepend_nop = cfg.ibc && cfg.v2;
    if cfg.ibc {
        // WARD can revoke an L1 entry without modifying another thread's
        // slots. Internal PC-relative branches move together with the body.
        // For v2, `try_emit_split_unflushed` writes the leading NOP directly
        // into the JIT slab, avoiding an O(N) `Vec::insert(0)` memmove!
        if !prepend_nop {
            t.code.insert(0, 0xd503201f);
            t.cold_offset += 4;
        }
        for point in &mut t.map {
            point.0 += 4;
        }
        for r in &mut t.recipes {
            r.0 += 4;
        }
        for link in &mut t.links {
            link.0 += 4;
        }
        for alt in &mut t.alt_entries {
            alt.1 += 4;
            if alt.2 != u32::MAX {
                alt.2 += 4;
            }
        }
    }
    let (host_start, host_len, cold_start, cold_len) = match if cfg.v2 {
        hex_ward::try_emit_split_unflushed(
            &t.code,
            t.cold_offset,
            &mut t.links,
            &mut t.alt_entries,
            prepend_nop,
        )
    } else {
        hex_ward::try_emit(&t.code).map(|a| (a, t.code.len() * 4, 0, 0))
    } {
        Ok(quad) => quad,
        Err(hex_ward::EmitError::Retry) => return None,
        Err(reason) => fatal(format_args!("JIT allocation failed {reason:?}")),
    };
    let insn_count = t.map.len();
    assert!(
        hex_curse::register_trace_tuples(
            host_start,
            host_len,
            epoch,
            &t.map,
            t.pins,
            &t.recipes
        ),
        "invalid instruction map"
    );
    let entry = CompiledEntry {
        instructions: insn_count,
        guest_rip: rip,
        guest_len: t.len,
        host_start,
        host_len,
    };
    let blocks = t.ranges.len().max(1);
    let links = if cfg.chain { t.links.as_slice() } else { &[] };
    // Fresh chainable sites supplied by CHARM or the validated pack.
    let published = if cfg.v2 {
        let pending = [(host_start, host_len), (cold_start, cold_len)];
        unsafe {
            hex_ward::publish_v2_multi_flushed(
                entry,
                ticket,
                &t.ranges,
                links,
                &t.alt_entries,
                cfg.ibc,
                &pending,
            )
        }
    } else {
        unsafe { hex_ward::publish_trace(entry, ticket, t.ranges, links, cfg.ibc) }
    };
    if !published {
        return None;
    }
    crate::jit_map::record(
        host_start,
        host_len,
        cold_start,
        cold_len,
        rip,
        insn_count,
        blocks,
    );
    if t.aot {
        AOT.fetch_add(1, Relaxed);
    } else {
        COMPILED.fetch_add(1, Relaxed);
    }
    BYTES.fetch_add(host_len as u64, Relaxed);
    GUEST.fetch_add(t.len as u64, Relaxed);
    Some(entry)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EcExportKind {
    Other,
    ThreadCreate,
    QueryPerfCounter,
    QueryPerfFrequency,
    Memcpy,
    Memset,
    Memcmp,
    Strcmp,
    Strlen,
    Floorf,
    Ceilf,
    Truncf,
    Roundf,
    Floor,
    Ceil,
    Trunc,
    Round,
    Fabsf,
    Fabs,
    Sqrtf,
    Sqrt,
    Lroundf,
    Llround,
}

fn classify_ec_export(pc: u64) -> EcExportKind {
    let read_u32_at = |addr: u64| -> Option<u32> {
        let mut b = [0u8; 4];
        (read(addr, &mut b) == 4).then(|| u32::from_le_bytes(b))
    };
    let read_u64_at = |addr: u64| -> Option<u64> {
        let mut b = [0u8; 8];
        (read(addr, &mut b) == 8).then(|| u64::from_le_bytes(b))
    };
    let peb_addr = crate::runtime::peb() as u64;
    let Some(ldr) = read_u64_at(peb_addr.wrapping_add(0x18)) else {
        return EcExportKind::Other;
    };
    if ldr == 0 {
        return EcExportKind::Other;
    }
    let head = ldr.wrapping_add(0x20); // InMemoryOrderModuleList
    let Some(mut cur) = read_u64_at(head) else {
        return EcExportKind::Other;
    };
    let mut mod_base = 0u64;
    let mut mod_size = 0u64;
    for _ in 0..256 {
        if cur == 0 || cur == head {
            break;
        }
        let base = read_u64_at(cur.wrapping_add(0x20)).unwrap_or(0);
        let size = read_u32_at(cur.wrapping_add(0x30)).unwrap_or(0) as u64;
        if base != 0 && pc >= base && pc < base.wrapping_add(size) {
            mod_base = base;
            mod_size = size;
            break;
        }
        let Some(next) = read_u64_at(cur) else {
            break;
        };
        cur = next;
    }
    if mod_base == 0 {
        return EcExportKind::Other;
    }
    let Some(lfanew) = read_u32_at(mod_base.wrapping_add(0x3c)) else {
        return EcExportKind::Other;
    };
    let exp_rva = read_u32_at(mod_base.wrapping_add(lfanew as u64 + 0x88)).unwrap_or(0);
    if exp_rva == 0 {
        return EcExportKind::Other;
    }
    let target_rva = (pc - mod_base) as u32;
    let mut chunk = [0u8; 4096];
    // ARM64X PE DLLs point their Export Table at `.hexpthk` fast-forward thunks while x86-64
    // code calls the ARM64EC body (`#func`). Reverse-lookup `target_rva` in RedirectionMetadata.
    let mut alt_rvas = [0u32; 8];
    let mut alt_len = 0usize;
    let lc_rva = read_u32_at(mod_base.wrapping_add(lfanew as u64 + 0xd8)).unwrap_or(0);
    if lc_rva != 0 {
        let lc = mod_base.wrapping_add(lc_rva as u64);
        let lc_size = read_u32_at(lc).unwrap_or(0);
        let chpe_va = if lc_size >= 0xd0 {
            read_u64_at(lc.wrapping_add(0xc8)).unwrap_or(0)
        } else {
            0
        };
        if chpe_va >= mod_base && chpe_va < mod_base.wrapping_add(mod_size) {
            let redir_rva = read_u32_at(chpe_va.wrapping_add(0x10)).unwrap_or(0);
            let redir_cnt = read_u32_at(chpe_va.wrapping_add(0x34)).unwrap_or(0).min(16384);
            if redir_rva != 0 && redir_cnt > 0 {
                let redir_base = mod_base.wrapping_add(redir_rva as u64);
                let mut ri = 0u32;
                while ri < redir_cnt && alt_len < alt_rvas.len() {
                    let batch = (redir_cnt - ri).min(512) as usize;
                    let want = batch * 8;
                    let got = read(redir_base.wrapping_add((ri as u64) * 8), &mut chunk[..want]);
                    let entries = got / 8;
                    for j in 0..entries {
                        let base = j * 8;
                        let dst = u32::from_le_bytes([
                            chunk[base + 4],
                            chunk[base + 5],
                            chunk[base + 6],
                            chunk[base + 7],
                        ]);
                        if dst == target_rva {
                            let src = u32::from_le_bytes([
                                chunk[base],
                                chunk[base + 1],
                                chunk[base + 2],
                                chunk[base + 3],
                            ]);
                            if src != 0 && alt_len < alt_rvas.len() {
                                alt_rvas[alt_len] = src;
                                alt_len += 1;
                            }
                        }
                    }
                    if entries < batch {
                        break;
                    }
                    ri += entries as u32;
                }
            }
        }
    }
    let exp = mod_base.wrapping_add(exp_rva as u64);
    let num_funcs = read_u32_at(exp.wrapping_add(0x14)).unwrap_or(0).min(32768);
    let num_names = read_u32_at(exp.wrapping_add(0x18)).unwrap_or(0).min(8192);
    let funcs_rva = read_u32_at(exp.wrapping_add(0x1c)).unwrap_or(0);
    let names_rva = read_u32_at(exp.wrapping_add(0x20)).unwrap_or(0);
    let ords_rva = read_u32_at(exp.wrapping_add(0x24)).unwrap_or(0);
    if num_funcs == 0 || num_names == 0 || funcs_rva == 0 || names_rva == 0 || ords_rva == 0 {
        return EcExportKind::Other;
    }
    // Scan AddressOfFunctions in 4 KiB chunks first; skip AddressOfNameOrdinals entirely on miss.
    let mut target_ords = [0u16; 16];
    let mut ord_len = 0usize;
    let funcs_base = mod_base.wrapping_add(funcs_rva as u64);
    let mut fi = 0u32;
    while fi < num_funcs && ord_len < target_ords.len() {
        let batch = (num_funcs - fi).min(1024) as usize;
        let got = read(funcs_base.wrapping_add((fi as u64) * 4), &mut chunk[..batch * 4]);
        let entries = got / 4;
        for j in 0..entries {
            let base = j * 4;
            let fn_rva = u32::from_le_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
            if fn_rva == target_rva || alt_rvas[..alt_len].contains(&fn_rva) {
                let ord = fi + j as u32;
                if let Ok(ord16) = u16::try_from(ord)
                    && ord_len < target_ords.len()
                {
                    target_ords[ord_len] = ord16;
                    ord_len += 1;
                }
            }
        }
        if entries < batch {
            break;
        }
        fi += entries as u32;
    }
    if ord_len == 0 {
        return EcExportKind::Other;
    }
    let mut name_buf = [0u8; 48];
    let has_ci = |hay: &[u8], needle: &[u8]| -> bool {
        hay.windows(needle.len())
            .any(|w| w.iter().zip(needle).all(|(&a, &b)| a.to_ascii_lowercase() == b))
    };
    let ords_base = mod_base.wrapping_add(ords_rva as u64);
    let names_base = mod_base.wrapping_add(names_rva as u64);
    let mut idx = 0u32;
    while idx < num_names {
        let batch = (num_names - idx).min(2048) as usize;
        let got = read(ords_base.wrapping_add((idx as u64) * 2), &mut chunk[..batch * 2]);
        let entries = got / 2;
        for j in 0..entries {
            let ord = u16::from_le_bytes([chunk[j * 2], chunk[j * 2 + 1]]);
            if !target_ords[..ord_len].contains(&ord) {
                continue;
            }
            let Some(name_rva) = read_u32_at(names_base.wrapping_add(((idx + j as u32) as u64) * 4))
            else {
                continue;
            };
            let n = read(mod_base.wrapping_add(name_rva as u64), &mut name_buf);
            let end = name_buf[..n].iter().position(|&b| b == 0).unwrap_or(n);
            let raw = &name_buf[..end];
            let s = raw.strip_prefix(b"_o_").unwrap_or(raw);
            let kind = match s {
                b"QueryPerformanceCounter" | b"RtlQueryPerformanceCounter" => {
                    EcExportKind::QueryPerfCounter
                }
                b"QueryPerformanceFrequency" | b"RtlQueryPerformanceFrequency" => {
                    EcExportKind::QueryPerfFrequency
                }
                b"memcpy" | b"memmove" => EcExportKind::Memcpy,
                b"memset" => EcExportKind::Memset,
                b"memcmp" => EcExportKind::Memcmp,
                b"strcmp" => EcExportKind::Strcmp,
                b"strlen" => EcExportKind::Strlen,
                b"floorf" => EcExportKind::Floorf,
                b"ceilf" => EcExportKind::Ceilf,
                b"truncf" => EcExportKind::Truncf,
                b"roundf" => EcExportKind::Roundf,
                b"floor" => EcExportKind::Floor,
                b"ceil" => EcExportKind::Ceil,
                b"trunc" => EcExportKind::Trunc,
                b"round" => EcExportKind::Round,
                b"fabsf" => EcExportKind::Fabsf,
                b"fabs" => EcExportKind::Fabs,
                b"sqrtf" => EcExportKind::Sqrtf,
                b"sqrt" => EcExportKind::Sqrt,
                b"lroundf" => EcExportKind::Lroundf,
                b"llround" => EcExportKind::Llround,
                _ if has_ci(raw, b"thread")
                    || has_ci(raw, b"workitem")
                    || has_ci(raw, b"tpalloc")
                    || has_ci(raw, b"fiber") =>
                {
                    EcExportKind::ThreadCreate
                }
                _ => EcExportKind::Other,
            };
            if kind != EcExportKind::Other {
                return kind;
            }
        }
        if entries < batch {
            break;
        }
        idx += entries as u32;
    }
    EcExportKind::Other
}

fn compile_ec_stub_entry(
    f: u64,
    ticket: u64,
    epoch: u64,
    cfg: config::Config,
    kind: EcExportKind,
    word: u32,
) -> Option<CompiledEntry> {
    let mut hint = [0; 4];
    let entry_thunk = f.wrapping_add_signed((word & !3) as i32 as i64);
    if entry_thunk == f || !ec(entry_thunk) || read(entry_thunk, &mut hint) != 4 {
        return None;
    }
    let order_mem = !effective_single_thread(cfg) && !cfg.charm.v2_diag_no_barriers;
    let fp_ok = cfg.crt_intrinsics && !effective_daz_active();
    let code = if cfg.crt_intrinsics {
        match kind {
            EcExportKind::QueryPerfCounter
                if crate::crt_inline::wine_qpc_frequency().is_some() =>
            {
                crate::crt_inline::compile_inline_qpc_stub(
                    crate::crt_inline::fast_qpc_trampoline(),
                    f,
                    entry_thunk,
                    order_mem,
                )
            }
            EcExportKind::QueryPerfFrequency => {
                if let Some(freq) = crate::crt_inline::wine_qpc_frequency() {
                    crate::crt_inline::compile_inline_qpf_stub(freq, f, entry_thunk, order_mem)
                } else {
                    hex_charm::v2::compile_ec_stub(f, entry_thunk)
                }
            }
            EcExportKind::Memcpy => hex_charm::v2::compile_inline_memcpy_stub(order_mem),
            EcExportKind::Memset => hex_charm::v2::compile_inline_memset_stub(order_mem),
            EcExportKind::Memcmp => hex_charm::v2::compile_inline_memcmp_stub(order_mem),
            EcExportKind::Strcmp => hex_charm::v2::compile_inline_strcmp_stub(order_mem),
            EcExportKind::Strlen => hex_charm::v2::compile_inline_strlen_stub(order_mem),
            EcExportKind::Fabsf => hex_charm::v2::compile_inline_fabs_stub(false),
            EcExportKind::Fabs => hex_charm::v2::compile_inline_fabs_stub(true),
            EcExportKind::Floorf if fp_ok => {
                hex_charm::v2::compile_inline_fp_round_stub(0x1e25_4000, false, f, entry_thunk)
            }
            EcExportKind::Ceilf if fp_ok => {
                hex_charm::v2::compile_inline_fp_round_stub(0x1e24_c000, false, f, entry_thunk)
            }
            EcExportKind::Truncf if fp_ok => {
                hex_charm::v2::compile_inline_fp_round_stub(0x1e25_c000, false, f, entry_thunk)
            }
            EcExportKind::Roundf if fp_ok => {
                hex_charm::v2::compile_inline_fp_round_stub(0x1e26_4000, false, f, entry_thunk)
            }
            EcExportKind::Floor if fp_ok => {
                hex_charm::v2::compile_inline_fp_round_stub(0x1e65_4000, true, f, entry_thunk)
            }
            EcExportKind::Ceil if fp_ok => {
                hex_charm::v2::compile_inline_fp_round_stub(0x1e64_c000, true, f, entry_thunk)
            }
            EcExportKind::Trunc if fp_ok => {
                hex_charm::v2::compile_inline_fp_round_stub(0x1e65_c000, true, f, entry_thunk)
            }
            EcExportKind::Round if fp_ok => {
                hex_charm::v2::compile_inline_fp_round_stub(0x1e66_4000, true, f, entry_thunk)
            }
            EcExportKind::Sqrtf if fp_ok => {
                hex_charm::v2::compile_inline_sqrt_stub(false, f, entry_thunk)
            }
            EcExportKind::Sqrt if fp_ok => {
                hex_charm::v2::compile_inline_sqrt_stub(true, f, entry_thunk)
            }
            EcExportKind::Lroundf if fp_ok => {
                hex_charm::v2::compile_inline_lroundf_stub(f, entry_thunk)
            }
            EcExportKind::Llround if fp_ok => {
                hex_charm::v2::compile_inline_llround_stub(f, entry_thunk)
            }
            _ => hex_charm::v2::compile_ec_stub(f, entry_thunk),
        }
    } else {
        hex_charm::v2::compile_ec_stub(f, entry_thunk)
    };
    let host_start = match hex_ward::try_emit(&code) {
        Ok(addr) => addr,
        Err(hex_ward::EmitError::Retry) => return None,
        Err(reason) => fatal(format_args!("JIT allocation failed {reason:?}")),
    };
    let host_len = code.len() * 4;
    let map = [hex_curse::UnwindEntry {
        host_offset: 0,
        guest_rip: f,
        guest_len: 4,
    }];
    assert!(
        hex_curse::register_trace(host_start, host_len, epoch, &map, hex_state::V2_GPRS),
        "invalid EC stub map"
    );
    let entry = CompiledEntry {
        instructions: 1,
        guest_rip: f,
        guest_len: 4,
        host_start,
        host_len,
    };
    if !unsafe { hex_ward::publish_v2(entry, ticket, alloc::vec![(f, 4)], &[], cfg.ibc) } {
        return None;
    }
    crate::jit_map::record(host_start, host_len, 0, 0, f, 1, 1);
    COMPILED.fetch_add(1, Relaxed);
    BYTES.fetch_add(host_len as u64, Relaxed);
    Some(entry)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn hex_rune_dispatch(raw: *mut GuestState, source: u64) -> ! {
    let local = profile::local();
    unsafe {
        (*local).switch(Dispatch);
    }
    let cfg = config::get();
    unsafe {
        if matches!(source, 3 | 4) {
            let ctx = *((area() + 0x18) as *const *const u8);
            let mut resumed = context::load(ctx, teb());
            (*local).restores.enter(raw as usize, Some(&mut resumed));
            if source == 4 {
                context::resume_fault(&mut resumed, &mut *raw);
            }
            raw.write(resumed);
        } else {
            (*local).restores.enter(raw as usize, None);
        }
        if source == 0 {
            // Assembly has already captured the GPRs, RIP, GS and XMMs.
            // Initialise every other field before forming a typed reference.
            let gpr = core::ptr::addr_of!((*raw).gpr).read();
            let rip = core::ptr::addr_of!((*raw).rip).read();
            let xmm = core::ptr::addr_of!((*raw).xmm).read();
            raw.write(GuestState {
                gpr,
                rip,
                xmm,
                gs_base: teb() as u64,
                ..Default::default()
            });
        }
    }
    let state = unsafe { &mut *raw };
    unsafe {
        (*local).pending_pic = None;
    }
    ENTRY_SOURCES[(source as usize).min(3)].fetch_add(1, Relaxed);
    let name = match source {
        0 => "ExitToX64",
        1 => "RetToEntryThunk",
        2 => "DispatchJump",
        _ => {
            if unsafe { (*local).self_healed_resume } {
                unsafe { (*local).self_healed_resume = false };
                "SelfHealResume"
            } else {
                "BeginSimulation"
            }
        }
    };
    trace!(
        "{name} rip={:#x} rsp={:#x} rax={:#x}",
        state.rip, state.gpr[RSP], state.gpr[RAX]
    );
    loop {
        // A native transfer abandons this stack. Never hold a pin or a
        // borrowed thread cache across it. A fault releases the same pin
        // from ResetToConsistentState.
        let t = unsafe { &mut *local };
        if t.turns & 31 == 0 && cfg.v2 && t.turns > 0 {
            crate::grimoire_v2::maybe_release_view();
            if t.scratch.is_some()
                && (t.turns.saturating_sub(t.last_compile_turn) >= 256
                    || profile::ticks().saturating_sub(t.last_compile_tick) >= profile::freq())
            {
                t.scratch = None;
            }
        }
        let poll_mask = if cfg.v2 { 255 } else { 4095 };
        if !cfg.ibc
            || t.turns & poll_mask == 0
            || (cfg.v2
                && t.guard
                    .as_ref()
                    .is_some_and(|g| g.epoch() != hex_ward::current_epoch()))
        {
            if t.turns & 4095 == 0
                || (cfg.v2
                    && t.guard
                        .as_ref()
                        .is_some_and(|g| g.epoch() != hex_ward::current_epoch()))
            {
                t.leave();
                t.flush();
                if t.turns & 4095 == 0
                    && t.scratch.is_some()
                    && t.turns.saturating_sub(t.last_compile_turn) >= 4096
                {
                    t.scratch = None;
                }
            }
            unsafe {
                ProcessPendingCrossProcessEmulatorWork();
            }
            if !cfg.v2 && !cfg.ibc && ec(state.rip) {
                t.leave();
                transfer(state, ec_hint(state.rip));
            }
        }
        t.turns = t.turns.wrapping_add(1);
        if (state.mxcsr & 0x40) != 0 && !effective_daz_active() {
            t.leave();
            note_mxcsr_daz(state.mxcsr);
        }
        if t.guard.is_none() && !cfg.legacy() {
            t.guard = Some(hex_ward::enter_jit());
        }
        let rip = state.rip;
        let stamp = t.guard.as_ref().map_or(1, |g| g.epoch());
        let generation = hex_ward::generation();
        // The v2 entry ABI always uses the header below the slots for lazy
        // flags, floating-point checkpoints and nested return stacks. With
        // inline caching disabled keep the slots empty so every probe misses.
        if cfg.v2 && t.inline.is_none() {
            let ibc = hex_charm::v2::Ibc::default();
            let ptr = ibc.ptr() as usize;
            t.inline = Some(ibc);
            unsafe {
                *((area() + 0x48) as *mut usize) = ptr;
            }
        }
        if let Some(cache) = &mut t.inline {
            // In v2 every revoked block patches its offset-0 NOP gate to RET, so stale IBC
            // slots bounce cleanly back to hex_v2_exit -> dispatcher. Only wipe the 64 KiB
            // IBC table when physical slabs retire (epoch `stamp` changes).
            cache.sync(stamp, stamp);
        }
        let cache_stamp = if cfg.v2 { generation } else { stamp };
        let compiled = if cfg.legacy() && !cfg.profile {
            stage2_block(rip)
        } else if let Some(hit) = t.cache.as_ref().and_then(|c| c.probe(rip, cache_stamp)) {
            t.hits += 1;
            hit
        } else {
            t.misses += (cfg.ibc && !cfg.v2) as u64;
            let entry = match hex_ward::lookup(rip) {
                Ok(entry) => entry,
                Err(ticket) => {
                    if cfg.v2
                        && let Some((target, capture)) = continuation::target(rip, state.gpr[RDX])
                    {
                        if let Some((train_pc, _)) = t.pending_pic.take() {
                            hex_ward::pic_note_unpatchable(train_pc);
                        }
                        t.leave();
                        if capture {
                            let mut ctx = [0; 0x1a0];
                            if read(state.gpr[RCX], &mut ctx) == ctx.len()
                                && let Some(image) = context::Restore::capture(&ctx)
                            {
                                unsafe {
                                    // A VEH can edit the interrupted RSP even on
                                    // a copied context. Remember its destination
                                    // only when the direct parent is a fault frame.
                                    if callback_frame(state).is_some() {
                                        let link = raw.add(1).cast::<u64>();
                                        link.add(2).cast::<[u64; 2]>().write(image.destination());
                                    }
                                    (*local).restores.push(raw as usize, image);
                                }
                            }
                        }
                        state.rip = target;
                        transfer(state, ec_hint(state.rip));
                    }
                    if (cfg.v2 || cfg.ibc) && ec(rip) {
                        if cfg.v2 {
                            // Callback returns have no exported name or cacheable
                            // entry thunk. Skip the PE export walk on every fault.
                            let word = ec_hint(rip);
                            if word == EC_RETURN {
                                if let Some((train_pc, _)) = t.pending_pic.take() {
                                    hex_ward::pic_note_unpatchable(train_pc);
                                }
                                t.leave();
                                transfer(state, word);
                            }
                            let need_classify = effective_single_thread(cfg)
                                || (cfg.ibc && !cfg.profile && cfg.crt_intrinsics);
                            let ec_kind = if need_classify {
                                classify_ec_export(rip)
                            } else {
                                EcExportKind::Other
                            };
                            if effective_single_thread(cfg) && ec_kind == EcExportKind::ThreadCreate {
                                t.leave();
                                enter_multithreaded();
                                continue;
                            }
                            if cfg.ibc
                                && !cfg.profile
                                && let Some(stub) =
                                    compile_ec_stub_entry(rip, ticket, stamp, cfg, ec_kind, word)
                            {
                                stub
                            } else {
                                if let Some((train_pc, _)) = t.pending_pic.take() {
                                    hex_ward::pic_note_unpatchable(train_pc);
                                }
                                t.leave();
                                transfer(state, word);
                            }
                        } else {
                            t.leave();
                            unsafe {
                                ProcessPendingCrossProcessEmulatorWork();
                            }
                            transfer(state, ec_hint(state.rip));
                        }
                    } else {
                        t.switch(Compile);
                        let result = compile(rip, ticket, stamp, cfg);
                        t.switch(Dispatch);
                        let Some(entry) = result else {
                            t.leave();
                            continue;
                        };
                        entry
                    }
                }
            };
            if let Some(cache) = t.cache.as_mut() {
                cache.fill(entry, cache_stamp);
            }
            entry
        };
        if cfg.v2
            && cfg.charm.indirect_pic
            && let Some((train_pc, tgt)) = t.pending_pic.take()
            && tgt == rip
        {
            let anchor = cfg.charm.img_anchor;
            hex_ward::pic_observe_target(
                train_pc,
                tgt,
                hex_charm::v2::pic::max_stub_bytes,
                |stub_pc, ibc_pc, ret_pad_pc, tpc, treg, is_call, targets| {
                    hex_charm::v2::pic::emit_pic_stub(
                        stub_pc, ibc_pc, ret_pad_pc, tpc, treg, is_call, anchor, targets,
                    )
                    .map(|p| (p.words, p.edge_sites))
                },
            );
        }
        if cfg.ibc && !cfg.v2 {
            state.exit_kind = u32::MAX;
        }
        t.switch(Exec);
        unsafe {
            if cfg.v2 {
                let cache = t.inline.as_mut().expect("v2 thread context");
                if cfg.ibc {
                    cache.fill(rip, compiled.host_start);
                }
                hex_charm::v2::hex_v2_enter(
                    state,
                    compiled.host_start + 4 * usize::from(cfg.ibc),
                    cache.ptr(),
                    cfg.charm.img_anchor,
                );
            } else {
                hex_run_block(state, compiled.host_start);
            }
        }
        let t = unsafe { &mut *local };
        t.switch(Dispatch);
        if cfg.ibc || cfg.v2 {
            t.returns += 1;
        } else {
            BLOCKS.fetch_add(1, Relaxed);
        }
        if cfg.ibc && !cfg.v2 && state.exit_kind == u32::MAX {
            // Invalidated since fill. The gate returned before touching
            // guest state. Force a fresh lookup even within this epoch.
            t.cache.as_mut().unwrap().evict(rip);
            t.leave();
            continue;
        }
        // These are static entry counts. A chain or fused trace can execute
        // more or fewer guest instructions than the initial entry contains.
        let incomplete = usize::from(state.exit_kind == ExitKind::Unimplemented as u32);
        let count = compiled.instructions.saturating_sub(incomplete) as u64;
        if cfg.ibc || cfg.v2 {
            t.insns += count;
        } else {
            INSNS.fetch_add(count, Relaxed);
        }
        if cfg!(feature = "progress") && t.turns % 10000000 == 0 {
            crate::runtime::log(format_args!("turns={} rip={:#x}", t.turns, state.rip));
        }
        let ek = (state.exit_kind as usize).min(7);
        EXIT_KINDS[ek].fetch_add(1, Relaxed);
        match state.exit_kind {
            0..=3 => {
                if cfg.v2
                    && cfg.charm.indirect_pic
                    && matches!(state.exit_kind, 1 | 3)
                    && state.exit_aux != 0
                {
                    t.pending_pic = Some((state.exit_aux as usize, state.rip));
                } else {
                    t.pending_pic = None;
                }
            } // Continue, Call, Ret and IndirectJump all reclassify the target.
            k if k == ExitKind::Cpuid as u32 => cpu::cpuid(state),
            k if k == ExitKind::Rdtsc as u32 => {
                let value: u64;
                unsafe {
                    core::arch::asm!("mrs {}, cntvct_el0",out(reg)value,options(nostack,preserves_flags));
                }
                state.gpr[RAX] = value as u32 as u64;
                state.gpr[RDX] = value >> 32;
                if state.exit_aux != 0 {
                    state.gpr[RCX] = 0;
                }
            }
            k if k == ExitKind::Xgetbv as u32 => {
                if state.gpr[RCX] as u32 != 0 {
                    fail_at("invalid XCR", state.rip.wrapping_sub(3), 3)
                }
                state.gpr[RAX] = if cfg.v2 { 7 } else { 3 };
                state.gpr[RDX] = 0;
            }
            k if k == ExitKind::Unimplemented as u32 => {
                // Retry from the instruction boundary if the decoder ran
                // out of bytes at the end of this block's read window.
                if state.rip != compiled.guest_rip
                    && state.rip.wrapping_add(state.exit_aux)
                        == compiled.guest_rip.wrapping_add(DECODE_WINDOW as u64)
                {
                    continue;
                }
                // FNINIT resets the x87 environment without changing MXCSR.
                let mut op = [0; 2];
                if state.exit_aux == 2 && read(state.rip, &mut op) == 2 && op == [0xdb, 0xe3] {
                    t.insns += 1;
                    state.fpu_cw = 0x37f;
                    state.fpu_sw = 0;
                    state.fpu_tw = 0xffff;
                    state.x87_ip = 0;
                    state.x87_dp = 0;
                    state.x87_info = 0;
                    state.rip = state.rip.wrapping_add(2);
                } else {
                    fail_at("unimplemented", state.rip, state.exit_aux as usize)
                }
            }
            k if k == ExitKind::FpDeopt as u32 => {
                // Speculative hardware FP raised FPSR.IOC; XMM state was restored to `state.rip`.
                // Mark both the trace entry (`exit_aux`) and `state.rip` exact and invalidate them.
                let entry_rip = state.exit_aux;
                mark_fp_exact_site(entry_rip);
                mark_fp_exact_site(state.rip);
                if entry_rip != 0 {
                    hex_ward::invalidate_range(entry_rip, 1);
                }
                if state.rip != entry_rip {
                    hex_ward::invalidate_range(state.rip, 1);
                }
                t.leave();
            }
            k if k == ExitKind::TierPromote as u32 => {
                // Tier-1 entry countdown hit <= 0: mark promoted, revoke Tier-1 entry in WARD,
                // and let the next dispatch iteration recompile at full Tier-2!
                let hot_rip = state.rip;
                crate::tier::mark_promoted(hot_rip);
                if hot_rip != 0 {
                    hex_ward::invalidate_range(hot_rip, 1);
                }
                t.leave();
            }
            k if k == ExitKind::Syscall as u32 => fail_at("syscall", state.exit_aux, 2),
            _ => fail_at("guest trap", state.rip, 15),
        }
    }
}
