use crate::{
    config, context, cpu,
    profile::{self, Phase::*},
    runtime::{area, fatal, teb},
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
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

pub fn report() {
    let (insns, returns) = profile::report(BLOCKS.load(Relaxed));
    let stats = hex_ward::stats();
    let cfg = config::get();
    if cfg.hot {
        crate::hot::report()
    }
    crate::runtime::log(format_args!(
        "hot={} engine={} chain={} ibc={} regpin={} deadflags={} trace={} cache_mb={} profile={} diag_no_barriers={} host_arm64_features={}",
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
        cfg.host_arm64_features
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
    crate::runtime::log(format_args!(
        "blocks={} instructions={} ec_calls={} compiled={} code_bytes={} threads={}",
        returns + BLOCKS.load(Relaxed),
        insns + INSNS.load(Relaxed),
        CALLS.load(Relaxed),
        COMPILED.load(Relaxed),
        BYTES.load(Relaxed),
        THREADS.load(Relaxed)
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
// inaccessible) guest memory. Split at page boundaries for partial reads.
pub fn read(mut addr: u64, mut buf: &mut [u8]) -> usize {
    let mut total = 0;
    while !buf.is_empty() {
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

fn ec(pc: u64) -> bool {
    pc < 0x0000_8000_0000_0000 && unsafe { RtlIsEcCode(pc) != 0 }
}

fn transfer(state: &mut GuestState) -> ! {
    let f = state.rip;
    let mut hint = [0; 4];
    if f < 4 || f & 3 != 0 || read(f - 4, &mut hint) != 4 {
        fail_at("invalid EC target", f, 15)
    }
    let word = u32::from_le_bytes(hint);
    if word == 0xd63f0200 {
        if state.gpr[RSP] & 15 != 0 {
            fail_at("unaligned continuation", f, 15)
        }
        trace!("EC continuation rip={f:#x} rsp={:#x}", state.gpr[RSP]);
        unsafe {
            (*profile::local()).switch(Ec);
            hex_rune_call_ec(state, 0, f)
        }
    }
    let entry = f.wrapping_add_signed((word & !3) as i32 as i64);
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
    len: usize,
    map: Vec<(u32, u64, u8)>,
    links: Vec<(u32, u64)>,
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
    let mut bytes = [0; DECODE_WINDOW];
    let mut start = rip;
    let mut n = read(rip, &mut bytes);
    if n == 0 {
        fail_at("unreadable guest code", rip, 15);
    }
    if cfg.spell() {
        let b = hex_spell::compile_block(rip, &bytes[..n]);
        return Translation {
            code: b.code,
            len: b.guest_len,
            map: b.insn_map,
            ..Default::default()
        };
    }
    // Refill at trace jumps and window boundaries, never decode a truncated
    // instruction simply because it spans the end of our scratch buffer.
    let read_guest = |ip: u64, out: &mut [u8]| {
        let mut pos = ip.wrapping_sub(start) as usize;
        if n.saturating_sub(pos) < out.len() {
            if ip != rip && ec(ip) {
                return 0;
            }
            start = ip;
            n = read(ip, &mut bytes);
            pos = 0;
        }
        let count = out.len().min(n - pos);
        out[..count].copy_from_slice(&bytes[pos..pos + count]);
        count
    };
    let b = if cfg.v2 {
        hex_charm::v2::compile_trace(rip, cfg.charm, cfg.ibc, read_guest)
    } else {
        hex_charm::compile_trace(rip, cfg.charm, read_guest)
    };
    Translation {
        code: b.code,
        len: b.guest_len,
        map: b.insn_map,
        links: b
            .link_sites
            .iter()
            .map(|l| (l.host_offset, l.target_rip))
            .collect(),
        ranges: b.guest_ranges,
        pins: b.pins,
        aot: false,
    }
}

fn compile(rip: u64, ticket: u64, epoch: u64, cfg: config::Config) -> Option<CompiledEntry> {
    let mut t = translate(rip, cfg);
    if cfg.hot {
        let mut prefix = crate::hot::prefix(t.code.len() * 4 + 4 * usize::from(cfg.ibc));
        let delta = (prefix.len() * 4) as u32;
        for m in &mut t.map {
            m.0 += delta
        }
        for l in &mut t.links {
            l.0 += delta
        }
        prefix.append(&mut t.code);
        t.code = prefix;
    }
    if cfg.ibc {
        // WARD can revoke an L1 entry without modifying another thread's
        // slots. Internal PC-relative branches move together with the body.
        t.code.insert(0, 0xd503201f);
        for point in &mut t.map {
            point.0 += 4;
        }
        for link in &mut t.links {
            link.0 += 4;
        }
    }
    let host_start = match hex_ward::try_emit(&t.code) {
        Ok(addr) => addr,
        Err(hex_ward::EmitError::Retry) => return None,
        Err(reason) => fatal(format_args!("JIT allocation failed {reason:?}")),
    };
    let host_len = t.code.len() * 4;
    let map: Vec<_> = t
        .map
        .into_iter()
        .map(
            |(host_offset, guest_rip, guest_len)| hex_curse::UnwindEntry {
                host_offset,
                guest_rip,
                guest_len,
            },
        )
        .collect();
    assert!(
        hex_curse::register_trace(host_start, host_len, epoch, &map, t.pins),
        "invalid instruction map"
    );
    let entry = CompiledEntry {
        instructions: map.len(),
        guest_rip: rip,
        guest_len: t.len,
        host_start,
        host_len,
    };
    let links = if cfg.chain { t.links.as_slice() } else { &[] };
    // Fresh chainable sites supplied by CHARM or the validated pack.
    let publish = if cfg.v2 {
        hex_ward::publish_v2
    } else {
        hex_ward::publish_trace
    };
    if !unsafe { publish(entry, ticket, t.ranges, links, cfg.ibc) } {
        return None;
    }
    if t.aot {
        AOT.fetch_add(1, Relaxed);
    } else {
        COMPILED.fetch_add(1, Relaxed);
    }
    BYTES.fetch_add(host_len as u64, Relaxed);
    GUEST.fetch_add(t.len as u64, Relaxed);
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
        if source == 3 {
            let ctx = *((area() + 0x18) as *const *const u8);
            raw.write(context::load(ctx, teb()));
        } else if source == 0 {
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
    let name = match source {
        0 => "ExitToX64",
        1 => "RetToEntryThunk",
        2 => "DispatchJump",
        _ => "BeginSimulation",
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
        if cfg.v2 || !cfg.ibc || t.turns & 4095 == 0 {
            if t.turns & 4095 == 0
                || (cfg.v2
                    && t.guard
                        .as_ref()
                        .is_some_and(|g| g.epoch() != hex_ward::current_epoch()))
            {
                t.leave();
                t.flush();
            }
            unsafe {
                ProcessPendingCrossProcessEmulatorWork();
            }
            if !cfg.v2 && !cfg.ibc && ec(state.rip) {
                t.leave();
                transfer(state);
            }
        }
        t.turns = t.turns.wrapping_add(1);
        if t.guard.is_none() && !cfg.legacy() {
            t.guard = Some(hex_ward::enter_jit());
        }
        let rip = state.rip;
        let stamp = t.guard.as_ref().map_or(1, |g| g.epoch());
        if let Some(cache) = &mut t.inline {
            cache.sync(stamp, hex_ward::generation());
        }
        let compiled = if cfg.legacy() && !cfg.profile {
            stage2_block(rip)
        } else if let Some(hit) = t.cache.as_ref().and_then(|c| c.probe(rip, stamp)) {
            t.hits += 1;
            hit
        } else {
            t.misses += (cfg.ibc && !cfg.v2) as u64;
            let entry = match hex_ward::lookup(rip) {
                Ok(entry) => entry,
                Err(ticket) => {
                    if (cfg.v2 || cfg.ibc) && ec(rip) {
                        t.leave();
                        if !cfg.v2 {
                            unsafe {
                                ProcessPendingCrossProcessEmulatorWork();
                            }
                        }
                        transfer(state);
                    }
                    t.switch(Compile);
                    let result =
                        compile(rip, ticket, t.guard.as_ref().map_or(1, |g| g.epoch()), cfg);
                    t.switch(Dispatch);
                    let Some(entry) = result else {
                        t.leave();
                        continue;
                    };
                    entry
                }
            };
            if let Some(cache) = t.cache.as_mut() {
                cache.fill(entry, stamp);
            }
            entry
        };
        if cfg.ibc && !cfg.v2 {
            state.exit_kind = u32::MAX;
        }
        t.switch(Exec);
        unsafe {
            if cfg.v2 {
                let slots = t.inline.as_mut().map_or(core::ptr::null(), |cache| {
                    cache.fill(rip, compiled.host_start);
                    cache.ptr()
                });
                hex_charm::v2::hex_v2_enter(
                    state,
                    compiled.host_start + 4 * usize::from(cfg.ibc),
                    slots,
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
        match state.exit_kind {
            0..=3 => {} // Continue, Call, Ret and IndirectJump all reclassify the target.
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
                state.gpr[RAX] = 3;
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
                    state.rip = state.rip.wrapping_add(2);
                } else {
                    fail_at("unimplemented", state.rip, state.exit_aux as usize)
                }
            }
            k if k == ExitKind::Syscall as u32 => fail_at("syscall", state.exit_aux, 2),
            _ => fail_at("guest trap", state.rip, 15),
        }
    }
}
