use crate::{
    context, cpu,
    runtime::{area, fatal, teb},
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use hex_state::*;
use hex_ward::CompiledEntry;

static BLOCKS: AtomicU64 = AtomicU64::new(0);
static INSNS: AtomicU64 = AtomicU64::new(0);
static CALLS: AtomicU64 = AtomicU64::new(0);
static COMPILED: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
pub static THREADS: AtomicU64 = AtomicU64::new(0);

pub fn report() {
    crate::runtime::log(format_args!(
        "blocks={} instructions={} ec_calls={} compiled={} code_bytes={} threads={}",
        BLOCKS.load(Relaxed),
        INSNS.load(Relaxed),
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
fn read(mut addr: u64, mut buf: &mut [u8]) -> usize {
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
        unsafe { hex_rune_call_ec(state, 0, f) }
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
    unsafe { hex_rune_call_ec(state, entry, lr) }
}

const DECODE_WINDOW: usize = 256;

fn block(rip: u64) -> CompiledEntry {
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

#[unsafe(no_mangle)]
unsafe extern "C" fn hex_rune_dispatch(raw: *mut GuestState, source: u64) -> ! {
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
        unsafe {
            ProcessPendingCrossProcessEmulatorWork();
        }
        if ec(state.rip) {
            transfer(state)
        }
        let compiled = block(state.rip);
        unsafe {
            hex_run_block(state, compiled.host_start);
        }
        // Count guest instructions in blocks that returned normally. A
        // truncated decode is retried at its own RIP and did not execute.
        let incomplete = usize::from(state.exit_kind == ExitKind::Unimplemented as u32);
        INSNS.fetch_add((compiled.instructions - incomplete) as u64, Relaxed);
        let count = BLOCKS.fetch_add(1, Relaxed) + 1;
        if cfg!(feature = "progress") && count % 10000000 == 0 {
            report();
            crate::runtime::log(format_args!("rip={:#x}", state.rip));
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
                    INSNS.fetch_add(1, Relaxed);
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
