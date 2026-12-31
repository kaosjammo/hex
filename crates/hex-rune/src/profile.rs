//! EmulatorData[1] is owned by RUNE. Keep the epoch pin here as SEH can
//! abandon the Rust dispatch stack without running its destructors.
use crate::{
    config,
    runtime::{area, log},
};
use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Clone, Copy)]
pub enum Phase {
    Exec,
    Dispatch,
    Compile,
    Ec,
}
use Phase::*;

pub struct Local {
    pub inline: Option<hex_charm::v2::Ibc>,
    pub cache: Option<hex_ward::ThreadCache>,
    pub scratch: Option<Box<hex_charm::v2::V2Scratch>>,
    pub guard: Option<hex_ward::JitGuard>,
    pub pending_pic: Option<(usize, u64)>,
    pub turns: u64,
    pub last_compile_turn: u64,
    pub last_compile_tick: u64,
    pub recover_misalign_rip: u64,
    pub self_healed_resume: bool,
    pub restores: crate::context::Restores,
    pub hits: u64,
    pub misses: u64,
    pub insns: u64,
    pub returns: u64,
    pub alloc_heads: [usize; 6],
    pub alloc_counts: [u8; 6],
    last: u64,
    phase: Phase,
    times: [u64; 4],
    profile: bool,
}

static TOTAL: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
static FREQ: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn ticks() -> u64 {
    let ticks: u64;
    unsafe {
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) ticks, options(nostack, preserves_flags));
    }
    ticks
}

#[inline]
pub fn freq() -> u64 {
    let cached = FREQ.load(Relaxed);
    if cached != 0 {
        return cached;
    }
    let hz: u64;
    unsafe {
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack, preserves_flags));
    }
    let hz = hz.max(1);
    FREQ.store(hz, Relaxed);
    hz
}

fn counter() -> u64 {
    let ticks: u64;
    unsafe {
        core::arch::asm!("isb","mrs {}, cntvct_el0",out(reg)ticks,options(nostack,preserves_flags));
    }
    ticks
}

impl Local {
    pub fn switch(&mut self, next: Phase) {
        if self.profile {
            let now = counter();
            if self.last != 0 {
                self.times[self.phase as usize] += now.wrapping_sub(self.last);
            }
            self.last = now;
            self.phase = next;
        }
    }
    pub fn flush(&mut self) {
        let [a, b, c, d] = self.times;
        for (dst, n) in
            TOTAL
                .iter()
                .zip([a, b, c, d, self.hits, self.misses, self.insns, self.returns])
        {
            if n != 0 {
                dst.fetch_add(n, Relaxed);
            }
        }
        self.times = [0; 4];
        self.hits = 0;
        self.misses = 0;
        self.insns = 0;
        self.returns = 0;
    }
    pub fn leave(&mut self) {
        self.pending_pic = None;
        drop(self.guard.take());
    }
}

fn slot() -> *mut *mut Local {
    (area() + 0x38) as *mut *mut Local
}
pub fn init() {
    let cfg = config::get();
    // Allocate `Ibc` and `V2Scratch` lazily so transient threads that never run or compile
    // x64 code stay inside the 256 B small slab class with zero extra OS page allocations.
    let local = Box::new(Local {
        inline: None,
        cache: (cfg.ibc && !cfg.v2).then(hex_ward::ThreadCache::new),
        scratch: None,
        guard: None,
        pending_pic: None,
        turns: 0,
        last_compile_turn: 0,
        last_compile_tick: 0,
        recover_misalign_rip: 0,
        self_healed_resume: false,
        restores: Default::default(),
        hits: 0,
        misses: 0,
        insns: 0,
        returns: 0,
        alloc_heads: [0; 6],
        alloc_counts: [0; 6],
        last: 0,
        phase: Dispatch,
        times: [0; 4],
        profile: cfg.profile,
    });
    unsafe {
        slot().write(Box::into_raw(local));
        // EmulatorData[3] holds the thread's inline IBC base pointer (populated lazily).
        *((area() + 0x48) as *mut usize) = 0;
    }
}
pub fn local() -> *mut Local {
    unsafe { slot().read() }
}
pub fn finish() {
    if area() != 0 && !local().is_null() {
        unsafe {
            *((area() + 0x48) as *mut usize) = 0;
        }
        let mut t = unsafe { Box::from_raw(slot().replace(core::ptr::null_mut())) };
        crate::runtime::drain_tls_cache(&mut t.alloc_heads, &mut t.alloc_counts);
        t.switch(Dispatch);
        t.flush();
    }
}
pub fn report(global_returns: u64) -> (u64, u64) {
    if area() != 0
        && let Some(t) = unsafe { local().as_mut() }
    {
        t.switch(Dispatch);
        t.flush();
    }
    let [exec, dispatch, compile, ec, hits, misses, insns, returns] =
        TOTAL.each_ref().map(|n| n.load(Relaxed));
    if config::get().profile {
        let hz: u64;
        unsafe {
            core::arch::asm!("mrs {}, cntfrq_el0",out(reg)hz,options(nostack,preserves_flags));
        }
        log(format_args!(
            "cntfrq={hz} t_exec={exec} t_dispatch={dispatch} t_compile={compile} t_ec={ec}"
        ));
    }
    log(format_args!(
        "dispatcher_returns={} l1_hits={hits} l1_misses={misses}",
        returns + global_returns
    ));
    (insns, returns)
}
