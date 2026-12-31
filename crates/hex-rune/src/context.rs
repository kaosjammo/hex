//! Only touch the AMD64 fields we own. Preserve home slots, debug state,
//! segment selectors, CONTEXT_EX and its relative XSTATE offsets.
use alloc::boxed::Box;
use core::ptr;
use hex_state::{GuestState, RSP};

const CONTEXT_XSTATE: u32 = 0x0010_0040;
const CONTEXT_EX_OFFSET: usize = 0x4d0;
const XSTATE_YMM_OFFSET: usize = 0x40;
const XSTATE_MIN_LEN: u32 = 0x140;
const XSTATE_MASK_AVX: u64 = 1 << 2;

pub fn pending_exception(s: &GuestState) -> Option<u32> {
    let pending = s.fpu_sw & !s.fpu_cw & 0x3f;
    if s.fpu_sw & 0x80 == 0 || pending == 0 {
        return None;
    }
    Some(match pending.trailing_zeros() {
        0 if s.fpu_sw & 0x40 != 0 => 0xc0000092,
        0 => 0xc0000090,
        1 => 0xc000008d,
        2 => 0xc000008e,
        3 => 0xc0000091,
        4 => 0xc0000093,
        _ => 0xc000008f,
    })
}

unsafe fn xstate_ptr(ctx: *const u8) -> Option<*mut u8> {
    unsafe {
        let flags = ctx.add(0x30).cast::<u32>().read_unaligned();
        if (flags & CONTEXT_XSTATE) != CONTEXT_XSTATE {
            return None;
        }
        let ex = ctx.add(CONTEXT_EX_OFFSET);
        let xoff = ex.add(0x10).cast::<i32>().read_unaligned();
        let xlen = ex.add(0x14).cast::<u32>().read_unaligned();
        if !(0x18..=0x200).contains(&xoff) || !(XSTATE_MIN_LEN..=0x1000).contains(&xlen) {
            return None;
        }
        Some(ex.add(xoff as usize) as *mut u8)
    }
}

pub unsafe fn load(ctx: *const u8, teb: usize) -> GuestState {
    unsafe {
        let mut state = GuestState {
            gpr: ctx.add(0x78).cast::<[u64; 16]>().read_unaligned(),
            rip: ctx.add(0xf8).cast::<u64>().read_unaligned(),
            gs_base: teb as u64,
            rflags: ctx.add(0x44).cast::<u32>().read_unaligned() as u64,
            mxcsr: ctx.add(0x118).cast::<u32>().read_unaligned(),
            xmm: ctx.add(0x1a0).cast::<[[u64; 2]; 16]>().read_unaligned(),
            ..GuestState::default()
        };
        if let Some(xs) = xstate_ptr(ctx)
            && (xs.cast::<u64>().read_unaligned() & XSTATE_MASK_AVX) != 0
        {
            state.ymm_hi = xs
                .add(XSTATE_YMM_OFFSET)
                .cast::<[[u64; 2]; 16]>()
                .read_unaligned();
        }
        let fx = ctx.add(0x100).cast::<[u8; 0xa0]>().read_unaligned();
        load_x87(&mut state, &fx);
        // An ARM64EC continuation can preserve the payloads but drop the
        // entire x87 header. Retain this distinction until resume selection.
        if fx[..5] == [0; 5] {
            state.fpu_cw = 0;
        }
        state
    }
}

// Decode just the FXSAVE header and logical x87 slots. A callback can change
// TOP and the physical tag mask independently of the logical payload order.
fn load_x87(state: &mut GuestState, fx: &[u8; 0xa0]) {
    let word = |i| u16::from_le_bytes([fx[i], fx[i + 1]]);
    let quad = |i| u64::from_le_bytes(fx[i..i + 8].try_into().unwrap());
    // FXRSTOR fixes reserved control bits and derives ES and B from the
    // restored exception flags and masks, including after a handler edit.
    state.fpu_cw = (word(0) & 0x1f3f) | 0x40;
    state.fpu_sw = word(2) & !0x8080;
    if state.fpu_sw & !state.fpu_cw & 0x3f != 0 {
        state.fpu_sw |= 0x8080;
    }
    state.x87_info = (state.x87_info & !0xffff) | u64::from(word(6) & 0x7ff);
    // A resumed wide FX image has the same pointer semantics as
    // FXRSTOR64, including when the handler supplied the high bits.
    let pointer = |i| {
        let shift = 64 - hex_state::X87_POINTER_BITS;
        (((quad(i) << shift) as i64) >> shift) as u64
    };
    state.x87_ip = pointer(8);
    state.x87_dp = pointer(16);
    state.fpu_tw = 0xffff;
    for i in 0..8 {
        let j = (i + (state.fpu_sw >> 11) as usize) & 7;
        let m = quad(32 + 16 * i);
        let se = word(40 + 16 * i);
        state.x87_st[j] = m;
        state.x87_se[j] = se;
        if fx[4] & (1 << j) != 0 {
            let tag = match (se & 0x7fff, m) {
                (0, 0) => 1,
                (0 | 0x7fff, _) => 2,
                _ if m >> 63 == 0 => 2,
                _ => 0,
            };
            state.fpu_tw ^= (3 ^ tag) << (2 * j);
        }
    }
}

pub fn handler_return(interrupted: &mut GuestState, ctx: &[u8; 0x1a0]) {
    // A handler may supply an all-zero image. Test the requested components,
    // not the contents of the control word or stale register payloads.
    let Some(fx) = float_image(ctx) else { return };
    // The handler received the materialised pre-fault image. Never replay
    // deferred instructions on top of its edits during BeginSimulation.
    interrupted.x87_result = [0; 2];
    interrupted.x87_replay = 0;
    interrupted.x87_fault = 0;
    load_x87(interrupted, fx);
}

const CONTEXT_FLOATING_POINT: u32 = 0x0010_0008;

fn float_image(ctx: &[u8; 0x1a0]) -> Option<&[u8; 0xa0]> {
    let flags = u32::from_le_bytes(ctx[0x30..0x34].try_into().unwrap());
    (flags & CONTEXT_FLOATING_POINT == CONTEXT_FLOATING_POINT)
        .then(|| ctx[0x100..].try_into().unwrap())
}

// Snapshot the caller's CONTEXT before NtContinue or RtlRestoreContext.
// This also covers a copy on a stack which is gone by BeginSimulation.
pub struct Restore {
    rip: u64,
    rsp: u64,
    fx: [u8; 0xa0],
}

// The emulator stack grows downwards. An alertable NtContinue can deliver
// one or more APCs before BeginSimulation. Their frames are below the
// suspended call and can make continuation requests of their own.
#[derive(Default)]
pub struct Restores(Option<Box<Request>>);

struct Request {
    frame: usize,
    image: Restore,
    outer: Restores,
}

impl Restores {
    pub fn push(&mut self, frame: usize, image: Restore) {
        debug_assert!(self.0.as_ref().is_none_or(|top| frame < top.frame));
        let outer = core::mem::take(self);
        self.0 = Some(Box::new(Request {
            frame,
            image,
            outer,
        }));
    }

    // Only a return to the requesting frame (or an unwind above it)
    // consumes a request. Retire every abandoned frame, even on failure.
    // Never substitute an older request if the innermost target differs.
    pub fn enter(&mut self, frame: usize, mut resume: Option<&mut GuestState>) {
        while self.0.as_ref().is_some_and(|top| frame >= top.frame) {
            let top = self.0.take().unwrap();
            if let Some(state) = resume.take() {
                top.image.apply(state);
            }
            *self = top.outer;
        }
    }
}

impl Restore {
    pub fn destination(&self) -> [u64; 2] {
        [self.rsp, self.rip]
    }

    pub fn capture(ctx: &[u8; 0x1a0]) -> Option<Self> {
        if ctx[0x30] & 1 == 0 {
            // CONTEXT_CONTROL
            return None;
        }
        Some(Self {
            rip: u64::from_le_bytes(ctx[0xf8..0x100].try_into().unwrap()),
            rsp: u64::from_le_bytes(ctx[0x98..0xa0].try_into().unwrap()),
            fx: *float_image(ctx)?,
        })
    }

    pub fn apply(&self, state: &mut GuestState) {
        if state.rip == self.rip && state.gpr[RSP] == self.rsp && missing_header(state) {
            load_x87(state, &self.fx);
        }
    }
}

fn missing_header(state: &GuestState) -> bool {
    state.fpu_cw == 0 && state.fpu_sw == 0 && state.fpu_tw == 0xffff
}

// Hangover can discard the x87 area during the ARM64EC NtContinue round
// trip. A real control word has bit 6 set. Use the interrupted frame only
// when the area is absent, and respect an explicitly supplied valid image.
pub fn resume_fault(resumed: &mut GuestState, interrupted: &mut GuestState) {
    if missing_header(resumed) {
        hex_charm::v2::recover_x87(interrupted);
        resumed.fpu_cw = interrupted.fpu_cw;
        resumed.fpu_sw = interrupted.fpu_sw;
        resumed.fpu_tw = interrupted.fpu_tw;
        resumed.x87_st = interrupted.x87_st;
        resumed.x87_se = interrupted.x87_se;
        resumed.x87_ip = interrupted.x87_ip;
        resumed.x87_dp = interrupted.x87_dp;
        resumed.x87_info = interrupted.x87_info;
    }
}

pub unsafe fn repair(rec: *mut u8, ctx: *mut u8, state: *const GuestState, rip: u64) {
    // The fault interrupted a JIT writer. Read the committed memory image
    // directly, without borrowing the state across a translated call.
    unsafe {
        ptr::copy_nonoverlapping(ptr::addr_of!((*state).gpr).cast::<u8>(), ctx.add(0x78), 128);
        ctx.add(0xf8).cast::<u64>().write_unaligned(rip);
        rec.add(0x10).cast::<u64>().write_unaligned(rip);
        ctx.add(0x44)
            .cast::<u32>()
            .write_unaligned((*state).rflags as u32);
        for offset in [0x34, 0x118] {
            ctx.add(offset)
                .cast::<u32>()
                .write_unaligned((*state).mxcsr);
        }
        ptr::copy_nonoverlapping(
            ptr::addr_of!((*state).xmm).cast::<u8>(),
            ctx.add(0x1a0),
            256,
        );
        if let Some(xs) = xstate_ptr(ctx) {
            let mask = xs.cast::<u64>().read_unaligned();
            if (mask & XSTATE_MASK_AVX) != 0 {
                ptr::copy_nonoverlapping(
                    ptr::addr_of!((*state).ymm_hi).cast::<u8>(),
                    xs.add(XSTATE_YMM_OFFSET),
                    256,
                );
            }
        }
        // Only faultable accesses inside a guarded x87 window carry a shadow.
        let mut pending;
        let state = if (*state).x87_result[0] != 0 || (*state).x87_replay != 0 {
            pending = (*state).clone();
            hex_charm::v2::recover_x87(&mut pending);
            &pending as *const GuestState
        } else {
            state
        };
        ctx.add(0x100)
            .cast::<u16>()
            .write_unaligned((*state).fpu_cw);
        ctx.add(0x102)
            .cast::<u16>()
            .write_unaligned((*state).fpu_sw);
        let mut tags = 0;
        for i in 0..8 {
            if ((*state).fpu_tw >> (2 * i)) & 3 != 3 {
                tags |= 1 << i;
            }
            let j = (i + ((*state).fpu_sw >> 11) as usize) & 7;
            ctx.add(0x120 + 16 * i)
                .cast::<u64>()
                .write_unaligned((*state).x87_st[j]);
            ctx.add(0x128 + 16 * i)
                .cast::<u64>()
                .write_unaligned((*state).x87_se[j] as u64);
        }
        *ctx.add(0x104) = tags;
        ctx.add(0x106)
            .cast::<u16>()
            .write_unaligned((*state).x87_info as u16);
        ctx.add(0x108)
            .cast::<u64>()
            .write_unaligned((*state).x87_ip);
        ctx.add(0x110)
            .cast::<u64>()
            .write_unaligned((*state).x87_dp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pending_priority_and_masks() {
        let mut state = GuestState {
            fpu_sw: 0xff,
            fpu_cw: 0x037f,
            ..Default::default()
        };
        assert_eq!(pending_exception(&state), None);
        state.fpu_cw &= !0x3f;
        assert_eq!(pending_exception(&state), Some(0xc0000092));
        state.fpu_sw &= !0x40;
        for (bit, code) in [
            0xc0000090, 0xc000008d, 0xc000008e, 0xc0000091, 0xc0000093, 0xc000008f,
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(pending_exception(&state), Some(*code));
            state.fpu_cw |= 1 << bit;
        }
        state.fpu_sw &= !0x80;
        state.fpu_cw &= !0x3f;
        assert_eq!(pending_exception(&state), None);
    }

    #[test]
    fn recover_at_fault_boundary() {
        let mut ctx = [0xa5; 0x670];
        let mut rec = [0xc3; 0x98];
        let mut state = GuestState {
            gpr: core::array::from_fn(|i| 100 + i as u64),
            rflags: 0xad7,
            gs_base: 44,
            ..Default::default()
        };
        state.xmm[15] = [42, 43];
        state.x87_ip = 0x1234_5678_0000;
        state.x87_dp = 0xabcd_1234_0000;
        state.x87_info = 0x545;
        state.fpu_sw = 5 << 11;
        state.x87_st[2] = (1 << 63) | 100;
        state.x87_se[2] = 0xbf01;
        state.fpu_tw &= !(3 << 4);
        unsafe {
            repair(rec.as_mut_ptr(), ctx.as_mut_ptr(), &state, 0x12345);
            state.rip = 0x12345;
            // Repair copied the raw frame. Restoring it interprets the
            // data pointer as a signed 48-bit field.
            assert_eq!(&ctx[0x110..0x118], &state.x87_dp.to_le_bytes());
            state.x87_dp = 0xffff_abcd_1234_0000;
            assert_eq!(load(ctx.as_ptr(), 44), state);
        }
        assert_eq!(&rec[16..24], &0x12345u64.to_le_bytes());
        assert!(rec[24..].iter().all(|&b| b == 0xc3));
        assert!(ctx[0x4d0..].iter().all(|&b| b == 0xa5));
    }

    #[test]
    fn recover_guarded_operands() {
        for (second, expected) in [(0, 0), (2.0f64.powi(-60).to_bits(), 8)] {
            let mut ctx = [0u8; 0x500];
            let mut rec = [0u8; 0x98];
            let s = GuestState {
                fpu_cw: 0x37f,
                fpu_sw: 0x20,
                x87_result: [1.25f64.to_bits(), second],
                ..Default::default()
            };
            unsafe { repair(rec.as_mut_ptr(), ctx.as_mut_ptr(), &s, 123) };
            let recovered = unsafe { load(ctx.as_ptr(), 0) };
            assert_eq!(recovered.fpu_sw, 0x3820);
            assert_eq!(recovered.fpu_tw, 0x3fff);
            assert_eq!(recovered.x87_st[7], 0xa000000000000000 | expected);
            assert_eq!(recovered.x87_se[7], 0x3fff);
            assert_eq!(ctx[0x104], 0x80);
            assert_eq!(s.fpu_tw, 0xffff);
        }
    }

    #[test]
    fn fault_resume_preserves_explicit_context() {
        let mut supplied = GuestState::default();
        let mut interrupted = GuestState {
            x87_result: [1.25f64.to_bits(), 0],
            fpu_cw: 0x37f,
            ..Default::default()
        };
        resume_fault(&mut supplied, &mut interrupted);
        assert_eq!(supplied, GuestState::default());
        supplied.fpu_cw = 0;
        resume_fault(&mut supplied, &mut interrupted);
        assert_eq!(supplied.fpu_sw, 0x3800);
        assert_eq!(supplied.x87_st[7], 0xa000000000000000);
    }

    #[test]
    fn callback_frames_preserve_outer_restore() {
        let mut requests = Restores::default();
        let mut ctx = [0u8; 0x1a0];
        ctx[0x30..0x34].copy_from_slice(&(CONTEXT_FLOATING_POINT | 1).to_le_bytes());
        ctx[0xf8] = 11;
        ctx[0x98] = 22;
        ctx[0x100..0x102].copy_from_slice(&0x027fu16.to_le_bytes());
        let outer = Restore::capture(&ctx).unwrap();
        assert_eq!(outer.destination(), [22, 11]);
        requests.push(0x90000, outer);
        let mut state = GuestState {
            fpu_cw: 0,
            rip: 11,
            ..Default::default()
        };
        state.gpr[RSP] = 22;
        // Even the same guest target cannot consume a parent's request.
        requests.enter(0x80000, None);
        requests.enter(0x80000, Some(&mut state));
        assert_eq!(state.fpu_cw, 0);
        ctx[0x100..0x102].copy_from_slice(&0x077fu16.to_le_bytes());
        requests.push(0x70000, Restore::capture(&ctx).unwrap());
        requests.enter(0x70000, None); // NtContinue was rejected.
        requests.enter(0x80000, Some(&mut state));
        assert_eq!(state.fpu_cw, 0);
        requests.push(0x70000, Restore::capture(&ctx).unwrap());
        requests.enter(0x80000, Some(&mut state));
        assert_eq!(state.fpu_cw, 0x77f);
        state.fpu_cw = 0;
        requests.enter(0xa0000, Some(&mut state));
        assert_eq!(state.fpu_cw, 0x27f);
        assert!(requests.0.is_none());
    }

    #[test]
    fn unwind_discards_abandoned_restores() {
        let mut requests = Restores::default();
        let mut ctx = [0u8; 0x1a0];
        ctx[0x30..0x34].copy_from_slice(&(CONTEXT_FLOATING_POINT | 1).to_le_bytes());
        requests.push(0x90000, Restore::capture(&ctx).unwrap());
        ctx[0xf8] = 1;
        requests.push(0x70000, Restore::capture(&ctx).unwrap());
        let mut state = GuestState {
            fpu_cw: 0,
            ..Default::default()
        };
        // Only the older destination matches. Neither may be applied.
        requests.enter(0x90000, Some(&mut state));
        assert_eq!(state.fpu_cw, 0);
        assert!(requests.0.is_none());
    }

    #[test]
    fn restore_requires_matching_control_and_missing_header() {
        let mut ctx = [0u8; 0x1a0];
        ctx[0xf8] = 10;
        ctx[0x98] = 20;
        for flags in [0, 9, CONTEXT_FLOATING_POINT, 0x0010_0001] {
            ctx[0x30..0x34].copy_from_slice(&flags.to_le_bytes());
            assert!(Restore::capture(&ctx).is_none());
        }
        ctx[0x30..0x34].copy_from_slice(&(CONTEXT_FLOATING_POINT | 1).to_le_bytes());
        let saved = Restore::capture(&ctx).unwrap();
        ctx[0x100..].fill(0xff);
        let mut state = GuestState {
            fpu_cw: 0,
            ..Default::default()
        };
        state.rip = 10;
        saved.apply(&mut state);
        assert_eq!(state.fpu_cw, 0);
        state.rip = 11;
        state.gpr[RSP] = 20;
        saved.apply(&mut state);
        assert_eq!(state.fpu_cw, 0);
        state.rip = 10;
        state.fpu_cw = 0x37f;
        saved.apply(&mut state);
        assert_eq!(state.fpu_cw, 0x37f);
        state.fpu_cw = 0;
        saved.apply(&mut state);
        assert_eq!(state.fpu_cw, 0x40);
        assert_eq!(state.fpu_tw, 0xffff);
    }

    #[test]
    fn handler_restores_reserved_bits_and_pending_summary() {
        let mut ctx = [0u8; 0x1a0];
        ctx[0x30..0x34].copy_from_slice(&CONTEXT_FLOATING_POINT.to_le_bytes());
        let mut state = GuestState::default();
        for mask in 0..64u16 {
            for flags in 0..64u16 {
                let pending = flags & !mask != 0;
                ctx[0x100..0x102].copy_from_slice(&(mask | 0xff80).to_le_bytes());
                let sw = flags | 0x3240;
                let edited = sw | if pending { 0 } else { 0x8080 };
                ctx[0x102..0x104].copy_from_slice(&edited.to_le_bytes());
                handler_return(&mut state, &ctx);
                assert_eq!(state.fpu_cw, mask | 0x1f40);
                assert_eq!(state.fpu_sw, sw | if pending { 0x8080 } else { 0 });
            }
        }
    }

    #[test]
    fn handler_edits_supersede_replay_but_not_explicit_resume() {
        let mut interrupted = GuestState {
            x87_result: [1.25f64.to_bits(), 0],
            x87_replay: 1,
            x87_info: 0x002b_0033_0123,
            ..Default::default()
        };
        let mut ctx = [0u8; 0x1a0];
        let unchanged = interrupted.clone();
        handler_return(&mut interrupted, &ctx);
        assert_eq!(interrupted, unchanged);
        ctx[0x30..0x34].copy_from_slice(&CONTEXT_FLOATING_POINT.to_le_bytes());
        let image = &mut ctx[0x100..];
        image[..2].copy_from_slice(&0x077fu16.to_le_bytes());
        image[2..4].copy_from_slice(&(5u16 << 11).to_le_bytes());
        image[4] = 1 << 5;
        image[6..8].copy_from_slice(&0x0545u16.to_le_bytes());
        image[8..16].copy_from_slice(&0x1234_5678_9abcu64.to_le_bytes());
        image[16..24].copy_from_slice(&0x9876_5432_1234u64.to_le_bytes());
        image[32..40].copy_from_slice(&0xd000_0000_0000_0001u64.to_le_bytes());
        image[40..42].copy_from_slice(&0x3fffu16.to_le_bytes());
        handler_return(&mut interrupted, &ctx);
        assert_eq!(interrupted.x87_result, [0; 2]);
        assert_eq!(interrupted.x87_replay, 0);
        let mut resumed = GuestState::default();
        resume_fault(&mut resumed, &mut interrupted);
        assert_eq!(resumed, GuestState::default());
        resumed.fpu_cw = 0;
        resume_fault(&mut resumed, &mut interrupted);
        assert_eq!(resumed.fpu_cw, 0x077f);
        assert_eq!(resumed.fpu_sw, 5 << 11);
        assert_eq!(resumed.fpu_tw, 0xf3ff);
        assert_eq!(resumed.x87_st[5], 0xd000_0000_0000_0001);
        assert_eq!(resumed.x87_se[5], 0x3fff);
        assert_eq!(resumed.x87_info, 0x002b_0033_0545);
        assert_eq!(resumed.x87_ip, 0x1234_5678_9abc);
        assert_eq!(resumed.x87_dp, 0xffff_9876_5432_1234);
    }

    #[test]
    fn recover_and_load_xstate_ymm() {
        let mut ctx = [0u8; 0x670];
        let mut rec = [0u8; 0x98];
        ctx[0x30..0x34].copy_from_slice(&0x0010_004bu32.to_le_bytes());
        ctx[0x4e0..0x4e4].copy_from_slice(&0x30i32.to_le_bytes());
        ctx[0x4e4..0x4e8].copy_from_slice(&0x140u32.to_le_bytes());
        ctx[0x500..0x508].copy_from_slice(&XSTATE_MASK_AVX.to_le_bytes());
        let mut state = GuestState {
            gs_base: 88,
            ..Default::default()
        };
        state.xmm[3] = [0x1111, 0x2222];
        state.ymm_hi[3] = [0x3333, 0x4444];
        state.ymm_hi[15] = [0xaaaa, 0xbbbb];
        unsafe {
            repair(rec.as_mut_ptr(), ctx.as_mut_ptr(), &state, 0x54321);
            state.rip = 0x54321;
            assert_eq!(load(ctx.as_ptr(), 88), state);
        }
    }
}
