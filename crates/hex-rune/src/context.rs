//! Only touch the AMD64 fields we own. Preserve home slots, debug state,
//! segment selectors, CONTEXT_EX and its relative XSTATE offsets.
use core::ptr;
use hex_state::GuestState;

pub unsafe fn load(ctx: *const u8, teb: usize) -> GuestState {
    unsafe {
        let mut state = GuestState {
            gpr: ctx.add(0x78).cast::<[u64; 16]>().read_unaligned(),
            rip: ctx.add(0xf8).cast::<u64>().read_unaligned(),
            gs_base: teb as u64,
            rflags: ctx.add(0x44).cast::<u32>().read_unaligned() as u64,
            mxcsr: ctx.add(0x118).cast::<u32>().read_unaligned(),
            xmm: ctx.add(0x1a0).cast::<[[u64; 2]; 16]>().read_unaligned(),
            fpu_cw: ctx.add(0x100).cast::<u16>().read_unaligned(),
            fpu_sw: ctx.add(0x102).cast::<u16>().read_unaligned(),
            ..GuestState::default()
        };
        let tags = *ctx.add(0x104);
        for i in 0..8 {
            state.x87_st[i] = ctx.add(0x120 + 16 * i).cast::<u64>().read_unaligned();
            if tags & (1 << i) != 0 {
                state.fpu_tw &= !(3 << (2 * i));
            }
        }
        state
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
            ctx.add(0x120 + 16 * i)
                .cast::<u64>()
                .write_unaligned((*state).x87_st[i]);
            ctx.add(0x128 + 16 * i).cast::<u64>().write_unaligned(0);
        }
        *ctx.add(0x104) = tags;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        state.x87_st[2] = 100;
        state.fpu_tw &= !(3 << 4);
        unsafe {
            repair(rec.as_mut_ptr(), ctx.as_mut_ptr(), &state, 0x12345);
            state.rip = 0x12345;
            assert_eq!(load(ctx.as_ptr(), 44), state);
        }
        assert_eq!(&rec[16..24], &0x12345u64.to_le_bytes());
        assert!(rec[24..].iter().all(|&b| b == 0xc3));
        assert!(ctx[0x4d0..].iter().all(|&b| b == 0xa5));
    }
}
