//! x86-64 trampoline. All transfers are RIP-relative so every guest register,
//! including RSP, is available to the snippet. Capture flags on the HOST stack
//! to avoid disturbing any bytes of the 4096-byte guest memory image.
use super::*;
use hex_state::offsets as off;

pub const TARGET: u64 = IP + 256;
const RECORD: u64 = CODE + 4096;
const HOST_SP: usize = size_of::<GuestState>();
const HOST_MXCSR: usize = HOST_SP + 8;
const HOST_FX: usize = HOST_SP + 16;
const GUEST_FX: usize = HOST_FX + 512;
const ENV: usize = GUEST_FX + 512;
struct Stub(Vec<u8>);
impl Stub {
    fn here(&self) -> u64 {
        CODE + self.0.len() as u64
    }
    fn bytes(&mut self, data: &[u8]) {
        self.0.extend_from_slice(data)
    }
    fn rel(&mut self, to: u64) {
        self.bytes(&((to as i64 - self.here() as i64 - 4) as i32).to_le_bytes())
    }
    fn field(&mut self, op: &[u8], o: usize) {
        self.bytes(op);
        self.rel(RECORD + o as u64)
    }
    fn transfer(&mut self, load: bool) {
        for r in 0..16 {
            let rex = if r >= 8 { 4 } else { 0 };
            let modrm = 5 | ((r as u8 % 8) << 3);
            self.field(
                &[0x48 | rex, if load { 0x8b } else { 0x89 }, modrm],
                off::gpr(r),
            );
            self.bytes(&[0xf3]);
            if rex != 0 {
                self.bytes(&[0x44])
            }
            self.field(&[0x0f, if load { 0x6f } else { 0x7f }, modrm], off::xmm(r));
            // Save/restore upper 128 bits of YMM0..YMM15 via VINSERTF128 / VEXTRACTF128.
            let r_bar = if r >= 8 { 0u8 } else { 0x80 };
            let b1 = r_bar | 0x63;
            let b2 = if load {
                (((!r as u8) & 15) << 3) | 5
            } else {
                0x7d
            };
            self.bytes(&[0xc4, b1, b2, if load { 0x18 } else { 0x19 }, modrm]);
            self.rel(RECORD + off::ymm_hi(r) as u64 - 1);
            self.bytes(&[1]);
        }
        if !load {
            self.bytes(&[0xc5, 0xf8, 0x77]); // vzeroupper
        }
    }
    fn landing(&mut self) {
        let pc = self.here();
        self.bytes(&[0xc7, 5]);
        self.rel(RECORD + off::RIP as u64 - 4);
        self.bytes(&(pc as u32).to_le_bytes());
        self.bytes(&[0xe9]);
        self.rel(TARGET + 32)
    }
}
pub fn run(bytes: &[u8], state: GuestState, scratch: Scratch) -> (GuestState, Scratch) {
    capture(bytes, state, scratch, false)
}
pub fn capture(
    bytes: &[u8],
    mut state: GuestState,
    mut scratch: Scratch,
    x87: bool,
) -> (GuestState, Scratch) {
    let mut a = Stub(Vec::new());
    a.bytes(&[0x53, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57]); // save non-volatiles
    a.field(&[0x48, 0x89, 0x25], HOST_SP);
    a.field(&[0x48, 0x0f, 0xae, 0x05], HOST_FX); // fxsave64
    a.bytes(&[0xdb, 0xe3]); // fninit
    a.field(&[0xd9, 0x2d], off::FPU_CW); // fldcw
    a.field(&[0x0f, 0xae, 0x1d], HOST_MXCSR);
    a.field(&[0x0f, 0xae, 0x15], off::MXCSR);
    a.field(&[0xff, 0x35], off::RFLAGS);
    a.bytes(&[0x9d]); // push flags; popfq
    a.transfer(true);
    let entry = a.0.len();
    assert!(entry <= 1024);
    a.0.resize(1024, 0x90);
    a.bytes(bytes);
    a.landing();
    assert!(a.here() <= TARGET);
    if a.here() <= IP + 96 {
        a.0.resize((IP + 96 - CODE) as usize, 0xcc);
        a.landing()
    }
    a.0.resize((TARGET - CODE) as usize, 0xcc);
    a.landing();
    a.0.resize((TARGET + 32 - CODE) as usize, 0xcc);
    a.transfer(false);
    a.field(&[0x48, 0x8b, 0x25], HOST_SP);
    a.bytes(&[0x9c]);
    a.field(&[0x8f, 5], off::RFLAGS);
    a.bytes(&[0xfc]);
    a.field(&[0x0f, 0xae, 0x1d], off::MXCSR);
    a.field(&[0x0f, 0xae, 0x15], HOST_MXCSR);
    a.field(&[0xd9, 0x3d], off::FPU_CW);
    if x87 {
        a.field(&[0x48, 0x0f, 0xae, 0x05], GUEST_FX);
        a.field(&[0xd9, 0x35], ENV); // fnstenv, including the full tag word
    }
    a.field(&[0x48, 0x0f, 0xae, 0x0d], HOST_FX); // fxrstor64
    a.bytes(&[
        0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c, 0x5d, 0x5b, 0xc3,
    ]);
    assert!(a.0.len() < 4096);
    // SAFETY: only private suite vectors reach this function. The trampoline
    // saves/restores host callee saves, MXCSR, DF and the stack before returning.
    unsafe {
        ptr::copy_nonoverlapping(scratch.as_ptr(), DATA as *mut u8, PAGE);
        ptr::copy_nonoverlapping(a.0.as_ptr(), CODE as *mut u8, a.0.len());
        (RECORD as *mut GuestState).write(state);
        core::arch::asm!("call {entry}",entry=in(reg) CODE,clobber_abi("C"));
        state = (RECORD as *const GuestState).read();
        if x87 {
            let fx = (RECORD as usize + GUEST_FX) as *const u8;
            state.fpu_sw = fx.add(2).cast::<u16>().read();
            let env = (RECORD as usize + ENV) as *const u8;
            state.fpu_tw = env.add(8).cast::<u16>().read();
            state.x87_ip = u64::from(env.add(12).cast::<u32>().read());
            state.x87_dp = u64::from(env.add(20).cast::<u32>().read());
            state.x87_info = u64::from(env.add(18).cast::<u16>().read())
                | (u64::from(env.add(16).cast::<u16>().read()) << 16)
                | (u64::from(env.add(24).cast::<u16>().read()) << 32);
            for i in 0..8 {
                let slot = ((state.fpu_sw >> 11) as usize + i) & 7;
                if (state.fpu_tw >> (slot * 2)) & 3 != 3 {
                    state.x87_st[slot] = fx.add(32 + 16 * i).cast::<u64>().read();
                    state.x87_se[slot] = fx.add(40 + 16 * i).cast::<u16>().read();
                }
            }
        }
        ptr::copy_nonoverlapping(DATA as *const u8, scratch.as_mut_ptr(), PAGE);
    }
    (state, scratch)
}
