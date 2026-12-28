//! RUNE v2. The entry assembly owns the native frame for a whole chain.
//! Translated code only ever returns to its shared exit, never directly to Rust.
use crate::{
    CharmConfig, CompiledCharm, LinkSite, alu, liveness,
    trace::{Trace, conditional},
};
use alloc::{boxed::Box, vec, vec::Vec};
use hex_spell::{
    arm64::{Asm, DMB, ZR},
    width,
};
use hex_state::{ExitKind, V2_GPRS, offsets as off};
use iced_x86::{Instruction as I, Mnemonic::*, OpKind, Register};
mod lower;

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".text",
    ".p2align 2",
    ".globl hex_v2_enter",
    "hex_v2_enter:",
    include_str!("entry.S")
);

#[cfg(any(target_arch = "aarch64", target_arch = "arm64ec"))]
unsafe extern "C" {
    pub fn hex_v2_enter(state: *mut hex_state::GuestState, host_pc: usize, ibc: *const IbcSlot);
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IbcSlot {
    guest: u64,
    host: usize,
}
const EMPTY: IbcSlot = IbcSlot {
    guest: u64::MAX,
    host: 0,
};
pub struct Ibc {
    slots: Box<[IbcSlot]>,
    stamp: (u64, u64),
}
pub fn index(rip: u64) -> usize {
    (((rip >> 2) ^ (rip >> 14)) & 4095) as usize
}
impl Default for Ibc {
    fn default() -> Self {
        Self {
            slots: vec![EMPTY; 4096].into_boxed_slice(),
            stamp: (0, 0),
        }
    }
}
impl Ibc {
    pub fn sync(&mut self, epoch: u64, generation: u64) {
        if self.stamp != (epoch, generation) {
            self.slots.fill(EMPTY);
            self.stamp = (epoch, generation);
        }
    }
    pub fn fill(&mut self, rip: u64, pc: usize) {
        self.slots[index(rip)] = IbcSlot {
            guest: rip,
            host: pc,
        };
    }
    pub fn ptr(&self) -> *const IbcSlot {
        self.slots.as_ptr()
    }
}

fn exit(a: &mut Asm, kind: ExitKind, aux: u64, ibc: bool) {
    if ibc
        && matches!(
            kind,
            ExitKind::Ret | ExitKind::Call | ExitKind::IndirectJump
        )
    {
        a.emit(0xca4630c7); // eor x7,x6,x6,lsr #12
        a.bits(7, 7, 2, 12);
        a.op(0x8b001000, 7, 16, 7); // add x7,x16,x7,lsl #4
        a.emit(0xa94028e9); // ldp x9,x10,[x7]
        a.cmp(9, 6);
        a.emit(0x54000061); // b.ne miss
        a.emit(0xb400004a); // cbz x10,miss (empty slot, even for -1)
        a.emit(0xd61f0140); // br x10
    }
    a.imm(7, kind as u64);
    a.imm(9, aux);
    a.emit(0xd65f03c0);
}
fn link(a: &mut Asm, b: &mut CompiledCharm, target_rip: u64, is_call: bool) {
    b.link_sites.push(LinkSite {
        host_offset: (a.pos() * 4) as u32,
        target_rip,
        is_call,
    });
    a.imm(6, target_rip);
    exit(
        a,
        if is_call {
            ExitKind::Call
        } else {
            ExitKind::Continue
        },
        0,
        false,
    )
}
fn gpr(r: Register) -> u32 {
    V2_GPRS[r.full_register().number()] as u32
}

fn fast_move(a: &mut Asm, i: &I, order_memory: bool) -> bool {
    let w = width(i, 0);
    if i.mnemonic() != Mov || !matches!(w, 32 | 64) {
        return false;
    }
    if i.op0_register().is_gpr() {
        let d = gpr(i.op0_register());
        if i.op1_register().is_gpr() {
            if w == 64 {
                a.mov(d, gpr(i.op1_register()))
            } else {
                a.op(0x2a000000, d, ZR, gpr(i.op1_register()))
            }
            return true;
        }
        if let Ok(v) = i.try_immediate(1) {
            a.imm(d, if w == 32 { v as u32 as u64 } else { v });
            return true;
        }
    }
    if !i.memory_base().is_gpr64()
        || i.memory_index() != Register::None
        || i.segment_prefix() != Register::None
    {
        return false;
    }
    let o = i.memory_displacement64() as usize;
    let size = w as usize / 8;
    if o % size != 0 || o / size >= 4096 {
        return false;
    }
    let base = gpr(i.memory_base());
    if i.op1_kind() == OpKind::Memory && i.op0_register().is_gpr() {
        a.load(gpr(i.op0_register()), base, o, w);
        if order_memory {
            a.emit(DMB);
        }
    } else if i.op0_kind() == OpKind::Memory && i.op1_register().is_gpr() {
        if order_memory {
            a.emit(DMB);
        }
        a.store(gpr(i.op1_register()), base, o, w);
    } else {
        return false;
    }
    true
}

// Keep NZCV intact through flag materialisation so an adjacent Jcc can
// consume it. External edges always observe canonical x86 flags.
fn wide(a: &mut Asm, i: &I, mask: u32, next: Option<&I>, native: &mut Option<u32>) -> bool {
    use iced_x86::RflagsBits as F;
    let w = width(i, 0);
    let m = i.mnemonic();
    if !matches!(w, 32 | 64)
        || !i.op0_register().is_gpr()
        || !matches!(m, Add | Sub | Inc | Dec | Cmp | Test | And | Or | Xor)
        || i.op1_kind() == OpKind::Memory
    {
        return false;
    }
    let sub = matches!(m, Sub | Dec | Cmp);
    let logical = matches!(m, And | Or | Xor | Test);
    let unit = matches!(m, Inc | Dec);
    let cond = next.and_then(|n| alu::native(n, sub, unit));
    *native = cond;
    let write = !matches!(m, Cmp | Test);
    if !write && mask == 0 && cond.is_none() {
        return true;
    }
    let l = gpr(i.op0_register());
    let r = if unit {
        a.imm(7, 1);
        7
    } else if i.op1_register().is_gpr() {
        gpr(i.op1_register())
    } else {
        a.imm(7, i.immediate(1));
        7
    };
    let sf = if w == 64 { 1 << 31 } else { 0 };
    let op = match m {
        Add | Inc => 0x0b000000,
        Sub | Dec | Cmp => 0x4b000000,
        Or => 0x2a000000,
        Xor => 0x4a000000,
        _ => 0x0a000000,
    };
    let set = mask != 0 || cond.is_some();
    let flag_bits = if !set || matches!(m, Or | Xor) {
        0
    } else if logical {
        0x60000000
    } else {
        0x20000000
    };
    let d = if mask != 0 {
        6
    } else if write {
        l
    } else {
        ZR
    };
    a.op(sf | op | flag_bits, d, l, r);
    if set && matches!(m, Or | Xor) {
        a.op(sf | 0x6a000000, ZR, d, d)
    }
    if mask != 0 {
        a.load(9, 17, off::RFLAGS, 64);
        for (f, bit, cc) in [
            (F::CF, 0, if sub { 3 } else { 2 }),
            (F::ZF, 6, 0),
            (F::SF, 7, 4),
            (F::OF, 11, 6),
        ] {
            if mask & f != 0 {
                a.set(10, cc);
                a.insert(9, 10, bit, 1)
            }
        }
        if mask & F::AF != 0 {
            if logical {
                a.insert(9, ZR, 4, 1)
            } else {
                a.xor(10, l, r);
                a.xor(10, 10, d);
                a.bit(10, 10, 4);
                a.insert(9, 10, 4, 1)
            }
        }
        if mask & F::PF != 0 {
            a.op(0xca401000, 10, d, d);
            a.op(0xca400800, 10, 10, 10);
            a.op(0xca600400, 10, 10, 10);
            a.insert(9, 10, 2, 1)
        }
        a.store(9, 17, off::RFLAGS, 64);
        if write {
            a.mov(l, d)
        }
    }
    true
}

pub fn compile_block(ip: u64, bytes: &[u8], cfg: CharmConfig, ibc: bool) -> CompiledCharm {
    compile_trace(ip, cfg, ibc, |pc, out| {
        let Some(rest) = bytes.get(pc.wrapping_sub(ip) as usize..) else {
            return 0;
        };
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        n
    })
}

pub fn compile_trace(
    guest_rip: u64,
    cfg: CharmConfig,
    ibc: bool,
    read: impl FnMut(u64, &mut [u8]) -> usize,
) -> CompiledCharm {
    let t = Trace::decode(guest_rip, cfg, read);
    let mut b = CompiledCharm {
        guest_rip,
        guest_len: 0,
        guest_ranges: Vec::new(),
        code: Vec::new(),
        relocs: Vec::new(),
        exit_kind: ExitKind::Continue,
        unimplemented_rip: t.unsupported,
        insn_map: Vec::new(),
        link_sites: Vec::new(),
        pins: V2_GPRS,
        block_count: t.blocks,
    };
    let mut a = Asm::default();
    let mut v = Asm {
        virtual_exits: true,
        order_memory: !cfg.v2_diag_no_barriers,
        ..Default::default()
    };
    let live = cfg.dead_flags.then(|| liveness::analyse(&t));
    let joins = t.joins();
    let mut offsets = Vec::new();
    let mut branches = Vec::new();
    let mut exits = Vec::new();
    let mut native = None;
    let mut fall = Some(guest_rip);
    for (k, i) in t.insns.iter().enumerate() {
        let start = a.pos();
        offsets.push(start);
        b.guest_len += i.len();
        match b.guest_ranges.last_mut() {
            Some((ip, n)) if ip.wrapping_add(*n as u64) == i.ip() => *n += i.len(),
            _ => b.guest_ranges.push((i.ip(), i.len())),
        }
        fall = Some(i.next_ip());
        let mask = live.as_ref().map_or(liveness::ALL, |l| l.out[k]) & liveness::writes(i);
        let next = t.insns.get(k + 1).filter(|n| {
            cfg.dead_flags
                && n.is_jcc_short_or_near()
                && !joins[k + 1]
                && t.unsupported != Some(n.ip())
        });
        v.code.clear();
        v.skip_flags = cfg.dead_flags && mask == 0 && !i.is_string_instruction();
        if t.unsupported == Some(i.ip()) {
            b.exit_kind = ExitKind::Unimplemented;
            a.imm(6, i.ip());
            exit(&mut a, b.exit_kind, i.len() as u64, false);
            fall = None;
        } else if i.is_jmp_short_or_near() {
            if let Some(j) = t.target(i) {
                if j != k + 1 {
                    branches.push((a.branch(14), j))
                }
            } else {
                link(&mut a, &mut b, i.near_branch_target(), false)
            }
            fall = None;
        } else if conditional(i) {
            let cc = native.take().unwrap_or_else(|| {
                let cc = v.branch_condition(i);
                lower::emit(&mut a, &v.code, false);
                cc
            });
            let at = a.branch(cc);
            if let Some(j) = t.target(i) {
                branches.push((at, j))
            } else {
                exits.push((at, i.near_branch_target()))
            }
        } else if i.mnemonic() == Call && i.op0_kind() == OpKind::NearBranch64 {
            a.imm(6, i.next_ip());
            if v.order_memory {
                a.emit(DMB);
            }
            a.emit(0xf81f8de6); // str x6,[x15,#-8]!
            link(&mut a, &mut b, i.near_branch_target(), true);
            b.exit_kind = ExitKind::Call;
            fall = None;
        } else if !fast_move(&mut a, i, v.order_memory)
            && !(cfg.dead_flags && wide(&mut a, i, mask, next, &mut native))
        {
            let end = v.lift(i).expect("preflighted");
            lower::emit(&mut a, &v.code, end.is_some());
            if let Some((kind, aux)) = end {
                b.exit_kind = kind;
                exit(&mut a, kind, aux, ibc);
                fall = None;
            }
        }
        if a.pos() != start {
            b.insn_map.push(((start * 4) as u32, i.ip(), i.len() as u8))
        }
    }
    if let Some(ip) = fall {
        if let Some(&j) = t.labels.get(&ip) {
            branches.push((a.branch(14), j))
        } else {
            link(&mut a, &mut b, ip, false)
        }
    }
    for (at, j) in branches {
        a.target(at, offsets[j])
    }
    for (at, ip) in exits {
        a.patch(at);
        link(&mut a, &mut b, ip, false)
    }
    b.code = a.code;
    b
}

/// Untimed entry census. No live guest register or incoming flag is used.
pub fn count_entry(counter: u64) -> Vec<u32> {
    let mut a = Asm::default();
    a.imm(6, counter);
    let retry = a.pos();
    a.emit(0xc85f7cc7); // ldxr x7,[x6]
    a.emit(0x910004e7);
    a.emit(0xc8097cc7); // stxr w9,x7,[x6]
    a.zero(9);
    a.back(1, retry);
    a.code
}
