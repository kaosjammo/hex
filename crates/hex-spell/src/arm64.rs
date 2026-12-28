//! A64 word encoder. Guest register numbers are never host register numbers.
//! Tier 0 saves only the state pointer. Tier 1 can opt into additional pins.
use alloc::vec::Vec;
use hex_state::{ExitKind, offsets as off};

pub const STATE: u32 = 19;
pub const ZR: u32 = 31;
pub const EA: u32 = 12;
pub const EQ: u32 = 0;
pub const NE: u32 = 1;
pub const HS: u32 = 2;
pub const LO: u32 = 3;
pub const VS: u32 = 6;
pub const HI: u32 = 8;
pub const LT: u32 = 11;
pub const DMB: u32 = 0xd5033bbf;
/// A fixed-width MOVZ/MOVK sequence, relative to the start of this emission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaReloc {
    pub word_offset: u32,
    pub rva: u32,
    pub reg: u8,
}

/// Zero in the guest-to-host table means a memory-resident guest GPR.
#[derive(Default)]
pub struct Asm {
    /// Emit virtual exits for the persistent backend, before allocation.
    pub virtual_exits: bool,
    pub code: Vec<u32>,
    /// AOT only. Preferred image base and SizeOfImage in bytes.
    pub reloc_range: Option<(u64, u32)>,
    pub relocs: Vec<VaReloc>,
    pub pins: [u8; 16],
    /// Guest writes seen so far, including conditional writes.
    pub dirty: u16,
    pub skip_flags: bool,
    /// Use the preceding producer's NZCV for the next condition consumer.
    pub native_condition: Option<u32>,
    /// Order guest memory accesses only. Exclusive loops use their own fences.
    pub order_memory: bool,
}

impl Asm {
    pub fn emit(&mut self, word: u32) {
        self.code.push(word)
    }
    pub fn pos(&self) -> usize {
        self.code.len()
    }
    pub fn begin(&mut self) {
        if self.pins == [0; 16] {
            self.emit(0xf81f0ff3); // str x19,[sp,#-16]!
        } else {
            for pair in self.saved().chunks_exact(2) {
                self.emit(0xa9bf03e0 | pair[1] << 10 | pair[0]); // stp [sp,#-16]!
            }
        }
        self.mov(STATE, 0);
        for (g, h) in self.pins.into_iter().enumerate() {
            if h != 0 {
                self.mem(0xf9400000, h.into(), STATE, off::gpr(g), 64)
            }
        }
    }
    fn saved(&self) -> Vec<u32> {
        let mut regs = alloc::vec![STATE];
        regs.extend(self.pins.iter().copied().filter(|&h| h != 0).map(u32::from));
        if regs.len() % 2 != 0 {
            regs.push(ZR)
        }
        regs
    }
    pub fn pin(&self, offset: usize) -> Option<u32> {
        self.pins
            .get(offset / 8)
            .copied()
            .filter(|&h| h != 0)
            .map(u32::from)
    }
    /// Restore the entry ABI. A chainable RET may be replaced with B to a
    /// complete BlockFn entry, preserving the original caller's LR.
    pub fn finish(&mut self, chainable: bool) {
        for (g, h) in self.pins.into_iter().enumerate() {
            if h != 0 && self.dirty & (1 << g) != 0 {
                self.mem(0xf9000000, h.into(), STATE, off::gpr(g), 64)
            }
        }
        if chainable {
            self.mov(0, STATE);
        }
        if self.pins == [0; 16] {
            self.emit(0xf84107f3); // ldr x19,[sp],#16
        } else {
            for pair in self.saved().rchunks_exact(2) {
                self.emit(0xa8c103e0 | pair[1] << 10 | pair[0]); // ldp [sp],#16
            }
        }
        self.emit(0xd65f03c0);
    }
    pub fn exit(&mut self, kind: ExitKind, aux: u64) {
        if self.virtual_exits {
            self.emit(0xff000000 | kind as u32);
            self.emit(aux as u32);
            self.emit((aux >> 32) as u32);
            return;
        }
        self.store(0, STATE, off::RIP, 64);
        self.imm(1, kind as u64);
        self.store(1, STATE, off::EXIT_KIND, 32);
        self.imm(1, aux);
        self.store(1, STATE, off::EXIT_AUX, 64);
        self.finish(false);
    }
    pub fn branch(&mut self, cond: u32) -> usize {
        let at = self.pos();
        self.emit(0x54000000 | cond);
        at
    }
    pub fn patch(&mut self, at: usize) {
        self.target(at, self.pos())
    }
    pub fn target(&mut self, at: usize, to: usize) {
        let delta = to as i64 - at as i64;
        assert!((-262144..262144).contains(&delta));
        self.code[at] |= ((delta as u32) & 0x7ffff) << 5;
    }
    pub fn back(&mut self, cond: u32, to: usize) {
        let at = self.branch(cond);
        self.target(at, to)
    }
    pub fn imm(&mut self, d: u32, v: u64) {
        let mut fixed = false;
        if let Some((base, size)) = self.reloc_range
            && let Some(rva) = v.checked_sub(base)
            && rva < u64::from(size)
        {
            self.relocs.push(VaReloc {
                word_offset: self.pos() as u32,
                rva: rva as u32,
                reg: d as u8,
            });
            fixed = true;
        }
        self.emit(0xd2800000 | ((v as u32 & 65535) << 5) | d);
        for i in 1..4 {
            let p = (v >> (16 * i)) as u32 & 65535;
            if fixed || p != 0 {
                self.emit(0xf2800000 | (i << 21) | (p << 5) | d)
            }
        }
    }
    pub fn op(&mut self, base: u32, d: u32, n: u32, m: u32) {
        debug_assert!(
            [d, n, m]
                .iter()
                .all(|r| matches!(r,0..=12|15..=17|19..=22|25..=27|31))
        );
        self.emit(base | m << 16 | n << 5 | d)
    }
    pub fn mov(&mut self, d: u32, n: u32) {
        if d != n {
            self.or(d, ZR, n)
        }
    }
    pub fn add(&mut self, d: u32, n: u32, m: u32) {
        self.op(0x8b000000, d, n, m)
    }
    pub fn sub(&mut self, d: u32, n: u32, m: u32) {
        self.op(0xcb000000, d, n, m)
    }
    pub fn and(&mut self, d: u32, n: u32, m: u32) {
        self.op(0x8a000000, d, n, m)
    }
    pub fn or(&mut self, d: u32, n: u32, m: u32) {
        self.op(0xaa000000, d, n, m)
    }
    pub fn xor(&mut self, d: u32, n: u32, m: u32) {
        self.op(0xca000000, d, n, m)
    }
    pub fn not(&mut self, d: u32, n: u32) {
        self.op(0xaa200000, d, ZR, n)
    }
    pub fn cmp(&mut self, n: u32, m: u32) {
        self.op(0xeb000000, ZR, n, m)
    }
    pub fn zero(&mut self, n: u32) {
        self.cmp(n, ZR)
    }
    pub fn select(&mut self, d: u32, n: u32, m: u32, cond: u32) {
        self.op(0x9a800000 | cond << 12, d, n, m)
    }
    pub fn set(&mut self, d: u32, cond: u32) {
        self.op(0x9a800400 | (cond ^ 1) << 12, d, ZR, ZR)
    }
    pub fn bits(&mut self, d: u32, n: u32, start: u32, len: u32) {
        debug_assert!(len > 0 && start + len <= 64);
        if len == 64 {
            self.mov(d, n)
        } else {
            self.emit(0xd3400000 | start << 16 | (start + len - 1) << 10 | n << 5 | d)
        }
    }
    pub fn bit(&mut self, d: u32, n: u32, k: u32) {
        self.bits(d, n, k, 1)
    }
    pub fn insert(&mut self, d: u32, n: u32, start: u32, len: u32) {
        self.emit(0xb3400000 | ((64 - start) & 63) << 16 | (len - 1) << 10 | n << 5 | d)
    }
    pub fn sext(&mut self, d: u32, n: u32, w: u32) {
        if w == 64 {
            self.mov(d, n)
        } else {
            self.emit(0x93400000 | (w - 1) << 10 | n << 5 | d)
        }
    }
    pub fn shl(&mut self, d: u32, n: u32, k: u32) {
        self.emit(0xd3400000 | ((64 - k) & 63) << 16 | (63 - k) << 10 | n << 5 | d)
    }
    pub fn shr(&mut self, d: u32, n: u32, k: u32) {
        self.bits(d, n, k, 64 - k)
    }
    pub fn asr(&mut self, d: u32, n: u32, k: u32) {
        self.emit(0x9340fc00 | k << 16 | n << 5 | d)
    }
    pub fn size(w: u32) -> u32 {
        debug_assert!(matches!(w, 8 | 16 | 32 | 64));
        (w.trailing_zeros() - 3) << 30
    }
    fn mem(&mut self, opcode: u32, d: u32, n: u32, offset: usize, w: u32) {
        debug_assert_eq!(offset * 8 % w as usize, 0);
        self.emit(opcode | ((offset as u32 * 8 / w) << 10) | n << 5 | d)
    }
    pub fn load(&mut self, d: u32, n: u32, o: usize, w: u32) {
        if n == STATE
            && let Some(h) = self.pin(o)
        {
            self.bits(d, h, (o % 8 * 8) as u32, w);
            return;
        }
        self.mem(0x39400000 | Self::size(w), d, n, o, w);
        if self.order_memory && n != STATE {
            self.emit(DMB)
        }
    }
    pub fn store(&mut self, d: u32, n: u32, o: usize, w: u32) {
        if n == STATE && o < off::RIP {
            self.dirty |= 1 << (o / 8);
            if let Some(h) = self.pin(o) {
                if w < 32 {
                    self.insert(h, d, (o % 8 * 8) as u32, w)
                } else {
                    self.bits(h, d, 0, w)
                }
                return;
            }
        }
        if self.order_memory && n != STATE {
            self.emit(DMB)
        }
        self.mem(0x39000000 | Self::size(w), d, n, o, w)
    }
    pub fn vload(&mut self, v: u32, n: u32, o: usize, w: u32) {
        if n == STATE
            && let Some(h) = self.pin(o)
        {
            // MOVD/MOVQ clear the rest of the vector.
            self.emit((if w == 32 { 0x1e270000 } else { 0x9e670000 }) | h << 5 | v);
            return;
        }
        self.mem(
            if w == 128 {
                0x3dc00000
            } else {
                0x3d400000 | Self::size(w)
            },
            v,
            n,
            o,
            w,
        );
        if self.order_memory && n != STATE {
            self.emit(DMB)
        }
    }
    pub fn vstore(&mut self, v: u32, n: u32, o: usize, w: u32) {
        if n == STATE && o < off::RIP {
            self.dirty |= 1 << (o / 8);
            if let Some(h) = self.pin(o) {
                self.emit(0x9e660000 | v << 5 | h); // fmov Xh,Dv
                return;
            }
        }
        if self.order_memory && n != STATE {
            self.emit(DMB)
        }
        self.mem(
            if w == 128 {
                0x3d800000
            } else {
                0x3d000000 | Self::size(w)
            },
            v,
            n,
            o,
            w,
        )
    }
    pub fn get(&mut self, d: u32, o: usize) {
        self.load(d, STATE, o, 64)
    }
    pub fn put(&mut self, d: u32, o: usize) {
        self.store(d, STATE, o, 64)
    }
    pub fn read_flags(&mut self, d: u32) {
        self.get(d, off::RFLAGS)
    }
    pub fn write_flags(&mut self, d: u32) {
        self.put(d, off::RFLAGS)
    }
}
