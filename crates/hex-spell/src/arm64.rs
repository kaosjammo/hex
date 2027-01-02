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
pub const LE: u32 = 13;
pub const DMB: u32 = 0xd5033bbf;
pub const DMB_LD: u32 = 0xd50339bf;
pub const DMB_ST: u32 = 0xd5033abf;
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
        let w = self.code[at];
        if w & 0x7c000000 == 0x14000000 {
            assert!((-0x200_0000..0x200_0000).contains(&delta));
            self.code[at] |= (delta as u32) & 0x03ff_ffff;
        } else if w & 0x7e000000 == 0x36000000 {
            assert!((-8192..8192).contains(&delta));
            self.code[at] |= ((delta as u32) & 0x3fff) << 5;
        } else {
            assert!((-262144..262144).contains(&delta));
            self.code[at] |= ((delta as u32) & 0x7ffff) << 5;
        }
    }
    pub fn b_uncond(&mut self) -> usize {
        let at = self.pos();
        self.emit(0x14000000);
        at
    }
    pub fn bl_uncond(&mut self) -> usize {
        let at = self.pos();
        self.emit(0x94000000);
        at
    }
    pub fn cbz(&mut self, r: u32, w: u32) -> usize {
        let at = self.pos();
        self.emit((u32::from(w == 64) << 31) | 0x34000000 | r);
        at
    }
    pub fn cbnz(&mut self, r: u32, w: u32) -> usize {
        let at = self.pos();
        self.emit((u32::from(w == 64) << 31) | 0x35000000 | r);
        at
    }
    pub fn tbz(&mut self, r: u32, bit: u32) -> usize {
        let at = self.pos();
        self.emit(((bit >> 5) << 31) | 0x36000000 | ((bit & 31) << 19) | r);
        at
    }
    pub fn tbnz(&mut self, r: u32, bit: u32) -> usize {
        let at = self.pos();
        self.emit(((bit >> 5) << 31) | 0x37000000 | ((bit & 31) << 19) | r);
        at
    }
    pub fn back(&mut self, cond: u32, to: usize) {
        let at = self.branch(cond);
        self.target(at, to)
    }
    /// Always emit MOVZ first (required by WARD v2 link sites).
    pub fn imm_movz(&mut self, d: u32, v: u64) {
        self.emit(0xd2800000 | ((v as u32 & 65535) << 5) | d);
        for i in 1..4 {
            let p = (v >> (16 * i)) as u32 & 65535;
            if p != 0 {
                self.emit(0xf2800000 | (i << 21) | (p << 5) | d)
            }
        }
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
        if !fixed {
            if v == 0 {
                self.emit(0xd2800000 | d);
                return;
            }
            let z_parts = (0..4u32).filter(|&i| (v >> (16 * i)) as u16 != 0).count();
            let inv = !v;
            let n_parts = (0..4u32).filter(|&i| (inv >> (16 * i)) as u16 != 0).count();
            if n_parts < z_parts {
                if n_parts == 0 {
                    self.emit(0x92800000 | d);
                    return;
                }
                let first = (0..4u32).find(|&i| (inv >> (16 * i)) as u16 != 0).unwrap();
                let p0 = (inv >> (16 * first)) as u32 & 65535;
                self.emit(0x92800000 | (first << 21) | (p0 << 5) | d);
                for i in (first + 1)..4 {
                    let p = (v >> (16 * i)) as u32 & 65535;
                    if p != 65535 {
                        self.emit(0xf2800000 | (i << 21) | (p << 5) | d);
                    }
                }
                return;
            }
            if z_parts > 1
                && let Some(enc) = encode_logical_imm(v, 64)
            {
                self.emit(0xb2000000 | enc | (ZR << 5) | d);
                return;
            }
            let first = (0..4u32).find(|&i| (v >> (16 * i)) as u16 != 0).unwrap();
            let p0 = (v >> (16 * first)) as u32 & 65535;
            self.emit(0xd2800000 | (first << 21) | (p0 << 5) | d);
            for i in (first + 1)..4 {
                let p = (v >> (16 * i)) as u32 & 65535;
                if p != 0 {
                    self.emit(0xf2800000 | (i << 21) | (p << 5) | d);
                }
            }
            return;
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
                .all(|r| matches!(r,0..=12|15..=17|19..=22|25..=27|29..=31))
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

    // --- Extended A64 encoders for direct v2 lowering ---
    pub fn add_imm(&mut self, d: u32, n: u32, imm: u32, shift12: bool, w: u32, set_flags: bool) {
        debug_assert!(imm < 4096);
        let sf = u32::from(w == 64) << 31;
        let s = u32::from(set_flags) << 29;
        self.emit(sf | s | 0x11000000 | (u32::from(shift12) << 22) | (imm << 10) | (n << 5) | d);
    }
    pub fn sub_imm(&mut self, d: u32, n: u32, imm: u32, shift12: bool, w: u32, set_flags: bool) {
        debug_assert!(imm < 4096);
        let sf = u32::from(w == 64) << 31;
        let s = u32::from(set_flags) << 29;
        self.emit(sf | s | 0x51000000 | (u32::from(shift12) << 22) | (imm << 10) | (n << 5) | d);
    }
    pub fn ldur(&mut self, d: u32, n: u32, simm9: i32, w: u32) {
        debug_assert!((-256..=255).contains(&simm9));
        self.emit(Self::size(w) | 0x38400000 | ((simm9 as u32 & 0x1ff) << 12) | (n << 5) | d);
    }
    pub fn stur(&mut self, d: u32, n: u32, simm9: i32, w: u32) {
        debug_assert!((-256..=255).contains(&simm9));
        self.emit(Self::size(w) | 0x38000000 | ((simm9 as u32 & 0x1ff) << 12) | (n << 5) | d);
    }
    pub fn ldr_uimm(&mut self, d: u32, n: u32, o: usize, w: u32) {
        self.mem(0x39400000 | Self::size(w), d, n, o, w);
    }
    pub fn str_uimm(&mut self, d: u32, n: u32, o: usize, w: u32) {
        self.mem(0x39000000 | Self::size(w), d, n, o, w);
    }
    pub fn ldr_signed_uimm(&mut self, d: u32, n: u32, o: usize, src_w: u32, dst_w: u32) {
        let op = match (src_w, dst_w) {
            (32, 64) => 0xb9800000,
            (16, 64) => 0x79800000,
            (16, 32) => 0x79c00000,
            (8, 64) => 0x39800000,
            (8, 32) => 0x39c00000,
            _ => unreachable!(),
        };
        self.mem(op, d, n, o, src_w);
    }
    pub fn ldur_signed(&mut self, d: u32, n: u32, simm9: i32, src_w: u32, dst_w: u32) {
        debug_assert!((-256..=255).contains(&simm9));
        let op = match (src_w, dst_w) {
            (32, 64) => 0xb8800000,
            (16, 64) => 0x78800000,
            (16, 32) => 0x78c00000,
            (8, 64) => 0x38800000,
            (8, 32) => 0x38c00000,
            _ => unreachable!(),
        };
        self.emit(op | ((simm9 as u32 & 0x1ff) << 12) | (n << 5) | d);
    }
    pub fn ldr_reg(&mut self, d: u32, n: u32, m: u32, w: u32, opt: u32, scaled: bool) {
        self.emit(
            Self::size(w)
                | 0x38600800
                | (m << 16)
                | (opt << 13)
                | (u32::from(scaled && w > 8) << 12)
                | (n << 5)
                | d,
        );
    }
    pub fn ldr_signed_reg(
        &mut self,
        d: u32,
        n: u32,
        m: u32,
        src_w: u32,
        dst_w: u32,
        opt: u32,
        scaled: bool,
    ) {
        let op = match (src_w, dst_w) {
            (32, 64) => 0xb8a00800,
            (16, 64) => 0x78a00800,
            (16, 32) => 0x78e00800,
            (8, 64) => 0x38a00800,
            (8, 32) => 0x38e00800,
            _ => unreachable!(),
        };
        self.emit(
            op | (m << 16) | (opt << 13) | (u32::from(scaled && src_w > 8) << 12) | (n << 5) | d,
        );
    }
    pub fn str_reg(&mut self, d: u32, n: u32, m: u32, w: u32, opt: u32, scaled: bool) {
        self.emit(
            Self::size(w)
                | 0x38200800
                | (m << 16)
                | (opt << 13)
                | (u32::from(scaled && w > 8) << 12)
                | (n << 5)
                | d,
        );
    }
    pub fn ldr_post(&mut self, d: u32, n: u32, simm9: i32, w: u32) {
        debug_assert!((-256..=255).contains(&simm9));
        self.emit(Self::size(w) | 0x38400400 | ((simm9 as u32 & 0x1ff) << 12) | (n << 5) | d);
    }
    pub fn str_pre(&mut self, d: u32, n: u32, simm9: i32, w: u32) {
        debug_assert!((-256..=255).contains(&simm9));
        self.emit(Self::size(w) | 0x38000c00 | ((simm9 as u32 & 0x1ff) << 12) | (n << 5) | d);
    }
    pub fn stp_pre(&mut self, t1: u32, t2: u32, n: u32, simm7_bytes: i32) {
        debug_assert!(simm7_bytes % 8 == 0 && (-512..=504).contains(&simm7_bytes));
        self.emit(
            0xa9800000 | (((simm7_bytes / 8) as u32 & 0x7f) << 15) | (t2 << 10) | (n << 5) | t1,
        );
    }
    pub fn stp_off(&mut self, t1: u32, t2: u32, n: u32, simm7_bytes: i32) {
        debug_assert!(simm7_bytes % 8 == 0 && (-512..=504).contains(&simm7_bytes));
        self.emit(
            0xa9000000 | (((simm7_bytes / 8) as u32 & 0x7f) << 15) | (t2 << 10) | (n << 5) | t1,
        );
    }
    pub fn ldp_off(&mut self, t1: u32, t2: u32, n: u32, simm7_bytes: i32) {
        debug_assert!(simm7_bytes % 8 == 0 && (-512..=504).contains(&simm7_bytes));
        self.emit(
            0xa9400000 | (((simm7_bytes / 8) as u32 & 0x7f) << 15) | (t2 << 10) | (n << 5) | t1,
        );
    }
    pub fn ldp_post(&mut self, t1: u32, t2: u32, n: u32, simm7_bytes: i32) {
        debug_assert!(simm7_bytes % 8 == 0 && (-512..=504).contains(&simm7_bytes));
        self.emit(
            0xa8c00000 | (((simm7_bytes / 8) as u32 & 0x7f) << 15) | (t2 << 10) | (n << 5) | t1,
        );
    }
    pub fn vldr_uimm(&mut self, v: u32, n: u32, o: usize, w: u32) {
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
    }
    pub fn vstr_uimm(&mut self, v: u32, n: u32, o: usize, w: u32) {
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
        );
    }
    pub fn vldur(&mut self, v: u32, n: u32, simm9: i32, w: u32) {
        debug_assert!((-256..=255).contains(&simm9));
        let op = if w == 128 {
            0x3cc00000
        } else {
            0x3c400000 | Self::size(w)
        };
        self.emit(op | ((simm9 as u32 & 0x1ff) << 12) | (n << 5) | v);
    }
    pub fn vstur(&mut self, v: u32, n: u32, simm9: i32, w: u32) {
        debug_assert!((-256..=255).contains(&simm9));
        let op = if w == 128 {
            0x3c800000
        } else {
            0x3c000000 | Self::size(w)
        };
        self.emit(op | ((simm9 as u32 & 0x1ff) << 12) | (n << 5) | v);
    }
    pub fn vldr_reg(&mut self, v: u32, n: u32, m: u32, w: u32, opt: u32, scaled: bool) {
        let op = if w == 128 {
            0x3ce00800
        } else {
            0x3c600800 | Self::size(w)
        };
        self.emit(op | (m << 16) | (opt << 13) | (u32::from(scaled && w > 8) << 12) | (n << 5) | v);
    }
    pub fn vstr_reg(&mut self, v: u32, n: u32, m: u32, w: u32, opt: u32, scaled: bool) {
        let op = if w == 128 {
            0x3ca00800
        } else {
            0x3c200800 | Self::size(w)
        };
        self.emit(op | (m << 16) | (opt << 13) | (u32::from(scaled && w > 8) << 12) | (n << 5) | v);
    }
    pub fn ldapr(&mut self, d: u32, n: u32, w: u32) {
        self.emit(Self::size(w) | 0x38bfc000 | (n << 5) | d);
    }
    pub fn stlr(&mut self, d: u32, n: u32, w: u32) {
        self.emit(Self::size(w) | 0x089ffc00 | (n << 5) | d);
    }
    /// Armv8.4-A `FEAT_LRCPC2` load-acquirePC with signed 9-bit byte offset (`LDAPUR{B,H,,}`).
    pub fn ldapur(&mut self, d: u32, n: u32, simm9: i32, w: u32) {
        debug_assert!((-256..=255).contains(&simm9));
        self.emit(Self::size(w) | 0x19400000 | ((simm9 as u32 & 0x1ff) << 12) | (n << 5) | d);
    }
    /// Armv8.4-A `FEAT_LRCPC2` sign-extending load-acquirePC (`LDAPURS{B,H,W}`).
    pub fn ldapur_signed(&mut self, d: u32, n: u32, simm9: i32, src_w: u32, dst_w: u32) {
        debug_assert!((-256..=255).contains(&simm9));
        let op = match (src_w, dst_w) {
            (32, 64) => 0x99800000,
            (16, 64) => 0x59800000,
            (16, 32) => 0x59c00000,
            (8, 64) => 0x19800000,
            (8, 32) => 0x19c00000,
            _ => unreachable!(),
        };
        self.emit(op | ((simm9 as u32 & 0x1ff) << 12) | (n << 5) | d);
    }
    /// Armv8.4-A `FEAT_LRCPC2` store-release with signed 9-bit byte offset (`STLUR{B,H,,}`).
    pub fn stlur(&mut self, d: u32, n: u32, simm9: i32, w: u32) {
        debug_assert!((-256..=255).contains(&simm9));
        self.emit(Self::size(w) | 0x19000000 | ((simm9 as u32 & 0x1ff) << 12) | (n << 5) | d);
    }
    pub fn sext_to(&mut self, d: u32, n: u32, src_w: u32, dst_w: u32) {
        if src_w == dst_w {
            if dst_w == 32 {
                self.op(0x2a000000, d, ZR, n);
            } else {
                self.mov(d, n);
            }
            return;
        }
        if dst_w == 64 {
            self.emit(0x93400000 | ((src_w - 1) << 10) | (n << 5) | d);
        } else {
            self.emit(0x13000000 | ((src_w - 1) << 10) | (n << 5) | d);
        }
    }
    pub fn mul_w(&mut self, d: u32, n: u32, m: u32, w: u32) {
        self.op((u32::from(w == 64) << 31) | 0x1b007c00, d, n, m);
    }
    pub fn msub_w(&mut self, d: u32, n: u32, m: u32, a: u32, w: u32) {
        self.emit(
            (u32::from(w == 64) << 31) | 0x1b008000 | (m << 16) | (a << 10) | (n << 5) | d,
        );
    }
    pub fn udiv_w(&mut self, d: u32, n: u32, m: u32, w: u32) {
        self.op((u32::from(w == 64) << 31) | 0x1ac00800, d, n, m);
    }
    pub fn sdiv_w(&mut self, d: u32, n: u32, m: u32, w: u32) {
        self.op((u32::from(w == 64) << 31) | 0x1ac00c00, d, n, m);
    }
    pub fn lsl_imm(&mut self, d: u32, n: u32, k: u32, w: u32) {
        if k == 0 {
            if w == 32 {
                self.op(0x2a000000, d, ZR, n);
            } else {
                self.mov(d, n);
            }
        } else if w == 64 {
            self.emit(0xd3400000 | ((64 - k) << 16) | ((63 - k) << 10) | (n << 5) | d);
        } else {
            self.emit(0x53000000 | ((32 - k) << 16) | ((31 - k) << 10) | (n << 5) | d);
        }
    }
    pub fn lsr_imm(&mut self, d: u32, n: u32, k: u32, w: u32) {
        if k == 0 {
            if w == 32 {
                self.op(0x2a000000, d, ZR, n);
            } else {
                self.mov(d, n);
            }
        } else if w == 64 {
            self.emit(0xd340fc00 | (k << 16) | (n << 5) | d);
        } else {
            self.emit(0x53007c00 | (k << 16) | (n << 5) | d);
        }
    }
    pub fn asr_imm(&mut self, d: u32, n: u32, k: u32, w: u32) {
        if k == 0 {
            if w == 32 {
                self.op(0x2a000000, d, ZR, n);
            } else {
                self.mov(d, n);
            }
        } else if w == 64 {
            self.emit(0x9340fc00 | (k << 16) | (n << 5) | d);
        } else {
            self.emit(0x13007c00 | (k << 16) | (n << 5) | d);
        }
    }
    pub fn ror_imm(&mut self, d: u32, n: u32, k: u32, w: u32) {
        if k == 0 {
            if w == 32 {
                self.op(0x2a000000, d, ZR, n);
            } else {
                self.mov(d, n);
            }
        } else if w == 64 {
            self.emit(0x93c00000 | (n << 16) | (k << 10) | (n << 5) | d);
        } else {
            self.emit(0x13800000 | (n << 16) | (k << 10) | (n << 5) | d);
        }
    }
}

/// Encode an AArch64 logical bitmask immediate as `(N << 22) | (immr << 16) | (imms << 10)`.
pub fn encode_logical_imm(mut v: u64, w: u32) -> Option<u32> {
    if w == 32 {
        v &= 0xffff_ffff;
        if v == 0 || v == 0xffff_ffff {
            return None;
        }
        v |= v << 32;
    } else if v == 0 || v == u64::MAX {
        return None;
    }
    // Find smallest repeating element size (2, 4, 8, 16, 32, 64).
    let mut size = 64u32;
    while size > 2 {
        let half = size / 2;
        let mask = (1u64 << half) - 1;
        if (v & mask) == ((v >> half) & mask) {
            size = half;
        } else {
            break;
        }
    }
    let elem = if size == 64 {
        v
    } else {
        v & ((1u64 << size) - 1)
    };
    // Rotate elem so it is a contiguous run of 1s starting at bit 0.
    let cto = elem.trailing_ones();
    let r = if cto > 0 {
        // Might wrap around top of element: rotate right by leading zeros?
        // Actually rotate left by leading ones!
        let wrapped = if size == 64 {
            elem.rotate_left(0)
        } else {
            elem
        };
        let _ = wrapped;
        // Find a 0->1 transition.
        let mut rot = None;
        for shift in 0..size {
            let b0 = (elem >> shift) & 1;
            let bprev = (elem >> ((shift + size - 1) % size)) & 1;
            if b0 == 1 && bprev == 0 {
                rot = Some(shift);
                break;
            }
        }
        rot?
    } else {
        elem.trailing_zeros()
    };
    let rotated = if size == 64 {
        elem.rotate_right(r)
    } else {
        ((elem >> r) | (elem << (size - r))) & ((1u64 << size) - 1)
    };
    let ones = rotated.trailing_ones();
    if ones == 0 || ones == size || (rotated >> ones) != 0 {
        return None;
    }
    let immr = (size - r) % size;
    let (n, imms) = if size == 64 {
        (1u32, ones - 1)
    } else {
        (0u32, ((!(size * 2 - 1)) & 0x3f) | (ones - 1))
    };
    Some((n << 22) | (immr << 16) | (imms << 10))
}
