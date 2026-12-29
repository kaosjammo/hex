//! Allocate SPELL's instruction-local temporaries on the five free GPRs
//! and two free vectors. Only temporaries can overflow into the fixed frame.
//! Labels and internal branches join through those slots. Architectural
//! reads and writes are redirected to the persistent register file.
use super::*;
use hex_spell::arm64::STATE;
use hex_state::offsets as off;

const HOST: [u32; 8] = [6, 7, 9, 10, 11, 12, 14, 15];
const NONE: u8 = 255;
const V: u8 = 32;
struct Temps<'a> {
    a: &'a mut Asm,
    owner: [u8; 8],
    locked: u8,
}
impl Temps<'_> {
    fn spill(&mut self, k: usize) {
        let id = self.owner[k];
        if id == NONE {
            return;
        }
        if id >= V {
            self.a
                .vstore(HOST[k], ZR, 144 + 16 * (id - V) as usize, 128)
        } else {
            self.a.store(HOST[k], ZR, id as usize * 8, 64)
        }
        self.owner[k] = NONE;
    }
    fn flush(&mut self) {
        for k in 0..8 {
            self.spill(k)
        }
    }
    fn reg(&mut self, id: u8, read: bool) -> u32 {
        if id == 31 {
            return ZR;
        }
        if id == STATE as u8 {
            return 17;
        }
        let range = if id >= V { 6..8 } else { 0..6 };
        let k = if let Some(k) = self.owner.iter().position(|&r| r == id) {
            k
        } else {
            let k = range
                .clone()
                .find(|&k| self.owner[k] == NONE)
                .or_else(|| range.into_iter().find(|&k| self.locked & (1 << k) == 0))
                .expect("too many inputs");
            self.spill(k);
            self.owner[k] = id;
            if read {
                if id >= V {
                    self.a.vload(HOST[k], ZR, 144 + 16 * (id - V) as usize, 128)
                } else {
                    self.a.load(HOST[k], ZR, id as usize * 8, 64)
                }
            }
            k
        };
        self.locked |= 1 << k;
        HOST[k]
    }
    fn field(&mut self, w: &mut u32, shift: u32, vec: bool, read: bool) -> u32 {
        let id = ((*w >> shift) & 31) as u8 + if vec { V } else { 0 };
        let h = self.reg(id, read);
        *w = (*w & !(31 << shift)) | h << shift;
        h
    }
    fn memory(&mut self, mut w: u32) {
        let load = w & (1 << 22) != 0;
        let vector = w & (1 << 26) != 0;
        let size = if vector && w & (1 << 23) != 0 {
            4
        } else {
            w >> 30
        };
        let bits = 8 << size;
        let o = (((w >> 10) & 4095) << size) as usize;
        let n = self.field(&mut w, 5, false, true);
        let d = self.field(&mut w, 0, vector, !load);
        if n == 17 && o < off::RIP {
            let h = V2_GPRS[o / 8] as u32;
            match (vector, load) {
                (true, true) => self
                    .a
                    .emit((if bits == 32 { 0x1e270000 } else { 0x9e670000 }) | h << 5 | d),
                (true, false) => self.a.emit(0x9e660000 | d << 5 | h),
                (_, true) => self.a.bits(d, h, (o % 8 * 8) as u32, bits),
                (_, false) if bits < 32 => self.a.insert(h, d, (o % 8 * 8) as u32, bits),
                _ => self.a.bits(h, d, 0, bits),
            }
        } else if n == 17 && (off::XMM..off::xmm(14)).contains(&o) {
            let h = ((o - off::XMM) / 16) as u32;
            let lane = ((o % 16) as u32 * 2 + (1 << size)) << 16;
            match (vector, load, bits) {
                (true, true, 128) => self.a.emit(0x4ea01c00 | h << 16 | h << 5 | d),
                (true, false, 128) => self.a.emit(0x4ea01c00 | d << 16 | d << 5 | h),
                (true, true, _) => self.a.emit(0x5e000400 | lane | h << 5 | d),
                (true, false, _) => self.a.emit(0x6e000400 | lane | d << 5 | h),
                (false, true, _) => self
                    .a
                    .emit(0x0e003c00 | u32::from(bits == 64) << 30 | lane | h << 5 | d),
                (false, false, _) => self.a.emit(0x4e001c00 | lane | d << 5 | h),
            }
        } else {
            self.a.emit(w)
        }
    }

    // Preserve destructive operands. A fresh destination can reuse either
    // source after saving its old value. Only BIT needs three vector inputs.
    fn vector(&mut self, mut w: u32) {
        if w == 0x6ea61c40 {
            // v0 ^= (v0 ^ v2) & v6
            self.vector(0x6e221c02);
            self.vector(0x4e261c42);
            self.vector(0x6e221c00);
            return;
        }
        let key = w & !0x00400000;
        let mut vd = true;
        let mut vn = true;
        let mut rm = false;
        let mut merge = false;
        let mut compare = false;
        let mut has_n = true;
        if w & 0xbf20fc00 == 0x0e003c00 {
            vd = false
        }
        // UMOV
        else if w & 0xff20fc00 == 0x4e001c00 {
            vn = false;
            merge = true
        } else if w & 0xff20fc00 == 0x4e000c00 || matches!(key, 0x9e220000 | 0x9e270000) {
            vn = false
        } else if w & 0x7fbffc00 == 0x1e380000 || key == 0x9e260000 {
            vd = false
        } else if w & 0xff000000 == 0x1e000000 {
            compare = w & 0xff20fc00 == 0x1e202000;
            rm = compare || w & 0x00000c00 != 0;
        } else if matches!(w, 0x4f04e5e2 | 0x4f00e401 | 0x4f00e400 | 0x4f00e403) {
            has_n = false
        } else if w & 0xff208400 == 0x6e000400 {
            merge = true
        } else if w & 0xff000000 == 0x5e000000
            || matches!(
                w,
                0x0e205800
                    | 0x0e31b800
                    | 0x0f20a420
                    | 0x4e61d800
                    | 0x4e21d820
                    | 0x0e616820
                    | 0x0e617820
                    | 0x2e212802
                    | 0x0e214802
                    | 0x0e614802
                    | 0x4f3f5484
                    | 0x4f7f5484
                    | 0x6ea1f820
                    | 0x6ee1f820
                    | 0x4e080420
                    | 0x0f108440
                    | 0x6e202800
                    | 0x6e602800
                    | 0x6ea02800
            )
            || matches!(key, 0x4ea0f804 | 0x4ea0f825 | 0x4ea0f846)
        {
        } else if matches!(w, 0x6e212822 | 0x4e214822 | 0x4e614822 | 0x4f108460) {
            merge = true
        } else {
            rm = true
        }
        if has_n {
            self.field(&mut w, 5, vn, true);
        }
        if rm {
            self.field(&mut w, 16, true, true);
        }
        if !compare {
            if !merge {
                self.locked = 0
            }
            self.field(&mut w, 0, vd, merge);
        }
        self.a.emit(w)
    }

    // Recheck the snapshot under the exclusive monitor. In particular, a
    // misaligned 16-byte merge can require more than five temporaries. Keep
    // *all* spill traffic outside the LDAXP/STLXP window. Mismatch retries
    // via SPELL's existing retry edge, as does a lost exclusive reservation.
    fn atomic(&mut self, w: u32) {
        let pair = w & (1 << 21) != 0;
        let size = w & 0xc0000000;
        if w & (1 << 22) != 0 {
            let ea = self.reg(12, true);
            if pair {
                let lo = self.reg(15, false);
                let hi = self.reg(16, false);
                self.a.emit(0xa9400000 | hi << 10 | ea << 5 | lo);
                self.a.store(lo, ZR, 144, 64);
                self.a.store(hi, ZR, 152, 64);
            } else {
                let d = self.reg(0, false);
                self.a.emit(size | 0x39400000 | ea << 5 | d);
                self.a.store(d, ZR, 144, 64);
            }
            return;
        }
        self.flush();
        let a = &mut self.a;
        a.load(6, ZR, 12 * 8, 64);
        a.load(7, ZR, 144, 64);
        if pair {
            a.load(9, ZR, 152, 64);
            a.vload(14, ZR, 15 * 8, 64);
            a.vload(15, ZR, 16 * 8, 64);
            a.emit(0xc87facca); // ldaxp x10,x11,[x6]
            a.cmp(7, 10);
            a.emit(0xfa4b0120); // ccmp x9,x11,#0,eq
        } else {
            a.load(9, ZR, 2 * 8, 64);
            a.emit(size | 0x085ffc00 | 6 << 5 | 10);
            a.cmp(7, 10);
        }
        a.imm(11, 1);
        let retry = a.branch(1);
        if pair {
            a.emit(0x9e6601ca);
            a.emit(0x9e6601eb);
            a.emit(0xc827acca); // stlxp w7,x10,x11,[x6] (snapshot consumed)
            a.mov(11, 7);
        } else {
            a.emit(size | 0x0800fc00 | 11 << 16 | 6 << 5 | 9)
        }
        a.patch(retry);
        self.owner[4] = 3;
    }

    fn word(&mut self, mut w: u32) {
        self.locked = 0;
        if matches!(w, DMB | 0xd503203f) {
            self.a.emit(w);
            return;
        }
        if w & 0x3b000000 == 0x39000000 {
            self.memory(w);
            return;
        }
        if w & 0x3f000000 == 0x08000000 {
            self.atomic(w);
            return;
        }
        if w & 0x0e000000 == 0x0e000000 {
            self.vector(w);
            return;
        }
        if w & 0xff000000 == 0xd5000000 {
            let read = w & (1 << 21) == 0;
            self.field(&mut w, 0, false, read);
        } else if w & 0x1f800000 == 0x12800000 {
            let keep = w >> 29 & 3 == 3;
            self.field(&mut w, 0, false, keep);
        } else if w & 0x1f800000 == 0x12000000 {
            // Logical immediate (ORR/AND/EOR/ANDS #imm): only Rn and Rd are registers.
            self.field(&mut w, 5, false, true);
            self.field(&mut w, 0, false, false);
        } else {
            let merge = w & 0xffc00000 == 0xb3400000;
            self.field(&mut w, 5, false, true);
            if w & 0x1f800000 != 0x13000000
                && w & 0x7ffff000 != 0x5ac00000
                && w & 0x7ffff000 != 0x5ac01000
            {
                self.field(&mut w, 16, false, true);
            }
            self.field(&mut w, 0, false, merge);
        }
        self.a.emit(w)
    }
}

fn target(k: usize, w: u32) -> usize {
    k.wrapping_add_signed(((w << 8) as i32 >> 13) as isize)
}
pub(super) fn emit(a: &mut Asm, words: &[u32], returns_target: bool) {
    // Reserve 512 bytes below the active Hardware RAS stack for SPELL temporary spills.
    // `sub`/`add sp` preserves NZCV flags (required by `v.branch_condition`).
    a.emit(0xd108_03ff); // sub sp, sp, #0x200
    let mut t = Temps {
        a,
        owner: [NONE; 8],
        locked: 0,
    };
    let mut labels = Vec::new();
    let mut branches = Vec::new();
    let mut k = 0;
    while k < words.len() {
        let w = words[k];
        if w >> 24 == 0x54 {
            labels.push((target(k, w), 0))
        }
        k += if w >> 24 == 0xff { 3 } else { 1 };
    }
    k = 0;
    while k <= words.len() {
        if labels.iter().any(|&(j, _)| j == k) {
            t.flush();
            for (j, at) in &mut labels {
                if *j == k {
                    *at = t.a.pos()
                }
            }
        }
        if k == words.len() {
            break;
        }
        let w = words[k];
        match w >> 24 {
            0x54 => {
                t.flush();
                branches.push((t.a.branch(w & 15), target(k, w)))
            }
            0xff => {
                t.locked = 0;
                let h = t.reg(0, true);
                t.a.mov(6, h);
                t.a.imm(7, (w & 255) as u64);
                t.a.imm(9, words[k + 1] as u64 | (words[k + 2] as u64) << 32);
                t.a.ldur(10, 16, hex_state::lazy_flags::EXIT_FN_OFF, 64);
                t.a.emit(0xd61f0140);
                t.owner.fill(NONE);
                k += 2;
            }
            _ => t.word(w),
        }
        k += 1;
    }
    if returns_target {
        t.locked = 0;
        let h = t.reg(0, true);
        t.a.mov(6, h)
    }
    for (at, j) in branches {
        t.a.target(at, labels.iter().find(|&&(i, _)| i == j).unwrap().1)
    }
    t.a.emit(0x9108_03ff); // add sp, sp, #0x200
}
