//! Decode one basic block. Tier 0 keeps guest state in memory. EA is computed
//! before any writes, except for POP's destination.
use crate::{CompiledSpell, arm64::*};
use alloc::vec::Vec;
use hex_state::{ExitKind, offsets as off, *};
use iced_x86::{
    Code, Decoder, DecoderOptions, Instruction as I, Mnemonic::*, OpKind, Register as Reg,
};

pub fn compile(ip: u64, bytes: &[u8], single: bool) -> CompiledSpell {
    let mut a = Asm::default();
    a.begin();
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    let mut map = Vec::new();
    let mut unsupported = None;
    let mut end = None;
    while decoder.can_decode() {
        let i = decoder.decode();
        let at = a.pos();
        map.push(((at * 4) as u32, i.ip(), i.len() as u8));
        match a.lift(&i) {
            Ok(None) => {}
            Ok(Some(exit)) => {
                end = Some(exit);
                break;
            }
            Err(()) => {
                a.code.truncate(at);
                unsupported = Some(i.ip());
                a.imm(0, i.ip());
                end = Some((ExitKind::Unimplemented, i.len() as u64));
                break;
            }
        }
        if single {
            break;
        }
    }
    let (kind, aux) = end.unwrap_or_else(|| {
        a.imm(0, decoder.ip());
        (ExitKind::Continue, 0)
    });
    a.exit(kind, aux);
    CompiledSpell {
        guest_rip: ip,
        guest_len: decoder.position(),
        code: a.code,
        exit_kind: kind,
        unimplemented_rip: unsupported,
        insn_map: map,
    }
}

pub type Supported<T = ()> = Result<T, ()>;
#[inline(always)]
pub fn width(i: &I, k: u32) -> u32 {
    8 * if i.op_kind(k) == OpKind::Memory {
        i.memory_size().size()
    } else {
        i.op_register(k).size()
    } as u32
}
pub fn reg_off(r: Reg) -> usize {
    debug_assert!(r.is_gpr());
    off::gpr(r.full_register().number())
        + usize::from(matches!(r, Reg::AH | Reg::BH | Reg::CH | Reg::DH))
}
impl Asm {
    fn segment(&mut self, i: &I) {
        let offset = match i.segment_prefix() {
            Reg::GS => off::GS_BASE,
            Reg::FS => off::FS_BASE,
            _ => return,
        };
        self.get(11, offset);
        self.add(EA, EA, 11)
    }
    fn address(&mut self, i: &I) {
        let base = i.memory_base();
        let index = i.memory_index();
        self.imm(EA, i.memory_displacement64());
        if !i.is_ip_rel_memory_operand() {
            if base.is_gpr() {
                if self.virtual_exits && i.mnemonic() == Pop && base.full_register() == Reg::RSP {
                    self.mov(10, 3)
                } else {
                    self.get(10, reg_off(base));
                }
                self.add(EA, EA, 10)
            }
            if index.is_gpr() {
                self.get(10, reg_off(index));
                self.op(
                    0x8b000000 | i.memory_index_scale().trailing_zeros() << 10,
                    EA,
                    EA,
                    10,
                )
            }
            if base.is_gpr32()
                || index.is_gpr32()
                || (base == Reg::None && index == Reg::None && i.memory_displ_size() == 4)
            {
                self.bits(EA, EA, 0, 32)
            }
        }
        if i.mnemonic() != Lea {
            self.segment(i)
        }
    }
    pub fn read(&mut self, i: &I, k: u32, d: u32, w: u32) -> Supported {
        match i.op_kind(k) {
            OpKind::Register if i.op_register(k).is_gpr() => {
                self.load(d, STATE, reg_off(i.op_register(k)), w)
            }
            OpKind::Memory => self.load(d, EA, 0, w),
            _ => {
                let v = i.try_immediate(k).map_err(|_| ())?;
                self.imm(d, v & (u64::MAX >> (64 - w)))
            }
        }
        Ok(())
    }
    pub fn write_reg(&mut self, d: u32, o: usize, w: u32) {
        if w == 32 && self.pin(o).is_none() {
            self.bits(10, d, 0, 32);
            self.put(10, o)
        } else {
            self.store(d, STATE, o, w)
        }
    }
    pub fn write(&mut self, i: &I, k: u32, d: u32, w: u32) -> Supported {
        match i.op_kind(k) {
            OpKind::Register if i.op_register(k).is_gpr() => {
                self.write_reg(d, reg_off(i.op_register(k)), w)
            }
            OpKind::Memory => self.store(d, EA, 0, w),
            _ => return Err(()),
        }
        Ok(())
    }
    fn push(&mut self, d: u32, w: u32) {
        self.get(3, off::gpr(RSP));
        self.imm(4, (w / 8) as u64);
        self.sub(3, 3, 4);
        self.store(d, 3, 0, w);
        self.put(3, off::gpr(RSP))
    }
    fn prepare_pop(&mut self, w: u32, extra: u64, leave: bool) {
        self.get(3, off::gpr(if leave { RBP } else { RSP }));
        self.load(0, 3, 0, w);
        self.imm(4, (w / 8) as u64 + extra);
        self.add(3, 3, 4);
    }
    pub fn lift(&mut self, i: &I) -> Supported<Option<(ExitKind, u64)>> {
        let m = i.mnemonic();
        let w = width(i, 0);
        if i.is_string_instruction() {
            self.string(i)?;
            return Ok(None);
        }
        if i.op_kinds().any(|k| k == OpKind::Memory) && m != Pop {
            self.address(i)
        }
        match m {
            // Cache hints are non-faulting and have no architectural result.
            Prefetchw | Prefetchnta | Prefetcht0 | Prefetcht1 | Prefetcht2 => {}
            Nop | Fnop | Wait | Endbr64 | Endbr32 => {}
            Stmxcsr | Fnstcw => {
                let (offset, bits) = if m == Stmxcsr {
                    (off::MXCSR, 32)
                } else {
                    (off::FPU_CW, 16)
                };
                self.load(0, STATE, offset, bits);
                self.store(0, EA, 0, bits);
            }
            Ldmxcsr => {
                self.load(0, EA, 0, 32);
                self.shr(1, 0, 16);
                self.zero(1);
                let valid = self.branch(EQ);
                self.imm(0, i.ip());
                self.exit(ExitKind::Trap, 0);
                self.patch(valid);
                self.store(0, STATE, off::MXCSR, 32);
            }
            Fldcw => {
                self.load(0, EA, 0, 16);
                // Bit 6 reads as one. Bits 7 and 13..15 are reserved.
                self.imm(1, 0x1f3f);
                self.and(0, 0, 1);
                self.imm(1, 0x40);
                self.or(0, 0, 1);
                self.store(0, STATE, off::FPU_CW, 16);
            }
            Pause => self.emit(0xd503203f),
            Mfence | Lfence | Sfence => self.emit(DMB),
            Mov | Movsx | Movsxd | Movzx | Lea => {
                if !matches!(w, 8 | 16 | 32 | 64) {
                    return Err(());
                }
                if m == Lea {
                    self.mov(0, EA)
                } else {
                    let sw = if m == Mov { w } else { width(i, 1) };
                    self.read(i, 1, 0, sw)?;
                    if matches!(m, Movsx | Movsxd) {
                        self.sext(0, 0, sw)
                    }
                }
                self.write(i, 0, 0, w)?
            }
            Bswap => {
                if w < 32 {
                    return Err(());
                }
                self.read(i, 0, 0, w)?;
                self.emit(if w == 64 { 0xdac00c00 } else { 0x5ac00800 });
                self.write(i, 0, 0, w)?
            }
            Cbw | Cwde | Cdqe | Cwd | Cdq | Cqo => {
                let size = match m {
                    Cbw | Cwd => 16,
                    Cwde | Cdq => 32,
                    _ => 64,
                };
                self.get(0, off::gpr(RAX));
                if matches!(m, Cwd | Cdq | Cqo) {
                    self.sext(0, 0, size);
                    self.asr(0, 0, 63);
                    self.write_reg(0, off::gpr(RDX), size)
                } else {
                    self.sext(0, 0, size / 2);
                    self.write_reg(0, off::gpr(RAX), size)
                }
            }
            Push | Pushfq => {
                let size = i.stack_pointer_increment().unsigned_abs() * 8;
                if m == Pushfq {
                    self.read_flags(0);
                    self.insert(0, ZR, 16, 2)
                } else {
                    self.read(i, 0, 0, size)?
                }
                self.push(0, size)
            }
            Pop | Popfq | Leave => {
                let size = if m == Leave {
                    if i.code() == Code::Leavew { 16 } else { 64 }
                } else {
                    i.stack_pointer_increment() as u32 * 8
                };
                self.prepare_pop(size, 0, m == Leave);
                if self.virtual_exits && m == Pop && i.op0_kind() == OpKind::Memory {
                    // Defer POP's stack commit until after the destination store.
                    self.address(i);
                    self.write(i, 0, 0, size)?;
                    self.put(3, off::gpr(RSP));
                    return Ok(None);
                }
                self.put(3, off::gpr(RSP));
                if m == Popfq {
                    self.read_flags(1);
                    self.imm(2, 0x244dd5);
                    self.op(0x8a200000, 1, 1, 2);
                    self.and(0, 0, 2);
                    self.or(0, 0, 1);
                    self.write_flags(0)
                } else if m == Leave {
                    self.write_reg(0, off::gpr(RBP), size)
                } else {
                    if i.op0_kind() == OpKind::Memory {
                        self.address(i)
                    }
                    self.write(i, 0, 0, size)?
                }
            }
            Clc | Stc | Cmc | Sahf if self.skip_flags => {}
            Clc | Stc | Cmc | Cld | Std | Lahf | Sahf => {
                self.read_flags(0);
                match m {
                    Lahf => {
                        self.store(0, STATE, 1, 8);
                        return Ok(None);
                    }
                    Sahf => {
                        self.load(1, STATE, 1, 8);
                        for k in [0, 2, 4, 6, 7] {
                            self.bit(2, 1, k);
                            self.insert(0, 2, k, 1)
                        }
                    }
                    Cmc => {
                        self.imm(1, 1);
                        self.xor(0, 0, 1)
                    }
                    _ => {
                        self.imm(1, matches!(m, Stc | Std) as u64);
                        self.insert(0, 1, if matches!(m, Cld | Std) { 10 } else { 0 }, 1)
                    }
                }
                self.write_flags(0)
            }
            Cmovb | Cmovae | Cmova | Cmovbe | Cmove | Cmovne | Cmovo | Cmovno | Cmovs | Cmovns
            | Cmovp | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg => {
                self.read(i, 0, 0, w)?;
                self.read(i, 1, 1, w)?;
                let cond = self.condition(i.condition_code());
                self.select(2, 1, 0, cond);
                self.write(i, 0, 2, w)?
            }
            Setb | Setae | Seta | Setbe | Sete | Setne | Seto | Setno | Sets | Setns | Setp
            | Setnp | Setl | Setge | Setle | Setg => {
                let cond = self.condition(i.condition_code());
                self.set(2, cond);
                self.write(i, 0, 2, 8)?
            }
            Call | Jmp => {
                let direct = i.op0_kind() == OpKind::NearBranch64;
                if direct {
                    self.imm(0, i.near_branch_target())
                } else if w == 64 {
                    self.read(i, 0, 0, 64)?
                } else {
                    return Err(());
                }
                let kind = if m == Call {
                    self.imm(1, i.next_ip());
                    self.push(1, 64);
                    ExitKind::Call
                } else if direct {
                    ExitKind::Continue
                } else {
                    ExitKind::IndirectJump
                };
                return Ok(Some((kind, 0)));
            }
            Ret => {
                self.prepare_pop(
                    64,
                    if i.op_count() == 0 {
                        0
                    } else {
                        i.immediate16() as u64
                    },
                    false,
                );
                self.put(3, off::gpr(RSP));
                return Ok(Some((ExitKind::Ret, 0)));
            }
            _ if i.is_jcc_short_or_near() || matches!(m, Jrcxz | Jecxz | Loop | Loope | Loopne) => {
                let cond = self.branch_condition(i);
                self.choose_ip(i, cond);
                return Ok(Some((ExitKind::Continue, 0)));
            }
            Cpuid | Rdtsc | Rdtscp | Syscall | Xgetbv | Int3 | Ud2 => {
                let (kind, aux) = match m {
                    Cpuid => (ExitKind::Cpuid, 0),
                    Rdtsc | Rdtscp => (ExitKind::Rdtsc, (m == Rdtscp) as u64),
                    Syscall => (ExitKind::Syscall, i.ip()),
                    Xgetbv => (ExitKind::Xgetbv, 0),
                    _ => (ExitKind::Trap, 0),
                };
                self.imm(
                    0,
                    if kind == ExitKind::Trap {
                        i.ip()
                    } else {
                        i.next_ip()
                    },
                );
                return Ok(Some((kind, aux)));
            }
            Add | Adc | Sub | Sbb | Inc | Dec | Neg | Cmp | Test | And | Or | Xor | Not | Xadd
            | Cmpxchg | Xchg => self.alu(i, w)?,
            Mul | Imul => self.multiply(i, w)?,
            Div | Idiv => self.divide(i, w)?,
            Sal | Shl | Shr | Sar | Rol | Ror | Shld | Shrd => self.shift(i, w)?,
            Bt | Bts | Btr | Btc | Bsf | Bsr | Tzcnt | Lzcnt | Popcnt => self.bit_op(i, w)?,
            _ => {
                if self.x87(i).is_err() {
                    self.simd(i)?;
                }
            }
        }
        Ok(None)
    }
    /// Emit the condition (and any counter update), leaving NZCV live.
    pub fn branch_condition(&mut self, i: &I) -> u32 {
        if i.is_jcc_short_or_near() {
            return self.condition(i.condition_code());
        }
        let m = i.mnemonic();
        let size = if matches!(
            i.code(),
            Code::Loop_rel8_64_ECX | Code::Loope_rel8_64_ECX | Code::Loopne_rel8_64_ECX
        ) || m == Jecxz
        {
            32
        } else {
            64
        };
        self.load(2, STATE, off::gpr(RCX), size);
        let cond = if matches!(m, Jrcxz | Jecxz) {
            EQ
        } else {
            self.imm(3, 1);
            self.sub(2, 2, 3);
            self.bits(2, 2, 0, size);
            self.put(2, off::gpr(RCX));
            if m != Loop {
                self.read_flags(3);
                self.bit(3, 3, 6);
                self.zero(3);
                self.select(2, 2, ZR, if m == Loope { NE } else { EQ })
            }
            NE
        };
        self.zero(2);
        cond
    }
    fn choose_ip(&mut self, i: &I, cond: u32) {
        self.imm(0, i.near_branch_target());
        self.imm(1, i.next_ip());
        self.select(0, 0, 1, cond)
    }
    fn string(&mut self, i: &I) -> Supported {
        let m = i.mnemonic();
        let w = match m {
            Movsb | Stosb | Cmpsb | Scasb => 8,
            Movsw | Stosw => 16,
            Movsd | Stosd => 32,
            Movsq | Stosq => 64,
            _ => return Err(()),
        };
        let aw = if i
            .op_kinds()
            .any(|k| matches!(k, OpKind::MemorySegESI | OpKind::MemoryESEDI))
        {
            32
        } else {
            64
        };
        let repeat = i.has_rep_prefix() || i.has_repne_prefix();
        let compare = matches!(m, Cmpsb | Scasb);
        let source = matches!(m, Movsb | Movsw | Movsd | Movsq | Cmpsb);
        self.read_flags(9);
        self.bit(5, 9, 10);
        self.imm(15, (w / 8) as u64);
        self.sub(6, ZR, 15);
        self.zero(5);
        self.select(15, 6, 15, NE);
        self.load(16, STATE, off::gpr(RCX), aw);
        let start = self.pos();
        let skip = if repeat {
            self.zero(16);
            Some(self.branch(EQ))
        } else {
            None
        };
        if source {
            self.load(17, STATE, off::gpr(RSI), aw);
            self.mov(EA, 17);
            self.segment(i);
            self.load(0, EA, 0, w)
        } else {
            self.load(0, STATE, off::gpr(RAX), w)
        }
        self.load(EA, STATE, off::gpr(RDI), aw);
        if compare {
            self.load(1, EA, 0, w);
            self.sub(2, 0, 1);
            self.bits(2, 2, 0, w);
            self.arithmetic(w, true, false)
        } else {
            self.store(0, EA, 0, w)
        }
        if source {
            self.add(17, 17, 15);
            self.write_reg(17, off::gpr(RSI), aw)
        }
        self.add(EA, EA, 15);
        self.write_reg(EA, off::gpr(RDI), aw);
        if let Some(skip) = skip {
            self.imm(3, 1);
            self.sub(16, 16, 3);
            self.put(16, off::gpr(RCX));
            if compare {
                self.zero(2);
                self.back(if i.has_repne_prefix() { NE } else { EQ }, start)
            } else {
                self.back(14, start)
            }
            self.patch(skip)
        }
        Ok(())
    }
}
