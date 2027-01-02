//! Bounded decoding. Prefer fall-through at conditionals and follow direct
//! jumps. Resolve both edges after discovery so forward joins work too.
use crate::CharmConfig;
use crate::liveness::SmallArr;
use alloc::vec::Vec;
use hex_spell::arm64::Asm;
use iced_x86::{Decoder, DecoderOptions, Instruction as I, Mnemonic::*, OpKind};

pub(crate) const META_MAY_FAULT: u8 = 1 << 0;
pub(crate) const META_WRITES_MEM: u8 = 1 << 1;
pub(crate) const META_READS_MEM: u8 = 1 << 2;
pub(crate) const META_IS_BRANCH: u8 = 1 << 3;
pub(crate) const META_IS_CALL: u8 = 1 << 4;
pub(crate) const META_IS_STACK: u8 = 1 << 5;
pub(crate) const META_IS_STRING: u8 = 1 << 6;
pub(crate) const META_HAS_MEM_OP: u8 = 1 << 7;

/// Precomputed per-instruction metadata computed once during `Trace` decode.
/// Eliminates repeated `iced_x86::Instruction` operand / `rflags_*` / `clobbers_gpr` scans
/// across `analyse_v2`, `compile_trace_into_scratch`, and loop passes.
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub(crate) struct InsnMeta {
    /// Bitmask of GPRs (0..15) written or implicitly clobbered (exact parity with `clobbers_gpr`).
    pub gpr_write: u16,
    /// Bitmask of GPRs (0..15) read (explicit register operands, mem base/index, implicit stack/string).
    pub gpr_read: u16,
    /// Bitmask of XMM/YMM regs (0..15) written.
    pub xmm_write: u16,
    /// Bitmask of XMM/YMM regs (0..15) read.
    pub xmm_read: u16,
    /// Arithmetic flags written (`liveness::writes(i) & ALL`).
    pub flags_write: u16,
    /// Arithmetic flags killed (`liveness::kills(i) & ALL`).
    pub flags_kill: u16,
    /// Arithmetic flags read (`i.rflags_read() & ALL`).
    pub flags_read: u16,
    /// Packed boolean flags (`META_*`).
    pub bits: u8,
}

impl InsnMeta {
    #[inline(always)]
    pub(crate) fn compute(i: &I) -> (Self, bool, bool, bool) {
        let m = i.mnemonic();
        let op_cnt = i.op_count();
        let is_stack = i.is_stack_instruction();
        let is_string = i.is_string_instruction();
        let is_call = m == Call;
        let is_branch = i.is_jmp_short_or_near() || conditional(i);

        let mut gpr_write = 0u16;
        let mut gpr_read = 0u16;
        let mut xmm_write = 0u16;
        let mut xmm_read = 0u16;
        let mut has_mem_op = false;
        let mut is_xmm_op = matches!(
            m,
            Vzeroall
                | Vzeroupper
                | Fxsave
                | Fxsave64
                | Fxrstor
                | Fxrstor64
                | Xsave
                | Xsave64
                | Xsaveopt
                | Xsaveopt64
                | Xsavec
                | Xsavec64
                | Xrstor
                | Xrstor64
                | Ldmxcsr
                | Vldmxcsr
                | Stmxcsr
                | Vstmxcsr
        );
        let is_aes = matches!(
            m,
            Aesenc | Aesenclast | Aesdec | Aesdeclast | Aesimc | Aeskeygenassist
        );

        let op0_kind = if op_cnt > 0 { i.op0_kind() } else { OpKind::NearBranch64 };
        if op_cnt > 0 {
            if op0_kind == OpKind::Register {
                let r0 = i.op0_register();
                if r0.is_gpr() {
                    let bit = 1u16 << r0.full_register().number();
                    if matches!(m, Cmp | Test | Bt) {
                        gpr_read |= bit;
                    } else {
                        gpr_write |= bit;
                        if !matches!(
                            m,
                            Mov | Movzx | Movsx | Movsxd | Lea | Pop | Seto | Setno | Setb
                                | Setae | Sete | Setne | Setbe | Seta | Sets | Setns | Setp
                                | Setnp | Setl | Setge | Setle | Setg | Tzcnt | Lzcnt | Popcnt
                                | Bsf | Bsr | Mulx
                        ) {
                            gpr_read |= bit;
                        }
                    }
                } else if r0.is_xmm() || r0.is_ymm() {
                    is_xmm_op = true;
                    let n = r0.number();
                    if n < 16 {
                        let bit = 1u16 << n;
                        if matches!(m, Ucomiss | Ucomisd | Comiss | Comisd | Vucomiss | Vucomisd | Vcomiss | Vcomisd | Ptest | Vptest | Vtestps | Vtestpd) {
                            xmm_read |= bit;
                        } else {
                            xmm_write |= bit;
                            if op_cnt < 3
                                && !matches!(
                                    m,
                                    Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu | Movd
                                        | Movq | Movss | Movsd | Pshufd | Pshufhw | Pshuflw
                                        | Cvtsi2ss | Cvtsi2sd | Cvtss2sd | Cvtsd2ss | Cvtpd2ps
                                        | Cvtps2pd | Cvtdq2ps | Cvtdq2pd | Cvtps2dq | Cvttps2dq
                                        | Cvtpd2dq | Cvttpd2dq | Movsldup | Movshdup | Movddup
                                )
                            {
                                xmm_read |= bit;
                            }
                        }
                    }
                }
            } else if op0_kind == OpKind::Memory {
                has_mem_op = true;
            }
            for op in 1..op_cnt {
                match i.op_kind(op) {
                    OpKind::Register => {
                        let r = i.op_register(op);
                        if r.is_gpr() {
                            let bit = 1u16 << r.full_register().number();
                            gpr_read |= bit;
                            if op == 1 && matches!(m, Xchg | Xadd | Mulx) {
                                gpr_write |= bit;
                            }
                        } else if r.is_xmm() || r.is_ymm() {
                            is_xmm_op = true;
                            let n = r.number();
                            if n < 16 {
                                xmm_read |= 1u16 << n;
                            }
                        }
                    }
                    OpKind::Memory => {
                        has_mem_op = true;
                    }
                    _ => {}
                }
            }
        }
        if has_mem_op {
            if i.memory_base().is_gpr() {
                gpr_read |= 1u16 << i.memory_base().full_register().number();
            }
            if i.memory_index().is_gpr() {
                gpr_read |= 1u16 << i.memory_index().full_register().number();
            }
        }
        if is_stack {
            gpr_write |= 1u16 << hex_state::RSP;
            gpr_read |= 1u16 << hex_state::RSP;
        }
        if is_string {
            let sbits = (1u16 << hex_state::RSI)
                | (1u16 << hex_state::RDI)
                | (1u16 << hex_state::RCX);
            gpr_write |= sbits;
            gpr_read |= sbits;
        }
        match m {
            Leave => {
                gpr_write |= (1u16 << hex_state::RSP) | (1u16 << hex_state::RBP);
                gpr_read |= 1u16 << hex_state::RBP;
            }
            Cbw | Cwde | Cdqe | Cmpxchg | Lahf | Xlatb => {
                gpr_write |= 1u16 << hex_state::RAX;
                gpr_read |= 1u16 << hex_state::RAX;
            }
            Cwd | Cdq | Cqo => {
                gpr_write |= 1u16 << hex_state::RDX;
                gpr_read |= 1u16 << hex_state::RAX;
            }
            Mul | Imul if op_cnt == 1 => {
                gpr_write |= (1u16 << hex_state::RAX) | (1u16 << hex_state::RDX);
                gpr_read |= 1u16 << hex_state::RAX;
            }
            Div | Idiv => {
                let b = (1u16 << hex_state::RAX) | (1u16 << hex_state::RDX);
                gpr_write |= b;
                gpr_read |= b;
            }
            Rdtsc => {
                gpr_write |= (1u16 << hex_state::RAX) | (1u16 << hex_state::RDX);
            }
            Xgetbv => {
                gpr_write |= (1u16 << hex_state::RAX) | (1u16 << hex_state::RDX);
                gpr_read |= 1u16 << hex_state::RCX;
            }
            Cmpxchg8b | Cmpxchg16b => {
                gpr_write |= (1u16 << hex_state::RAX) | (1u16 << hex_state::RDX);
                gpr_read |= (1u16 << hex_state::RAX)
                    | (1u16 << hex_state::RBX)
                    | (1u16 << hex_state::RCX)
                    | (1u16 << hex_state::RDX);
            }
            Rdtscp => {
                gpr_write |= (1u16 << hex_state::RAX)
                    | (1u16 << hex_state::RDX)
                    | (1u16 << hex_state::RCX);
            }
            Cpuid => {
                gpr_write |= (1u16 << hex_state::RAX)
                    | (1u16 << hex_state::RBX)
                    | (1u16 << hex_state::RCX)
                    | (1u16 << hex_state::RDX);
                gpr_read |= (1u16 << hex_state::RAX) | (1u16 << hex_state::RCX);
            }
            Mulx => {
                gpr_read |= 1u16 << hex_state::RDX;
            }
            Pcmpestri | Vpcmpestri => {
                gpr_write |= 1u16 << hex_state::RCX;
                gpr_read |= (1u16 << hex_state::RAX) | (1u16 << hex_state::RDX);
            }
            Pcmpistri | Vpcmpistri => {
                gpr_write |= 1u16 << hex_state::RCX;
            }
            Loop | Loope | Loopne => {
                gpr_write |= 1u16 << hex_state::RCX;
                gpr_read |= 1u16 << hex_state::RCX;
            }
            Maskmovq | Maskmovdqu | Vmaskmovdqu => {
                gpr_read |= 1u16 << hex_state::RDI;
            }
            _ => {}
        }

        let flags_write = crate::liveness::writes(i) as u16;
        let flags_kill = if flags_write != 0 {
            crate::liveness::kills(i) as u16
        } else {
            0
        };
        let flags_read = match m {
            Mov | Movzx | Movsx | Movsxd | Lea | Push | Pop | Leave | Nop | Fnop | Endbr64
            | Endbr32 | Call | Ret | Jmp | Add | Sub | Cmp | Neg | And | Or | Xor | Test | Inc
            | Dec | Not | Bswap | Movss | Movsd | Movups | Movupd | Movaps | Movapd | Movdqu
            | Movdqa | Movd | Movq | Pxor | Xorps | Xorpd | Por | Orps | Orpd | Pand | Andps
            | Andpd | Paddb | Paddw | Paddd | Paddq | Psubb | Psubw | Psubd | Psubq | Pshufd
            | Addss | Addsd | Subss | Subsd | Mulss | Mulsd | Divss | Divsd | Cvtsi2ss
            | Cvtsi2sd | Cvtss2sd | Cvtsd2ss | Cvtss2si | Cvtsd2si | Cvttss2si | Cvttsd2si
            | Pause | Prefetcht0 | Prefetcht1 | Prefetcht2 | Prefetchnta | Prefetchw => 0,
            _ => (i.rflags_read() & crate::liveness::ALL) as u16,
        };

        let may_fault = is_stack
            || is_string
            || matches!(m, Div | Idiv)
            || (has_mem_op
                && !matches!(
                    m,
                    Lea | Nop
                        | Fnop
                        | Endbr64
                        | Endbr32
                        | Pause
                        | Prefetcht0
                        | Prefetcht1
                        | Prefetcht2
                        | Prefetchnta
                        | Prefetchw
                ))
            || crate::v2::x87_waits(m)
            || crate::v2::handles_mmx(i);
        let writes_mem = matches!(
            m,
            Maskmovq | Maskmovdqu | Vmaskmovdqu | Movdir64b | Enqcmd | Enqcmds
        ) || (!matches!(
            m,
            Nop | Lea
                | Cmp
                | Test
                | Bt
                | Prefetch
                | Prefetchw
                | Prefetchwt1
                | Prefetchnta
                | Prefetcht0
                | Prefetcht1
                | Prefetcht2
        ) && (is_stack
            || is_string
            || op0_kind == OpKind::Memory
            || (matches!(m, Xchg | Xadd) && op_cnt > 1 && i.op1_kind() == OpKind::Memory)));
        let reads_mem = has_mem_op
            && !matches!(
                m,
                Nop | Lea
                    | Prefetch
                    | Prefetchw
                    | Prefetchwt1
                    | Prefetchnta
                    | Prefetcht0
                    | Prefetcht1
                    | Prefetcht2
            )
            && (op0_kind != OpKind::Memory
                || !matches!(
                    m,
                    Mov | Movaps | Movapd | Movups | Movupd | Movdqa | Movdqu | Movss | Movsd
                        | Movntps | Movntpd | Movntdq | Movnti | Seto | Setno | Setb | Setae
                        | Sete | Setne | Setbe | Seta | Sets | Setns | Setp | Setnp | Setl
                        | Setge | Setle | Setg
                ));

        let mut bits = 0u8;
        if may_fault {
            bits |= META_MAY_FAULT;
        }
        if writes_mem {
            bits |= META_WRITES_MEM;
        }
        if reads_mem {
            bits |= META_READS_MEM;
        }
        if is_branch {
            bits |= META_IS_BRANCH;
        }
        if is_call {
            bits |= META_IS_CALL;
        }
        if is_stack {
            bits |= META_IS_STACK;
        }
        if is_string {
            bits |= META_IS_STRING;
        }
        if has_mem_op {
            bits |= META_HAS_MEM_OP;
        }
        let is_ip_rel = has_mem_op && i.is_ip_rel_memory_operand();
        (
            Self {
                gpr_write,
                gpr_read,
                xmm_write,
                xmm_read,
                flags_write,
                flags_kill,
                flags_read,
                bits,
            },
            is_xmm_op,
            is_aes,
            is_ip_rel,
        )
    }

    #[inline(always)]
    pub(crate) fn clobbers_gpr(self, reg: u8) -> bool {
        (self.gpr_write & (1u16 << reg)) != 0
    }
    #[inline(always)]
    pub(crate) fn may_fault(self) -> bool {
        (self.bits & META_MAY_FAULT) != 0
    }
    #[inline(always)]
    pub(crate) fn writes_mem(self) -> bool {
        (self.bits & META_WRITES_MEM) != 0
    }
    #[inline(always)]
    pub(crate) fn is_stack(self) -> bool {
        (self.bits & META_IS_STACK) != 0
    }
    #[inline(always)]
    pub(crate) fn is_string(self) -> bool {
        (self.bits & META_IS_STRING) != 0
    }
    #[inline(always)]
    pub(crate) fn has_mem_op(self) -> bool {
        (self.bits & META_HAS_MEM_OP) != 0
    }
}

/// Compact stack-backed growable list (zero heap alloc for `<= N` elements).
pub(crate) struct StackVec<T: Copy, const N: usize> {
    buf: [core::mem::MaybeUninit<T>; N],
    len: usize,
    heap: Vec<T>,
}

impl<T: Copy, const N: usize> Default for StackVec<T, N> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const N: usize> StackVec<T, N> {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            buf: [const { core::mem::MaybeUninit::uninit() }; N],
            len: 0,
            heap: Vec::new(),
        }
    }
    #[inline]
    pub(crate) fn push(&mut self, v: T) {
        if self.heap.is_empty() {
            if self.len < N {
                self.buf[self.len].write(v);
                self.len += 1;
            } else {
                let cur = unsafe {
                    core::slice::from_raw_parts(self.buf.as_ptr().cast::<T>(), self.len)
                };
                self.heap.reserve(N * 2);
                self.heap.extend_from_slice(cur);
                self.heap.push(v);
            }
        } else {
            self.heap.push(v);
        }
    }
    #[inline]
    pub(crate) fn as_slice(&self) -> &[T] {
        if self.heap.is_empty() {
            unsafe { core::slice::from_raw_parts(self.buf.as_ptr().cast::<T>(), self.len) }
        } else {
            &self.heap
        }
    }
    #[inline]
    pub(crate) fn as_mut_slice(&mut self) -> &mut [T] {
        if self.heap.is_empty() {
            unsafe { core::slice::from_raw_parts_mut(self.buf.as_mut_ptr().cast::<T>(), self.len) }
        } else {
            &mut self.heap
        }
    }
}

impl<T: Copy, const N: usize> core::ops::Deref for StackVec<T, N> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T: Copy, const N: usize> core::ops::DerefMut for StackVec<T, N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

pub(crate) fn conditional(i: &I) -> bool {
    i.is_jcc_short_or_near() || matches!(i.mnemonic(), Jrcxz | Jecxz | Loop | Loope | Loopne)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InlinedRet {
    /// Read-only inlined leaf with balanced RSP: `[rsp]` cannot have been overwritten.
    Unchecked { ret_ip: u64, needs_pop: bool },
    /// Memory-writing inlined leaf with balanced RSP: verify popped `[rsp] == ret_ip`.
    Checked { ret_ip: u64 },
}

impl InlinedRet {
    pub(crate) fn ret_ip(self) -> u64 {
        match self {
            Self::Unchecked { ret_ip, .. } | Self::Checked { ret_ip } => ret_ip,
        }
    }
}

/// Compact flat map for intra-region RIP -> insn index lookup (avg ~14 entries).
/// Tracks `[min_ip, max_ip]` so strictly increasing sequential decodes skip linear scans in O(1).
pub(crate) struct LabelMap {
    entries: Vec<(u64, usize)>,
    min_ip: u64,
    max_ip: u64,
}

impl Default for LabelMap {
    #[inline]
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            min_ip: u64::MAX,
            max_ip: 0,
        }
    }
}

impl LabelMap {
    #[inline]
    #[allow(dead_code)]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            entries: Vec::with_capacity(cap),
            min_ip: u64::MAX,
            max_ip: 0,
        }
    }
    #[inline]
    pub fn contains_key(&self, k: &u64) -> bool {
        let key = *k;
        if key < self.min_ip || key > self.max_ip {
            return false;
        }
        self.entries.iter().any(|&(rip, _)| rip == key)
    }
    #[inline]
    pub fn get(&self, k: &u64) -> Option<&usize> {
        let key = *k;
        if key < self.min_ip || key > self.max_ip {
            return None;
        }
        self.entries.iter().find(|&&(rip, _)| rip == key).map(|(_, idx)| idx)
    }
    #[inline]
    pub fn insert(&mut self, k: u64, v: usize) {
        if k >= self.min_ip && k <= self.max_ip {
            if let Some(entry) = self.entries.iter_mut().find(|(rip, _)| *rip == k) {
                entry.1 = v;
                return;
            }
        }
        self.insert_new(k, v);
    }
    #[inline]
    pub fn insert_new(&mut self, k: u64, v: usize) {
        if k < self.min_ip {
            self.min_ip = k;
        }
        if k > self.max_ip {
            self.max_ip = k;
        }
        self.entries.push((k, v));
    }
    #[inline]
    pub fn clear(&mut self) {
        self.entries.clear();
        self.min_ip = u64::MAX;
        self.max_ip = 0;
    }
    pub fn trim_if_oversized(&mut self) {
        if self.entries.capacity() > 256 {
            self.entries.clear();
            self.entries.shrink_to(128);
            self.min_ip = u64::MAX;
            self.max_ip = 0;
        }
    }
}

pub(crate) struct RoSwitchTable {
    pub anchor_idx: u16,
    pub load_idx: u16,
    pub jmp_idx: u16,
    pub idx_reg: u8,
    pub base_reg: u8,
    pub dst_reg: u8,
    pub sign_ext: bool,
    pub targets: StackVec<u64, 32>,
    pub exit_flags: u32,
}

#[derive(Default)]
pub(crate) struct Trace {
    pub insns: Vec<I>,
    // The decoded mnemonic loses ModR/M addressing bits needed by FNSTENV.
    // Retain the original opcode from the same bytes as the instruction.
    x87_ops: Vec<(usize, u16)>,
    pub unsupported: Option<u64>,
    pub written: u16,
    pub blocks: usize,
    pub labels: LabelMap,
    /// Explicit intra-region branch target index per instruction (used by `decode_region`).
    pub target_idx: Vec<Option<usize>>,
    /// Explicit intra-region fall-through index per instruction (used by `decode_region`).
    pub fall_idx: Vec<Option<usize>>,
    /// If `insns[k]` is the first instruction of an inlined leaf that requires pushing `ret_ip`,
    /// holds `Some((call_ip, call_len, ret_ip))`.
    pub leaf_entry_push: Vec<Option<(u64, u8, u64)>>,
    /// If `insns[k]` is a `RET` inside an inlined leaf, holds its inlined return mode.
    pub inlined_ret: Vec<Option<InlinedRet>>,
    /// Direct external exit targets whose live-in flag mask was proven narrower than ALL.
    pub exit_live: Vec<(u64, u32)>,
    /// Resolved read-only IAT `call [rip+disp]` targets (keyed by call IP) for liveness peeking.
    pub ro_call_targets: Vec<(u64, u64)>,
    /// Extra guest byte ranges read during target-peek (must be tracked for SMC invalidation).
    pub peek_ranges: Vec<(u64, usize)>,
    /// True if any instruction in the trace writes arithmetic flags.
    pub has_flag_writer: bool,
    /// True if any instruction in the trace is an IP-relative indirect `CALL [rip+disp]`.
    pub has_ro_call: bool,
    /// True if the region has zero internal branch targets and every fall-through is sequential.
    pub is_linear: bool,
    /// Precomputed per-instruction bitmask metadata (1:1 with `insns`).
    pub meta: Vec<InsnMeta>,
    /// True if any instruction touches XMM/YMM registers or MXCSR/XSTATE.
    pub has_xmm: bool,
    /// True if any instruction is an AES-NI instruction.
    pub has_aes: bool,
    /// True if any instruction has a RIP-relative memory operand.
    pub has_ip_rel_mem: bool,
    /// Verified read-only relative jump-table switches (`cmp/and + lea base + mov/movsxd + add + jmp`).
    pub ro_switches: Vec<RoSwitchTable>,
}

impl Trace {
    fn remember_x87(&mut self, i: &I, bytes: &[u8]) {
        if crate::v2::x87_records(i.mnemonic())
            && let Some(pair) = bytes[..i.len()].windows(2).find(|p| (0xd8..=0xdf).contains(&p[0]))
        {
            let opcode = u16::from_be_bytes([pair[0] & 7, pair[1]]);
            self.x87_ops.push((self.insns.len(), opcode));
        }
    }

    pub fn has_x87_ops(&self) -> bool {
        !self.x87_ops.is_empty()
    }

    pub fn x87_op(&self, index: usize) -> u16 {
        let pos = self
            .x87_ops
            .binary_search_by_key(&index, |p| p.0)
            .expect("missing x87 opcode");
        self.x87_ops[pos].1
    }

    pub(crate) fn clear(&mut self) {
        self.insns.clear();
        self.x87_ops.clear();
        self.meta.clear();
        self.unsupported = None;
        self.written = 0;
        self.blocks = 0;
        self.labels.clear();
        self.target_idx.clear();
        self.fall_idx.clear();
        self.leaf_entry_push.clear();
        self.inlined_ret.clear();
        self.exit_live.clear();
        self.ro_call_targets.clear();
        self.peek_ranges.clear();
        self.has_flag_writer = false;
        self.has_ro_call = false;
        self.is_linear = false;
        self.has_xmm = false;
        self.has_aes = false;
        self.has_ip_rel_mem = false;
        self.ro_switches.clear();
    }
    pub(crate) fn populate_meta(&mut self) {
        self.meta.clear();
        self.meta.reserve(self.insns.len());
        let mut any_xmm = false;
        let mut any_aes = false;
        let mut any_ip_rel = false;
        for i in &self.insns {
            let (m, is_xmm, is_aes, is_ip_rel) = InsnMeta::compute(i);
            any_xmm |= is_xmm;
            any_aes |= is_aes;
            any_ip_rel |= is_ip_rel;
            self.meta.push(m);
        }
        self.has_xmm = any_xmm;
        self.has_aes = any_aes;
        self.has_ip_rel_mem = any_ip_rel;
    }
    pub(crate) fn trim_if_oversized(&mut self) {
        fn trim_vec<T>(v: &mut Vec<T>, max_cap: usize, target: usize) {
            if v.capacity() > max_cap {
                v.clear();
                v.shrink_to(target);
            }
        }
        trim_vec(&mut self.insns, 256, 128);
        trim_vec(&mut self.x87_ops, 256, 128);
        trim_vec(&mut self.meta, 256, 128);
        self.labels.trim_if_oversized();
        trim_vec(&mut self.target_idx, 256, 128);
        trim_vec(&mut self.fall_idx, 256, 128);
        trim_vec(&mut self.leaf_entry_push, 256, 128);
        trim_vec(&mut self.inlined_ret, 256, 128);
        trim_vec(&mut self.exit_live, 64, 16);
        trim_vec(&mut self.ro_call_targets, 64, 16);
        trim_vec(&mut self.peek_ranges, 64, 16);
    }
    #[inline]
    pub fn exit_live_of(&self, ip: u64) -> u32 {
        for &(k, v) in &self.exit_live {
            if k == ip {
                return v;
            }
        }
        crate::liveness::ALL
    }
    #[inline]
    pub fn ro_call_target_of(&self, ip: u64) -> Option<u64> {
        for &(k, v) in &self.ro_call_targets {
            if k == ip {
                return Some(v);
            }
        }
        None
    }
}

fn leaf_writes_memory(i: &I) -> bool {
    if i.is_string_instruction() || i.is_stack_instruction() {
        return true;
    }
    if matches!(i.mnemonic(), Xchg | Xadd | Cmpxchg | Cmpxchg8b | Cmpxchg16b) {
        return true;
    }
    if i.op0_kind() == iced_x86::OpKind::Memory && !matches!(i.mnemonic(), Cmp | Test | Bt | Comiss | Comisd | Ucomiss | Ucomisd) {
        return true;
    }
    false
}

fn leaf_touches_rsp(i: &I) -> bool {
    use iced_x86::{OpKind, Register};
    if i.is_stack_instruction() || i.mnemonic() == Leave {
        return true;
    }
    for op in 0..i.op_count() {
        match i.op_kind(op) {
            OpKind::Register if i.op_register(op).full_register() == Register::RSP => return true,
            OpKind::Memory
                if i.memory_base().full_register() == Register::RSP
                    || i.memory_index().full_register() == Register::RSP =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Fast preflight check for the ~95% of ordinary x86-64 instructions that RUNE v2 / SPELL
/// always supports, avoiding full Tier-0 `probe.lift(&i)` codegen during `decode_region`.
/// Returns `Some(ends_block)` if definitely supported, or `None` to fall back to `probe.lift(&i)`.
#[inline(always)]
fn fast_preflight(i: &I, has_crypto: bool) -> Option<bool> {
    use iced_x86::{OpKind, Register as R};
    if i.is_invalid() || i.has_lock_prefix() {
        return None;
    }
    if i.has_rep_prefix() || i.has_repne_prefix() || i.segment_prefix() != R::None {
        // The v2 x87 emitter computes segment-relative addresses itself.
        // Falling through to SPELL here would reject v2-only instructions.
        return (crate::v2::x87_handles(i.mnemonic()) || crate::v2::handles_mmx(i)).then_some(false);
    }
    if i.is_jcc_short_or_near() || i.is_jmp_short_or_near() {
        return Some(true);
    }
    let m = i.mnemonic();
    match m {
        Nop | Fnop | Endbr64 | Endbr32 | Pause | Prefetchw | Prefetchnta | Prefetcht0
        | Prefetcht1 | Prefetcht2 => return Some(false),
        Ret if i.op_count() == 0 => return Some(true),
        Call if i.op0_kind() == OpKind::NearBranch64 => return Some(true),
        Call | Jmp
            if i.op_count() == 1
                && hex_spell::width(i, 0) == 64
                && ((i.op0_kind() == OpKind::Register && i.op0_register().is_gpr64())
                    || i.op0_kind() == OpKind::Memory) =>
        {
            return Some(true);
        }
        Push | Pop
            if i.stack_pointer_increment().unsigned_abs() == 8
                && i.op0_kind() == OpKind::Register
                && i.op0_register().is_gpr64() =>
        {
            return Some(false);
        }
        Leave if i.code() != iced_x86::Code::Leavew => return Some(false),
        Cbw | Cwde | Cdqe | Cwd | Cdq | Cqo => return Some(false),
        Mov | Movzx | Movsx | Movsxd | Lea | Add | Sub | Inc | Dec | Cmp | Test | And | Or
        | Xor | Neg | Not | Adc | Sbb | Shl | Sal | Shr | Sar | Rol | Ror | Bt | Bswap
        | Cmovb | Cmovae | Cmova | Cmovbe | Cmove | Cmovne | Cmovo | Cmovno | Cmovs | Cmovns
        | Cmovp | Cmovnp | Cmovl | Cmovge | Cmovle | Cmovg | Setb | Setae | Seta | Setbe
        | Sete | Setne | Seto | Setno | Sets | Setns | Setp | Setnp | Setl | Setge | Setle
        | Setg => {
            let w0 = hex_spell::width(i, 0);
            if !matches!(w0, 8 | 16 | 32 | 64) {
                return None;
            }
            for op in 0..i.op_count() {
                match i.op_kind(op) {
                    OpKind::Register if i.op_register(op).is_gpr() => {}
                    OpKind::Memory
                        if !i.memory_base().is_gpr16() && !i.memory_index().is_gpr16() => {}
                    OpKind::Immediate8
                    | OpKind::Immediate8_2nd
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate64
                    | OpKind::Immediate8to16
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64 => {}
                    _ => return None,
                }
            }
            if m == Lea && !matches!(w0, 16 | 32 | 64) {
                return None;
            }
            if m == Bt && !matches!(w0, 32 | 64) {
                return None;
            }
            if m == Bswap && !matches!(w0, 32 | 64) {
                return None;
            }
            if matches!(m, Movzx | Movsx | Movsxd)
                && !(matches!(w0, 16 | 32 | 64)
                    && matches!(hex_spell::width(i, 1), 8 | 16 | 32))
            {
                return None;
            }
            return Some(false);
        }
        _ => {
            if crate::v2::supports_ext(i, has_crypto) {
                return Some(false);
            }
        }
    }
    None
}

/// Check if an instruction is a pure `sub rsp, imm` or `add rsp, imm` frame adjustment.
fn leaf_rsp_adjust(i: &I) -> Option<i64> {
    use iced_x86::{OpKind, Register};
    if matches!(i.mnemonic(), Add | Sub)
        && i.op0_kind() == OpKind::Register
        && i.op0_register() == Register::RSP
        && let Ok(imm) = i.try_immediate(1)
    {
        let v = imm as i64;
        return Some(if i.mnemonic() == Sub { -v } else { v });
    }
    None
}

/// Try to decode a small leaf function (`<= 22` insns read-only, or `<= 12` insns no-SP
/// memory-writing when `allow_mem_write && !allow_sp`), straight-line with optional cold
/// conditional side-exits, a tiny multi-RET alt epilogue, or a single forward-branch fast
/// epilogue like `_Query_perf_frequency`, ending in plain `RET`.
/// Returns `(insns, rsp_deltas, needs_push, wrote_mem, fast_taken_idx, thunk_range)`.
fn try_decode_leaf(
    callee_ip: u64,
    allow_mem_write: bool,
    allow_sp: bool,
    has_crypto: bool,
    probe: &mut Asm,
    read: &mut impl FnMut(u64, &mut [u8]) -> usize,
    is_readonly: &mut impl FnMut(u64) -> bool,
) -> Option<(Vec<I>, Vec<i64>, bool, bool, Option<usize>, Option<(u64, usize)>)> {
    let mut leaf = Vec::new();
    let mut rsp_deltas = Vec::new();
    let mut ip = callee_ip;
    let mut bytes = [0u8; 15];
    let mut thunk_range: Option<(u64, usize)> = None;
    // Chase a single read-only direct `JMP` thunk at the callee entry (e.g. tail-jump stubs).
    if is_readonly(ip) {
        let tc = read(ip, &mut bytes).min(bytes.len());
        if tc >= 2 {
            let ji = Decoder::with_ip(64, &bytes[..tc], ip, DecoderOptions::NONE).decode();
            if ji.is_jmp_short_or_near() {
                thunk_range = Some((ip, ji.len()));
                ip = ji.near_branch_target();
            }
        }
    }
    let entry_ip = ip;
    let mut lbuf = [0u8; 64];
    let mut has_may_fault_or_exit = false;
    let mut wrote_mem = false;
    let mut rsp_delta: i64 = 0;
    let mut saw_rsp_change = false;
    let mut fast_taken_idx: Option<usize> = None;
    let max_len = if allow_mem_write { 12 } else { 22 };
    let mut step = 0usize;
    let mut i = I::default();
    while step < max_len {
        let lbase = ip;
        let llen = read(ip, &mut lbuf).min(lbuf.len());
        if llen == 0 {
            return None;
        }
        let mut dec = Decoder::with_ip(64, &lbuf[..llen], lbase, DecoderOptions::NONE);
        let partial = llen < lbuf.len();
        while step < max_len {
            if ip < lbase || ip >= lbase + llen as u64 {
                break;
            }
            let off = (ip - lbase) as usize;
            if !partial && llen - off < 15 {
                break;
            }
            if dec.ip() != ip {
                let _ = dec.set_position(off);
                dec.set_ip(ip);
            }
            dec.decode_out(&mut i);
            step += 1;
            if i.is_invalid() || i.has_lock_prefix() {
                return None;
            }
            let ends_block = if let Some(eb) = fast_preflight(&i, has_crypto) {
                eb
            } else {
                probe.code.clear();
                match probe.lift(&i) {
                    Ok(end) => end.is_some(),
                    Err(_) => return None,
                }
            };
            if i.mnemonic() == Ret && i.op_count() == 0 {
                if rsp_delta != 0 {
                    return None;
                }
                let main_ret_end = i.next_ip();
                leaf.push(i);
                rsp_deltas.push(rsp_delta);
                // Multi-RET leaf epilogue (e.g. `cmp; jne L; mov [rdx+1], 0; mov rax, rdx; ret; L: ...; ret`):
                // If an earlier Jcc jumped right after this RET to a tiny <=6-insn no-SP RET epilogue,
                // include it so both return arms inline seamlessly with zero CALL/RET overhead!
                // Require `!saw_rsp_change` so `rsp_delta == 0` at every Jcc targeting `alt_tgt`.
                if fast_taken_idx.is_none() && !saw_rsp_change {
                    let mut alt_tgt: Option<u64> = None;
                    let mut multi = false;
                    for li in &leaf {
                        if li.is_jcc_short_or_near() {
                            let t = li.near_branch_target();
                            if t >= main_ret_end && t <= main_ret_end + 16 {
                                match alt_tgt {
                                    None => alt_tgt = Some(t),
                                    Some(prev) if prev == t => {}
                                    _ => multi = true,
                                }
                            }
                        }
                    }
                    if !multi && let Some(mut eip) = alt_tgt {
                        let mut epi = Vec::new();
                        let mut epi_ok = false;
                        let mut epi_wrote_mem = false;
                        let epi_cap = if allow_mem_write { 6 } else { 4 };
                        for _ in 0..epi_cap {
                            let ec = read(eip, &mut bytes).min(bytes.len());
                            if ec == 0 {
                                break;
                            }
                            let ei = Decoder::with_ip(64, &bytes[..ec], eip, DecoderOptions::NONE)
                                .decode();
                            if ei.is_invalid() || ei.has_lock_prefix() {
                                break;
                            }
                            let ei_ends = if let Some(eb) = fast_preflight(&ei, has_crypto) {
                                eb
                            } else {
                                probe.code.clear();
                                match probe.lift(&ei) {
                                    Ok(end) => end.is_some(),
                                    Err(_) => break,
                                }
                            };
                            if ei.mnemonic() == Ret && ei.op_count() == 0 {
                                epi.push(ei);
                                epi_ok = true;
                                break;
                            }
                            let ew = leaf_writes_memory(&ei);
                            if ei_ends
                                || leaf_touches_rsp(&ei)
                                || (ew && (!allow_mem_write || ei.is_string_instruction()))
                                || ei.flow_control() != iced_x86::FlowControl::Next
                            {
                                break;
                            }
                            if ew {
                                epi_wrote_mem = true;
                                has_may_fault_or_exit = true;
                            }
                            if crate::liveness::may_fault(&ei) || crate::v2::may_deopt_in_leaf(&ei) {
                                has_may_fault_or_exit = true;
                            }
                            epi.push(ei);
                            eip = ei.next_ip();
                        }
                        if epi_ok && leaf.len() + epi.len() <= 32 {
                            wrote_mem |= epi_wrote_mem;
                            let epi_len = epi.len();
                            leaf.extend(epi);
                            rsp_deltas.resize(rsp_deltas.len() + epi_len, 0);
                        }
                    }
                }
                return Some((
                    leaf,
                    rsp_deltas,
                    has_may_fault_or_exit || wrote_mem,
                    wrote_mem,
                    fast_taken_idx,
                    thunk_range,
                ));
            }
            if let Some(d) = leaf_rsp_adjust(&i) {
                if !allow_sp {
                    return None;
                }
                rsp_deltas.push(rsp_delta);
                rsp_delta = rsp_delta.checked_add(d)?;
                saw_rsp_change = true;
                has_may_fault_or_exit = true;
                leaf.push(i);
                ip = i.next_ip();
                continue;
            }
            if allow_sp
                && allow_mem_write
                && matches!(i.mnemonic(), Push | Pop)
                && i.stack_pointer_increment().unsigned_abs() == 8
                && i.op0_kind() == iced_x86::OpKind::Register
                && i.op0_register() != iced_x86::Register::RSP
            {
                rsp_deltas.push(rsp_delta);
                rsp_delta = rsp_delta.checked_add(i.stack_pointer_increment() as i64)?;
                saw_rsp_change = true;
                has_may_fault_or_exit = true;
                wrote_mem = true;
                leaf.push(i);
                ip = i.next_ip();
                continue;
            }
            let touches_rsp = leaf_touches_rsp(&i);
            let writes_mem = leaf_writes_memory(&i);
            if touches_rsp {
                let only_rsp_mem = allow_sp
                    && allow_mem_write
                    && !i.is_stack_instruction()
                    && i.mnemonic() != Leave
                    && !(i.op0_kind() == iced_x86::OpKind::Register
                        && i.op0_register().full_register() == iced_x86::Register::RSP)
                    && i.flow_control() == iced_x86::FlowControl::Next;
                if !only_rsp_mem {
                    return None;
                }
                has_may_fault_or_exit = true;
            }
            if writes_mem {
                if !allow_mem_write || i.is_string_instruction() {
                    return None;
                }
                wrote_mem = true;
                has_may_fault_or_exit = true;
            }
            if conditional(&i) {
                let tgt = i.near_branch_target();
                if tgt >= entry_ip && tgt <= i.ip() {
                    return None;
                }
                has_may_fault_or_exit = true;
                let fwd = tgt.wrapping_sub(i.ip());
                if fast_taken_idx.is_none() && i.is_jcc_short_or_near() && fwd > 0 && fwd <= 64 {
                    let mut epi_ok = false;
                    let mut eip = tgt;
                    let mut erd = rsp_delta;
                    for _ in 0..5 {
                        let ec = read(eip, &mut bytes).min(bytes.len());
                        if ec == 0 {
                            break;
                        }
                        let ei = Decoder::with_ip(64, &bytes[..ec], eip, DecoderOptions::NONE).decode();
                        if ei.is_invalid() || ei.has_lock_prefix() {
                            break;
                        }
                        if ei.mnemonic() == Ret && ei.op_count() == 0 {
                            epi_ok = erd == 0;
                            break;
                        }
                        if let Some(d) = leaf_rsp_adjust(&ei) {
                            if !allow_sp {
                                break;
                            }
                            erd += d;
                            eip = ei.next_ip();
                            continue;
                        }
                        if allow_sp
                            && allow_mem_write
                            && ei.mnemonic() == Pop
                            && ei.stack_pointer_increment() == 8
                            && ei.op0_kind() == iced_x86::OpKind::Register
                            && ei.op0_register() != iced_x86::Register::RSP
                        {
                            erd += 8;
                            eip = ei.next_ip();
                            continue;
                        }
                        if leaf_touches_rsp(&ei)
                            || leaf_writes_memory(&ei)
                            || ei.flow_control() != iced_x86::FlowControl::Next
                        {
                            break;
                        }
                        eip = ei.next_ip();
                    }
                    if epi_ok {
                        let mut fall_is_cold = false;
                        let mut fip = i.next_ip();
                        for _ in 0..4 {
                            if fip == tgt {
                                break;
                            }
                            let fc = read(fip, &mut bytes).min(bytes.len());
                            if fc == 0 {
                                fall_is_cold = true;
                                break;
                            }
                            let fi = Decoder::with_ip(64, &bytes[..fc], fip, DecoderOptions::NONE).decode();
                            if fi.is_invalid()
                                || fi.mnemonic() == Call
                                || leaf_touches_rsp(&fi)
                                || leaf_writes_memory(&fi)
                            {
                                fall_is_cold = true;
                                break;
                            }
                            fip = fi.next_ip();
                        }
                        if fall_is_cold {
                            fast_taken_idx = Some(leaf.len());
                            leaf.push(i);
                            rsp_deltas.push(rsp_delta);
                            ip = tgt;
                            continue;
                        }
                    }
                }
                leaf.push(i);
                rsp_deltas.push(rsp_delta);
                ip = i.next_ip();
                continue;
            }
            // Reject any instruction that exits the JIT block (e.g. `xgetbv`, `cpuid`, `rdtsc`,
            // `syscall`, `int`, `ud2`) — resuming after its exit would run the standalone callee's
            // real `RET` with no caller return address on the stack when `needs_push == false`!
            if ends_block || i.flow_control() != iced_x86::FlowControl::Next {
                return None;
            }
            if crate::liveness::may_fault(&i) || crate::v2::may_deopt_in_leaf(&i) {
                has_may_fault_or_exit = true;
            }
            leaf.push(i);
            rsp_deltas.push(rsp_delta);
            ip = i.next_ip();
        }
    }
    None
}

/// Check if a forward conditional target (`64 < fwd <= 4096`) is a tiny straight-line loop latch
/// (`<= 8` instructions) whose terminator jumps directly back to an already-decoded label in the
/// current trace (closing `for (...) { if (skip) continue; <large body> }` loops in one trace!).
fn is_tiny_loop_latch(
    tgt: u64,
    labels: &LabelMap,
    has_crypto: bool,
    probe: &mut Asm,
    read: &mut impl FnMut(u64, &mut [u8]) -> usize,
) -> bool {
    let mut lbuf = [0u8; 64];
    let llen = read(tgt, &mut lbuf).min(lbuf.len());
    if llen == 0 {
        return false;
    }
    let mut dec = Decoder::with_ip(64, &lbuf[..llen], tgt, DecoderOptions::NONE);
    let mut ins = I::default();
    for _ in 0..8 {
        if !dec.can_decode() {
            return false;
        }
        dec.decode_out(&mut ins);
        if ins.is_invalid() || ins.has_lock_prefix() || ins.is_string_instruction() {
            return false;
        }
        let ends_block = if let Some(eb) = fast_preflight(&ins, has_crypto) {
            eb
        } else {
            probe.code.clear();
            match probe.lift(&ins) {
                Ok(end) => end.is_some(),
                Err(_) => return false,
            }
        };
        if conditional(&ins) || ins.is_jmp_short_or_near() {
            return labels.contains_key(&ins.near_branch_target());
        }
        if ends_block || ins.flow_control() != iced_x86::FlowControl::Next {
            return false;
        }
    }
    false
}

/// Try to decode a tiny straight-line EC wrapper (e.g. `_Query_perf_counter`:
/// `sub rsp, 0x28; lea rcx, [rsp+0x30]; call [ro_iat -> EC]; mov rax, [rsp+0x30]; add rsp, 0x28; ret`).
/// Returns the full wrapper ending in a balanced `RET` so Hardware RAS stays 100% balanced;
/// returns `None` if the post-EC epilogue is not a tiny straight-line `RET`.
fn try_decode_pre_ec_wrapper(
    callee_ip: u64,
    has_crypto: bool,
    probe: &mut Asm,
    read: &mut impl FnMut(u64, &mut [u8]) -> usize,
    is_readonly: &mut impl FnMut(u64) -> bool,
    is_ec: &mut impl FnMut(u64) -> bool,
) -> Option<Vec<I>> {
    let mut seq = Vec::new();
    let mut ip = callee_ip;
    let mut bytes = [0u8; 15];
    let mut ptr_bytes = [0u8; 8];
    let mut rsp_delta: i64 = 0;
    let mut saw_ec_call = false;
    for _ in 0..6 {
        let count = read(ip, &mut bytes).min(bytes.len());
        if count == 0 {
            return None;
        }
        let i = Decoder::with_ip(64, &bytes[..count], ip, DecoderOptions::NONE).decode();
        if i.is_invalid() || i.has_lock_prefix() {
            return None;
        }
        let ends_block = if let Some(eb) = fast_preflight(&i, has_crypto) {
            eb
        } else {
            probe.code.clear();
            match probe.lift(&i) {
                Ok(end) => end.is_some(),
                Err(_) => return None,
            }
        };
        if i.mnemonic() == Call
            && i.op0_kind() == iced_x86::OpKind::Memory
            && i.is_ip_rel_memory_operand()
            && hex_spell::width(&i, 0) == 64
        {
            let iat = i.memory_displacement64();
            if is_readonly(iat) && read(iat, &mut ptr_bytes) == 8 {
                let mut tgt = u64::from_le_bytes(ptr_bytes);
                if tgt != 0 {
                    for _ in 0..3 {
                        if is_ec(tgt) {
                            break;
                        }
                        let n = read(tgt, &mut bytes);
                        if n >= 14
                            && is_readonly(tgt)
                            && bytes[..10]
                                == [0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x20, 0x55, 0x5d, 0xe9]
                        {
                            let rel = i32::from_le_bytes([
                                bytes[10], bytes[11], bytes[12], bytes[13],
                            ]);
                            let ec_tgt = tgt.wrapping_add(14).wrapping_add_signed(rel as i64);
                            if is_ec(ec_tgt) {
                                tgt = ec_tgt;
                                break;
                            }
                        }
                        if n < 2 {
                            break;
                        }
                        let ji = Decoder::with_ip(64, &bytes[..n], tgt, DecoderOptions::NONE).decode();
                        if ji.mnemonic() == Jmp
                            && ji.op0_kind() == iced_x86::OpKind::Memory
                            && ji.is_ip_rel_memory_operand()
                            && hex_spell::width(&ji, 0) == 64
                        {
                            let iat2 = ji.memory_displacement64();
                            if is_readonly(iat2) && read(iat2, &mut ptr_bytes) == 8 {
                                let nt = u64::from_le_bytes(ptr_bytes);
                                if nt != 0 {
                                    tgt = nt;
                                    continue;
                                }
                            }
                        } else if ji.is_jmp_short_or_near() {
                            tgt = ji.near_branch_target();
                            continue;
                        }
                        break;
                    }
                    if is_ec(tgt) {
                        seq.push(i);
                        ip = i.next_ip();
                        saw_ec_call = true;
                        break;
                    }
                }
            }
            return None;
        }
        if ends_block || i.flow_control() != iced_x86::FlowControl::Next || i.is_string_instruction() {
            return None;
        }
        if let Some(d) = leaf_rsp_adjust(&i) {
            rsp_delta = rsp_delta.checked_add(d)?;
        } else if matches!(i.mnemonic(), Push | Pop)
            && i.stack_pointer_increment().unsigned_abs() == 8
            && i.op0_kind() == iced_x86::OpKind::Register
            && i.op0_register() != iced_x86::Register::RSP
        {
            rsp_delta = rsp_delta.checked_add(i.stack_pointer_increment() as i64)?;
        } else if leaf_touches_rsp(&i)
            && (i.is_stack_instruction()
                || i.mnemonic() == Leave
                || (i.op0_kind() == iced_x86::OpKind::Register
                    && i.op0_register().full_register() == iced_x86::Register::RSP))
        {
            return None;
        }
        seq.push(i);
        ip = i.next_ip();
    }
    if !saw_ec_call {
        return None;
    }
    // Decode tiny straight-line post-EC epilogue ending in balanced `RET` (e.g. `mov rax, [rsp+0x30]; add rsp, 0x28; ret`).
    for _ in 0..6 {
        let count = read(ip, &mut bytes).min(bytes.len());
        if count == 0 {
            return None;
        }
        let i = Decoder::with_ip(64, &bytes[..count], ip, DecoderOptions::NONE).decode();
        if i.is_invalid() || i.has_lock_prefix() {
            return None;
        }
        let ends_block = if let Some(eb) = fast_preflight(&i, has_crypto) {
            eb
        } else {
            probe.code.clear();
            match probe.lift(&i) {
                Ok(end) => end.is_some(),
                Err(_) => return None,
            }
        };
        if i.mnemonic() == Ret && i.op_count() == 0 {
            if rsp_delta != 0 {
                return None;
            }
            seq.push(i);
            return Some(seq);
        }
        if ends_block || i.flow_control() != iced_x86::FlowControl::Next || i.is_string_instruction() {
            return None;
        }
        if let Some(d) = leaf_rsp_adjust(&i) {
            rsp_delta = rsp_delta.checked_add(d)?;
        } else if matches!(i.mnemonic(), Push | Pop)
            && i.stack_pointer_increment().unsigned_abs() == 8
            && i.op0_kind() == iced_x86::OpKind::Register
            && i.op0_register() != iced_x86::Register::RSP
        {
            rsp_delta = rsp_delta.checked_add(i.stack_pointer_increment() as i64)?;
        } else if leaf_touches_rsp(&i)
            && (i.is_stack_instruction()
                || i.mnemonic() == Leave
                || (i.op0_kind() == iced_x86::OpKind::Register
                    && i.op0_register().full_register() == iced_x86::Register::RSP))
        {
            return None;
        }
        seq.push(i);
        ip = i.next_ip();
    }
    None
}

impl Trace {
    pub fn decode(
        ip: u64,
        cfg: CharmConfig,
        read: impl FnMut(u64, &mut [u8]) -> usize,
    ) -> Self {
        Self::decode_inner(ip, cfg, false, read)
    }

    fn decode_inner(
        mut ip: u64,
        cfg: CharmConfig,
        v2_ext: bool,
        mut read: impl FnMut(u64, &mut [u8]) -> usize,
    ) -> Self {
        let mut trace = Self::default();
        let mut probe = Asm::default();
        let mut new_block = true;
        let mut bytes = [0; 15];
        // Also bound A64 conditional branch reach, regardless of caller limits.
        for _ in 0..cfg.max_trace_insns.min(512) {
            if trace.labels.contains_key(&ip) || (new_block && trace.blocks >= cfg.max_trace_blocks)
            {
                break;
            }
            let count = read(ip, &mut bytes).min(bytes.len());
            if count == 0 {
                break;
            }
            let i = Decoder::with_ip(64, &bytes[..count], ip, DecoderOptions::NONE).decode();
            trace.has_flag_writer |= crate::liveness::writes(&i) != 0;
            trace.blocks += usize::from(new_block);
            trace.labels.insert(ip, trace.insns.len());
            trace.remember_x87(&i, &bytes);
            trace.insns.push(i);
            // Tier-1 uses SPELL as the authority on supported operand combinations;
            // RUNE v2 (`v2_ext = true`) also accepts v2 ISA extensions via `fast_preflight`
            // as well as full x87/MMX register-file instructions (including FXSAVE64).
            let ends_block = if v2_ext
                && !i.is_invalid()
                && !i.has_lock_prefix()
                && (crate::v2::x87_handles(i.mnemonic()) || crate::v2::handles_mmx(&i))
            {
                false
            } else if v2_ext && let Some(eb) = fast_preflight(&i, cfg.has_crypto) {
                eb
            } else {
                probe.code.clear();
                let Ok(end) = probe.lift(&i) else {
                    trace.unsupported = Some(ip);
                    break;
                };
                trace.written = probe.dirty;
                end.is_some()
            };
            new_block = ends_block;
            if new_block && (!cfg.trace_fusion || !(conditional(&i) || i.is_jmp_short_or_near())) {
                break;
            }
            ip = if i.is_jmp_short_or_near() {
                i.near_branch_target()
            } else {
                i.next_ip()
            };
        }
        if !cfg.trace_fusion {
            trace.labels.clear();
        }
        trace.build_edges_from_labels();
        trace
    }

    fn build_edges_from_labels(&mut self) {
        let n = self.insns.len();
        self.target_idx.clear();
        self.target_idx.resize(n, None);
        self.fall_idx.clear();
        self.fall_idx.resize(n, None);
        self.leaf_entry_push.clear();
        self.leaf_entry_push.resize(n, None);
        self.inlined_ret.clear();
        self.inlined_ret.resize(n, None);
        for (k, i) in self.insns.iter().enumerate() {
            if conditional(i) || i.is_jmp_short_or_near() {
                self.target_idx[k] = self.labels.get(&i.near_branch_target()).copied();
            }
            if !i.is_jmp_short_or_near()
                && (conditional(i) || i.flow_control() == iced_x86::FlowControl::Next)
            {
                let next_ip = i.next_ip();
                self.fall_idx[k] = if k + 1 < n && self.insns[k + 1].ip() == next_ip {
                    Some(k + 1)
                } else {
                    self.labels.get(&next_ip).copied()
                };
            }
        }
        self.populate_meta();
    }

    /// Multi-block CFG region decoder for RUNE v2 with small read-only leaf CALL inlining
    /// and tiny pre-EC wrapper inlining.
    #[allow(dead_code)]
    pub fn decode_region(
        start_ip: u64,
        cfg: CharmConfig,
        read: impl FnMut(u64, &mut [u8]) -> usize,
        is_readonly: impl FnMut(u64) -> bool,
        is_ec: impl FnMut(u64) -> bool,
        is_compiled: impl FnMut(u64) -> bool,
    ) -> Self {
        let mut trace = Self::default();
        let mut probe = Asm::default();
        trace.decode_region_into(
            &mut probe,
            start_ip,
            cfg,
            read,
            is_readonly,
            is_ec,
            is_compiled,
        );
        trace
    }

    /// Reusable-buffer variant of `decode_region` (zero steady-state heap allocations!).
    pub fn decode_region_into(
        &mut self,
        probe: &mut Asm,
        start_ip: u64,
        cfg: CharmConfig,
        mut read: impl FnMut(u64, &mut [u8]) -> usize,
        mut is_readonly: impl FnMut(u64) -> bool,
        mut is_ec: impl FnMut(u64) -> bool,
        mut is_compiled: impl FnMut(u64) -> bool,
    ) {
        if !cfg.trace_fusion || cfg.max_trace_blocks <= 1 {
            *self = Self::decode_inner(start_ip, cfg, true, read);
            return;
        }
        self.clear();
        let trace = self;
        let mut queue = [0u64; 16];
        let mut q_head = 0usize;
        let mut q_tail = 1usize;
        queue[0] = start_ip;
        let max_insns = cfg.max_trace_insns.min(256);
        let max_blocks = cfg.max_trace_blocks;
        let mut bytes = [0u8; 15];
        // Persistent 256-byte window across queue pops so forward targets hit the
        // already-read buffer without re-reading or reconstructing Decoder!
        let mut blk_buf = [0u8; 256];
        let mut blk_base: u64;
        let mut blk_len: usize;
        let mut inlined_count = 0usize;
        // Stack-backed temporary vectors (zero heap alloc for <= 64 insns).
        let mut is_caller_insn = StackVec::<bool, 64>::new();
        let mut leaf_internal_targets = StackVec::<u16, 64>::new();
        let mut leaf_cold_fall = StackVec::<bool, 64>::new();
        let mut i = I::default();

        let mut ip: u64 = 0;
        let mut new_block = true;
        let mut need_pop = true;
        'outer: loop {
            if need_pop {
                loop {
                    if q_head >= q_tail {
                        break 'outer;
                    }
                    let next_ip = queue[q_head & 15];
                    q_head += 1;
                    if trace.labels.contains_key(&next_ip)
                        || (next_ip != start_ip && is_compiled(next_ip))
                        || trace.blocks >= max_blocks
                        || trace.insns.len() >= max_insns
                    {
                        continue;
                    }
                    ip = next_ip;
                    new_block = true;
                    need_pop = false;
                    break;
                }
            }
            blk_base = ip;
            blk_len = read(ip, &mut blk_buf);
            if blk_len == 0 {
                need_pop = true;
                continue;
            }
            let partial = blk_len < blk_buf.len();
            let mut dec = Decoder::with_ip(64, &blk_buf[..blk_len], blk_base, DecoderOptions::NONE);
            'win: loop {
                if need_pop {
                    loop {
                        if q_head >= q_tail {
                            break 'outer;
                        }
                        let next_ip = queue[q_head & 15];
                        q_head += 1;
                        if trace.labels.contains_key(&next_ip)
                            || (next_ip != start_ip && is_compiled(next_ip))
                            || trace.blocks >= max_blocks
                            || trace.insns.len() >= max_insns
                        {
                            continue;
                        }
                        ip = next_ip;
                        new_block = true;
                        need_pop = false;
                        break;
                    }
                }
                // Allow a single straight-line basic block (e.g. unrolled crypto/SIMD loops like
                // ChaCha20's 106-insn double-quarter-round) up to +32 insns past `max_insns` so it
                // closes cleanly without splitting right before its backedge. Multi-block traces
                // (like OpenTTD) stay strictly bounded by `max_insns` (zero L1i bloat!).
                let single_blk_cap = max_insns.saturating_add(32).min(256);
                let insn_limit = if trace.blocks == 1 && !new_block {
                    single_blk_cap
                } else {
                    max_insns
                };
                if trace.insns.len() >= insn_limit
                    || trace.labels.contains_key(&ip)
                    || (new_block && trace.blocks > max_blocks)
                {
                    need_pop = true;
                    continue 'win;
                }
                if ip < blk_base || ip >= blk_base + blk_len as u64 {
                    continue 'outer;
                }
                let off = (ip - blk_base) as usize;
                if !partial && blk_len - off < 15 {
                    continue 'outer;
                }
                if dec.ip() != ip {
                    let _ = dec.set_position(off);
                    dec.set_ip(ip);
                }
                dec.decode_out(&mut i);
                // Allow +1 bonus block past `max_blocks` ONLY when `i` immediately consumes
                // flags (keeps hardware NZCV live instead of lazy-store + hex_v2_flush_flags!).
                if new_block
                    && trace.blocks >= max_blocks
                    && (i.rflags_read() & crate::liveness::ALL) == 0
                {
                    need_pop = true;
                    continue 'win;
                }
                // Stop at already-compiled blocks EXCEPT when `i` immediately consumes flags.
                if new_block
                    && ip != start_ip
                    && is_compiled(ip)
                    && (i.rflags_read() & crate::liveness::ALL) == 0
                {
                    need_pop = true;
                    continue 'win;
                }
                let ends_block = if let Some(eb) = fast_preflight(&i, cfg.has_crypto) {
                    eb
                } else {
                    probe.code.clear();
                    match probe.lift(&i) {
                        Ok(end) => end.is_some(),
                        Err(_) => {
                            if trace.insns.is_empty() {
                                trace.blocks = 1;
                                trace.labels.insert_new(ip, 0);
                                trace.insns.push(i);
                                trace.leaf_entry_push.push(None);
                                trace.inlined_ret.push(None);
                                trace.unsupported = Some(ip);
                                trace.build_edges_from_labels();
                                return;
                            }
                            need_pop = true;
                            continue 'win;
                        }
                    }
                };

                    // Try small read-only leaf CALL inlining, plus bounded no-SP memory-writing leaves!
                    let max_inlines = 8;
                    if i.mnemonic() == Call
                        && i.op0_kind() == iced_x86::OpKind::NearBranch64
                        && inlined_count < max_inlines
                        && trace.insns.len() + 4 < max_insns
                    {
                        let callee = i.near_branch_target();
                        let ret_ip = i.next_ip();
                        let leaf_opt = if callee != start_ip && !trace.labels.contains_key(&callee)
                        {
                            try_decode_leaf(
                                callee,
                                false,
                                true,
                                cfg.has_crypto,
                                probe,
                                &mut read,
                                &mut is_readonly,
                            )
                            .or_else(|| {
                                try_decode_leaf(
                                    callee,
                                    true,
                                    false,
                                    cfg.has_crypto,
                                    probe,
                                    &mut read,
                                    &mut is_readonly,
                                )
                            })
                            .filter(|(leaf, _, _, _, _, _)| {
                                (inlined_count < 4 || leaf.len() <= 4)
                                    && trace.insns.len() + leaf.len() + 2 <= max_insns
                                    // Inline candidates do not retain their original ModR/M bytes.
                                    && !leaf.iter().any(|op| crate::v2::x87_records(op.mnemonic()))
                                    && leaf.first().is_none_or(|first| {
                                        first.ip() != start_ip
                                            && !trace.labels.contains_key(&first.ip())
                                    })
                            })
                        } else {
                            None
                        };
                        if let Some((leaf, rsp_deltas, needs_push, wrote_mem, fast_taken, thunk_range)) =
                            leaf_opt
                        {
                            inlined_count += 1;
                            if let Some(tr) = thunk_range {
                                trace.peek_ranges.push(tr);
                            }
                            if !needs_push {
                                trace.peek_ranges.push((i.ip(), i.len()));
                            }
                            trace.blocks += usize::from(new_block);
                            let leaf_start = trace.insns.len();
                            trace.labels.insert_new(ip, leaf_start);
                            let mut local_labels = [(0u64, 0u16, 0i64); 32];
                            let ll_len = leaf.len().min(local_labels.len());
                            for (li, lins) in leaf.iter().take(ll_len).enumerate() {
                                local_labels[li] =
                                    (lins.ip(), (leaf_start + li) as u16, rsp_deltas[li]);
                            }
                            for (li, lins) in leaf.into_iter().enumerate() {
                                let is_ret = lins.mnemonic() == Ret;
                                let is_fast_taken = fast_taken == Some(li);
                                let local_tgt = if is_fast_taken {
                                    (leaf_start + li + 1) as u16
                                } else if conditional(&lins) {
                                    let t_ip = lins.near_branch_target();
                                    let br_rd = rsp_deltas[li];
                                    local_labels[..ll_len]
                                        .iter()
                                        .find(|&&(rip, _, rd)| rip == t_ip && rd == br_rd)
                                        .map_or(u16::MAX, |&(_, idx, _)| idx)
                                } else {
                                    u16::MAX
                                };
                                trace.has_flag_writer |= crate::liveness::writes(&lins) != 0;
                                trace.insns.push(lins);
                                trace.leaf_entry_push.push(if li == 0 && needs_push {
                                    Some((i.ip(), i.len() as u8, ret_ip))
                                } else {
                                    None
                                });
                                trace.inlined_ret.push(if is_ret {
                                    Some(if wrote_mem {
                                        InlinedRet::Checked { ret_ip }
                                    } else {
                                        InlinedRet::Unchecked {
                                            ret_ip,
                                            needs_pop: needs_push,
                                        }
                                    })
                                } else {
                                    None
                                });
                                is_caller_insn.push(false);
                                leaf_internal_targets.push(local_tgt);
                                leaf_cold_fall.push(is_fast_taken);
                            }
                            // Continue decoding seamlessly at the caller's return address!
                            new_block = false;
                            ip = ret_ip;
                            continue;
                        } else if callee != start_ip
                            && inlined_count < 4
                            && trace.insns.len() + 14 < max_insns
                            && !trace.labels.contains_key(&callee)
                            && let Some(wrapper) = try_decode_pre_ec_wrapper(
                                callee,
                                cfg.has_crypto,
                                probe,
                                &mut read,
                                &mut is_readonly,
                                &mut is_ec,
                            )
                            && !wrapper.iter().any(|op| crate::v2::x87_records(op.mnemonic()))
                        {
                            inlined_count += 1;
                            trace.blocks += usize::from(new_block);
                            let w_start = trace.insns.len();
                            trace.labels.insert_new(ip, w_start);
                            for (wi, wins) in wrapper.into_iter().enumerate() {
                                let is_ret = wins.mnemonic() == Ret;
                                trace.has_flag_writer |= crate::liveness::writes(&wins) != 0;
                                if wins.mnemonic() == Call
                                    && wins.op0_kind() == iced_x86::OpKind::Memory
                                    && wins.is_ip_rel_memory_operand()
                                {
                                    trace.has_ro_call = true;
                                }
                                trace.insns.push(wins);
                                trace.leaf_entry_push.push(if wi == 0 {
                                    Some((i.ip(), i.len() as u8, ret_ip))
                                } else {
                                    None
                                });
                                trace.inlined_ret.push(if is_ret {
                                    Some(InlinedRet::Checked { ret_ip })
                                } else {
                                    None
                                });
                                is_caller_insn.push(false);
                                leaf_internal_targets.push(u16::MAX);
                                leaf_cold_fall.push(false);
                            }
                            new_block = false;
                            ip = ret_ip;
                            continue;
                        }
                    }

                    // Tail-duplicate a 1-instruction Jcc at an unconditional JMP target
                    // (e.g. `cmp $5, %al; jmp 0xb0a00a` where `0xb0a00a` is `jne 0xb0a019`).
                    if i.is_jmp_short_or_near() {
                        let tgt = i.near_branch_target();
                        let ti_opt = if tgt >= blk_base
                            && tgt < blk_base + blk_len as u64
                            && (partial || blk_len - (tgt - blk_base) as usize >= 15)
                        {
                            let _ = dec.set_position((tgt - blk_base) as usize);
                            dec.set_ip(tgt);
                            let mut tmp = I::default();
                            dec.decode_out(&mut tmp);
                            Some(tmp)
                        } else {
                            let tcnt = read(tgt, &mut bytes).min(bytes.len());
                            (tcnt > 0).then(|| {
                                Decoder::with_ip(64, &bytes[..tcnt], tgt, DecoderOptions::NONE)
                                    .decode()
                            })
                        };
                        if let Some(ti) = ti_opt {
                            if ti.is_jcc_short_or_near() {
                                trace.blocks += usize::from(new_block);
                                trace.labels.insert_new(ip, trace.insns.len());
                                trace.peek_ranges.push((i.ip(), i.len()));
                                trace.insns.push(ti);
                                trace.leaf_entry_push.push(None);
                                trace.inlined_ret.push(None);
                                is_caller_insn.push(true);
                                leaf_internal_targets.push(u16::MAX);
                                leaf_cold_fall.push(false);
                                new_block = true;
                                let jtgt = ti.near_branch_target();
                                let fwd = jtgt.wrapping_sub(ti.ip());
                                if fwd > 0
                                    && fwd <= 64
                                    && !trace.labels.contains_key(&jtgt)
                                    && q_tail - q_head < queue.len()
                                {
                                    queue[q_tail & 15] = jtgt;
                                    q_tail += 1;
                                }
                                ip = ti.next_ip();
                                continue 'win;
                            }
                        }
                    }

                    trace.has_flag_writer |= crate::liveness::writes(&i) != 0;
                    if i.mnemonic() == Call
                        && i.op0_kind() == iced_x86::OpKind::Memory
                        && i.is_ip_rel_memory_operand()
                    {
                        trace.has_ro_call = true;
                    }
                    trace.blocks += usize::from(new_block);
                    trace.labels.insert_new(ip, trace.insns.len());
                    trace.remember_x87(&i, &blk_buf[off..]);
                    trace.insns.push(i);
                    trace.leaf_entry_push.push(None);
                    trace.inlined_ret.push(None);
                    is_caller_insn.push(true);
                    leaf_internal_targets.push(u16::MAX);
                    leaf_cold_fall.push(false);

                    new_block = ends_block;
                    if conditional(&i) {
                        let tgt = i.near_branch_target();
                        if tgt == start_ip && trace.insns.len() >= 40 {
                            // Closed a substantial self-loop: stop extending into cold post-loop
                            // code so the loop keeps tight L1i footprint and dedicated XMM/register
                            // remapping, and any following loop compiles as its own clean trace!
                            need_pop = true;
                            continue 'win;
                        }
                        let fwd = tgt.wrapping_sub(i.ip());
                        let max_fwd = 64;
                        let short_back =
                            tgt > start_ip && tgt < i.ip() && i.ip().wrapping_sub(tgt) <= 48;
                        let loop_latch = fwd > max_fwd
                            && fwd <= 4096
                            && trace.blocks + 1 < max_blocks
                            && trace.insns.len() + 10 < max_insns
                            && !trace.labels.contains_key(&tgt)
                            && !is_compiled(tgt)
                            && q_tail - q_head < queue.len()
                            && is_tiny_loop_latch(tgt, &trace.labels, cfg.has_crypto, probe, &mut read);
                        if loop_latch {
                            if !trace.labels.contains_key(&i.next_ip())
                                && !is_compiled(i.next_ip())
                                && q_tail - q_head < queue.len()
                            {
                                queue[q_tail & 15] = i.next_ip();
                                q_tail += 1;
                            }
                            ip = tgt;
                        } else {
                            if ((fwd > 0 && fwd <= max_fwd) || short_back)
                                && !trace.labels.contains_key(&tgt)
                                && !is_compiled(tgt)
                                && q_tail - q_head < queue.len()
                            {
                                queue[q_tail & 15] = tgt;
                                q_tail += 1;
                            }
                            ip = i.next_ip();
                        }
                    } else if i.is_jmp_short_or_near() {
                        let tgt = i.near_branch_target();
                        let dist = (tgt as i64).wrapping_sub(start_ip as i64).abs();
                        if dist <= 4096 && !is_compiled(tgt) {
                            ip = tgt;
                        } else {
                            need_pop = true;
                            continue 'win;
                        }
                    } else if i.mnemonic() == Call
                        && (i.op0_kind() == iced_x86::OpKind::NearBranch64
                            || (hex_spell::width(&i, 0) == 64
                                && ((i.op0_kind() == iced_x86::OpKind::Register
                                    && i.op0_register().is_gpr64())
                                    || i.op0_kind() == iced_x86::OpKind::Memory)))
                        && trace.blocks < max_blocks
                        && trace.insns.len() + 2 < max_insns
                        && !trace.labels.contains_key(&i.next_ip())
                        && !is_compiled(i.next_ip())
                    {
                        // Hardware RAS post-call fall-through: continue decoding directly into
                        // `i.next_ip()` right after the landing pad!
                        ip = i.next_ip();
                    } else if new_block {
                        need_pop = true;
                        continue 'win;
                    } else {
                        ip = i.next_ip();
                    }
            }
        }

        // Resolve intra-region CFG edges (`target_idx` and `fall_idx`).
        let n = trace.insns.len();
        trace.target_idx.clear();
        trace.target_idx.resize(n, None);
        trace.fall_idx.clear();
        trace.fall_idx.resize(n, None);
        let mut linear = true;
        for (k, i) in trace.insns.iter().enumerate() {
            if let Some(iret) = trace.inlined_ret[k] {
                let f = trace.labels.get(&iret.ret_ip()).copied();
                trace.fall_idx[k] = f;
                if f.is_some_and(|j| j != k + 1) {
                    linear = false;
                }
                continue;
            }
            if !is_caller_insn[k] {
                if i.mnemonic() == Call {
                    continue;
                }
                if conditional(i) {
                    let lt = leaf_internal_targets[k];
                    if lt != u16::MAX {
                        trace.target_idx[k] = Some(lt as usize);
                        linear = false;
                    }
                }
                if !leaf_cold_fall[k] && k + 1 < n {
                    trace.fall_idx[k] = Some(k + 1);
                }
                continue;
            }
            if conditional(i) || i.is_jmp_short_or_near() {
                let t = trace.labels.get(&i.near_branch_target()).copied();
                trace.target_idx[k] = t;
                if t.is_some() {
                    linear = false;
                }
            }
            if !i.is_jmp_short_or_near()
                && (conditional(i) || i.flow_control() == iced_x86::FlowControl::Next)
            {
                let next_ip = i.next_ip();
                let f = if k + 1 < n && trace.insns[k + 1].ip() == next_ip {
                    Some(k + 1)
                } else {
                    trace.labels.get(&next_ip).copied()
                };
                trace.fall_idx[k] = f;
                if f.is_some_and(|j| j != k + 1) {
                    linear = false;
                }
            }
        }
        trace.is_linear = linear;
        trace.populate_meta();
    }

    /// Peek up to 10 straight-line instructions at each direct external exit target
    /// to determine whether incoming arithmetic flags are killed before any read or fault.
    pub fn peek_exits(
        &mut self,
        mut read: impl FnMut(u64, &mut [u8]) -> usize,
        mut is_readonly: impl FnMut(u64) -> bool,
        mut is_ec: impl FnMut(u64) -> bool,
    ) {
        let mut targets = StackVec::<u64, 16>::new();
        let push_unique = |targets: &mut StackVec<u64, 16>, ip: u64| {
            if !targets.as_slice().contains(&ip) {
                targets.push(ip);
            }
        };
        let mut ptr_bytes = [0u8; 8];
        let mut jmp_buf = [0u8; 15];
        self.detect_ro_switches(&mut read, &mut is_readonly);
        for sw in &self.ro_switches {
            for &tgt in sw.targets.as_slice() {
                push_unique(&mut targets, tgt);
            }
        }
        for (k, i) in self.insns.iter().enumerate() {
            if self.unsupported == Some(i.ip()) {
                continue;
            }
            if let Some(iret) = self.inlined_ret[k] {
                if self.fall_idx[k].is_none() {
                    push_unique(&mut targets, iret.ret_ip());
                }
                continue;
            }
            if i.is_jmp_short_or_near() || conditional(i) {
                if self.target_idx[k].is_none() {
                    push_unique(&mut targets, i.near_branch_target());
                }
            } else if i.mnemonic() == Call && i.op0_kind() == iced_x86::OpKind::NearBranch64 {
                push_unique(&mut targets, i.near_branch_target());
            } else if i.mnemonic() == Call
                && i.op0_kind() == iced_x86::OpKind::Memory
                && i.is_ip_rel_memory_operand()
                && hex_spell::width(i, 0) == 64
            {
                let iat = i.memory_displacement64();
                if is_readonly(iat) && read(iat, &mut ptr_bytes) == 8 {
                    let mut tgt = u64::from_le_bytes(ptr_bytes);
                    if tgt != 0 {
                        self.peek_ranges.push((iat, 8));
                        for _ in 0..3 {
                            if is_ec(tgt) {
                                break;
                            }
                            let n = read(tgt, &mut jmp_buf);
                            if n < 2 {
                                break;
                            }
                            let ji = Decoder::with_ip(64, &jmp_buf[..n], tgt, DecoderOptions::NONE)
                                .decode();
                            if ji.mnemonic() == Jmp
                                && ji.op0_kind() == iced_x86::OpKind::Memory
                                && ji.is_ip_rel_memory_operand()
                                && hex_spell::width(&ji, 0) == 64
                            {
                                let iat2 = ji.memory_displacement64();
                                if is_readonly(iat2) && read(iat2, &mut ptr_bytes) == 8 {
                                    let next_tgt = u64::from_le_bytes(ptr_bytes);
                                    if next_tgt != 0 {
                                        self.peek_ranges.push((tgt, ji.len()));
                                        self.peek_ranges.push((iat2, 8));
                                        tgt = next_tgt;
                                        continue;
                                    }
                                }
                            } else if ji.is_jmp_short_or_near() {
                                self.peek_ranges.push((tgt, ji.len()));
                                tgt = ji.near_branch_target();
                                continue;
                            }
                            break;
                        }
                        self.ro_call_targets.push((i.ip(), tgt));
                        push_unique(&mut targets, tgt);
                    }
                }
            }
            if !i.is_jmp_short_or_near()
                && (conditional(i) || i.flow_control() == iced_x86::FlowControl::Next)
                && self.fall_idx[k].is_none()
            {
                push_unique(&mut targets, i.next_ip());
            }
        }
        let mut buf = [0u8; 64];
        let mut p = I::default();
        for &tgt in targets.as_slice() {
            if is_ec(tgt) {
                // Native ARM64EC functions never observe x86 RFLAGS (`compile_ec_stub` clears lazy_op).
                self.exit_live.push((tgt, 0));
                continue;
            }
            if !self.has_flag_writer {
                continue;
            }
            let mut cur_ip = tgt;
            let mut killed = 0u32;
            let mut needed = 0u32;
            let mut jumps_followed = 0u8;
            let mut seg_ranges = [(0u64, 0usize); 2];
            let mut seg_len = 0usize;
            'outer: for _ in 0..2 {
                let n = read(cur_ip, &mut buf);
                if n == 0 {
                    needed |= crate::liveness::ALL & !killed;
                    break;
                }
                let mut dec = Decoder::with_ip(64, &buf[..n], cur_ip, DecoderOptions::NONE);
                let mut consumed = 0usize;
                for _ in 0..10 {
                    if !dec.can_decode() {
                        needed |= crate::liveness::ALL & !killed;
                        break 'outer;
                    }
                    dec.decode_out(&mut p);
                    if p.is_invalid() {
                        needed |= crate::liveness::ALL & !killed;
                        break 'outer;
                    }
                    consumed = dec.position();
                    let r = p.rflags_read() & crate::liveness::ALL;
                    needed |= r & !killed;
                    let is_ro_ip_load = p.is_ip_rel_memory_operand()
                        && (p.op0_kind() != iced_x86::OpKind::Memory
                            || matches!(p.mnemonic(), Cmp | Test | Bt))
                        && !p.is_string_instruction()
                        && is_readonly(p.memory_displacement64());
                    if crate::liveness::may_fault(&p) && !is_ro_ip_load {
                        if consumed > 0 && seg_len < 2 {
                            seg_ranges[seg_len] = (cur_ip, consumed);
                            seg_len += 1;
                        }
                        needed |= crate::liveness::ALL & !killed;
                        break 'outer;
                    }
                    killed |= crate::liveness::kills(&p);
                    if killed == crate::liveness::ALL {
                        if consumed > 0 && seg_len < 2 {
                            seg_ranges[seg_len] = (cur_ip, consumed);
                            seg_len += 1;
                        }
                        break 'outer;
                    }
                    if p.is_jmp_short_or_near() && jumps_followed == 0 {
                        if consumed > 0 && seg_len < 2 {
                            seg_ranges[seg_len] = (cur_ip, consumed);
                            seg_len += 1;
                        }
                        jumps_followed = 1;
                        cur_ip = p.near_branch_target();
                        continue 'outer;
                    }
                    if p.flow_control() != iced_x86::FlowControl::Next {
                        if consumed > 0 && seg_len < 2 {
                            seg_ranges[seg_len] = (cur_ip, consumed);
                            seg_len += 1;
                        }
                        needed |= crate::liveness::ALL & !killed;
                        break 'outer;
                    }
                }
                if consumed > 0 && seg_len < 2 {
                    seg_ranges[seg_len] = (cur_ip, consumed);
                    seg_len += 1;
                }
                needed |= crate::liveness::ALL & !killed;
                break;
            }
            if needed != crate::liveness::ALL && seg_len > 0 {
                self.exit_live.push((tgt, needed));
                self.peek_ranges.extend_from_slice(&seg_ranges[..seg_len]);
            }
        }
        for sw in &mut self.ro_switches {
            let mut flags = 0u32;
            for &tgt in sw.targets.as_slice() {
                let live = self
                    .exit_live
                    .iter()
                    .find_map(|&(ip, m)| (ip == tgt).then_some(m))
                    .unwrap_or(crate::liveness::ALL);
                flags |= live;
            }
            sw.exit_flags = flags;
        }
    }

    fn detect_ro_switches(
        &mut self,
        read: &mut impl FnMut(u64, &mut [u8]) -> usize,
        is_readonly: &mut impl FnMut(u64) -> bool,
    ) {
        let n = self.insns.len();
        if n < 4 {
            return;
        }
        let mut raw_buf = [0u8; 32 * 4];
        for j_idx in 2..n {
            let jmp_i = &self.insns[j_idx];
            if jmp_i.mnemonic() != Jmp
                || jmp_i.op0_kind() != OpKind::Register
                || !jmp_i.op0_register().is_gpr64()
                || self.unsupported == Some(jmp_i.ip())
                || self.leaf_entry_push[j_idx].is_some()
                || self.inlined_ret[j_idx].is_some()
            {
                continue;
            }
            let dst_reg = jmp_i.op0_register().full_register().number() as u8;
            let add_idx = j_idx - 1;
            let load_idx = j_idx - 2;
            if self.fall_idx[load_idx] != Some(add_idx)
                || self.fall_idx[add_idx] != Some(j_idx)
                || self.unsupported == Some(self.insns[add_idx].ip())
                || self.unsupported == Some(self.insns[load_idx].ip())
                || self.leaf_entry_push[add_idx].is_some()
                || self.leaf_entry_push[load_idx].is_some()
                || self.inlined_ret[add_idx].is_some()
                || self.inlined_ret[load_idx].is_some()
                || (0..n).any(|p| {
                    self.target_idx[p] == Some(add_idx)
                        || self.target_idx[p] == Some(j_idx)
                        || (p != load_idx && self.fall_idx[p] == Some(add_idx))
                        || (p != add_idx && self.fall_idx[p] == Some(j_idx))
                })
            {
                continue;
            }
            let add_i = &self.insns[add_idx];
            if add_i.mnemonic() != Add
                || add_i.has_lock_prefix()
                || add_i.op0_kind() != OpKind::Register
                || add_i.op1_kind() != OpKind::Register
                || !add_i.op0_register().is_gpr64()
                || !add_i.op1_register().is_gpr64()
                || add_i.op0_register().full_register().number() as u8 != dst_reg
            {
                continue;
            }
            let base_reg = add_i.op1_register().full_register().number() as u8;
            if base_reg == dst_reg {
                continue;
            }
            let load_i = &self.insns[load_idx];
            if load_i.has_lock_prefix()
                || load_i.segment_prefix() != iced_x86::Register::None
                || load_i.op0_kind() != OpKind::Register
                || load_i.op1_kind() != OpKind::Memory
                || load_i.op0_register().full_register().number() as u8 != dst_reg
                || load_i.memory_size().size() != 4
                || load_i.memory_index_scale() != 4
                || !load_i.memory_base().is_gpr64()
                || !load_i.memory_index().is_gpr64()
                || load_i.memory_base().full_register().number() as u8 != base_reg
            {
                continue;
            }
            let sign_ext = if load_i.mnemonic() == Movsxd && load_i.op0_register().is_gpr64() {
                true
            } else if load_i.mnemonic() == Mov && load_i.op0_register().is_gpr32() {
                false
            } else {
                continue;
            };
            let idx_reg = load_i.memory_index().full_register().number() as u8;
            if idx_reg == base_reg {
                continue;
            }

            // Walk backward along strict single-predecessor fallthrough chain (up to 16 insns)
            // to prove BOTH `base_const` (`lea base, [rip+disp]`) AND `0 <= idx < n_cases` (<= 32)!
            let mut cur = load_idx;
            let mut base_const: Option<(u64, usize)> = None;
            let mut n_cases: Option<(usize, usize)> = None;
            let mut tracked_idx = idx_reg;
            let mut tracked_zext32 = false;
            let mut steps = 0usize;
            while cur > 0 && steps < 16 && (base_const.is_none() || n_cases.is_none()) {
                let prev = cur - 1;
                if self.fall_idx[prev] != Some(cur)
                    || self.unsupported == Some(self.insns[prev].ip())
                    || self.leaf_entry_push[prev].is_some()
                    || self.inlined_ret[prev].is_some()
                    || (0..n).any(|q| {
                        self.target_idx[q] == Some(cur)
                            || (q != prev && self.fall_idx[q] == Some(cur))
                    })
                {
                    break;
                }
                let pi = &self.insns[prev];
                let pm = pi.mnemonic();
                let p_meta = self.meta[prev];
                // 1. Check `lea base64, [rip + disp]`:
                if base_const.is_none() {
                    if pm == Lea
                        && pi.op0_kind() == OpKind::Register
                        && pi.op0_register().is_gpr64()
                        && pi.op0_register().full_register().number() as u8 == base_reg
                        && pi.is_ip_rel_memory_operand()
                    {
                        base_const = Some((pi.memory_displacement64(), prev));
                    } else if (p_meta.gpr_write & (1u16 << base_reg)) != 0 {
                        break;
                    }
                }
                // 2. Check unsigned index bound (`and r, mask` or `cmp r, N; ja/jae default`):
                if n_cases.is_none() {
                    if pm == Cdqe && tracked_idx == hex_state::RAX as u8 {
                        tracked_zext32 = true;
                    } else if pm == Movsxd
                        && pi.op0_kind() == OpKind::Register
                        && pi.op0_register().is_gpr64()
                        && pi.op0_register().full_register().number() as u8 == tracked_idx
                        && pi.op1_kind() == OpKind::Register
                        && pi.op1_register().is_gpr32()
                    {
                        tracked_idx = pi.op1_register().full_register().number() as u8;
                        tracked_zext32 = true;
                    } else if pm == Mov
                        && pi.op0_kind() == OpKind::Register
                        && pi.op0_register().is_gpr32()
                        && pi.op0_register().full_register().number() as u8 == tracked_idx
                        && pi.op1_kind() == OpKind::Register
                        && pi.op1_register().is_gpr32()
                    {
                        tracked_idx = pi.op1_register().full_register().number() as u8;
                        tracked_zext32 = true;
                    } else if pm == And
                        && pi.op0_kind() == OpKind::Register
                        && (pi.op0_register().is_gpr32() || pi.op0_register().is_gpr64())
                        && pi.op0_register().full_register().number() as u8 == tracked_idx
                        && let Ok(mask) = pi.try_immediate(1)
                        && (1..=31).contains(&mask)
                        && (mask + 1).is_power_of_two()
                    {
                        n_cases = Some(((mask + 1) as usize, prev));
                    } else if matches!(pm, Ja | Jae)
                        && prev > 0
                        && self.fall_idx[prev - 1] == Some(prev)
                        && self.unsupported != Some(self.insns[prev - 1].ip())
                        && self.leaf_entry_push[prev - 1].is_none()
                        && self.inlined_ret[prev - 1].is_none()
                        && !(0..n).any(|q| {
                            self.target_idx[q] == Some(prev)
                                || (q != prev - 1 && self.fall_idx[q] == Some(prev))
                        })
                    {
                        let ci = &self.insns[prev - 1];
                        if ci.mnemonic() == Cmp
                            && ci.op0_kind() == OpKind::Register
                            && ci.op0_register().full_register().number() as u8 == tracked_idx
                            && let Ok(imm) = ci.try_immediate(1)
                        {
                            let ok_w = ci.op0_register().is_gpr64()
                                || (ci.op0_register().is_gpr32() && tracked_zext32);
                            let count = if pm == Ja {
                                imm.checked_add(1)
                            } else {
                                Some(imm)
                            };
                            if ok_w
                                && let Some(cnt) = count
                                && (2..=32).contains(&cnt)
                            {
                                // Anchor at `cmp` (`prev - 1`) so no `alt_entry` can jump directly
                                // onto `ja` (`prev`) with arbitrary flags and bypass the bound!
                                n_cases = Some((cnt as usize, prev - 1));
                            }
                        }
                    } else if (p_meta.gpr_write & (1u16 << tracked_idx)) != 0 {
                        break;
                    }
                }
                cur = prev;
                steps += 1;
            }
            let (Some((base_va, base_pos)), Some((cnt, bound_pos))) = (base_const, n_cases) else {
                continue;
            };
            let table_va = base_va.wrapping_add_signed(load_i.memory_displacement64() as i64);
            let table_bytes = cnt * 4;
            let Some(end_va) = table_va.checked_add(table_bytes as u64 - 1) else {
                continue;
            };
            if table_va < 0x1000 {
                continue;
            }
            // Verify EVERY 4 KiB page spanned by `[table_va, end_va]` is read-only!
            let p0 = table_va & !0xfff;
            let p1 = end_va & !0xfff;
            let mut ro_ok = true;
            let mut p = p0;
            loop {
                if !is_readonly(p) {
                    ro_ok = false;
                    break;
                }
                if p == p1 {
                    break;
                }
                p = p.wrapping_add(0x1000);
            }
            if !ro_ok || read(table_va, &mut raw_buf[..table_bytes]) != table_bytes {
                continue;
            }
            let mut sw_targets = StackVec::<u64, 32>::new();
            let mut all_valid = true;
            for c in 0..cnt {
                let raw = u32::from_le_bytes([
                    raw_buf[c * 4],
                    raw_buf[c * 4 + 1],
                    raw_buf[c * 4 + 2],
                    raw_buf[c * 4 + 3],
                ]);
                let tgt = if sign_ext {
                    base_va.wrapping_add_signed(raw as i32 as i64)
                } else {
                    base_va.wrapping_add(raw as u64)
                };
                if tgt < 0x1000 {
                    all_valid = false;
                    break;
                }
                sw_targets.push(tgt);
            }
            if !all_valid {
                continue;
            }
            self.peek_ranges.push((table_va, table_bytes));
            self.ro_switches.push(RoSwitchTable {
                anchor_idx: bound_pos.min(base_pos) as u16,
                load_idx: load_idx as u16,
                jmp_idx: j_idx as u16,
                idx_reg,
                base_reg,
                dst_reg,
                sign_ext,
                targets: sw_targets,
                exit_flags: crate::liveness::ALL,
            });
        }
    }

    #[inline]
    pub(crate) fn ro_switch_exit_flags(&self, jmp_idx: usize) -> Option<u32> {
        self.ro_switches
            .iter()
            .find(|s| s.jmp_idx as usize == jmp_idx)
            .map(|s| s.exit_flags)
    }

    #[inline]
    pub(crate) fn ro_switch_at_load(&self, load_idx: usize) -> Option<&RoSwitchTable> {
        self.ro_switches
            .iter()
            .find(|s| s.load_idx as usize == load_idx)
    }

    pub fn target(&self, i: &I) -> Option<usize> {
        self.labels.get(&i.near_branch_target()).copied()
    }

    pub fn target_of(&self, k: usize) -> Option<usize> {
        self.target_idx[k]
    }

    pub fn next(&self, k: usize) -> Option<usize> {
        self.fall_idx[k]
    }

    pub fn joins(&self) -> SmallArr<bool, 64> {
        let mut joins = SmallArr::<bool, 64>::filled(false, self.insns.len());
        if self.is_linear {
            return joins;
        }
        for k in 0..self.insns.len() {
            if let Some(t) = self.target_idx[k] {
                joins[t] = true;
            }
            if let Some(t) = self.fall_idx[k]
                && t != k + 1
            {
                joins[t] = true;
            }
        }
        joins
    }

    /// Compute `unique_earlier_pred` for every instruction in the region (stack-backed, zero heap alloc).
    /// `unique_earlier_pred[k] = Some((p, is_taken))` iff `k > 0`, `pred_count[k] == 1`, and `p < k`.
    pub fn unique_preds(&self) -> SmallArr<Option<(u16, bool)>, 64> {
        let n = self.insns.len();
        let mut single = SmallArr::<Option<(u16, bool)>, 64>::filled(None, n);
        if self.is_linear {
            for k in 1..n {
                if self.fall_idx[k - 1] == Some(k) {
                    single[k] = Some(((k - 1) as u16, false));
                }
            }
            return single;
        }
        let mut count = SmallArr::<u8, 64>::filled(0, n);
        if n > 0 {
            count[0] = 1; // Region entry itself is an implicit predecessor of insn 0.
        }
        for k in 0..n {
            if let Some(t) = self.target_idx[k] {
                count[t] = count[t].saturating_add(1);
                single[t] = Some((k as u16, true));
            }
            if let Some(t) = self.fall_idx[k] {
                count[t] = count[t].saturating_add(1);
                single[t] = Some((k as u16, false));
            }
        }
        for k in 0..n {
            if count[k] != 1 {
                single[k] = None;
            } else if let Some((p, _)) = single[k]
                && p as usize >= k
            {
                single[k] = None;
            }
        }
        single
    }
}
