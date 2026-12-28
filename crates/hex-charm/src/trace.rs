//! Bounded decoding. Prefer fall-through at conditionals and follow direct
//! jumps. Resolve both edges after discovery so forward joins work too.
use crate::CharmConfig;
use alloc::{collections::BTreeMap, vec::Vec};
use hex_spell::arm64::Asm;
use iced_x86::{Decoder, DecoderOptions, Instruction as I, Mnemonic::*};

pub(crate) fn conditional(i: &I) -> bool {
    i.is_jcc_short_or_near() || matches!(i.mnemonic(), Jrcxz | Jecxz | Loop | Loope | Loopne)
}

#[derive(Default)]
pub(crate) struct Trace {
    pub insns: Vec<I>,
    pub unsupported: Option<u64>,
    pub written: u16,
    pub blocks: usize,
    pub labels: BTreeMap<u64, usize>,
}

impl Trace {
    pub fn decode(
        mut ip: u64,
        cfg: CharmConfig,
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
            trace.blocks += usize::from(new_block);
            trace.labels.insert(ip, trace.insns.len());
            trace.insns.push(i);
            // Use SPELL as the authority on supported operand combinations.
            // Never let a rejected instruction kill incoming flags.
            probe.code.clear();
            let Ok(end) = probe.lift(&i) else {
                trace.unsupported = Some(ip);
                break;
            };
            trace.written = probe.dirty;
            new_block = end.is_some();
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
        trace
    }

    pub fn target(&self, i: &I) -> Option<usize> {
        self.labels.get(&i.near_branch_target()).copied()
    }

    pub fn next(&self, k: usize) -> Option<usize> {
        if k + 1 < self.insns.len() {
            Some(k + 1)
        } else {
            self.labels.get(&self.insns[k].next_ip()).copied()
        }
    }

    pub fn joins(&self) -> Vec<bool> {
        let mut joins = alloc::vec![false; self.insns.len()];
        for (k, i) in self.insns.iter().enumerate() {
            if (conditional(i) || i.is_jmp_short_or_near())
                && let Some(t) = self.target(i)
            {
                joins[t] = true;
            }
            if k + 1 == self.insns.len()
                && let Some(t) = self.next(k)
            {
                joins[t] = true;
            }
        }
        joins
    }
}
