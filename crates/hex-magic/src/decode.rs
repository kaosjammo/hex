use iced_x86::{
    Code, CpuidFeature as Feature, Decoder, DecoderOptions, EncodingKind, Instruction, Mnemonic,
    OpKind,
};
use std::{cmp::Reverse, collections::BTreeMap, ops::Range};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    Base,
    Sse,
    Sse2,
    Sse3,
    Ssse3,
    Sse41,
    Sse42,
    Avx,
    Avx2,
    Fma,
    Avx512,
    Bmi1,
    Bmi2,
    X87,
    Atomics,
    String,
    System,
    Other,
}

impl Category {
    pub const LABELS: &[(Self, &str)] = &[
        (Self::Base, "Base integer"),
        (Self::Sse, "SSE"),
        (Self::Sse2, "SSE2"),
        (Self::Sse3, "SSE3"),
        (Self::Ssse3, "SSSE3"),
        (Self::Sse41, "SSE4.1"),
        (Self::Sse42, "SSE4.2"),
        (Self::Avx, "AVX"),
        (Self::Avx2, "AVX2"),
        (Self::Fma, "FMA"),
        (Self::Avx512, "AVX-512"),
        (Self::Bmi1, "BMI1"),
        (Self::Bmi2, "BMI2"),
        (Self::X87, "x87"),
        (Self::Atomics, "Atomics / LOCK"),
        (Self::String, "String / REP"),
        (Self::System, "System / special"),
        (Self::Other, "Other extensions"),
    ];

    fn classify(i: &Instruction) -> Self {
        use Mnemonic::*;
        if i.has_lock_prefix()
            || (i.mnemonic() == Xchg && i.op_kinds().any(|k| k == OpKind::Memory))
        {
            return Self::Atomics;
        }
        if i.is_string_instruction() {
            return Self::String;
        }
        if i.is_privileged()
            || matches!(
                i.mnemonic(),
                Int | Int1
                    | Int3
                    | Iretd
                    | Iretq
                    | Ud0
                    | Ud1
                    | Ud2
                    | Syscall
                    | Sysenter
                    | Cpuid
                    | Rdtsc
                    | Rdtscp
                    | Xgetbv
                    | Pause
                    | Hlt
                    | In
                    | Out
                    | Endbr64
            )
        {
            return Self::System;
        }
        if i.encoding() == EncodingKind::EVEX {
            return Self::Avx512;
        }
        // Use the actual form: e.g. MOVSD can be either a string copy or SSE2.
        match i.cpuid_features() {
            [Feature::SSE] => Self::Sse,
            [Feature::SSE2] => Self::Sse2,
            [Feature::SSE3] => Self::Sse3,
            [Feature::SSSE3] => Self::Ssse3,
            [Feature::SSE4_1] => Self::Sse41,
            [Feature::SSE4_2] => Self::Sse42,
            [Feature::AVX] => Self::Avx,
            [Feature::AVX2] => Self::Avx2,
            [Feature::FMA | Feature::FMA4] => Self::Fma,
            [Feature::BMI1] => Self::Bmi1,
            [Feature::BMI2] => Self::Bmi2,
            [Feature::FPU | Feature::FPU287 | Feature::FPU387, ..] => Self::X87,
            [
                Feature::INTEL8086
                | Feature::INTEL186
                | Feature::INTEL286
                | Feature::INTEL386
                | Feature::INTEL486
                | Feature::X64
                | Feature::CMOV
                | Feature::MULTIBYTENOP
                | Feature::CX8
                | Feature::CMPXCHG16B,
            ] => Self::Base,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Default)]
pub struct Counts {
    pub instructions: u64,
    pub mnemonics: BTreeMap<Mnemonic, u64>,
    pub forms: BTreeMap<Code, u64>,
    pub categories: BTreeMap<Category, u64>,
    /// Half-open RVA ranges consumed by consecutive invalid decodes.
    pub invalid: Vec<Range<u32>>,
}

impl Counts {
    pub(crate) fn decode(&mut self, start: u32, bytes: &[u8]) {
        let mut decoder = Decoder::with_ip(64, bytes, u64::from(start), DecoderOptions::NONE);
        let mut i = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut i);
            if i.is_invalid() {
                let range = i.ip() as u32..i.next_ip() as u32;
                match self.invalid.last_mut() {
                    Some(last) if last.end == range.start => last.end = range.end,
                    _ => self.invalid.push(range),
                }
                continue;
            }
            self.instructions += 1;
            *self.mnemonics.entry(i.mnemonic()).or_default() += 1;
            *self.forms.entry(i.code()).or_default() += 1;
            *self.categories.entry(Category::classify(&i)).or_default() += 1;
        }
    }

    pub fn invalid_bytes(&self) -> usize {
        self.invalid.iter().map(|r| r.len()).sum()
    }

    pub fn ranked_mnemonics(&self) -> Vec<(Mnemonic, u64)> {
        ranked(&self.mnemonics)
    }

    pub fn ranked_forms(&self) -> Vec<(Code, u64)> {
        ranked(&self.forms)
    }
}

fn ranked<T: Ord + Copy>(counts: &BTreeMap<T, u64>) -> Vec<(T, u64)> {
    let mut list: Vec<_> = counts.iter().map(|(&item, &n)| (item, n)).collect();
    list.sort_unstable_by_key(|&(item, n)| (Reverse(n), item));
    list
}
