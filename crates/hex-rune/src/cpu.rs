use core::sync::atomic::{AtomicBool, Ordering};
use hex_state::*;

static HOST_CRYPTO: AtomicBool = AtomicBool::new(false);

// Snapshot Wine's host PF_* bytes during ProcessInit, before the AMD64 probes.
// Keep these separate from the guest feature table below.
#[derive(Clone, Copy, Default)]
pub struct HostArm64Features(Option<u64>);

impl HostArm64Features {
    #[allow(dead_code)]
    pub fn has_lse(self) -> bool {
        self.0.is_some_and(|b| b & (1u64 << 34) != 0)
    }
    #[allow(dead_code)]
    pub fn has_lrcpc(self) -> bool {
        self.0.is_some_and(|b| b & (1u64 << 45) != 0)
    }
    #[allow(dead_code)]
    pub fn has_lse2(self) -> bool {
        self.0.is_some_and(|b| b & (1u64 << 62) != 0)
    }
    /// Armv8.4-A CPUs implementing both `FEAT_LRCPC` and `FEAT_LSE2` mandate `FEAT_LRCPC2`.
    #[allow(dead_code)]
    pub fn has_lrcpc2(self) -> bool {
        self.has_lrcpc() && self.has_lse2()
    }
    #[allow(dead_code)]
    pub fn has_crc32(self) -> bool {
        self.0.is_some_and(|b| b & (1u64 << 31) != 0)
    }
    #[allow(dead_code)]
    pub fn has_crypto(self) -> bool {
        self.0.is_some_and(|b| b & (1u64 << 30) != 0)
    }
}

#[cfg(target_arch = "arm64ec")]
pub fn probe_host() -> HostArm64Features {
    // KUSER_SHARED_DATA.ProcessorFeatures (Wine ddk/wdm.h). Use ntdll so an
    // unavailable mapping cannot fault the loader or masquerade as all zeroes.
    let mut pf = [0u8; 64];
    let n = crate::dispatch::read(0x7ffe_0274, &mut pf);
    let feats = HostArm64Features((n == pf.len()).then(|| {
        pf.iter()
            .enumerate()
            .fold(0, |bits, (i, &v)| bits | (u64::from(v != 0) << i))
    }));
    HOST_CRYPTO.store(feats.has_crypto(), Ordering::Release);
    feats
}

impl core::fmt::Display for HostArm64Features {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Some(bits) = self.0 else {
            return f.write_str("unknown");
        };
        let mut sep = "";
        // PF_ARM_* indices from Wine winnt.h.
        for (index, name) in [
            (34, "lse"),
            (45, "lrcpc"),
            (31, "crc32"),
            (43, "dp"),
            (30, "crypto"),
            (44, "jscvt"),
            (46, "sve"),
            (47, "sve2"),
            (62, "lse2"),
        ] {
            if bits & (1u64 << index) != 0 {
                f.write_str(sep)?;
                f.write_str(name)?;
                sep = ",";
            }
        }
        if sep.is_empty() {
            f.write_str("none")?;
        }
        Ok(())
    }
}

#[inline]
fn v2_enabled() -> bool {
    #[cfg(target_arch = "arm64ec")]
    {
        crate::config::get().v2
    }
    #[cfg(not(target_arch = "arm64ec"))]
    {
        true
    }
}

// Windows PF_* indices:
// - RUNE v2: CX8, MMX, SSE, TSC, PAE, SSE2, DAZ, NX, SSE3 (13), CX16 (14), XSAVE (17),
//   fast fail (23), RDTSCP (32), SSSE3 (36), SSE4.1 (37), SSE4.2 (38), AVX (39), AVX2 (40).
// - Legacy Stage 3A / SPELL: conservative baseline SSE2 + CX16 + RDTSCP (no SSE3..AVX2/XSAVE).
pub fn feature(index: u32) -> u8 {
    feature_for_engine(index, v2_enabled())
}

pub fn feature_for_engine(index: u32, v2: bool) -> u8 {
    u8::from(match index {
        2 | 3 | 6 | 8 | 9 | 10 | 11 | 12 | 14 | 23 | 32 => true,
        13 | 17 | 36 | 37 | 38 | 39 | 40 => v2,
        _ => false,
    })
}

#[repr(C)]
pub struct Info {
    pub arch: u16,
    pub level: u16,
    pub revision: u16,
    pub maximum_processors: u16,
    pub features: u32,
}

pub fn update(info: &mut Info) {
    info.arch = 9;
    info.level = 6;
    info.revision = 0xf06;
    // Wine ntdll/unix/system.c get_cpu_features(): AMD64 baseline,
    // Intel vendor and CX16. The 32-bit field cannot carry RDTSCP.
    info.features = 0x2001_3dfe | 0x0100_0000 | 0x0010_0000;
}

pub fn cpuid(state: &mut GuestState) {
    cpuid_for_engine(state, v2_enabled());
}

pub fn cpuid_for_engine(state: &mut GuestState, v2: bool) {
    let leaf = state.gpr[RAX] as u32;
    let subleaf = state.gpr[RCX] as u32;
    let crypto_bits = if v2 && HOST_CRYPTO.load(Ordering::Acquire) {
        (1 << 1) | (1 << 25) // PCLMULQDQ | AES
    } else {
        0
    };
    let [a, b, c, d] = if v2 {
        match (leaf, subleaf) {
            (0, _) => [
                0x0d,
                u32::from_le_bytes(*b"Genu"),
                u32::from_le_bytes(*b"ntel"),
                u32::from_le_bytes(*b"ineI"),
            ],
            // Leaf 1 ECX: SSE3(0), SSSE3(9), FMA(12), CX16(13), SSE4.1(19), SSE4.2(20),
            // MOVBE(22), POPCNT(23), XSAVE(26), OSXSAVE(27), AVX(28), F16C(29) + PCLMULQDQ(1)/AES(25).
            (1, _) => [
                0x6f6,
                8 << 8,
                (1 << 0)
                    | (1 << 9)
                    | (1 << 12)
                    | (1 << 13)
                    | (1 << 19)
                    | (1 << 20)
                    | (1 << 22)
                    | (1 << 23)
                    | (1 << 26)
                    | (1 << 27)
                    | (1 << 28)
                    | (1 << 29)
                    | crypto_bits,
                0x078b_fbff,
            ],
            // Leaf 7 subleaf 0 EBX: BMI1(3), AVX2(5), BMI2(8), ADX(19).
            (7, 0) => [0, (1 << 3) | (1 << 5) | (1 << 8) | (1 << 19), 0, 0],
            // Leaf 0x0d: XSAVE enumeration matching Hangover Wine KUSER_SHARED_DATA.XState (0x7, 0x340).
            (0x0d, 0) => [0x7, 0x340, 0x340, 0],
            (0x0d, 1) => [0x3, 0x340, 0, 0], // XSAVEOPT(0) | XSAVEC(1)
            (0x0d, 2) => [0x100, 0x240, 0, 0], // AVX YMM_Hi128: size=256, offset=576
            (0x80000000, _) => [0x80000001, 0, 0, 0],
            // Extended leaf 0x80000001 ECX: LAHF_LM(0), ABM/LZCNT(5).
            (0x80000001, _) => [
                0,
                0,
                (1 << 0) | (1 << 5),
                (1 << 11) | (1 << 20) | (1 << 27) | (1 << 29),
            ],
            _ => [0; 4],
        }
    } else {
        // Legacy Stage 3A / SPELL: conservative AMD64 baseline (SSE2 + CX16 + RDTSCP).
        match leaf {
            0 => [
                1,
                u32::from_le_bytes(*b"Genu"),
                u32::from_le_bytes(*b"ntel"),
                u32::from_le_bytes(*b"ineI"),
            ],
            1 => [0x6f6, 8 << 8, 1 << 13, 0x078b_fbff],
            0x80000000 => [0x80000001, 0, 0, 0],
            0x80000001 => [0, 0, 1, (1 << 11) | (1 << 20) | (1 << 27) | (1 << 29)],
            _ => [0; 4],
        }
    };
    for (reg, value) in [(RAX, a), (RBX, b), (RCX, c), (RDX, d)] {
        state.gpr[reg] = value as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_features_are_independent_of_guest_flags() {
        let bits = (1 << 34) | (1 << 45) | (1 << 31) | (1 << 43) | (1 << 39);
        assert_eq!(
            HostArm64Features(Some(bits)).to_string(),
            "lse,lrcpc,crc32,dp"
        );
        assert_eq!(HostArm64Features(Some(0)).to_string(), "none");
        assert_eq!(HostArm64Features(None).to_string(), "unknown");
    }

    #[test]
    fn legacy_engine_hides_extended_cpuid() {
        let mut legacy = GuestState::default();
        legacy.gpr[RAX] = 0;
        cpuid_for_engine(&mut legacy, false);
        assert_eq!(legacy.gpr[RAX], 1);
        legacy.gpr[RAX] = 1;
        cpuid_for_engine(&mut legacy, false);
        assert_eq!(legacy.gpr[RCX], 1 << 13);
        legacy.gpr[RAX] = 7;
        legacy.gpr[RCX] = 0;
        cpuid_for_engine(&mut legacy, false);
        assert_eq!(legacy.gpr[RBX], 0);
        assert_eq!(feature_for_engine(13, false), 0);
        assert_eq!(feature_for_engine(17, false), 0);
        assert_eq!(feature_for_engine(36, false), 0);
        assert_eq!(feature_for_engine(37, false), 0);
        assert_eq!(feature_for_engine(38, false), 0);
        assert_eq!(feature_for_engine(39, false), 0);
        assert_eq!(feature_for_engine(40, false), 0);
        assert_eq!(feature_for_engine(14, false), 1);
    }

    #[test]
    fn baseline() {
        let mut info = Info {
            arch: 12,
            level: 0,
            revision: 0,
            maximum_processors: 12,
            features: 0,
        };
        update(&mut info);
        assert_eq!((info.arch, info.maximum_processors), (9, 12));
        let mut s = GuestState::default();
        s.gpr[RAX] = 0;
        cpuid(&mut s);
        assert_eq!(s.gpr[RAX], 0x0d);
        s.gpr[RAX] = 1;
        cpuid(&mut s);
        // RUNE v2 advertises FMA, XSAVE, OSXSAVE, AVX, and F16C (AVX-512 stays off).
        assert_eq!(
            s.gpr[RCX] & ((1 << 12) | (0xf << 26)),
            (1 << 12) | (0xf << 26)
        );
        assert_eq!(feature(17), 1); // PF_XSAVE_ENABLED
        assert_eq!(feature(39), 1); // PF_AVX_INSTRUCTIONS_AVAILABLE
        assert_eq!(feature(40), 1); // PF_AVX2_INSTRUCTIONS_AVAILABLE
        assert_eq!(feature(41), 0); // PF_AVX512F stays off
        s.gpr[RAX] = 7;
        s.gpr[RCX] = 0;
        cpuid(&mut s);
        assert_ne!(s.gpr[RBX] & (1 << 5), 0); // AVX2
        assert_ne!(s.gpr[RBX] & (1 << 3), 0); // BMI1
        assert_ne!(s.gpr[RBX] & (1 << 8), 0); // BMI2
        assert_ne!(s.gpr[RBX] & (1 << 19), 0); // ADX
        s.gpr[RAX] = 0x0d;
        s.gpr[RCX] = 0;
        cpuid(&mut s);
        assert_eq!((s.gpr[RAX], s.gpr[RBX], s.gpr[RCX], s.gpr[RDX]), (0x7, 0x340, 0x340, 0));
        s.gpr[RAX] = 0x0d;
        s.gpr[RCX] = 1;
        cpuid(&mut s);
        assert_eq!((s.gpr[RAX], s.gpr[RBX], s.gpr[RCX], s.gpr[RDX]), (0x3, 0x340, 0, 0));
        s.gpr[RAX] = 0x0d;
        s.gpr[RCX] = 2;
        cpuid(&mut s);
        assert_eq!((s.gpr[RAX], s.gpr[RBX], s.gpr[RCX], s.gpr[RDX]), (0x100, 0x240, 0, 0));
        s.gpr[RAX] = 1;
        cpuid(&mut s);
        for (index, reg, bit) in [
            (2, RDX, 8),
            (3, RDX, 23),
            (6, RDX, 25),
            (8, RDX, 4),
            (9, RDX, 6),
            (10, RDX, 26),
            (13, RCX, 0),
            (14, RCX, 13),
            (17, RCX, 27),
            (36, RCX, 9),
            (37, RCX, 19),
            (38, RCX, 20),
            (39, RCX, 28),
        ] {
            assert_eq!(feature(index), ((s.gpr[reg] >> bit) & 1) as u8);
        }
        assert_ne!(s.gpr[RCX] & (1 << 22), 0); // MOVBE
        assert_ne!(s.gpr[RCX] & (1 << 23), 0); // POPCNT
    }
}
