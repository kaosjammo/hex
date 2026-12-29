use hex_state::*;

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
    HostArm64Features((n == pf.len()).then(|| {
        pf.iter()
            .enumerate()
            .fold(0, |bits, (i, &v)| bits | (u64::from(v != 0) << i))
    }))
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

// Windows PF_* indices for CX8, MMX, SSE, TSC, PAE, SSE2, DAZ, NX,
// CX16, fast fail and RDTSCP. Do not advertise AVX or XSAVE.
pub fn feature(index: u32) -> u8 {
    u8::from(matches!(
        index,
        2 | 3 | 6 | 8 | 9 | 10 | 11 | 12 | 14 | 23 | 32
    ))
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
    let [a, b, c, d] = match state.gpr[RAX] as u32 {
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
        s.gpr[RAX] = 1;
        cpuid(&mut s);
        // FMA, XSAVE, OSXSAVE and AVX must stay off, even on AVX-capable hosts.
        assert_eq!(s.gpr[RCX] & ((1 << 12) | (7 << 26)), 0);
        assert!(
            [17, 39, 40, 41]
                .into_iter()
                .all(|index| feature(index) == 0)
        );
        s.gpr[RAX] = 7;
        s.gpr[RCX] = 0;
        cpuid(&mut s);
        assert_eq!(s.gpr[RBX] & (1 << 5), 0); // AVX2
        s.gpr[RAX] = 1;
        cpuid(&mut s);
        for (index, reg, bit) in [
            (2, RDX, 8),
            (3, RDX, 23),
            (6, RDX, 25),
            (8, RDX, 4),
            (9, RDX, 6),
            (10, RDX, 26),
            (14, RCX, 13),
            (39, RCX, 28),
        ] {
            assert_eq!(feature(index), ((s.gpr[reg] >> bit) & 1) as u8);
        }
    }
}
