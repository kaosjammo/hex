use hex_state::*;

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
