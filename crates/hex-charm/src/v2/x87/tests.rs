extern crate std;
use super::number::*;
use core::arch::asm;

// Isolate the host environment. Compare the ten result bytes before any
// narrowing store and sample C1 before FSTP clears it.
#[repr(C, align(16))]
struct Save([u8; 512]);
fn native(cw: u16, a: Ext, b: Ext, op: u32) -> (Ext, u16) {
    let mut save = Save([0; 512]);
    let mut result = [0u64; 2];
    let aa = [a.0, a.1 as u64];
    let bb = [b.0, b.1 as u64];
    let sw: u16;
    macro_rules! run {
        ($load:literal,$op:literal)=>{unsafe{
            asm!("fxsave64 [{save}]","fninit","fldcw [{cw}]","fld tbyte ptr [{a}]",
            $load,$op,"fnstsw ax","fstp tbyte ptr [{out}]","fxrstor64 [{save}]",
            save=in(reg) save.0.as_mut_ptr(),cw=in(reg) &cw,a=in(reg) aa.as_ptr(),b=in(reg) bb.as_ptr(),
            out=in(reg) result.as_mut_ptr(),out("ax") sw,options(nostack));
        }}
    }
    match op {
        0 => run!("fld tbyte ptr [{b}]", "faddp"),
        1 => run!("fld tbyte ptr [{b}]", "fsubp"),
        2 => run!("fld tbyte ptr [{b}]", "fmulp"),
        3 => run!("fld tbyte ptr [{b}]", "fdivp"),
        4 => run!("/* {b} */", "fsqrt"),
        _ => run!("/* {b} */", "frndint"),
    }
    (Ext(result[0], result[1] as u16), sw & 0x23f)
}
#[test]
fn differential() {
    let mut errs = 0;
    let mut seed = 0x71939b774d21f85bu64;
    let mut rng = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let edge = [
        Ext(0, 0),
        Ext(0, 32768),
        Ext(1, 0),
        Ext(J - 1, 0),
        Ext(J, 1),
        Ext(u64::MAX, 32766),
        Ext(J, 0x7fff),
        Ext(J, 0xffff),
        Ext(J + 1, 32767),
        INDEF,
        Ext(1, 1),
        Ext(J, 16383),
        Ext(J, 16320),
        Ext(J, 16319),
        Ext(J | 1, 16383),
        Ext(J, 0),
    ];
    for pc in [0, 2, 3, 1] {
        for rc in 0..4 {
            let cw = 0x7f | pc << 8 | rc << 10;
            for i in 0..2048 {
                let (a, b) = if i < edge.len() * edge.len() {
                    (edge[i / edge.len()], edge[i % edge.len()])
                } else {
                    let mut v = || {
                        Ext(
                            rng() | J,
                            if i % 2 == 0 {
                                16383 + (rng() % 135) as u16 - 67
                            } else {
                                rng() as u16
                            },
                        )
                    };
                    (v(), v())
                };
                for op in 0..6 {
                    let mut mode = Mode::new(cw);
                    let got = match op {
                        0 => mode.add(a, b, false),
                        1 => mode.add(a, b, true),
                        2 => mode.mul(a, b),
                        3 => mode.div(a, b),
                        4 => mode.sqrt(a),
                        _ => mode.integral(a),
                    };
                    let want = native(cw, a, b, op);
                    if (got, mode.flags) != want {
                        errs += 1;
                        if errs < 100 {
                            std::eprintln!(
                                "cw={cw:x} {a:x?} {b:x?} op={op} got={got:x?} {:x} want={want:x?}",
                                mode.flags
                            )
                        }
                    }
                }
            }
        }
    }
    assert_eq!(errs, 0);
}

#[test]
fn stores() {
    let mut seed = 0x79f36c1132ff011bu64;
    let mut errors = 0;
    for rc in 0..4 {
        let cw = 0x37fu16 | rc << 10;
        for i in 0..4096 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let exponent = match i % 8 {
                0 => 0,
                1 => 32767,
                2 => 16383 + (seed % 160) as u16 - 32,
                3 => 16383 - 127 - (seed % 28) as u16,
                4 => 16383 - 1023 - (seed % 64) as u16,
                5 => 16383 + (seed % 70) as u16 - 3,
                _ => (seed & 32767) as u16,
            };
            let x = Ext(
                if i % 16 == 0 { seed & !J } else { seed | J },
                exponent | ((seed >> 48) as u16 & 32768),
            );
            let a = [x.0, x.1 as u64];
            for form in 0..5 {
                let mut save = Save([0; 512]);
                let mut result = 0u64;
                let sw: u16;
                macro_rules! store {
                    ($op:literal)=>{unsafe{
                        asm!("fxsave64 [{save}]","fninit","fldcw [{cw}]","fld tbyte ptr [{a}]",
                        $op,"fnstsw ax","fxrstor64 [{save}]",
                        save=in(reg) save.0.as_mut_ptr(),cw=in(reg) &cw,a=in(reg) a.as_ptr(),
                        out=in(reg) &mut result,out("ax") sw,options(nostack));
                    }}
                }
                let mut mode = Mode::new(cw);
                let actual = match form {
                    0 => {
                        store!("fstp dword ptr [{out}]");
                        mode.store(x, 32)
                    }
                    1 => {
                        store!("fstp qword ptr [{out}]");
                        mode.store(x, 64)
                    }
                    2 => {
                        store!("fistp word ptr [{out}]");
                        mode.integer(x, 16) & 65535
                    }
                    3 => {
                        store!("fistp dword ptr [{out}]");
                        mode.integer(x, 32) & 0xffffffff
                    }
                    _ => {
                        store!("fistp qword ptr [{out}]");
                        mode.integer(x, 64)
                    }
                };
                if (actual, mode.flags) != (result, sw & 0x23f) {
                    errors += 1;
                    if errors <= 12 {
                        std::eprintln!(
                            "{form} {cw:x} {x:x?} got {actual:x} {:x} want {result:x} {:x}",
                            mode.flags,
                            sw & 0x23f
                        )
                    }
                }
            }
        }
    }
    assert_eq!(errors, 0);
}

fn native_registers(cw: u16, op: iced_x86::Mnemonic, x: Ext, y: Ext) -> ([Ext; 2], u16) {
    use iced_x86::Mnemonic::*;
    let mut save = Save([0; 512]);
    let mut result = Save([0; 512]);
    let src = [x.0, u64::from(x.1), y.0, u64::from(y.1)];
    macro_rules! measure {
        ($insn:literal) => {measure!("", $insn)};
        ($load:literal, $insn:literal) => { unsafe {
            asm!("fxsave64 [{save}]", "fninit", "fldcw [{cw}]", $load, "fld tbyte ptr [{src}]",
                 $insn, "fxsave64 [{out}]", "fxrstor64 [{save}]",
                 save=in(reg) save.0.as_mut_ptr(), cw=in(reg) &cw, src=in(reg) src.as_ptr(),
                 out=in(reg) result.0.as_mut_ptr(), options(nostack));
        }};
    }
    match op {
        Faddp => measure!("fld tbyte ptr [{src}+16]", "faddp"),
        Fsubp => measure!("fld tbyte ptr [{src}+16]", "fsubp"),
        Fmulp => measure!("fld tbyte ptr [{src}+16]", "fmulp"),
        Fdivp => measure!("fld tbyte ptr [{src}+16]", "fdivp"),
        Fsqrt => measure!("fsqrt"),
        Frndint => measure!("frndint"),
        Fprem => measure!("fld tbyte ptr [{src}+16]", "fprem"),
        Fprem1 => measure!("fld tbyte ptr [{src}+16]", "fprem1"),
        Fscale => measure!("fld tbyte ptr [{src}+16]", "fscale"),
        Fxtract => measure!("fxtract"),
        Fpatan => measure!("fld tbyte ptr [{src}+16]", "fpatan"),
        Fyl2x => measure!("fld tbyte ptr [{src}+16]", "fyl2x"),
        Fyl2xp1 => measure!("fld tbyte ptr [{src}+16]", "fyl2xp1"),
        F2xm1 => measure!("f2xm1"),
        Fsin => measure!("fsin"),
        Fcos => measure!("fcos"),
        Fsincos => measure!("fsincos"),
        Fptan => measure!("fptan"),
        _ => unreachable!(),
    }
    let value = |off: usize| {
        Ext(
            u64::from_le_bytes(result.0[off..off + 8].try_into().unwrap()),
            u16::from_le_bytes(result.0[off + 8..off + 10].try_into().unwrap()),
        )
    };
    (
        [value(32), value(48)],
        u16::from_le_bytes([result.0[2], result.0[3]]),
    )
}

// Require exact agreement on the reference processor and report
// differences in value, C1 and the remaining status bits separately.
#[test]
fn transcendental_profile() {
    use iced_x86::Mnemonic::*;
    let rank = |x: Ext| (((x.1 & 0x7fff).saturating_sub(1) as u128) << 63) + u128::from(x.0);
    for op in [Fsin, Fcos, Fsincos, Fptan, F2xm1, Fpatan, Fyl2x, Fyl2xp1] {
        for band in [0, 1, 2, 3, 4] {
            if matches!(op, F2xm1 | Fyl2xp1) && band == 1 {
                continue;
            }
            let mut seed = 0x3f05a9c208b73654u64;
            let mut differences = 0;
            let mut bits = 0;
            let mut c1 = 0;
            let mut other = 0;
            let mut max = 0;
            for j in 0..4096 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let e = match band {
                    0 => 0x3ffe,
                    1 => 0x3fff + (j % 63) as u16,
                    2 => 0x3ffe - (j % 36) as u16,
                    3 => ((seed >> 32) % 0x3fdc) as u16,
                    _ => 0,
                };
                let mut x = Ext(
                    if band == 4 { seed & !J | 1 } else { seed | J },
                    e | ((j & 4) << 13) as u16,
                );
                if op == Fyl2x {
                    x.1 &= 0x7fff;
                }
                if op == Fyl2xp1 && band <= 2 {
                    x.1 -= 2;
                }
                let y = Ext(
                    seed.rotate_left(17) | J,
                    (0x3feb + (j % 41) as u16) | ((j & 8) << 12) as u16,
                );
                let cw = 0x37f | ((j as u16 & 3) << 10);
                let (want, sw) = native_registers(cw, op, x, y);
                let mut m = Mode::new(cw);
                let (a, b) = if op == Fpatan {
                    (m.atan2(x, y), None)
                } else if matches!(op, Fyl2x | Fyl2xp1) {
                    (m.ylog(x, y, op == Fyl2xp1), None)
                } else if op == F2xm1 {
                    (m.exp2m1(x), None)
                } else {
                    m.trig(op, x).unwrap()
                };
                let got = [b.unwrap_or(a), a];
                let n = if b.is_some() { 2 } else { 1 };
                let mut error = 0;
                for i in 0..n {
                    if got[i].sign() != want[i].sign() {
                        error = u128::MAX;
                    } else {
                        error = error.max(rank(got[i]).abs_diff(rank(want[i])));
                    }
                }
                max = max.max(error);
                bits += usize::from(error != 0);
                c1 += usize::from((sw ^ m.flags) & C1 != 0);
                let status = (sw & !C1) != ((m.flags & !C1) | if n == 2 { 0x3000 } else { 0x3800 });
                let differs = got[..n] != want[..n] || status || (sw ^ m.flags) & C1 != 0;
                differences += usize::from(differs);
                other += usize::from(status);
                if differs && differences <= 8 {
                    std::eprintln!(
                        "{op:?} band={band} cw={cw:x} x={x:x?} y={y:x?} got {got:x?} {:x} native {want:x?} {sw:x}",
                        m.flags
                    );
                }
            }
            std::eprintln!("TRANS {op:?},{band},4096,{differences},{bits},{c1},{other},{max}");
            assert_eq!(differences, 0, "{op:?} band {band} differs from native");
        }
    }
}

#[test]
fn transcendental_edges() {
    // FXSAVE captures the live stack before any waiting instruction.
    // With an unmasked exception the second operand may remain live.
    use iced_x86::Mnemonic::*;
    let mut errors = 0;
    for op in [Fpatan, Fyl2x, Fyl2xp1] {
        for &x in &BINARY_EDGES {
            for &y in &BINARY_EDGES {
                for rc in 0..4 {
                    for masks in 0..64 {
                        let cw = 0x340 | (rc << 10) | masks;
                        let (want, sw) = native_registers(cw, op, x, y);
                        let mut guest = super::GuestState {
                            fpu_cw: cw,
                            ..super::GuestState::default()
                        };
                        for operand in [y, x] {
                            super::step(
                                &mut guest,
                                Fld as u32 | (80 << 24),
                                operand.0,
                                u64::from(operand.1),
                            );
                        }
                        super::step(&mut guest, op as u32, 0, 0);
                        let top = usize::from((sw >> 11) & 7);
                        let value = |i: usize| Ext(guest.x87_st[i], guest.x87_se[i]);
                        if guest.fpu_sw != sw
                            || value(top) != want[0]
                            || (top == 6 && value(7) != want[1])
                        {
                            errors += 1;
                            if errors < 15 {
                                std::eprintln!(
                                    "MASK {op:?} {x:x?} {y:x?} {cw:x} {:x?} {:x} {want:x?} {sw:x}",
                                    value(top),
                                    guest.fpu_sw
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(errors, 0);
}

const BINARY_EDGES: [Ext; 28] = [
    Ext(0, 0),
    Ext(0, 0x8000),
    Ext(1, 0),
    Ext(J, 1),
    Ext(J, 0x3ffe),
    Ext(J, 0xbffe),
    Ext(J, 0x3fff),
    Ext(J, 0xbfff),
    Ext(J, 0x4000),
    Ext(J, 0xc000),
    Ext(J, 0x7fff),
    Ext(J, 0xffff),
    Ext(J | (J >> 1) | 11, 0x7fff),
    Ext(J | 1, 0xffff),
    Ext(J, 0x7ffe),
    Ext(17, 0x4000),
    Ext(J, 0),
    Ext(J + 1, 0x8000),
    Ext(J - 1, 0),
    Ext(0, 0x7fff),
    Ext(1, 0xffff),
    Ext(J | 1, 0x7fff),
    Ext(J | (J >> 1) | 11, 0xffff),
    Ext(u64::MAX, 0xffff),
    Ext(0, 0x4000),
    Ext(1, 0x8000),
    Ext(u64::MAX, 0x7ffe),
    Ext(u64::MAX, 0xfffe),
];

// Exercise eligibility separately from the semantic tests. A numerical
// comparison alone would also pass if no loop ever took the new edge.
#[test]
fn repeat_add_entry() {
    use crate::{CharmConfig, v2::compile_block};
    let emits_edge = |tail: &[u8], escape_tso: bool| {
        let mut bytes = std::vec![
            0xdd, 4, 0x24, 0xdd, 0x44, 0x24, 16, 0xde, 0xc1, 0xdd, 0x5c, 0x24, 8
        ];
        bytes.extend_from_slice(tail);
        bytes.push(0x75);
        bytes.push((-(bytes.len() as isize) - 1) as u8);
        let block = compile_block(
            0x400000,
            &bytes,
            CharmConfig {
                escape_tso,
                ..Default::default()
            },
            true,
        );
        let code = &block.code;
        code.iter().enumerate().any(|(i, &word)| {
            if word & 0xff00_0010 != 0x5400_0000 {
                return false;
            }
            let delta = ((word << 8) as i32) >> 13;
            let target = i.wrapping_add_signed(delta as isize);
            // The sole local JNE should enter at FMOV X9,D14 just before
            // the invalid-key check. An external entry starts at FLD.
            delta < 0
                && code.get(target) == Some(&0x9e66_01c9)
                && code
                    .get(target + 3)
                    .is_some_and(|w| w & 0xff00_001f == 0xb400_0009)
        })
    };
    let mut tail = [
        0xf2, 0x0f, 0x10, 0x44, 0x24, 8, 0xf2, 0x0f, 0x11, 4, 0x24, 0xff, 0xc8,
    ];
    assert!(emits_edge(&tail, true));
    assert!(!emits_edge(&tail, false));
    assert!(emits_edge(&[0xff, 0xc0], true));
    assert!(!emits_edge(&[0xff, 0xcc], true)); // DEC ESP
    assert!(!emits_edge(&[0xd9, 0xe8, 0xff, 0xc8], true)); // another x87 op
    assert!(!emits_edge(
        &[0xf2, 0x0f, 0x11, 0x44, 0x24, 16, 0xff, 0xc8],
        true
    )); // overwrite addend
    tail[3] = 0x74;
    assert!(!emits_edge(&[&[0xf2, 0x44][..], &tail[1..]].concat(), true)); // XMM14
}

// A direct back edge skips the invalidation, while a fresh entry always
// clears D14. Test eligibility independently of arithmetic comparisons.
#[test]
fn grid_loop_entry() {
    use crate::{CharmConfig, v2::compile_block};
    let emits = |prefix: &[u8], tail: &[u8], control| {
        let mut bytes = prefix.to_vec();
        if control {
            bytes.extend([0xd9, 0x6c, 0x24, 24]);
        }
        bytes.extend([
            0xdd, 4, 0x24, 0xdd, 0x44, 0x24, 16, 0xde, 0xc1, 0xdd, 0x5c, 0x24, 8,
        ]);
        bytes.extend(tail);
        bytes.extend([0xff, 0xc8, 0x75]);
        bytes.push((-(bytes.len() as isize) - 1) as u8);
        let block = compile_block(
            0x400000,
            &bytes,
            CharmConfig {
                escape_tso: true,
                ..Default::default()
            },
            true,
        );
        let code = &block.code;
        let back_edge = code.iter().enumerate().any(|(i, &word)| {
            let delta = ((word << 8) as i32) >> 13;
            word & 0xff00_0010 == 0x5400_0000
                && delta < 0
                && i.wrapping_add_signed(delta as isize) == 1
        });
        code.first() == Some(&0x9e6703ee) && back_edge && code.contains(&0x9e6601c9)
    };
    let prefix = [0x66, 0x89, 0x4c, 0x24, 24]; // mov [rsp+24],cx
    for control in [false, true] {
        assert!(emits(&prefix, &[], control));
        assert!(!emits(&prefix, &[0xff, 0xcc], control)); // DEC ESP
        assert!(!emits(&prefix, &[0xd9, 0xe8], control)); // FLD1
        assert!(!emits(&prefix, &[0x66, 0x44, 0x0f, 0x28, 0xf0], control)); // MOVAPD XMM14,XMM0
        assert!(!emits(&[0xd9, 0x6c, 0x24, 32], &[], control)); // another FLDCW
    }
}

// A misaligned stack must enter the ordinary translation at the first
// guest instruction. A private loop that discards its key can re-enter
// through a second guard, but both branches must have the same target.
fn check_stack_guard(code: &[u32], map: &[(u32, u64, u8)], ip: u64, expected: usize) {
    let mut guards = 0;
    let mut target = None;
    for (i, pair) in code.windows(2).enumerate() {
        if pair[0] != 0xd34009e9 {
            // ubfx x9,x15,#0,#3
            continue;
        }
        assert_eq!(pair[1] & 0xff00_001f, 0x3500_0009); // cbnz w9
        let delta = ((pair[1] << 8) as i32) >> 13;
        assert!(delta > 0);
        let offset = (i as u32 + 1 + delta as u32) * 4;
        assert!(
            map.iter()
                .any(|&(at, guest, _)| at == offset && guest == ip)
        );
        assert_eq!(*target.get_or_insert(offset), offset);
        guards += 1;
    }
    assert_eq!(guards, expected);
}

// Read the actual instruction and fault map together. A fault at the
// second load has only the first operand, even if x7 still contains
// unrelated data. A store sees both operands before the stack pop.
#[test]
fn window_fault_recipes() {
    use super::{
        GuestState, SQUARE, WINDOW, capture_x87_fault, hex_x87_step, recover_x87,
        recover_x87_location,
    };
    use crate::{CharmConfig, v2::compile_block};
    for (square, mul, control, repeat, grid) in [
        (false, false, false, true, false),
        (true, false, false, true, false),
        (false, true, false, true, false),
        (false, false, true, false, false),
        (false, false, false, false, false),
        (false, false, true, true, true),
        (false, false, false, true, true),
    ] {
        let mut bytes = std::vec![
            0xdd,
            4,
            0x24,
            0xdd,
            0x44,
            0x24,
            16,
            0xde,
            if mul { 0xc9 } else { 0xc1 }
        ];
        if control {
            bytes.splice(..0, [0xd9, 0x6c, 0x24, 24]); // fldcw [rsp+24]
        }
        let mut load = 0x400000 + if control { 4 } else { 0 };
        if grid {
            bytes.splice(..0, [0x66, 0x89, 0x4c, 0x24, 24]);
            load += 5;
        }
        if square {
            bytes.extend([0xd9, 0xc0, 0xde, 0xc9, 0xd9, 0xfa]);
        }
        let store = 0x400000 + bytes.len() as u64;
        bytes.extend([0xdd, 0x5c, 0x24, 8]);
        if repeat {
            bytes.extend([0xff, 0xc8, 0x75]);
            bytes.push((-(bytes.len() as isize) - 1) as u8);
        }
        let block = compile_block(
            0x400000,
            &bytes,
            CharmConfig {
                escape_tso: true,
                ..Default::default()
            },
            true,
        );
        check_stack_guard(
            &block.code,
            &block.insn_map,
            load - if control { 4 } else { 0 },
            1 + usize::from(repeat && !grid),
        );
        let mut counts = [0; 2];
        for &(offset, recipe) in &block.flag_recipes {
            let insn = block.code[offset as usize / 4];
            let &(_, ip, _) = block.insn_map.iter().find(|p| p.0 == offset).unwrap();
            let initial = GuestState {
                fpu_cw: if control { 0x7f } else { 0x37f },
                fpu_sw: if control { 0x20 } else { 0 },
                ..GuestState::default()
            };
            let mut s = initial.clone();
            let x = if ip == store { 1.25f64.to_bits() } else { 0 };
            let y = 0.1f64.to_bits();
            capture_x87_fault(&mut s, recipe, insn ^ 1, x, y);
            assert_eq!(s.x87_fault, 0);
            capture_x87_fault(&mut s, recipe, insn, x, y);
            assert_ne!(s.x87_fault, 0);
            recover_x87_location(&mut s, ip, 0x8000);
            recover_x87(&mut s);
            assert_eq!(s.x87_fault, 0);
            assert_eq!(s.x87_result, [0, 0]);
            assert_eq!(s.x87_replay, 0);
            let info = (s.x87_ip, s.x87_dp, s.x87_info & 0x7ff);
            let mut expected = initial;
            if ip == store {
                counts[1] += 1;
                assert_eq!(
                    info,
                    (
                        store - 2,
                        0x8010,
                        if square {
                            0x1fa
                        } else if mul {
                            0x6c9
                        } else {
                            0x6c1
                        }
                    )
                );
                let kind = if square {
                    SQUARE
                } else if mul {
                    super::MUL
                } else {
                    0
                };
                hex_x87_step(&mut expected, WINDOW | u32::from(kind), x, y);
            } else {
                counts[0] += 1;
                assert_eq!(ip, load + 3);
                assert_eq!(info, (load, 0x8000, 0x504));
                hex_x87_step(&mut expected, super::LOAD_DOUBLE, x, 0);
            }
            assert_eq!(
                (s.x87_st, s.x87_se, s.fpu_sw, s.fpu_tw),
                (
                    expected.x87_st,
                    expected.x87_se,
                    expected.fpu_sw,
                    expected.fpu_tw
                )
            );
        }
        assert_eq!(
            counts,
            if grid {
                [if control { 5 } else { 4 }, 4]
            } else if square {
                [3, 2]
            } else if mul {
                [4, 2]
            } else if !repeat && !control {
                [3, 3]
            } else {
                [4, 3]
            }
        );
    }
}

// Compare a second, independently chosen input at the same exponent.
// Snapshot native state immediately before FSTP as well as after it.
// The first snapshot is the state needed if the guest store faults.
#[test]
fn repeat_add_translation() {
    check_repeat::<false>();
}

#[test]
fn repeat_square_translation() {
    check_repeat::<true>();
}

fn check_repeat<const SQ: bool>() {
    use super::{
        GuestState, REPEAT_ADD, REPEAT_EVEN, REPEAT_GRID, REPEAT_IDENTICAL, REPEAT_TRANSLATE,
        SQUARE, WINDOW, hex_x87_step, recover_x87,
    };
    let mut seed = 0x34b8_cad9_0417_c825u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let fraction = (1u64 << 52) - 1;
    let mut counts = [0usize; 5];
    let kind = if SQ { SQUARE } else { 0 };
    for pc in [0x7fu16, 0x27f, 0x37f, 0x17f] {
        for rc in 0..4 {
            let cw = pc | (rc << 10);
            for j in 0..8192 {
                let e = match j % 16 {
                    0 => 1,
                    1 => 2046,
                    2 => 53,
                    _ => random() % 2046 + 1,
                };
                let x = e << 52 | random() & (fraction | 1 << 63);
                let gap = match j % 7 {
                    0 | 1 => 52,
                    2 => 53,
                    3 => 59,
                    _ => random() % 60,
                };
                let m = if j % 7 < 2 {
                    1 << 51
                } else {
                    random() & fraction
                };
                let y = (random() & (1 << 63)) | e.saturating_sub(gap) << 52 | m;
                let (x, y) = if SQ && j % 4 == 0 {
                    (
                        x & (i64::MAX as u64) & !((1 << 40) - 1),
                        e.saturating_sub(4) << 52 | (m >> 40) << 40,
                    )
                } else if SQ {
                    (x & i64::MAX as u64, y & i64::MAX as u64)
                } else {
                    (x, y)
                };
                let mut s = GuestState {
                    fpu_cw: cw,
                    ..GuestState::default()
                };
                hex_x87_step(&mut s, WINDOW | u32::from(REPEAT_ADD | kind), x, y);
                let [result, flags] = s.x87_result;
                let proof = flags & 0xffff;
                let next = match proof {
                    0 => continue,
                    REPEAT_IDENTICAL => x,
                    REPEAT_TRANSLATE => (x & !fraction) | (random() & fraction),
                    REPEAT_EVEN => (x & (!fraction | 1)) | (random() & (fraction - 1)),
                    REPEAT_GRID => x ^ (random() & fraction & !((1 << 27) - 1)),
                    _ => unreachable!(),
                };
                let delta = next.wrapping_sub(x);
                let expected = result.wrapping_add(delta);
                if proof != REPEAT_IDENTICAL
                    && ((expected ^ next) >> 52 != 0 || expected & fraction == 0)
                {
                    continue;
                }
                counts[proof as usize] += 1;
                let mut save = Save([0; 512]);
                let mut live = Save([0; 512]);
                let src = [x, y, next];
                let mut output = 0u64;
                let sw: u16;
                unsafe {
                    asm!("fxsave64 [{save}]","fninit","fldcw [{cw}]",
                        "fld qword ptr [{src}]","fld qword ptr [{src}+8]","faddp",
                        ".if {square}", "fld st(0)", "fmulp", "fsqrt", ".endif",
                        "fstp qword ptr [{out}]",
                        "fld qword ptr [{src}+16]","fld qword ptr [{src}+8]","faddp",
                        ".if {square}", "fld st(0)", "fmulp", "fsqrt", ".endif",
                        "fxsave64 [{live}]","fstp qword ptr [{out}]","fnstsw ax","fxrstor64 [{save}]",
                        save=in(reg) save.0.as_mut_ptr(),live=in(reg) live.0.as_mut_ptr(),
                        cw=in(reg) &cw,src=in(reg) src.as_ptr(),out=in(reg) &mut output,
                        square=const SQ as u8, out("ax") sw,options(nostack));
                }
                let mant = u64::from_le_bytes(live.0[32..40].try_into().unwrap());
                let se = u16::from_le_bytes(live.0[40..42].try_into().unwrap());
                let before = u16::from_le_bytes(live.0[2..4].try_into().unwrap());
                assert_eq!(
                    (expected, (flags >> 16) as u16),
                    (output, sw),
                    "cw={cw:x} proof={proof} x={x:x} y={y:x} next={next:x} result={result:x} reg={:x}",
                    s.x87_se[7]
                );
                s.x87_st[7] = s.x87_st[7].wrapping_add(delta << 11);
                assert_eq!((s.x87_st[7], s.x87_se[7]), (mant, se));
                if SQ {
                    let stale = u64::from_le_bytes(live.0[144..152].try_into().unwrap());
                    let stale_se = u16::from_le_bytes(live.0[152..154].try_into().unwrap());
                    assert_eq!((mant, se), (stale, stale_se));
                    assert_eq!(
                        (s.x87_st[6].wrapping_add(delta << 11), s.x87_se[6]),
                        (stale, stale_se)
                    );
                }
                s.x87_replay = kind;
                s.fpu_sw = (flags >> 16) as u16;
                s.fpu_tw = (flags >> 32) as u16;
                s.x87_result = [next, y];
                recover_x87(&mut s);
                assert_eq!((s.x87_st[7], s.x87_se[7], s.fpu_sw), (mant, se, before));
            }
        }
    }
    std::eprintln!("repeated addition square={SQ} hits {counts:?}");
    assert!(counts[1..4].iter().all(|&n| n > 100));
    assert_eq!(counts[4] > 100, SQ);
}

// A different seed from the coefficient fit, the short translated fixture
// and the common transcendental profile. Include non-trivial multipliers
// as well as exact powers of two that expose the intermediate directly.
#[test]
fn logarithm_holdout() {
    check_log(false, 0x2674_cc09_31bd_87ae);
}

// Each adjacent working coefficient on either side of the fitted
// logarithm changes at least one of these native FYL2X results.
#[test]
fn logarithm_coefficients() {
    use iced_x86::Mnemonic::Fyl2x;
    let cw = 0xf7f;
    for (a, b) in [
        (0xa9772e68718916af, 0xd2cad095e12c3c8a),
        (0xac4bd71f59895fa8, 0xea955668fb83aea5),
        (0xb33163c9e84206ce, 0xa2dae150ebe8d7b0),
        (0xb47c1a73e2b2128b, 0xde3a01678fd1cf0a),
        (0xb2d6a983a64cdfcc, 0x98647a2843e5d021),
        (0xacdf8288ae97cba8, 0xcd738109e07b2e16),
        (0xaeb210558d160821, 0xe22d405236fa1767),
        (0xb4ddde221ff0fe23, 0xcf40e0255b806f5f),
        (0xa643152b59a08a76, 0xa208bab1463b7d62),
        (0xb1921417e43be07c, 0xb1de826c25b7eb99),
    ] {
        let (x, y) = (Ext(a, 0x3fff), Ext(b, 0x3fff));
        let (want, sw) = native_registers(cw, Fyl2x, x, y);
        let mut mode = Mode::new(cw);
        let got = mode.ylog(x, y, false);
        assert_eq!((got, mode.flags | 0x3800), (want[0], sw), "{a:x} {b:x}");
        std::eprintln!(
            "COEFF {a:016x},{b:016x},{:04x}{:016x},{sw:04x}",
            got.1,
            got.0
        );
    }
}

// Independent stream with extra samples near the reduction boundaries.
#[test]
fn logarithm_boundaries() {
    check_log(true, 0x3de4_ff09_21c0_1baa);
}

// The observed reduction boundaries lie outside the architectural
// input interval. Exercise both sides with adjacent and wider offsets.
#[test]
fn logarithm_reduction() {
    use iced_x86::Mnemonic::Fyl2xp1;
    let mut seed = 0x5921_d295_1c47_9c53u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for (edge, exponent) in [
        (0xcccc_cccc_cccc_ccccu64, 0xbffd),
        (0xaaaa_aaaa_aaaa_aaaa, 0x3ffe),
    ] {
        for i in 0usize..262144 {
            let offset = match i % 3 {
                0 => (random() & 255) as i64 - 128,
                1 => random() as i32 as i64,
                _ => (random() >> 5) as i64 - (1 << 58),
            };
            let x = Ext(edge.wrapping_add_signed(offset), exponent);
            let y = Ext(
                random() | J,
                (0x3fb7 + (random() % 145) as u16) | ((i as u16 & 4) << 13),
            );
            let cw = [0x7f, 0x27f, 0x37f][i / 8 % 3] | ((i as u16 & 3) << 10);
            let (want, sw) = native_registers(cw, Fyl2xp1, x, y);
            let mut mode = Mode::new(cw);
            let got = mode.ylog(x, y, true);
            assert_eq!(
                (got, mode.flags | 0x3800),
                (want[0], sw),
                "{x:x?} {y:x?} {cw:x}"
            );
        }
    }
}

fn check_log(wide: bool, mut seed: u64) {
    use iced_x86::Mnemonic::{Fyl2x, Fyl2xp1};
    let count = if wide { 262144 } else { 32768 };
    let bands = if wide { 5 } else { 3 };
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let rank = |x: Ext| (((x.1 & 0x7fff).saturating_sub(1) as u128) << 63) + u128::from(x.0);
    for op in [Fyl2x, Fyl2xp1] {
        let plus = op == Fyl2xp1;
        for band in 0..bands {
            let (mut mismatch, mut values, mut c1, mut status, mut max) = (0, 0, 0, 0, 0);
            for i in 0..count {
                let sx = ((random() >> 48) as u16) & 0x8000;
                let raw = random();
                let x = match (plus, band) {
                    (false, 0) => Ext(raw | J, 0x3ffe + (random() & 1) as u16),
                    (false, 1) => Ext(raw | J, 1 + (random() % 0x7ffe) as u16),
                    // Both sides of sqrt(2) and 1/sqrt(2), then 1.
                    (false, 2) if wide => Ext(
                        0xb504_f333_f9de_6484 + (raw & 0x1fffff) - 0x100000,
                        0x3ffe + (random() & 1) as u16,
                    ),
                    (false, 3) => Ext(
                        if i % 2 == 0 {
                            J + (raw & 0x1fffff)
                        } else {
                            u64::MAX - (raw & 0x1fffff)
                        },
                        0x3fff - (i % 2) as u16,
                    ),
                    (false, _) => Ext((raw & !J) | 1, 0),
                    // Bound both signs to the architectural interval.
                    (true, 0) => Ext(raw | J, sx | (0x3ffc - (random() % 6) as u16)),
                    (true, 1) => Ext(raw | J, sx | (1 + (random() % 0x3ff6) as u16)),
                    (true, 2) if wide => Ext(0xd413_cccf_e779_9211 - (raw & 0x1fffff), 0x3ffd),
                    (true, 3) => Ext(0x95f6_1998_0c43_36f7 - (raw & 0x1fffff), 0xbffd),
                    _ => Ext((raw & !J) | 1, sx),
                };
                let y = Ext(
                    if i % 5 == 0 { J } else { random() | J },
                    ((random() >> 48) as u16 & 0x8000) | (0x3fb7 + (random() % 145) as u16),
                );
                let cw = [0x7f, 0x27f, 0x37f][(i / 4) % 3] | ((i as u16 & 3) << 10);
                let (want, sw) = native_registers(cw, op, x, y);
                let mut m = Mode::new(cw);
                let got = m.ylog(x, y, plus);
                let distance = if got.sign() == want[0].sign() {
                    rank(got).abs_diff(rank(want[0]))
                } else {
                    u128::MAX
                };
                let flags = sw ^ (m.flags | 0x3800);
                if (distance > 1 || flags & !C1 != 0) && status < 3 {
                    std::eprintln!(
                        "{op:?} band={band} cw={cw:x} x={x:x?} y={y:x?} got={got:x?} {:x} want={:x?} {sw:x}",
                        m.flags,
                        want[0]
                    );
                }
                mismatch += usize::from(distance != 0 || flags != 0);
                values += usize::from(distance != 0);
                c1 += usize::from(flags & C1 != 0);
                status += usize::from(flags & !C1 != 0);
                max = max.max(distance);
            }
            std::eprintln!("LOG {op:?},{band},{count},{mismatch},{values},{c1},{status},{max}");
            assert_eq!(mismatch, 0, "{op:?} band {band} differs from native");
        }
    }
}

#[test]
fn tiny_exp_holdout() {
    check_exp(true);
}

#[test]
fn polynomial_exp_holdout() {
    check_exp(false);
}

fn check_exp(tiny: bool) {
    const BIAS: i32 = 16383;
    use iced_x86::Mnemonic::F2xm1;
    let mut seed = if tiny {
        0x4c9e1a6fd904b7a3u64
    } else {
        0xa743fd15e93b7821
    };
    let mut mismatches = 0;
    for pc in [0x7f, 0x27f, 0x37f] {
        for j in 0..65536u32 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let band = (j >> 3) & 7;
            let exponent = if tiny {
                match band {
                    0 => 0,
                    1 => 1,
                    2 => BIAS - 34,
                    3 => BIAS - 35,
                    4 => BIAS - 67,
                    5 => BIAS - 68,
                    _ => 1 + (seed >> 40) as i32 % (BIAS - 34),
                }
            } else {
                BIAS - match band {
                    0..=3 => 1,
                    4 => 2,
                    5 => 33,
                    _ => 1 + (seed >> 40) as i32 % 33,
                }
            };
            let mant = if exponent == 0 {
                seed & !J
            } else if !tiny && band == 0 {
                // Adjacent binary80 inputs just inside the two endpoints.
                u64::MAX - (seed & 0xfffff)
            } else {
                seed | J
            };
            let x = Ext(mant, exponent as u16 | ((j as u16 & 4) << 13));
            let cw = pc | (j as u16 & 3) << 10;
            let (want, sw) = native_registers(cw, F2xm1, x, x);
            let mut mode = Mode::new(cw);
            let got = mode.exp2m1(x);
            if got != want[0] || (mode.flags | 0x3800) != sw {
                mismatches += 1;
                if mismatches <= 8 {
                    std::eprintln!(
                        "EXP {cw:x} {x:x?} got {got:x?} {:x} vs {:x?} {sw:x}",
                        mode.flags,
                        want[0]
                    );
                }
            }
        }
    }
    assert_eq!(mismatches, 0);
}

#[test]
fn tangent_holdout() {
    check_trig(iced_x86::Mnemonic::Fptan, 0x663cd082758360c3);
}

#[test]
fn sincos_holdout() {
    use iced_x86::Mnemonic::*;
    for op in [Fsin, Fcos, Fsincos] {
        check_trig(op, 0xb43fe883cdf80c67);
    }
}

fn check_trig(op: iced_x86::Mnemonic, mut seed: u64) {
    for pc in [0x7f, 0x27f, 0x37f] {
        for i in 0..65536u32 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let sign = ((i & 4) << 13) as u16;
            let (m, e) = match (i >> 3) & 7 {
                0 => (seed | J, 0x3ffe),
                1 => (seed | J, 0x3fff + (seed % 63) as u16),
                2 => (seed | J, 0x3ffe - (seed % 36) as u16),
                3 => (seed | J, 0x3fff - 34 - (seed & 1) as u16),
                4 => (seed & !J, 0),
                // Neighbours on both sides of pi/4, pi/2 and pi.
                k => (
                    0xc90f_daa2_2168_c235 + (i >> 6) as u64 - 512,
                    0x3ffe + (k - 5) as u16,
                ),
            };
            let x = Ext(m, e | sign);
            let cw = pc | ((i as u16 & 3) << 10);
            let (want, sw) = native_registers(cw, op, x, x);
            let mut mode = Mode::new(cw);
            let (value, pushed) = mode.trig(op, x).unwrap();
            let top = if pushed.is_some() { 0x3000 } else { 0x3800 };
            assert_eq!(
                pushed.unwrap_or(value),
                want[0],
                "{op:?} cw={cw:x} x={x:x?}"
            );
            if pushed.is_some() {
                assert_eq!(value, want[1], "{op:?} cw={cw:x} x={x:x?}");
            }
            assert_eq!(mode.flags | top, sw, "{op:?} cw={cw:x} x={x:x?}");
        }
    }
}

// Use the same input and CW schedule as hex-omen/atan-rounding.c.
#[test]
fn angle_holdout() {
    check_angles(false, 0x37cb_59ed_0b94_f7cf);
}

#[test]
fn angle_boundaries() {
    check_angles(true, 0x9956_7f4a_f6ea_8549);
}

fn check_angles(boundaries: bool, mut seed: u64) {
    use iced_x86::Mnemonic::Fpatan;
    let mut rand = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for band in 0..8 {
        let mut errors = 0;
        let mut bits = 0;
        let mut c1 = 0;
        let mut sign = 0;
        let mut outside = 0;
        let mut other = 0;
        for i in 0usize..131072 {
            let mx = rand() | J;
            let my = rand() | J;
            let sx = ((i & 4) << 13) as u16;
            let sy = ((i & 8) << 12) as u16;
            let (x, y) = if boundaries {
                let delta = my & 0x1fff;
                let (u, e, v, f) = match band {
                    0 => (
                        mx,
                        0x3fff,
                        mx.wrapping_add(delta).wrapping_sub(4096) | J,
                        0x3fff,
                    ),
                    1 => (J + delta, 0x3fff, u64::MAX - (mx & 0x1fff), 0x3ffe),
                    2 => (J, 0x3fff, my, 0x3ffe),
                    3 => (mx, 0x3fff, my, 0x3fda + (delta % 6) as u16),
                    4 => (mx, 0x3fff, my, 1),
                    5 => (mx, 0x403d + (delta % 5) as u16, my, 1),
                    6 => (mx, 0x7ffe, my, 0x3fff),
                    _ => (mx, 1, (my & !J) | 1, 0),
                };
                if i & 16 == 0 {
                    (Ext(u, e | sx), Ext(v, f | sy))
                } else {
                    (Ext(v, f | sx), Ext(u, e | sy))
                }
            } else {
                let (a, b) = match band {
                    0 => (0x3fff, 0x3fff),
                    1 => (0x3fff, 0x3ff8 + (rand() % 15) as u16),
                    2 => (0x3fff, 0x3fb7 + (rand() % 145) as u16),
                    3 => (1 + (rand() % 32766) as u16, 1 + (rand() % 32766) as u16),
                    4 => (0, 0),
                    5 => (0x3fff, 0),
                    6 => (0, 0x3fff),
                    _ => (0x3fff, 0x3fff),
                };
                let x = Ext(if a == 0 { mx & !J } else { mx }, a | sx);
                let y = Ext(
                    if b == 0 {
                        my & !J
                    } else if band == 7 {
                        mx.wrapping_add((i >> 4) as u64).wrapping_sub(4096) | J
                    } else {
                        my
                    },
                    b | sy,
                );
                (x, y)
            };
            let cw = [0x7f, 0x27f, 0x37f][i / 16 % 3] | ((i as u16 & 3) << 10);
            let (want, sw) = native_registers(cw, Fpatan, x, y);
            let mut mode = Mode::new(cw);
            let got = mode.atan2(x, y);
            let flags = (mode.flags | 0x3800) ^ sw;
            let rank =
                |x: Ext| (((x.1 & 0x7fff).saturating_sub(1) as u128) << 63) + u128::from(x.0);
            let diff = rank(got).abs_diff(rank(want[0]));
            if got != want[0] || flags != 0 {
                if errors < 2 {
                    std::eprintln!(
                        "bad {band} {x:x?} {y:x?} {cw:x} {got:x?} {:x} {:x?} {sw:x}",
                        mode.flags,
                        want[0]
                    );
                }
                errors += 1;
                bits += usize::from(diff > 0);
                c1 += usize::from(flags & C1 != 0);
                sign += usize::from(got.sign() != want[0].sign());
                other += usize::from(flags & !C1 != 0);
                outside += usize::from(diff > 1);
            }
        }
        std::eprintln!("ATAN {band},131072,{errors},{bits},{c1},{sign},{other},{outside}");
        assert_eq!(errors, 0, "FPATAN band {band}");
    }
}

// These six positive ratios distinguish one-step changes in all 15
// fitted coefficients under the rounding model in check-x87-atan.py.
#[test]
fn angle_coefficients() {
    use iced_x86::Mnemonic::Fpatan;
    let x = Ext(J, 0x3fff);
    for raw in [
        0xf037_a73e_b8e1_60de,
        0xed18_a28c_5ef2_31f2,
        0xa17f_a523_2075_9475,
        0xff4b_1d65_af49_5b32,
        0xf9f3_da2b_0902_ef81,
        0xe74b_d634_5751_aad8,
    ] {
        let y = Ext(raw, 0x3ffe);
        for cw in [0x37f, 0x77f] {
            let (want, sw) = native_registers(cw, Fpatan, x, y);
            let mut mode = Mode::new(cw);
            let got = mode.atan2(x, y);
            assert_eq!((got, mode.flags | 0x3800), (want[0], sw), "{raw:x} {cw:x}");
            std::eprintln!(
                "ANGLE {raw:016x},{cw:04x},{:04x}{:016x},{sw:04x}",
                want[0].1,
                want[0].0
            );
        }
    }
}

#[test]
fn memory_window_fault_recipes() {
    use super::{GuestState, capture_x87_fault, recover_x87, recover_x87_location, step};
    use crate::{CharmConfig, v2::compile_block};
    use iced_x86::Mnemonic::*;
    for (modrm, op) in [
        (0x44, Fadd),
        (0x64, Fsub),
        (0x4c, Fmul),
        (0x74, Fdiv),
        (0, Fsqrt),
    ] {
        let mut code = std::vec![0xdd, 4, 0x24];
        if op == Fsqrt {
            code.extend([0xd9, 0xfa]);
        } else {
            code.extend([0xdc, modrm, 0x24, 16]);
        }
        let store = 0x400000 + code.len() as u64;
        code.extend([0xdd, 0x5c, 0x24, 8]);
        let block = compile_block(
            0x400000,
            &code,
            CharmConfig {
                escape_tso: true,
                ..Default::default()
            },
            true,
        );
        check_stack_guard(&block.code, &block.insn_map, 0x400000, 1);
        let mut count = 0;
        for &(offset, recipe) in &block.flag_recipes {
            let insn = block.code[offset as usize / 4];
            let &(_, ip, _) = block.insn_map.iter().find(|p| p.0 == offset).unwrap();
            let mut actual = GuestState {
                fpu_sw: PE,
                ..GuestState::default()
            };
            actual.x87_st[6] = 0xabba;
            let mut expected = actual.clone();
            let x = if ip == store { 1.25f64.to_bits() } else { 0 };
            let y = 0.1f64.to_bits();
            capture_x87_fault(&mut actual, recipe, insn ^ 1, x, y);
            assert_eq!(actual.x87_fault, 0);
            capture_x87_fault(&mut actual, recipe, insn, x, y);
            recover_x87_location(&mut actual, ip, 0x8000);
            recover_x87(&mut actual);
            step(&mut expected, super::LOAD_DOUBLE, x, 0);
            let (previous, addr, fop) = if ip == store {
                let width = if op == Fsqrt { 0 } else { 64 << 24 };
                step(&mut expected, op as u32 | width, y, 0);
                if op == Fsqrt {
                    (0x400003, 0x8000, 0x1fa)
                } else {
                    (0x400003, 0x8010, 0x400 | u64::from(modrm))
                }
            } else {
                assert_eq!(ip, 0x400003);
                (0x400000, 0x8000, 0x504)
            };
            expected.x87_ip = previous;
            expected.x87_dp = addr;
            expected.x87_info = (0x2b << 32) | (0x33 << 16) | fop;
            assert_eq!(actual, expected, "{op:?} {ip:x}");
            count += 1;
        }
        assert_eq!(count, if op == Fsqrt { 1 } else { 2 });
    }
}
#[test]
fn control_change_keeps_replay_available() {
    // OR leaves the integer flags live across MOV and FLDCW. The next
    // pair of x87 loads must still have a free fault recipe for x6.
    use crate::{CharmConfig, v2::compile_block};
    let bytes = [
        0x89, 0xc1, 0x83, 0xe1, 0x01, 0xc1, 0xe1, 0x09, 0x83, 0xc9, 0x7f, 0x66, 0x89, 0x4c, 0x24,
        0x06, 0xd9, 0x6c, 0x24, 0x06, 0xdd, 0x44, 0x24, 0x08, 0xdd, 0x44, 0x24, 0x18, 0xde, 0xc1,
        0xdd, 0x5c, 0x24, 0x10, 0xf2, 0x0f, 0x10, 0x44, 0x24, 0x10, 0xf2, 0x0f, 0x11, 0x44, 0x24,
        8, 0xff, 0xc0, 0x3d, 0xa0, 0x86, 1, 0, 0x75, 0xc9,
    ];
    for dead_flags in [true, false] {
        let b = compile_block(
            0x400000,
            &bytes,
            CharmConfig {
                escape_tso: true,
                dead_flags,
                ..Default::default()
            },
            true,
        );
        assert!(
            b.flag_recipes
                .iter()
                .any(|&(off, recipe)| recipe.lhs_reg == hex_state::SCRATCH_T0
                    && (b.code[off as usize / 4] & 0xffc0_03ff) == 0xf940_01e7)
        );
    }
}

#[test]
fn live_add_entry() {
    use crate::{CharmConfig, v2::compile_block};
    let edge = |operand, count, escape_tso| {
        let bytes = [0xdc, operand, 0x24, 48, 0xff, count, 0x75, 0xf8];
        let b = compile_block(
            0x400000,
            &bytes,
            CharmConfig {
                escape_tso,
                ..Default::default()
            },
            true,
        );
        b.code.iter().enumerate().any(|(i, &word)| {
            if word & 0xff00_0010 != 0x5400_0000 {
                return false;
            }
            let delta = ((word << 8) as i32) >> 13;
            let target = i.wrapping_add_signed(delta as isize);
            delta < 0
                && b.code.get(target) == Some(&0x9e66_01c9)
                && b.code
                    .get(target + 1)
                    .is_some_and(|w| w & 0xff00_001f == 0xb400_0009)
        })
    };
    assert!(edge(0x44, 0xc8, true));
    assert!(edge(0x44, 0xc0, true));
    assert!(!edge(0x44, 0xcc, true));
    assert!(!edge(0x44, 0xc8, false));
    assert!(!edge(0x04, 0xc8, true));

    // An unmasked denormal must never turn a suppressed operation's
    // bit 63 into a valid key for a subsequent negative zero.
    let mut state = super::GuestState {
        fpu_cw: 0x37d,
        ..Default::default()
    };
    super::step(&mut state, super::LOAD_DOUBLE, 1f64.to_bits(), 0);
    super::live_add(&mut state, 1);
    assert_ne!(state.fpu_sw & 0x80, 0);
    assert_eq!(state.x87_result, [0, 0]);
}

#[test]
fn no_wait_controls_leave_deferred_integer_flags_alone() {
    use crate::{CharmConfig, v2::compile_block};
    use iced_x86::Decoder;
    for bytes in [[0xdf, 0xe0], [0xdb, 0xe2], [0xdd, 0x3e], [0xd9, 0x3e]] {
        let op = Decoder::new(64, &bytes, 0).decode().mnemonic();
        assert!(super::handles(op));
        assert!(!super::waits(op));
        assert!(!super::records(op));
        for trace_fusion in [false, true] {
            let block = compile_block(
                0x400000,
                &bytes,
                CharmConfig {
                    trace_fusion,
                    ..Default::default()
                },
                true,
            );
            assert_eq!(block.guest_len, 2);
            assert!(!block.code.contains(&0xd63f0140)); // no BLR x10
        }
    }
}

#[test]
fn split_access_probes() {
    use crate::{
        CharmConfig,
        v2::{compile_block, x87_store_probe},
    };
    for (bytes, count) in [
        (&[0xdb, 0x3e][..], 2),         // FSTP m80
        (&[0xdf, 0x36], 2),             // FBSTP
        (&[0xd9, 0x3e], 2),             // FNSTCW
        (&[0xdd, 0x3e], 2),             // FNSTSW
        (&[0xd9, 0x36], 2),             // FNSTENV
        (&[0x66, 0xdd, 0x36], 2),       // FNSAVE m94
        (&[0x48, 0x0f, 0xae, 0x06], 1), // FXSAVE64
        (&[0x48, 0x0f, 0xae, 0x0e], 0), // FXRSTOR64
        (&[0xdd, 0x26], 0),             // FRSTOR
        (&[0xdd, 0x1e], 2),             // FSTP m64
        (&[0xdf, 0x16], 2),             // FIST m16
        (&[0xdb, 0x0e], 2),             // FISTTP m32
    ] {
        for has_lse in [true, false] {
            let block = compile_block(
                0x400000,
                bytes,
                CharmConfig {
                    has_lse,
                    ..Default::default()
                },
                true,
            );
            let mut exclusive = 0;
            let mut atomic = 0;
            for (idx, &word) in block.code.iter().enumerate() {
                if x87_store_probe(word) {
                    exclusive += 1;
                    assert!(!x87_store_probe(word ^ 1));
                    assert_eq!(block.code[idx + 1], 0x08067c0a | (word & 0x3e0));
                    assert_eq!(block.code[idx + 2], 0x35ffffc6); // cbnz w6,ldxrb
                }
                if word & !0x3e0 == 0x383f001f {
                    atomic += 1;
                }
            }
            assert_eq!(
                (atomic, exclusive),
                if has_lse { (count, 0) } else { (0, count) },
                "{bytes:x?}"
            );
        }
    }
}
// Check the translator against the decoder, independently of native
// execution. Displacements and the SIB byte merely complete each opcode.
#[test]
fn escape_opcodes() {
    escape_sweep(true);
}

#[test]
fn single_block_escape_opcodes() {
    use crate::{CharmConfig, v2::compile_block};
    escape_sweep(false);
    let bytes = [
        0x48, 0x0f, 0xae, 0x00, // FXSAVE64
        0x48, 0x0f, 0xae, 0x08, // FXRSTOR64
        0x0f, 0xfc, 0xc1, // PADDB MM0, MM1
        0x0f, 0x77, // EMMS
    ];
    for trace_fusion in [false, true] {
        let block = compile_block(
            0x400000,
            &bytes,
            CharmConfig {
                trace_fusion,
                max_trace_blocks: 1,
                ..Default::default()
            },
            true,
        );
        assert_eq!(block.unimplemented_rip, None);
        assert_eq!(block.guest_len, bytes.len());
    }
}

fn escape_sweep(trace_fusion: bool) {
    use crate::{CharmConfig, v2::compile_block};
    use iced_x86::Decoder;
    let mut accepted = 0;
    let mut rejected = 0;
    for prefix in [
        &[][..],
        &[0x66],
        &[0x67],
        &[0x48],
        &[0x41],
        &[0x64],
        &[0x65],
        &[0x66, 0x67],
        &[0xf2],
        &[0xf3],
        &[0x2e],
        &[0xf0],
    ] {
        for op in 0xd8..=0xdf {
            for modrm in 0..=255u8 {
                let bytes = [prefix, &[op, modrm, 0x24, 0, 0, 0, 0, 0]].concat();
                let i = Decoder::with_ip(64, &bytes, 0x400000, 0).decode();
                let block = compile_block(
                    i.ip(),
                    &bytes[..i.len()],
                    CharmConfig {
                        trace_fusion,
                        escape_tso: true,
                        ..Default::default()
                    },
                    true,
                );
                if i.is_invalid() {
                    assert!(
                        block.unimplemented_rip.is_some(),
                        "{:02x?}",
                        &bytes[..i.len()]
                    );
                    rejected += 1;
                } else {
                    assert_eq!(
                        block.unimplemented_rip,
                        None,
                        "{:02x?} {:?}",
                        &bytes[..i.len()],
                        i.code()
                    );
                    assert_eq!(block.guest_len, i.len());
                    accepted += 1;
                }
            }
        }
    }
    std::eprintln!("x87 decoder sweep: {accepted} accepted, {rejected} invalid");
}

#[test]
fn remainder_scale_extract() {
    use iced_x86::Mnemonic::*;
    let mut seed = 0x694a_a578_6795_c65du64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let edge = [
        Ext(0, 0),
        Ext(0, 32768),
        Ext(1, 0),
        Ext(J - 1, 0),
        Ext(J, 0),
        Ext(J, 1),
        Ext(u64::MAX, 32766),
        Ext(J, 0x7fff),
        Ext(J, 0xffff),
        Ext(J + 1, 0x7fff),
        INDEF,
        Ext(1, 1),
        Ext(J, 16383),
        Ext(J, 16319),
        Ext(J, 16320),
        Ext(J + 1, 16383),
        Ext::int(-1),
        Ext::int(3),
        Ext::int(7),
        Ext::int(-66),
        Ext::int(16384),
        Ext::int(-32768),
    ];
    let mut errs = [0; 4];
    for pc in [0, 2, 3, 1] {
        for rc in 0..4 {
            let cw = 0x7f | pc << 8 | rc << 10;
            for i in 0..4096 {
                let (a, b) = if i < edge.len() * edge.len() {
                    (edge[i / edge.len()], edge[i % edge.len()])
                } else {
                    let mut operand = || {
                        Ext(
                            random() | J,
                            if i % 2 == 0 {
                                16383 + (random() % 159) as u16 - 79 | (random() as u16 & 0x8000)
                            } else {
                                random() as u16
                            },
                        )
                    };
                    (operand(), operand())
                };
                for (n, op) in [Fprem, Fprem1, Fscale, Fxtract].into_iter().enumerate() {
                    let mut f = Mode::new(cw);
                    let (got, bits) = match op {
                        Fscale => ([f.scale(a, b), b], 0),
                        Fxtract => {
                            let (e, m) = f.extract(a);
                            ([m, e], 0)
                        }
                        _ => {
                            let (r, c) = f.remainder(a, b, op == Fprem1);
                            ([r, b], c)
                        }
                    };
                    let (want, sw) = native_registers(cw, op, a, b);
                    if got != want || f.flags | bits != sw & 0x477f {
                        if errs[n] < 12 {
                            std::eprintln!(
                                "op={op:?} i={i} cw={cw:x} {a:x?} {b:x?} got={got:x?} {:x} want={want:x?} {:x}",
                                f.flags | bits,
                                sw & 0x477f
                            );
                        }
                        errs[n] += 1;
                    }
                }
            }
        }
    }
    assert_eq!(errs, [0; 4]);
}

// Restore each stack shape directly so that creating an empty source never
// raises a fault before the instruction under test. Compare the real physical
// occupancy and logical register bytes, including stale MMX aliases.
#[test]
fn register_holes() {
    use super::{GuestState, descriptor, put, step};
    use iced_x86::Decoder;
    fn compare<const OP: u16>() {
        let bytes = OP.to_be_bytes();
        let i = Decoder::with_ip(64, &bytes, 0x400000, 0).decode();
        assert!(super::handles(i.mnemonic()));
        let mut errors = 0;
        let mut check = |mask: u16, top: usize, occupied: u8, seed: u16, src: Ext| {
            let mut state = GuestState {
                fpu_cw: mask,
                fpu_sw: (top << 11) as u16 | seed,
                fpu_tw: 0xffff,
                rflags: 0x895,
                ..GuestState::default()
            };
            let mut save = Save([0; 512]);
            let mut input = Save([0; 512]);
            let mut result = Save([0; 512]);
            input.0[..2].copy_from_slice(&state.fpu_cw.to_le_bytes());
            input.0[2..4].copy_from_slice(&state.fpu_sw.to_le_bytes());
            input.0[4] = occupied;
            input.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
            for n in 0..8 {
                let j = (top + n) & 7;
                let x = if n == 0 { src } else { Ext::int(j as i64 + 1) };
                put(&mut state, j, x);
                if occupied & (1 << j) == 0 {
                    state.fpu_tw |= 3 << (2 * j);
                }
                let off = 32 + n * 16;
                input.0[off..off + 8].copy_from_slice(&x.0.to_le_bytes());
                input.0[off + 8..off + 10].copy_from_slice(&x.1.to_le_bytes());
            }
            // Seed OF, SF, AF, PF and CF. Capture all six arithmetic
            // flags without a PUSHF that could clobber the red zone.
            let flags: u16;
            unsafe {
                asm!("fxsave64 [{save}]", "fxrstor64 [{input}]",
                         "mov eax, 0x7fffffff", "add eax, 1", "stc",
                         ".byte {first}, {second}", "seto al", "lahf",
                         "fxsave64 [{result}]", "fxrstor64 [{save}]",
                         save=in(reg) save.0.as_mut_ptr(), input=in(reg) input.0.as_ptr(),
                         first=const (OP >> 8), second=const (OP & 255),
                         result=in(reg) result.0.as_mut_ptr(), out("ax") flags, options(nostack));
            }
            let expected = ((flags >> 8) & 0xd5) | ((flags & 1) << 11);
            step(&mut state, descriptor(&i) as u32, 0, 0);
            let sw = u16::from_le_bytes([result.0[2], result.0[3]]);
            let mut tags = 0u8;
            let mut payload = true;
            for n in 0..8 {
                let j = (usize::from(state.fpu_sw >> 11) + n) & 7;
                if state.fpu_tw >> (2 * j) & 3 != 3 {
                    tags |= 1 << j;
                }
                let off = 32 + n * 16;
                payload &= state.x87_st[j].to_le_bytes() == result.0[off..off + 8]
                    && state.x87_se[j].to_le_bytes() == result.0[off + 8..off + 10];
            }
            if state.fpu_sw != sw
                || tags != result.0[4]
                || !payload
                || state.rflags as u16 & 0x8d5 != expected
            {
                errors += 1;
                if errors <= 3 {
                    std::eprintln!(
                        "{OP:x} {top} {occupied:x} cw {mask:x} seed {seed:x} {src:x?} sw {:x}/{sw:x} tw {tags:x}/{:x} payload {payload} flags {:x}/{expected:x}",
                        state.fpu_sw,
                        result.0[4],
                        state.rflags
                    );
                }
            }
        };
        for mask in [0x37f, 0x37e, 0x340, 0x35f] {
            for top in 0..8 {
                for occupied in 0..=255u8 {
                    // Exercise both clearing and preserving condition codes,
                    // including the pending image on a suppressed pop.
                    for seed in [0, 0x4700] {
                        check(mask, top, occupied, seed, Ext::int(top as i64 + 1));
                    }
                }
            }
        }
        // A pending arithmetic exception can also suppress a result on
        // a non-empty stack. Check that C2 is still updated for trig.
        if matches!(OP, 0xd9fe | 0xd9ff | 0xd9fb | 0xd9f2) {
            for src in BINARY_EDGES {
                for rc in 0..4 {
                    for masks in 0..64 {
                        check(0x340 | rc << 10 | masks, 7, 128, 0x4700, src);
                    }
                }
            }
        }
        assert_eq!(errors, 0, "opcode {OP:x}");
    }
    compare::<0xd9f6>(); // FDECSTP
    compare::<0xd9f7>(); // FINCSTP
    compare::<0xd9e0>(); // FCHS
    compare::<0xd9e1>(); // FABS
    compare::<0xd9fa>(); // FSQRT
    compare::<0xd9fc>(); // FRNDINT
    compare::<0xd9fe>(); // FSIN
    compare::<0xd9ff>(); // FCOS
    compare::<0xd9f1>(); // FYL2X
    compare::<0xd9f3>(); // FPATAN
    compare::<0xd9f9>(); // FYL2XP1
    compare::<0xd9fd>(); // FSCALE
    compare::<0xd9f8>(); // FPREM
    compare::<0xd9f5>(); // FPREM1
    compare::<0xd9f0>(); // F2XM1
    compare::<0xd9e4>(); // FTST
    compare::<0xd9e8>(); // FLD1
    compare::<0xd9ee>(); // FLDZ
    compare::<0xdec9>(); // FMULP
    compare::<0xdee9>(); // FSUBP
    compare::<0xdef9>(); // FDIVP
    compare::<0xdde1>(); // FUCOM
    compare::<0xdde9>(); // FUCOMP
    compare::<0xdae9>(); // FUCOMPP
    compare::<0xd8d9>(); // FCOMP
    compare::<0xd9d9>(); // FSTPNCE
    compare::<0xdcc1>(); // FADD ST(1), ST(0)
    compare::<0xd8c9>(); // FMUL
    compare::<0xd8e1>(); // FSUB
    compare::<0xd8f1>(); // FDIV
    compare::<0xdac9>(); // FCMOVE
    compare::<0xdad1>(); // FCMOVBE
    compare::<0xdad9>(); // FCMOVU
    compare::<0xdbc9>(); // FCMOVNE
    compare::<0xdbd1>(); // FCMOVNBE
    compare::<0xdbd9>(); // FCMOVNU
    compare::<0xd9c1>(); // FLD ST(1)
    compare::<0xd9c9>(); // FXCH
    compare::<0xddd1>(); // FST
    compare::<0xddd9>(); // FSTP
    compare::<0xddc1>(); // FFREE
    compare::<0xdfc1>(); // FFREEP
    compare::<0xdac1>(); // FCMOVB with CF set
    compare::<0xdbc1>(); // FCMOVNB with CF set
    compare::<0xd8c1>(); // FADD
    compare::<0xdec1>(); // FADDP
    compare::<0xd8d1>(); // FCOM
    compare::<0xded9>(); // FCOMPP
    compare::<0xdbf1>(); // FCOMI
    compare::<0xdbe9>(); // FUCOMI
    compare::<0xdff1>(); // FCOMIP
    compare::<0xdfe9>(); // FUCOMIP
    compare::<0xd9e5>(); // FXAM
    compare::<0xd9f4>(); // FXTRACT
    compare::<0xd9fb>(); // FSINCOS
    compare::<0xd9f2>(); // FPTAN
}

#[test]
fn arithmetic_masks() {
    use iced_x86::Mnemonic::*;
    let mut errors = 0;
    for op in [Faddp, Fsubp, Fmulp, Fdivp, Fsqrt, Frndint] {
        let mut misses = 0;
        let binary = !matches!(op, Fsqrt | Frndint);
        for &x in &BINARY_EDGES {
            for &y in &BINARY_EDGES[..if binary { BINARY_EDGES.len() } else { 1 }] {
                for pc in [0, 2, 3, 1] {
                    for rc in 0..4 {
                        for masks in 0..64 {
                            let cw = 0x40 | pc << 8 | rc << 10 | masks;
                            let (want, sw) = native_registers(cw, op, x, y);
                            let mut s = super::GuestState {
                                fpu_cw: cw,
                                fpu_sw: if binary { 0x3000 } else { 0x3800 },
                                ..super::GuestState::default()
                            };
                            if binary {
                                super::put(&mut s, 7, y);
                            }
                            super::put(&mut s, if binary { 6 } else { 7 }, x);
                            super::step(&mut s, op as u32 | (u32::from(binary) << 16), 0, 0);
                            let top = usize::from((sw >> 11) & 7);
                            let value = |j: usize| Ext(s.x87_st[j], s.x87_se[j]);
                            if s.fpu_sw != sw
                                || value(top) != want[0]
                                || (top == 6 && value(7) != want[1])
                                || (s.fpu_tw >> 12 & 3 == 3) != (top == 7)
                            {
                                if misses < 3 {
                                    std::eprintln!(
                                        "DIFF {op:?} {x:x?} {y:x?} {cw:x} {:x?} {:x} {want:x?} {sw:x}",
                                        value(top),
                                        s.fpu_sw
                                    );
                                }
                                misses += 1;
                            }
                        }
                    }
                }
            }
        }
        std::eprintln!("{op:?} {misses}");
        errors += misses;
    }
    assert_eq!(errors, 0);
}

#[test]
fn narrowing_masks() {
    use iced_x86::Mnemonic::*;
    let mut errors = 0;
    let powers = [
        -1076, -1075, -1074, -1023, -1022, -151, -150, -149, -127, -126, -1, 14, 15, 30, 31, 59,
        60, 62, 63, 127, 128, 1023, 1024,
    ];
    let limits = powers.into_iter().flat_map(|e| {
        [J, J + 1, u64::MAX]
            .into_iter()
            .flat_map(move |m| [0, 0x8000].map(|sign| Ext(m, sign | ((16383 + e) as u16))))
    });
    for (op, w) in [
        (Fstp, 32),
        (Fstp, 64),
        (Fistp, 16),
        (Fistp, 32),
        (Fistp, 64),
        (Fisttp, 64),
        (Fbstp, 80),
    ] {
        let mut misses = 0;
        for x in BINARY_EDGES.into_iter().chain(limits.clone()) {
            for rc in 0..4 {
                for mask in 0..64 {
                    let cw = 0x340 | mask | (rc << 10);
                    let mut save = Save([0; 512]);
                    let a = [x.0, u64::from(x.1)];
                    let mut out = [0x5au8; 10];
                    let sw: u16;
                    macro_rules! store {
                        ($inst:literal)=>{unsafe {
                            asm!("fxsave64 [{save}]","fninit","fldcw [{cw}]","fld tbyte ptr [{a}]",$inst,
                            "fnstsw ax","fxrstor64 [{save}]",
                            save=in(reg) save.0.as_mut_ptr(),cw=in(reg) &cw,a=in(reg) a.as_ptr(),
                            out=in(reg) out.as_mut_ptr(),out("ax") sw,options(nostack));
                        }}
                    }
                    match (op, w) {
                        (Fstp, 32) => store!("fstp dword ptr [{out}]"),
                        (Fstp, 64) => store!("fstp qword ptr [{out}]"),
                        (Fistp, 16) => store!("fistp word ptr [{out}]"),
                        (Fistp, 32) => store!("fistp dword ptr [{out}]"),
                        (Fistp, 64) => store!("fistp qword ptr [{out}]"),
                        (Fisttp, 64) => store!("fisttp qword ptr [{out}]"),
                        _ => store!("fbstp tbyte ptr [{out}]"),
                    }
                    let mut s = super::GuestState {
                        fpu_cw: cw,
                        fpu_sw: 0x3800,
                        ..super::GuestState::default()
                    };
                    super::put(&mut s, 7, x);
                    super::step(&mut s, op as u32 | (w << 24), 0, 0);
                    let [lo, hi] = s.x87_result;
                    let mut got = [0x5au8; 10];
                    assert_eq!(s.fpu_sw, 0x3800, "store committed before access check");
                    if hi >> 63 == 0 {
                        let n = (w as usize / 8).min(8);
                        got[..n].copy_from_slice(&lo.to_le_bytes()[..n]);
                        if w == 80 {
                            got[8..].copy_from_slice(&(hi as u16).to_le_bytes());
                        }
                    } else {
                        assert_eq!((hi >> 32) as u16, s.fpu_tw);
                    }
                    let status = (hi >> 16) as u16;
                    if got != out || sw != status {
                        if misses < 3 {
                            std::eprintln!(
                                "DIFF {op:?} {w} {x:x?} cw {cw:x} {got:x?} {status:x} want {out:x?} {sw:x}"
                            );
                        }
                        misses += 1;
                    }
                }
            }
        }
        std::eprintln!("{op:?} {w} {misses}");
        errors += misses;
    }
    assert_eq!(errors, 0);
}

// The memory operand is converted as part of the instruction. A separate
// FLD would quiet signalling NaNs and establish sticky DE prematurely.
#[test]
fn memory_arithmetic_masks() {
    use iced_x86::Mnemonic::*;
    let mut errors = 0;
    for w in [32, 64] {
        let (sign, unit, inf, quiet) = if w == 32 {
            (1u64 << 31, 0x3f800000, 0x7f800000, 1 << 22)
        } else {
            (1u64 << 63, 0x3ff0000000000000, 0x7ff0000000000000, 1 << 51)
        };
        for op in [Fadd, Fsub, Fsubr, Fmul, Fdiv, Fdivr, Fcom, Fcomp] {
            let mut misses = 0;
            for (i, &x) in BINARY_EDGES.iter().enumerate() {
                for (j, y) in [
                    0,
                    sign,
                    1,
                    sign | 1,
                    quiet * 2 - 1,
                    quiet * 2,
                    unit,
                    unit + 1,
                    unit | sign,
                    inf - 1,
                    inf,
                    inf | sign,
                    inf | 1,
                    inf | quiet | 1,
                    inf | sign | quiet | 9,
                    inf | sign | 5,
                ]
                .into_iter()
                .enumerate()
                {
                    for mask in 0..64 {
                        let cw = 0x40
                            | mask
                            | ([0, 2, 3][(i + j) % 3] << 8)
                            | (((i ^ j) as u16 & 3) << 10);
                        let mut save = Save([0; 512]);
                        let mut image = Save([0; 512]);
                        let a = [x.0, u64::from(x.1)];
                        macro_rules! measure {
                            ($inst:expr)=>{unsafe{
                                asm!("fxsave64 [{save}]","fninit","fldcw [{cw}]","fld tbyte ptr [{a}]",$inst,"fxsave64 [{image}]","fxrstor64 [{save}]",
                                save=in(reg) save.0.as_mut_ptr(),cw=in(reg) &cw,a=in(reg) a.as_ptr(),
                                y=in(reg) &y,image=in(reg) image.0.as_mut_ptr(),options(nostack));
                            }}
                        }
                        macro_rules! sample {
                            ($name:literal) => {
                                if w == 32 {
                                    measure!(concat!($name, " dword ptr [{y}]"))
                                } else {
                                    measure!(concat!($name, " qword ptr [{y}]"))
                                }
                            };
                        }
                        match op {
                            Fadd => sample!("fadd"),
                            Fsub => sample!("fsub"),
                            Fsubr => sample!("fsubr"),
                            Fmul => sample!("fmul"),
                            Fdiv => sample!("fdiv"),
                            Fdivr => sample!("fdivr"),
                            Fcom => sample!("fcom"),
                            _ => sample!("fcomp"),
                        }
                        let mut s = super::GuestState {
                            fpu_cw: cw,
                            fpu_sw: 0x3800,
                            ..super::GuestState::default()
                        };
                        super::put(&mut s, 7, x);
                        super::step(&mut s, op as u32 | (w << 24), y, 0);
                        let sw = u16::from_le_bytes(image.0[2..4].try_into().unwrap());
                        let off = if sw & 0x3800 == 0 { 32 + 16 * 7 } else { 32 };
                        let want = Ext(
                            u64::from_le_bytes(image.0[off..off + 8].try_into().unwrap()),
                            u16::from_le_bytes(image.0[off + 8..off + 10].try_into().unwrap()),
                        );
                        let got = Ext(s.x87_st[7], s.x87_se[7]);
                        if got != want
                            || sw != s.fpu_sw
                            || (s.fpu_tw == 0xffff) != (image.0[4] == 0)
                        {
                            if misses < 2 {
                                std::eprintln!(
                                    "DIFF {op:?} {w} {x:x?} {y:x} {cw:x} {got:x?} {:x} want {want:x?} {sw:x}",
                                    s.fpu_sw
                                );
                            }
                            misses += 1;
                        }
                    }
                }
            }
            std::eprintln!("{op:?} {w} {misses}");
            errors += misses;
        }
    }
    assert_eq!(errors, 0);
}

#[test]
fn indexed_reduction_entry() {
    use crate::{CharmConfig, v2::compile_block};
    let compile = |body: &[u8], lrcpc: bool| {
        let mut bytes = body.to_vec();
        bytes.extend([
            0x48,
            0xff,
            0xc8,
            0x75,
            0u8.wrapping_sub(body.len() as u8 + 5),
        ]);
        compile_block(
            0x400000,
            &bytes,
            CharmConfig {
                has_lrcpc: lrcpc,
                ..Default::default()
            },
            true,
        )
        .code
    };
    let sum = [0xdc, 0x44, 0xc6, 0xf8];
    let dot = [0xdd, 0x44, 0xc6, 0xf8, 0xdc, 0x4c, 0xc7, 0xf8, 0xde, 0xc1];
    let norm = [0xdd, 0x44, 0xc6, 0xf8, 0xd8, 0xc8, 0xde, 0xc1];
    for (body, loads) in [(&sum[..], 1), (&dot[..], 2), (&norm[..], 1)] {
        for lrcpc in [false, true] {
            let code = compile(body, lrcpc);
            assert!(code.contains(&0x1e6f29ce)); // fadd d14,d14,d15
            let ordered = if lrcpc { 0xf8bfc187 } else { super::DMB_LD };
            assert_eq!(code.iter().filter(|&&w| w == ordered).count(), loads * 2);
            assert!(code.iter().enumerate().any(|(i, &word)| {
                if word & 0xff00_0010 != 0x5400_0000 {
                    return false;
                }
                let delta = ((word << 8) as i32) >> 13;
                delta < 0 && code.get(i.wrapping_add_signed(delta as isize)) == Some(&0x9e6601c9)
            }));
        }
    }
    for (pos, value) in [(2, 0xce), (3, 0xf9), (4, 0xd8), (5, 0x44), (9, 0xc2)] {
        let mut other = dot;
        other[pos] = value;
        assert!(!compile(&other, true).contains(&0x1e6f29ce));
    }
}

#[test]
fn mmx_transition() {
    use crate::{CharmConfig, v2::compile_block};
    let compile = |bytes: &[u8]| {
        let block = compile_block(0x400000, bytes, CharmConfig::default(), true);
        assert_eq!(block.unimplemented_rip, None, "{bytes:02x?}");
        block.code
    };
    // An MMX operation waits before accessing guest memory. Check the
    // actual guard and that only the saturating form needs to save FPSR.
    for op in [0x60, 0x63, 0x6f, 0x7f, 0xec, 0xfc] {
        let words = compile(&[0x0f, op, 0x36]);
        let pos = |v| words.iter().position(|&w| w == v).unwrap();
        assert!(pos(super::X87_PENDING_TRAP) < pos(0x8a49_0527));
        if matches!(op, 0x63 | 0xec) {
            assert!(pos(0xd53b_442a) < pos(0xd51b_442a));
            assert!(pos(0xd51b_442a) < pos(0x8a49_0527));
        } else {
            assert!(!words.contains(&0xd51b_442a));
        }
        // The 66-prefixed XMM encoding must never take the MMX path.
        assert!(!compile(&[0x66, 0x0f, op, 0x36]).contains(&0x8a49_0527));
    }

    // Check the adjacent-bit test after replacing the destination tag.
    // Destination 8 stands for a read. Status bits must not affect it.
    for tw in 0..=u16::MAX {
        for dst in 0..=8 {
            let occupied = (0..8).all(|j| j == dst || (tw >> (2 * j)) & 3 != 3);
            let mut pair = u32::from(tw) << 16 | 0xffff;
            if dst < 8 {
                let bit = 16 + 2 * dst;
                pair = (pair & !(3 << bit)) | (2 << bit);
            }
            assert_eq!(pair & (pair >> 1) & 0x5555_0000 == 0, occupied);
        }
    }
}

#[test]
fn mmx_conversion_guards() {
    use super::{FX_INVALID_TRAP, SIMD_INEXACT_TRAP, X87_PENDING_TRAP};
    use crate::{CharmConfig, v2::compile_block};
    use alloc::vec;
    for trace_fusion in [false, true] {
        for opcode in [0x2a, 0x2c, 0x2d] {
            for wide in [false, true] {
                for memory in [false, true] {
                    let mut bytes = vec![];
                    if wide {
                        bytes.push(0x66);
                    }
                    bytes.extend([0x0f, opcode, if memory { 0x06 } else { 0xc1 }]);
                    let b = compile_block(
                        0x400000,
                        &bytes,
                        CharmConfig {
                            trace_fusion,
                            ..Default::default()
                        },
                        true,
                    );
                    assert_eq!(b.unimplemented_rip, None);
                    assert_eq!(b.guest_len, bytes.len());
                    let transition = !memory || opcode != 0x2a;
                    assert_eq!(b.code.contains(&X87_PENDING_TRAP), transition);
                    assert_eq!(b.code.contains(&0x8a49_0527), transition);
                    assert_eq!(
                        b.code.contains(&FX_INVALID_TRAP),
                        wide && memory && opcode != 0x2a
                    );
                    assert_eq!(b.code.contains(&SIMD_INEXACT_TRAP), !wide || opcode != 0x2a);
                }
            }
        }
    }
}

// FXSAVE is non-waiting. Capture pending faults before another instruction
// can deliver them or destroy the intermediate register values.
#[test]
fn reduction_masks() {
    use iced_x86::Mnemonic::*;
    let edge = [
        Ext(0, 0),
        Ext(0, 32768),
        Ext(1, 0),
        Ext(J - 1, 0),
        Ext(J, 0),
        Ext(J, 1),
        Ext(J + 3, 1),
        Ext(u64::MAX, 32766),
        Ext(J, 0x7fff),
        Ext(J, 0xffff),
        Ext(J + 1, 0x7fff),
        INDEF,
        Ext(1, 1),
        Ext::int(1),
        Ext::int(-1),
        Ext::int(3),
        Ext::int(7),
        Ext::int(-66),
        Ext::int(16384),
        Ext::int(-32768),
        Ext::int(32768),
        Ext::int(65537),
        Ext::int(-65537),
        Ext(J, 16383 + 64),
        Ext(J, 16383 + 64 + 32768),
        Ext(J + 1, 0x8001),
        Ext(J + 1, 16383),
        Ext(J - 2, 0x8000),
    ];
    let mut errors = 0;
    for op in [Fprem, Fprem1, Fscale, Fxtract] {
        let mut misses = 0;
        let binary = op != Fxtract;
        for &x in &edge {
            for &y in &edge[..if binary { edge.len() } else { 1 }] {
                let mut shown = false;
                for pc in [0, 2, 3, 1] {
                    for rc in 0..4 {
                        for masks in 0..64 {
                            let cw = 0x40 | pc << 8 | rc << 10 | masks;
                            let (want, sw) = native_registers(cw, op, x, y);
                            let mut s = super::GuestState {
                                fpu_cw: cw,
                                fpu_sw: if binary { 0x3000 } else { 0x3800 },
                                ..super::GuestState::default()
                            };
                            if binary {
                                super::put(&mut s, 7, y);
                            }
                            super::put(&mut s, if binary { 6 } else { 7 }, x);
                            super::step(&mut s, op as u32, 0, 0);
                            let top = usize::from((sw >> 11) & 7);
                            let value = |j: usize| Ext(s.x87_st[j], s.x87_se[j]);
                            if s.fpu_sw != sw
                                || value(top) != want[0]
                                || (top == 6 && value(7) != want[1])
                                || (s.fpu_tw >> 12 & 3 == 3) != (top == 7)
                            {
                                if !shown {
                                    std::eprintln!(
                                        "DIFF {op:?} {x:x?} {y:x?} {cw:x} {:x?} {:x} {want:x?} {sw:x}",
                                        value(top),
                                        s.fpu_sw
                                    );
                                    shown = true;
                                }
                                misses += 1;
                            }
                        }
                    }
                }
            }
        }
        std::eprintln!("{op:?} {misses}");
        errors += misses;
    }
    assert_eq!(errors, 0);
}

#[test]
fn scalar_guard_branches() {
    use super::{Asm, Mnemonic::*, scalar_binary};
    // The same source can occupy both inputs. A memory operand is in
    // v15 and must not be loaded a second time on either miss.
    for op in [Addss, Subss, Addsd, Subsd, Mulsd] {
        let wide = matches!(op, Addsd | Subsd | Mulsd);
        for (lhs, rhs, dst) in [(2, 2, 2), (2, 15, 2), (14, 3, 14), (2, 3, 14)] {
            for gap in [0, 8189, 8190, 9000] {
                let mut a = Asm::default();
                let mut misses = std::vec::Vec::new();
                scalar_binary(
                    &mut a,
                    &mut misses,
                    op,
                    dst,
                    lhs,
                    super::ScalarSource::Vector(rhs),
                );
                let end = a.pos();
                assert_eq!(misses.len(), 1);
                let op_word = (if op == Mulsd { 0x1e200800 } else { 0x1e202800 })
                    | (u32::from(wide) << 22)
                    | (u32::from(matches!(op, Subss | Subsd)) << 12)
                    | rhs << 16
                    | lhs << 5
                    | dst;
                assert_eq!(a.code[end - 1], op_word);
                // Exercise both sides of the TBZ displacement limit.
                let cold = end + gap;
                a.code.resize(cold, 0xd503201f);
                misses[0].emit(&mut a, |_, _| unreachable!());
                let first = end - if lhs == rhs { 2 } else { 3 };
                for at in first..end - 1 {
                    let branch = a.code[at];
                    if cold - at >= 8192 {
                        assert_eq!(branch, 0x14000000 | (cold - at) as u32);
                    } else {
                        let reg = if at == first { 6 } else { 10 };
                        let tbz = if wide { 0xb6f00000 } else { 0x36f00000 };
                        assert_eq!(branch, tbz | ((cold - at) as u32) << 5 | reg);
                    }
                }
                let targets: std::vec::Vec<_> = a
                    .code
                    .iter()
                    .enumerate()
                    .skip(cold)
                    .filter(|(_, word)| **word & 0xfc000000 == 0x14000000)
                    .map(|(at, &word)| at as i32 + ((word << 6) as i32 >> 6))
                    .collect();
                assert_eq!(targets, [end as i32 - 1, end as i32]);
            }
        }
    }
}

#[test]
fn scalar_nan_replay_edge() {
    // Match OMEN's multiply and sum. MOVD/Q clears the upper lanes, so
    // the result is written directly to v1. MOVAPS preserves arbitrary
    // upper bits and needs a lane insert after computing into v14.
    for prefix in [0xf2, 0xf3] {
        let wide = prefix == 0xf2;
        let cmp = if wide { 0x1e612020 } else { 0x1e212020 };
        for opcode in [0x58, 0x5c] {
            for direct in [false, true] {
                let mut bytes = if direct {
                    std::vec![0x66, if wide { 0x48 } else { 0x40 }, 0x0f, 0x6e, 0xc8]
                } else {
                    std::vec![0x0f, 0x28, 0xcb]
                };
                bytes.extend([
                    prefix, 0x0f, 0x59, 0xc8, prefix, 0x0f, opcode, 0xca, prefix, 0x0f, 0x11, 0x0f,
                    0x0f, 0x28, 0xcb,
                ]);
                let cfg = crate::CharmConfig {
                    daz_active: false,
                    fp_exact: false,
                    has_lrcpc: true,
                    ..Default::default()
                };
                let block = crate::v2::compile_block(0x1000, &bytes, cfg, true);
                let (hot, cold) = block.code.split_at(block.cold_offset / 4);
                assert_eq!(hot.contains(&cmp), !direct);
                assert_eq!(cold.contains(&cmp), direct);
                let path = if direct { cold } else { hot };
                let at = path.iter().position(|&w| w == cmp).unwrap();
                assert_eq!(path[at + 1] & 0xff00001f, 0x54000006); // b.vs
            }
        }
    }
}

#[test]
fn scalar_square_boundaries() {
    use super::Mnemonic::{Mulsd, Mulss};
    let mut state = super::GuestState::default();
    for wide in [false, true] {
        let q = 1u64 << if wide { 61 } else { 29 };
        let unit = 1u64 << if wide { 52 } else { 23 };
        let mut seed = 0x46bb0adeef654321u64;
        for mode in 0..16 {
            let mx: u32 = 0x1f84 | ((mode & 3) << 13) | ((mode & 4) << 4) | ((mode & 8) << 12);
            for j in 0..8192 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                // Include both sides of the normal, subnormal and overflow
                // transitions as well as both guard cut-offs.
                let magnitude = match j % 8 {
                    0 => q - 512 + j / 8,
                    1 => 3 * q - unit - 512 + j / 8,
                    2 => 3 * q / 2 - 512 + j / 8,
                    3 => 5 * q / 2 - 512 + j / 8,
                    4 => unit - 512 + j / 8,
                    5 => q - (if wide { 28 } else { 13 }) * unit + seed % (14 * unit),
                    _ => seed % (4 * q),
                };
                let raw = magnitude | (seed.rotate_right(13) & (4 * q));
                let result: u64;
                let mut saved = 0u32;
                let mut observed = 0u32;
                unsafe {
                    asm!(
                        "stmxcsr [{saved}]",
                        "ldmxcsr [{mx}]",
                        "movq xmm0, {raw}",
                        "test {wide:e}, {wide:e}",
                        "jz 2f",
                        "mulsd xmm0, xmm0",
                        "jmp 3f",
                        "2: mulss xmm0, xmm0",
                        "3: stmxcsr [{observed}]",
                        "movq {result}, xmm0",
                        "ldmxcsr [{saved}]",
                        saved = in(reg) &mut saved,
                        mx = in(reg) &mx,
                        observed = in(reg) &mut observed,
                        raw = in(reg) raw,
                        wide = in(reg) u32::from(wide),
                        result = out(reg) result,
                        out("xmm0") _,
                        options(nostack),
                    );
                }
                let flags = observed;
                state.mxcsr = mx;
                super::scalar::exact(&mut state, if wide { Mulsd } else { Mulss }, raw, raw);
                assert_eq!(
                    (state.x87_result[0], state.mxcsr),
                    (result, flags),
                    "square {raw:x} mode {mx:x}"
                );
            }
        }
    }
}

#[test]
fn scalar_chain_guards() {
    for prefix in [0xf2, 0xf3] {
        let width = u32::from(prefix == 0xf2) << 22;
        let add = 0x1e22282e | width; // v14 = v1 + v2
        let sub = 0x1e2339ce | width; // v14 = v14 - v3
        let mul = 0x1e21082e | width;
        let compile = |bytes: &[u8]| {
            let b = crate::v2::compile_block(0x1000, bytes, Default::default(), true);
            b.code[..b.cold_offset / 4].to_vec()
        };
        let mut seq = [prefix, 0x0f, 0x58, 0xca, prefix, 0x0f, 0x5c, 0xcb];
        let sums = compile(&seq);
        let at = sums.windows(2).position(|w| w == [add, sub]).unwrap();
        let tbz = if width == 0 { 0x36f00000 } else { 0xb6f00000 };
        for (i, reg) in [6, 7, 9].into_iter().enumerate() {
            assert_eq!(sums[at - 3 + i] & 0xfff8001f, tbz | reg);
        }
        let mut square = std::vec![prefix, 0x0f, 0x59, 0xc9];
        square.extend(seq);
        let chain = compile(&square);
        let at = chain
            .windows(3)
            .position(|w| w == [mul, add + (13 << 5), sub])
            .unwrap();
        assert_eq!(chain[at - 1] & 0xfff8001f, (tbz ^ 0x01180000) | 6);
        let mut branch = std::vec![0x74, 4]; // alternate entry on the subtraction
        branch.extend(seq);
        assert!(!compile(&branch).windows(2).any(|w| w == [add, sub]));
        seq[4] ^= 1;
        assert!(
            !compile(&seq)
                .windows(2)
                .any(|w| w == [add, sub ^ (1 << 22)])
        );
        seq[4] = prefix;
        seq[7] = 0x0b; // [rbx]
        assert!(!compile(&seq).windows(2).any(|w| w == [add, sub | 15 << 16]));
    }
}

#[test]
fn scheduled_broadcast() {
    let code = |mid, branch| {
        let mut seq = std::vec::Vec::new();
        if branch {
            seq.extend([0x74, 7]);
        }
        // Copy xmm2 to xmm1, perform scalar arithmetic and broadcast lane 1.
        seq.extend([
            0x0f, 0x28, 0xca, 0xf3, 0x0f, 0x58, mid, 0x0f, 0xc6, 0xca, 0x55,
        ]);
        let b = crate::v2::compile_block(0x1000, &seq, Default::default(), true);
        b.code[..b.cold_offset / 4].contains(&0x4e0c0441)
    };
    assert!(code(0xdc, false));
    assert!(!code(0xcc, false));
    assert!(!code(0xd4, false));
    assert!(!code(0xdc, true));
}

#[test]
fn scalar_product_boundaries() {
    let mut state = super::GuestState::default();
    let mut seed = 0x7e034afea87d0897u64;
    let special = [
        0,
        1,
        0xfffffffffffff,
        0x10000000000000,
        0x10000000000001,
        0x3fefffffffffffff,
        0x3ff0000000000000,
        0x3ff0000000000001,
        0x7fefffffffffffff,
        0x7ff0000000000000,
        0x7ff0000000000011,
        0x7ff8000000000022,
    ];
    for mode in 0..16 {
        let mx: u32 = 0x1f80 | ((mode & 3) << 13) | ((mode & 4) << 4) | ((mode & 8) << 12);
        for i in 0..16384 {
            let mut next = || {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                seed
            };
            let (a, b) = if i < 4 * special.len() * special.len() {
                (
                    special[i / 4 % special.len()] | (i as u64 & 1) << 63,
                    special[i / 4 / special.len()] | (i as u64 & 2) << 62,
                )
            } else {
                (next(), next())
            };
            let result: u64;
            let (mut saved, mut observed) = (0u32, 0u32);
            unsafe {
                asm!(
                    "stmxcsr [{saved}]", "ldmxcsr [{mx}]",
                    "movq xmm0, {a}", "movq xmm1, {b}", "mulsd xmm0, xmm1",
                    "stmxcsr [{observed}]", "movq {result}, xmm0", "ldmxcsr [{saved}]",
                    saved = in(reg) &mut saved, mx = in(reg) &mx,
                    observed = in(reg) &mut observed, a = in(reg) a, b = in(reg) b,
                    result = out(reg) result, out("xmm0") _, out("xmm1") _, options(nostack),
                );
            }
            state.mxcsr = mx;
            super::scalar::exact(&mut state, super::Mnemonic::Mulsd, a, b);
            assert_eq!(
                (state.x87_result[0], state.mxcsr),
                (result, observed),
                "product {a:x} * {b:x} mode {mx:x}"
            );
        }
    }
}

#[test]
fn direct_status_addresses() {
    use crate::{CharmConfig, v2::compile_block};
    for op in [0xd9, 0xdd] {
        for has_lse in [false, true] {
            for (disp, aligned) in [
                (0i32, true),
                (2, true),
                (254, true),
                (4088, true),
                (8184, true),
                (8192, false),
                (3, false),
                (-2, false),
            ] {
                for single_thread in [true, false] {
                    let mut bytes = [op, 0xba, 0, 0, 0, 0]; // [rdx+disp32]
                    bytes[2..].copy_from_slice(&disp.to_le_bytes());
                    let cfg = CharmConfig {
                        has_lse,
                        single_thread,
                        ..Default::default()
                    };
                    let b = compile_block(0x1000, &bytes, cfg, true);
                    let direct = single_thread && aligned;
                    let hot = &b.code[..b.cold_offset / 4];
                    let skip = hot.iter().position(|w| w & 0xfff8001f == 0x36000001);
                    assert_eq!(skip.is_some(), direct, "base guard at {disp}");
                    if let Some(at) = skip {
                        let target = at + ((hot[at] >> 5) & 0x3fff) as usize;
                        assert_eq!(hot[target], 0x79000027 | (disp as u32 / 2) << 10);
                        let probes = hot[at + 1..target].iter().filter(|&&w| {
                            if has_lse {
                                w & !0x3e0 == 0x383f001f
                            } else {
                                crate::v2::x87_store_probe(w)
                            }
                        });
                        assert_eq!(probes.count(), 2);
                    }
                }
            }
        }
    }
}

#[test]
fn streaming_store_order() {
    use super::X87_PENDING_TRAP;
    use crate::{CharmConfig, v2::compile_block};

    for has_lse in [false, true] {
        for single_thread in [false, true] {
            let cfg = CharmConfig {
                has_lse,
                single_thread,
                ..Default::default()
            };
            for (bytes, masked) in [
                (&[0x0f, 0xf7, 0xd5][..], true),
                (&[0x67, 0x0f, 0xf7, 0xed], true),
                (&[0x0f, 0xe7, 0x57, 8], false),
            ] {
                let block = compile_block(0x1000, bytes, cfg, true);
                assert_eq!(block.unimplemented_rip, None);
                let code = &block.code[..block.cold_offset / 4];
                let pos = |value| code.iter().position(|&w| w == value).unwrap();
                let pending = pos(X87_PENDING_TRAP);
                let tags = pos(0x8a49_0527);
                let probes: alloc::vec::Vec<_> = code
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &word)| {
                        let probe = if has_lse {
                            word & !0x3e0 == 0x383f001f
                        } else {
                            super::x87_store_probe(word)
                        };
                        probe.then_some(i)
                    })
                    .collect();
                assert_eq!(probes.len(), if masked { 3 } else { 2 });
                assert!(pending < tags && pending < probes[0]);
                if masked {
                    assert!(tags < probes[0]);
                    // One wide store for a full mask, one byte store per
                    // lane for partial masks. Both follow the probes.
                    let full = pos(0xf900_0189);
                    assert!(probes[2] < full);
                    for lane in 0..8 {
                        let src = if lane == 0 { 9 } else { 10 };
                        assert!(pos(0x3900_0180 | lane << 10 | src) > full);
                    }
                } else {
                    let store = pos(0xf900_0187);
                    assert!(probes[1] < store && store < tags);
                }
            }
        }
    }
}
